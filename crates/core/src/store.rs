//! Content-addressed backup repository.
//!
//! `blobs/ab/<blake3>` holds each distinct piece of data once, compressed. `snapshots/<time>.json.zst`
//! lists the blobs that make up one restore point, so every restore point is complete while
//! only new data takes space.
use crate::{
    config::write_atomic,
    error::{AppError, Code, Result},
};
use chrono::{DateTime, Duration, Utc};
use serde::{de::DeserializeOwned, Serialize};
use std::{
    collections::HashSet,
    fs::{self, File},
    io::{self, BufReader, BufWriter, Read, Write},
    path::{Path, PathBuf},
};

const SUFFIX: &str = ".json.zst";
const STAMP: &str = "%Y%m%dT%H%M%S%3fZ";

#[derive(Clone)]
pub struct Store {
    root: PathBuf,
}

pub trait Manifest: Serialize + DeserializeOwned {
    fn blobs(&self) -> Vec<&str>;
}

pub struct BlobWriter {
    store: Store,
    tmp: PathBuf,
    enc: Option<zstd::Encoder<'static, BufWriter<File>>>,
    hash: blake3::Hasher,
}

impl Write for BlobWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.enc.as_mut().unwrap().write_all(buf)?;
        self.hash.update(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl BlobWriter {
    pub fn finish(mut self) -> Result<String> {
        let id = self.hash.finalize().to_hex().to_string();
        let file = self.enc.take().unwrap().finish()?.into_inner().map_err(|e| e.into_error())?;
        let path = self.store.blob_path(&id);
        if !path.exists() {
            // Synced before the rename: a snapshot must never point to a blob lost in a power cut.
            file.sync_all()?;
            drop(file);
            fs::create_dir_all(path.parent().unwrap())?;
            fs::rename(&self.tmp, &path)?;
        }
        Ok(id)
    }
}

impl Drop for BlobWriter {
    fn drop(&mut self) {
        self.enc.take();
        let _ = fs::remove_file(&self.tmp);
    }
}

/// Fails at the end of the stream when the content does not match its identifier.
struct Checked<R> {
    inner: R,
    hash: blake3::Hasher,
    id: String,
}

impl<R: Read> Read for Checked<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n == 0 && !buf.is_empty() && self.hash.finalize().to_hex().as_str() != self.id {
            return Err(io::Error::new(io::ErrorKind::InvalidData, format!("Damaged backup block {}", self.id)));
        }
        self.hash.update(&buf[..n]);
        Ok(n)
    }
}

impl Store {
    pub fn open(root: impl Into<PathBuf>) -> Result<Self> {
        let root = root.into();
        for d in ["blobs", "snapshots", "tmp"] {
            fs::create_dir_all(root.join(d))?;
        }
        Ok(Self { root })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn blob_path(&self, id: &str) -> PathBuf {
        self.root.join("blobs").join(&id[..2]).join(id)
    }

    pub fn has(&self, id: &str) -> bool {
        id.len() == 64 && self.blob_path(id).exists()
    }

    pub fn writer(&self) -> Result<BlobWriter> {
        let tmp = self.root.join("tmp").join(uuid::Uuid::new_v4().simple().to_string());
        let enc = zstd::Encoder::new(BufWriter::new(File::create(&tmp)?), 6)?;
        Ok(BlobWriter { store: self.clone(), tmp, enc: Some(enc), hash: blake3::Hasher::new() })
    }

    pub fn put(&self, bytes: &[u8]) -> Result<String> {
        let mut w = self.writer()?;
        w.write_all(bytes)?;
        w.finish()
    }

    pub fn reader(&self, id: &str) -> Result<impl Read + Send + use<>> {
        if id.len() != 64 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(AppError::new(Code::Corrupt, "Invalid block identifier"));
        }
        let file = File::open(self.blob_path(id))
            .map_err(|e| AppError::new(Code::Corrupt, format!("Missing backup block {id}: {e}")))?;
        Ok(Checked { inner: zstd::Decoder::new(BufReader::new(file))?, hash: blake3::Hasher::new(), id: id.into() })
    }

    pub fn get(&self, id: &str) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        self.reader(id)?.read_to_end(&mut out)?;
        Ok(out)
    }

    pub fn save_snapshot<M: Manifest>(&self, at: DateTime<Utc>, m: &M) -> Result<String> {
        let id = at.format(STAMP).to_string();
        let bytes = zstd::encode_all(&serde_json::to_vec(m)?[..], 9)?;
        write_atomic(&self.root.join("snapshots").join(format!("{id}{SUFFIX}")), &bytes)?;
        Ok(id)
    }

    pub fn load_snapshot<M: Manifest>(&self, id: &str) -> Result<M> {
        if parse_stamp(id).is_none() {
            return Err(AppError::new(Code::Invalid, "Invalid restore point"));
        }
        let path = self.root.join("snapshots").join(format!("{id}{SUFFIX}"));
        let f = File::open(&path).map_err(|_| AppError::new(Code::NotFound, "Restore point not found"))?;
        let bytes = zstd::decode_all(f).map_err(|e| AppError::new(Code::Corrupt, e.to_string()))?;
        Ok(serde_json::from_slice(&bytes)?)
    }

    /// Newest first.
    pub fn snapshots(&self) -> Result<Vec<(String, DateTime<Utc>)>> {
        let mut out = Vec::new();
        for e in fs::read_dir(self.root.join("snapshots"))? {
            let name = e?.file_name().to_string_lossy().into_owned();
            if let Some(id) = name.strip_suffix(SUFFIX) {
                if let Some(t) = parse_stamp(id) {
                    out.push((id.to_string(), t));
                }
            }
        }
        out.sort_by(|a, b| b.cmp(a));
        Ok(out)
    }

    pub fn latest<M: Manifest>(&self) -> Result<Option<(String, M)>> {
        match self.snapshots()?.into_iter().next() {
            Some((id, _)) => {
                let m = self.load_snapshot(&id)?;
                Ok(Some((id, m)))
            }
            None => Ok(None),
        }
    }

    /// Applies retention, then deletes blobs that no remaining restore point uses.
    /// The caller must hold the job lock: a blob written by a running backup is not listed yet.
    pub fn prune<M: Manifest>(&self, keep_recent: usize, keep_daily: u32) -> Result<()> {
        let snaps = self.snapshots()?;
        let keep = retained(&snaps, keep_recent.max(1), keep_daily);
        for e in fs::read_dir(self.root.join("tmp"))? {
            let _ = fs::remove_file(e?.path());
        }
        if keep.len() == snaps.len() {
            return Ok(());
        }
        let mut used = HashSet::new();
        for id in &keep {
            // An unreadable manifest aborts here, before anything is deleted.
            used.extend(self.load_snapshot::<M>(id)?.blobs().into_iter().map(String::from));
        }
        for (id, _) in snaps.iter().filter(|(id, _)| !keep.contains(id)) {
            fs::remove_file(self.root.join("snapshots").join(format!("{id}{SUFFIX}")))?;
        }
        for dir in fs::read_dir(self.root.join("blobs"))? {
            for blob in fs::read_dir(dir?.path())? {
                let blob = blob?;
                if !used.contains(blob.file_name().to_string_lossy().as_ref()) {
                    fs::remove_file(blob.path())?;
                }
            }
        }
        Ok(())
    }

    /// Reads back every block of a restore point and checks its content. Returns the block count.
    /// Damaged blocks are set aside, so the next backup downloads them again.
    pub fn verify<M: Manifest>(&self, id: &str) -> Result<usize> {
        let m: M = self.load_snapshot(id)?;
        let unique: HashSet<&str> = m.blobs().into_iter().collect();
        let mut bad = 0;
        for b in &unique {
            let path = self.blob_path(b);
            let size = match fs::metadata(&path) {
                Ok(m) => m.len(),
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    bad += 1;
                    continue;
                }
                Err(e) => return Err(e.into()),
            };
            let Err(e) = self.reader(b).and_then(|mut r| Ok(io::copy(&mut r, &mut io::sink())?)) else { continue };
            // A disk that cannot be read right now says nothing about the content.
            if fs::read(&path).map(|raw| raw.len() as u64).ok() != Some(size) {
                return Err(e);
            }
            fs::rename(&path, path.with_extension("damaged"))?;
            bad += 1;
        }
        if bad > 0 {
            let text = format!(
                "{bad} of {} blocks are damaged or missing. The next copy downloads the ones the server still has.",
                unique.len()
            );
            return Err(AppError::new(Code::Corrupt, text));
        }
        Ok(unique.len())
    }

    /// Bytes on disk.
    pub fn size(&self) -> u64 {
        fn walk(p: &Path) -> u64 {
            let Ok(dir) = fs::read_dir(p) else { return 0 };
            dir.flatten()
                .map(|e| match e.metadata() {
                    Ok(m) if m.is_dir() => walk(&e.path()),
                    Ok(m) => m.len(),
                    Err(_) => 0,
                })
                .sum()
        }
        walk(&self.root)
    }
}

pub fn parse_stamp(id: &str) -> Option<DateTime<Utc>> {
    chrono::NaiveDateTime::parse_from_str(id, STAMP).ok().map(|t| t.and_utc())
}

fn retained(snaps: &[(String, DateTime<Utc>)], recent: usize, daily: u32) -> HashSet<String> {
    let mut keep: HashSet<String> = snaps.iter().take(recent).map(|s| s.0.clone()).collect();
    if let Some((_, newest)) = snaps.first() {
        let limit = *newest - Duration::days(daily.into());
        let mut days = HashSet::new();
        for (id, t) in snaps.iter().filter(|s| s.1 > limit) {
            if days.insert(t.date_naive()) {
                keep.insert(id.clone());
            }
        }
    }
    keep
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use serde::Deserialize;

    #[derive(Serialize, Deserialize)]
    struct M(Vec<String>);
    impl Manifest for M {
        fn blobs(&self) -> Vec<&str> {
            self.0.iter().map(|s| s.as_str()).collect()
        }
    }

    #[test]
    fn identical_content_is_stored_once_and_read_back() {
        let d = tempfile::tempdir().unwrap();
        let s = Store::open(d.path()).unwrap();
        let a = s.put(b"hello").unwrap();
        assert_eq!(a, s.put(b"hello").unwrap());
        assert_eq!(s.get(&a).unwrap(), b"hello");
        assert_eq!(fs::read_dir(d.path().join("tmp")).unwrap().count(), 0);
    }

    #[test]
    fn verify_detects_damaged_and_missing_blocks() {
        let d = tempfile::tempdir().unwrap();
        let s = Store::open(d.path()).unwrap();
        let (a, b) = (s.put(b"one").unwrap(), s.put(b"two").unwrap());
        let id = s.save_snapshot(Utc::now(), &M(vec![a.clone(), b.clone()])).unwrap();
        assert_eq!(s.verify::<M>(&id).unwrap(), 2);
        fs::copy(s.blob_path(&b), s.blob_path(&a)).unwrap();
        assert_eq!(s.verify::<M>(&id).unwrap_err().code, Code::Corrupt);
        assert!(!s.has(&a) && s.has(&b), "only the damaged block is set aside");
        assert_eq!(s.verify::<M>(&id).unwrap_err().code, Code::Corrupt);
    }

    #[test]
    fn prune_keeps_recent_and_daily_points_and_their_blocks() {
        let d = tempfile::tempdir().unwrap();
        let s = Store::open(d.path()).unwrap();
        let at = |day, h| Utc.with_ymd_and_hms(2026, 1, day, h, 0, 0).unwrap();
        let mut blobs = vec![];
        for (day, h) in [(1, 1), (8, 1), (8, 2), (9, 1), (10, 1), (10, 2), (10, 3)] {
            let b = s.put(format!("{day}-{h}").as_bytes()).unwrap();
            s.save_snapshot(at(day, h), &M(vec![b.clone()])).unwrap();
            blobs.push(b);
        }
        s.prune::<M>(2, 5).unwrap();
        let kept: Vec<_> = s.snapshots().unwrap().into_iter().map(|x| x.1).collect();
        assert_eq!(kept, [at(10, 3), at(10, 2), at(9, 1), at(8, 2)]);
        let alive: Vec<bool> = blobs.iter().map(|b| s.has(b)).collect();
        assert_eq!(alive, [false, false, true, true, false, true, true]);
    }
}
