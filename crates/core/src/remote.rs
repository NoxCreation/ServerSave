//! The files of a server over SFTP: look, edit, upload and download.
use crate::{
    error::{AppError, Code, Result},
    ssh::{q, Output, Ssh},
};
use futures_util::{stream, StreamExt};
use russh_sftp::{
    client::{error::Error as SftpError, fs::Metadata, SftpSession},
    protocol::{FileAttributes, StatusCode},
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

const MAX_TEXT: u64 = 2 * 1024 * 1024;
const PIECE: usize = 256 * 1024;

#[derive(Debug, Clone, Copy, Serialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Folder,
    File,
    /// Devices, sockets, and links that lead nowhere.
    Other,
}

#[derive(Debug, Serialize)]
pub struct Entry {
    pub name: String,
    /// What it is after following a link.
    pub kind: Kind,
    pub link: Option<String>,
    pub size: u64,
    pub mtime: u32,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
}

#[derive(Debug, Serialize)]
pub struct Text {
    /// Missing when it is too large or is not text.
    pub text: Option<String>,
    /// Goes back when saving, to notice what others changed.
    pub seal: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Moved {
    pub name: String,
    pub bytes: u64,
    pub total: u64,
}

/// What a transfer needs from its caller.
pub struct Watch<'a> {
    pub progress: &'a (dyn Fn(Moved) + Send + Sync),
    pub stop: CancellationToken,
}

fn failed(path: &str) -> impl Fn(SftpError) -> AppError + '_ {
    move |e| match e {
        SftpError::Status(s) => {
            let (code, why) = match s.status_code {
                StatusCode::NoSuchFile => (Code::NotFound, "it does not exist".into()),
                StatusCode::PermissionDenied => (Code::Remote, "the user of this server has no permission".into()),
                _ => (Code::Remote, s.error_message.to_string()),
            };
            AppError::new(code, format!("{path}: {why}"))
        }
        e => AppError::new(Code::Network, format!("SFTP: {e}")),
    }
}

/// The path without repeated or final slashes. Relative parts are refused: what is shown is what is touched.
pub(crate) fn checked(path: &str) -> Result<String> {
    let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
    if !path.starts_with('/') || path.contains('\0') || parts.iter().any(|p| matches!(*p, "." | "..")) {
        return Err(AppError::new(Code::Invalid, format!("Invalid path: {path}")));
    }
    Ok(format!("/{}", parts.join("/")))
}

fn inside(folder: &str, name: &str) -> String {
    format!("{}/{name}", folder.trim_end_matches('/'))
}

/// A name that Windows accepts and that cannot leave the folder where it goes.
fn local_name(name: &str) -> String {
    let clean: String =
        name.chars().map(|c| if c.is_control() || "<>:\"/\\|?*".contains(c) { '_' } else { c }).collect();
    let clean = clean.trim_end_matches(['.', ' ']);
    let stem = clean.split('.').next().unwrap_or("").trim_end().to_ascii_uppercase();
    let port = |p: &str| stem.strip_prefix(p).is_some_and(|n| n.chars().count() == 1 && n != "0");
    if clean.is_empty() || matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL") || port("COM") || port("LPT") {
        return format!("_{clean}");
    }
    clean.to_string()
}

/// `name`, or `name (2)` and so on when it is taken. Nothing on this computer is replaced.
fn free_path(folder: &Path, name: &str) -> PathBuf {
    let (stem, end) = match name.rfind('.') {
        Some(i) if i > 0 => name.split_at(i),
        _ => (name, ""),
    };
    let names = std::iter::once(name.to_string()).chain((2..).map(|n| format!("{stem} ({n}){end}")));
    names.map(|n| folder.join(n)).find(|p| p.symlink_metadata().is_err()).expect("endless names")
}

fn kind(m: &Metadata) -> Kind {
    if m.file_type().is_dir() {
        Kind::Folder
    } else if m.file_type().is_file() {
        Kind::File
    } else {
        Kind::Other
    }
}

pub struct Remote {
    sftp: SftpSession,
    ssh: Arc<Ssh>,
}

impl Remote {
    pub async fn open(ssh: Arc<Ssh>) -> Result<Self> {
        let sftp = SftpSession::new(ssh.sftp().await?)
            .await
            .map_err(|e| AppError::new(Code::Remote, format!("The server did not start SFTP ({e})")))?;
        sftp.set_timeout(60);
        Ok(Self { sftp, ssh })
    }

    pub async fn list(&self, path: &str) -> Result<Vec<Entry>> {
        let path = checked(path)?;
        let found = self.sftp.read_dir(path.as_str()).await.map_err(failed(&path))?;
        let all = found.filter(|e| !matches!(e.file_name().as_str(), "." | "..")).map(|e| {
            let (name, m) = (e.file_name().to_string(), e.metadata());
            let full = inside(&path, &name);
            async move {
                let mut entry = Entry {
                    name,
                    kind: kind(&m),
                    link: None,
                    size: m.size.unwrap_or(0),
                    mtime: m.mtime.unwrap_or(0),
                    mode: m.permissions.unwrap_or(0) & 0o7777,
                    uid: m.uid.unwrap_or(0),
                    gid: m.gid.unwrap_or(0),
                };
                if m.file_type().is_symlink() {
                    entry.link =
                        Some(self.sftp.read_link(full.as_str()).await.map(|t| t.to_string()).unwrap_or_default());
                    if let Ok(real) = self.sftp.metadata(full.as_str()).await {
                        (entry.kind, entry.size) = (kind(&real), real.size.unwrap_or(0));
                        // Changing permissions acts on what the link points to.
                        entry.mode = real.permissions.unwrap_or(0) & 0o7777;
                    }
                }
                entry
            }
        });
        let mut all: Vec<Entry> = stream::iter(all).buffer_unordered(32).collect().await;
        all.sort_by_cached_key(|e| (e.kind != Kind::Folder, e.name.to_lowercase()));
        Ok(all)
    }

    pub async fn read(&self, path: &str) -> Result<Text> {
        let path = checked(path)?;
        let m = self.sftp.metadata(path.as_str()).await.map_err(failed(&path))?;
        // Reading a device or a pipe could wait forever.
        if !m.file_type().is_file() {
            return Err(AppError::new(Code::Invalid, format!("{path} is not a file")));
        }
        if m.size.unwrap_or(0) > MAX_TEXT {
            return Ok(Text { text: None, seal: String::new() });
        }
        // Files such as the ones in /proc say that they are empty, so the size is checked again here.
        let mut data = Vec::new();
        let file = self.sftp.open(path.as_str()).await.map_err(failed(&path))?;
        file.take(MAX_TEXT + 1).read_to_end(&mut data).await.map_err(|e| failed(&path)(e.into()))?;
        let seal = seal(&data);
        let text =
            (data.len() as u64 <= MAX_TEXT && !data.contains(&0)).then(|| String::from_utf8(data).ok()).flatten();
        Ok(Text { text, seal })
    }

    /// Saves an edited file. `seen` is the seal it had when it was read, or nothing for a new one.
    pub async fn save(&self, path: &str, text: &str, seen: Option<&str>) -> Result<Text> {
        let path = checked(path)?;
        let note = write(&self.ssh, &path, text, "022", seen.map_or(Expect::Nothing, Expect::Same)).await?;
        Ok(Text { text: Some(note), seal: seal(text.as_bytes()) })
    }

    async fn now(&self, path: &str) -> Result<Option<Metadata>> {
        match self.sftp.metadata(path).await {
            Ok(m) => Ok(Some(m)),
            Err(SftpError::Status(s)) if s.status_code == StatusCode::NoSuchFile => Ok(None),
            Err(e) => Err(failed(path)(e)),
        }
    }

    pub async fn create_folder(&self, path: &str) -> Result<()> {
        let path = checked(path)?;
        if self.now(&path).await?.is_some() {
            return Err(AppError::new(Code::Invalid, format!("{path} already exists")));
        }
        self.sftp.create_dir(path.as_str()).await.map_err(failed(&path))
    }

    pub async fn rename(&self, from: &str, to: &str) -> Result<()> {
        let (from, to) = (checked(from)?, checked(to)?);
        self.not_of_the_system(&from).await?;
        if self.sftp.symlink_metadata(to.as_str()).await.is_ok() {
            return Err(AppError::new(Code::Invalid, format!("{to} already exists")));
        }
        self.sftp.rename(from.as_str(), to.as_str()).await.map_err(failed(&from))
    }

    pub async fn permissions(&self, path: &str, mode: u32) -> Result<()> {
        let path = checked(path)?;
        let m = FileAttributes { permissions: Some(mode & 0o7777), ..FileAttributes::empty() };
        self.sftp.set_metadata(path.as_str(), m).await.map_err(failed(&path))
    }

    /// Deletes a file or a folder with everything inside. A link is deleted, never what it points to.
    pub async fn delete(&self, path: &str) -> Result<()> {
        let path = checked(path)?;
        self.not_of_the_system(&path).await?;
        // `rm -f` says nothing about a missing file, such as one whose name could not be read well.
        let script = format!(r#"p={}; [ -e "$p" ] || [ -L "$p" ] || exit {MISSING}; rm -rf -- "$p""#, q(&path));
        written(&path, self.ssh.exec(&script).await?)?;
        Ok(())
    }

    /// The folders directly inside `/` are not deleted or renamed, not even through a link.
    async fn not_of_the_system(&self, path: &str) -> Result<()> {
        let parent = path.rsplit_once('/').map_or("", |(p, _)| p);
        let top = parent.is_empty() || self.sftp.canonicalize(parent).await.map_err(failed(parent))? == "/";
        if top {
            return Err(AppError::new(
                Code::Invalid,
                format!("{path} belongs to the system and is not changed from here"),
            ));
        }
        Ok(())
    }

    /// Copies files and folders of the server into a folder of this computer. Returns the copies.
    pub async fn download(&self, paths: &[String], into: &Path, w: &Watch<'_>) -> Result<Vec<PathBuf>> {
        let mut made = Vec::new();
        let r = self.fetch(paths, into, w, &mut made).await;
        if r.is_err() {
            // Half a copy would look like a good one. All of these names were free before.
            for p in &made {
                let _ = if p.is_dir() { std::fs::remove_dir_all(p) } else { std::fs::remove_file(p) };
            }
        }
        r.map(|_| made)
    }

    async fn fetch(&self, paths: &[String], into: &Path, w: &Watch<'_>, made: &mut Vec<PathBuf>) -> Result<()> {
        let (mut plan, mut total) = (Vec::new(), 0);
        for path in paths {
            let path = checked(path)?;
            let m = self.sftp.metadata(path.as_str()).await.map_err(failed(&path))?;
            let target = free_path(into, &local_name(path.rsplit('/').next().unwrap_or("")));
            match kind(&m) {
                Kind::File => {
                    std::fs::File::create_new(&target)?;
                    made.push(target.clone());
                    total += m.size.unwrap_or(0);
                    plan.push((path, target));
                }
                Kind::Folder => {
                    std::fs::create_dir(&target)?;
                    made.push(target.clone());
                    let mut pending = vec![(path, target)];
                    while let Some((from, to)) = pending.pop() {
                        w.go_on()?;
                        for e in self.list(&from).await? {
                            let next = (inside(&from, &e.name), free_path(&to, &local_name(&e.name)));
                            match e.kind {
                                // Folders behind a link could come back to themselves.
                                Kind::Folder if e.link.is_none() => {
                                    // Taken now, so another name that Windows sees as equal gets its own.
                                    std::fs::create_dir(&next.1)?;
                                    pending.push(next);
                                }
                                Kind::File => {
                                    std::fs::File::create_new(&next.1)?;
                                    total += e.size;
                                    plan.push(next);
                                }
                                _ => {}
                            }
                        }
                    }
                }
                Kind::Other => return Err(AppError::new(Code::Invalid, format!("{path} is not a file or a folder"))),
            }
        }
        let mut meter = Meter::new(w, total);
        for (from, to) in plan {
            let file = self.sftp.open(from.as_str()).await.map_err(failed(&from))?;
            let mut local = tokio::fs::File::create(&to).await?;
            copy(file, &mut local, &from, &mut meter).await?;
        }
        Ok(())
    }

    /// Copies files and folders of this computer into a folder of the server. Returns how many links
    /// were left out, because they could lead anywhere.
    pub async fn upload(&self, paths: &[PathBuf], into: &str, replace: bool, w: &Watch<'_>) -> Result<usize> {
        let into = checked(into)?;
        let (mut folders, mut files, mut total) = (Vec::new(), Vec::new(), 0);
        let mut left_out = 0;
        let mut pending: Vec<(PathBuf, String)> = Vec::new();
        for p in paths {
            let name = p.file_name().ok_or_else(|| AppError::new(Code::Invalid, format!("{}", p.display())))?;
            pending.push((p.clone(), inside(&into, &name.to_string_lossy())));
        }
        while let Some((from, to)) = pending.pop() {
            let m = std::fs::symlink_metadata(&from)?;
            if m.is_dir() {
                for e in std::fs::read_dir(&from)? {
                    let e = e?;
                    pending.push((e.path(), inside(&to, &e.file_name().to_string_lossy())));
                }
                folders.push(to);
            } else if m.file_type().is_file() {
                total += m.len();
                files.push((from, to));
            } else {
                left_out += 1;
            }
        }
        // Everything is checked before anything is written.
        let mut known = Vec::new();
        for (from, to) in files {
            w.go_on()?;
            let old = self.now(&to).await?;
            if old.as_ref().is_some_and(|m| !m.file_type().is_file()) {
                return Err(AppError::new(Code::Invalid, format!("{to} exists and is not a file")));
            }
            if old.is_some() && !replace {
                return Err(AppError::new(Code::Invalid, format!("{to} already exists")));
            }
            known.push((from, to, old.is_some()));
        }
        for f in folders {
            match self.now(&f).await? {
                Some(m) if m.file_type().is_dir() => {}
                Some(_) => return Err(AppError::new(Code::Invalid, format!("{f} exists and is not a folder"))),
                None => self.sftp.create_dir(f.as_str()).await.map_err(failed(&f))?,
            }
        }
        let mut meter = Meter::new(w, total);
        for (from, to, exists) in known {
            // A name of its own, because adding to a long one could exceed the limit.
            let folder = to.rsplit_once('/').map_or("", |(f, _)| f);
            let part = inside(folder, &format!(".serversave-{}", uuid::Uuid::new_v4().simple()));
            let r = self.upload_one(&from, &to, &part, exists, &mut meter).await;
            if r.is_err() {
                let _ = self.sftp.remove_file(part.as_str()).await;
            }
            r?;
        }
        Ok(left_out)
    }

    /// The real file is only touched once everything arrived.
    async fn upload_one(&self, from: &Path, to: &str, part: &str, exists: bool, meter: &mut Meter<'_>) -> Result<()> {
        let local = tokio::fs::File::open(from).await?;
        let mut file = self.sftp.create(part).await.map_err(failed(to))?;
        if exists {
            // The one it replaces may be private.
            self.permissions(part, 0o600).await?;
        }
        copy(local, &mut file, to, meter).await?;
        file.close().await.map_err(|e| failed(to)(e.into()))?;
        if exists {
            // Written in place, so it keeps its owner and permissions. A full disk brings the old one back.
            let script = format!(
                r#"trap '' HUP PIPE; umask 077; p={}; t={}; o="$p.old"
cp -p "$t" "$o" || {{ rm -f "$o"; exit 1; }}
if cat "$p" > "$t"; then rm -f "$o" "$p"; exit 0; fi
if cat "$o" > "$t"; then rm -f "$o"; else echo "The previous version is in $o" >&2; fi; exit 1"#,
                q(part),
                q(to)
            );
            self.ssh.exec(&script).await?.ok()?;
            return Ok(());
        }
        self.sftp.rename(part, to).await.map_err(failed(to))
    }
}

/// What must be on the server for a file to be written.
#[derive(Debug, Clone, Copy)]
pub enum Expect<'a> {
    Anything,
    Nothing,
    /// The file with this `seal`.
    Same(&'a str),
}

/// Identifies a content, so that a change made by somebody else is never overwritten.
pub fn seal(content: &[u8]) -> String {
    Sha256::digest(content).iter().map(|b| format!("{b:02x}")).collect()
}

/// `keep FILE` leaves a copy in a private folder and its path in `$kept`. Each copy gets its own name,
/// even within one second. `private` leaves that folder in `$b`. Old versions stay out of folders such as sites-enabled, where they would load.
pub(crate) const KEEP: &str = r#"private() {
  b=/var/backups/serversave; if ! { mkdir -p "$b" && [ -w "$b" ]; } 2>/dev/null; then b="$HOME/.serversave-backups"; mkdir -p "$b" || return 1; fi
  chmod 700 "$b"
}
keep() {
  private || return 1; s=$(date +%Y%m%d-%H%M%S); e=$(printf %s "$1" | tr / _); kept="$b/$s$e"; i=1
  until (set -C; : > "$kept") 2>/dev/null; do i=$((i+1)); [ $i -lt 1000 ] || { echo "No copy could be made in $b" >&2; return 1; }; kept="$b/$s-$i$e"; done
  cp -p "$1" "$kept"
}
seal() { sha256sum < "$1" | cut -c1-64; }
"#;
pub(crate) const CHANGED: u32 = 75;
pub(crate) const MISSING: u32 = 76;
pub(crate) const EXISTS: u32 = 77;

/// Turns the exit codes of the scripts that write into errors.
pub(crate) fn written(path: &str, out: Output) -> Result<Output> {
    match out.code {
        CHANGED => Err(AppError::new(Code::Busy, format!("{path} changed on the server after you opened it"))),
        MISSING => Err(AppError::new(Code::NotFound, format!("{path} is no longer on the server"))),
        EXISTS => Err(AppError::new(Code::Invalid, format!("{path} already exists"))),
        _ => out.ok(),
    }
}

/// The shell lines that end a script when `$p` is not what was expected.
pub(crate) fn check(expect: Expect<'_>) -> String {
    match expect {
        Expect::Anything => String::new(),
        Expect::Nothing => format!(r#"if [ -e "$p" ] || [ -L "$p" ]; then exit {EXISTS}; fi"#),
        Expect::Same(s) => {
            format!(r#"[ -e "$p" ] || exit {MISSING}; [ "$(seal "$p")" = {} ] || exit {CHANGED}"#, q(s))
        }
    }
}

/// Writes a file, leaving the previous version in a private folder. Says where it is.
pub async fn write(ssh: &Ssh, path: &str, content: impl AsRef<[u8]>, mask: &str, expect: Expect<'_>) -> Result<String> {
    let content = content.as_ref();
    // The content is complete before the real file is touched, and writing in place keeps its owner
    // and permissions. If that fails, for example without space, the previous version comes back.
    let script = format!(
        r#"set -e; trap '' HUP PIPE; {KEEP}p={path}; umask {mask}
if [ -d "$p" ]; then echo "$p is a folder" >&2; exit 1; fi
t=$(mktemp); trap 'rm -f "$t"' EXIT; cat > "$t"
[ "$(wc -c < "$t")" -eq {size} ] || {{ echo "The content did not arrive complete" >&2; exit 1; }}
{check}
kept=; if [ -e "$p" ]; then keep "$p"; else mkdir -p "$(dirname "$p")"; fi
if ! cat "$t" > "$p"; then
  if [ -z "$kept" ]; then rm -f "$p"; elif ! cat "$kept" > "$p"; then echo "The previous version is in $kept" >&2; fi
  exit 1
fi
if [ -n "$kept" ]; then echo "Previous version: $kept"; fi
echo "Written: $p""#,
        path = q(path),
        size = content.len(),
        check = check(expect),
    );
    let out = ssh.exec_input(&script, content.to_vec()).await?;
    Ok(written(path, out)?.text().trim().to_string())
}

impl Watch<'_> {
    fn go_on(&self) -> Result<()> {
        if self.stop.is_cancelled() {
            return Err(AppError::new(Code::Busy, "Cancelled"));
        }
        Ok(())
    }
}

struct Meter<'a> {
    watch: &'a Watch<'a>,
    bytes: u64,
    total: u64,
    last: Option<Instant>,
}

impl<'a> Meter<'a> {
    fn new(watch: &'a Watch<'a>, total: u64) -> Self {
        Self { watch, bytes: 0, total, last: None }
    }
    fn add(&mut self, name: &str, n: usize) {
        self.bytes += n as u64;
        if self.last.is_none_or(|t| t.elapsed() > Duration::from_millis(150)) {
            self.last = Some(Instant::now());
            (self.watch.progress)(Moved { name: name.into(), bytes: self.bytes, total: self.total });
        }
    }
}

async fn copy(
    mut from: impl AsyncRead + Unpin,
    to: &mut (impl AsyncWrite + Unpin),
    name: &str,
    meter: &mut Meter<'_>,
) -> Result<()> {
    let stop = meter.watch.stop.clone();
    let mut piece = vec![0; PIECE];
    loop {
        meter.watch.go_on()?;
        let step = async {
            let n = from.read(&mut piece).await?;
            to.write_all(&piece[..n]).await?;
            std::io::Result::Ok(n)
        };
        let n = tokio::select! {
            n = step => n.map_err(|e| AppError::new(Code::Remote, format!("{name}: {e}")))?,
            _ = stop.cancelled() => continue,
        };
        if n == 0 {
            break;
        }
        meter.add(name, n);
    }
    to.flush().await.map_err(|e| AppError::new(Code::Remote, format!("{name}: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_plain_absolute_paths_are_used() {
        assert_eq!(checked("//etc///nginx/").unwrap(), "/etc/nginx");
        assert_eq!(checked("/").unwrap(), "/");
        for bad in ["", "etc", "/a/../b", "/a/./b", "/a\0b"] {
            assert!(checked(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn names_from_the_server_are_safe_on_windows() {
        for (name, safe) in [
            ("a.conf", "a.conf"),
            ("..\\..\\x", ".._.._x"),
            ("..", "_"),
            ("a:b?", "a_b_"),
            ("nul.txt", "_nul.txt"),
            ("COM1", "_COM1"),
            ("common", "common"),
            ("end. ", "end"),
            (".env", ".env"),
        ] {
            assert_eq!(local_name(name), safe);
        }
        let dir = tempfile::tempdir().unwrap();
        for expected in ["a.tar", "a (2).tar", "a (3).tar"] {
            let p = free_path(dir.path(), "a.tar");
            assert_eq!(p, dir.path().join(expected));
            std::fs::write(p, "").unwrap();
        }
        assert_eq!(free_path(dir.path(), ".env"), dir.path().join(".env"));
    }
}
