//! Incremental PostgreSQL backup that only needs a user able to read the data.
//!
//! Each table is split into ranges of `CHUNK_BLOCKS` heap blocks. The server returns one hash per
//! range, and only ranges whose hash is not already stored are downloaded. Everything runs in a
//! single `REPEATABLE READ` transaction, so each restore point is consistent across tables.
use crate::{
    config::{read_json, write_json, Database, TlsMode},
    docker,
    error::{AppError, Code, Result},
    files::{OnProgress, Progress, RunResult},
    ssh::{pipe, q, Ssh},
    store::{Manifest, Store},
};
use bytes::Bytes;
use chrono::{DateTime, Duration, Utc};
use futures_util::{SinkExt, StreamExt};
use rustls::{
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{ring, verify_tls12_signature, verify_tls13_signature, CryptoProvider},
    pki_types::{CertificateDer, ServerName, UnixTime},
    ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    io::{BufRead, BufReader, Read, Write},
    path::{Path, PathBuf},
    process::Stdio,
    sync::Arc,
};
use tokio::sync::mpsc;
use tokio_postgres::{config::SslMode, tls::MakeTlsConnect, Client, NoTls};
use tokio_postgres_rustls::MakeRustlsConnect;

const CHUNK_BLOCKS: i64 = 128;
/// Unchanged tables are skipped using server statistics; this often, everything is read again.
const FULL_CHECK_HOURS: i64 = 24;
/// The same while other transactions run on the server and the counters show no change.
const DOUBT_HOURS: i64 = 1;

/// Fixed output formats: the same row must always produce the same text.
const SESSION: &str = "SET client_encoding='UTF8'; SET DateStyle='ISO, YMD'; SET IntervalStyle='postgres'; \
SET TimeZone='UTC'; SET extra_float_digits=3; SET bytea_output='hex'; SET search_path=''; \
SET statement_timeout=0; SET idle_in_transaction_session_timeout=0; SET lock_timeout='15s'; \
SET row_security=off; SET synchronize_seqscans=off; SET max_parallel_workers_per_gather=0;";

pub(crate) const USER_SCHEMA: &str =
    "n.nspname NOT IN ('pg_catalog','information_schema') AND n.nspname !~ '^pg_(toast|temp)'";
const NOT_EXTENSION: &str =
    "NOT EXISTS (SELECT 1 FROM pg_catalog.pg_depend d WHERE d.classid='pg_catalog.pg_class'::regclass AND d.objid=c.oid AND d.deptype='e')";

pub fn secret_key(database_id: &str) -> String {
    format!("db:{database_id}")
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Chunk {
    /// Position: heap block number divided by `CHUNK_BLOCKS`.
    pub i: i64,
    pub rows: i64,
    pub hash: String,
    pub blob: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Table {
    /// Quoted and schema-qualified.
    pub ident: String,
    pub columns: Vec<String>,
    pub chunks: Vec<Chunk>,
}

impl Table {
    pub fn rows(&self) -> i64 {
        self.chunks.iter().map(|c| c.rows).sum()
    }
    /// Identifies stored rows that can be reused: same table, same columns, same content.
    fn key(&self, rows: i64, hash: &str) -> String {
        let shape = blake3::hash(format!("{}\0{}", self.ident, self.columns.join("\0")).as_bytes());
        format!("{}:{rows}:{hash}", &shape.to_hex()[..24])
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Schema {
    /// Tables, types and functions; loaded before the data.
    pub pre: String,
    /// Indexes, constraints and triggers; loaded after the data.
    pub post: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Sequence {
    pub ident: String,
    pub value: i64,
    pub called: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PgManifest {
    pub database: String,
    pub server_version: i32,
    pub schema: Option<Schema>,
    pub tables: Vec<Table>,
    pub sequences: Vec<Sequence>,
    pub matviews: Vec<String>,
    pub warnings: Vec<String>,
}

impl Manifest for PgManifest {
    fn blobs(&self) -> Vec<&str> {
        let schema = self.schema.iter().flat_map(|s| [s.pre.as_str(), s.post.as_str()]);
        schema.chain(self.tables.iter().flat_map(|t| t.chunks.iter().map(|c| c.blob.as_str()))).collect()
    }
}

impl PgManifest {
    fn same_content(&self, o: &Self) -> bool {
        self.schema == o.schema
            && self.tables == o.tables
            && self.sequences == o.sequences
            && self.matviews == o.matviews
    }
}

/// Knowledge about the last run that is not part of the backup itself.
#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct SyncState {
    snapshot: String,
    full_check: Option<DateTime<Utc>>,
    /// Definitions when the structure was last exported. Empty when that failed.
    catalog: String,
    /// Definitions when the rows were last compared.
    definitions: String,
    transactions: String,
    signatures: HashMap<String, String>,
}

// ---------------------------------------------------------------- connection

#[derive(Debug)]
struct AnyCertificate(Arc<CryptoProvider>);

impl ServerCertVerifier for AnyCertificate {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

fn tls(mode: TlsMode) -> Result<MakeRustlsConnect> {
    #[allow(deprecated)] // ring builds without NASM or CMake, unlike aws-lc-rs
    let provider = Arc::new(ring::default_provider());
    let b = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| AppError::new(Code::Database, e.to_string()))?;
    let cfg = if mode == TlsMode::VerifyFull {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        b.with_root_certificates(roots).with_no_client_auth()
    } else {
        b.dangerous().with_custom_certificate_verifier(Arc::new(AnyCertificate(provider))).with_no_client_auth()
    };
    Ok(MakeRustlsConnect::new(cfg))
}

/// Where the database listens, as seen from this computer or from the server.
pub struct Target<'a> {
    pub db: &'a Database,
    pub password: String,
    pub ssh: Option<Arc<Ssh>>,
    host: String,
}

impl<'a> Target<'a> {
    pub async fn new(db: &'a Database, password: String, ssh: Option<Arc<Ssh>>) -> Result<Self> {
        let host = match (&ssh, &db.container) {
            // Resolved every time: the address changes when a container is recreated.
            (Some(s), Some(c)) => docker::container_ip(s, c).await?,
            _ => db.host.clone(),
        };
        Ok(Self { db, password, ssh, host })
    }

    pub async fn connect(&self) -> Result<Client> {
        let mut cfg = tokio_postgres::Config::new();
        cfg.host(&self.host)
            .port(self.db.port)
            .user(&self.db.user)
            .password(&self.password)
            .dbname(&self.db.dbname)
            .application_name("ServerSave")
            .connect_timeout(std::time::Duration::from_secs(15))
            .keepalives_idle(std::time::Duration::from_secs(30))
            .ssl_mode(match self.db.tls {
                TlsMode::Disable => SslMode::Disable,
                TlsMode::Prefer => SslMode::Prefer,
                TlsMode::Require | TlsMode::VerifyFull => SslMode::Require,
            });
        let encrypted = matches!(self.db.tls, TlsMode::Require | TlsMode::VerifyFull);
        let client = match &self.ssh {
            // The SSH tunnel already encrypts the traffic.
            Some(ssh) if !encrypted => {
                cfg.ssl_mode(SslMode::Disable);
                let (c, link) = cfg.connect_raw(ssh.tunnel(&self.host, self.db.port).await?, NoTls).await?;
                tokio::spawn(link);
                c
            }
            Some(ssh) => {
                let stream = ssh.tunnel(&self.host, self.db.port).await?;
                let mut make = tls(self.db.tls)?;
                let connector =
                    MakeTlsConnect::<russh::ChannelStream<russh::client::Msg>>::make_tls_connect(&mut make, &self.host)
                        .map_err(|e| AppError::new(Code::Database, format!("TLS: {e}")))?;
                let (c, link) = cfg.connect_raw(stream, connector).await?;
                tokio::spawn(link);
                c
            }
            None => {
                let (c, link) = cfg.connect(tls(self.db.tls)?).await?;
                tokio::spawn(link);
                c
            }
        };
        client.batch_execute(SESSION).await?;
        Ok(client)
    }
}

pub async fn list_databases(c: &Client) -> Result<Vec<String>> {
    let sql = "SELECT datname::text FROM pg_catalog.pg_database WHERE datallowconn AND NOT datistemplate \
               AND pg_catalog.has_database_privilege(datname, 'CONNECT') ORDER BY 1";
    Ok(c.query(sql, &[]).await?.iter().map(|r| r.get(0)).collect())
}

pub(crate) async fn server_version(c: &Client) -> Result<i32> {
    let v: String = c.query_one("SELECT pg_catalog.current_setting('server_version_num')", &[]).await?.get(0);
    v.parse().map_err(|_| AppError::new(Code::Database, "Unknown server version"))
}

// ---------------------------------------------------------------- catalog

struct Listed {
    oid: i64,
    table: Table,
}

async fn list_tables(c: &Client, version: i32) -> Result<Vec<Listed>> {
    let generated = if version >= 120_000 { "AND a.attgenerated=''" } else { "" };
    let sql = format!(
        "SELECT c.oid::bigint, pg_catalog.format('%I.%I', n.nspname, c.relname), \
         ARRAY(SELECT pg_catalog.quote_ident(a.attname) FROM pg_catalog.pg_attribute a WHERE a.attrelid=c.oid \
               AND a.attnum>0 AND NOT a.attisdropped {generated} ORDER BY a.attnum)::text[] \
         FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace \
         WHERE c.relkind='r' AND c.relpersistence<>'t' AND {USER_SCHEMA} AND {NOT_EXTENSION} ORDER BY 2"
    );
    let rows = c.query(&sql, &[]).await?;
    Ok(rows
        .iter()
        .map(|r| Listed { oid: r.get(0), table: Table { ident: r.get(1), columns: r.get(2), chunks: vec![] } })
        .collect())
}

/// Write counters per table. They can arrive late, so they only tell whether something changed, never
/// which tables are safe to skip. Empty when the server cannot provide them.
async fn signatures(c: &Client) -> Result<HashMap<i64, String>> {
    let usable: bool = c
        .query_one("SELECT pg_catalog.current_setting('track_counts')='on' AND NOT pg_catalog.pg_is_in_recovery()", &[])
        .await?
        .get(0);
    if !usable {
        return Ok(HashMap::new());
    }
    let sql = "SELECT s.relid::bigint, pg_catalog.concat_ws('/', pg_catalog.pg_relation_filenode(s.relid), s.n_tup_ins, s.n_tup_upd, \
               s.n_tup_del, pg_catalog.pg_postmaster_start_time(), (SELECT stats_reset FROM pg_catalog.pg_stat_database \
               WHERE datname=pg_catalog.current_database())) FROM pg_catalog.pg_stat_user_tables s";
    Ok(c.query(sql, &[]).await?.iter().map(|r| (r.get(0), r.get(1))).collect())
}

/// Changes whenever a definition changes, so the schema is only exported when needed.
async fn catalog_fingerprint(c: &Client) -> Result<String> {
    let parts: Vec<String> = [
        "pg_class", "pg_attribute", "pg_attrdef", "pg_constraint", "pg_index", "pg_proc", "pg_type", "pg_trigger",
        "pg_policy", "pg_namespace", "pg_extension", "pg_enum", "pg_rewrite", "pg_description", "pg_operator",
        "pg_cast", "pg_event_trigger", "pg_collation", "pg_ts_config", "pg_ts_dict", "pg_sequence", "pg_publication",
        "pg_statistic_ext", "pg_aggregate", "pg_inherits", "pg_range", "pg_foreign_server", "pg_foreign_table",
    ]
    .iter()
    .map(|t| format!("(SELECT pg_catalog.concat(count(*), '.', sum(pg_catalog.hashtext(pg_catalog.concat(x.xmin, x.ctid)))) FROM pg_catalog.{t} x)"))
    .collect();
    Ok(c.query_one(&format!("SELECT pg_catalog.concat_ws('/', {})", parts.join(", ")), &[]).await?.get(0))
}

/// Transactions visible right now. While it stays the same nobody has written anything.
async fn visible_transactions(c: &Client) -> Result<String> {
    Ok(c.query_one("SELECT pg_catalog.txid_current_snapshot()::text", &[]).await?.get(0))
}

async fn sequences(c: &Client) -> Result<Vec<Sequence>> {
    let sql = format!(
        "SELECT pg_catalog.format('%I.%I', n.nspname, c.relname) FROM pg_catalog.pg_class c \
         JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace \
         WHERE c.relkind='S' AND c.relpersistence<>'t' AND {USER_SCHEMA} AND {NOT_EXTENSION} ORDER BY 1"
    );
    let idents: Vec<String> = c.query(&sql, &[]).await?.iter().map(|r| r.get(0)).collect();
    let mut out = Vec::new();
    for group in idents.chunks(100) {
        let union: Vec<String> =
            group.iter().enumerate().map(|(i, s)| format!("SELECT {i}, last_value, is_called FROM {s}")).collect();
        for r in c.query(&format!("{} ORDER BY 1", union.join(" UNION ALL ")), &[]).await? {
            let i: i32 = r.get(0);
            out.push(Sequence { ident: group[i as usize].clone(), value: r.get(1), called: r.get(2) });
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------- data

/// One hash per range. The sum does not depend on row order, so no sort is needed.
async fn hash_table(c: &Client, ident: &str) -> Result<Vec<(i64, i64, String)>> {
    let sql = format!(
        "SELECT k, count(*)::bigint, pg_catalog.concat(sum(('x'||pg_catalog.left(h,16))::bit(64)::bigint), '.', \
         sum(('x'||pg_catalog.right(h,16))::bit(64)::bigint)) FROM (SELECT \
         ((_ss_row.ctid::text::point)[0])::bigint / {CHUNK_BLOCKS} AS k, pg_catalog.md5(_ss_row::text) AS h \
         FROM ONLY {ident} _ss_row OFFSET 0) s GROUP BY k ORDER BY k"
    );
    Ok(c.query(&sql, &[]).await?.iter().map(|r| (r.get(0), r.get(1), r.get(2))).collect())
}

/// Splits the output of `COPY (SELECT range, columns...)` into one blob per range.
fn split_chunks(store: &Store, input: impl Read, mut done: impl FnMut(i64, i64, String) -> Result<()>) -> Result<()> {
    let bad = || AppError::new(Code::Corrupt, "Unexpected data received from PostgreSQL");
    let mut input = BufReader::with_capacity(256 * 1024, input);
    let mut line = Vec::new();
    let mut cur: Option<(i64, i64, crate::store::BlobWriter)> = None;
    loop {
        line.clear();
        // Text COPY escapes line breaks inside values, so a line is always a row.
        if input.read_until(b'\n', &mut line)? == 0 {
            break;
        }
        let tab = line.iter().position(|b| *b == b'\t').ok_or_else(bad)?;
        let k: i64 = std::str::from_utf8(&line[..tab]).ok().and_then(|s| s.parse().ok()).ok_or_else(bad)?;
        match &cur {
            Some((c, ..)) if *c == k => {}
            Some((c, ..)) if *c > k => return Err(bad()),
            _ => {
                if let Some((i, rows, w)) = cur.take() {
                    done(i, rows, w.finish()?)?;
                }
                cur = Some((k, 0, store.writer()?));
            }
        }
        let (_, rows, w) = cur.as_mut().unwrap();
        w.write_all(&line[tab + 1..])?;
        *rows += 1;
    }
    if let Some((i, rows, w)) = cur {
        done(i, rows, w.finish()?)?;
    }
    Ok(())
}

/// `WHERE` clauses that cover the changed ranges. `None` reads the whole table.
fn plan(all: &[i64], missing: &HashSet<i64>, version: i32) -> Vec<Option<String>> {
    if missing.len() == all.len() {
        return vec![None];
    }
    if version < 140_000 {
        // Without TID range scans each range names its rows; past a point one full read is cheaper.
        if missing.len() * 3 > all.len() {
            return vec![None];
        }
        return all
            .iter()
            .filter(|i| missing.contains(i))
            .map(|i| {
                let (a, b) = (i * CHUNK_BLOCKS, (i + 1) * CHUNK_BLOCKS - 1);
                Some(format!(
                    "WHERE _ss_row.ctid = ANY(ARRAY(SELECT pg_catalog.format('(%s,%s)', b, i)::tid \
                     FROM pg_catalog.generate_series({a}, {b}) b, pg_catalog.generate_series(1, 291) i))"
                ))
            })
            .collect();
    }
    let mut runs: Vec<(i64, i64)> = Vec::new();
    let mut open = false;
    for i in all {
        if !missing.contains(i) {
            open = false;
        } else if open {
            runs.last_mut().unwrap().1 = *i;
        } else {
            runs.push((*i, *i));
            open = true;
        }
    }
    runs.iter()
        .map(|(a, b)| {
            Some(format!(
                "WHERE _ss_row.ctid >= '({},0)'::tid AND _ss_row.ctid < '({},0)'::tid",
                a * CHUNK_BLOCKS,
                (b + 1) * CHUNK_BLOCKS
            ))
        })
        .collect()
}

/// Remembers downloaded ranges until the restore point is saved, so an interrupted first copy
/// continues where it stopped.
struct Checkpoint(PathBuf);

impl Checkpoint {
    fn load(&self) -> HashMap<String, String> {
        let text = std::fs::read_to_string(&self.0).unwrap_or_default();
        // The last line may be cut; anything unreadable is simply downloaded again.
        text.lines().filter_map(|l| l.split_once(' ')).map(|(k, b)| (k.into(), b.into())).collect()
    }
    fn add(&self, key: &str, blob: &str) -> Result<()> {
        let mut f = std::fs::OpenOptions::new().create(true).append(true).open(&self.0)?;
        Ok(f.write_all(format!("{key} {blob}\n").as_bytes())?)
    }
    fn clear(&self) -> Result<()> {
        match std::fs::remove_file(&self.0) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        }
    }
}

struct Counter {
    on: OnProgress,
    done: u64,
    total: u64,
    bytes: u64,
}

#[allow(clippy::too_many_arguments)]
async fn download(
    c: &Client,
    store: &Store,
    table: &Table,
    hashes: &[(i64, i64, String)],
    missing: &HashSet<i64>,
    version: i32,
    checkpoint: &Path,
    counter: &mut Counter,
) -> Result<HashMap<i64, String>> {
    let all: Vec<i64> = hashes.iter().map(|h| h.0).collect();
    let expected: Arc<HashMap<i64, (i64, String)>> =
        Arc::new(hashes.iter().map(|(i, n, h)| (*i, (*n, table.key(*n, h)))).collect());
    let mut got = HashMap::new();
    for filter in plan(&all, missing, version) {
        let sql = format!(
            "COPY (SELECT ((_ss_row.ctid::text::point)[0])::bigint / {CHUNK_BLOCKS}, {} FROM ONLY {} _ss_row {}) TO STDOUT",
            table.columns.iter().map(|c| format!("_ss_row.{c}")).collect::<Vec<_>>().join(", "),
            table.ident, filter.unwrap_or_default()
        );
        let mut rows = Box::pin(c.copy_out(&sql).await?);
        let (tx, reader) = pipe();
        let (note, mut notes) = mpsc::unbounded_channel::<(i64, String)>();
        let (store, expected, checkpoint) = (store.clone(), expected.clone(), Checkpoint(checkpoint.into()));
        let split = tokio::task::spawn_blocking(move || {
            split_chunks(&store, reader, |i, n, blob| {
                let (want, key) =
                    expected.get(&i).ok_or_else(|| AppError::new(Code::Corrupt, "Unexpected table range"))?;
                if n != *want {
                    return Err(AppError::new(Code::Corrupt, format!("Expected {want} rows and received {n}")));
                }
                checkpoint.add(key, &blob)?;
                let _ = note.send((i, blob));
                Ok(())
            })
        });
        let mut failure = None;
        let mut batch = Vec::with_capacity(64 * 1024);
        while let Some(row) = rows.next().await {
            match row {
                Ok(b) => {
                    counter.bytes += b.len() as u64;
                    batch.extend_from_slice(&b);
                }
                Err(e) => {
                    failure = Some(AppError::from(e));
                    break;
                }
            }
            if batch.len() >= 64 * 1024 {
                let full = std::mem::replace(&mut batch, Vec::with_capacity(64 * 1024));
                if tx.send(full.into()).await.is_err() {
                    break;
                }
                while let Ok((i, blob)) = notes.try_recv() {
                    counter.done += u64::from(missing.contains(&i));
                    got.insert(i, blob);
                }
                (counter.on)(Progress {
                    phase: "downloading",
                    item: table.ident.clone(),
                    done: counter.done,
                    total: counter.total,
                    bytes: counter.bytes,
                });
            }
        }
        if failure.is_none() {
            if !batch.is_empty() {
                let _ = tx.send(batch.into()).await;
            }
            let _ = tx.send(Bytes::new()).await;
        }
        drop(tx);
        let split = split.await?;
        if let Some(e) = failure {
            return Err(e);
        }
        split?;
        while let Ok((i, blob)) = notes.try_recv() {
            counter.done += u64::from(missing.contains(&i));
            got.insert(i, blob);
        }
    }
    Ok(got)
}

pub struct Options {
    pub pg_dump: String,
}

pub async fn backup(target: &Target<'_>, store: &Store, opt: &Options, on: &OnProgress) -> Result<RunResult> {
    let c = target.connect().await?;
    let version = server_version(&c).await?;
    let previous: Option<(String, PgManifest)> = store.latest()?;
    let state_path = store.root().join("sync-state.json");
    // Only an optimisation: without it everything is read again.
    let state: SyncState = read_json(&state_path).unwrap_or_default().unwrap_or_default();
    let state = match &previous {
        Some((id, _)) if *id == state.snapshot => state,
        _ => SyncState::default(),
    };
    let now = Utc::now();
    let checkpoint = Checkpoint(store.root().join("partial.txt"));

    on(Progress { phase: "comparing", ..Default::default() });
    // Read before the snapshot: a later write then shows up as a difference in the next run.
    let sigs = signatures(&c).await?;
    let to_lock = list_tables(&c, version).await?;
    c.batch_execute("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY").await?;
    // Like pg_dump: stops TRUNCATE and DROP, and never blocks normal reads and writes.
    for group in to_lock.chunks(200) {
        let names: Vec<&str> = group.iter().map(|t| t.table.ident.as_str()).collect();
        c.batch_execute(&format!("LOCK TABLE ONLY {} IN ACCESS SHARE MODE", names.join(", ONLY "))).await?;
    }
    let mut listed = list_tables(&c, version).await?;
    let catalog = catalog_fingerprint(&c).await?;
    let transactions = visible_transactions(&c).await?;
    let still = transactions == state.transactions;
    let full = state
        .full_check
        .is_none_or(|t| t > now || now - t > Duration::hours(if still { FULL_CHECK_HOURS } else { DOUBT_HOURS }));
    let mut warnings = Vec::new();

    let mut known: HashMap<String, String> = checkpoint.load();
    let mut old_tables: HashMap<&str, &Table> = HashMap::new();
    if let Some((_, m)) = &previous {
        for t in &m.tables {
            old_tables.insert(&t.ident, t);
            known.extend(t.chunks.iter().map(|c| (t.key(c.rows, &c.hash), c.blob.clone())));
        }
    }
    known.retain(|_, b| store.has(b));

    let unchanged = |l: &Listed| {
        old_tables.get(l.table.ident.as_str()).is_some_and(|o| {
            o.columns == l.table.columns && o.chunks.iter().all(|c| known.contains_key(&o.key(c.rows, &c.hash)))
        }) && (still
            || matches!((sigs.get(&l.oid), state.signatures.get(&l.table.ident)), (Some(a), Some(b)) if a == b))
    };
    // All or nothing: skipping single tables could join rows of different moments, and a changed
    // definition can alter rows without counting as a write.
    let skip = !full && catalog == state.definitions && listed.iter().all(unchanged);

    // Compare everything first, so the progress total is exact.
    let mut pending = Vec::new();
    let tables = listed.len() as u64;
    for (n, l) in listed.iter_mut().enumerate() {
        on(Progress { phase: "comparing", item: l.table.ident.clone(), done: n as u64, total: tables, bytes: 0 });
        if skip {
            l.table.chunks = old_tables[l.table.ident.as_str()].chunks.clone();
            continue;
        }
        if l.table.columns.is_empty() {
            continue;
        }
        let hashes = hash_table(&c, &l.table.ident).await?;
        let missing: HashSet<i64> =
            hashes.iter().filter(|(_, rows, h)| !known.contains_key(&l.table.key(*rows, h))).map(|h| h.0).collect();
        pending.push((n, hashes, missing));
    }
    let mut counter =
        Counter { on: on.clone(), done: 0, total: pending.iter().map(|p| p.2.len() as u64).sum(), bytes: 0 };
    for (n, hashes, missing) in pending {
        let table = &mut listed[n].table;
        let got = if missing.is_empty() {
            HashMap::new()
        } else {
            download(&c, store, table, &hashes, &missing, version, &checkpoint.0, &mut counter).await?
        };
        table.chunks = hashes
            .into_iter()
            .map(|(i, rows, hash)| {
                let blob = got.get(&i).or_else(|| known.get(&table.key(rows, &hash))).cloned();
                let blob =
                    blob.ok_or_else(|| AppError::new(Code::Corrupt, format!("Rows missing in {}", table.ident)))?;
                Ok(Chunk { i, rows, hash, blob })
            })
            .collect::<Result<_>>()?;
    }

    on(Progress {
        phase: "schema",
        done: counter.done,
        total: counter.total,
        bytes: counter.bytes,
        ..Default::default()
    });
    let sequences = sequences(&c).await?;
    let matviews: Vec<String> = c
        .query(&format!("SELECT pg_catalog.format('%I.%I', n.nspname, c.relname) FROM pg_catalog.pg_class c \
            JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE c.relkind='m' AND {USER_SCHEMA} ORDER BY c.oid"), &[])
        .await?.iter().map(|r| r.get(0)).collect();
    if c.query_one("SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_largeobject_metadata)", &[]).await?.get(0) {
        warnings.push("Large objects (lo) exist in this database and are not included".into());
    }
    let old_schema =
        previous.as_ref().and_then(|(_, m)| m.schema.clone()).filter(|s| store.has(&s.pre) && store.has(&s.post));
    let schema = match old_schema {
        Some(s) if !full && catalog == state.catalog => Some(s),
        old => match dump_schema(target, &c, version, opt).await {
            Ok((pre, post)) => Some(Schema { pre: store.put(&pre)?, post: store.put(&post)? }),
            Err(e) if e.is_network() => return Err(e),
            Err(e) => {
                warnings.push(format!(
                    "The table structure could not be exported, so this copy cannot be restored on its own. {}",
                    e.detail
                ));
                // A structure that no longer matches the data would only fail later, when restoring.
                old.filter(|_| catalog == state.catalog)
            }
        },
    };
    c.batch_execute("COMMIT").await?;

    let manifest = PgManifest {
        database: format!("{} @ {}", target.db.dbname, target.db.container.as_deref().unwrap_or(&target.db.host)),
        server_version: version,
        tables: listed.iter().map(|l| l.table.clone()).collect(),
        schema,
        sequences,
        matviews,
        warnings: warnings.clone(),
    };
    let mut result = RunResult {
        snapshot: None,
        downloaded: counter.bytes,
        items: manifest.tables.iter().map(|t| t.rows() as u64).sum(),
        warnings,
    };
    let snapshot = match previous {
        Some((id, old)) if manifest.same_content(&old) => id,
        _ => {
            let id = store.save_snapshot(now, &manifest)?;
            result.snapshot = Some(id.clone());
            id
        }
    };
    let has_schema = manifest.schema.is_some();
    let state = SyncState {
        snapshot,
        full_check: if full { Some(now) } else { state.full_check },
        catalog: if has_schema { catalog.clone() } else { String::new() },
        definitions: catalog,
        transactions,
        signatures: listed.iter().filter_map(|l| Some((l.table.ident.clone(), sigs.get(&l.oid)?.clone()))).collect(),
    };
    write_json(&state_path, &state)?;
    checkpoint.clear()?;
    Ok(result)
}

// ---------------------------------------------------------------- schema

const DUMP_ARGS: &str = "--schema-only --no-owner --no-privileges --lock-wait-timeout=15000";

fn major(version: i32) -> i32 {
    version / 10_000
}

/// Removes the random `\restrict` markers, which change on every run and only psql understands,
/// and settings that older servers do not know.
fn clean_dump(raw: &[u8]) -> Vec<u8> {
    raw.split_inclusive(|b| *b == b'\n')
        .filter(|l| {
            // Written by pg_dump 17 and later, and refused by older servers.
            !(l.starts_with(b"\\restrict ")
                || l.starts_with(b"\\unrestrict ")
                || l.trim_ascii_end() == b"SET transaction_timeout = 0;")
        })
        .flatten()
        .copied()
        .collect()
}

async fn dump_schema(target: &Target<'_>, c: &Client, version: i32, opt: &Options) -> Result<(Vec<u8>, Vec<u8>)> {
    // Sharing the snapshot keeps structure and data from the same instant.
    let snapshot: Option<String> =
        c.query_one("SELECT pg_catalog.pg_export_snapshot()", &[]).await.ok().map(|r| r.get(0));
    let snap = snapshot.map(|s| format!(" --snapshot={s}")).unwrap_or_default();
    let mut out = Vec::new();
    let mut remote_error = None;
    if let (Some(ssh), Some(container)) = (&target.ssh, &target.db.container) {
        for section in ["pre-data", "post-data"] {
            // The password travels through standard input, so it never shows in the process list.
            let inner = format!(
                "IFS= read -r PGPASSWORD; export PGPASSWORD; exec pg_dump -h 127.0.0.1 -p {} -U {} -d {} {DUMP_ARGS} --section={section}{snap}",
                target.db.port, q(&target.db.user), q(&target.db.dbname)
            );
            let script = format!("docker exec -i {} sh -c {}", q(container), q(&inner));
            match ssh.exec_input(&script, format!("{}\n", target.password)).await?.ok() {
                Ok(o) => out.push(clean_dump(&o.stdout)),
                Err(e) => {
                    remote_error = Some(e);
                    break;
                }
            }
        }
        if out.len() == 2 {
            let post = out.pop().unwrap();
            return Ok((out.pop().unwrap(), post));
        }
        out.clear();
    }
    let Some(program) = find_pg_dump(&opt.pg_dump, major(version)).await else {
        let detail = remote_error.map(|e| e.detail).unwrap_or_else(|| {
            format!("Install the PostgreSQL {} command line tools or choose pg_dump in Settings.", major(version))
        });
        return Err(AppError::new(Code::NotFound, detail));
    };
    let forward = match &target.ssh {
        Some(s) => Some(s.forward(target.host.clone(), target.db.port).await?),
        None => None,
    };
    let (host, port) = forward.as_ref().map(|f| ("127.0.0.1", f.port)).unwrap_or((&target.host, target.db.port));
    for section in ["pre-data", "post-data"] {
        let mut cmd = command(&program);
        cmd.args(DUMP_ARGS.split(' ')).arg(format!("--section={section}"));
        cmd.args([
            "-h",
            if forward.is_some() && target.db.tls == TlsMode::VerifyFull { &target.host } else { host },
            "-p",
            &port.to_string(),
            "-U",
            &target.db.user,
            "-d",
            &target.db.dbname,
            "--no-password",
        ]);
        if !snap.is_empty() {
            cmd.arg(snap.trim());
        }
        let mode = match target.db.tls {
            TlsMode::Disable => "disable",
            TlsMode::Prefer => "prefer",
            TlsMode::Require => "require",
            // Another connection, so it has to verify the certificate again.
            TlsMode::VerifyFull => "verify-full",
        };
        if target.db.tls == TlsMode::VerifyFull {
            cmd.env("PGSSLROOTCERT", "system");
            if forward.is_some() {
                cmd.env("PGHOSTADDR", "127.0.0.1");
            }
        }
        cmd.env("PGPASSWORD", &target.password).env("PGSSLMODE", mode).env("PGCONNECT_TIMEOUT", "15");
        let o = cmd.output().await?;
        if !o.status.success() {
            return Err(AppError::new(Code::Remote, format!("pg_dump: {}", String::from_utf8_lossy(&o.stderr).trim())));
        }
        out.push(clean_dump(&o.stdout));
    }
    let post = out.pop().unwrap();
    Ok((out.pop().unwrap(), post))
}

fn command(program: &Path) -> tokio::process::Command {
    let mut c = tokio::process::Command::new(program);
    c.stdin(Stdio::null()).kill_on_drop(true);
    #[cfg(windows)]
    c.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    c
}

/// pg_dump must be at least as new as the server. Picks the closest version available.
async fn find_pg_dump(configured: &str, server_major: i32) -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if !configured.trim().is_empty() {
        candidates.push(PathBuf::from(configured.trim()));
    }
    for root in ["ProgramFiles", "ProgramFiles(x86)"].iter().filter_map(std::env::var_os) {
        if let Ok(dir) = std::fs::read_dir(Path::new(&root).join("PostgreSQL")) {
            candidates.extend(dir.flatten().map(|d| d.path().join("bin").join("pg_dump.exe")).filter(|p| p.exists()));
        }
    }
    candidates.push(PathBuf::from("pg_dump"));
    let mut best: Option<(i32, PathBuf)> = None;
    for p in candidates {
        let Ok(o) = command(&p).arg("--version").output().await else { continue };
        let text = String::from_utf8_lossy(&o.stdout).into_owned();
        let v = text.split_whitespace().find_map(|w| w.split('.').next()?.parse::<i32>().ok()).unwrap_or(0);
        if v >= server_major && best.as_ref().is_none_or(|(b, _)| v < *b) {
            best = Some((v, p));
        }
    }
    best.map(|b| b.1)
}

// ---------------------------------------------------------------- restore

fn copy_in(t: &Table) -> String {
    format!("COPY {} ({}) FROM STDIN", t.ident, t.columns.join(", "))
}

fn schema_of(m: &PgManifest) -> Result<&Schema> {
    m.schema.as_ref().ok_or_else(|| AppError::new(Code::Invalid, "This restore point has no table structure"))
}

fn closing_sql(m: &PgManifest) -> (String, String) {
    let lit = |s: &str| format!("'{}'", s.replace('\'', "''"));
    let seqs = m
        .sequences
        .iter()
        .map(|s| format!("SELECT pg_catalog.setval({}, {}, {});\n", lit(&s.ident), s.value, s.called))
        .collect();
    let views = m.matviews.iter().map(|v| format!("REFRESH MATERIALIZED VIEW {v};\n")).collect();
    (seqs, views)
}

const RESTORE_SESSION: &str = "SET client_encoding='UTF8';\nSET DateStyle='ISO, YMD';\nSET IntervalStyle='postgres';\n\
SET standard_conforming_strings=on;\nSET row_security=off;\nSET statement_timeout=0;\n";

/// Writes a plain SQL file for `psql -v ON_ERROR_STOP=1 -1 -d new_database -f copy.sql`.
pub fn export_sql(store: &Store, m: &PgManifest, mut out: impl Write) -> Result<()> {
    let schema = schema_of(m)?;
    writeln!(out, "-- ServerSave copy of {}\n{RESTORE_SESSION}", m.database.replace(['\n', '\r'], " "))?;
    std::io::copy(&mut store.reader(&schema.pre)?, &mut out)?;
    for t in m.tables.iter().filter(|t| !t.chunks.is_empty()) {
        writeln!(out, "\n{};", copy_in(t))?;
        for c in &t.chunks {
            std::io::copy(&mut store.reader(&c.blob)?, &mut out)?;
        }
        writeln!(out, "\\.")?;
    }
    let (seqs, views) = closing_sql(m);
    writeln!(out, "\n{seqs}")?;
    std::io::copy(&mut store.reader(&schema.post)?, &mut out)?;
    writeln!(out, "\n{views}")?;
    out.flush()?;
    Ok(())
}

/// Loads a restore point into an empty database, all or nothing.
pub async fn restore(target: &Target<'_>, store: &Store, m: &PgManifest, on: &OnProgress) -> Result<()> {
    let schema = schema_of(m)?.clone();
    let c = target.connect().await?;
    let used: i64 = c
        .query_one(
            &format!(
                "SELECT count(*) FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n \
            ON n.oid=c.relnamespace WHERE {USER_SCHEMA} AND {NOT_EXTENSION}"
            ),
            &[],
        )
        .await?
        .get(0);
    if used > 0 {
        return Err(AppError::new(
            Code::TargetNotEmpty,
            format!("{} already contains data. Restore into an empty database", target.db.dbname),
        ));
    }
    let text = |id: &str| -> Result<String> {
        String::from_utf8(store.get(id)?)
            .map_err(|_| AppError::new(Code::Corrupt, "The table structure is not valid text"))
    };
    c.batch_execute("BEGIN").await?;
    c.batch_execute(RESTORE_SESSION).await?;
    c.batch_execute(&text(&schema.pre)?).await?;
    let total: u64 = m.tables.iter().map(|t| t.chunks.len() as u64).sum();
    let mut done = 0;
    for t in m.tables.iter().filter(|t| !t.chunks.is_empty()) {
        let sink = c.copy_in::<_, Bytes>(&copy_in(t)).await?;
        let mut sink = Box::pin(sink);
        for chunk in &t.chunks {
            let mut reader = store.reader(&chunk.blob)?;
            loop {
                let mut buf = Vec::with_capacity(256 * 1024);
                (&mut reader).take(256 * 1024).read_to_end(&mut buf)?;
                if buf.is_empty() {
                    break;
                }
                sink.send(buf.into()).await?;
            }
            done += 1;
            on(Progress { phase: "restoring", item: t.ident.clone(), done, total, bytes: 0 });
        }
        let rows = sink.as_mut().finish().await?;
        if rows as i64 != t.rows() {
            return Err(AppError::new(Code::Corrupt, format!("{}: loaded {rows} of {} rows", t.ident, t.rows())));
        }
    }
    let (seqs, views) = closing_sql(m);
    c.batch_execute(&seqs).await?;
    c.batch_execute(&text(&schema.post)?).await?;
    c.batch_execute(&views).await?;
    c.batch_execute("COMMIT").await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plan_merges_neighbours_and_ignores_empty_gaps() {
        let set = |v: &[i64]| v.iter().copied().collect::<HashSet<_>>();
        let all = [0, 1, 2, 5, 6];
        assert_eq!(plan(&all, &set(&all), 160_000), [None]);
        let p = plan(&all, &set(&[0, 2, 5]), 160_000);
        assert_eq!(p.len(), 2);
        assert!(p[0].as_ref().unwrap().contains("'(0,0)'") && p[0].as_ref().unwrap().contains("'(128,0)'"));
        assert!(p[1].as_ref().unwrap().contains("'(256,0)'") && p[1].as_ref().unwrap().contains("'(768,0)'"));
        assert_eq!(plan(&all, &set(&[0]), 130_000).len(), 1);
        assert_eq!(plan(&all, &set(&[0, 1]), 130_000), [None]);
    }

    #[test]
    fn split_makes_one_blob_per_range_and_rejects_a_cut_stream() {
        let d = tempfile::tempdir().unwrap();
        let s = Store::open(d.path()).unwrap();
        let mut got = vec![];
        split_chunks(&s, &b"0\ta\\n\t1\n0\tb\t2\n3\tc\t3\n"[..], |i, n, b| {
            got.push((i, n, s.get(&b)?));
            Ok(())
        })
        .unwrap();
        assert_eq!(got, [(0, 2, b"a\\n\t1\nb\t2\n".to_vec()), (3, 1, b"c\t3\n".to_vec())]);
        let (tx, reader) = pipe();
        tx.try_send(Bytes::from_static(b"0\ta\n")).unwrap();
        drop(tx);
        assert!(split_chunks(&s, reader, |_, _, _| Ok(())).is_err());
    }

    #[test]
    fn dump_markers_are_removed() {
        assert_eq!(clean_dump(b"\\restrict abc\nSELECT 1;\n\\unrestrict abc\n"), b"SELECT 1;\n");
    }
}
