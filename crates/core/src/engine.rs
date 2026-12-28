//! Schedules backups, tracks their state and is the single entry point for the UI.
use crate::{
    agent,
    cloud::Service,
    config::{read_json, write_json, Ask, Config, Database, Server, Settings},
    docker,
    error::{AppError, Code, Result},
    files::{self, FilesManifest, OnProgress, Progress, RunResult},
    github,
    mail::{self, Account},
    pg::{self, PgManifest},
    secrets::SecretStore,
    ssh::{self, Ssh, SshPool},
    store::Store,
};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{Arc, Mutex, RwLock},
    time::Instant,
};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

const TICK: std::time::Duration = std::time::Duration::from_secs(5);
/// How soon to try again when there is no connection.
const RETRY_NETWORK: i64 = 30;
const RETRY_ERROR: i64 = 300;
const PARALLEL_JOBS: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "id", rename_all = "snake_case")]
pub enum Job {
    Files(String),
    Database(String),
}

impl Job {
    fn key(&self) -> String {
        match self {
            Job::Files(id) => format!("files:{id}"),
            Job::Database(id) => format!("db:{id}"),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    /// Never ran.
    #[default]
    New,
    Queued,
    Running,
    Ok,
    WaitingNetwork,
    Failed,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Status {
    pub phase: Phase,
    pub last_attempt: Option<DateTime<Utc>>,
    pub last_ok: Option<DateTime<Utc>>,
    /// When the newest restore point was created. Older than `last_ok` when nothing has changed.
    pub last_change: Option<DateTime<Utc>>,
    pub error_code: Option<String>,
    pub error: Option<String>,
    pub warnings: Vec<String>,
    pub downloaded: u64,
    pub items: u64,
    pub size: u64,
    pub next: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Event {
    Status { key: String, status: Status },
    Progress { key: String, progress: Progress },
    Log(LogLine),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogLine {
    pub at: DateTime<Utc>,
    pub key: String,
    pub name: String,
    /// "changed", "unchanged", "failed" or "offline".
    pub outcome: String,
    pub detail: String,
    pub downloaded: u64,
    pub seconds: f64,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct State {
    jobs: HashMap<String, Status>,
    log: Vec<LogLine>,
}

pub type Sink = Arc<dyn Fn(Event) + Send + Sync>;

pub struct Engine {
    dir: PathBuf,
    config: RwLock<Config>,
    state: Mutex<State>,
    pub secrets: Arc<dyn SecretStore>,
    pool: SshPool,
    slots: Arc<Semaphore>,
    running: Mutex<HashMap<String, CancellationToken>>,
    /// Readers restore or export; the writer deletes old restore points.
    repo_locks: Mutex<HashMap<String, Arc<tokio::sync::RwLock<()>>>>,
    sink: Sink,
}

#[derive(Debug, Clone, Serialize)]
pub struct SnapshotInfo {
    pub id: String,
    pub at: DateTime<Utc>,
    pub items: u64,
    pub tables: u64,
    pub warnings: Vec<String>,
    pub added: u32,
    pub modified: u32,
    pub removed: u32,
    pub restorable: bool,
}

impl Engine {
    pub fn open(
        dir: PathBuf,
        default_backup_dir: PathBuf,
        secrets: Arc<dyn SecretStore>,
        sink: Sink,
    ) -> Result<Arc<Self>> {
        let mut config: Config = read_json(&dir.join("config.json"))?.unwrap_or_default();
        if config.settings.backup_dir.as_os_str().is_empty() {
            config.settings.backup_dir = default_backup_dir;
        }
        // The state can be rebuilt by running the backups again, so damage here is not fatal.
        let mut state: State = read_json(&dir.join("state.json")).unwrap_or_default().unwrap_or_default();
        for s in state.jobs.values_mut() {
            if matches!(s.phase, Phase::Running | Phase::Queued) {
                s.phase = if s.last_ok.is_some() { Phase::Ok } else { Phase::New };
                s.last_attempt = None;
            }
        }
        Ok(Arc::new(Self {
            dir,
            config: RwLock::new(config),
            state: Mutex::new(state),
            secrets,
            pool: SshPool::default(),
            slots: Arc::new(Semaphore::new(PARALLEL_JOBS)),
            running: Mutex::default(),
            repo_locks: Mutex::default(),
            sink,
        }))
    }

    /// A file next to the configuration.
    pub fn file(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    pub fn config(&self) -> Config {
        self.config.read().unwrap().clone()
    }

    fn update(&self, change: impl FnOnce(&mut Config)) -> Result<()> {
        let mut guard = self.config.write().unwrap();
        let mut next = guard.clone();
        change(&mut next);
        next.validate()?;
        write_json(&self.dir.join("config.json"), &next)?;
        *guard = next;
        Ok(())
    }

    /// The AI service has its own method, which also takes care of the key.
    pub fn save_settings(&self, s: Settings) -> Result<()> {
        std::fs::create_dir_all(&s.backup_dir)?;
        self.update(|c| {
            let Settings { ai_url, ai_model, ai_ask, .. } = c.settings.clone();
            c.settings = Settings { ai_url, ai_model, ai_ask, ..s };
        })
    }

    pub fn same_ai_service(&self, url: &str) -> bool {
        let origin = |u: &str| agent::parse_url(u).ok().map(|u| u.origin());
        origin(url).is_some() && origin(url) == origin(&self.config().settings.ai_url)
    }

    /// `key`: `None` keeps the stored one, unless the address belongs to another service.
    pub fn save_ai(&self, url: &str, model: &str, ask: Ask, key: Option<String>) -> Result<()> {
        if !url.trim().is_empty() {
            agent::parse_url(url)?;
        }
        let key = key.map(|k| k.trim().to_string());
        // First of all, so the old key can never be left next to a new address.
        if key.is_some() || !self.same_ai_service(url) {
            self.secrets.delete(agent::KEY)?;
        }
        self.update(|c| {
            (c.settings.ai_url, c.settings.ai_model) = (url.trim().into(), model.trim().into());
            c.settings.ai_ask = ask;
        })?;
        match key {
            Some(k) if !k.is_empty() => self.secrets.set(agent::KEY, &k),
            _ => Ok(()),
        }
    }

    /// `secret`: `None` keeps the stored one.
    pub fn save_server(&self, s: Server, secret: Option<String>) -> Result<()> {
        if let Some(v) = secret {
            self.secrets.set(&ssh::secret_key(&s.id), &v)?;
        }
        let id = s.id.clone();
        self.update(|c| match c.servers.iter_mut().find(|x| x.id == s.id) {
            Some(x) => *x = s,
            None => c.servers.push(s),
        })?;
        self.pool.drop_server(&id);
        self.reset_retry(&Job::Files(id));
        Ok(())
    }

    /// Writes the new SSH port in every entry of the same server, and says their names. The key of the server
    /// that the user accepted stays.
    pub fn move_port(&self, id: &str, from: u16, to: u16) -> Result<Vec<String>> {
        let host = self.config().server(id)?.host.clone();
        let mut moved = vec![];
        self.update(|c| {
            for s in c.servers.iter_mut().filter(|s| s.port == from && s.host.eq_ignore_ascii_case(&host)) {
                s.port = to;
                moved.push((s.id.clone(), s.name.clone()));
            }
        })?;
        for (id, _) in &moved {
            self.pool.drop_server(id);
            self.reset_retry(&Job::Files(id.clone()));
        }
        Ok(moved.into_iter().map(|(_, name)| name).collect())
    }

    /// Removes the server from the app. Copies already on disk are kept.
    pub fn remove_server(&self, id: &str) -> Result<()> {
        if self.config().databases.iter().any(|d| d.server_id.as_deref() == Some(id)) {
            return Err(AppError::new(Code::Busy, "Remove the databases that use this server first"));
        }
        if self.config().mail.iter().any(|a| a.server_id.as_deref() == Some(id)) {
            return Err(AppError::new(Code::Busy, "Remove the mail accounts that use this server first"));
        }
        self.cancel(&Job::Files(id.into()));
        self.update(|c| c.servers.retain(|s| s.id != id))?;
        self.pool.drop_server(id);
        self.forget(&Job::Files(id.into()));
        self.secrets.delete(&ssh::secret_key(id))
    }

    pub fn save_database(&self, d: Database, secret: Option<String>) -> Result<()> {
        if let Some(v) = secret {
            self.secrets.set(&pg::secret_key(&d.id), &v)?;
        }
        let job = Job::Database(d.id.clone());
        self.update(|c| match c.databases.iter_mut().find(|x| x.id == d.id) {
            Some(x) => *x = d,
            None => c.databases.push(d),
        })?;
        self.reset_retry(&job);
        Ok(())
    }

    pub fn remove_database(&self, id: &str) -> Result<()> {
        self.cancel(&Job::Database(id.into()));
        self.update(|c| c.databases.retain(|d| d.id != id))?;
        self.forget(&Job::Database(id.into()));
        self.secrets.delete(&pg::secret_key(id))
    }

    /// `password`: `None` keeps the stored one.
    pub fn save_mail(&self, a: Account, password: Option<String>) -> Result<()> {
        a.validate()?;
        if let Some(v) = password {
            self.secrets.set(&mail::secret_key(&a.id), &v)?;
        }
        self.update(|c| match c.mail.iter_mut().find(|x| x.id == a.id) {
            Some(x) => *x = a,
            None => c.mail.push(a),
        })
    }

    pub fn remove_mail(&self, id: &str) -> Result<()> {
        self.update(|c| c.mail.retain(|a| a.id != id))?;
        self.secrets.delete(&mail::secret_key(id))
    }

    fn forget(&self, job: &Job) {
        self.state.lock().unwrap().jobs.remove(&job.key());
        self.save_state();
    }

    /// A corrected setting is tried right away instead of waiting for the retry delay.
    fn reset_retry(&self, job: &Job) {
        if let Some(s) = self.state.lock().unwrap().jobs.get_mut(&job.key()) {
            if matches!(s.phase, Phase::Failed | Phase::WaitingNetwork) {
                s.last_attempt = None;
            }
        }
    }

    fn save_state(&self) {
        let _ = write_json(&self.dir.join("state.json"), &*self.state.lock().unwrap());
    }

    pub fn statuses(&self) -> HashMap<String, Status> {
        let cfg = self.config();
        let state = self.state.lock().unwrap();
        jobs(&cfg)
            .into_iter()
            .map(|(job, interval, enabled)| {
                let mut s = state.jobs.get(&job.key()).cloned().unwrap_or_default();
                s.next = (enabled && !cfg.settings.paused).then(|| due_at(&s, interval, Utc::now()));
                (job.key(), s)
            })
            .collect()
    }

    pub fn log(&self) -> Vec<LogLine> {
        self.state.lock().unwrap().log.iter().rev().cloned().collect()
    }

    pub async fn ssh(&self, server_id: &str) -> Result<Arc<Ssh>> {
        let cfg = self.config();
        self.pool.get(cfg.server(server_id)?, &*self.secrets).await
    }

    /// A connection of its own, so terminals never use up the sessions the backups need.
    pub async fn dedicated_ssh(&self, server_id: &str) -> Result<Ssh> {
        let cfg = self.config();
        Ssh::connect(cfg.server(server_id)?, &*self.secrets).await
    }

    pub async fn target<'a>(&self, db: &'a Database, password: Option<String>) -> Result<pg::Target<'a>> {
        let ssh = match &db.server_id {
            Some(id) => Some(self.ssh(id).await?),
            None => None,
        };
        let password = match password {
            Some(p) => p,
            None => self.secrets.get(&pg::secret_key(&db.id))?.unwrap_or_default(),
        };
        pg::Target::new(db, password, ssh).await
    }

    pub async fn container_password(&self, server_id: &str, container: &str) -> Result<Option<String>> {
        let found = docker::find_postgres(&*self.ssh(server_id).await?).await?;
        Ok(found.into_iter().find(|c| c.container == container).and_then(|c| c.password))
    }

    /// Every stored secret, to keep them out of anything sent to the AI service.
    pub fn secret_values(&self) -> Vec<String> {
        let cfg = self.config();
        let mut keys: Vec<String> =
            [agent::KEY, Service::Hostinger.secret_key(), Service::Cloudflare.secret_key(), github::KEY]
                .map(String::from)
                .into();
        keys.extend(cfg.servers.iter().map(|s| ssh::secret_key(&s.id)));
        keys.extend(cfg.databases.iter().map(|d| pg::secret_key(&d.id)));
        keys.extend(cfg.mail.iter().map(|a| mail::secret_key(&a.id)));
        let mut all: Vec<String> = keys.iter().filter_map(|k| self.secrets.get(k).ok().flatten()).collect();
        // Shorter ones would hide ordinary words. Longest first, so one never breaks another.
        all.retain(|s| s.len() >= 4);
        all.sort_by_key(|s| std::cmp::Reverse(s.len()));
        all
    }

    /// Lets a manual run try again after the server refused the credentials.
    pub fn forget_refusal(&self, job: &Job) {
        let cfg = self.config();
        let server = match job {
            Job::Files(id) => Some(id.clone()),
            Job::Database(id) => cfg.database(id).ok().and_then(|d| d.server_id.clone()),
        };
        if let Some(id) = server {
            self.pool.forgive(&id);
        }
    }

    // ------------------------------------------------------------ scheduling

    /// Runs until the process ends.
    pub async fn run_scheduler(self: Arc<Self>) {
        loop {
            let cfg = self.config();
            if !cfg.settings.paused {
                let now = Utc::now();
                for (job, interval, enabled) in jobs(&cfg) {
                    let status = self.state.lock().unwrap().jobs.get(&job.key()).cloned().unwrap_or_default();
                    if enabled && due_at(&status, interval, now) <= now {
                        let _ = self.start(job);
                    }
                }
            }
            tokio::time::sleep(TICK).await;
        }
    }

    /// Starts a job in the background. Fails with `Busy` when it is already running.
    pub fn start(self: &Arc<Self>, job: Job) -> Result<()> {
        let token = CancellationToken::new();
        {
            let mut running = self.running.lock().unwrap();
            if running.contains_key(&job.key()) {
                return Err(AppError::new(Code::Busy, "This backup is already running"));
            }
            running.insert(job.key(), token.clone());
        }
        let me = self.clone();
        tokio::spawn(async move {
            me.execute(&job, token).await;
            me.running.lock().unwrap().remove(&job.key());
        });
        Ok(())
    }

    pub fn cancel(&self, job: &Job) {
        if let Some(t) = self.running.lock().unwrap().get(&job.key()) {
            t.cancel();
        }
    }

    fn set(&self, key: &str, change: impl FnOnce(&mut Status)) {
        let known = self.config();
        let known = jobs(&known).iter().any(|(j, ..)| j.key() == key);
        if !known {
            return; // Removed while it was running.
        }
        change(self.state.lock().unwrap().jobs.entry(key.into()).or_default());
        if let Some(status) = self.statuses().remove(key) {
            (self.sink)(Event::Status { key: key.into(), status });
        }
    }

    async fn execute(self: &Arc<Self>, job: &Job, token: CancellationToken) {
        let key = job.key();
        let before = self.state.lock().unwrap().jobs.get(&key).map(|s| s.phase).unwrap_or_default();
        self.set(&key, |s| s.phase = Phase::Queued);
        let started = Utc::now();
        let work = async {
            let _slot = self.slots.acquire().await.map_err(|_| AppError::new(Code::Busy, "Closing"))?;
            self.set(&key, |s| s.phase = Phase::Running);
            let clock = Instant::now();
            let r = self.backup(job, &key).await;
            Ok::<_, AppError>((r, clock.elapsed().as_secs_f64()))
        };
        let (result, seconds) = tokio::select! {
            r = work => match r { Ok((r, t)) => (r, t), Err(e) => (Err(e), 0.0) },
            _ = token.cancelled() => {
                self.set(&key, |s| {
                    s.phase = if s.last_ok.is_some() { Phase::Ok } else { Phase::New };
                    // Counts as an attempt; otherwise the scheduler would restart it at once.
                    s.last_attempt = Some(Utc::now());
                });
                self.save_state();
                return;
            }
        };
        let mut line = LogLine {
            at: started,
            key: key.clone(),
            name: self.name_of(job),
            outcome: String::new(),
            detail: String::new(),
            downloaded: 0,
            seconds,
        };
        match result {
            Ok(r) => {
                line.outcome = if r.snapshot.is_some() { "changed" } else { "unchanged" }.into();
                line.downloaded = r.downloaded;
                line.detail = r.warnings.join("\n");
                let size = self.store(job).map(|s| s.size()).unwrap_or(0);
                self.set(&key, |s| {
                    s.phase = Phase::Ok;
                    s.last_attempt = Some(started);
                    s.last_ok = Some(started);
                    if r.snapshot.is_some() {
                        s.last_change = Some(started);
                    }
                    (s.error, s.error_code) = (None, None);
                    (s.warnings, s.downloaded, s.items, s.size) = (r.warnings, r.downloaded, r.items, size);
                });
                self.push_log(line);
            }
            Err(e) => {
                let phase = if e.is_network() { Phase::WaitingNetwork } else { Phase::Failed };
                line.outcome = if e.is_network() { "offline" } else { "failed" }.into();
                line.detail = e.detail.clone();
                self.set(&key, |s| {
                    s.phase = phase;
                    s.last_attempt = Some(Utc::now());
                    s.error = Some(e.detail);
                    s.error_code = serde_json::to_value(e.code).ok().and_then(|v| v.as_str().map(String::from));
                });
                // Retries every few seconds while offline must not flood the log.
                if before != phase {
                    self.push_log(line);
                }
            }
        }
        self.save_state();
    }

    fn push_log(&self, line: LogLine) {
        {
            let log = &mut self.state.lock().unwrap().log;
            log.push(line.clone());
            let extra = log.len().saturating_sub(500);
            log.drain(..extra);
        }
        (self.sink)(Event::Log(line));
    }

    fn name_of(&self, job: &Job) -> String {
        let c = self.config();
        match job {
            Job::Files(id) => c.server(id).map(|s| s.name.clone()),
            Job::Database(id) => c.database(id).map(|d| d.name.clone()),
        }
        .unwrap_or_default()
    }

    pub fn store(&self, job: &Job) -> Result<Store> {
        let root = self.config().settings.backup_dir;
        let (kind, id) = match job {
            Job::Files(id) => ("servers", id),
            Job::Database(id) => ("databases", id),
        };
        if id.is_empty() || !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return Err(AppError::new(Code::Invalid, "Invalid identifier"));
        }
        Store::open(root.join(kind).join(id))
    }

    fn repo_lock(&self, job: &Job) -> Arc<tokio::sync::RwLock<()>> {
        self.repo_locks.lock().unwrap().entry(job.key()).or_default().clone()
    }

    async fn backup(&self, job: &Job, key: &str) -> Result<RunResult> {
        let cfg = self.config();
        let store = self.store(job)?;
        let lock = self.repo_lock(job);
        // A cancelled run may still be deleting old points; its cleanup must not see new blocks.
        drop(lock.clone().read_owned().await);
        let result = match job {
            Job::Files(id) => {
                let server = cfg.server(id)?;
                let ssh = self.ssh(id).await?;
                files::backup(&ssh, server, &store, cfg.settings.max_file_mb, &self.progress(key)).await?
            }
            Job::Database(id) => {
                let target = self.target(cfg.database(id)?, None).await?;
                let opt = pg::Options { pg_dump: cfg.settings.pg_dump_path.clone() };
                pg::backup(&target, &store, &opt, &self.progress(key)).await?
            }
        };
        let alone = lock.write_owned().await;
        let (recent, daily, is_db) =
            (cfg.settings.keep_recent as usize, cfg.settings.keep_daily, matches!(job, Job::Database(_)));
        tokio::task::spawn_blocking(move || {
            let _alone = alone; // Held to the end even when the job is cancelled.
            if is_db {
                store.prune::<PgManifest>(recent, daily)
            } else {
                store.prune::<FilesManifest>(recent, daily)
            }
        })
        .await??;
        Ok(result)
    }

    /// Reports at most a few times per second.
    fn progress(&self, key: &str) -> OnProgress {
        let (sink, key, last) = (self.sink.clone(), key.to_string(), Mutex::new(None::<Instant>));
        Arc::new(move |progress| {
            let mut last = last.lock().unwrap();
            if last.is_none_or(|t| t.elapsed().as_millis() > 150) {
                *last = Some(Instant::now());
                sink(Event::Progress { key: key.clone(), progress });
            }
        })
    }

    // ------------------------------------------------------------ restore points

    pub async fn snapshots(&self, job: Job) -> Result<Vec<SnapshotInfo>> {
        let store = self.store(&job)?;
        let _shared = self.repo_lock(&job).read_owned().await;
        blocking(move || {
            store
                .snapshots()?
                .into_iter()
                .map(|(id, at)| {
                    Ok(match job {
                        Job::Files(_) => {
                            let m: FilesManifest = store.load_snapshot(&id)?;
                            SnapshotInfo {
                                id,
                                at,
                                items: m.entries.len() as u64,
                                tables: 0,
                                warnings: m.warnings,
                                added: m.added,
                                modified: m.modified,
                                removed: m.removed,
                                restorable: true,
                            }
                        }
                        Job::Database(_) => {
                            let m: PgManifest = store.load_snapshot(&id)?;
                            SnapshotInfo {
                                id,
                                at,
                                items: m.tables.iter().map(|t| t.rows() as u64).sum(),
                                tables: m.tables.len() as u64,
                                warnings: m.warnings,
                                added: 0,
                                modified: 0,
                                removed: 0,
                                restorable: m.schema.is_some(),
                            }
                        }
                    })
                })
                .collect()
        })
        .await
    }

    pub async fn files_in(&self, server_id: &str, snapshot: String) -> Result<FilesManifest> {
        let store = self.store(&Job::Files(server_id.into()))?;
        blocking(move || store.load_snapshot(&snapshot)).await
    }

    pub async fn tables_in(&self, database_id: &str, snapshot: String) -> Result<Vec<(String, i64)>> {
        let store = self.store(&Job::Database(database_id.into()))?;
        blocking(move || {
            let m: PgManifest = store.load_snapshot(&snapshot)?;
            Ok(m.tables.iter().map(|t| (t.ident.clone(), t.rows())).collect())
        })
        .await
    }

    pub async fn read_file(&self, server_id: &str, blob: String) -> Result<Vec<u8>> {
        let store = self.store(&Job::Files(server_id.into()))?;
        blocking(move || store.get(&blob)).await
    }

    pub async fn verify(&self, job: Job, snapshot: String) -> Result<usize> {
        let store = self.store(&job)?;
        let _shared = self.repo_lock(&job).read_owned().await;
        blocking(move || match job {
            Job::Files(_) => store.verify::<FilesManifest>(&snapshot),
            Job::Database(_) => store.verify::<PgManifest>(&snapshot),
        })
        .await
    }

    /// Writes a `.tar.gz` (files) or `.sql` (database). A failed export leaves no partial file.
    pub async fn export(&self, job: Job, snapshot: String, path: PathBuf) -> Result<()> {
        let store = self.store(&job)?;
        let _shared = self.repo_lock(&job).read_owned().await;
        blocking(move || {
            let mut name = path.clone().into_os_string();
            name.push(".part");
            let tmp = PathBuf::from(name);
            let write = || -> Result<()> {
                let out = std::io::BufWriter::new(std::fs::File::create(&tmp)?);
                match job {
                    Job::Files(_) => files::export_tar(&store, &store.load_snapshot(&snapshot)?, out),
                    Job::Database(_) => pg::export_sql(&store, &store.load_snapshot(&snapshot)?, out),
                }
            };
            let r = write().and_then(|_| Ok(std::fs::rename(&tmp, &path)?));
            if r.is_err() {
                let _ = std::fs::remove_file(&tmp);
            }
            r
        })
        .await
    }

    pub async fn restore(
        &self,
        database_id: &str,
        snapshot: String,
        into: Database,
        password: Option<String>,
    ) -> Result<()> {
        let job = Job::Database(database_id.into());
        let store = self.store(&job)?;
        let _shared = self.repo_lock(&job).read_owned().await;
        let m: PgManifest = store.load_snapshot(&snapshot)?;
        let password = match password {
            Some(p) => Some(p),
            None => self.secrets.get(&pg::secret_key(database_id))?,
        };
        let target = self.target(&into, password).await?;
        pg::restore(&target, &store, &m, &self.progress(&format!("restore:{database_id}"))).await
    }
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> Result<T> + Send + 'static) -> Result<T> {
    tokio::task::spawn_blocking(f).await?
}

/// Every job with its frequency in minutes and whether it is active.
fn jobs(c: &Config) -> Vec<(Job, u32, bool)> {
    let files = c.servers.iter().map(|s| {
        let active = s.enabled && s.sources.iter().any(|x| x.enabled);
        (Job::Files(s.id.clone()), s.interval_min.unwrap_or(c.settings.files_interval_min), active)
    });
    let dbs = c
        .databases
        .iter()
        .map(|d| (Job::Database(d.id.clone()), d.interval_min.unwrap_or(c.settings.db_interval_min), d.enabled));
    files.chain(dbs).collect()
}

fn due_at(s: &Status, interval_min: u32, now: DateTime<Utc>) -> DateTime<Utc> {
    let interval = Duration::minutes(interval_min.into());
    let Some(last) = s.last_attempt else { return now };
    // A clock moved backwards must not postpone backups.
    let last = last.min(now);
    match s.phase {
        Phase::WaitingNetwork => last + Duration::seconds(RETRY_NETWORK),
        Phase::Failed => last + interval.min(Duration::seconds(RETRY_ERROR)),
        _ => last + interval,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn next_run_depends_on_the_last_result() {
        let now = Utc::now();
        let t = now - Duration::seconds(10);
        let at = |phase| due_at(&Status { phase, last_attempt: Some(t), ..Default::default() }, 60, now) - t;
        assert_eq!(at(Phase::Ok), Duration::minutes(60));
        assert_eq!(at(Phase::WaitingNetwork), Duration::seconds(30));
        assert_eq!(at(Phase::Failed), Duration::minutes(5));
        assert_eq!(due_at(&Status::default(), 60, now), now);
        // A clock moved backwards.
        let future = Status { phase: Phase::Ok, last_attempt: Some(now + Duration::days(9)), ..Default::default() };
        assert_eq!(due_at(&future, 60, now), now + Duration::minutes(60));
    }
}
