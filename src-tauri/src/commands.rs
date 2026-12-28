//! Thin adapters between the UI and the core. No secret is ever returned to the UI.
use crate::disk;
use serde::Serialize;
use serde_json::Value;
use serversave_core::{
    agent::{Agent, KEY},
    cloud::{Cloud, Service},
    config::{Config, Database, Server, Settings},
    docker::{self, HostInfo, PgContainer},
    engine::{Engine, Job, LogLine, SnapshotInfo, Status},
    error::{AppError, Code, Result},
    files::FilesManifest,
    github::GitHub,
    pg,
    secrets::{MemorySecrets, SecretStore},
    ssh::{self, Ssh},
};
use std::{collections::HashMap, path::PathBuf, sync::Arc};
use tauri::{AppHandle, State};
use tauri_plugin_autostart::ManagerExt;
use tauri_plugin_opener::OpenerExt;

type Eng<'a> = State<'a, Arc<Engine>>;

#[derive(Serialize)]
pub struct AppState {
    config: Config,
    statuses: HashMap<String, Status>,
    log: Vec<LogLine>,
    autostart: bool,
    free_space: Option<u64>,
    has_ai_key: bool,
    hostinger: bool,
    cloudflare: bool,
    github: bool,
    version: &'static str,
}

pub fn is_spanish(language: &str) -> bool {
    match language {
        "es" => true,
        "en" => false,
        _ => system_locale().starts_with("es"),
    }
}

fn system_locale() -> String {
    let mut buf = [0u16; 85];
    // SAFETY: the buffer has the documented maximum length for a locale name.
    let n = unsafe { windows_sys::Win32::Globalization::GetUserDefaultLocaleName(buf.as_mut_ptr(), buf.len() as i32) };
    String::from_utf16_lossy(&buf[..(n.max(1) - 1) as usize]).to_lowercase()
}

#[tauri::command]
pub fn get_state(app: AppHandle, engine: Eng, cloud: State<Arc<Cloud>>, github: State<Arc<GitHub>>) -> AppState {
    let config = engine.config();
    AppState {
        free_space: disk::free_space(&config.settings.backup_dir),
        config,
        statuses: engine.statuses(),
        log: engine.log(),
        autostart: app.autolaunch().is_enabled().unwrap_or(false),
        has_ai_key: matches!(engine.secrets.get(KEY), Ok(Some(_))),
        hostinger: cloud.connected(Service::Hostinger),
        cloudflare: cloud.connected(Service::Cloudflare),
        github: github.connected(),
        version: env!("CARGO_PKG_VERSION"),
    }
}

#[tauri::command]
pub fn save_settings(engine: Eng, settings: Settings) -> Result<()> {
    engine.save_settings(settings)
}

#[tauri::command]
pub fn set_autostart(app: AppHandle, on: bool) -> Result<()> {
    let auto = app.autolaunch();
    if auto.is_enabled().unwrap_or(false) == on {
        return Ok(());
    }
    if on { auto.enable() } else { auto.disable() }.map_err(|e| AppError::new(Code::Storage, e.to_string()))
}

// ---------------------------------------------------------------- servers

#[tauri::command]
pub async fn probe_host(host: String, port: u16) -> Result<String> {
    ssh::probe(&host, port).await
}

/// Tries unsaved settings. `secret`: `None` uses the stored one.
#[tauri::command]
pub async fn test_server(engine: Eng<'_>, server: Server, secret: Option<String>) -> Result<HostInfo> {
    let key = ssh::secret_key(&server.id);
    let secrets = MemorySecrets::default();
    if let Some(s) = secret.map_or_else(|| engine.secrets.get(&key), |s| Ok(Some(s)))? {
        secrets.set(&key, &s)?;
    }
    docker::host_info(&Ssh::connect(&server, &secrets).await?).await
}

#[tauri::command]
pub fn save_server(engine: Eng, server: Server, secret: Option<String>) -> Result<()> {
    engine.save_server(server, secret)
}

#[tauri::command]
pub fn remove_server(engine: Eng, agent: State<Arc<Agent>>, id: String) -> Result<()> {
    engine.remove_server(&id)?;
    agent.forget(&id)
}

#[tauri::command]
pub async fn host_info(engine: Eng<'_>, id: String) -> Result<HostInfo> {
    docker::host_info(&*engine.ssh(&id).await?).await
}

// ---------------------------------------------------------------- databases

#[tauri::command]
pub async fn find_postgres(engine: Eng<'_>, server_id: String) -> Result<Vec<PgContainer>> {
    docker::find_postgres(&*engine.ssh(&server_id).await?).await
}

/// The typed password, or the one found in the container, or `None` to use the stored one.
async fn password(engine: &Engine, db: &Database, typed: Option<String>) -> Result<Option<String>> {
    if typed.is_some() || engine.secrets.get(&pg::secret_key(&db.id))?.is_some() {
        return Ok(typed);
    }
    match (&db.server_id, &db.container) {
        (Some(s), Some(c)) => engine.container_password(s, c).await,
        _ => Ok(None),
    }
}

/// Connects and returns the databases available with those credentials.
#[tauri::command]
pub async fn test_database(engine: Eng<'_>, database: Database, secret: Option<String>) -> Result<Vec<String>> {
    let password = password(&engine, &database, secret).await?;
    let client = engine.target(&database, password).await?.connect().await?;
    pg::list_databases(&client).await
}

/// Saves several databases that share the same access data.
#[tauri::command]
pub async fn save_databases(engine: Eng<'_>, databases: Vec<Database>, secret: Option<String>) -> Result<()> {
    let Some(first) = databases.first() else {
        return Err(AppError::new(Code::Invalid, "Choose at least one database"));
    };
    let password = password(&engine, first, secret).await?;
    for d in databases {
        engine.save_database(d, password.clone())?;
    }
    Ok(())
}

#[tauri::command]
pub fn remove_database(engine: Eng, id: String) -> Result<()> {
    engine.remove_database(&id)
}

// ---------------------------------------------------------------- backups

pub fn start_all(engine: &Arc<Engine>) {
    let c = engine.config();
    let files =
        c.servers.iter().filter(|s| s.enabled && s.sources.iter().any(|x| x.enabled)).map(|s| Job::Files(s.id.clone()));
    let dbs = c.databases.iter().filter(|d| d.enabled).map(|d| Job::Database(d.id.clone()));
    for job in files.chain(dbs) {
        let _ = engine.start(job); // Already running is fine.
    }
}

#[tauri::command]
pub async fn run_job(engine: Eng<'_>, job: Job) -> Result<()> {
    engine.forget_refusal(&job);
    engine.start(job)
}

#[tauri::command]
pub async fn run_all(engine: Eng<'_>) -> Result<()> {
    start_all(&engine);
    Ok(())
}

#[tauri::command]
pub fn cancel_job(engine: Eng, job: Job) {
    engine.cancel(&job);
}

#[tauri::command]
pub async fn snapshots(engine: Eng<'_>, job: Job) -> Result<Vec<SnapshotInfo>> {
    engine.snapshots(job).await
}

#[tauri::command]
pub async fn files_in(engine: Eng<'_>, server_id: String, snapshot: String) -> Result<FilesManifest> {
    engine.files_in(&server_id, snapshot).await
}

#[tauri::command]
pub async fn tables_in(engine: Eng<'_>, database_id: String, snapshot: String) -> Result<Vec<(String, i64)>> {
    engine.tables_in(&database_id, snapshot).await
}

/// Text of a saved file; `None` when it is binary or too large to show.
#[tauri::command]
pub async fn read_file(engine: Eng<'_>, server_id: String, blob: String) -> Result<Option<String>> {
    let bytes = engine.read_file(&server_id, blob).await?;
    Ok(Some(bytes).filter(|b| b.len() <= 1024 * 1024 && !b.contains(&0)).and_then(|b| String::from_utf8(b).ok()))
}

#[tauri::command]
pub async fn verify(engine: Eng<'_>, job: Job, snapshot: String) -> Result<usize> {
    let r = engine.verify(job.clone(), snapshot).await;
    if r.is_err() {
        let _ = engine.start(job); // Replaces what is damaged; already running is fine.
    }
    r
}

#[tauri::command]
pub async fn export(engine: Eng<'_>, job: Job, snapshot: String, path: PathBuf) -> Result<()> {
    engine.export(job, snapshot, path).await
}

#[tauri::command]
pub async fn restore(
    engine: Eng<'_>,
    database_id: String,
    snapshot: String,
    into: Database,
    secret: Option<String>,
) -> Result<()> {
    engine.restore(&database_id, snapshot, into, secret).await
}

#[tauri::command]
pub fn open_folder(app: AppHandle, engine: Eng, job: Option<Job>) -> Result<()> {
    let dir = match job {
        Some(j) => engine.store(&j)?.root().to_path_buf(),
        None => engine.config().settings.backup_dir,
    };
    std::fs::create_dir_all(&dir)?;
    app.opener().open_path(dir.to_string_lossy(), None::<&str>).map_err(|e| AppError::new(Code::Storage, e.to_string()))
}

// ---------------------------------------------------------------- docker

#[tauri::command]
pub async fn docker_list(engine: Eng<'_>, server_id: String, what: docker::List) -> Result<Vec<Value>> {
    docker::list(&*engine.ssh(&server_id).await?, what).await
}

#[tauri::command]
pub async fn docker_act(engine: Eng<'_>, server_id: String, action: docker::Action, target: String) -> Result<String> {
    docker::act(&*engine.ssh(&server_id).await?, action, &target).await
}

#[tauri::command]
pub async fn docker_stack(
    engine: Eng<'_>,
    server_id: String,
    project: String,
    action: docker::StackAction,
) -> Result<String> {
    docker::stack(&*engine.ssh(&server_id).await?, &project, action).await
}

#[tauri::command]
pub async fn docker_logs(
    engine: Eng<'_>,
    server_id: String,
    target: String,
    since: String,
    tail: usize,
) -> Result<docker::Logs> {
    docker::logs(&*engine.ssh(&server_id).await?, &target, &since, tail).await
}

#[tauri::command]
pub async fn docker_inspect(engine: Eng<'_>, server_id: String, target: String) -> Result<Value> {
    docker::inspect(&*engine.ssh(&server_id).await?, &target).await
}
