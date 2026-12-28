use crate::{
    error::{AppError, Code, Result},
    mail::Account,
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SshAuth {
    Password,
    /// The stored secret, if any, is the key passphrase.
    Key {
        path: String,
    },
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SourceKind {
    /// Every file below `path`.
    Folder,
    /// Files below `path` whose name matches one of the `include` patterns.
    Projects,
    /// Compose projects found through container labels, plus the definition of each container.
    DockerAuto,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Source {
    pub id: String,
    pub name: String,
    pub kind: SourceKind,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub include: Vec<String>,
    #[serde(default)]
    pub exclude: Vec<String>,
    #[serde(default = "yes")]
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Server {
    pub id: String,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub user: String,
    pub auth: SshAuth,
    /// SHA-256 fingerprint accepted by the user. Connections to any other key are refused.
    #[serde(default)]
    pub host_key: Option<String>,
    #[serde(default)]
    pub use_sudo: bool,
    #[serde(default)]
    pub sources: Vec<Source>,
    /// Minutes between file backups; `None` uses the global setting.
    #[serde(default)]
    pub interval_min: Option<u32>,
    #[serde(default = "yes")]
    pub enabled: bool,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum TlsMode {
    Disable,
    #[default]
    Prefer,
    /// Encrypted, certificate not verified (same meaning as libpq `require`).
    Require,
    VerifyFull,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Database {
    pub id: String,
    pub name: String,
    /// Reach the database through this server's SSH connection; `None` connects directly.
    #[serde(default)]
    pub server_id: Option<String>,
    /// Docker container that runs PostgreSQL on that server.
    #[serde(default)]
    pub container: Option<String>,
    pub host: String,
    pub port: u16,
    pub dbname: String,
    pub user: String,
    #[serde(default)]
    pub tls: TlsMode,
    #[serde(default)]
    pub interval_min: Option<u32>,
    #[serde(default = "yes")]
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Settings {
    pub backup_dir: PathBuf,
    pub files_interval_min: u32,
    pub db_interval_min: u32,
    /// Newest restore points always kept.
    pub keep_recent: u32,
    /// After those, one restore point per day for this many days.
    pub keep_daily: u32,
    pub max_file_mb: u32,
    pub paused: bool,
    pub close_to_tray: bool,
    pub notify_failures: bool,
    /// "auto", "es" or "en".
    pub language: String,
    pub pg_dump_path: String,
    /// Service compatible with the OpenAI API. Its key is in the secret store.
    pub ai_url: String,
    pub ai_model: String,
    #[serde(alias = "ai_ask_always", deserialize_with = "ask")]
    pub ai_ask: Ask,
}

/// When the assistant waits for the user.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Ask {
    /// Also before commands that only read.
    Always,
    #[default]
    Changes,
    /// Only before what could lose data, cut the access or show secrets.
    Never,
}

/// Version 0.1 kept a yes or no: whether to ask always.
fn ask<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Ask, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Saved {
        Old(bool),
        New(Ask),
    }
    Ok(match Saved::deserialize(d)? {
        Saved::Old(true) => Ask::Always,
        Saved::Old(false) => Ask::Changes,
        Saved::New(a) => a,
    })
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            backup_dir: PathBuf::new(),
            files_interval_min: 360,
            db_interval_min: 15,
            keep_recent: 24,
            keep_daily: 30,
            max_file_mb: 50,
            paused: false,
            close_to_tray: true,
            notify_failures: true,
            language: "auto".into(),
            pg_dump_path: String::new(),
            ai_url: String::new(),
            ai_model: String::new(),
            ai_ask: Ask::Changes,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Config {
    pub settings: Settings,
    pub servers: Vec<Server>,
    pub databases: Vec<Database>,
    pub mail: Vec<Account>,
}

fn yes() -> bool {
    true
}

impl Config {
    pub fn server(&self, id: &str) -> Result<&Server> {
        self.servers.iter().find(|s| s.id == id).ok_or_else(|| AppError::new(Code::NotFound, "Server not found"))
    }
    pub fn database(&self, id: &str) -> Result<&Database> {
        self.databases.iter().find(|d| d.id == id).ok_or_else(|| AppError::new(Code::NotFound, "Database not found"))
    }
    pub fn mail_account(&self, id: &str) -> Result<&Account> {
        self.mail.iter().find(|a| a.id == id).ok_or_else(|| AppError::new(Code::NotFound, "Account not found"))
    }
    pub fn validate(&self) -> Result<()> {
        for a in &self.mail {
            a.validate()?;
        }
        let bad = |m: &str| Err(AppError::new(Code::Invalid, m));
        let s = &self.settings;
        if s.files_interval_min == 0 || s.db_interval_min == 0 {
            return bad("The frequency must be at least 1 minute");
        }
        if s.keep_recent == 0 {
            return bad("Keep at least 1 restore point");
        }
        if !s.ai_url.is_empty() {
            crate::agent::parse_url(&s.ai_url)?;
        }
        if !s.backup_dir.is_absolute() {
            return bad("The backup folder must be an absolute path");
        }
        for x in &self.servers {
            if x.host.trim().is_empty() || x.user.trim().is_empty() || x.port == 0 || x.interval_min == Some(0) {
                return bad("Server host, user, port and frequency are required");
            }
            for src in &x.sources {
                if src.kind != SourceKind::DockerAuto && !src.path.starts_with('/') {
                    return bad("Folders on the server must start with /");
                }
                if src.kind == SourceKind::Projects && src.include.is_empty() {
                    return bad("Add at least one file name pattern");
                }
            }
        }
        for d in &self.databases {
            if d.dbname.trim().is_empty() || d.user.trim().is_empty() || d.port == 0 || d.interval_min == Some(0) {
                return bad("Database name, user, port and frequency are required");
            }
            if d.container.is_none() && d.host.trim().is_empty() {
                return bad("The database host is required");
            }
            if d.container.is_some() && d.server_id.is_none() {
                return bad("A container needs the server that runs it");
            }
        }
        Ok(())
    }
}

/// Reads JSON; a missing file is `None`, and a damaged one is an error rather than a silent reset.
pub fn read_json<T: DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    match fs::read(path) {
        Ok(b) => serde_json::from_slice(&b)
            .map(Some)
            .map_err(|e| AppError::new(Code::Corrupt, format!("{}: {e}", path.display()))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Writes through a temporary file, so an interrupted write never damages the previous content.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let dir = path.parent().ok_or_else(|| AppError::new(Code::Storage, "Invalid path"))?;
    fs::create_dir_all(dir)?;
    let tmp = path.with_extension(format!("tmp-{}", uuid::Uuid::new_v4().simple()));
    let mut f = fs::File::create(&tmp)?;
    let done = f.write_all(bytes).and_then(|_| f.sync_all());
    drop(f);
    if let Err(e) = done.and_then(|_| fs::rename(&tmp, path)) {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(())
}

pub fn write_json<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    write_atomic(path, &serde_json::to_vec_pretty(value)?)
}
