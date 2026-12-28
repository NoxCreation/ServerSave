use serde::Serialize;

pub type Result<T, E = AppError> = std::result::Result<T, E>;

/// Stable machine-readable causes. The UI translates the code and shows `detail` as is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Code {
    Network,
    Auth,
    HostKeyUnknown,
    HostKeyChanged,
    Remote,
    Database,
    Storage,
    Invalid,
    NotFound,
    Busy,
    TargetNotEmpty,
    Corrupt,
    /// The AI service.
    Ai,
    /// Hostinger, Cloudflare or GitHub.
    Cloud,
    /// The token of GitHub lacks a permission. The detail says which one.
    Permission,
    /// The user of the server is not allowed to do that.
    Forbidden,
    /// A change to the firewall that the server took back.
    Undone,
    /// What was going to change is no longer as it was shown.
    Changed,
    /// Something a mail server refused.
    Mail,
    /// A message that was handed over, without knowing whether the server took it.
    Unsure,
    /// A certificate that nobody vouches for. The detail is its fingerprint.
    Certificate,
}

#[derive(Debug, Clone, Serialize, thiserror::Error)]
#[error("{detail}")]
pub struct AppError {
    pub code: Code,
    pub detail: String,
}

impl AppError {
    pub fn new(code: Code, detail: impl Into<String>) -> Self {
        Self { code, detail: detail.into() }
    }
    pub fn is_network(&self) -> bool {
        self.code == Code::Network
    }
}

impl From<std::io::Error> for AppError {
    fn from(e: std::io::Error) -> Self {
        let code = if e.kind() == std::io::ErrorKind::InvalidData { Code::Corrupt } else { Code::Storage };
        Self::new(code, e.to_string())
    }
}
impl From<serde_json::Error> for AppError {
    fn from(e: serde_json::Error) -> Self {
        Self::new(Code::Corrupt, e.to_string())
    }
}
impl From<russh::Error> for AppError {
    fn from(e: russh::Error) -> Self {
        Self::new(Code::Network, format!("SSH: {e}"))
    }
}
impl From<tokio::task::JoinError> for AppError {
    fn from(e: tokio::task::JoinError) -> Self {
        Self::new(Code::Storage, format!("Background task failed: {e}"))
    }
}
impl From<tokio_postgres::Error> for AppError {
    fn from(e: tokio_postgres::Error) -> Self {
        if let Some(db) = e.as_db_error() {
            // Class 28 is invalid authorization; 08 and 57P are lost connections and restarts.
            let state = db.code().code();
            let code = match state {
                s if s.starts_with("28") => Code::Auth,
                s if s.starts_with("57P") || s.starts_with("08") => Code::Network,
                _ => Code::Database,
            };
            return Self::new(code, format!("PostgreSQL: {} ({state})", db.message()));
        }
        let mut detail = e.to_string();
        let mut network = e.is_closed();
        let mut source = std::error::Error::source(&e);
        while let Some(s) = source {
            network |= s.is::<std::io::Error>();
            detail = format!("{detail}: {s}");
            source = s.source();
        }
        Self::new(if network { Code::Network } else { Code::Database }, format!("PostgreSQL: {detail}"))
    }
}
