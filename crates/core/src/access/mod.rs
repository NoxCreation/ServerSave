//! Who can enter a server over SSH: keys, sign-ins, the settings of sshd and fail2ban. What could lock
//! everyone out goes in two steps, and the server itself undoes it unless the user confirms in time.
mod doors;
mod flow;
mod jail;
mod keys;
mod logins;
mod sshd;

pub use jail::{Bans, Jail, JailState};
pub use keys::{is_private, Key, Keys, User};
pub use logins::{Attempts, SignIn, Visits};
pub use sshd::Settings;

use crate::{
    config::{Server, SshAuth},
    engine::Engine,
    error::{AppError, Code, Result},
    firewall::{self, guard},
    ssh::{q, Output, Ssh},
    work::{self, Desk, Shared, NOT_ROOT, START},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    sync::{Arc, LazyLock, Mutex},
};

pub type Work = work::Work<Action>;

/// Where everything lives on the server. Tests change it.
#[derive(Debug, Clone)]
pub struct Place {
    pub etc: String,
    pub run: String,
    pub logs: String,
    /// Seconds that the user has to confirm.
    pub wait: u32,
    /// Seconds that ServerSave has to finish once the user confirmed.
    pub finish: u32,
}
impl Default for Place {
    fn default() -> Self {
        Self { etc: "/etc".into(), run: "/run".into(), logs: "/var/log".into(), wait: 600, finish: 90 }
    }
}
impl Place {
    fn guard(&self, seconds: u32) -> firewall::Place {
        firewall::Place { etc: self.etc.clone(), seconds }
    }
    fn start(&self) -> String {
        format!("{START}etc={}; run={}; logs={}\n", q(&self.etc), q(&self.run), q(&self.logs))
    }
}

/// A change that the server undoes unless it is confirmed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Change {
    Port { from: u16, to: u16 },
    Passwords { on: bool },
    Root { value: String },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Action {
    /// Listens on a second port. The old one is only closed by `Confirm`.
    Port {
        to: u16,
    },
    Passwords {
        on: bool,
    },
    /// `yes`, `prohibit-password` or `no`.
    Root {
        value: String,
    },
    Confirm {
        token: String,
    },
    Undo {
        token: String,
    },
    /// Installs fail2ban with the jail of SSH on.
    Install {
        /// Never bans the address that ServerSave comes from.
        spare: bool,
    },
    Jail {
        jail: Jail,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    Waiting,
    Undoing,
    /// Everything is as it was.
    Undone,
    /// The server could not put it back.
    Stuck,
}

#[derive(Debug, Clone, Serialize)]
pub struct Waiting {
    pub token: String,
    pub change: Change,
    pub stage: Stage,
    /// Seconds until the server undoes it.
    pub left: i64,
    /// When it was undone.
    pub at: Option<DateTime<Utc>>,
}

#[derive(Debug, Default, Serialize)]
pub struct Overview {
    /// Without it nothing can be read.
    pub root: bool,
    pub settings: Settings,
    /// How ServerSave enters.
    pub user: String,
    pub port: u16,
    pub password: bool,
    pub waiting: Option<Waiting>,
    /// Repositories whose automatic deploys enter this server, with the port that GitHub keeps.
    pub deploys: Vec<String>,
}

fn invalid(m: impl Into<String>) -> AppError {
    AppError::new(Code::Invalid, m)
}

/// The entries of ServerSave that are the same server.
fn same<'a>(all: &'a [Server], s: &'a Server) -> impl Iterator<Item = &'a Server> {
    all.iter().filter(|x| x.host.eq_ignore_ascii_case(&s.host) && x.port == s.port)
}

/// Runs a script that begins with `Place::start`.
async fn script(ssh: &Ssh, place: &Place, body: &str) -> Result<Output> {
    let out = ssh.exec(&format!("{}{body}", place.start())).await?;
    if out.code == NOT_ROOT {
        return Err(work::no_root().into());
    }
    Ok(out)
}

/// `key value value` lines, with the values in base64.
fn fields(text: &str) -> Vec<(&str, Vec<String>)> {
    text.lines()
        .filter(|l| !l.is_empty())
        .map(|l| {
            let mut w = l.split(' ');
            (w.next().unwrap_or(""), w.map(work::plain).collect())
        })
        .collect()
}

/// The address that this connection comes from. `sudo` takes the variable away, but its own process keeps it.
const ME: &str = r#"me() {
  c=${SSH_CONNECTION:-}; if [ -z "$c" ]; then c=$(tr '\0' '\n' < "/proc/$PPID/environ" 2>/dev/null | sed -n 's/^SSH_CONNECTION=//p'); fi
  printf %s "${c%% *}"
}
"#;

fn waiting_in(text: &str) -> Option<Waiting> {
    let value = |k: &str| text.lines().find_map(|l| l.strip_prefix(k)?.strip_prefix(' ')).unwrap_or("");
    let token = value("token");
    if token.len() != 32 || !token.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let stage = match (value("undone"), value("undoing")) {
        ("0", _) => Stage::Undone,
        ("", "") => Stage::Waiting,
        ("", _) => Stage::Undoing,
        _ => Stage::Stuck,
    };
    Some(Waiting {
        token: token.into(),
        change: serde_json::from_str(&work::plain(value("about"))).ok()?,
        stage,
        left: value("left").parse::<i64>().unwrap_or(0).max(0),
        at: value("at").parse().ok().and_then(|s| DateTime::from_timestamp(s, 0)),
    })
}

async fn waiting(ssh: &Ssh, place: &Place) -> Result<Option<Waiting>> {
    Ok(waiting_in(&guard::waiting(ssh, &place.guard(place.wait)).await?))
}

pub async fn overview(engine: &Engine, server: &str, place: &Place) -> Result<Overview> {
    let config = engine.config();
    let s = config.server(server)?;
    let ssh = engine.ssh(server).await?;
    let base = Overview {
        user: s.user.clone(),
        port: s.port,
        password: s.auth == SshAuth::Password,
        deploys: deploys(engine, server).into_iter().map(|(_, r)| r).collect(),
        ..Default::default()
    };
    let (state, waits) = tokio::join!(sshd::read(&ssh, place), waiting(&ssh, place));
    match state {
        Ok(state) => Ok(Overview { root: true, settings: state.settings, waiting: waits?, ..base }),
        Err(e) if e.code == Code::Forbidden => Ok(base),
        Err(e) => Err(e),
    }
}

/// Automatic deploys that enter a server, as identifier and repository.
fn deploys(engine: &Engine, server: &str) -> Vec<(String, String)> {
    let github = crate::github::GitHub::new(engine.secrets.clone(), None);
    let all = github.and_then(|g| g.deploys(engine)).unwrap_or_default();
    all.into_iter().filter(|d| d.plan.server_id == server).map(|d| (d.id, d.plan.repository)).collect()
}

pub async fn keys(engine: &Engine, server: &str, place: &Place) -> Result<Keys> {
    keys::overview(engine, server, place).await
}
/// Adds a public key to a user. Says where the previous version of the file is.
pub async fn add_key(engine: &Engine, server: &str, place: &Place, user: &str, text: &str) -> Result<String> {
    keys::add(engine, server, place, user, text).await
}
pub async fn revoke_key(
    engine: &Engine,
    server: &str,
    place: &Place,
    user: &str,
    path: &str,
    print: &str,
) -> Result<String> {
    keys::revoke(engine, server, place, user, path, print).await
}
pub async fn visits(ssh: &Ssh, place: &Place) -> Result<Visits> {
    logins::read(ssh, place).await
}
pub async fn bans(ssh: &Ssh, place: &Place) -> Result<Bans> {
    jail::read(ssh, place).await
}
/// Bans an address by hand, or lets it in again.
pub async fn ban(ssh: &Ssh, place: &Place, jail: &str, address: &str, on: bool) -> Result<()> {
    jail::ban(ssh, place, jail, address, on).await
}
/// Forgets that the server undid a change, once the user read it.
pub async fn seen(ssh: &Ssh, place: &Place, token: &str) -> Result<()> {
    guard::seen(ssh, &place.guard(place.wait), checked(token)?).await
}

fn checked(token: &str) -> Result<&str> {
    let ok = token.len() == 32 && token.chars().all(|c| c.is_ascii_hexdigit());
    ok.then_some(token).ok_or_else(|| invalid("Invalid identifier"))
}

/// Refuses what is wrong before anything starts.
fn accepted(action: Action) -> Result<Action> {
    match &action {
        Action::Port { to: 0 } => return Err(invalid("Invalid port: 0")),
        Action::Root { value } if !matches!(value.as_str(), "yes" | "prohibit-password" | "no") => {
            return Err(invalid(format!("Invalid value: {value}")))
        }
        Action::Confirm { token } | Action::Undo { token } => drop(checked(token)?),
        Action::Jail { jail } => jail.check()?,
        _ => {}
    }
    Ok(action)
}

static DESK: LazyLock<Desk<Action>> =
    LazyLock::new(|| Desk::new("Another change to the SSH access is still running on this server"));
/// The desk goes by address and port, and changing the port is what happens here.
static LAST: LazyLock<Mutex<HashMap<std::path::PathBuf, Shared<Action>>>> = LazyLock::new(Mutex::default);

fn begin(
    engine: &Arc<Engine>,
    server: &str,
    place: &Place,
    action: Action,
) -> Result<(Shared<Action>, tokio::task::JoinHandle<()>)> {
    let action = accepted(action)?;
    let (e, s, p, a) = (engine.clone(), server.to_string(), place.clone(), action.clone());
    let job = DESK.begin(engine, server, action, |tell| async move { flow::Flow::new(e, s, p, tell).run(a).await })?;
    LAST.lock().unwrap().insert(engine.file(server), job.0.clone());
    Ok(job)
}

pub fn start(engine: &Arc<Engine>, server: &str, place: &Place, action: Action) -> Result<Work> {
    let (work, _) = begin(engine, server, place, action)?;
    let work = work.lock().unwrap().clone();
    Ok(work)
}

/// The operation in progress on a server, or the last one since ServerSave started.
pub fn work(engine: &Engine, server: &str) -> Result<Option<Work>> {
    let last = LAST.lock().unwrap().get(&engine.file(server)).map(|w| w.lock().unwrap().clone());
    let here = DESK.work(engine, server)?;
    Ok([last, here].into_iter().flatten().max_by_key(|w| w.started))
}

/// Starts an operation, waits for it and tells it.
pub async fn run(engine: &Arc<Engine>, server: &str, place: &Place, action: Action) -> Result<String> {
    work::told(begin(engine, server, place, action)?).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{prelude::BASE64_STANDARD, Engine as _};

    #[test]
    fn what_waits_on_the_server_is_read_back() {
        let token = "0123456789abcdef0123456789abcdef";
        let about = BASE64_STANDARD.encode(r#"{"kind":"port","from":22,"to":2222}"#);
        let text = format!("token {token}\nabout {about}\nleft 431\n");
        let w = waiting_in(&text).unwrap();
        assert_eq!((w.stage, w.left, w.change), (Stage::Waiting, 431, Change::Port { from: 22, to: 2222 }));
        let done = waiting_in(&format!("{text}undone 0\nat 1767000000\n")).unwrap();
        assert!(done.stage == Stage::Undone && done.at.is_some());
        assert_eq!(waiting_in(&format!("{text}undone 1\n")).unwrap().stage, Stage::Stuck);
        assert_eq!(waiting_in(&format!("{text}undoing 1\n")).unwrap().stage, Stage::Undoing);
        assert!(waiting_in("").is_none());
        assert!(waiting_in(&text.replace(token, "../../../../etc/passwd.........x")).is_none());
        assert!(waiting_in(&format!("token {token}\nabout ZWNobw==\nleft 1\n")).is_none());
    }

    #[test]
    fn wrong_orders_never_start() {
        assert!(accepted(Action::Port { to: 0 }).is_err());
        for bad in ["", "without-password", "yes\nPort 1", "No"] {
            assert!(accepted(Action::Root { value: bad.into() }).is_err(), "{bad}");
        }
        for bad in ["", "x", "$(reboot)$(reboot)$(reboot)$(reb)"] {
            assert!(accepted(Action::Confirm { token: bad.into() }).is_err(), "{bad}");
        }
    }
}
