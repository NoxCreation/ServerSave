//! Updates of the system and of the images of the containers. Each one runs on the server by itself, one at a
//! time, and is taken up again wherever it is.
mod images;
mod system;

pub use images::{Container, Images, News, Plan as ImagePlan};
pub use system::{Change, Kind, Overview, Pending, Plan};

use crate::{
    engine::Engine,
    error::{AppError, Code, Result},
    ssh::Ssh,
    work::{told, Desk, Detached, Result as Told, Said, Seen, Shared, Teller},
};
use serde::{Deserialize, Serialize};
use std::sync::{Arc, LazyLock};

pub type Work = crate::work::Work<Action>;

/// Where everything lives on the server, and how patient it is. Tests change it.
#[derive(Debug, Clone)]
pub struct Place {
    pub state: String,
    pub etc: String,
    pub run: String,
    pub var: String,
    /// Looks at the lock of the package manager, every three seconds.
    pub waits: u32,
    /// Looks at the services after an update, every two seconds.
    pub checks: u32,
    /// Looks in a row at a container that has to be well, and the seconds between them.
    pub calm: u32,
    pub pause: u32,
}
impl Default for Place {
    fn default() -> Self {
        Self {
            state: "/var/lib/serversave/updates".into(),
            etc: "/etc".into(),
            run: "/var/run".into(),
            var: "/var".into(),
            waits: 300,
            checks: 45,
            calm: 6,
            pause: 2,
        }
    }
}
impl Place {
    fn lib(&self) -> String {
        format!("{}/lib", self.var)
    }
    fn job(&self) -> Detached {
        Detached { folder: format!("{}/work", self.state), unit: "serversave-update", stops: false }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Manager {
    Dnf,
    Apt,
}
impl Manager {
    fn named(name: &str) -> Option<Self> {
        match name {
            "dnf" => Some(Self::Dnf),
            "apt" => Some(Self::Apt),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "of", rename_all = "snake_case")]
pub enum Scope {
    All,
    Security,
    Chosen { packages: Vec<String> },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Action {
    /// `seal` is that of the plan the user saw. Anything else is not installed.
    System {
        scope: Scope,
        seal: String,
    },
    Container {
        name: String,
        seal: String,
    },
    /// From the image `current` to `previous`, the one it had before the last update.
    Back {
        name: String,
        current: String,
        previous: String,
    },
}

fn invalid(m: String) -> AppError {
    AppError::new(Code::Invalid, m)
}

fn accepted_scope(scope: &Scope) -> Result<()> {
    if let Scope::Chosen { packages } = scope {
        if packages.is_empty() || packages.len() > 1000 {
            return Err(invalid("Choose between 1 and 1000 packages".into()));
        }
        if let Some(bad) = packages.iter().find(|p| !system::is_package(p)) {
            return Err(invalid(format!("Invalid package name: {bad}")));
        }
    }
    Ok(())
}

fn accepted(action: &Action) -> Result<()> {
    let sealed = |s: &str| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit());
    let seen = match action {
        Action::Container { name, .. } | Action::Back { name, .. } if !images::is_container(name) => {
            return Err(invalid(format!("Invalid container name: {name}")))
        }
        Action::System { scope, seal } => {
            accepted_scope(scope)?;
            sealed(seal)
        }
        Action::Container { seal, .. } => sealed(seal),
        Action::Back { current, previous, .. } => images::is_image(current) && images::is_image(previous),
    };
    seen.then_some(()).ok_or_else(|| invalid("Look at what would change first".into()))
}

static DESK: LazyLock<Desk<Action>> = LazyLock::new(|| Desk::new("Another update is still running on this server"));

fn step(line: &[String]) -> Option<Said> {
    system::step(line).or_else(|| images::step(line))
}

fn ending(action: &Action, s: &Seen, tell: &Teller<Action>) -> Told<Said> {
    match action {
        Action::System { .. } => system::ending(s, tell),
        Action::Container { name, .. } => images::ending(name, false, s, tell),
        Action::Back { name, .. } => images::ending(name, true, s, tell),
    }
}

/// What is written next to the operation, to know it again.
#[derive(Serialize, Deserialize)]
struct Note {
    id: String,
    action: Action,
}

fn begin(
    engine: &Arc<Engine>,
    server: &str,
    place: &Place,
    action: Action,
) -> Result<(Shared<Action>, tokio::task::JoinHandle<()>)> {
    accepted(&action)?;
    let (e, s, p, a) = (engine.clone(), server.to_string(), place.clone(), action.clone());
    DESK.begin(engine, server, action, |tell| async move {
        let ssh = e.ssh(&s).await?;
        let work = match &a {
            Action::System { scope, seal } => system::script(&p, system::manager(&ssh, &p).await?, scope, seal),
            Action::Container { name, seal } => images::update(&ssh, &p, name, seal).await?,
            Action::Back { name, current, previous } => images::back(&ssh, &p, name, current, previous).await?,
        };
        let note = Note { id: uuid::Uuid::new_v4().to_string(), action: a.clone() };
        let note = serde_json::to_string(&note).map_err(AppError::from)?;
        let seen = p.job().run(&e, &s, &tell, (&note, &work), step).await?;
        ending(&a, &seen, &tell)
    })
}

pub fn start(engine: &Arc<Engine>, server: &str, place: &Place, action: Action) -> Result<Work> {
    let (work, _) = begin(engine, server, place, action)?;
    let work = work.lock().unwrap().clone();
    Ok(work)
}

/// The operation in progress on a server, or the last one since ServerSave started.
pub fn work(engine: &Engine, server: &str) -> Result<Option<Work>> {
    DESK.work(engine, server)
}

/// Starts an operation, waits for it and tells it.
pub async fn run(engine: &Arc<Engine>, server: &str, place: &Place, action: Action) -> Result<String> {
    told(begin(engine, server, place, action)?).await
}

/// Follows again an update that went on while ServerSave was closed.
pub async fn pick_up(engine: &Arc<Engine>, server: &str, place: &Place) -> Result<()> {
    let (e, s, job) = (engine.clone(), server.to_string(), place.job());
    let known = |meta: &str| serde_json::from_str::<Note>(meta).ok().map(|n| n.action);
    let follow = |action, tell: Teller<Action>| async move {
        let seen = job.follow(&e, &s, &tell, step).await?;
        ending(&action, &seen, &tell)
    };
    DESK.pick_up(engine, server, &place.job(), known, follow).await
}

/// What is pending. With `fresh` it asks the repositories, which takes longer.
pub async fn overview(engine: &Arc<Engine>, server: &str, place: &Place, fresh: bool) -> Result<Overview> {
    let ssh = engine.ssh(server).await?;
    // First, so an update that goes on is seen at once. Without root it fails, and the list is still useful.
    let _ = pick_up(engine, server, place).await;
    system::overview(&ssh, place, fresh).await
}

/// Exactly what would be installed, changed and removed.
pub async fn plan(ssh: &Ssh, place: &Place, scope: &Scope) -> Result<Plan> {
    accepted_scope(scope)?;
    system::plan(ssh, place, scope).await
}

pub async fn images(ssh: &Ssh, place: &Place, fresh: bool) -> Result<Images> {
    images::list(ssh, place, fresh).await
}

pub async fn image_plan(ssh: &Ssh, place: &Place, name: &str) -> Result<ImagePlan> {
    if !images::is_container(name) {
        return Err(invalid(format!("Invalid container name: {name}")));
    }
    images::plan(ssh, place, name).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_becomes_an_option_or_shell() {
        let chosen = |p: &str| accepted_scope(&Scope::Chosen { packages: vec![p.into()] });
        for good in ["openssl", "libstdc++6", "docker-ce-cli", "libc6:amd64", "python3.11"] {
            assert!(chosen(good).is_ok(), "{good}");
        }
        for bad in
            ["", "-y", "--allowerasing", "a b", "a;reboot", "$(x)", "a*", "/tmp/x.rpm", "a=1", "a/b", "a\nb", "@core"]
        {
            assert!(chosen(bad).is_err(), "{bad}");
        }
        assert!(accepted_scope(&Scope::Chosen { packages: vec![] }).is_err());
        assert!(accepted(&Action::System { scope: Scope::All, seal: "'; reboot".into() }).is_err());
        assert!(accepted(&Action::System { scope: Scope::All, seal: "a".repeat(64) }).is_ok());
        for bad in ["", "-f", "a b", "a;b", "a/b", "$(x)"] {
            assert!(accepted(&Action::Container { name: bad.into(), seal: "a".repeat(64) }).is_err(), "{bad}");
            let (current, previous) = ("sha256:a".into(), "sha256:b".into());
            assert!(accepted(&Action::Back { name: bad.into(), current, previous }).is_err(), "{bad}");
        }
        assert!(accepted(&Action::Container { name: "a".into(), seal: "x".into() }).is_err());
        let back = |to: &str| Action::Back { name: "a".into(), current: "sha256:a".into(), previous: to.into() };
        assert!(accepted(&back("sha256:b")).is_ok() && accepted(&back("web:1")).is_err());
    }
}
