//! Known vulnerabilities, bad configuration and forgotten secrets, looked for with Trivy on the server itself.
//! The results stay there, in a folder of root, and the value of a secret never gets out of this module.
mod report;
mod scripts;

pub use report::{Counts, Finding, Ignored, Kind, Report, Severity, Summary};

use crate::{
    engine::Engine,
    error::{AppError, Code, Result},
    ssh::{q, Ssh},
    work::{no_root, plain, say, told, Desk, Detached, Fault, Result as Told, Said, Seen, Shared, Teller, NOT_ROOT},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::sync::{Arc, LazyLock};

pub type Work = crate::work::Work<Action>;

/// The key of the official repository since April of 2026, as a sha256 of its file. Its fingerprint is
/// 825A D903 6F7C 850E 6A6F ED49 35B8 ACA4 4FD9 CA9F.
const KEY_SEAL: &str = "067f4782e5f2a736710c5256a9695c3ccb4731727a6118da8d8f532be97ecb39";
/// Versions that somebody else published in the name of Trivy in March of 2026, to steal credentials.
const STOLEN: [&str; 3] = ["0.69.4", "0.69.5", "0.69.6"];
/// Summaries that one look at the screen makes again.
const SUMMARIES: usize = 8;
const GONE: u32 = 86;
const TOO_BIG: u32 = 87;
const CHANGED: u32 = 88;

/// Where everything lives on the server. Tests change it.
#[derive(Debug, Clone)]
pub struct Place {
    pub state: String,
    pub etc: String,
    pub proc: String,
    /// The program, always the one of the package.
    pub trivy: String,
    /// Where the packages of the system are looked for.
    pub root: String,
    /// Megabytes that have to be free to install it or to look for the first time.
    pub room: u32,
}
impl Default for Place {
    fn default() -> Self {
        Self {
            state: "/var/lib/serversave/trivy".into(),
            etc: "/etc".into(),
            proc: "/proc".into(),
            trivy: "/usr/bin/trivy".into(),
            root: "/".into(),
            room: 2500,
        }
    }
}
impl Place {
    /// An installation is never cut halfway. A scan can be stopped at any moment.
    fn job(&self, stops: bool) -> Detached {
        Detached { folder: format!("{}/work", self.state), unit: "serversave-scan", stops }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Target {
    Image {
        name: String,
    },
    /// The images of all the containers that run.
    Running,
    System,
    Folder {
        path: String,
    },
}

/// What is looked for. The packages of the system only have vulnerabilities.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Checks {
    pub vulnerabilities: bool,
    pub configuration: bool,
    pub secrets: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Action {
    Install,
    Uninstall,
    Database,
    Scan { target: Target, checks: Checks },
}
impl Action {
    fn stops(&self) -> bool {
        matches!(self, Self::Scan { .. } | Self::Database)
    }
}

fn invalid(m: impl Into<String>) -> AppError {
    AppError::new(Code::Invalid, m)
}

fn accepted(action: &Action) -> Result<()> {
    let Action::Scan { target, checks } = action else { return Ok(()) };
    if !(checks.vulnerabilities || checks.configuration || checks.secrets) {
        return Err(invalid("Choose at least one thing to look for"));
    }
    match target {
        Target::Image { name } => crate::docker::checked(name).map(drop),
        Target::Folder { path } => match crate::remote::checked(path)?.as_str() {
            "/" => Err(invalid("Choose a folder inside the server, not all of it")),
            p if p.contains(['\n', '\r']) => Err(invalid("Invalid path")),
            _ => Ok(()),
        },
        _ => Ok(()),
    }
}

fn is_key(key: &str) -> Result<()> {
    let ok = key.len() == 24 && key.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    ok.then_some(()).ok_or_else(|| invalid("Unknown result"))
}

static DESK: LazyLock<Desk<Action>> =
    LazyLock::new(|| Desk::new("Trivy is still working on this server. Wait for it to end, or stop it."));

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
        let work = scripts::work(&p, &a)?;
        let note = Note { id: uuid::Uuid::new_v4().to_string(), action: a.clone() };
        let note = serde_json::to_string(&note).map_err(AppError::from)?;
        let seen = p.job(a.stops()).run(&e, &s, &tell, (&note, &work), scripts::step).await?;
        finish(&e, &s, &p, &a, &seen, &tell).await
    })
}

/// Counts what each scan found, so that the screen opens at once, and tells how it ended.
async fn finish(
    engine: &Arc<Engine>,
    server: &str,
    place: &Place,
    action: &Action,
    seen: &Seen,
    tell: &Teller<Action>,
) -> Told<Said> {
    let (mut found, mut uncounted) = (Counts { whole: true, ..Default::default() }, 0);
    for key in seen.all("done").filter_map(|v| v.first()) {
        // Without connection it is counted the next time that somebody looks.
        let counted = match engine.ssh(server).await {
            Ok(ssh) => summarize(&ssh, place, key).await,
            Err(e) => Err(e),
        };
        match counted {
            Ok(s) => {
                found.add(&s.counts);
                found.whole &= !s.partial;
            }
            Err(_) => uncounted += 1,
        }
    }
    scripts::ending(action, seen, &found, uncounted, tell)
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

fn known(meta: &str) -> Option<Action> {
    serde_json::from_str::<Note>(meta).ok().map(|n| n.action)
}

/// Follows again what went on while ServerSave was closed.
pub async fn pick_up(engine: &Arc<Engine>, server: &str, place: &Place) -> Result<()> {
    let (e, s, p) = (engine.clone(), server.to_string(), place.clone());
    let follow = |action: Action, tell: Teller<Action>| async move {
        let seen = p.job(action.stops()).follow(&e, &s, &tell, scripts::step).await?;
        finish(&e, &s, &p, &action, &seen, &tell).await
    };
    DESK.pick_up(engine, server, &place.job(true), known, follow).await
}

/// Stops the scan in progress. The server says what it is doing, and an installation is left alone.
pub async fn stop(ssh: &Ssh, place: &Place) -> Result<()> {
    let job = place.job(true);
    match job.look(ssh, u64::MAX >> 1).await? {
        Some(s) if s.live && s.code.is_none() => match known(&s.meta) {
            Some(a) if a.stops() => {
                job.stop(ssh).await?;
                rooted(ssh.exec(&format!("{}rm -rf \"$state/work/tmp\"", scripts::head(place, true))).await?).map(drop)
            }
            _ => Err(Fault::from(say("An installation is not stopped halfway. It ends by itself.", &[])).into()),
        },
        _ => Ok(()),
    }
}

/// One thing that was scanned.
#[derive(Debug, Clone, Serialize)]
pub struct Scanned {
    pub key: String,
    /// `image`, `system` or `folder`.
    pub kind: String,
    pub name: String,
    pub at: Option<DateTime<Utc>>,
    /// Missing when nobody counted it yet.
    pub summary: Option<Summary>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Running {
    pub name: String,
    pub image: String,
    /// ServerSave can update it: it belongs to a project of Compose.
    pub updates: bool,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Overview {
    pub root: bool,
    pub system: String,
    pub version: Option<String>,
    /// It is one of those that were published by an attacker.
    pub stolen: bool,
    /// One that somebody copied by hand. It is not used.
    pub foreign: Option<String>,
    /// ServerSave installed it, so it can also remove it.
    pub ours: bool,
    /// `dnf` or `apt`, when the official repository has it for this machine.
    pub installer: Option<String>,
    /// When the list of known vulnerabilities was made.
    pub database: Option<DateTime<Utc>>,
    /// That list is on the server, even when its date is not known.
    pub listed: bool,
    /// In megabytes. The list and the images that are looked at need room.
    pub memory: Option<u64>,
    pub disk: Option<u64>,
    pub cache: Option<u64>,
    /// Docker told which containers run.
    pub docker: bool,
    pub images: Vec<String>,
    pub containers: Vec<Running>,
    pub scanned: Vec<Scanned>,
    pub ignored: Vec<Ignored>,
    /// What could not be read. An empty list because of it does not mean that there is nothing.
    pub unread: Vec<Said>,
}

/// A package adds its own number to the version, such as `0.69.4-1`.
fn is_stolen(version: &str) -> bool {
    STOLEN.iter().any(|s| version.strip_prefix(s).is_some_and(|r| r.is_empty() || r.starts_with(['-', '+', '~'])))
}

/// The list of accepted findings, when it can be understood.
fn accepted_ones(text: &str) -> Option<Vec<Ignored>> {
    if text.trim().is_empty() {
        return Some(vec![]);
    }
    serde_json::from_str(text).ok()
}

fn rooted(out: crate::ssh::Output) -> Result<crate::ssh::Output> {
    match out.code {
        NOT_ROOT => Err(no_root().into()),
        GONE => Err(AppError::new(Code::NotFound, "This result is no longer on the server")),
        TOO_BIG => Err(invalid("This result is too large to open here")),
        CHANGED => Err(AppError::new(Code::Changed, "The list of accepted findings changed. Look again.")),
        _ => out.ok(),
    }
}

pub async fn overview(engine: &Arc<Engine>, server: &str, place: &Place) -> Result<Overview> {
    let ssh = engine.ssh(server).await?;
    // Without root it fails, and what can be known is still said.
    let _ = pick_up(engine, server, place).await;
    let text = ssh.exec(&scripts::overview(place)).await?.ok()?.text();
    let get = |k: &str| {
        let line = text.lines().find_map(|l| l.strip_prefix(k)?.strip_prefix(' '));
        line.map(plain).unwrap_or_default().trim().to_string()
    };
    let some = |k: &str| Some(get(k)).filter(|v| !v.is_empty());
    let mut o = Overview {
        root: get("root") == "yes",
        system: get("system"),
        version: some("version"),
        foreign: some("foreign"),
        ours: get("ours") == "yes",
        installer: some("installer"),
        database: DateTime::parse_from_rfc3339(&get("database")).ok().map(|d| d.to_utc()),
        memory: get("memory").parse().ok(),
        disk: get("disk").parse().ok(),
        cache: get("cache").parse().ok(),
        docker: get("docker") == "yes",
        images: get("images").lines().filter(|i| crate::docker::checked(i).is_ok()).map(String::from).collect(),
        containers: get("containers").lines().filter_map(running).collect(),
        listed: get("listed") == "yes",
        ..Default::default()
    };
    match accepted_ones(&get("ignored")) {
        Some(all) => o.ignored = all,
        None => o.unread.push(say("The list of accepted findings", &[])),
    }
    for what in text.lines().filter_map(|l| l.strip_prefix("unread ")).map(plain) {
        o.unread.push(match what.as_str() {
            "containers" => say("The containers that run now, because Docker does not answer", &[]),
            _ => say("The images of Docker", &[]),
        });
    }
    o.stolen = o.version.as_deref().is_some_and(is_stolen);
    let mut left = SUMMARIES;
    for line in text.lines().filter_map(|l| l.strip_prefix("scanned ")) {
        let Some(mut s) = scanned(&plain(line)) else { continue };
        if s.summary.is_none() && left > 0 {
            left -= 1;
            s.summary = summarize(&ssh, place, &s.key).await.ok();
        }
        o.scanned.push(s);
    }
    Ok(o)
}

fn running(line: &str) -> Option<Running> {
    let mut w = line.split(' ');
    let (name, image, updates) = (w.next()?, w.next()?, w.next() == Some("yes"));
    Some(Running { name: name.trim_start_matches('/').into(), image: image.into(), updates })
}

/// Key, moment, kind, name and, from there on, the summary.
fn scanned(text: &str) -> Option<Scanned> {
    let mut l = text.splitn(5, '\n');
    let (key, at, kind, name) = (l.next()?, l.next()?, l.next()?, l.next()?);
    is_key(key).ok()?;
    Some(Scanned {
        key: key.into(),
        at: at.parse().ok().and_then(|s| DateTime::from_timestamp(s, 0)),
        kind: kind.into(),
        name: name.into(),
        summary: l.next().and_then(|s| serde_json::from_str(s).ok()),
    })
}

/// The result of a target, and the one before to know what changed.
async fn read(ssh: &Ssh, place: &Place, key: &str) -> Result<Report> {
    is_key(key)?;
    let head = format!("{}t={}\n", scripts::head(place, true), q(&format!("{}/targets/{key}", place.state)));
    let limit = report::PACKED;
    let get = async |file: &str| {
        let script = format!(
            r#"{head}f="$t/{file}"; [ -f "$f" ] || exit {GONE}; [ "$(wc -c < "$f")" -le {limit} ] || exit {TOO_BIG}; cat "$f""#
        );
        rooted(ssh.exec(&script).await?)
    };
    let last = get("last.json.gz").await?.stdout;
    let (before, mut blind) = match get("previous.json.gz").await {
        Ok(o) => (Some(o.stdout), false),
        Err(e) => (None, e.code != Code::NotFound),
    };
    let about = r#"for f in about looked previous.looked; do say "$f" "$(cat "$t/$f" 2>/dev/null)"; done; say ignored "$(cat "$state/ignored" 2>/dev/null)""#;
    let text = rooted(ssh.exec(&format!("{head}{about}")).await?)?.text();
    let field = |k: &str| {
        let line = text.lines().find_map(|l| l.strip_prefix(k)?.strip_prefix(' '));
        line.map(plain).unwrap_or_default()
    };
    let words = |k: &str| field(k).trim().split(',').filter(|w| !w.is_empty()).map(String::from).collect();
    let (mut looked, mut looked_before): (Vec<String>, Vec<String>) = (words("looked"), words("previous.looked"));
    let old = looked.iter().find_map(|w| w.strip_prefix("old=").map(String::from));
    looked.retain(|w| !w.starts_with("old="));
    looked_before.retain(|w| !w.starts_with("old="));
    let accepted = accepted_ones(&field("ignored"));
    let settled = accepted.is_some();
    let ignored = accepted.unwrap_or_default();
    // It can take a second with a large image.
    let made = tokio::task::spawn_blocking(move || {
        let before = before.as_deref().map(|packed| report::Kept { packed, looked: looked_before });
        report::read(report::Kept { packed: &last, looked }, before, &ignored)
    });
    let mut r = made.await.map_err(|e| AppError::new(Code::Remote, e.to_string()))??;
    let about = field("about");
    let (kind, name) = about.split_once('\n').unwrap_or((&about, ""));
    (r.key, r.kind, r.name) = (key.into(), kind.into(), name.into());
    blind |= r.blind;
    r.settled = settled;
    let has = |class: &str| r.classes.iter().any(|c| c == class);
    let asked = |what: &str| r.summary.looked.iter().any(|l| l == what);
    let mut missing = vec![];
    if asked("vuln") && kind == "folder" && !has("lang-pkgs") {
        missing.push(say(
            "There is no list of libraries that Trivy knows, such as package-lock.json, so no library was checked.",
            &[],
        ));
    }
    if asked("vuln") && kind != "folder" && !has("os-pkgs") {
        missing.push(say("Trivy said nothing about the packages of the system inside: it does not know that system, or there are none.", &[]));
    }
    if asked("misconfig") && kind == "folder" && !has("config") {
        missing.push(say(
            "There is no configuration file that Trivy knows, such as a Dockerfile, so no option was checked.",
            &[],
        ));
    }
    if asked("nojava") {
        missing.push(say("Programs of Java were left out, because their list needs 6 GB free on the disk.", &[]));
    }
    if let Some(old) = old.filter(|_| asked("vuln")) {
        let day = old.get(..10).unwrap_or("?");
        missing.push(say("The list of known vulnerabilities could not be updated. The one from {0} was used.", &[day]));
    }
    if r.cut {
        missing.push(say(
            "The result is so large, or so odd, that part of it was not read. There is more than what is counted here.",
            &[],
        ));
    }
    r.summary.partial = !missing.is_empty();
    if blind {
        missing.push(say("The result before this one cannot be read, so it is not known what changed.", &[]));
    }
    if !settled {
        missing.push(say("The list of accepted findings cannot be read, so all of them are counted.", &[]));
    }
    r.notes = missing;
    Ok(r)
}

/// Counts a result and leaves the count next to it.
async fn summarize(ssh: &Ssh, place: &Place, key: &str) -> Result<Summary> {
    let r = read(ssh, place, key).await?;
    let s = r.summary;
    if !r.settled {
        return Ok(s);
    }
    let dir = q(&format!("{}/targets/{key}", place.state));
    let script = format!("{}umask 077; cat > \"$w/s\" && mv \"$w/s\" {dir}/summary", scripts::head(place, true));
    rooted(ssh.exec_input(&script, serde_json::to_vec(&s)?).await?)?;
    Ok(s)
}

pub async fn report(ssh: &Ssh, place: &Place, key: &str) -> Result<Report> {
    read(ssh, place, key).await
}

/// Deletes the results of something that is no longer of interest.
pub async fn forget(ssh: &Ssh, place: &Place, key: &str) -> Result<()> {
    is_key(key)?;
    let dir = q(&format!("{}/targets/{key}", place.state));
    rooted(ssh.exec(&format!("{}rm -rf {dir}", scripts::head(place, true))).await?).map(drop)
}

/// Accepts a finding, with a reason, or looks at it again when there is none.
pub async fn ignore(ssh: &Ssh, place: &Place, what: &str, about: &str, reason: Option<&str>) -> Result<Vec<Ignored>> {
    let id = report::id_of(what).ok_or_else(|| invalid("Unknown finding"))?;
    let head = scripts::head(place, true);
    let now = rooted(ssh.exec(&format!("{head}cat \"$state/ignored\" 2>/dev/null; exit 0")).await?)?.stdout;
    let mut all: Vec<Ignored> = match now.is_empty() {
        true => vec![],
        false => serde_json::from_slice(&now)?,
    };
    all.retain(|i| i.what != what);
    if let Some(reason) = reason {
        let (reason, about) = (reason.trim(), about.trim());
        if reason.is_empty() || reason.chars().count() > 500 || about.chars().count() > 500 {
            return Err(invalid("Write a reason of up to 500 characters"));
        }
        if all.len() >= 2000 {
            return Err(invalid("There are already 2000 accepted findings"));
        }
        all.push(Ignored { what: what.into(), about: about.into(), reason: reason.into(), at: Utc::now() });
    }
    // The counts of whatever names it are made again.
    let script = format!(
        r#"{head}umask 077; mkdir -p "$state"; cat > "$w/new"
[ "$(cat "$state/ignored" 2>/dev/null | sha256sum | cut -c1-64)" = {seal} ] || exit {CHANGED}
mv "$w/new" "$state/ignored" || exit 1
for t in "$state"/targets/*; do if [ -f "$t/summary" ] && gzip -dc "$t/last.json.gz" 2>/dev/null | grep -Fq -- {id}; then rm -f "$t/summary"; fi; done
exit 0"#,
        seal = q(&crate::remote::seal(&now)),
        id = q(id),
    );
    rooted(ssh.exec_input(&script, serde_json::to_vec(&all)?).await?)?;
    Ok(all)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: Checks = Checks { vulnerabilities: true, configuration: true, secrets: true };

    #[test]
    fn a_stolen_version_is_known_with_the_number_of_its_package() {
        for v in ["0.69.4", "0.69.4-1", "0.69.6+dfsg", "0.69.5~rc1"] {
            assert!(is_stolen(v), "{v}");
        }
        for v in ["0.69.3", "0.69.40", "0.69.7-1", ""] {
            assert!(!is_stolen(v), "{v}");
        }
    }

    #[test]
    fn nothing_becomes_an_option_or_shell() {
        let scan = |target| accepted(&Action::Scan { target, checks: ALL });
        for good in ["nginx:1.27", "ghcr.io/me/web@sha256:abc", "sha256:0011"] {
            assert!(scan(Target::Image { name: good.into() }).is_ok(), "{good}");
        }
        for bad in ["", "-f", "--config=/etc/shadow", "a b", "a;reboot", "$(x)", "a\nb"] {
            assert!(scan(Target::Image { name: bad.into() }).is_err(), "{bad}");
        }
        assert!(scan(Target::Folder { path: "/opt/my shop's".into() }).is_ok());
        for bad in ["", "opt", "/", "//", "/opt/../etc", "/a\nb"] {
            assert!(scan(Target::Folder { path: bad.into() }).is_err(), "{bad}");
        }
        let none = Checks { vulnerabilities: false, configuration: false, secrets: false };
        assert!(accepted(&Action::Scan { target: Target::System, checks: none }).is_err());
        assert!(is_key("0123456789abcdef01234567").is_ok());
        for bad in ["", "../../etc", "0123456789ABCDEF01234567", "0123456789abcdef0123456/"] {
            assert!(is_key(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn only_a_scan_can_be_stopped() {
        assert!(!Action::Install.stops() && !Action::Uninstall.stops() && Action::Database.stops());
        assert!(!Place::default().job(false).stops);
    }
}
