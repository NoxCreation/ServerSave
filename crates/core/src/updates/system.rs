//! Packages of the system, with dnf or apt. What is going to change comes from a rehearsal of the package
//! manager itself, and is only applied if a second one, on the server, says exactly the same.
use super::{Manager, Place, Scope};
use crate::{
    error::{AppError, Code, Result as Plain},
    ssh::{q, Ssh},
    work::{plain, say, Fault, Result, Said, Seen, Teller, START},
};
use chrono::{DateTime, Utc};
use regex::Regex;
use serde::Serialize;
use std::{collections::HashMap, sync::LazyLock};

/// What the list brings at most. Nobody reads more.
const MOST: usize = 3000;
const SILENT: &str = "The package manager did not answer in time";
const NO_LOCK: i32 = 90;
const OTHER_PLAN: i32 = 91;
const NOT_FETCHED: i32 = 92;
const HALF: i32 = 93;
const BROKEN: i32 = 94;
const NO_SPACE: i32 = 95;
const REFUSED: i32 = 96;

static PACKAGE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9][A-Za-z0-9+._-]{0,200}(:[a-z0-9]{2,12})?$").expect("valid pattern"));

pub(super) fn is_package(name: &str) -> bool {
    PACKAGE.is_match(name)
}

/// Asked before and after an update. `$sys`, `$lib` and `$run` are folders that tests change.
const HEALTH: &str = r#"
because() { say because "$1"; }
reboot_need() {
  if [ -e "$run/reboot-required" ]; then say reboot yes; because "$(sort -u "$run/reboot-required.pkgs" 2>/dev/null | head -n 20)"; return; fi
  if [ "$manager" = apt ]; then say reboot no; return; fi
  if has needs-restarting; then
    lim 60 needs-restarting -r > "$w/restart" 2>/dev/null; r=$?
    if [ $r = 1 ]; then say reboot yes; because "$(sed -n 's/^ *\* *//p' "$w/restart" | head -n 20)"; return; fi
    if [ $r = 0 ]; then say reboot no; return; fi
  fi
  new=$(rpm -q --last kernel-core 2>/dev/null | grep "^kernel-core-" | head -n 1 | sed 's/^kernel-core-//; s/ .*//')
  if [ -n "$new" ]; then if [ "$new" = "$(uname -r)" ]; then say reboot no; else say reboot yes; because "$new"; fi; fi
}
# Who holds the locks of the package manager.
holder() {
  if [ "$manager" = dnf ]; then
    for f in "$sys/cache/dnf"/*_lock.pid "$lib/dnf"/*_lock.pid; do
      h=$(cat "$f" 2>/dev/null); if [ -n "$h" ] && [ -d "/proc/$h" ]; then echo "$h"; return; fi
    done
  fi
  for f in "$lib/dpkg/lock-frontend" "$lib/dpkg/lock" "$lib/apt/lists/lock" "$sys/cache/apt/archives/lock" "$lib/rpm/.rpm.lock"; do
    n=$(stat -c %i "$f" 2>/dev/null) || continue
    h=$(awk -v n="$n" '$4 == "WRITE" { split($6, a, ":"); if (a[3] == n) { print $5; exit } }' /proc/locks 2>/dev/null)
    if [ -n "$h" ]; then echo "$h"; return; fi
  done
}
"#;

const OVERVIEW: &str = r#"
if [ "$(id -u)" = 0 ]; then say root yes; fi
say system "$(. "$etc/os-release" 2>/dev/null; echo "$PRETTY_NAME")"
say manager "$manager"
say docker "$(lim 10 docker version --format '{{.Server.Version}}' 2>/dev/null)"
low() { t=$1; shift; if has nice && has timeout; then nice -n 10 timeout -k 10 "$t" "$@"; else lim "$t" "$@"; fi; }
name() { cat "/proc/$1/comm" 2>/dev/null; }
# One that runs out of time says nothing, and that is not a system without updates.
trouble() { e=$(tail -c 3000 "$w/err"); say problem "${e:-SILENT_}"; }
# dnf waits for whoever has the lock, and that can take minutes.
long=170; first=$(holder); if [ -n "$first" ]; then first=$(name "$first"); long=20; fi
case $manager in
dnf)
  if [ -n "$fresh" ]; then set -- --refresh; else set --; fi
  low "$long" dnf -q "$@" check-update > "$w/pending" 2> "$w/err"; c=$?
  if [ $c = 124 ] && [ -n "$first" ]; then c=0; say holder "$first"; fi
  if [ $c != 0 ] && [ $c != 100 ]; then trouble; fi
  say pending "$(head -c 400000 "$w/pending")"
  say installed "$(rpm -qa --qf '%{NAME}.%{ARCH} %|EPOCH?{%{EPOCH}:}:{}|%{VERSION}-%{RELEASE}\n' 2>/dev/null | head -c 600000)"
  if [ $c = 100 ]; then 
    low 60 dnf -q -C updateinfo list --updates --security > "$w/security" 2>/dev/null || say unsure security
    say security "$(head -c 400000 "$w/security")"
  fi
  say last "$(rpm -qa --qf '%{INSTALLTIME}\n' 2>/dev/null | sort -n | tail -n 1)"
  say checked "$(stat -c %Y "$sys"/cache/dnf/*.solv 2>/dev/null | sort -n | tail -n 1)"
  t=; for u in dnf-automatic-install.timer dnf-automatic.timer dnf-automatic-download.timer dnf-automatic-notifyonly.timer; do
    if systemctl is-enabled --quiet "$u" 2>/dev/null; then t=$u; break; fi
  done
  case $t in
    '') if has systemctl; then say automatic off; fi;;
    dnf-automatic-install.timer) say automatic installs;;
    dnf-automatic.timer) if grep -Eiq '^[[:space:]]*apply_updates[[:space:]]*=[[:space:]]*(yes|true|1|on)' "$etc/dnf/automatic.conf" 2>/dev/null; then say automatic installs; else say automatic tells; fi;;
    *) say automatic tells;;
  esac;;
apt)
  if [ -n "$fresh" ]; then low "$long" apt-get -q -o DPkg::Lock::Timeout=60 update > "$w/out" 2> "$w/err" || trouble; fi
  low 60 apt-get -s -o Debug::NoLocking=1 upgrade --with-new-pkgs > "$w/pending" 2> "$w/err" || trouble
  say pending "$(head -c 600000 "$w/pending")"
  say last "$( { cat "$sys/log/apt/history.log"; zcat "$sys/log/apt/history.log.1.gz"; } 2>/dev/null | sed -n 's/^End-Date: *//p' | sort | tail -n 1 | while read -r a; do date -d "$a" +%s; done)"
  say checked "$(stat -c %Y "$lib/apt/periodic/update-success-stamp" "$lib/apt/lists/partial" 2>/dev/null | sort -n | tail -n 1)"
  a=$(apt-config dump APT::Periodic::Unattended-Upgrade 2>/dev/null) || a='"?"'
  case $(printf %s "$a" | sed 's/.*"\(.*\)".*/\1/') in '?') ;; ''|0) say automatic off;; *) say automatic installs;; esac
  dpkg --audit > "$w/audit" 2>/dev/null || [ -s "$w/audit" ] || say unsure broken
  say broken "$(head -c 4000 "$w/audit")";;
esac
reboot_need
# Only root sees what the programs of others have open.
if [ "$(id -u)" != 0 ]; then say unsure stale; fi
if has needs-restarting && [ "$manager" = dnf ]; then lim 60 needs-restarting -s 2>/dev/null || say unsure stale >&3
else
  # Programs that still have open a library that was replaced.
  for m in $(grep -ls '\.so.*(deleted)' /proc/[0-9]*/maps 2>/dev/null); do sed -n 's#.*/\([^/]*\.service\)$#\1#p' "${m%maps}cgroup" 2>/dev/null; done
fi 3>&1 > "$w/open"
sort -u "$w/open" | head -n 60 > "$w/stale"
say stale "$(cat "$w/stale")"
h=$(holder); if [ -n "$h" ]; then say holder "$(name "$h")"; fi
exit 0
"#;

/// Which package manager there is. dnf5 answers in another way, so it is not taken for dnf.
const MANAGER: &str = r#"
manager=
if has dnf; then case "$(readlink -f "$(command -v dnf)")" in *dnf5) manager=dnf5;; *) manager=dnf;; esac
elif has apt-get; then manager=apt; fi
"#;

fn head(place: &Place, root: bool) -> String {
    let start = if root { START.to_string() } else { START.replace("[ \"$(id -u)\" = 0 ] || exit 82\n", "") };
    let at = format!("etc={}; run={}; sys={}; lib={}", q(&place.etc), q(&place.run), q(&place.var), q(&place.lib()));
    format!("{start}{at}\n{MANAGER}{HEALTH}")
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Pending {
    pub name: String,
    pub arch: String,
    pub from: String,
    pub to: String,
    pub security: bool,
    /// The package manager leaves it for later, or needs it chosen by hand.
    pub kept: bool,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Overview {
    pub root: bool,
    pub system: String,
    pub manager: Option<Manager>,
    pub pending: Vec<Pending>,
    /// Why the list is missing or old.
    pub problem: String,
    pub checked: Option<DateTime<Utc>>,
    pub last: Option<DateTime<Utc>>,
    pub reboot: Option<bool>,
    pub because: Vec<String>,
    /// Services that still run with libraries that were replaced.
    pub stale: Vec<String>,
    /// `off`, `tells` or `installs`. Empty when it is not known.
    pub automatic: String,
    /// What an interrupted installation left halfway.
    pub broken: String,
    /// Program that is installing packages right now.
    pub holder: String,
    pub docker: Option<String>,
    /// Pending packages that belong to the engine of Docker.
    pub engine: Vec<String>,
    /// What could not be looked at. An empty list because of it does not mean that there is nothing.
    pub unsure: Vec<Said>,
}

fn field(text: &str, key: &str) -> String {
    text.lines().find_map(|l| l.strip_prefix(key)?.strip_prefix(' ')).map(plain).unwrap_or_default()
}
fn moment(s: &str) -> Option<DateTime<Utc>> {
    DateTime::from_timestamp(s.trim().parse().ok()?, 0)
}
fn listed(s: &str) -> Vec<String> {
    s.lines().map(str::trim).filter(|l| !l.is_empty()).map(String::from).collect()
}

pub(super) async fn overview(ssh: &Ssh, place: &Place, fresh: bool) -> Plain<Overview> {
    let script = format!("{}fresh={}\n{OVERVIEW}", head(place, false), if fresh { "1" } else { "" });
    Ok(read(&ssh.exec(&script).await?.ok()?.text()))
}

fn read(text: &str) -> Overview {
    let get = |k: &str| field(text, k);
    let manager = Manager::named(&get("manager"));
    let mut pending = match manager {
        Some(Manager::Dnf) => dnf_pending(&get("pending"), &get("installed"), &get("security")),
        Some(Manager::Apt) => apt_pending(&get("pending")),
        None => vec![],
    };
    pending.truncate(MOST);
    pending.sort_by(|a, b| b.security.cmp(&a.security).then_with(|| a.name.cmp(&b.name)));
    let reboot = Some(get("reboot")).filter(|r| !r.is_empty()).map(|r| r == "yes");
    let doubts: std::collections::BTreeSet<String> =
        text.lines().filter_map(|l| l.strip_prefix("unsure ")).map(plain).collect();
    let mut unsure: Vec<Said> = doubts
        .iter()
        .map(|what| match what.as_str() {
            "security" => say("Which of the pending packages fix security problems", &[]),
            "stale" => say("Which services still use the version before an update", &[]),
            _ => say("Whether an earlier installation was left halfway", &[]),
        })
        .collect();
    if manager.is_some() && reboot.is_none() {
        unsure.push(say("Whether the server has to restart", &[]));
    }
    let engine = pending.iter().filter(|p| kind_of(&p.name) == Some("docker")).map(|p| p.name.clone()).collect();
    Overview {
        root: get("root") == "yes",
        system: get("system").trim().into(),
        manager,
        pending,
        problem: get("problem").trim().replace("SILENT_", SILENT),
        checked: moment(&get("checked")),
        last: moment(&get("last")),
        reboot,
        because: listed(&get("because")),
        stale: listed(&get("stale")),
        automatic: get("automatic"),
        broken: get("broken").trim().into(),
        holder: get("holder").trim().into(),
        docker: Some(get("docker").trim().to_string()).filter(|d| !d.is_empty()),
        engine,
        unsure,
    }
}

/// `name.arch` in two.
fn split_arch(s: &str) -> (&str, &str) {
    s.rsplit_once('.').unwrap_or((s, ""))
}

fn versions(installed: &str) -> HashMap<&str, &str> {
    installed.lines().filter_map(|l| l.split_once(' ')).collect()
}

/// `dnf check-update`. A long name leaves the rest of its line for the next one.
fn dnf_pending(text: &str, installed: &str, security: &str) -> Vec<Pending> {
    let now = versions(installed);
    let urgent: std::collections::HashSet<String> = security
        .lines()
        .filter_map(|l| {
            let mut w = l.split_whitespace();
            let (_, _, nevra) = (w.next()?, w.next()?, w.next()?);
            let (rest, arch) = split_arch(nevra);
            Some(format!("{}.{arch}", rest.rsplitn(3, '-').nth(2)?))
        })
        .collect();
    let mut out = Vec::new();
    let mut words: Vec<&str> = Vec::new();
    for line in text.lines().take_while(|l| !l.starts_with("Obsoleting Packages")) {
        words.extend(line.split_whitespace());
        if line.trim().is_empty() {
            words.clear();
        }
        if words.len() < 3 {
            continue;
        }
        let row = std::mem::take(&mut words);
        let (name, arch) = split_arch(row[0]);
        if row.len() == 3 && is_package(name) && row[1].contains('-') {
            out.push(Pending {
                name: name.into(),
                arch: arch.into(),
                from: now.get(row[0]).unwrap_or(&"").to_string(),
                to: row[1].into(),
                security: urgent.contains(row[0]),
                kept: false,
            });
        }
    }
    out
}

static INST: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(Inst|Remv|Purg) (\S+)(?: \[([^\]]*)\])?(?: \((\S+) ?(.*?) ?\[([a-z0-9]+)\]\))?")
        .expect("valid pattern")
});

fn apt_pending(text: &str) -> Vec<Pending> {
    let mut out: Vec<Pending> = text
        .lines()
        .filter_map(|l| INST.captures(l))
        .filter(|c| &c[1] == "Inst")
        .map(|c| {
            let get = |i: usize| c.get(i).map_or(String::new(), |m| m.as_str().to_string());
            let security = get(5).to_lowercase().contains("-security");
            Pending { name: get(2), arch: get(6), from: get(3), to: get(4), security, kept: false }
        })
        .filter(|p| is_package(&p.name) && !p.from.is_empty())
        .collect();
    let kept = text.split_once("have been kept back:\n").map_or("", |t| t.1);
    for name in kept.lines().take_while(|l| l.starts_with("  ")).flat_map(str::split_whitespace) {
        if is_package(name) {
            let (from, to, arch) = Default::default();
            out.push(Pending { name: name.into(), arch, from, to, security: false, kept: true });
        }
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Remove,
    Downgrade,
    Install,
    Upgrade,
    Reinstall,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Change {
    pub kind: Kind,
    pub name: String,
    pub arch: String,
    pub from: String,
    pub to: String,
}

/// What would change, without changing it.
#[derive(Debug, Clone, Serialize)]
pub struct Plan {
    pub changes: Vec<Change>,
    /// Identifies it, so nothing else is installed.
    pub seal: String,
    /// As the package manager says it.
    pub download: String,
    /// What stops for a moment, or needs care.
    pub warnings: Vec<Said>,
    pub left_out: Vec<String>,
}

fn dnf_changes(text: &str, installed: &str) -> (Vec<Change>, Vec<String>) {
    let now = versions(installed);
    let (mut out, mut left) = (Vec::new(), Vec::new());
    let (mut kind, mut skipped) = (None, false);
    let mut words: Vec<&str> = Vec::new();
    for line in text.lines() {
        if line.starts_with("Transaction Summary") {
            break;
        }
        if !line.starts_with(' ') {
            words.clear();
            skipped = line.starts_with("Skipping");
            kind = match line.trim_end_matches(':') {
                l if l.starts_with("Installing") => Some(Kind::Install),
                l if l.starts_with("Upgrading") => Some(Kind::Upgrade),
                l if l.starts_with("Removing") => Some(Kind::Remove),
                l if l.starts_with("Downgrading") => Some(Kind::Downgrade),
                l if l.starts_with("Reinstalling") => Some(Kind::Reinstall),
                _ => None,
            };
            continue;
        }
        let mut row = line.split_whitespace().peekable();
        if row.peek() == Some(&"replacing") {
            // The new package takes the place of another one, which goes away.
            let mut row = row.skip(1);
            if let (Some(old), Some(version)) = (row.next(), row.next()) {
                let (name, arch) = split_arch(old);
                let (name, arch, from) = (name.into(), arch.into(), version.into());
                out.push(Change { kind: Kind::Remove, name, arch, from, to: String::new() });
            }
            continue;
        }
        words.extend(row);
        if words.len() < 4 {
            continue;
        }
        let row = std::mem::take(&mut words);
        if skipped {
            left.push(row[0].to_string());
        }
        let Some(kind) = kind.filter(|_| is_package(row[0])) else { continue };
        let (name, arch, version) = (row[0].to_string(), row[1].to_string(), row[2].to_string());
        let had = now.get(format!("{name}.{arch}").as_str()).unwrap_or(&"").to_string();
        out.push(match kind {
            Kind::Remove => Change { kind, name, arch, from: version, to: String::new() },
            // Several versions of the kernel live together.
            Kind::Install => Change { kind, name, arch, from: String::new(), to: version },
            _ => Change { kind, name, arch, from: had, to: version },
        });
    }
    (out, left)
}

fn apt_changes(text: &str) -> Vec<Change> {
    text.lines()
        .filter_map(|l| INST.captures(l))
        .map(|c| {
            let get = |i: usize| c.get(i).map_or(String::new(), |m| m.as_str().to_string());
            let kind = match (&c[1], c.get(3)) {
                ("Inst", None) => Kind::Install,
                ("Inst", _) => Kind::Upgrade,
                _ => Kind::Remove,
            };
            Change { kind, name: get(2), arch: get(6), from: get(3), to: get(4) }
        })
        .collect()
}

/// What a package belongs to, when it matters.
fn kind_of(name: &str) -> Option<&'static str> {
    let is = |all: &[&str]| all.iter().any(|p| name == *p || name.strip_prefix(p).is_some_and(|r| r.starts_with('-')));
    let starts = |all: &[&str]| all.iter().any(|p| name.starts_with(p));
    match name {
        _ if is(&["docker-ce", "docker.io", "containerd.io", "containerd", "moby-engine", "runc"]) => Some("docker"),
        _ if is(&["nginx"]) => Some("nginx"),
        _ if starts(&["postgresql", "mariadb", "mysql", "mongodb", "redis", "valkey"]) => Some("database"),
        _ if is(&["kernel", "linux-image"]) => Some("kernel"),
        _ if is(&["openssh"]) => Some("ssh"),
        _ if is(&["firewalld", "NetworkManager", "network-manager", "netplan.io"]) => Some("network"),
        _ if is(&["glibc", "libc6", "systemd", "dbus", "dbus-broker"]) => Some("base"),
        _ => None,
    }
}

/// `stay` are the containers that nobody starts again when Docker restarts.
fn warnings(changes: &[Change], stay: &[String]) -> Vec<Said> {
    let of = |kind: &str| {
        let names: Vec<&str> = changes.iter().filter(|c| kind_of(&c.name) == Some(kind)).map(|c| &*c.name).collect();
        Some(names.join(", ")).filter(|n| !n.is_empty())
    };
    let mut out = Vec::new();
    let gone: Vec<&str> = changes.iter().filter(|c| c.kind == Kind::Remove).map(|c| c.name.as_str()).collect();
    if !gone.is_empty() {
        out.push(say("It also removes these packages: {0}", &[&gone.join(", ")]));
    }
    if let Some(n) = of("docker") {
        out.push(say("Docker is updated ({0}). Its containers can stop for a moment while it restarts.", &[&n]));
        if !stay.is_empty() {
            out.push(say("These containers do not start by themselves after Docker restarts: {0}. Start them afterwards if they stay stopped.", &[&stay.join(", ")]));
        }
    }
    if let Some(n) = of("database") {
        out.push(say("A database is updated ({0}). It stops for a moment, and its programs lose the connection. Make a copy first.", &[&n]));
    }
    if let Some(n) = of("nginx") {
        out.push(say("nginx is updated ({0}). The sites can stop for a moment.", &[&n]));
    }
    if let Some(n) = of("ssh") {
        out.push(say(
            "The SSH of the server is updated ({0}). The connection can drop, and the update goes on without it.",
            &[&n],
        ));
    }
    if let Some(n) = of("network") {
        out.push(say("The network or the firewall of the server is updated ({0}). The connection can drop for a moment, and the containers can stay without network until Docker restarts.", &[&n]));
    }
    if let Some(n) = of("kernel") {
        out.push(say("There is a new kernel ({0}). It is not used until the server restarts.", &[&n]));
    }
    if let Some(n) = of("base") {
        out.push(say(
            "Basic parts of the system are updated ({0}). It is wise to restart the server afterwards.",
            &[&n],
        ));
    }
    out
}

/// `dry` and `fetch` say and download the same thing. `table` leaves only what changes, `exact` names each
/// version of it, and `apply` installs those and no others, from what was already downloaded. `weigh` is what
/// it downloads, in megabytes.
fn commands(manager: Manager, scope: &Scope) -> String {
    let names = |all: &[String]| all.iter().map(|p| format!(" {}", q(p))).collect::<String>();
    match manager {
        // The list that was seen is the one that is used, even if there is a newer one.
        Manager::Dnf => {
            let what = match scope {
                Scope::All => "upgrade".to_string(),
                Scope::Security => "upgrade --security".to_string(),
                Scope::Chosen { packages } => format!("upgrade{}", names(packages)),
            };
            format!(
                r#"
d_() {{ $limit dnf --setopt=metadata_expire=never "$@"; }}
dry() {{ d_ --assumeno {what}; }}
fetch() {{ d_ -y --downloadonly {what}; }}
exact() {{ awk '/^Transaction Summary/ {{ exit }} /^[^ ]/ {{ w = ""; on = ($0 == "Installing:" || $0 == "Upgrading:"); next }}
  !on || $1 == "replacing" {{ next }} {{ w = w " " $0; n = split(w, a, " "); if (n >= 4) {{ print a[1] "-" a[3] "." a[2]; w = "" }} }}' "$1"; }}
apply() {{ set -f; set -- $(exact "$1"); set +f; [ $# -gt 0 ] || return 1; d_ -y -C install "$@"; }}
weigh() {{ awk '/^Total download size:/ {{ u = $NF; n = $(NF-1); print int(n * (u == "G" ? 1024 : u == "M" ? 1 : 1 / 1024)) + 1; exit }}' "$1"; }}
table() {{ sed -n '/^Dependencies resolved/,/^Transaction Summary/p' "$1"; }}
"#
            )
        }
        Manager::Apt => {
            let (set, what) = match scope {
                Scope::All => ("set --".to_string(), "upgrade --with-new-pkgs".to_string()),
                Scope::Security => (
                    r#"set -- $(apt-get -s -o Debug::NoLocking=1 upgrade --with-new-pkgs 2>/dev/null | awk '/^Inst [^ ]+ \[/ && /-[Ss]ecurity/ { print $2 }'); [ $# -gt 0 ] || return 0"#.into(),
                    r#"install --only-upgrade "$@""#.into(),
                ),
                Scope::Chosen { packages } => {
                    (format!("set --{}", names(packages)), r#"install --only-upgrade "$@""#.into())
                }
            };
            format!(
                r#"
DEBIAN_FRONTEND=noninteractive; NEEDRESTART_MODE=l; UCF_FORCE_CONFFOLD=1; APT_LISTCHANGES_FRONTEND=none
export DEBIAN_FRONTEND NEEDRESTART_MODE UCF_FORCE_CONFFOLD APT_LISTCHANGES_FRONTEND
a_() {{ apt-get -y -o DPkg::Lock::Timeout=900 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold "$@"; }}
dry() {{ {set}; $limit apt-get -s -o Debug::NoLocking=1 {what}; }}
fetch() {{ {set}; a_ -d {what}; }}
exact() {{ awk '$1 == "Inst" {{ v = $3; if (v ~ /^\[/) v = $4; sub(/^\(/, "", v); print $2 "=" v }}' "$1"; }}
# To name a package marks it as chosen by somebody, and then it is never removed as no longer needed.
apply() {{
  t=$1; apt-mark showauto 2>/dev/null | sort > "$w/auto"
  set -f; set -- $(exact "$t"); set +f; [ $# -gt 0 ] || return 1
  a_ --no-download install "$@"; r=$?
  {{ awk '$1 == "Inst" && $3 !~ /^\[/ {{ print $2 }}' "$t"; awk '$1 == "Inst" {{ print $2 }}' "$t" | grep -Fx -f "$w/auto"; }} | xargs -r apt-mark auto > /dev/null 2>&1
  return $r
}}
weigh() {{ {set}; $limit apt-get -y -q --print-uris -o Debug::NoLocking=1 {what} 2>/dev/null | awk '$3 ~ /^[0-9]+$/ && $1 ~ /:/ {{ s += $3 }} END {{ print int(s / 1048576) + 1 }}'; }}
table() {{ grep -E '^(Inst|Remv|Purg) ' "$1"; }}
"#
            )
        }
    }
}

/// Where it does not fit (`full`) and where it is tight, with the free megabytes and those that it needs. A
/// disk that fills up in the middle leaves the packages half installed.
const ROOM: &str = r#"
free() { [ -d "$1" ] && lim 10 df -Pm "$1" 2>/dev/null | awk 'NR == 2 { print $4 }'; }
judge() {
  f=$(free "$1"); if [ -z "$f" ]; then return; fi
  if [ "$f" -lt "$2" ]; then echo "full $1 $f $2"; elif [ "$f" -lt "$3" ]; then echo "tight $1 $f $3"; fi
}
room() {
  m=$(weigh "$1"); m=${m:-1}
  judge "$sys" $((m + 50)) $((m * 2 + 300)); judge / 100 $((m * 3 + 300))
  if grep -Eq '(^|[[:space:]])(kernel-core|linux-image)' "$1.table"; then judge /boot 50 200; fi
}
"#;

const PLAN: &str = r#"
h=$(holder); if [ -n "$h" ]; then say holder "$(cat "/proc/$h/comm" 2>/dev/null)"; fi
# The package manager waits for whoever has the lock, and that can take minutes.
if has timeout; then limit='timeout -k 10 120'; fi
dry > "$w/plan" 2> "$w/err" < /dev/null; c=$?
table "$w/plan" > "$w/plan.table"
say room "$(room "$w/plan")"
say code "$c"; say seal "$(sha256sum < "$w/plan.table" | cut -c1-64)"
say plan "$(head -c 900000 "$w/plan")"; say error "$(tail -c 4000 "$w/err")"
if [ "$manager" = dnf ]; then say installed "$(rpm -qa --qf '%{NAME}.%{ARCH} %|EPOCH?{%{EPOCH}:}:{}|%{VERSION}-%{RELEASE}\n' 2>/dev/null | head -c 600000)"; fi
l=none; if has docker; then l=$(lim 10 docker info --format '{{.LiveRestoreEnabled}}' 2>/dev/null) || l=; fi
if [ -z "$l" ]; then say unsure stay; fi
if [ "$l" = false ]; then
  say stay "$(for i in $(lim 10 docker ps --quiet 2>/dev/null); do lim 10 docker inspect --format '{{.HostConfig.RestartPolicy.Name}} {{.Name}}' "$i"; done | sed -n -e 's#^no /##p' -e 's#^ /##p' | head -n 50)"
fi
exit 0
"#;

pub(super) async fn manager(ssh: &Ssh, place: &Place) -> Plain<Manager> {
    let out = ssh.exec(&format!("{}say manager \"$manager\"", head(place, true))).await?;
    if out.code == crate::work::NOT_ROOT {
        return Err(crate::work::no_root().into());
    }
    Manager::named(&field(&out.ok()?.text(), "manager")).ok_or_else(|| {
        AppError::new(Code::Invalid, "ServerSave updates systems with dnf 4 or apt, and this one has neither")
    })
}

pub(super) async fn plan(ssh: &Ssh, place: &Place, scope: &Scope) -> Plain<Plan> {
    let manager = manager(ssh, place).await?;
    let script = format!("{}limit=\n{}{ROOM}{PLAN}", head(place, true), commands(manager, scope));
    let text = ssh.exec(&script).await?.ok()?.text();
    let get = |k: &str| field(&text, k);
    let (raw, error) = (get("plan"), get("error"));
    let (changes, left_out) = match manager {
        Manager::Dnf => dnf_changes(&raw, &get("installed")),
        Manager::Apt => (apt_changes(&raw), vec![]),
    };
    if get("code").trim() == "124" {
        let who = get("holder").trim().to_string();
        let what = match who.is_empty() {
            true => say(SILENT, &[]),
            false => say("Another program is installing packages now ({0}). Try again when it ends.", &[&who]),
        };
        return Err(Fault { code: Code::Busy, what: Some(what), detail: String::new() }.into());
    }
    // dnf answers 1 when nobody accepts what it proposes.
    let refused = manager == Manager::Dnf && (raw.contains("Operation aborted") || error.contains("Operation aborted"));
    if get("code").trim() != "0" && !refused {
        return Err(AppError::new(Code::Remote, format!("{}\n{}", tail(&raw, 6), error.trim()).trim().to_string()));
    }
    let download = raw.lines().find_map(|l| l.strip_prefix("Total download size: ")).unwrap_or("").to_string();
    let mut warnings = warnings(&changes, &listed(&get("stay")));
    for line in get("room").lines().filter(|_| !changes.is_empty()) {
        let v: Vec<&str> = line.split(' ').collect();
        let [how, at, free, need] = v[..] else { continue };
        if how == "full" {
            return Err(Fault::from(no_space(at, free, need)).into());
        }
        warnings.push(say("There is little free space in {0}: {1} MB. It is wise to have {2} MB.", &[at, free, need]));
    }
    if !get("unsure").is_empty() && changes.iter().any(|c| kind_of(&c.name) == Some("docker")) {
        warnings.push(say(
            "Docker does not answer, so it is not known which containers do not start by themselves after it restarts",
            &[],
        ));
    }
    Ok(Plan { warnings, changes, seal: get("seal"), download, left_out })
}

fn no_space(at: &str, free: &str, need: &str) -> Said {
    say("It does not fit in {0}: there are {1} MB free and it needs at least {2} MB. Nothing was changed. Free some space first.", &[at, free, need])
}

/// The update itself. Until `apply` nothing is installed, and from there on nothing cuts it.
const UPDATE: &str = r#"
running() { systemctl list-units --type=service --state=running --plain --no-legend 2>/dev/null | awk '{ print $1 }' | sort; }
boxes() { if has docker; then lim 20 docker ps --format '{{.Names}}' > "$w/boxes" 2>/dev/null || return 1; sort "$w/boxes"; fi; }
out manager "$manager"; step wait; i=0
while h=$(holder) && [ -n "$h" ]; do
  if [ $i = 0 ]; then step held "$(cat "/proc/$h/comm" 2>/dev/null)"; fi
  i=$((i+1)); [ $i -lt "$waits" ] || exit 90; sleep 3
done
if [ "$manager" = apt ] && [ -n "$(dpkg --audit 2>/dev/null)" ]; then dpkg --audit; exit 94; fi
step rehearse
rehearse() {
  dry > "$d/plan" 2>&1; table "$d/plan" > "$d/plan.table"
  [ "$(sha256sum < "$d/plan.table" | cut -c1-64)" = "$seal" ] || { cat "$d/plan"; exit 91; }
}
rehearse
room "$d/plan" > "$w/room"
if grep -q '^full ' "$w/room"; then out full $(grep '^full ' "$w/room" | head -n 1 | cut -d' ' -f2-); exit 95; fi
running > "$d/services"; [ -s "$d/services" ] || out unseen services
dark=; boxes > "$d/boxes" || { out unseen containers; dark=1; }
step fetch
fetch || exit 92
# Somebody could have brought a newer list while the packages came.
rehearse
step apply
before=$(wc -c < "$d/log"); apply "$d/plan"; ended=$?
begins='^Running transaction *$'; [ "$manager" = dnf ] || begins='^(Selecting|Preparing to unpack|Unpacking|Setting up|Removing|Purging|dpkg|Errors were encountered)|Sub-process'
if [ $ended != 0 ] && ! tail -c "+$((before+1))" "$d/log" | grep -Eq "$begins"; then exit 96; fi
step check
i=0
while :; do
  : > "$d/gone"; : > "$d/left"
  while read -r s; do systemctl is-active --quiet "$s" || echo "$s" >> "$d/gone"; done < "$d/services"
  mute=; boxes > "$d/now" || mute=1; while read -r b; do grep -Fxq -- "$b" "$d/now" || echo "$b" >> "$d/left"; done < "$d/boxes"
  if [ ! -s "$d/gone" ] && [ ! -s "$d/left" ]; then break; fi
  i=$((i+1)); [ $i -lt "$checks" ] || break; sleep 2
done
while read -r s; do
  # Some systems start SSH only when somebody arrives.
  if [ "$s" = ssh.service ] && systemctl is-active --quiet ssh.socket; then continue; fi
  if systemctl is-enabled --quiet "$s" 2>/dev/null; then out stopped "$s"; fi
done < "$d/gone"
if [ -z "$mute" ]; then while read -r b; do out left "$b"; done < "$d/left"
elif [ -z "$dark" ]; then out unseen containers; fi
for s in sshd ssh nginx docker; do if grep -Fxq "$s.service" "$d/services" && ! grep -Fxq "$s.service" "$d/gone"; then out works "$s"; fi; done
if [ -s "$d/boxes" ] && [ -z "$mute" ]; then out boxes "$(grep -c . "$d/now")"; fi
if has sshd && ! sshd -t; then out unsafe; fi
reboot_need > "$w/need"; if grep -q "^reboot $(printf yes | b64)" "$w/need"; then out reboot
elif ! grep -q '^reboot ' "$w/need"; then out unseen reboot; fi
if [ "$manager" = apt ] && [ -n "$(dpkg --audit 2>/dev/null)" ]; then out broken; fi
[ $ended = 0 ] || exit 93
"#;

pub(super) fn script(place: &Place, manager: Manager, scope: &Scope, seal: &str) -> String {
    let at = format!("etc={}; run={}; sys={}; lib={}", q(&place.etc), q(&place.run), q(&place.var), q(&place.lib()));
    let set = format!("seal={}; waits={}; checks={}", q(seal), place.waits, place.checks);
    format!("{at}; limit=\n{MANAGER}{HEALTH}{}{ROOM}{set}\n{UPDATE}", commands(manager, scope))
}

pub(super) fn step(line: &[String]) -> Option<Said> {
    Some(match line[0].as_str() {
        "wait" => say("Looking whether something else is installing packages", &[]),
        "held" => say(
            "Waiting for {0}, which is installing packages. It is not cut.",
            &[line.get(1).map(|s| s.trim()).filter(|s| !s.is_empty()).unwrap_or("?")],
        ),
        "rehearse" => say("Checking that what would change is still what you saw", &[]),
        "fetch" => say("Downloading the packages. Nothing changes yet.", &[]),
        "apply" => say("Installing. It is not interrupted, even if the connection drops.", &[]),
        "check" => say("Checking that what was running still runs", &[]),
        _ => return None,
    })
}

fn tail(text: &str, lines: usize) -> String {
    let all: Vec<&str> = text.lines().map(str::trim_end).filter(|l| !l.is_empty()).collect();
    all[all.len().saturating_sub(lines)..].join("\n")
}

fn repair(apt: bool) -> Said {
    if apt {
        say("To repair it, open a terminal and run: dpkg --configure -a, and then: apt-get -f install", &[])
    } else {
        say("To see what was left halfway, open a terminal and run: dnf history. Then: dnf distro-sync, which puts every package in agreement.", &[])
    }
}

/// What the update left, in words.
pub(super) fn ending<A>(s: &Seen, tell: &Teller<A>) -> Result<Said> {
    let one = |k: &str| s.all(k).filter_map(|v| v.first().cloned()).collect::<Vec<_>>();
    let detail = tail(&s.log, 15);
    let fault = |code, what| Fault { code, what: Some(what), detail: detail.clone() };
    let apt = one("manager").iter().any(|m| m == "apt");
    match s.code {
        Some(NO_LOCK) => return Err(fault(
            Code::Busy,
            say(
                "Another program is still installing packages after 15 minutes. Nothing was changed. Try again later.",
                &[],
            ),
        )),
        Some(OTHER_PLAN) => {
            return Err(fault(
                Code::Changed,
                say(
                    "What would change is no longer what you saw, so nothing was installed. Look at the list again.",
                    &[],
                ),
            ))
        }
        Some(NOT_FETCHED) => {
            return Err(fault(
                Code::Remote,
                say("The packages could not be downloaded. Nothing was changed. Check for updates again.", &[]),
            ))
        }
        Some(NO_SPACE) => {
            let v = s.all("full").next().unwrap_or_default();
            let get = |i: usize| v.get(i).map_or("?", String::as_str);
            return Err(Fault::from(no_space(get(0), get(1), get(2))));
        }
        Some(REFUSED) => {
            return Err(fault(
                Code::Remote,
                say("The package manager did not accept the installation. Nothing was changed.", &[]),
            ))
        }
        Some(BROKEN) => {
            tell.note(repair(true));
            return Err(fault(
                Code::Remote,
                say(
                    "An earlier installation was left halfway, and it has to be repaired first. Nothing was changed.",
                    &[],
                ),
            ));
        }
        _ => {}
    }
    let (stopped, left, works) = (one("stopped"), one("left"), one("works"));
    if !stopped.is_empty() {
        tell.note(say("These services were running and no longer do: {0}", &[&stopped.join(", ")]));
    }
    if !left.is_empty() {
        tell.note(say(
            "These containers were running and no longer do: {0}. Start them in Docker.",
            &[&left.join(", ")],
        ));
    }
    if s.all("unsafe").next().is_some() {
        tell.note(say("SSH does not accept its own configuration. Do not close your terminal or restart the server until you repair it: sshd -t", &[]));
    }
    for what in one("unseen") {
        tell.note(match what.as_str() {
            "services" => {
                say("It could not be checked whether the services that were running still run. Look at them.", &[])
            }
            "containers" => say("Docker did not answer, so it could not be checked whether the containers still run. Look at them in Docker.", &[]),
            _ => say("It could not be known whether the server has to restart", &[]),
        });
    }
    if s.all("reboot").next().is_some() {
        tell.note(say("The server has to restart to finish. ServerSave does not do it by itself.", &[]));
    }
    match s.code {
        Some(0) if s.all("broken").next().is_none() => {}
        None => {
            tell.note(repair(apt));
            return Err(fault(Code::Remote, say("The update was cut halfway, perhaps because the server restarted. Some packages may be half installed.", &[])));
        }
        Some(0 | HALF) => {
            tell.note(repair(apt));
            return Err(fault(
                Code::Remote,
                say("The package manager stopped with an error. Some packages may be half installed.", &[]),
            ));
        }
        Some(c) => return Err(fault(Code::Remote, say("The update ended with code {0}", &[&c.to_string()]))),
    }
    let boxes = one("boxes").first().cloned().unwrap_or_default();
    if !stopped.is_empty() || !left.is_empty() {
        return Ok(say("The packages were updated, but not everything that was running runs now", &[]));
    }
    Ok(match (works.is_empty(), boxes.as_str()) {
        (true, "") => say("The packages were updated", &[]),
        (true, n) => say("The packages were updated. All the containers that were running still run ({0}).", &[n]),
        (false, "") => say("The packages were updated. They still run: {0}.", &[&works.join(", ")]),
        (false, n) => say(
            "The packages were updated. They still run: {0}, and all the containers ({1}).",
            &[&works.join(", "), n],
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // Written by dnf 4.14 on AlmaLinux 9.4, with less lines.
    const CHECK: &str = "
acl.x86_64                             2.4.0-2.el9                        baseos
almalinux-release.x86_64               9.9-1.el9                          baseos
a-package-with-a-very-long-name-indeed.x86_64
                                       1.0-1.el9                          appstream
openssl-libs.x86_64                    1:3.5.10-1.el9_9                   baseos
Obsoleting Packages
grub2-tools.x86_64                     1:2.06-82.el9                      baseos
    grub2-tools.x86_64                 1:2.06-77.el9                      @baseos
";
    const PLAN: &str = "Last metadata expiration check: 0:00:03 ago on Sun Dec 27 14:39:26 2026.
Dependencies resolved.
================================================================================
 Package                     Arch   Version                     Repo       Size
================================================================================
Installing:
 kernel                      x86_64 5.14.0-611.el9              baseos    1.3 M
Upgrading:
 acl                         x86_64 2.4.0-2.el9                 baseos     74 k
 ca-certificates             noarch 2026.2.92_v9.0.319-90.3.el9_8
                                                                baseos    954 k
 a-package-with-a-very-long-name-indeed
                             x86_64 1.0-1.el9                   baseos     74 k
     replacing  old-thing.x86_64 0.9-1.el9
 openssl-libs                x86_64 1:3.5.10-1.el9_9            baseos    2.3 M
Installing dependencies:
 openssl-fips-provider       x86_64 1:3.5.10-1.el9_9            baseos    817 k
Removing:
 kernel                      x86_64 5.14.0-427.el9              @baseos     0
Skipping packages with broken dependencies:
 docker-ce                   x86_64 3:29.1.0-1.el9              docker     20 M

Transaction Summary
================================================================================
Install    2 Packages

Total download size: 66 M
Operation aborted.
";
    const HAVE: &str = "acl.x86_64 2.3.1-4.el9\nopenssl-libs.x86_64 1:3.0.7-27.el9\nkernel.x86_64 5.14.0-427.el9\nca-certificates.noarch 2023.2.60\n";

    #[test]
    fn dnf_tells_what_is_pending() {
        let security = "ALSA-2026:42736  Important/Sec. acl-2.4.0-1.el9_8.x86_64\nALSA-2025:1  Moderate/Sec.  openssl-3.0.7-28.el9.x86_64\nbad\n";
        let p = dnf_pending(CHECK, HAVE, security);
        let names: Vec<_> = p.iter().map(|p| (p.name.as_str(), p.security)).collect();
        // The advisory of `openssl` is not one of `openssl-libs`.
        assert_eq!(
            names,
            [
                ("acl", true),
                ("almalinux-release", false),
                ("a-package-with-a-very-long-name-indeed", false),
                ("openssl-libs", false)
            ]
        );
        assert_eq!(
            (p[0].from.as_str(), p[0].to.as_str(), p[3].from.as_str()),
            ("2.3.1-4.el9", "2.4.0-2.el9", "1:3.0.7-27.el9")
        );
        assert!(dnf_pending("", "", "").is_empty());
        assert!(dnf_pending("Error: Failed to download metadata for repo 'x'\n--evil.x 1-1 r\n", "", "").is_empty());
    }

    #[test]
    fn dnf_tells_what_would_change() {
        let (c, left) = dnf_changes(PLAN, HAVE);
        let short: Vec<_> = c.iter().map(|c| (c.kind, c.name.as_str(), c.from.as_str(), c.to.as_str())).collect();
        assert_eq!(
            short,
            [
                (Kind::Install, "kernel", "", "5.14.0-611.el9"),
                (Kind::Upgrade, "acl", "2.3.1-4.el9", "2.4.0-2.el9"),
                (Kind::Upgrade, "ca-certificates", "2023.2.60", "2026.2.92_v9.0.319-90.3.el9_8"),
                (Kind::Upgrade, "a-package-with-a-very-long-name-indeed", "", "1.0-1.el9"),
                (Kind::Remove, "old-thing", "0.9-1.el9", ""),
                (Kind::Upgrade, "openssl-libs", "1:3.0.7-27.el9", "1:3.5.10-1.el9_9"),
                (Kind::Install, "openssl-fips-provider", "", "1:3.5.10-1.el9_9"),
                (Kind::Remove, "kernel", "5.14.0-427.el9", ""),
            ]
        );
        assert_eq!(left, ["docker-ce"]);
        assert!(dnf_changes("Dependencies resolved.\nNothing to do.\nComplete!\n", "").0.is_empty());
    }

    // Written by apt on Ubuntu 22.04 and Debian 12.
    const APT: &str = "Reading package lists...
The following packages have been kept back:
  linux-generic snapd
The following packages will be upgraded:
  libssl3 tar
Inst libssl3 [3.0.2-0ubuntu1.18] (3.0.2-0ubuntu1.21 Ubuntu:22.04/jammy-updates, Ubuntu:22.04/jammy-security [amd64])
Inst tar [1.34+dfsg-1.2] (1.34+dfsg-1.2+deb12u1 Debian-Security:12/stable-security [amd64])
Inst tzdata [2024a-0] (2026f-0 Debian:12.12/oldstable [all]) []
Inst python3-netplan (0.107.1-3 Ubuntu:22.04/jammy-updates [amd64])
Remv oldlib [1.0-1]
Conf libssl3 (3.0.2-0ubuntu1.21 Ubuntu:22.04/jammy-updates [amd64])
Inst $(reboot) [1] (2 x [amd64])
";

    #[test]
    fn apt_tells_what_is_pending_and_what_would_change() {
        let p = apt_pending(APT);
        let short: Vec<_> = p.iter().map(|p| (p.name.as_str(), p.to.as_str(), p.security, p.kept)).collect();
        assert_eq!(
            short,
            [
                ("libssl3", "3.0.2-0ubuntu1.21", true, false),
                ("tar", "1.34+dfsg-1.2+deb12u1", true, false),
                ("tzdata", "2026f-0", false, false),
                ("linux-generic", "", false, true),
                ("snapd", "", false, true),
            ]
        );
        let c = apt_changes(APT);
        assert!(c.iter().any(|c| c.kind == Kind::Install && c.name == "python3-netplan" && c.to == "0.107.1-3"));
        assert!(c.iter().any(|c| c.kind == Kind::Remove && c.name == "oldlib" && c.from == "1.0-1"));
        assert_eq!(c.len(), 6);
    }

    #[test]
    fn a_huge_list_is_cut_and_the_urgent_goes_first() {
        let line = |i: usize| {
            format!("Inst p{i} [1] (2 Ubuntu:22.04/jammy{} [amd64])\n", if i == 2999 { "-security" } else { "" })
        };
        let text = format!("manager {}\npending {}\n", b("apt"), b(&(0..9000).map(line).collect::<String>()));
        let o = read(&text);
        assert!(o.pending.len() == MOST && o.pending[0].name == "p2999" && o.pending[0].security);
    }
    fn b(s: &str) -> String {
        use base64::{prelude::BASE64_STANDARD, Engine as _};
        BASE64_STANDARD.encode(s)
    }

    #[test]
    fn what_matters_is_said_before() {
        let c = |kind, name: &str| Change {
            kind,
            name: name.into(),
            arch: "x86_64".into(),
            from: String::new(),
            to: "2".into(),
        };
        let all = [
            c(Kind::Upgrade, "docker-ce"),
            c(Kind::Upgrade, "postgresql-server"),
            c(Kind::Upgrade, "nginx-core"),
            c(Kind::Install, "kernel-core"),
            c(Kind::Upgrade, "openssh-server"),
            c(Kind::Remove, "vim"),
        ];
        let said: Vec<_> = warnings(&all, &["web".into()]).iter().map(Said::to_string).collect();
        for word in [
            "removes these packages: vim",
            "docker-ce",
            "restarts: web",
            "postgresql-server",
            "nginx-core",
            "kernel-core",
            "openssh-server",
        ] {
            assert!(said.iter().any(|s| s.contains(word)), "{word}: {said:?}");
        }
        assert!(warnings(&[c(Kind::Upgrade, "kernelshark"), c(Kind::Upgrade, "acl")], &["web".into()]).is_empty());
    }

    #[test]
    fn commands_carry_only_what_was_chosen() {
        let chosen = Scope::Chosen { packages: vec!["openssl".into(), "acl".into()] };
        let dnf = commands(Manager::Dnf, &chosen);
        assert!(dnf.contains("dry() { d_ --assumeno upgrade 'openssl' 'acl'; }"), "{dnf}");
        assert!(dnf.contains(r#"d_ -y -C install "$@""#), "{dnf}");
        assert!(commands(Manager::Dnf, &Scope::Security).contains("d_ -y --downloadonly upgrade --security;"));
        let apt = commands(Manager::Apt, &chosen);
        assert!(
            apt.contains("set -- 'openssl' 'acl'") && apt.contains("--force-confold") && apt.contains("noninteractive"),
            "{apt}"
        );
        assert!(apt.contains("a_ --no-download install") && !format!("{dnf}{apt}").contains("autoremove"));
        let network = kind_of("firewalld");
        assert!(network == Some("network") && kind_of("NetworkManager-libnm") == network, "{network:?}");
    }
}
