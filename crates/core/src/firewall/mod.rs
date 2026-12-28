//! The firewall of a server: ufw, firewalld, nftables or iptables. A wrong rule can lock everyone out, so
//! the server itself undoes every change unless a brand-new connection confirms in time that it still works.
mod firewalld;
mod iptables;
mod nft;
mod ufw;

use crate::{
    error::{AppError, Code, Result},
    remote::{seal, KEEP},
    ssh::{q, Output, Ssh},
};
use base64::{prelude::BASE64_STANDARD, Engine as _};
use serde::{Deserialize, Serialize};
use std::{collections::HashMap, future::Future, net::IpAddr, time::Duration};

const NOT_ROOT: u32 = 82;
const PENDING: u32 = 83;
const UNDONE: u32 = 84;
const REFUSED: u32 = 81;
const STUCK: u32 = 85;
const STALE: u32 = 86;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Ufw,
    Firewalld,
    Nftables,
    Iptables,
}

/// A rule as someone thinks of it. Empty means "any". Ports are `80`, `80,443` or `8000-8100`.
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Form {
    /// `allow`, `deny`, `reject` or `limit`, or what the firewall calls it when it is none of these.
    pub action: String,
    /// `in`, `out` or `route`. Only ufw has it in the rule; the others have a chain for each one.
    pub direction: String,
    pub proto: String,
    pub port: String,
    pub source: String,
    pub source_port: String,
    pub destination: String,
    pub interface: String,
    pub interface_out: String,
    pub comment: String,
    /// `ip` or `ip6` for only one version of IP, or empty for both. An address already decides it.
    pub family: String,
}

#[derive(Debug, Default, Clone, Serialize)]
pub struct Rule {
    /// As this firewall writes it. It can be given back to it.
    pub text: String,
    pub form: Form,
    /// What the form does not show. Such a rule is edited as text.
    pub extra: String,
    /// `ip`, `ip6`, or empty for both.
    pub family: String,
    #[serde(skip)]
    pub(crate) handle: String,
    #[serde(skip)]
    pub(crate) v4: Vec<usize>,
    #[serde(skip)]
    pub(crate) v6: Vec<usize>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Policy {
    pub id: String,
    pub value: String,
    pub options: Vec<String>,
}

/// Rules that are read together: all of ufw, a zone of firewalld, or a chain.
#[derive(Debug, Default, Clone, Serialize)]
pub struct Group {
    pub id: String,
    pub name: String,
    /// Table of the chain, or empty.
    pub table: String,
    pub family: String,
    /// `input`, `output`, `forward` and so on, or empty.
    pub hook: String,
    pub policies: Vec<Policy>,
    pub rules: Vec<Rule>,
    /// Whether the first rule that matches decides.
    pub ordered: bool,
    /// False for what another program, such as Docker, writes by itself.
    pub editable: bool,
    /// False for zones without interfaces.
    pub used: bool,
    pub seal: String,
}

#[derive(Debug, Serialize)]
pub struct Tool {
    pub kind: Kind,
    pub active: bool,
    /// Has rules of its own that are being applied.
    pub in_charge: bool,
    /// Whether it can be turned on and off as a whole.
    pub switch: bool,
    /// Level of the log of ufw, or empty.
    pub logging: String,
    pub groups: Vec<Group>,
    /// Everything, as the firewall itself writes it.
    pub raw: String,
    /// What is written when the rules are saved, as `family table`. Only for nftables.
    #[serde(skip)]
    pub(crate) tables: Vec<String>,
}

/// A port of a container that Docker opens by itself, before the rules of ufw are read.
#[derive(Debug, Serialize, PartialEq)]
pub struct Published {
    pub container: String,
    pub port: String,
    pub proto: String,
}

#[derive(Debug, Serialize, PartialEq)]
pub struct Listening {
    pub proto: String,
    pub address: String,
    pub port: u16,
    pub program: String,
}

#[derive(Debug, Serialize)]
pub struct Overview {
    pub tools: Vec<Tool>,
    pub published: Vec<Published>,
    pub listening: Vec<Listening>,
    /// The port that ServerSave uses to connect.
    pub ssh_port: u16,
}

#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Written {
    Form { form: Form },
    Text { text: String },
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Change {
    /// `at` is the position it takes, or nothing to go last.
    Add {
        group: String,
        seal: String,
        at: Option<usize>,
        rule: Written,
    },
    Replace {
        group: String,
        seal: String,
        index: usize,
        rule: Written,
    },
    Remove {
        group: String,
        seal: String,
        index: usize,
    },
    /// `to` is its position once it is no longer where it was.
    Move {
        group: String,
        seal: String,
        index: usize,
        to: usize,
    },
    Policy {
        group: String,
        seal: String,
        id: String,
        value: String,
    },
    Logging {
        level: String,
    },
    Power {
        on: bool,
    },
}

/// Where the configuration lives and how long the server waits for the confirmation. Tests change it.
#[derive(Debug, Clone)]
pub struct Place {
    pub etc: String,
    pub seconds: u32,
}
impl Default for Place {
    fn default() -> Self {
        Self { etc: "/etc".into(), seconds: 90 }
    }
}

/// What a change does and how it is undone, as shell lines. `$old` is the folder with the previous state.
#[derive(Default)]
pub(crate) struct Plan {
    pub backup: String,
    /// Runs just before the change. Calls `stop CODE` when the rules are no longer the ones that were seen.
    pub check: String,
    pub run: Vec<String>,
    /// Can be repeated, and fails when it could not leave everything as it was.
    pub undo: String,
    /// The firewall writes the change to disk at once, so a restart of the server would not undo it.
    pub saved: bool,
}

fn invalid(m: impl Into<String>) -> AppError {
    AppError::new(Code::Invalid, m)
}

const START: &str = r#"trap '' HUP PIPE
PATH="$PATH:/usr/local/sbin:/usr/sbin:/sbin"; LC_ALL=C; export PATH LC_ALL
[ "$(id -u)" = 0 ] || exit 82
has() { command -v "$1" >/dev/null 2>&1; }
b64() { base64 | tr -d '\n'; }
now() { date +%s; }
B=/var/lib/serversave-firewall; if [ ! -w /var/lib ]; then B="$HOME/.serversave-firewall"; fi
boot() { cat /proc/sys/kernel/random/boot_id 2>/dev/null; }
# Whether a change waits for its confirmation. One that lost its watcher is taken back first.
pending() {
  for c in "$B"/*/; do
    c=${c%/}
    if [ ! -d "$c" ] || [ -e "$c/undone" ]; then continue; fi
    if [ "$(boot)" != "$(cat "$c/boot_id" 2>/dev/null)" ]; then if [ ! -e "$c/saved" ]; then continue; fi
    else
      w=$(cat "$c/ready" 2>/dev/null)
      if [ -n "$w" ] && kill -0 "$w" 2>/dev/null; then return 0; fi
      if [ "$(now)" -lt $(($(cat "$c/until" 2>/dev/null || echo 0)+60)) ]; then return 0; fi
    fi
    if [ -e "$c/back" ]; then mkdir "$c/decided" 2>/dev/null; sh "$c/back" "$c"; return 0; fi
  done
  return 1
}
"#;

const READ: &str = r#"
say() { printf '%s %s\n' "$1" "$(head -c 3000000 | b64)"; }
if has ufw; then
  ufw status verbose 2>&1 | say ufw
  for f in ufw/user.rules ufw/user6.rules ufw/ufw.conf default/ufw; do cat "$etc/$f" 2>/dev/null | say "$f"; done
fi
if has firewall-cmd; then
  firewall-cmd --state 2>&1 | say firewalld
  firewall-cmd --get-default-zone 2>/dev/null | say zone
  firewall-cmd --list-all-zones 2>/dev/null | say zones
fi
if has nft; then nft -a list ruleset 2>/dev/null | say nft; fi
if has iptables-save; then iptables-save 2>/dev/null | say iptables; fi
if has ip6tables-save; then ip6tables-save 2>/dev/null | say ip6tables; fi
if has docker; then docker ps --format '{{.Names}}|{{.Ports}}' 2>/dev/null | say docker; fi
if has ss; then ss -Htulnp 2>/dev/null | say ss; fi
"#;

/// ufw and firewalld take the place of plain rules of iptables, which are not in their files.
const LIVE: &str = r#"for t in iptables ip6tables; do if has $t-save; then $t-save -t filter > "$old/$t" 2>/dev/null || rm -f "$old/$t"; fi; done"#;
const LIVE_BACK: &str =
    r#"for t in iptables ip6tables; do if [ -s "$old/$t" ]; then $t-restore < "$old/$t" || bad=1; fi; done"#;

/// The unit that takes back, when the server starts, a change that was waiting when it stopped.
const UNIT: &str = r#"unit="$etc/systemd/system/serversave-firewall.service"; wants="$etc/systemd/system/multi-user.target.wants"
disarm() { rm -f "$unit" "$wants/serversave-firewall.service"; }
arm() {
  mkdir -p "$wants" && printf '%s\n' '[Unit]' 'Description=ServerSave takes back a change to the firewall that nobody confirmed' 'After=ufw.service firewalld.service' 'Before=docker.service fail2ban.service' '' '[Service]' 'Type=oneshot' "ExecStart=/bin/sh \"$d/restart\" \"$d\"" '' '[Install]' 'WantedBy=multi-user.target' > "$unit" \
    && ln -sf ../serversave-firewall.service "$wants/serversave-firewall.service"
}
"#;

/// What the scripts that change something under a countdown do when it goes wrong.
const FAIL: &str = r#"fail() {
  cp "$d/out" "$d/why"
  mkdir "$d/decided" 2>/dev/null || exit 84
  if sh "$d/back" "$d"; then cat "$d/why" >&2; rm -rf "$B"; exit 81; fi
  cat "$d/why" "$d/log" >&2; exit 85
}
"#;

fn steps(plan: &Plan) -> String {
    plan.run.iter().map(|c| format!("{{ {c}; }} > \"$d/out\" 2>&1 </dev/null || fail\n")).collect()
}

/// Prepares the way back before anything changes: a copy, and a process on the server that puts it back
/// when nobody confirms. That process must be running before the first command. `about` stays beside the copy
/// when it is the user who confirms, and not this program, so that the change can be found again.
fn guarded(plan: &Plan, place: &Place, token: &str, about: &str) -> String {
    let shell = format!("PATH=\"$PATH\"; LC_ALL=C; export PATH LC_ALL; etc={}; d=\"$1\"\n", q(&place.etc));
    let undo = format!("{shell}old=\"$d/old\"; bad=0\n{}", plan.undo);
    let back = format!(
        r#"{shell}{UNIT}n=0
until sh "$d/undo" "$d" > "$d/log" 2>&1; do n=$((n+1)); if [ $n -ge 3 ]; then echo 1 > "$d/undone"; exit 1; fi; sleep 2; done
echo 0 > "$d/undone"; disarm"#
    );
    let watch = format!(
        r#"trap '' HUP; d="$1"; echo $$ > "$d/ready"; i=0; n={}
while [ $i -lt $n ] && [ -d "$d" ] && [ ! -d "$d/decided" ]; do
  sleep 1; i=$((i+1)); if [ -e "$d/more" ]; then n=$((i+$(cat "$d/more"))); mv "$d/more" "$d/extended"; fi
done
mkdir "$d/decided" 2>/dev/null || exit 0
sh "$d/back" "$d""#,
        place.seconds
    );
    // systemd starts it with a short PATH, or none.
    let restart = format!(
        r#"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
{shell}{UNIT}if [ ! -e "$d/back" ]; then disarm; exit 0; fi
if [ "$(cat /proc/sys/kernel/random/boot_id)" = "$(cat "$d/boot_id")" ]; then exit 0; fi
mkdir "$d/decided" 2>/dev/null; sh "$d/back" "$d" && rm -rf "${{d%/*}}""#
    );
    let run = steps(plan);
    let (about, name) = match about {
        "" => (String::new(), "firewall"),
        a => (format!("printf %s {} > \"$d/about\" || {{ gone; exit 1; }}\n", q(a)), "ssh"),
    };
    let saved = r#": > "$d/saved"
if [ -d /run/systemd/system ]; then arm || { gone; echo "The way back after a restart could not be prepared, so nothing was changed" >&2; exit 81; }; fi
sync -f "$d" 2>/dev/null || sync
"#;
    format!(
        r#"{START}{KEEP}etc={etc}
{UNIT}if pending; then exit 83; fi
rm -rf "$B"; d="$B/{token}"; mkdir "$B" 2>/dev/null && chmod 700 "$B" && mkdir "$d" || exit 83
echo $(($(now)+{seconds})) > "$d/until"; boot > "$d/boot_id"
gone() {{ disarm; rm -rf "$B"; }}
private || {{ gone; exit 1; }}
old="$d/old"; mkdir "$old"
( :
{backup}
) > "$d/out" 2>&1 || {{ cat "$d/out" >&2; gone; exit 1; }}
name="$b/$(date +%Y%m%d-%H%M%S)-{name}"; kept="$name"; i=1; while [ -e "$kept" ]; do i=$((i+1)); kept="$name-$i"; done
cp -a "$old" "$kept" || {{ gone; exit 1; }}
printf %s {undo} > "$d/undo" && printf %s {watch} > "$d/watch" && printf %s {restart} > "$d/restart" && printf %s {back} > "$d/back" || {{ gone; exit 1; }}
{about}{saved}ready() {{ i=0; while [ $i -lt 10 ]; do if [ -e "$d/ready" ]; then return 0; fi; i=$((i+1)); sleep 1; done; return 1; }}
if [ -d /run/systemd/system ] && has systemd-run && systemd-run --quiet --setenv=PATH="$PATH" sh "$d/watch" "$d" >/dev/null 2>&1 && ready; then :
else
  if has setsid; then setsid sh "$d/watch" "$d" </dev/null >/dev/null 2>&1 & else nohup sh "$d/watch" "$d" </dev/null >/dev/null 2>&1 & fi
  ready || {{ gone; echo "The automatic way back could not be started, so nothing was changed" >&2; exit 81; }}
fi
# Nothing has changed yet.
stop() {{ mkdir "$d/decided" 2>/dev/null; gone; exit "$1"; }}
{FAIL}{check}
{run}printf '%s\n' "$kept""#,
        etc = q(&place.etc),
        seconds = place.seconds,
        backup = plan.backup,
        undo = q(&undo),
        watch = q(&watch),
        restart = q(&restart),
        back = q(&back),
        saved = if plan.saved { saved } else { "" },
        check = plan.check,
    )
}

/// Goes on with a change that is waiting for its confirmation, under the same countdown, which starts again
/// with the seconds of `place`. Undoing it takes back this part and then what came before.
fn further(plan: &Plan, place: &Place, token: &str) -> String {
    let step = uuid::Uuid::new_v4().simple().to_string();
    let undo = format!(
        "PATH=\"$PATH\"; LC_ALL=C; export PATH LC_ALL; etc={}; d=\"$1\"\n\
         ( old=\"$d/{step}\"; bad=0\n{}\n); a=$?\nsh \"$d/undo-{step}\" \"$d\" && [ $a = 0 ]",
        q(&place.etc),
        plan.undo
    );
    format!(
        r#"{START}{KEEP}etc={etc}
{UNIT}d="$B/{token}"
late() {{ [ ! -d "$d" ] || [ -d "$d/decided" ]; }}
if late; then exit 84; fi
rm -f "$d/extended"; echo {seconds} > "$d/more.new" && mv "$d/more.new" "$d/more" || exit 1
i=0; until [ -e "$d/extended" ]; do
  if late; then exit 84; fi
  if [ $i -ge 20 ]; then echo "The process that waits on the server does not answer. It undoes the change by itself" >&2; exit 81; fi
  i=$((i+1)); sleep 1
done
echo $(($(now)+{seconds})) > "$d/until"
stop() {{ rm -rf "$d/{step}"; exit "$1"; }}
{FAIL}old="$d/{step}"; mkdir "$old" || exit 1
( :
{backup}
) > "$d/out" 2>&1 || {{ cat "$d/out" >&2; exit 1; }}
{check}
cp "$d/undo" "$d/undo-{step}" && printf %s {undo} > "$d/undo.new" && mv "$d/undo.new" "$d/undo" || exit 1
sync -f "$d" 2>/dev/null || sync
if late; then exit 84; fi
{run}"#,
        etc = q(&place.etc),
        seconds = place.seconds,
        backup = plan.backup,
        check = plan.check,
        undo = q(&undo),
        run = steps(plan),
    )
}

/// Says which change waits for the user, how long it has, and whether the server already took it back.
const WAITING: &str = r#"if pending; then :; fi
for d in "$B"/*/; do
  d=${d%/}; if [ ! -e "$d/about" ]; then continue; fi
  echo "token ${d##*/}"; echo "about $(b64 < "$d/about")"; echo "left $(($(cat "$d/until" 2>/dev/null || echo 0)-$(now)))"
  if [ -e "$d/undone" ]; then echo "undone $(cat "$d/undone")"; echo "at $(stat -c %Y "$d/undone")"; elif [ -d "$d/decided" ]; then echo "undoing 1"; fi
done
exit 0"#;
/// Forgets a change that was taken back, once the user knows.
const SEEN: &str = r#"if [ "$(cat "$d/undone" 2>/dev/null)" = 0 ]; then rm -rf "$B"; fi"#;

/// The same countdown for other changes that can lock everyone out. Only one waits at a time on a server,
/// whoever started it, because they can touch the same rules.
pub(crate) mod guard {
    use super::*;

    pub async fn begin(ssh: &Ssh, plan: &Plan, place: &Place, token: &str, about: &str) -> Result<String> {
        Ok(finished(ssh.exec(&guarded(plan, place, token, about)).await?)?.text().trim().to_string())
    }
    pub async fn go_on(ssh: &Ssh, plan: &Plan, place: &Place, token: &str) -> Result<()> {
        finished(ssh.exec(&further(plan, place, token)).await?).map(drop)
    }
    pub async fn confirm(ssh: &Ssh, place: &Place, token: &str) -> Result<()> {
        finished(ssh.exec(&answer(place, token, CONFIRM)).await?).map(drop)
    }
    pub async fn undo(ssh: &Ssh, place: &Place, token: &str) -> Result<()> {
        finished(ssh.exec(&answer(place, token, REVERT)).await?).map(drop)
    }
    pub async fn seen(ssh: &Ssh, place: &Place, token: &str) -> Result<()> {
        finished(ssh.exec(&answer(place, token, SEEN)).await?).map(drop)
    }
    /// `key value` lines, or nothing.
    pub async fn waiting(ssh: &Ssh, place: &Place) -> Result<String> {
        let script = format!("{START}etc={}\n{UNIT}{WAITING}", q(&place.etc));
        Ok(finished(ssh.exec(&script).await?)?.text())
    }
}

/// Keeps the change. Too late when the server already started to undo it.
const CONFIRM: &str = r#"mkdir "$d/decided" 2>/dev/null || exit 84; disarm; rm -rf "$B""#;
/// Does not wait for the end of the time.
const REVERT: &str = r#"[ -d "$d" ] || exit 0
if mkdir "$d/decided" 2>/dev/null; then sh "$d/back" "$d"
else i=0; while [ ! -e "$d/undone" ] && [ -d "$d" ] && [ $i -lt 30 ]; do i=$((i+1)); sleep 1; done; fi
if [ ! -d "$d" ]; then exit 0; fi
if [ "$(cat "$d/undone" 2>/dev/null)" = 1 ]; then cat "$d/log" >&2; exit 85; fi
if [ -e "$d/undone" ]; then rm -rf "$B"; fi"#;

fn answer(place: &Place, token: &str, what: &str) -> String {
    format!("{START}etc={}\n{UNIT}d=\"$B/{token}\"\n{what}", q(&place.etc))
}

fn finished(out: Output) -> Result<Output> {
    match out.code {
        NOT_ROOT => {
            Err(AppError::new(Code::Forbidden, "The firewall needs root. Turn on sudo in the server, or use root"))
        }
        PENDING => Err(AppError::new(Code::Busy, "Another change to this firewall is still being confirmed")),
        UNDONE => Err(AppError::new(Code::Undone, "The confirmation did not arrive in time")),
        REFUSED => Err(invalid(out.stderr.trim())),
        STUCK => Err(AppError::new(
            Code::Remote,
            format!("The previous rules could not be put back. Check the firewall now. {}", out.stderr.trim()),
        )),
        STALE => Err(AppError::new(Code::Busy, "The rules changed on the server after you opened them")),
        _ => out.ok(),
    }
}

pub async fn overview(ssh: &Ssh, ssh_port: u16, place: &Place) -> Result<Overview> {
    let out = finished(ssh.exec(&format!("{START}etc={}{READ}", q(&place.etc))).await?)?.text();
    let said: HashMap<&str, String> = out
        .lines()
        .filter_map(|l| l.split_once(' '))
        .map(|(k, v)| (k, String::from_utf8_lossy(&BASE64_STANDARD.decode(v).unwrap_or_default()).into_owned()))
        .collect();
    let mut tools = vec![];
    tools.extend(ufw::read(&said));
    tools.extend(firewalld::read(&said));
    let above = tools.iter().any(|t| t.in_charge);
    tools.extend(nft::read(&said));
    if let Some(mut t) = iptables::read(&said) {
        if above {
            // They would write over anything changed below them.
            t.in_charge = false;
            t.groups.iter_mut().for_each(|g| g.editable = false);
        }
        tools.push(t);
    }
    for g in tools.iter_mut().flat_map(|t| &mut t.groups) {
        let text: Vec<_> = g.policies.iter().map(|p| &p.value).chain(g.rules.iter().map(|r| &r.text)).collect();
        g.seal = seal(format!("{}{text:?}", g.id).as_bytes());
    }
    let none = String::new();
    Ok(Overview {
        tools,
        published: published(said.get("docker").unwrap_or(&none)),
        listening: listening(said.get("ss").unwrap_or(&none)),
        ssh_port,
    })
}

/// `name|0.0.0.0:80->80/tcp, [::]:80->80/tcp, 127.0.0.1:5432->5432/tcp`
fn published(text: &str) -> Vec<Published> {
    let mut all = vec![];
    for (name, ports) in text.lines().filter_map(|l| l.split_once('|')) {
        for p in ports.split(", ") {
            let Some((from, to)) = p.split_once("->") else { continue };
            let Some((address, port)) = from.rsplit_once(':') else { continue };
            let one = Published {
                container: name.into(),
                port: port.into(),
                proto: to.rsplit('/').next().unwrap_or("").into(),
            };
            if !address.starts_with("127.") && !matches!(address, "[::1]" | "::1") && !all.contains(&one) {
                all.push(one);
            }
        }
    }
    all
}

/// `tcp LISTEN 0 511 0.0.0.0:80 0.0.0.0:* users:(("nginx",pid=1,fd=6))`
fn listening(text: &str) -> Vec<Listening> {
    let mut all = vec![];
    for l in text.lines() {
        let part: Vec<&str> = l.split_whitespace().collect();
        let Some((address, port)) = part.get(4).and_then(|a| a.rsplit_once(':')) else { continue };
        let Ok(port) = port.parse() else { continue };
        let address = address.split('%').next().unwrap_or("").trim_matches(['[', ']']);
        let one = Listening {
            proto: part[0].into(),
            address: if matches!(address, "0.0.0.0" | "::" | "*") { String::new() } else { address.into() },
            port,
            program: l.split('"').nth(1).unwrap_or("").into(),
        };
        if !all.contains(&one) {
            all.push(one);
        }
    }
    all.sort_by(|a, b| (a.port, &a.proto).cmp(&(b.port, &b.proto)));
    all
}

/// Makes a change and keeps it only when `connect`, a new connection, works afterwards. Returns the folder
/// with the previous configuration.
pub async fn change<F: Future<Output = Result<Ssh>>>(
    ssh: &Ssh,
    connect: impl Fn() -> F,
    ssh_port: u16,
    kind: Kind,
    change: &Change,
    place: &Place,
) -> Result<String> {
    let plan = planned(&overview(ssh, ssh_port, place).await?, ssh_port, kind, change)?;
    // Its own name for each change: a late answer or watcher never touches the next one.
    let token = uuid::Uuid::new_v4().simple().to_string();
    let kept = finished(ssh.exec(&guarded(&plan, place, &token, "")).await?)?.text().trim().to_string();
    let mut lost = None;
    for _ in 0..2 {
        let wait = Duration::from_secs(u64::from(place.seconds) / 4);
        match tokio::time::timeout(wait, connect()).await {
            Ok(Ok(fresh)) => {
                // Through the new connection, which is what proves that it works in both directions.
                finished(fresh.exec(&answer(place, &token, CONFIRM)).await?)?;
                return Ok(kept);
            }
            Ok(Err(e)) => lost = Some(e.detail),
            Err(_) => lost = Some("No answer".into()),
        }
    }
    // The connection that was already open often survives. If it did not, the server is counting.
    let revert = answer(place, &token, REVERT);
    if let Ok(Ok(out)) = tokio::time::timeout(Duration::from_secs(45), ssh.exec(&revert)).await {
        if out.code == STUCK {
            finished(out)?;
        }
    }
    Err(AppError::new(Code::Undone, format!("ServerSave could not connect again: {}", lost.unwrap_or_default())))
}

/// The commands of a change, refused when it does not fit what is on the server.
pub(crate) fn planned(now: &Overview, ssh_port: u16, kind: Kind, change: &Change) -> Result<Plan> {
    let tool = now
        .tools
        .iter()
        .find(|t| t.kind == kind)
        .ok_or_else(|| AppError::new(Code::NotFound, "This firewall is no longer on the server"))?;
    if let Change::Power { on: true } = change {
        if now.tools.iter().any(|t| t.switch && t.active && t.kind != kind) {
            return Err(invalid("Another firewall is on. Turn it off first: two of them get in each other's way"));
        }
    }
    let group = match change {
        Change::Logging { .. } | Change::Power { .. } => None,
        Change::Add { group, seal, .. }
        | Change::Replace { group, seal, .. }
        | Change::Remove { group, seal, .. }
        | Change::Move { group, seal, .. }
        | Change::Policy { group, seal, .. } => {
            let g = tool.groups.iter().find(|g| &g.id == group).filter(|g| &g.seal == seal);
            let g =
                g.ok_or_else(|| AppError::new(Code::Busy, "The rules changed on the server after you opened them"))?;
            if !g.editable {
                return Err(invalid("Another program writes these rules"));
            }
            Some(g)
        }
    };
    if let (Some(g), Change::Replace { index, .. } | Change::Remove { index, .. } | Change::Move { index, .. }) =
        (group, change)
    {
        if *index >= g.rules.len() {
            return Err(invalid("That rule does not exist"));
        }
    }
    if let (Some(g), Change::Policy { id, value, .. }) = (group, change) {
        if !g.policies.iter().any(|p| &p.id == id && p.options.contains(value)) {
            return Err(invalid(format!("Invalid policy: {value}")));
        }
    }
    match kind {
        Kind::Ufw => ufw::plan(tool, group, change, ssh_port),
        Kind::Firewalld => firewalld::plan(tool, group, change, ssh_port),
        Kind::Nftables => nft::plan(group, change),
        Kind::Iptables => iptables::plan(group, change),
    }
}

/// Writes the current rules where they are read when the server starts. Only for iptables and nftables,
/// because ufw and firewalld already save every change.
pub async fn persist(ssh: &Ssh, ssh_port: u16, kind: Kind, place: &Place) -> Result<String> {
    let steps = match kind {
        Kind::Iptables => iptables::PERSIST.to_string(),
        Kind::Nftables => {
            let now = overview(ssh, ssh_port, place).await?;
            nft::persist(now.tools.iter().find(|t| t.kind == kind))?
        }
        _ => return Err(invalid("This firewall already saves its changes")),
    };
    let script = format!("{START}{KEEP}etc={}\nif pending; then exit 83; fi\n{steps}", q(&place.etc));
    Ok(finished(ssh.exec(&script).await?)?.text().trim().to_string())
}

/// The same as one part of a longer change, made only if `when`, a test of the shell, says so, or if
/// `port` is allowed now and what is saved does not name it. The way back leaves what was saved as it was. `None` for the firewalls that save by themselves.
pub(crate) fn saving(now: &Overview, kind: Kind, when: &str, port: u16) -> Result<Option<Plan>> {
    let (steps, files) = match kind {
        Kind::Iptables => (
            iptables::PERSIST.to_string(),
            r#""$etc/iptables/rules.v4" "$etc/iptables/rules.v6" "$etc/sysconfig/iptables" "$etc/sysconfig/ip6tables" "$etc/iptables/iptables.rules" "$etc/iptables/ip6tables.rules" "$etc/iptables/rules-save" "$etc/iptables/rules6-save""#,
        ),
        Kind::Nftables => (
            nft::persist(now.tools.iter().find(|t| t.kind == kind))?,
            r#""$etc/nftables.conf" "$etc/sysconfig/nftables.conf""#,
        ),
        _ => return Ok(None),
    };
    let port = port.to_string();
    let named =
        now.tools.iter().any(|t| t.kind == kind && t.raw.split(|c: char| !c.is_ascii_digit()).any(|w| w == port));
    let when = if named {
        format!(
            r#"{when} || {{ cat {files} > "$old/seen" 2>/dev/null; [ -s "$old/seen" ] && ! grep -qw -- {port} "$old/seen"; }}"#
        )
    } else {
        when.into()
    };
    let k = if kind == Kind::Nftables { "saved-nft" } else { "saved-ipt" };
    let each = |what: &str| format!("n=0; for f in {files}; do n=$((n+1)); c=\"$old/{k}-$n\"; {what}; done\n");
    let mut backup = each(r#"if [ -f "$f" ]; then cp -pL "$f" "$c" || exit 1; fi"#);
    let mut undo = each(r#"if [ -e "$c" ]; then cat "$c" > "$f" || bad=1; else rm -f "$f" || bad=1; fi"#);
    if kind == Kind::Nftables {
        backup += "if systemctl is-enabled --quiet nftables 2>/dev/null; then : > \"$old/nft-on\"; fi\n";
        undo +=
            "if [ -d /run/systemd/system ] && [ ! -e \"$old/nft-on\" ]; then systemctl disable nftables || bad=1; fi\n";
    }
    Ok(Some(Plan {
        backup,
        // 81 is a server where nothing loads rules when it starts, so none can close a port then either.
        run: vec![format!(
            "if {when}; then : > \"$old/{k}\"; ( refused=1\n{steps}\n); a=$?; [ $a = 0 ] || [ $a = 81 ]; fi"
        )],
        undo: format!("if [ -e \"$old/{k}\" ]; then\n{undo}fi\n"),
        saved: true,
        ..Default::default()
    }))
}

/// Splits as a shell does, with quotes and backslashes.
pub(crate) fn words(text: &str) -> Result<Vec<String>> {
    let (mut all, mut word, mut quote) = (vec![], None::<String>, None);
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        match (c, quote) {
            ('\n' | '\r' | '\0', _) => return Err(invalid("A rule is written on one line")),
            (c, Some(open)) if c == open => quote = None,
            ('\\', None | Some('"')) => {
                word.get_or_insert_default().push(chars.next().ok_or_else(|| invalid("Unfinished rule"))?)
            }
            (_, Some(_)) => word.get_or_insert_default().push(c),
            ('"' | '\'', None) => {
                quote = Some(c);
                word.get_or_insert_default();
            }
            (c, None) if c.is_whitespace() => all.extend(word.take()),
            (_, None) => word.get_or_insert_default().push(c),
        }
    }
    if quote.is_some() {
        return Err(invalid("A quote is not closed"));
    }
    all.extend(word);
    Ok(all)
}

/// `80,443,8000-8100` or with `:`, as pairs.
fn ports(text: &str) -> Result<Vec<(u16, u16)>> {
    let one = |t: &str| t.trim().parse::<u16>().ok().filter(|p| *p > 0);
    text.split(',')
        .filter(|p| !text.trim().is_empty() && !p.trim().is_empty())
        .map(|p| {
            let (a, b) = p.split_once(['-', ':']).unwrap_or((p, p));
            let pair = one(a).zip(one(b)).filter(|(a, b)| a <= b);
            pair.ok_or_else(|| invalid(format!("Invalid port: {}", p.trim())))
        })
        .collect()
}

fn joined(ports: &[(u16, u16)], range: char, between: &str) -> String {
    let one = |(a, b): &(u16, u16)| if a == b { a.to_string() } else { format!("{a}{range}{b}") };
    ports.iter().map(one).collect::<Vec<_>>().join(between)
}

/// Whether it is IPv6, checking that it is an address or a network.
pub(crate) fn six(address: &str) -> Result<bool> {
    let bad = || invalid(format!("Invalid address: {address}"));
    let (ip, bits) = address.split_once('/').unwrap_or((address, "0"));
    let ip: IpAddr = ip.parse().map_err(|_| bad())?;
    let bits: u8 = bits.parse().map_err(|_| bad())?;
    if bits > if ip.is_ipv6() { 128 } else { 32 } {
        return Err(bad());
    }
    Ok(ip.is_ipv6())
}

/// Whether a rule is only for IPv6 or only for IPv4, or nothing when it is for both.
fn family(f: &Form) -> Result<Option<bool>> {
    let found = [&f.source, &f.destination].into_iter().filter(|a| !a.is_empty()).map(|a| six(a));
    let found = found.collect::<Result<Vec<_>>>()?;
    if found.windows(2).any(|w| w[0] != w[1]) {
        return Err(invalid("One address is IPv4 and the other is IPv6"));
    }
    let only = (!f.family.is_empty()).then(|| f.family == "ip6");
    Ok(found.first().copied().or(only))
}

impl Form {
    fn tidy(&self) -> Result<Self> {
        let clean = |s: &String| s.trim().to_string();
        let any = |s: &String| if s.trim().eq_ignore_ascii_case("any") { String::new() } else { clean(s) };
        let f = Self {
            action: clean(&self.action),
            direction: clean(&self.direction),
            proto: any(&self.proto).to_lowercase(),
            port: any(&self.port),
            source: any(&self.source),
            source_port: any(&self.source_port),
            destination: any(&self.destination),
            interface: any(&self.interface),
            interface_out: any(&self.interface_out),
            comment: clean(&self.comment),
            family: clean(&self.family),
        };
        if !matches!(f.family.as_str(), "" | "ip" | "ip6") {
            return Err(invalid("Invalid version of IP"));
        }
        let name = |s: &str| s.len() < 32 && s.chars().all(|c| c.is_ascii_alphanumeric() || ".:-_+@".contains(c));
        if !name(&f.proto) || !name(&f.interface) || !name(&f.interface_out) || f.interface.starts_with('-') {
            return Err(invalid("Invalid protocol or interface"));
        }
        if f.comment.chars().any(|c| c.is_control() || "\"'\\".contains(c)) || f.comment.len() > 120 {
            return Err(invalid("The note must be short and without quotes"));
        }
        if !(f.port.is_empty() && f.source_port.is_empty()) && !matches!(f.proto.as_str(), "" | "tcp" | "udp") {
            return Err(invalid("Only TCP and UDP have ports"));
        }
        family(&f)?;
        Ok(f)
    }
    /// Where a protocol must be written to have ports, the rule is repeated for both.
    fn by_proto(&self) -> Vec<Self> {
        if !self.proto.is_empty() || self.port.is_empty() && self.source_port.is_empty() {
            return vec![self.clone()];
        }
        ["tcp", "udp"].map(|p| Self { proto: p.into(), ..self.clone() }).to_vec()
    }
}

/// The position that a new rule takes in `len` rules, or nothing when it is the last one.
fn place_of(at: Option<usize>, len: usize) -> Option<usize> {
    at.filter(|a| *a < len)
}

#[cfg(test)]
mod tests;
