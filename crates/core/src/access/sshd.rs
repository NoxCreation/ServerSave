//! The configuration of sshd. ServerSave writes in a file of its own that is read first, or at the top of
//! the main one when no folder is included. A line elsewhere is only commented out when it would win.
use super::{fields, script, Place};
use crate::{
    error::{AppError, Code, Result},
    firewall::Plan,
    remote::seal,
    ssh::{q, Ssh},
};
use serde::Serialize;
use std::collections::BTreeMap;

const HEAD: &str = "# Made by ServerSave. It is read before the rest of the configuration of SSH.";
const BEGIN: &str = "# ServerSave: begin";
const END: &str = "# ServerSave: end";
const OFF: &str = "# ServerSave turned this off: ";

/// Without the folder for its unprivileged part, which systemd makes when it starts, sshd does not even test.
pub(super) const TOOLS: &str = r#"[ -d "$run/sshd" ] || mkdir -m 755 "$run/sshd" 2>/dev/null
eff() { sshd -T 2>/dev/null || sshd -T -C user=root,host=localhost,addr=127.0.0.1,laddr=127.0.0.1,lport=22; }
want() { eff 2>/dev/null | grep -qiE "^($1)\$" || { echo "SSH does not take the new value: $1. Another file of its configuration may decide it" >&2; return 1; }; }
listens() { ss -Hltn 2>/dev/null | awk -v p=":$1" 'substr($4, length($4) - length(p) + 1) == p { f = 1 } END { exit !f }'; }
up() { i=0; while [ $i -lt 10 ]; do if ! has ss || listens "$1"; then return 0; fi; i=$((i+1)); sleep 1; done; echo "SSH does not listen on port $1" >&2; return 1; }
down() { i=0; while [ $i -lt 10 ]; do if ! has ss || ! listens "$1"; then return 0; fi; i=$((i+1)); sleep 1; done; echo "SSH still listens on port $1" >&2; return 1; }
"#;

const READ: &str = r#"
has sshd || exit 83
if eff > "$w/t" 2> "$w/err"; then say t "$(cat "$w/t")"; else say error "$(head -c 2000 "$w/err")"; fi
piece() {
  if [ ! -f "$1" ]; then return 0; fi
  printf 'file %s %s\n' "$(printf %s "$1" | b64)" "$(head -c 200000 "$1" | b64)"
  if [ "$2" -ge 4 ]; then return 0; fi
  sed -n 's/^[[:space:]]*[Ii][Nn][Cc][Ll][Uu][Dd][Ee][[:space:]=]\{1,\}//p' "$1" > "$w/in$2"
  while read -r l; do
    set -f
    for g in $l; do
      g=${g#\"}; g=${g%\"}; case "$g" in /*) p=$g ;; *) p="$etc/ssh/$g" ;; esac
      set +f
      printf 'include %s %s' "$(printf %s "$1" | b64)" "$(printf %s "$g" | b64)"
      for c in $p; do if [ -f "$c" ]; then printf ' %s' "$(printf %s "$c" | b64)"; fi; done; echo
      for c in $p; do ( piece "$c" $(($2+1)) ); done
      set -f
    done; set +f
  done < "$w/in$2"
}
piece "$etc/ssh/sshd_config" 0
if [ -d "$run/systemd/system" ]; then
  for u in sshd ssh; do if systemctl cat "$u.service" >/dev/null 2>&1; then say unit "$u"; break; fi; done
  # One that does not listen now may do it after a restart.
  for how in is-active is-enabled; do for u in sshd ssh; do if systemctl $how --quiet "$u.socket" 2>/dev/null; then
    say socket "$u"; if [ $how = is-active ]; then say listening 1; fi; f="$etc/systemd/system/$u.socket.d/zz-serversave.conf"; if [ -f "$f" ]; then echo "listen $(b64 < "$f")"; fi; break 2
  fi; done; done
  for f in /usr/lib /lib; do if [ -x "$f/systemd/system-generators/sshd-socket-generator" ]; then say generator 1; break; fi; done
fi
exit 0"#;

/// What sshd applies, all files together.
#[derive(Debug, Default, Clone, Serialize)]
pub struct Settings {
    /// Why the configuration could not be read.
    pub error: String,
    pub ports: Vec<u16>,
    pub root: String,
    pub password: bool,
    /// The other way in which a password is asked for.
    pub interactive: bool,
    pub pubkey: bool,
    pub tries: u32,
    /// Several proofs asked for at once, such as a key and a code.
    pub methods: String,
    /// What some users or addresses have apart, as `condition: setting`.
    pub apart: Vec<String>,
    /// systemd listens instead of sshd.
    pub socket: bool,
    /// A program of the server also gives keys, and they are not in any file.
    pub program: bool,
}

/// One setting, in the order in which sshd reads them. The first one wins, except for ports, which add up.
#[derive(Debug, Clone, PartialEq)]
struct Line {
    file: String,
    n: usize,
    key: String,
    value: String,
    /// Condition of its `Match`, or empty.
    when: String,
}

#[derive(Debug, Default, Clone, PartialEq)]
pub(super) struct Config {
    main: String,
    own: String,
    files: BTreeMap<String, String>,
    /// File that includes, pattern as written, and files found.
    includes: Vec<(String, String, Vec<String>)>,
}

#[derive(Debug, Default, Clone)]
pub(super) struct State {
    pub settings: Settings,
    pub config: Config,
    systemd: bool,
    unit: String,
    /// The socket of systemd that listens now, or that will after a restart.
    socket: String,
    listening: bool,
    generator: bool,
    listen: Option<String>,
    /// The names that this version has for the second way to ask for a password.
    asks: Vec<&'static str>,
}

struct Edit {
    path: String,
    before: Option<String>,
    after: Option<String>,
}

fn split(line: &str) -> Option<(String, String)> {
    let l = line.trim();
    if l.is_empty() || l.starts_with('#') {
        return None;
    }
    let (k, v) = l.split_once(|c: char| c.is_whitespace() || c == '=').unwrap_or((l, ""));
    Some((k.to_lowercase(), v.trim_start_matches(|c: char| c.is_whitespace() || c == '=').trim().to_string()))
}

fn name(key: &str) -> &str {
    match key {
        "port" => "Port",
        "passwordauthentication" => "PasswordAuthentication",
        "kbdinteractiveauthentication" => "KbdInteractiveAuthentication",
        "challengeresponseauthentication" => "ChallengeResponseAuthentication",
        "permitrootlogin" => "PermitRootLogin",
        k => k,
    }
}

impl Config {
    pub fn new(etc: &str, files: Vec<(String, String)>, includes: Vec<(String, String, Vec<String>)>) -> Self {
        let main = format!("{etc}/ssh/sshd_config");
        let own = format!("{etc}/ssh/sshd_config.d/00-serversave.conf");
        Self { main, own, files: files.into_iter().collect(), includes }
    }

    fn walk(&self, file: &str, when: &str, depth: usize, all: &mut Vec<Line>) {
        let Some(text) = self.files.get(file) else { return };
        let mut when = when.to_string();
        for (n, l) in text.lines().enumerate() {
            let Some((key, value)) = split(l) else { continue };
            if key == "match" {
                when = if value.eq_ignore_ascii_case("all") { String::new() } else { value };
            } else if key == "include" && depth < 5 {
                for p in value.split_whitespace().map(|p| p.trim_matches('"')) {
                    let found = self.includes.iter().find(|(f, w, _)| f == file && w == p);
                    for c in found.map(|(_, _, c)| c.as_slice()).unwrap_or_default() {
                        self.walk(c, &when, depth + 1, all);
                    }
                }
            } else {
                all.push(Line { file: file.into(), n, key, value, when: when.clone() });
            }
        }
    }
    fn lines(&self) -> Vec<Line> {
        let mut all = vec![];
        self.walk(&self.main, "", 0, &mut all);
        all
    }

    /// The include of the main file that reads the folder of our own file, for everybody.
    fn folder(&self) -> Option<usize> {
        let folder = self.own.rsplit_once('/')?.0;
        let short = folder.rsplit_once('/')?.1;
        let mut when = false;
        for l in self.files.get(&self.main)?.lines() {
            match split(l) {
                Some((k, v)) if k == "match" => when = !v.eq_ignore_ascii_case("all"),
                Some((k, v)) if k == "include" && !when => {
                    let ours = |p: &str| p == format!("{folder}/*.conf") || p == format!("{short}/*.conf");
                    if let Some(p) = v.split_whitespace().map(|p| p.trim_matches('"')).find(|p| ours(p)) {
                        return self.includes.iter().position(|(f, w, _)| *f == self.main && w == p);
                    }
                }
                _ => {}
            }
        }
        None
    }

    fn block(&self) -> Option<(usize, usize)> {
        let text = self.files.get(&self.main)?;
        let at = |m: &str| text.lines().position(|l| l == m);
        at(BEGIN).zip(at(END)).filter(|(a, b)| a < b)
    }
    fn is_own(&self, l: &Line) -> bool {
        l.file == self.own || l.file == self.main && self.block().is_some_and(|(a, b)| (a..b).contains(&l.n))
    }
    fn own(&self) -> Vec<(String, String)> {
        self.lines().iter().filter(|l| self.is_own(l)).map(|l| (l.key.clone(), l.value.clone())).collect()
    }
    fn set_own(&mut self, lines: &[(String, String)]) {
        let body: String = lines.iter().map(|(k, v)| format!("{} {v}\n", name(k))).collect();
        if let Some(i) = self.folder() {
            let found = &mut self.includes[i].2;
            found.retain(|f| *f != self.own);
            if lines.is_empty() {
                self.files.remove(&self.own);
            } else {
                found.push(self.own.clone());
                // The order in which sshd reads a folder.
                found.sort();
                self.files.insert(self.own.clone(), format!("{HEAD}\n{body}"));
            }
            return;
        }
        let block = self.block();
        let Some(text) = self.files.get_mut(&self.main) else { return };
        let rest: Vec<&str> = text.split_inclusive('\n').collect();
        let rest: String = match block {
            Some((a, b)) => rest[..a].iter().chain(&rest[b + 1..]).copied().collect(),
            None => text.clone(),
        };
        *text = if lines.is_empty() { rest } else { format!("{BEGIN}\n{body}{END}\n{rest}") };
    }
    fn turn_off(&mut self, l: &Line) {
        let Some(text) = self.files.get_mut(&l.file) else { return };
        let lines = text.split_inclusive('\n').enumerate();
        *text = lines.map(|(n, t)| if n == l.n { format!("{OFF}{t}") } else { t.to_string() }).collect();
    }

    /// Gives a setting its value for everybody, or takes ours away.
    fn set(&mut self, key: &str, value: Option<&str>) {
        let mut own = self.own();
        own.retain(|(k, _)| k != key);
        own.extend(value.map(|v| (key.to_string(), v.to_string())));
        self.set_own(&own);
        if value.is_none() {
            return;
        }
        while let Some(l) = self.lines().into_iter().find(|l| l.key == key && l.when.is_empty()) {
            if self.is_own(&l) {
                break;
            }
            self.turn_off(&l);
        }
    }

    fn ports(&self) -> Vec<Line> {
        self.lines().into_iter().filter(|l| l.key == "port").collect()
    }
    /// Listens on `to` too. Naming one port takes away the usual one, so those of now are named with it.
    fn open(&mut self, now: &[u16], to: u16) {
        let elsewhere: Vec<String> = self.ports().iter().filter(|l| !self.is_own(l)).map(|l| l.value.clone()).collect();
        let mut own = self.own();
        own.retain(|(k, _)| k != "port");
        let mut all = now.to_vec();
        if !all.contains(&to) {
            all.push(to);
        }
        let new = all.iter().map(u16::to_string).filter(|p| !elsewhere.contains(p));
        own.splice(0..0, new.map(|p| ("port".to_string(), p)));
        self.set_own(&own);
    }
    fn close(&mut self, from: u16) {
        let from = from.to_string();
        let mut own = self.own();
        own.retain(|(k, v)| k != "port" || *v != from);
        self.set_own(&own);
        while let Some(l) = self.ports().into_iter().find(|l| l.value == from) {
            self.turn_off(&l);
        }
    }

    fn edits(&self, before: &Self) -> Vec<Edit> {
        let mut paths: Vec<&String> = before.files.keys().chain(self.files.keys()).collect();
        paths.sort();
        paths.dedup();
        let changed = paths.into_iter().filter(|p| before.files.get(*p) != self.files.get(*p));
        changed
            .map(|p| Edit { path: p.clone(), before: before.files.get(p).cloned(), after: self.files.get(p).cloned() })
            .collect()
    }
}

pub(super) enum Task<'a> {
    Open(u16),
    Close(u16),
    Passwords(bool),
    Root(&'a str),
}

impl State {
    /// A `ListenAddress` that names its port does not look at the setting `Port`.
    pub fn fixed(&self) -> Option<String> {
        let own_port = |v: &str| v.starts_with('[') && v.contains("]:") || v.matches(':').count() == 1;
        self.config.lines().into_iter().find(|l| l.key == "listenaddress" && own_port(&l.value)).map(|l| l.value)
    }

    fn load(&self, ports: bool) -> String {
        if !self.systemd || self.unit.is_empty() {
            return r#"kill -HUP "$(cat "$(eff | sed -n 's/^pidfile //p')")""#.into();
        }
        let s = &self.socket;
        if !self.listening {
            let first = if ports && !s.is_empty() { "systemctl daemon-reload; " } else { "" };
            // Stopped by a wrong configuration, it could not be reloaded.
            return format!("{first}systemctl reload {0}.service || systemctl restart {0}.service", self.unit);
        }
        if !ports {
            // Starting the service would stop the socket. Without it, each connection reads the files anew.
            return format!(
                "if systemctl is-active --quiet {0}.service; then systemctl reload {0}.service; fi",
                self.unit
            );
        }
        format!(
            "systemctl daemon-reload; systemctl restart {s}.socket || {{ systemctl stop {0}.service; systemctl restart {s}.socket; }}",
            self.unit
        )
    }

    /// The commands that make a change to sshd, with the way back. It only touches the files that change.
    pub fn plan(&self, task: Task<'_>, port: u16, place: &Place) -> Plan {
        let mut next = self.config.clone();
        let mut ports = self.settings.ports.clone();
        let mut after = vec![];
        match task {
            Task::Open(to) => {
                next.open(&ports, to);
                after = vec![format!("want 'port {to}'"), format!("want 'port {port}'")];
                if !ports.contains(&to) {
                    ports.push(to);
                }
            }
            Task::Close(from) => {
                next.close(from);
                ports.retain(|p| *p != from);
            }
            Task::Passwords(on) => {
                next.set("passwordauthentication", Some(if on { "yes" } else { "no" }));
                for k in &self.asks {
                    next.set(k, (!on).then_some("no"));
                }
                after.push(format!("want 'passwordauthentication {}'", if on { "yes" } else { "no" }));
                if !on {
                    after.push("want 'kbdinteractiveauthentication no'".into());
                }
            }
            Task::Root(v) => {
                next.set("permitrootlogin", Some(v));
                let shown = if v == "prohibit-password" { "(prohibit|without)-password" } else { v };
                after.push(format!("want 'permitrootlogin {shown}'"));
            }
        }
        let moves = matches!(task, Task::Open(_) | Task::Close(_));
        let mut edits = next.edits(&self.config);
        if moves && !self.socket.is_empty() && !self.generator {
            let all: String = ports.iter().map(|p| format!("ListenStream={p}\n")).collect();
            edits.push(Edit {
                path: format!("{}/systemd/system/{}.socket.d/zz-serversave.conf", place.etc, self.socket),
                before: self.listen.clone(),
                after: Some(format!("# Made by ServerSave.\n[Socket]\nListenStream=\n{all}")),
            });
        }
        let (mut backup, mut check, mut run, mut undo) = (String::new(), String::new(), vec![], String::new());
        for (i, e) in edits.iter().enumerate() {
            let p = q(&e.path);
            match &e.before {
                Some(b) => {
                    backup += &format!("cp -a {p} \"$old/f{i}\" || exit 1\n");
                    check += &format!("[ \"$(seal {p})\" = {} ] || stop 86\n", seal(b.as_bytes()));
                    undo += &format!("cp -a \"$old/f{i}\" {p}.serversave && mv -f {p}.serversave {p} || bad=1\n");
                }
                None => {
                    check += &format!("[ ! -e {p} ] || stop 86\n");
                    undo += &format!("rm -f {p} || bad=1\n");
                }
            }
            run.push(match &e.after {
                Some(a) => format!("put {p} {}", q(a)),
                None => format!("rm -f {p}"),
            });
        }
        run.push("sshd -t".into());
        run.extend(after);
        run.push(self.load(moves));
        run.push(format!("up {}", ports.iter().find(|p| **p == port).or(ports.last()).unwrap_or(&port)));
        match task {
            Task::Open(to) => run.push(format!("up {to}")),
            Task::Close(from) => run.push(format!("down {from}")),
            _ => {}
        }
        let has = r#"has() { command -v "$1" >/dev/null 2>&1; }"#;
        let head = format!("{has}\nrun={}\n{TOOLS}", q(&place.run));
        Plan {
            backup,
            check: format!("{head}{PUT}{check}"),
            run,
            undo: format!("{head}{undo}sshd -t && {{ {}; }} && up {port} || bad=1\n[ $bad = 0 ]", self.load(moves)),
            saved: true,
        }
    }
}

/// Replaces a file at once, with the owner, permissions and label of the previous one.
pub(super) const PUT: &str = r#"put() {
  if [ -L "$1" ]; then echo "$1 is a link to another file, so ServerSave does not change it" >&2; return 1; fi
  mkdir -p "$(dirname "$1")" && t=$(mktemp "$(dirname "$1")/.serversave.XXXXXX") || return 1
  if [ -e "$1" ]; then cp -a "$1" "$t"; else chmod "${3:-600}" "$t"; fi && printf %s "$2" > "$t" && mv -f "$t" "$1" || { rm -f "$t"; return 1; }
  if command -v restorecon >/dev/null 2>&1; then restorecon "$1" >/dev/null 2>&1; fi; return 0
}
"#;

fn settings(text: &str) -> (Settings, Vec<&'static str>) {
    let all: Vec<(String, String)> = text.lines().filter_map(split).collect();
    let get = |k: &str| all.iter().find(|(x, _)| x == k).map(|(_, v)| v.as_str()).unwrap_or("");
    let mut ports: Vec<u16> = all.iter().filter(|(k, _)| k == "port").filter_map(|(_, v)| v.parse().ok()).collect();
    ports.dedup();
    let mut asks = vec!["kbdinteractiveauthentication"];
    // Before OpenSSH 8.7 there were two, and the old name decided.
    if !get("challengeresponseauthentication").is_empty() {
        asks.push("challengeresponseauthentication");
    }
    let program = get("authorizedkeyscommand");
    let s = Settings {
        ports,
        root: if get("permitrootlogin") == "without-password" { "prohibit-password" } else { get("permitrootlogin") }
            .into(),
        password: get("passwordauthentication") == "yes",
        interactive: get("kbdinteractiveauthentication") == "yes" || get("challengeresponseauthentication") == "yes",
        pubkey: get("pubkeyauthentication") == "yes",
        tries: get("maxauthtries").parse().unwrap_or(0),
        methods: if get("authenticationmethods") == "any" { "" } else { get("authenticationmethods") }.into(),
        program: !matches!(program, "" | "none"),
        ..Default::default()
    };
    (s, asks)
}

fn parse(out: &str, etc: &str) -> State {
    let mut state = State::default();
    let (mut files, mut includes) = (vec![], vec![]);
    for (key, mut v) in fields(out) {
        let one = v.first().cloned().unwrap_or_default();
        match (key, v.len()) {
            ("t", _) => (state.settings, state.asks) = settings(&one),
            ("error", _) => state.settings.error = one,
            ("file", 2) => files.push((one, v.remove(1))),
            ("include", 2..) => includes.push((one, v.remove(1), v.split_off(1))),
            ("unit", _) => (state.unit, state.systemd) = (one, true),
            ("socket", _) => state.socket = one,
            ("listening", _) => state.listening = true,
            ("generator", _) => state.generator = true,
            ("listen", _) => state.listen = Some(one),
            _ => {}
        }
    }
    state.config = Config::new(etc, files, includes);
    let shown = ["passwordauthentication", "permitrootlogin", "pubkeyauthentication", "kbdinteractiveauthentication"];
    let apart = state.config.lines().into_iter().filter(|l| !l.when.is_empty() && shown.contains(&l.key.as_str()));
    state.settings.apart = apart.map(|l| format!("{}: {} {}", l.when, name(&l.key), l.value)).collect();
    state.settings.socket = state.listening;
    state
}

pub(super) async fn read(ssh: &Ssh, place: &Place) -> Result<State> {
    let out = script(ssh, place, &format!("{TOOLS}{READ}")).await?;
    if out.code == 83 {
        return Err(AppError::new(Code::NotFound, "The program sshd was not found on this server"));
    }
    Ok(parse(&out.ok()?.text(), &place.etc))
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAIN: &str = "/etc/ssh/sshd_config";
    const D: &str = "/etc/ssh/sshd_config.d";

    fn config(main: &str, others: &[(&str, &str)]) -> Config {
        let mut files = vec![(MAIN.to_string(), main.to_string())];
        files.extend(others.iter().map(|(n, t)| (format!("{D}/{n}"), t.to_string())));
        let found = others.iter().map(|(n, _)| format!("{D}/{n}")).collect();
        let pattern = main.lines().find_map(|l| l.strip_prefix("Include ")).unwrap_or("").to_string();
        let includes = if pattern.is_empty() { vec![] } else { vec![(MAIN.into(), pattern, found)] };
        Config::new("/etc", files, includes)
    }
    fn ports(c: &Config) -> Vec<String> {
        let mut all: Vec<String> = c.ports().into_iter().map(|l| l.value).collect();
        all.sort();
        all
    }
    /// What sshd would take.
    fn winner(c: &Config, key: &str) -> Option<String> {
        c.lines().into_iter().find(|l| l.key == key && l.when.is_empty()).map(|l| l.value)
    }

    #[test]
    fn a_port_is_added_and_the_old_one_leaves_wherever_it_is() {
        let folder = "Include /etc/ssh/sshd_config.d/*.conf\n";
        for (main, others) in [
            // The usual port, that nobody names.
            (format!("{folder}#Port 22\nUsePAM yes\n"), vec![]),
            (format!("{folder}Port 22\n"), vec![]),
            (format!("{folder}UsePAM yes\n"), vec![("10-port.conf", "port=22\n")]),
            (folder.to_string(), vec![("10-a.conf", "Port 22\n"), ("20-b.conf", "Port 22\n")]),
            ("#Port 22\nUsePAM yes\nMatch User git\n  X11Forwarding no\n".to_string(), vec![]),
            ("Port 22\nUsePAM yes\n".to_string(), vec![]),
            // Only for some, so it does not serve.
            ("UsePAM yes\nMatch User git\nInclude /etc/ssh/sshd_config.d/*.conf\n".to_string(), vec![]),
        ] {
            let first = config(&main, &others);
            let mut c = first.clone();
            c.open(&[22], 2222);
            let mut both = ports(&c);
            both.dedup();
            assert_eq!(both, ["22", "2222"], "{main}");
            // Again, as when it was repeated.
            let mut twice = c.clone();
            twice.open(&[22, 2222], 2222);
            assert_eq!(twice, c);
            c.close(22);
            assert_eq!(ports(&c), ["2222"], "{main} {c:?}");
            assert!(c.lines().iter().all(|l| l.key != "port" || l.when.is_empty()));
            // The rest of each file is still there.
            for (p, t) in &first.files {
                for l in t.lines().filter(|l| !l.to_lowercase().starts_with("port")) {
                    assert!(c.files[p].contains(l), "{l}");
                }
            }
        }
    }

    #[test]
    fn other_ports_stay_and_the_port_can_come_back() {
        let mut c = config("Include /etc/ssh/sshd_config.d/*.conf\nPort 22\nPort 2200\n", &[]);
        c.open(&[22, 2200], 2222);
        c.close(22);
        assert_eq!(ports(&c), ["2200", "2222"]);
        c.open(&[2200, 2222], 22);
        c.close(2222);
        assert_eq!(ports(&c), ["22", "2200"]);
    }

    #[test]
    fn our_value_wins_over_those_of_the_cloud() {
        let key = "passwordauthentication";
        let cloud = ("50-cloud-init.conf", "PasswordAuthentication yes\n");
        let mut c = config("Include /etc/ssh/sshd_config.d/*.conf\nPasswordAuthentication yes\n", &[cloud]);
        c.set(key, Some("no"));
        assert_eq!(winner(&c, key).as_deref(), Some("no"));
        // It is enough to be read first, so the file of the others is not touched.
        assert_eq!(c.files[&format!("{D}/50-cloud-init.conf")], cloud.1);
        c.set(key, Some("yes"));
        assert_eq!(winner(&c, key).as_deref(), Some("yes"));
        // Lines that are read before ours are turned off.
        for (main, others) in [
            ("PasswordAuthentication yes\nInclude /etc/ssh/sshd_config.d/*.conf\n", vec![]),
            ("Include /etc/ssh/sshd_config.d/*.conf\n", vec![("00-a.conf", "PasswordAuthentication yes\n")]),
        ] {
            let mut c = config(main, &others);
            c.set(key, Some("no"));
            assert_eq!(winner(&c, key).as_deref(), Some("no"), "{main}");
        }
        let mut c = config("PasswordAuthentication yes\nMatch User git\nPasswordAuthentication yes\n", &[]);
        c.set(key, Some("no"));
        assert_eq!(winner(&c, key).as_deref(), Some("no"));
        c.set(key, None);
        // With nothing of ours the file is the first one again, letter by letter.
        assert_eq!(c.files[MAIN], "PasswordAuthentication yes\nMatch User git\nPasswordAuthentication yes\n");
    }

    #[test]
    fn a_setting_never_takes_the_place_of_another() {
        let mut c = config("Include /etc/ssh/sshd_config.d/*.conf\n", &[]);
        c.open(&[22], 2222);
        c.set("permitrootlogin", Some("no"));
        c.set("passwordauthentication", Some("no"));
        c.close(22);
        let own = &c.files[&format!("{D}/00-serversave.conf")];
        assert_eq!(*own, format!("{HEAD}\nPort 2222\nPermitRootLogin no\nPasswordAuthentication no\n"));
    }

    fn state(socket: bool, generator: bool) -> State {
        let s = Settings { ports: vec![22], ..Default::default() };
        State {
            settings: s,
            config: config("Include /etc/ssh/sshd_config.d/*.conf\n", &[]),
            systemd: true,
            unit: "ssh".into(),
            socket: if socket { "ssh".into() } else { String::new() },
            listening: socket,
            generator,
            ..Default::default()
        }
    }

    #[test]
    fn it_is_tested_before_it_is_loaded() {
        let p = state(false, false).plan(Task::Open(2222), 22, &Place::default());
        let at = |t: &str| p.run.iter().position(|r| r.contains(t)).unwrap_or_else(|| panic!("{t} {:?}", p.run));
        assert!(at("00-serversave.conf") < at("sshd -t") && at("sshd -t") < at("want 'port 2222'"));
        assert!(at("want 'port 2222'") < at("systemctl reload ssh.service") && at("systemctl") < at("up 22"));
        assert!(p.undo.contains("rm -f '/etc/ssh/sshd_config.d/00-serversave.conf'") && p.saved);
    }

    #[test]
    fn systemd_listens_where_ssh_has_a_socket() {
        let place = Place::default();
        let old = state(true, false).plan(Task::Open(2222), 22, &place);
        let run = old.run.join("\n");
        assert!(run.contains("ssh.socket.d/zz-serversave.conf"), "{run}");
        assert!(run.contains("ListenStream=\nListenStream=22\nListenStream=2222\n"), "{run}");
        assert!(run.contains("systemctl daemon-reload; systemctl restart ssh.socket"));
        assert!(old.undo.contains("systemctl restart ssh.socket"));
        // Newer versions of Ubuntu take the ports from the configuration of sshd.
        let new = state(true, true).plan(Task::Open(2222), 22, &place).run.join("\n");
        assert!(!new.contains("ListenStream") && new.contains("systemctl restart ssh.socket"));
        // Nothing to do with ports.
        let other = state(true, false).plan(Task::Root("no"), 22, &place).run.join("\n");
        assert!(!other.contains("socket") && other.contains("systemctl reload ssh.service"));
        assert!(!other.contains("restart"), "{other}");
        // Only enabled: its ports are written for the next restart, and it is not started now.
        let later = State { listening: false, ..state(true, false) };
        let later = later.plan(Task::Open(2222), 22, &place).run.join("\n");
        assert!(later.contains("ListenStream=2222") && later.contains("daemon-reload; systemctl reload ssh.service"));
        assert!(!later.contains("restart ssh.socket"), "{later}");
    }

    #[test]
    fn reads_what_sshd_applies() {
        let new = "port 22\nport 2222\npermitrootlogin without-password\npasswordauthentication no\nkbdinteractiveauthentication yes\npubkeyauthentication yes\nmaxauthtries 6\nauthenticationmethods any\nauthorizedkeyscommand none\n";
        let (s, asks) = settings(new);
        assert_eq!(
            (s.ports, s.root.as_str(), s.password, s.interactive),
            (vec![22, 2222], "prohibit-password", false, true)
        );
        assert!(s.pubkey && s.tries == 6 && s.methods.is_empty() && !s.program && asks.len() == 1);
        let (s, asks) = settings(
            "challengeresponseauthentication no\nkbdinteractiveauthentication no\nauthenticationmethods publickey,password\n",
        );
        assert!(asks.len() == 2 && !s.interactive && s.methods == "publickey,password");
    }

    #[test]
    fn an_address_with_its_own_port_is_seen() {
        for (value, fixed) in
            [("0.0.0.0", false), ("::", false), ("0.0.0.0:22", true), ("[::]:22", true), ("fe80::1", false)]
        {
            let s = State { config: config(&format!("ListenAddress {value}\n"), &[]), ..Default::default() };
            assert_eq!(s.fixed().is_some(), fixed, "{value}");
        }
    }
}
