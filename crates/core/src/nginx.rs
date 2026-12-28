//! nginx on the server or inside a container. Every change is tested by nginx itself and undone if it
//! does not pass, so a mistake never reaches the sites that are running.
use crate::{
    docker,
    error::{AppError, Code, Result},
    remote::{check, checked, seal, written, Expect, KEEP},
    ssh::{q, Output, Ssh},
};
use base64::{prelude::BASE64_STANDARD, Engine as _};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

/// Exit codes of the scripts, apart from the ones shared with `remote`.
const NOT_FOUND: u32 = 80;
const REFUSED: u32 = 81;

/// Finds nginx, its main file and how it is controlled. `$w` is a private folder that goes away.
const START: &str = r#"trap '' HUP PIPE
PATH="$PATH:/usr/local/sbin:/usr/sbin:/sbin:/usr/local/nginx/sbin:/usr/local/openresty/nginx/sbin"; export PATH
command -v nginx >/dev/null 2>&1 || exit 80
w=$(mktemp -d) || exit 1; trap 'rm -rf "$w"' EXIT
option() { nginx -V 2>&1 | tr ' ' '\n' | sed -n "s/^--$1=//p" | head -n 1; }
prefix=$(option prefix); [ -n "$prefix" ] || prefix=/usr/local/nginx
# Paths that are not absolute start at the prefix, as in OpenResty and other builds without packages.
from() { case "$1" in "") printf %s "$2";; /*) printf %s "$1";; *) printf %s "$prefix/$1";; esac; }
conf=$(from "$(option conf-path)" "$prefix/conf/nginx.conf"); [ -f "$conf" ] || conf=/etc/nginx/nginx.conf
errors=$(from "$(option error-log-path)" "$prefix/logs/error.log"); [ -d "$(dirname "$errors")" ] || errors=/var/log/nginx/error.log
root=$(dirname "$conf")
service() { [ -d /run/systemd/system ] && systemctl cat nginx.service >/dev/null 2>&1; }
alive() {
  if service; then systemctl is-active --quiet nginx; return; fi
  f=$(sed -n 's/^[[:space:]]*pid[[:space:]][[:space:]]*\([^;]*\);.*/\1/p' "$conf" | head -n 1)
  [ -n "$f" ] || f=$(option pid-path); f=$(from "$f" "$prefix/logs/nginx.pid")
  n=$(cat "$f" 2>/dev/null) && [ -n "$n" ] && [ -d "/proc/$n" ]
}
reload() { if service; then systemctl reload nginx; else nginx -s reload; fi; }
links() { for l in "$root"/sites-enabled/*; do if [ -L "$l" ] && [ "$(readlink -f "$l")" = "$(readlink -f "$1")" ]; then printf '%s\n' "$l"; fi; done; }
b64() { base64 | tr -d '\n'; }
"#;

const OVERVIEW: &str = r#"
printf 'version %s\n' "$(nginx -v 2>&1 | b64)"
printf 'root %s\n' "$(printf %s "$root" | b64)"
if alive; then echo 'running -'; fi
if nginx -T > "$w/all" 2> "$w/err"; then echo 'valid -'; fi
printf 'test %s\n' "$(b64 < "$w/err")"
file() {
  [ -f "$3" ] && [ -r "$3" ] || return 0
  if [ "$(wc -c < "$3")" -gt 1048576 ]; then return 0; fi
  printf 'file %s %s %s ' "$1" "$2" "$(printf %s "$3" | b64)"; b64 < "$3"; echo
}
file main 1 "$conf"
for f in "$root"/sites-available/*; do if [ -n "$(links "$f")" ]; then file site 1 "$f"; else file site 0 "$f"; fi; done
for f in "$root"/sites-enabled/*; do
  if [ -L "$f" ]; then case "$(readlink -f "$f")" in "$(readlink -f "$root/sites-available")"/*) continue;; esac; fi
  file site 1 "$f"
done
for d in http.d conf.d; do
  for f in "$root/$d"/*.conf; do file site 1 "$f"; done
  for f in "$root/$d"/*.conf.disabled; do file site 0 "$f"; done
done
sed -n 's/^# configuration file \(.*\):$/\1/p' "$w/all" | while IFS= read -r f; do
  case "$f" in "$root"/sites-enabled/*|"$root"/conf.d/*|"$root"/http.d/*|"$conf") ;; *) if grep -q 'server_name' "$f" 2>/dev/null; then file other 1 "$f"; fi;; esac
done
for c in /etc/letsencrypt/live/*/fullchain.pem; do
  if [ -e "$c" ]; then printf 'cert %s %s\n' "$(printf %s "$c" | b64)" "$(openssl x509 -enddate -noout -in "$c" 2>/dev/null | cut -d= -f2 | b64)"; fi
done
if [ -f "$errors" ]; then printf 'log %s\n' "$(tail -n 40 "$errors" 2>/dev/null | b64)"; fi
"#;

/// Tests what was done. `undo` belongs to each change. Only a configuration that worked before can say
/// that the change is what broke it; if it was already broken, step by step repairs must be possible.
/// The test does not notice a port that another program uses. nginx says that in its log when it reloads,
/// keeps the previous configuration, and would not start again with the new one.
const FINISH: &str = r##"
nginx -t > "$w/out" 2>&1; bad=$?
if [ $bad -ne 0 ] && [ $before -eq 0 ]; then undo; cat "$w/out" >&2; exit 81; fi
if [ $bad -eq 0 ] && [ -n "$live" ]; then
  nginx -T > "$w/all" 2>/dev/null
  if ! grep -qxF "# configuration file $live:" "$w/all"; then undo; echo "nginx does not load $live. Its main file includes other folders." >&2; exit 81; fi
fi
if [ $bad -eq 0 ] && alive; then
  size=0; if [ -f "$errors" ]; then size=$(wc -c < "$errors"); fi
  if reload > "$w/reload" 2>&1; then reloaded=1; else cat "$w/reload" >> "$w/out"; fi
  sleep 1
  if [ -f "$errors" ] && tail -c "+$((size+1))" "$errors" 2>/dev/null | grep '\[emerg\]' > "$w/emerg"; then
    if [ $before -eq 0 ]; then undo; reload >/dev/null 2>&1; cat "$w/emerg" >&2; exit 81; fi
    reloaded=; cat "$w/emerg" >> "$w/out"
  fi
fi
if [ -n "$kept" ]; then printf 'kept %s\n' "$(printf %s "$kept" | b64)"; fi
if [ $bad -eq 0 ]; then
  echo 'valid -'
  if [ -n "$reloaded" ]; then echo 'reloaded -'; fi
fi
if alive; then echo 'running -'; fi
printf 'path %s\n' "$(printf %s "$p" | b64)"
printf 'test %s\n' "$(b64 < "$w/out")"
"##;

#[derive(Debug, Serialize)]
pub struct File {
    /// `main`, `site`, or `other` for one that is included from somewhere else.
    pub kind: String,
    pub enabled: bool,
    pub path: String,
    pub text: String,
    pub seal: String,
}

#[derive(Debug, Serialize)]
pub struct Certificate {
    pub path: String,
    /// As OpenSSL writes it, or empty.
    pub until: String,
}

#[derive(Debug, Default, Serialize)]
pub struct Overview {
    pub version: String,
    pub root: String,
    pub running: bool,
    pub valid: bool,
    /// What `nginx -t` said.
    pub test: String,
    pub log: String,
    pub files: Vec<File>,
    pub certificates: Vec<Certificate>,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Change {
    Save {
        path: String,
        text: String,
        seal: String,
    },
    /// Goes where this installation keeps its sites, already enabled.
    Create {
        name: String,
        text: String,
    },
    Enable {
        path: String,
        on: bool,
    },
    Delete {
        path: String,
        seal: String,
    },
}

#[derive(Debug, Default, Serialize)]
pub struct Changed {
    pub path: String,
    pub valid: bool,
    pub reloaded: bool,
    pub running: bool,
    pub test: String,
    /// Where the previous version is.
    pub kept: Option<String>,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Control {
    Start,
    Reload,
    Restart,
}

#[derive(Debug, Deserialize)]
pub struct Probe {
    pub name: String,
    pub port: u16,
    pub tls: bool,
}

#[derive(Debug, Serialize, PartialEq)]
pub struct Answer {
    /// HTTP status, or 0 without an answer.
    pub status: u16,
    pub trusted: bool,
    pub error: String,
}

/// Runs on the server, or inside a container that has a shell.
async fn run(ssh: &Ssh, at: Option<&str>, script: &str, stdin: &str) -> Result<Output> {
    let input = stdin.as_bytes().to_vec();
    match at {
        None => ssh.exec_input(script, input).await,
        Some(c) => ssh.exec_input(&format!("docker exec -i {} sh -c {}", docker::checked(c)?, q(script)), input).await,
    }
}

fn finished(path: &str, out: Output) -> Result<Output> {
    match out.code {
        NOT_FOUND => Err(AppError::new(Code::NotFound, "nginx was not found")),
        REFUSED => Err(AppError::new(Code::Invalid, out.stderr.trim().to_string())),
        _ => written(path, out),
    }
}

fn plain(field: &str) -> String {
    let bytes = BASE64_STANDARD.decode(field).unwrap_or_default();
    String::from_utf8_lossy(&bytes).trim_end_matches('\n').to_string()
}

/// Containers in execution that look like nginx.
pub async fn containers(ssh: &Ssh) -> Result<Vec<String>> {
    let script = "command -v docker >/dev/null 2>&1 || exit 0; docker ps --format '{{.Names}} {{.Image}} {{.Command}}'";
    let out = ssh.exec(script).await?.ok()?.text();
    let found = out.lines().filter_map(|l| {
        let (name, rest) = l.split_once(' ')?;
        ["nginx", "openresty"].iter().any(|n| rest.contains(n)).then(|| name.to_string())
    });
    Ok(found.collect())
}

pub async fn overview(ssh: &Ssh, at: Option<&str>) -> Result<Overview> {
    let out = finished("nginx", run(ssh, at, &format!("{START}{OVERVIEW}"), "").await?)?.text();
    let (mut o, mut seen) = (Overview::default(), HashSet::new());
    for line in out.lines() {
        let part: Vec<&str> = line.split(' ').collect();
        match part.as_slice() {
            ["version", v] => o.version = plain(v).trim_start_matches("nginx version: ").to_string(),
            ["root", v] => o.root = plain(v),
            ["running", _] => o.running = true,
            ["valid", _] => o.valid = true,
            ["test", v] => o.test = plain(v),
            ["log", v] => o.log = plain(v),
            ["cert", path, until] => o.certificates.push(Certificate { path: plain(path), until: plain(until) }),
            ["file", kind, on, path, text] => {
                let path = plain(path);
                // A file that is not UTF-8 would be damaged by editing it here.
                let bytes = BASE64_STANDARD.decode(text).unwrap_or_default();
                let seal = seal(&bytes);
                if let (true, Ok(text)) = (seen.insert(path.clone()), String::from_utf8(bytes)) {
                    o.files.push(File { kind: kind.to_string(), enabled: *on == "1", path, text, seal });
                }
            }
            _ => {}
        }
    }
    Ok(o)
}

/// Makes one change, tests it, and reloads nginx when it is running. Undone if nginx does not accept it.
pub async fn change(ssh: &Ssh, at: Option<&str>, change: &Change) -> Result<Changed> {
    let copy_back = r#"if [ -n "$kept" ]; then cat "$w/old" > "$p"; else rm -f "$p"; fi"#;
    let received = |text: &str| {
        format!(
            r#"cat > "$w/new"; [ "$(wc -c < "$w/new")" -eq {} ] || {{ echo "The content did not arrive complete" >&2; exit 1; }}
"#,
            text.len()
        )
    };
    let store = r#"cat "$w/new" > "$p" || { undo; exit 1; }
"#;
    let (path, text, steps) = match change {
        Change::Save { path, text, seal } => {
            let path = checked(path)?;
            let steps = format!(
                r#"p={}; {}
{}undo() {{ {copy_back}; }}
cp -p "$p" "$w/old" && keep "$p" || exit 1
{store}"#,
                q(&path),
                check(Expect::Same(seal)),
                received(text)
            );
            (path, text.as_str(), steps)
        }
        Change::Create { name, text } => {
            let ok = name.starts_with(|c: char| c.is_ascii_alphanumeric())
                && name.len() < 200
                && name.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c));
            if !ok {
                return Err(AppError::new(Code::Invalid, format!("Invalid file name: {name}")));
            }
            let steps = format!(
                r#"n={}
if [ -d "$root/sites-available" ] && [ -d "$root/sites-enabled" ]; then p="$root/sites-available/$n"; live="$root/sites-enabled/$n"
else d=conf.d; if [ -d "$root/http.d" ]; then d=http.d; fi; mkdir -p "$root/$d" || exit 1; p="$root/$d/${{n%.conf}}.conf"; live="$p"; fi
if [ -e "$live" ] || [ -L "$live" ]; then exit 77; fi
{}
{}undo() {{ rm -f "$p"; if [ "$live" != "$p" ]; then rm -f "$live"; fi; }}
umask 022; {store}if [ "$live" != "$p" ]; then ln -s "$p" "$live" || {{ undo; exit 1; }}; fi
"#,
                q(name),
                check(Expect::Nothing),
                received(text)
            );
            (name.clone(), text.as_str(), steps)
        }
        Change::Enable { path, on: true } => {
            let path = checked(path)?;
            let steps = format!(
                r#"p={}; [ -f "$p" ] || exit 76
case "$p" in
  "$root"/sites-available/*) live="$root/sites-enabled/$(basename "$p")"; to="$p"; {REMEMBERED}
    if [ -s "$note" ]; then {{ IFS= read -r l; IFS= read -r t; }} < "$note"; case "$l" in "$root"/sites-enabled/*) live="$l"; to="$t";; esac; fi
    make() {{ ln -s "$to" "$live" || return 1; if [ "$(readlink -f "$live")" != "$(readlink -f "$p")" ]; then rm -f "$live"; ln -s "$p" "$live"; fi; }}; undo() {{ rm -f "$live"; }};;
  *.conf.disabled) old="$p"; live="${{p%.disabled}}"; make() {{ mv "$old" "$live" && p="$live"; }}; undo() {{ mv "$live" "$old"; }};;
  *) echo "$p cannot be turned on from here" >&2; exit 81;;
esac
if [ -e "$live" ] || [ -L "$live" ]; then exit 77; fi
make || exit 1
"#,
                q(&path)
            );
            (path, "", steps)
        }
        Change::Enable { path, on: false } => {
            let path = checked(path)?;
            let steps = format!(
                r#"p={}; [ -f "$p" ] || exit 76
case "$p" in
  "$root"/sites-available/*) {UNLINK}undo() {{ relink; }}
    {REMEMBERED}; if [ -f "$w/targets" ]; then cp "$w/targets" "$note"; fi;;
  "$root"/sites-enabled/*) old="$p"; new="$root/sites-available/$(basename "$p")"; if [ -e "$new" ]; then exit 77; fi
    mkdir -p "$root/sites-available" && mv "$old" "$new" && p="$new" || exit 1; undo() {{ mv "$new" "$old"; }};;
  "$root"/conf.d/*.conf|"$root"/http.d/*.conf) old="$p"; new="$p.disabled"; if [ -e "$new" ]; then exit 77; fi
    mv "$old" "$new" && p="$new" || exit 1; undo() {{ mv "$new" "$old"; }};;
  *) echo "$p cannot be turned off from here" >&2; exit 81;;
esac
"#,
                q(&path)
            );
            (path, "", steps)
        }
        Change::Delete { path, seal } => {
            let path = checked(path)?;
            let steps = format!(
                r#"p={}; {}
if [ "$p" = "$conf" ]; then echo "The main file of nginx is not deleted from here" >&2; exit 81; fi
cp -p "$p" "$w/old" && keep "$p" || exit 1
target=$(readlink "$p" 2>/dev/null)
{UNLINK}undo() {{
  relink
  if [ -e "$p" ] || [ -L "$p" ]; then return; fi
  if [ -n "$target" ]; then ln -s "$target" "$p"; else cp -p "$w/old" "$p"; fi
}}
rm -f "$p" || {{ undo; exit 1; }}
"#,
                q(&path),
                check(Expect::Same(seal))
            );
            (path, "", steps)
        }
    };
    let script =
        format!("{START}{KEEP}live=; kept=; target=; reloaded=; nginx -t >/dev/null 2>&1; before=$?\n{steps}{FINISH}");
    let out = finished(&path, run(ssh, at, &script, text).await?)?.text();
    let mut done = Changed { path, ..Default::default() };
    for line in out.lines() {
        match line.split_once(' ').unwrap_or((line, "")) {
            ("kept", v) => done.kept = Some(plain(v)),
            ("path", v) => done.path = plain(v),
            ("test", v) => done.test = plain(v),
            ("valid", _) => done.valid = true,
            ("reloaded", _) => done.reloaded = true,
            ("running", _) => done.running = true,
            _ => {}
        }
    }
    Ok(done)
}

/// Takes the links of `$p` out of sites-enabled. `relink` puts them back.
const UNLINK: &str = r#"links "$p" > "$w/links"
  relink() { if [ -f "$w/targets" ]; then while IFS= read -r l && IFS= read -r t; do ln -s "$t" "$l"; done < "$w/targets"; fi; }
  while IFS= read -r l; do
    t=$(readlink "$l"); rm -f "$l" || { relink; exit 1; }
    printf '%s\n%s\n' "$l" "$t" >> "$w/targets"
  done < "$w/links"
  "#;

/// Where the name and the target of the link are written when a site is turned off. The name decides
/// the order in which sites load, and with it the default one.
const REMEMBERED: &str = r#"private && note="$b/links$(printf %s "$p" | tr / _)" || exit 1"#;

/// Starts, reloads or restarts, only with a configuration that nginx accepts: restarting with a wrong
/// one would leave every site offline.
pub async fn control(ssh: &Ssh, at: Option<&str>, what: Control) -> Result<()> {
    let test = r#"nginx -t > "$w/out" 2>&1 || { cat "$w/out" >&2; exit 81; }
"#;
    let ended = r#"sleep 1; if ! alive; then echo "nginx is not running" >&2; if service; then journalctl -u nginx -n 10 --no-pager >&2; fi; exit 81; fi"#;
    if let (Some(c), Control::Restart) = (at, what) {
        finished("nginx", run(ssh, at, &format!("{START}{test}"), "").await?)?;
        ssh.exec(&format!("docker restart {}", docker::checked(c)?)).await?.ok()?;
        finished("nginx", run(ssh, at, &format!("{START}{ended}"), "").await?)?;
        return Ok(());
    }
    let act = match what {
        Control::Reload => r#"reload > "$w/out" 2>&1"#,
        Control::Start => r#"if service; then systemctl start nginx; else nginx; fi > "$w/out" 2>&1"#,
        Control::Restart => {
            r#"if service; then systemctl restart nginx; else nginx -s quit; i=0; while alive && [ $i -lt 20 ]; do i=$((i+1)); sleep 1; done; nginx; fi > "$w/out" 2>&1"#
        }
    };
    let script = format!("{START}{test}{act} || {{ cat \"$w/out\" >&2; exit 81; }}\n{ended}");
    finished("nginx", run(ssh, at, &script, "").await?)?;
    Ok(())
}

/// Asks each site for its first page from the server itself, so neither DNS nor a proxy takes part.
pub async fn probe(ssh: &Ssh, at: Option<&str>, sites: &[Probe]) -> Result<Vec<Answer>> {
    let mut script = String::from(
        r#"command -v curl >/dev/null 2>&1 || { echo "curl is not installed there" >&2; exit 1; }
w=$(mktemp -d) || exit 1; trap 'rm -rf "$w"' EXIT
ask() { curl $5 -sS -o /dev/null -m 10 -w '%{http_code}' --resolve "$2:$3:127.0.0.1" "$4://$2:$3/" 2> "$w/$1.e"; }
one() {
  t=1; c=$(ask "$@" ""); r=$?
  case $r in 35|51|58|60|77|83|90|91) t=0; c=$(ask "$@" -k); r=$?;; esac
  if [ $r -eq 0 ]; then e=; else e=$(tr '\n' ' ' < "$w/$1.e"); fi
  printf '%s %s %s\n' "$c" "$t" "$e" > "$w/$1"
}
"#,
    );
    for (i, s) in sites.iter().enumerate() {
        if s.name.is_empty() || !s.name.chars().all(|c| c.is_ascii_alphanumeric() || ".-_".contains(c)) {
            return Err(AppError::new(Code::Invalid, format!("Invalid site name: {}", s.name)));
        }
        let scheme = if s.tls { "https" } else { "http" };
        // A few at a time, because this also runs on small servers.
        let pause = if i % 8 == 7 { "wait\n" } else { "" };
        script += &format!("one {i} {} {} {scheme} &\n{pause}", q(&s.name), s.port);
    }
    script += &format!("wait; i=0; while [ $i -lt {} ]; do cat \"$w/$i\"; i=$((i+1)); done", sites.len());
    let out = run(ssh, at, &script, "").await?.ok()?.text();
    let answers = out.lines().map(|l| {
        let mut part = l.splitn(3, ' ');
        Answer {
            status: part.next().and_then(|c| c.parse().ok()).unwrap_or(0),
            trusted: part.next() == Some("1"),
            error: part.next().unwrap_or("").trim().to_string(),
        }
    });
    Ok(answers.collect())
}
