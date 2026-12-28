//! The keys that open each user, from the files that sshd itself reads. Only what tells them apart leaves the
//! server module: never the key.
use super::{deploys, fields, invalid, logins, same, script, sshd, waiting_in, Place};
use crate::{
    config::{Server, SshAuth},
    engine::Engine,
    error::{AppError, Code, Result},
    remote::{self, seal, KEEP},
    ssh::{q, secret_key, Ssh},
};
use base64::{
    prelude::{BASE64_STANDARD, BASE64_STANDARD_NO_PAD},
    Engine as _,
};
use chrono::{DateTime, Utc};
use russh::keys::{load_secret_key, HashAlg, PublicKey};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{collections::HashSet, sync::Arc};

const LONGEST: usize = 16_000;

/// Users that can enter, and also those without a shell that have a file of keys, such as the ones for SFTP.
const READ: &str = r#"
eff > "$w/t" 2>/dev/null
say set "$(grep -iE '^(authorizedkeyscommand|passwordauthentication|kbdinteractiveauthentication) ' "$w/t")"
files=$(sed -n 's/^authorizedkeysfile //p' "$w/t"); files=${files:-.ssh/authorized_keys .ssh/authorized_keys2}
getent passwd | head -n 3000 > "$w/users"
while IFS=: read -r user _ uid _ _ home shell; do
  case "$shell" in */nologin|*/false|*/sync|*/shutdown|*/halt) enters=0 ;; *) enters=1 ;; esac
  case "$home" in /*) ;; *) continue ;; esac
  : > "$w/one"; any=0; first=
  set -f
  for f in $files; do
    if [ "$f" = none ]; then continue; fi
    case "$f" in *%*) f=$(printf %s "$f" | awk -v h="$home" -v u="$user" -v i="$uid" '{ o = ""
      while (n = index($0, "%")) { c = substr($0, n + 1, 1); o = o substr($0, 1, n - 1) (c == "h" ? h : c == "u" ? u : c == "U" ? i : c == "%" ? "%" : ""); $0 = substr($0, n + 2) }
      print o $0 }') ;; esac
    case "$f" in /*) p=$f ;; *) p="${home%/}/$f" ;; esac
    first=${first:-$p}
    if [ -f "$p" ]; then any=1; printf 'keys %s %s %s\n' "$(printf %s "$p" | b64)" "$(head -c 300000 "$p" | b64)" "$(stat -L -c %d:%i "$p" | b64)" >> "$w/one"; fi
  done
  set +f
  if [ $enters = 1 ] || [ $any = 1 ]; then printf 'user %s %s %s %s\n' "$(printf %s "$user" | b64)" "$(printf %s "$home" | b64)" "$(printf %s "$first" | b64)" "$(printf %s "$enters" | b64)"; cat "$w/one"; fi
done < "$w/users"
exit 0"#;

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Key {
    /// `SHA256:...`, which is also what the log of sshd writes.
    pub print: String,
    pub kind: String,
    pub bits: u32,
    pub comment: String,
    /// What limits it, one by one.
    pub options: Vec<String>,
    pub path: String,
    /// ServerSave enters this server with it.
    pub mine: bool,
    /// The automatic deploy it belongs to. The repository is empty when this computer does not know it.
    pub deploy: Option<Deploy>,
    pub last: Option<DateTime<Utc>>,
    pub from: String,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Deploy {
    pub id: String,
    pub repository: String,
}

#[derive(Debug, Default, Serialize)]
pub struct User {
    pub name: String,
    /// Without a shell it can only use what sshd allows by itself, such as SFTP.
    pub shell: bool,
    pub keys: Vec<Key>,
    /// Lines that are not a key.
    pub odd: usize,
    #[serde(skip)]
    home: String,
    #[serde(skip)]
    first: String,
    #[serde(skip)]
    files: Vec<File>,
}

#[derive(Debug, Default)]
struct File {
    path: String,
    bytes: Vec<u8>,
    /// Which file it really is, whatever path leads to it. Several users may share one.
    real: String,
}

#[derive(Debug, Default, Serialize)]
pub struct Keys {
    pub users: Vec<User>,
    /// How far back the log goes, so "never used" is not said of what is only old.
    pub since: Option<DateTime<Utc>>,
    /// Someone can still enter with a password.
    pub password: bool,
    /// A program of the server gives keys too.
    pub program: bool,
    /// Which key ServerSave uses could not be known, so none can be revoked.
    pub unsure: bool,
}

/// A private key, in any of its usual forms. It must never leave the computer of its owner.
pub fn is_private(text: &str) -> bool {
    let t = text.to_uppercase();
    t.contains("PRIVATE KEY") || t.contains("PUTTY-USER-KEY-FILE")
}

/// Position of the first space outside quotes.
fn end_of(text: &str) -> usize {
    let (mut quoted, mut escaped) = (false, false);
    for (i, c) in text.char_indices() {
        match c {
            '\\' if !escaped => {
                escaped = true;
                continue;
            }
            '"' if !escaped => quoted = !quoted,
            ' ' | '\t' if !quoted => return i,
            _ => {}
        }
        escaped = false;
    }
    text.len()
}

fn options(text: &str) -> Vec<String> {
    let (mut all, mut one, mut quoted, mut escaped) = (vec![], String::new(), false, false);
    for c in text.chars() {
        if c == '"' && !escaped {
            quoted = !quoted;
        }
        escaped = c == '\\' && !escaped;
        if c == ',' && !quoted {
            all.push(std::mem::take(&mut one));
        } else {
            one.push(c);
        }
    }
    all.push(one);
    // The value of a variable may be a secret.
    let hide = |o: String| if o.to_lowercase().starts_with("environment=") { "environment".into() } else { o };
    all.into_iter().filter(|o| !o.is_empty()).map(hide).collect()
}

fn is_kind(w: &str) -> bool {
    ["ssh-", "ecdsa-", "sk-"].iter().any(|p| w.starts_with(p))
        && w.chars().all(|c| c.is_ascii_alphanumeric() || "-@.".contains(c))
}

/// The pieces of a key as it travels: each one with its length in front.
fn pieces(mut blob: &[u8]) -> Vec<&[u8]> {
    let mut all = vec![];
    while let Some((n, rest)) = blob.split_first_chunk::<4>() {
        let Some((one, rest)) = rest.split_at_checked(u32::from_be_bytes(*n) as usize) else { break };
        all.push(one);
        blob = rest;
    }
    all
}

fn print(blob: &[u8]) -> String {
    format!("SHA256:{}", BASE64_STANDARD_NO_PAD.encode(Sha256::digest(blob)))
}

/// One line of the file. `None` when it is not a key; nothing at all when it is empty or a comment.
fn line(text: &str) -> Option<Option<Key>> {
    let text = text.trim();
    if text.is_empty() || text.starts_with('#') {
        return None;
    }
    let (limits, rest) = if is_kind(text.split_whitespace().next()?) {
        ("", text)
    } else {
        let n = end_of(text);
        (&text[..n], text[n..].trim_start())
    };
    let mut w = rest.splitn(3, [' ', '\t']);
    let (kind, blob) = (w.next().unwrap_or(""), BASE64_STANDARD.decode(w.next().unwrap_or("")).unwrap_or_default());
    let parts = pieces(&blob);
    if !is_kind(kind) || parts.first() != Some(&kind.as_bytes()) {
        return Some(None);
    }
    let bits = match kind {
        "ssh-rsa" => parts.get(2).map_or(0, |n| {
            let n = &n[n.iter().take_while(|b| **b == 0).count()..];
            n.first().map_or(0, |b| n.len() as u32 * 8 - b.leading_zeros())
        }),
        "ssh-dss" => 1024,
        k if k.contains("nistp384") => 384,
        k if k.contains("nistp521") => 521,
        _ => 256,
    };
    let short = match kind {
        "ssh-rsa" => "RSA",
        "ssh-dss" => "DSA",
        k if k.starts_with("sk-") => "FIDO",
        k if k.contains("ed25519") => "ED25519",
        k if k.starts_with("ecdsa-") => "ECDSA",
        k => k,
    };
    let limits = options(limits);
    let deploy = limits.iter().find_map(|o| {
        let id = o.strip_prefix("command=\"")?.strip_suffix(".sh\"")?.rsplit_once("/.serversave/deploy/")?.1;
        id.chars().all(|c| c.is_ascii_hexdigit()).then(|| Deploy { id: id.into(), repository: String::new() })
    });
    Some(Some(Key {
        print: print(&blob),
        kind: short.into(),
        bits,
        comment: w.next().unwrap_or("").trim().chars().filter(|c| !c.is_control()).take(200).collect(),
        options: limits,
        deploy,
        ..Default::default()
    }))
}

fn parse(out: &str) -> Keys {
    let mut all = Keys::default();
    for (key, v) in fields(out) {
        match (key, &v[..]) {
            ("set", [t]) => {
                all.password = t.lines().any(|l| l.contains("authentication yes"));
                all.program = t.lines().any(|l| l.starts_with("authorizedkeyscommand ") && !l.ends_with(" none"));
            }
            ("user", [name, home, first, enters]) => all.users.push(User {
                name: name.clone(),
                home: home.clone(),
                first: first.clone(),
                shell: enters == "1",
                ..Default::default()
            }),
            _ => {}
        }
    }
    // The files again, as bytes: they may not be text, and they are written back as they came.
    let mut at = 0;
    for l in out.lines() {
        match l.split(' ').collect::<Vec<_>>()[..] {
            ["user", ..] => at += 1,
            ["keys", path, content, real] => {
                let Some(u) = all.users.get_mut(at - 1) else { continue };
                let path = crate::work::plain(path);
                let bytes = BASE64_STANDARD.decode(content).unwrap_or_default();
                for l in String::from_utf8_lossy(&bytes).lines() {
                    match line(l) {
                        Some(Some(k)) => u.keys.push(Key { path: path.clone(), ..k }),
                        Some(None) => u.odd += 1,
                        None => {}
                    }
                }
                u.files.push(File { path, bytes, real: crate::work::plain(real).trim().into() });
            }
            _ => {}
        }
    }
    all
}

/// Whether ServerSave enters with a key of this file: the same key, in a file that its own user reads too, or
/// in any file when the ones that we know of that user do not have it. A `Match` can give it others.
fn is_own(all: &Keys, mine: &[(String, String)], user: &str, path: &str, print: &str) -> bool {
    let of = |name: &str| all.users.iter().find(|u| u.name == name);
    let real = |u: &User| u.files.iter().find(|f| f.path == path).map(|f| f.real.clone()).unwrap_or_default();
    let here = of(user).map(real).unwrap_or_default();
    mine.iter().filter(|(_, p)| p == print).any(|(name, _)| match of(name) {
        Some(u) => {
            name == user
                || u.files.iter().any(|f| f.path == path || !here.is_empty() && f.real == here)
                || !u.keys.iter().any(|k| k.print == print)
        }
        // The list of the server does not say what that user reads, so it could be this file.
        None => true,
    })
}

/// The keys with which this computer enters, by user. `Err` when one of them could not be opened.
fn own(engine: &Engine, server: &str) -> Result<Vec<(String, String)>> {
    let config = engine.config();
    let mut all = vec![];
    let here = config.server(server)?;
    let alias = |s: &&Server| s.host_key.is_some() && s.host_key == here.host_key;
    let others = config.servers.iter().filter(alias).filter(|s| !same(&config.servers, here).any(|x| x.id == s.id));
    for s in same(&config.servers, here).chain(others) {
        let SshAuth::Key { path } = &s.auth else { continue };
        let secret = engine.secrets.get(&secret_key(&s.id))?.filter(|x| !x.is_empty());
        let key = load_secret_key(path, secret.as_deref())
            .map_err(|e| AppError::new(Code::Auth, format!("Private key {path}: {e}")))?;
        all.push((s.user.clone(), key.public_key().fingerprint(HashAlg::Sha256).to_string()));
    }
    Ok(all)
}

async fn read(ssh: &Ssh, place: &Place) -> Result<Keys> {
    Ok(parse(&script(ssh, place, &format!("{}{READ}", sshd::TOOLS)).await?.ok()?.text()))
}

pub(super) async fn overview(engine: &Engine, server: &str, place: &Place) -> Result<Keys> {
    let ssh = engine.ssh(server).await?;
    let (all, uses) = tokio::join!(read(&ssh, place), logins::uses(&ssh, place));
    let mut all = all?;
    // Without the log the keys are still worth seeing.
    let (uses, since) = uses.unwrap_or_default();
    all.since = since;
    let mine = own(engine, server);
    all.unsure = mine.is_err();
    let mine = mine.unwrap_or_default();
    let own: HashSet<(String, String, String)> = all
        .users
        .iter()
        .flat_map(|u| u.keys.iter().map(|k| (u.name.clone(), k.path.clone(), k.print.clone())))
        .filter(|(u, path, print)| is_own(&all, &mine, u, path, print))
        .collect();
    let known = deploys(engine, server);
    for u in &mut all.users {
        for k in &mut u.keys {
            k.mine = own.contains(&(u.name.clone(), k.path.clone(), k.print.clone()));
            if let Some((at, from)) = uses.get(&k.print) {
                (k.last, k.from) = (Some(*at), from.clone());
            }
            if let Some(d) = &mut k.deploy {
                d.repository = known.iter().find(|(id, _)| *id == d.id).map(|(_, r)| r.clone()).unwrap_or_default();
            }
        }
    }
    Ok(all)
}

/// Checks a pasted key and leaves it on one line.
fn pasted(text: &str) -> Result<(String, String)> {
    if is_private(text) {
        return Err(invalid("This is a private key. It must never leave the computer of its owner, so ServerSave did not keep it or send it. Paste the public one: it is in the file that ends in .pub and starts with ssh-ed25519 or ssh-rsa"));
    }
    let text = text.trim();
    if text.contains("BEGIN SSH2 PUBLIC KEY") {
        return Err(invalid("This public key has the format of another program. In PuTTYgen copy the one of the box “Public key for pasting into OpenSSH authorized_keys file”"));
    }
    if text.is_empty() || text.len() > LONGEST || text.contains(|c: char| c.is_control() && c != '\t') {
        return Err(invalid("Paste one public key, on one line"));
    }
    if !is_kind(text.split_whitespace().next().unwrap_or("")) {
        return Err(invalid("A public key starts with its type, such as ssh-ed25519 or ssh-rsa"));
    }
    let bad = || invalid("The key is not complete. Copy the whole line of the .pub file");
    let key = line(text).flatten().ok_or_else(bad)?;
    let real = PublicKey::from_openssh(text).map_err(|_| bad())?;
    if real.fingerprint(HashAlg::Sha256).to_string() != key.print {
        return Err(bad());
    }
    if key.kind == "DSA" || key.kind == "RSA" && key.bits < 2048 {
        return Err(invalid(
            "This key is too weak and today's servers refuse it. Make a new one, such as: ssh-keygen -t ed25519",
        ));
    }
    let mut w = text.split_whitespace();
    let (kind, blob) = (w.next().unwrap_or(""), w.next().unwrap_or(""));
    Ok((format!("{kind} {blob} {}", key.comment).trim_end().to_string(), key.print))
}

/// Replaces the file at once, keeping its permissions and label, and the previous version apart. In the home of
/// a user everything is done as that user, who could put a link in the way of root between a look and a write.
const WRITE: &str = r#"dir=$(dirname "$p"); umask 077; cd /
cat > "$w/new" && [ "$(wc -c < "$w/new")" -eq "$size" ] || { echo "The content did not arrive complete" >&2; exit 1; }
if [ -L "$p" ] || [ -L "$dir" ]; then echo "$p is a link to another place, so ServerSave does not change it" >&2; exit 81; fi
as() { "$@"; }; mode=644; open=755
case "$p" in "${home%/}"/*)
  mode=600; open=700; uid=$(id -u "$user") && gid=$(id -g "$user") || exit 1
  if [ "$uid" = 0 ]; then :
  elif setpriv --reuid="$uid" --regid="$gid" --init-groups true 2>/dev/null; then as() { setpriv --reuid="$uid" --regid="$gid" --init-groups "$@"; }
  else as() { su -s /bin/sh -c 'exec "$@"' -- "$user" sh "$@"; }; fi
  # Only root can write in some homes, such as those locked for SFTP. There nobody else can get in the way.
  if [ ! -d "$dir" ] && [ "$uid" != 0 ] && [ "$(stat -c %u "$home")" = 0 ]; then mkdir -m 700 "$dir" && chown -h "$uid:$gid" "$dir" || exit 1; fi ;;
esac
if [ -e "$p" ]; then as cat "$p" > "$w/now" || exit 1; fi
"#;
const REPLACE: &str = r#"
kept=; if [ -e "$w/now" ]; then private && kept=$(mktemp "$b/$(date +%Y%m%d-%H%M%S)$(printf %s "$p" | tr / _).XXXX") && cat "$w/now" > "$kept" || exit 1; fi
as sh -c 'umask 077; p=$1; dir=$2
if [ ! -d "$dir" ]; then mkdir -p "$dir" && chmod "$4" "$dir" || exit 1; fi
t=$(mktemp "$dir/.serversave.XXXXXX") || exit 1; trap "rm -f \"\$t\"" EXIT
if [ -e "$p" ]; then cp -a "$p" "$t"; else chmod "$3" "$t"; fi || exit 1
cat > "$t" && mv -f "$t" "$p" || exit 1
if command -v restorecon >/dev/null 2>&1; then restorecon "$dir" "$p" >/dev/null 2>&1; fi; exit 0' sh "$p" "$dir" "$mode" "$open" < "$w/new" || exit 1
printf %s "$kept""#;

async fn write(ssh: &Ssh, place: &Place, u: &User, path: &str, now: Option<&[u8]>, next: &[u8]) -> Result<String> {
    let check = match now.map(seal) {
        // What was read as its owner is what is compared and kept.
        Some(old) => format!("p=\"$w/now\"\n{}\np={}", remote::check(remote::Expect::Same(&old)), q(path)),
        None => remote::check(remote::Expect::Nothing),
    };
    let body = format!(
        "{KEEP}p={}; home={}; user={}; size={}\n{WRITE}{check}{REPLACE}",
        q(path),
        q(&u.home),
        q(&u.name),
        next.len(),
    );
    let out = ssh.exec_input(&format!("{}{body}", place.start()), next.to_vec()).await?;
    match out.code {
        81 => Err(invalid(out.stderr.trim())),
        _ => Ok(remote::written(path, out)?.text()),
    }
}

fn find<'a>(all: &'a Keys, user: &str) -> Result<&'a User> {
    let missing = || AppError::new(Code::NotFound, "That user is no longer on the server");
    all.users.iter().find(|u| u.name == user).ok_or_else(missing)
}

pub(super) async fn add(engine: &Engine, server: &str, place: &Place, user: &str, text: &str) -> Result<String> {
    let (new, print) = pasted(text)?;
    let ssh: Arc<Ssh> = engine.ssh(server).await?;
    let all = read(&ssh, place).await?;
    let u = find(&all, user)?;
    if u.keys.iter().any(|k| k.print == print) {
        return Err(invalid("That key already opens this user"));
    }
    if u.first.is_empty() {
        return Err(invalid("This server does not read keys from files, so there is nowhere to add it"));
    }
    let now = u.files.iter().find(|f| f.path == u.first).map(|f| f.bytes.as_slice());
    let mut next = now.unwrap_or_default().to_vec();
    if !next.is_empty() && !next.ends_with(b"\n") {
        next.push(b'\n');
    }
    next.extend(new.as_bytes());
    next.push(b'\n');
    write(&ssh, place, u, &u.first, now, &next).await
}

/// The same bytes without the lines of a key.
fn without(file: &[u8], print: &str) -> Vec<u8> {
    let is = |l: &[u8]| line(&String::from_utf8_lossy(l)).flatten().is_some_and(|k| k.print == print);
    file.split_inclusive(|b| *b == b'\n').filter(|l| !is(l)).flatten().copied().collect()
}

pub(super) async fn revoke(
    engine: &Engine,
    server: &str,
    place: &Place,
    user: &str,
    path: &str,
    print: &str,
) -> Result<String> {
    let mine = own(engine, server).map_err(|e| {
        AppError::new(
            e.code,
            format!("ServerSave could not see which key it uses itself, so it revokes none. {}", e.detail),
        )
    })?;
    let ssh: Arc<Ssh> = engine.ssh(server).await?;
    // A change that is waiting may count on this key to go on.
    let guard = crate::firewall::guard::waiting(&ssh, &place.guard(place.wait)).await?;
    if waiting_in(&guard).is_some_and(|w| w.stage != super::Stage::Undone) {
        return Err(AppError::new(Code::Busy, "Another change to the SSH access is waiting for your confirmation"));
    }
    let all = read(&ssh, place).await?;
    let u = find(&all, user)?;
    if is_own(&all, &mine, user, path, print) {
        return Err(invalid("ServerSave enters this server with this key. To revoke it, first choose another one in the settings of the server"));
    }
    let gone = || AppError::new(Code::NotFound, "That key is no longer on the server");
    let File { path, bytes: now, .. } = u.files.iter().find(|f| f.path == path).ok_or_else(gone)?;
    let next = without(now, print);
    if next == *now {
        return Err(gone());
    }
    write(&ssh, place, u, path, Some(now), &next).await
}

#[cfg(test)]
mod tests {
    use super::*;

    const ED: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJdD7y3aLq454yWBdwLWbieU1ebz9/cu7/QEXn9OIeZJ";

    fn key(kind: &str, parts: &[&[u8]]) -> String {
        let mut blob = vec![];
        for p in [kind.as_bytes()].iter().chain(parts) {
            blob.extend((p.len() as u32).to_be_bytes());
            blob.extend(*p);
        }
        format!("{kind} {}", BASE64_STANDARD.encode(blob))
    }

    #[test]
    fn our_own_key_is_known_in_whatever_file_it_is_read_from() {
        let user = |name: &str, files: &[(&str, &str)]| User {
            name: name.into(),
            files: files
                .iter()
                .map(|(p, r)| File { path: (*p).into(), real: (*r).into(), ..Default::default() })
                .collect(),
            ..Default::default()
        };
        let all = Keys {
            users: vec![
                User {
                    keys: vec![Key { print: "P".into(), ..Default::default() }],
                    ..user("root", &[("/root/.ssh/k", "1:10")])
                },
                user("match", &[("/home/match/.ssh/k", "1:12")]),
                user("link", &[("/home/link/.ssh/k", "1:10")]),
                user("same", &[("/root/.ssh/k", "")]),
                user("other", &[("/home/other/.ssh/k", "1:11"), ("/home/other/.ssh/k2", "")]),
            ],
            ..Default::default()
        };
        let mine = [("root".to_string(), "P".to_string())];
        let is = |u: &str, p: &str, k: &str| is_own(&all, &mine, u, p, k);
        assert!(
            is("root", "/root/.ssh/k", "P") && is("link", "/home/link/.ssh/k", "P") && is("same", "/root/.ssh/k", "P")
        );
        assert!(!is("link", "/home/link/.ssh/k", "Q"));
        // A copy of the key in a file of someone else opens nothing for ServerSave.
        assert!(!is("other", "/home/other/.ssh/k", "P") && !is("other", "/home/other/.ssh/k2", "P"));
        // What the server lists for our user does not have the key, so it enters with another file: maybe this one.
        let elsewhere = [("match".to_string(), "P".to_string())];
        assert!(is_own(&all, &elsewhere, "other", "/home/other/.ssh/k", "P"));
        let gone = [("ldap".to_string(), "P".to_string())];
        assert!(is_own(&all, &gone, "other", "/home/other/.ssh/k", "P"));
    }

    #[test]
    fn a_line_tells_what_the_key_is_and_what_limits_it() {
        let k = line(&format!("{ED} ana@laptop at home")).unwrap().unwrap();
        assert_eq!((k.kind.as_str(), k.bits, k.comment.as_str()), ("ED25519", 256, "ana@laptop at home"));
        let real = PublicKey::from_openssh(ED).unwrap().fingerprint(HashAlg::Sha256).to_string();
        assert_eq!(k.print, real);

        let run = r#"restrict,command="sudo -n sh /root/.serversave/deploy/0a1b2c3d4e.sh" "#;
        let k = line(&format!("{run}{ED} serversave-deploy-0a1b2c3d4e")).unwrap().unwrap();
        assert_eq!(k.deploy.unwrap().id, "0a1b2c3d4e");
        assert_eq!(k.options.len(), 2);

        let k = line(&format!(r#"from="10.0.0.0/8,::1",command="echo \"a, b\"",environment="TOKEN=abc" {ED}"#));
        let k = k.unwrap().unwrap();
        assert_eq!(k.options, [r#"from="10.0.0.0/8,::1""#, r#"command="echo \"a, b\"""#, "environment"]);
        assert!(k.deploy.is_none() && k.comment.is_empty());

        let mut n = vec![0u8, 0xC0];
        n.extend([1u8; 383]);
        let k = line(&key("ssh-rsa", &[&[1, 0, 1], &n])).unwrap().unwrap();
        assert_eq!((k.kind.as_str(), k.bits), ("RSA", 3072));
        assert_eq!(line(&key("ecdsa-sha2-nistp384", &[b"nistp384", b"x"])).unwrap().unwrap().bits, 384);

        assert_eq!(line("  "), None);
        assert_eq!(line("# a note"), None);
        // Lines of another file, reached through a link, show nothing of themselves.
        for odd in [
            "root:$6$abc:19000:0:99999:7:::",
            "ssh-ed25519 AAAA",
            "ssh-rsa !!!",
            "command=\"x",
            ED.split(' ').next_back().unwrap(),
        ] {
            assert_eq!(line(odd), Some(None), "{odd}");
        }
        // The type outside and inside do not agree.
        assert_eq!(line(&ED.replace("ssh-ed25519", "ssh-rsa")), Some(None));
    }

    #[test]
    fn only_a_public_key_is_accepted() {
        let (text, _) = pasted(&format!("  {ED}   ana@laptop \n")).unwrap();
        assert_eq!(text, format!("{ED} ana@laptop"));
        for private in [
            "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAA\n-----END OPENSSH PRIVATE KEY-----",
            "-----BEGIN RSA PRIVATE KEY-----",
            "PuTTY-User-Key-File-3: ssh-ed25519",
        ] {
            let e = pasted(private).unwrap_err();
            assert!(e.detail.contains("private key") && !e.detail.contains("b3Blb"), "{e:?}");
        }
        let weak = {
            let mut n = vec![0u8, 0xC0];
            n.extend([1u8; 127]);
            key("ssh-rsa", &[&[1, 0, 1], &n])
        };
        let short = &ED[..60];
        for bad in ["", "hello", &format!("{ED}\n{ED}"), &format!("command=\"x\" {ED}"), short, &weak, "ssh-ed25519"] {
            assert!(pasted(bad).is_err(), "{bad}");
        }
        assert!(pasted(&format!("{ED} a\u{7}b")).is_err());
    }

    #[test]
    fn revoking_leaves_the_other_lines_letter_by_letter() {
        let other = key("ecdsa-sha2-nistp256", &[b"nistp256", b"y"]);
        let mut file = format!("# keys of ana\n{ED} one\r\n{other} two\n").into_bytes();
        file.extend(b"\xff\xfe odd line\n");
        file.extend(format!("no-pty {ED} again").as_bytes());
        let print = line(ED).unwrap().unwrap().print;
        let mut left = format!("# keys of ana\n{other} two\n").into_bytes();
        left.extend(b"\xff\xfe odd line\n");
        assert_eq!(without(&file, &print), left);
        assert_eq!(without(&left, &print), left);
    }

    #[test]
    fn the_answer_of_the_server_goes_to_each_user() {
        let b = |t: &str| BASE64_STANDARD.encode(t);
        let out = format!(
            "set {}\nuser {} {} {} {}\nkeys {} {} {}\nuser {} {} {} {}\n",
            b("passwordauthentication no\nauthorizedkeyscommand /usr/bin/x"),
            b("root"),
            b("/root"),
            b("/root/.ssh/authorized_keys"),
            b("1"),
            b("/root/.ssh/authorized_keys"),
            b(&format!("{ED} a\nrubbish\n")),
            b("1:10\n"),
            b("web"),
            b("/srv/web"),
            b("/srv/web/.ssh/authorized_keys"),
            b("0"),
        );
        let all = parse(&out);
        assert!(!all.password && all.program && all.users.len() == 2);
        let root = &all.users[0];
        assert!(
            root.shell
                && root.keys.len() == 1
                && root.odd == 1
                && root.keys[0].path == "/root/.ssh/authorized_keys"
                && root.files[0].real == "1:10"
        );
        assert!(!all.users[1].shell && all.users[1].files.is_empty());
        // The key itself never goes to the screen.
        assert!(!serde_json::to_string(&all).unwrap().contains("AAAAC3"));
    }
}
