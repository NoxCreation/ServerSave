//! Automatic deploys: a push to a branch makes GitHub enter the server with a key that can only run
//! one script, which brings the branch to its folder and runs the command the user wrote.
//!
//! The key exists in this computer only while it is set up. GitHub keeps it as a secret of the
//! repository, and the server never keeps anything that gives access to GitHub.
use super::{branch, fail, folder, forward, invalid, projects::origin, repository, GitHub, FETCH, PLACE};
use crate::{
    config::{read_json, write_json, Server},
    engine::Engine,
    error::{AppError, Code, Result},
    remote::{self, Expect},
    ssh::{q, Ssh},
};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use chrono::{DateTime, Utc};
use crypto_box::aead::{rand_core::RngCore, OsRng};
use reqwest::Method;
use russh::keys::{
    ssh_key::{private::Ed25519Keypair, LineEnding},
    PrivateKey,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

const FILE: &str = "deploys.json";
const SECRETS: [&str; 5] = ["KEY", "HOST", "PORT", "USER", "KNOWN_HOSTS"];
/// The answer of the script to who sends no token. Only then is the set-up known to work.
const READY: &str = "serversave-ready";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Plan {
    /// `owner/name`
    pub repository: String,
    pub branch: String,
    pub server_id: String,
    pub folder: String,
    /// Runs in the folder after the new commits arrive.
    pub command: String,
    /// Where GitHub finds the server, when it is not the address this computer uses.
    #[serde(default)]
    pub address: Option<String>,
}

/// How far a set-up went, so that it can be undone even if the application was closed in the middle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reached {
    Nothing,
    Server,
    Secrets,
    Workflow,
    Ready,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Deploy {
    pub id: String,
    #[serde(flatten)]
    pub plan: Plan,
    /// The name of the server, which may be removed later.
    pub server: String,
    pub made: DateTime<Utc>,
    pub reached: Reached,
    /// What could not be removed.
    #[serde(default)]
    pub left: Vec<String>,
}

impl Deploy {
    pub fn workflow(&self) -> String {
        format!("serversave-{}.yml", self.id)
    }
    fn file(&self) -> String {
        format!(".github/workflows/{}", self.workflow())
    }
    fn secret(&self, name: &str) -> String {
        format!("SERVERSAVE_{}_{name}", self.id.to_uppercase())
    }
    /// Marks the line of `authorized_keys` and the workflow as ours.
    fn mark(&self) -> String {
        format!("serversave-deploy-{}", self.id)
    }
}

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0; N];
    OsRng.fill_bytes(&mut b);
    b
}

/// A secret that only GitHub can open.
fn sealed(key: &str, text: &str) -> Result<String> {
    let key = STANDARD.decode(key).ok().and_then(|b| <[u8; 32]>::try_from(b).ok());
    let key = crypto_box::PublicKey::from(key.ok_or_else(|| fail("GitHub sent an invalid key for the secrets"))?);
    Ok(STANDARD.encode(key.seal(&mut OsRng, text.as_bytes()).map_err(|_| fail("The secret could not be encrypted"))?))
}

/// The line that lets a key run one script and nothing else.
fn entry(script: &str, sudo: bool, key: &str) -> String {
    format!(r#"restrict,command="{}sh {script}" {key}"#, if sudo { "sudo -n " } else { "" })
}

fn with_key(file: &[u8], line: &str) -> Vec<u8> {
    let mut all = file.to_vec();
    if !all.is_empty() && !all.ends_with(b"\n") {
        all.push(b'\n');
    }
    all.extend_from_slice(line.as_bytes());
    all.push(b'\n');
    all
}

/// The same file without the line of a deploy. The others may not even be text, so they stay as bytes.
fn without_key(file: &[u8], id: &str) -> Vec<u8> {
    let run = format!("/.serversave/deploy/{id}.sh\" ssh-ed25519 ");
    let ours = |l: &[u8]| {
        let l = String::from_utf8_lossy(l);
        let l = l.trim_end();
        l.starts_with("restrict,command=\"") && l.contains(&run) && l.ends_with(&format!(" serversave-deploy-{id}"))
    };
    file.split_inclusive(|b| *b == b'\n').filter(|l| !ours(l)).flatten().copied().collect()
}

/// What the key runs. It reads the token of the job, and nothing of what the client asks for.
fn script(site: &str, d: &Deploy, at: &str) -> String {
    let id = &d.id;
    format!(
        r#"#!/bin/sh
# Made by ServerSave. GitHub runs it after a push, with a key that can do nothing else.
unset SSH_ORIGINAL_COMMAND
trap '' HUP PIPE
{FETCH}
[ -n "$T" ] || {{ echo '{READY} {id}'; exit 3; }}
case "$T" in *[!A-Za-z0-9._-]*) echo 'Invalid token' >&2; exit 1 ;; esac
{PLACE}
# Two deploys at once would step on each other.
l={at}/{id}.lock
if command -v flock >/dev/null; then
  exec 9>"$l"; flock -w 600 9 || {{ echo 'Another deploy is still running' >&2; exit 1; }}
else
  i=0; until mkdir "$l.d" 2>/dev/null; do
    i=$((i+1)); [ $i -lt 600 ] || {{ echo "Another deploy is still running. If it is not, remove $l.d" >&2; exit 1; }}; sleep 1
  done
  held="$l.d"
fi
# Whatever the command leaves running must not keep the lock.
{{
d={folder}; r=$(cd "$d" && pwd -P) || exit 1
trust "$r"; trust "$n/r"; cd "$d" || exit 1
b={branch}; r={repository}.git
[ "$(g symbolic-ref --quiet --short HEAD)" = "$b" ] || {{ echo "The folder is not on the branch $b" >&2; exit 1; }}
{forward}
back; trap 'rm -rf "$n" ${{held:+"$held"}}' EXIT
o={at}/{id}.log; (umask 077; : > "$o")
limit=; command -v timeout >/dev/null && limit='timeout 1800'
$limit sh -c {command} > "$o" 2>&1 </dev/null; c=$?
if [ "$(wc -c < "$o")" -gt 60000 ]; then
  head -c 20000 "$o"; printf '\n[... the rest is in %s on the server ...]\n' "$o"; tail -c 40000 "$o"
else cat "$o"; fi
[ $c != 124 ] || echo 'The command did not end in 30 minutes'
echo "The command ended with code $c"
exit $c
}} 9>&-
"#,
        folder = q(&d.plan.folder),
        branch = q(&d.plan.branch),
        repository = q(&d.plan.repository),
        command = q(&d.plan.command),
        forward = forward(site),
    )
}

/// It names no server, folder or command: a public repository shows it to everybody.
fn workflow(d: &Deploy) -> String {
    let secret = |n: &str| format!("${{{{ secrets.{} }}}}", d.secret(n));
    format!(
        r#"# Made by ServerSave. Remove it from there, so that its key goes too.
# {mark}
name: Deploy with ServerSave ({id})
on:
  push:
    branches: ['{pattern}']
  workflow_dispatch:
permissions:
  contents: read
concurrency:
  group: serversave-{id}
  cancel-in-progress: false
jobs:
  deploy:
    if: github.ref == 'refs/heads/{branch}'
    runs-on: ubuntu-latest
    timeout-minutes: 50
    steps:
      - name: Deploy
        env:
          TOKEN: ${{{{ github.token }}}}
          KEY: {key}
          HOST: {host}
          PORT: {port}
          LOGIN: {user}
          KNOWN_HOSTS: {known}
        run: |
          set -eu; umask 077
          d=$(mktemp -d); trap 'rm -rf "$d"' EXIT
          printf '%s\n' "$KEY" > "$d/key"
          printf '%s\n' "$KNOWN_HOSTS" > "$d/known"
          printf '%s\n' "$TOKEN" | ssh -T -F /dev/null -i "$d/key" -p "$PORT" -l "$LOGIN" \
            -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=yes \
            -o "UserKnownHostsFile=$d/known" -o GlobalKnownHostsFile=/dev/null \
            -o ConnectTimeout=30 -o ServerAliveInterval=30 -o ServerAliveCountMax=10 -- "$HOST"
"#,
        mark = d.mark(),
        id = d.id,
        // The only character of a valid branch that means something else in a pattern.
        pattern = d.plan.branch.replace('+', "\\+"),
        branch = d.plan.branch,
        key = secret("KEY"),
        host = secret("HOST"),
        port = secret("PORT"),
        user = secret("USER"),
        known = secret("KNOWN_HOSTS"),
    )
}

fn known_hosts(host: &str, port: u16, key: &str) -> String {
    if port == 22 {
        format!("{host} {key}")
    } else {
        format!("[{host}]:{port} {key}")
    }
}

/// The home of who enters, with a place for the key and the script. What already exists is not touched.
async fn prepare(ssh: &Ssh, server: &Server) -> Result<String> {
    let home =
        if server.use_sudo { format!("$(getent passwd {} | cut -d: -f6)", q(&server.user)) } else { "$HOME".into() };
    let script = format!(
        r#"set -e; umask 077; h={home}; h=${{h%/}}
case "$h" in /*) ;; *) echo 'The home of the user was not found' >&2; exit 1 ;; esac
case "$h" in *[!A-Za-z0-9._/-]*) echo "The home $h has characters that a key cannot use" >&2; exit 1 ;; esac
own=$(stat -c %u:%g "$h")
give() {{ [ "$(id -u)" != 0 ] || chown "$own" "$1"; if command -v restorecon >/dev/null; then restorecon "$1" || :; fi; }}
[ -d "$h/.ssh" ] || {{ mkdir "$h/.ssh"; give "$h/.ssh"; }}
[ -e "$h/.ssh/authorized_keys" ] || {{ : > "$h/.ssh/authorized_keys"; give "$h/.ssh/authorized_keys"; }}
mkdir -p "$h/.serversave/deploy"
printf %s "$h""#
    );
    Ok(ssh.exec(&script).await?.ok()?.text())
}

/// Changes `authorized_keys`, unless somebody else is changing it at the same time.
async fn keys(ssh: &Ssh, home: &str, change: impl Fn(&[u8]) -> Vec<u8>) -> Result<()> {
    let path = format!("{home}/.ssh/authorized_keys");
    let mut last = None;
    for _ in 0..3 {
        let now = ssh.exec(&format!("cat {}", q(&path))).await?.ok()?.stdout;
        let next = change(&now);
        if next == now {
            return Ok(());
        }
        match remote::write(ssh, &path, &next, "077", Expect::Same(&remote::seal(&now))).await {
            Ok(_) => return Ok(()),
            Err(e) if e.code == Code::Busy => last = Some(e),
            Err(e) => return Err(e),
        }
    }
    Err(last.unwrap_or_else(|| fail("The keys of the server could not be changed")))
}

fn checked(p: Plan, server: &Server) -> Result<Plan> {
    let address = p.address.as_deref().map(str::trim).filter(|a| !a.is_empty()).unwrap_or(&server.host).to_string();
    let good = |c: char| c.is_ascii_alphanumeric() || ".:-_".contains(c);
    if address.is_empty() || address.starts_with('-') || !address.chars().all(good) {
        return Err(invalid("Invalid address of the server"));
    }
    let command = p.command.trim().to_string();
    if command.is_empty() || command.len() > 4000 || command.contains(|c: char| c.is_control() && c != '\n') {
        return Err(invalid("Write the command that runs after each push"));
    }
    Ok(Plan {
        repository: repository(&p.repository)?,
        branch: branch(p.branch.trim())?.into(),
        folder: folder(p.folder.trim())?.into(),
        address: Some(address),
        command,
        ..p
    })
}

impl GitHub {
    pub fn deploys(&self, engine: &Engine) -> Result<Vec<Deploy>> {
        Ok(read_json(&engine.file(FILE))?.unwrap_or_default())
    }

    fn deploy_of(&self, engine: &Engine, id: &str) -> Result<Deploy> {
        let missing = || AppError::new(Code::NotFound, "That automatic deploy is not here any more");
        self.deploys(engine)?.into_iter().find(|d| d.id == id).ok_or_else(missing)
    }

    /// Saves a deploy, or drops it.
    fn note(&self, engine: &Engine, id: &str, d: Option<&Deploy>) -> Result<()> {
        let mut all = self.deploys(engine)?;
        match (all.iter().position(|x| x.id == id), d) {
            (Some(i), Some(d)) => all[i] = d.clone(),
            (None, Some(d)) => all.push(d.clone()),
            (Some(i), None) => drop(all.remove(i)),
            (None, None) => return Ok(()),
        }
        write_json(&engine.file(FILE), &all)
    }

    /// Sets everything up. If a step fails, the ones before are undone, and the error says what could not be.
    pub async fn deploy(&self, engine: &Engine, plan: Plan) -> Result<Deploy> {
        let _one = self.deploying.lock().await;
        let config = engine.config();
        let server = config.server(&plan.server_id)?;
        let plan = checked(plan, server)?;
        if self.deploys(engine)?.iter().any(|d| d.plan.server_id == plan.server_id && d.plan.folder == plan.folder) {
            return Err(invalid("That folder already has an automatic deploy. Remove it first"));
        }
        // Everything that can be known without changing anything comes first.
        let repo = format!("repos/{}", plan.repository);
        self.api(Method::GET, self.address(&format!("{repo}/branches"), &[&plan.branch], &[])?, None).await?;
        let lock = self.api(Method::GET, self.address(&format!("{repo}/actions/secrets/public-key"), &[], &[])?, None);
        let lock = lock.await?.value;
        let ssh = engine.ssh(&server.id).await?;
        let new = self.place(&ssh, &plan).await?;

        let mut d = Deploy {
            id: random::<5>().iter().map(|b| format!("{b:02x}")).collect(),
            server: server.name.clone(),
            made: Utc::now(),
            reached: Reached::Nothing,
            left: vec![],
            plan,
        };
        self.note(engine, &d.id, Some(&d))?;
        let Err(e) = self.set_up(engine, &ssh, server, &lock, &mut d).await else { return Ok(d) };
        d.left = self.undo(engine, &d, true).await;
        let mut why = e.detail;
        if d.left.is_empty() {
            self.note(engine, &d.id, None)?;
            why += ". Nothing of the deploy was left";
        } else {
            self.note(engine, &d.id, Some(&d))?;
            why += &format!(". This could not be removed: {}", d.left.join("; "));
        }
        if new {
            why += &format!(". The repository stays downloaded in {}", d.plan.folder);
        }
        Err(AppError::new(e.code, why))
    }

    /// The folder must be a clone of that repository on that branch. A new one is downloaded.
    async fn place(&self, ssh: &Ssh, p: &Plan) -> Result<bool> {
        let look = format!(
            r#"d={}; [ -e "$d" ] && [ -n "$(ls -A "$d" 2>/dev/null || echo x)" ] || exit 0
{PLACE}
r=$(cd "$d" && pwd -P) || exit 1
trust "$r"; cd "$d" || exit 1
printf '%s\0' "$(g config --local --get remote.origin.url)" "$(g symbolic-ref --quiet --short HEAD)""#,
            q(&p.folder)
        );
        let out = ssh.exec(&look).await?.ok()?.text();
        let Some((from, rest)) = out.split_once('\0') else {
            self.download(ssh, &p.repository, &p.folder, Some(&p.branch)).await?;
            return Ok(true);
        };
        let same = origin(from, self.site()).is_some_and(|r| r.eq_ignore_ascii_case(&p.repository));
        if !same {
            return Err(invalid(format!("The folder {} is not a clone of {}", p.folder, p.repository)));
        }
        if rest.trim_end_matches('\0') != p.branch {
            return Err(invalid(format!("The folder {} is not on the branch {}", p.folder, p.branch)));
        }
        Ok(false)
    }

    async fn set_up(&self, engine: &Engine, ssh: &Ssh, server: &Server, lock: &Value, d: &mut Deploy) -> Result<()> {
        let step = |d: &mut Deploy, r: Reached| {
            d.reached = r;
            self.note(engine, &d.id, Some(d))
        };
        let mut key = PrivateKey::from(Ed25519Keypair::from_seed(&random()));
        key.set_comment(d.mark());
        let wrong = |e: russh::keys::ssh_key::Error| fail(format!("The key could not be made: {e}"));
        let public = key.public_key().to_openssh().map_err(wrong)?;

        step(d, Reached::Server)?;
        let home = prepare(ssh, server).await?;
        let at = format!("{home}/.serversave/deploy");
        let run = format!("{at}/{}.sh", d.id);
        remote::write(ssh, &run, script(self.site(), d, &at), "077", Expect::Nothing).await?;
        let line = entry(&run, server.use_sudo, &public);
        keys(ssh, &home, |f| with_key(f, &line)).await?;
        // The same way in as GitHub. It asks for something else, which must not run.
        let (door, host) = Ssh::connect_with(server, key.clone()).await?;
        let said = door.exec("echo open").await?;
        if said.code != 3 || said.text().trim() != format!("{READY} {}", d.id) {
            let why = format!("{} {}", said.text().trim(), said.stderr.trim());
            return Err(AppError::new(Code::Remote, format!("The new key does not run the script: {}", why.trim())));
        }
        drop(door);

        step(d, Reached::Secrets)?;
        let address = d.plan.address.as_deref().unwrap_or(&server.host);
        let private = key.to_openssh(LineEnding::LF).map_err(wrong)?;
        let values = [
            private.trim_end().to_string(),
            address.to_string(),
            server.port.to_string(),
            server.user.clone(),
            known_hosts(address, server.port, &host),
        ];
        let (seal, seal_id) = (lock["key"].as_str().unwrap_or(""), &lock["key_id"]);
        let repo = format!("repos/{}", d.plan.repository);
        for (name, value) in SECRETS.iter().zip(values) {
            let url = self.address(&format!("{repo}/actions/secrets"), &[&d.secret(name)], &[])?;
            let body = json!({ "encrypted_value": sealed(seal, &value)?, "key_id": seal_id });
            self.api(Method::PUT, url, Some(body)).await?;
        }

        step(d, Reached::Workflow)?;
        // Without the identifier of a previous version, GitHub never replaces a file.
        let body = json!({
            "message": "Deploy automatically with ServerSave",
            "content": STANDARD.encode(workflow(d)),
            "branch": d.plan.branch,
        });
        let url = self.address(&format!("{repo}/contents/{}", d.file()), &[], &[])?;
        self.api(Method::PUT, url, Some(body)).await?;
        step(d, Reached::Ready)
    }

    /// Undoes what was reached and says what could not be. When it is `fresh`, a token that may not
    /// remove something could not create it either.
    async fn undo(&self, engine: &Engine, d: &Deploy, fresh: bool) -> Vec<String> {
        let mut left = vec![];
        if d.reached >= Reached::Secrets {
            // It may have another name by now.
            let repo = match self.address(&format!("repos/{}", d.plan.repository), &[], &[]) {
                Ok(url) => self.api(Method::GET, url, None).await,
                Err(e) => Err(e),
            };
            match repo {
                Ok(r) => {
                    let name = r.value["full_name"].as_str().unwrap_or(&d.plan.repository);
                    let repo = format!("repos/{name}");
                    if d.reached >= Reached::Workflow {
                        match self.no_workflow(&repo, d).await {
                            Err(e) if !(fresh && e.code == Code::Permission) => {
                                left.push(format!("the file {} of {name} ({})", d.file(), e.detail))
                            }
                            _ => {}
                        }
                    }
                    for s in SECRETS.map(|n| d.secret(n)) {
                        let r = match self.address(&format!("{repo}/actions/secrets"), &[&s], &[]) {
                            Ok(url) => self.api(Method::DELETE, url, None).await,
                            Err(e) => Err(e),
                        };
                        match r {
                            Err(e) if !gone(&e) && !(fresh && e.code == Code::Permission) => {
                                left.push(format!("the secret {s} of {name} ({})", e.detail))
                            }
                            _ => {}
                        }
                    }
                }
                Err(e) => left.push(format!(
                    "the file {} and the secrets SERVERSAVE_{}_… of {} ({})",
                    d.file(),
                    d.id.to_uppercase(),
                    d.plan.repository,
                    e.detail
                )),
            }
        }
        if d.reached >= Reached::Server {
            if let Err(e) = self.no_key(engine, d).await {
                left.push(format!(
                    "in the server {}, the line of ~/.ssh/authorized_keys that ends in {} and the files ~/.serversave/deploy/{}.* ({})",
                    d.server, d.mark(), d.id, e.detail
                ));
            }
        }
        left
    }

    async fn no_workflow(&self, repo: &str, d: &Deploy) -> Result<()> {
        let at = format!("{repo}/contents/{}", d.file());
        let now = match self.api(Method::GET, self.address(&at, &[], &[("ref", &d.plan.branch)])?, None).await {
            Err(e) if gone(&e) => return Ok(()),
            r => r?.value,
        };
        if !now["content"].as_str().unwrap_or("").contains(&d.mark()) {
            return Err(fail("Somebody wrote another thing in it"));
        }
        let body = json!({
            "message": "Remove the automatic deploy of ServerSave [skip ci]",
            "sha": now["sha"],
            "branch": d.plan.branch,
        });
        self.api(Method::DELETE, self.address(&at, &[], &[])?, Some(body)).await?;
        Ok(())
    }

    async fn no_key(&self, engine: &Engine, d: &Deploy) -> Result<()> {
        let config = engine.config();
        let server = config.server(&d.plan.server_id)?;
        let ssh = engine.ssh(&server.id).await?;
        let home = prepare(&ssh, server).await?;
        keys(&ssh, &home, |f| without_key(f, &d.id)).await?;
        let at = q(&format!("{home}/.serversave/deploy/{}", d.id));
        ssh.exec(&format!("rm -f {at}.sh {at}.log {at}.lock; [ ! -d {at}.lock.d ] || rmdir {at}.lock.d"))
            .await?
            .ok()?;
        Ok(())
    }

    /// Runs the workflow now. How it goes is seen in the runs of the repository.
    pub async fn deploy_test(&self, engine: &Engine, id: &str) -> Result<()> {
        let d = self.deploy_of(engine, id)?;
        let repo = format!("repos/{}", d.plan.repository);
        let of = format!("{repo}/actions/workflows/{}", d.workflow());
        let about = self.api(Method::GET, self.address(&repo, &[], &[])?, None).await?.value;
        // GitHub only starts by hand the workflows of the main branch. For others, the last run is repeated.
        if about["default_branch"].as_str() == Some(&d.plan.branch) {
            let body = json!({ "ref": d.plan.branch });
            self.api(Method::POST, self.address(&format!("{of}/dispatches"), &[], &[])?, Some(body)).await?;
            return Ok(());
        }
        let last = self.address(&format!("{of}/runs"), &[], &[("per_page", "1")])?;
        let last = self.api(Method::GET, last, None).await?.value["workflow_runs"][0]["id"].as_u64();
        let last = last.ok_or_else(|| fail("It has not run yet. Push something to the branch"))?;
        self.api(Method::POST, self.address(&format!("{repo}/actions/runs/{last}/rerun"), &[], &[])?, None).await?;
        Ok(())
    }

    /// Removes everything from GitHub and from the server. Returns what could not be removed.
    pub async fn deploy_remove(&self, engine: &Engine, id: &str) -> Result<Vec<String>> {
        let _one = self.deploying.lock().await;
        let mut d = self.deploy_of(engine, id)?;
        d.left = self.undo(engine, &d, false).await;
        self.note(engine, id, Some(&d).filter(|d| !d.left.is_empty()))?;
        Ok(d.left)
    }

    /// Only takes it off the list.
    pub async fn deploy_forget(&self, engine: &Engine, id: &str) -> Result<()> {
        let _one = self.deploying.lock().await;
        self.note(engine, id, None)
    }
}

fn gone(e: &AppError) -> bool {
    e.code == Code::Cloud && e.detail.starts_with("404")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(branch: &str) -> Deploy {
        let plan = Plan {
            repository: "ana/web".into(),
            branch: branch.into(),
            server_id: "s".into(),
            folder: "/opt/w'eb".into(),
            command: "echo 'hi'".into(),
            address: None,
        };
        let id = "0a1b2c3d4e".into();
        Deploy { id, plan, server: "vps".into(), made: Utc::now(), reached: Reached::Ready, left: vec![] }
    }

    #[test]
    fn only_the_owner_of_the_key_opens_a_secret() {
        let ours = crypto_box::SecretKey::from(random::<32>());
        let public = STANDARD.encode(ours.public_key().as_bytes());
        let (a, b) = (sealed(&public, "hush").unwrap(), sealed(&public, "hush").unwrap());
        assert_ne!(a, b);
        assert_eq!(ours.unseal(&STANDARD.decode(a).unwrap()).unwrap(), b"hush");
        assert!(crypto_box::SecretKey::from(random::<32>()).unseal(&STANDARD.decode(b).unwrap()).is_err());
        assert!(sealed("AAAA", "hush").is_err());
    }

    #[test]
    fn the_keys_of_others_stay_byte_for_byte() {
        let d = sample("main");
        let line =
            entry("/root/.serversave/deploy/0a1b2c3d4e.sh", false, "ssh-ed25519 AAAA serversave-deploy-0a1b2c3d4e");
        assert!(line.starts_with("restrict,command=\"sh /root/"));
        let others = b"# note \xff\r\n\r\nssh-rsa AAA ana  \n\nssh-ed25519 BBB serversave-deploy-0a1b2c3d4e\n".to_vec();
        let both = with_key(&others, &line);
        assert!(both.starts_with(&others) && both.ends_with(format!("{line}\n").as_bytes()));
        assert_eq!(without_key(&both, &d.id), others);
        assert_eq!(without_key(&both, "ffffffffff"), both);
        // A last line without its end gets one, or both keys would be broken.
        assert_eq!(with_key(b"ssh-rsa AAA", "x"), b"ssh-rsa AAA\nx\n");
        assert_eq!(with_key(b"", "x"), b"x\n");
    }

    #[test]
    fn the_workflow_shows_nothing_and_asks_for_little() {
        let w = workflow(&sample("fix/a+b"));
        assert!(w.contains(r"branches: ['fix/a\+b']") && w.contains("github.ref == 'refs/heads/fix/a+b'"), "{w}");
        assert!(w.contains("permissions:\n  contents: read\n") && w.contains("StrictHostKeyChecking=yes"));
        assert!(!w.contains("uses:") && !w.contains("/opt/") && !w.contains("vps") && !w.contains("echo 'hi'"), "{w}");
        assert!(
            w.contains("KEY: ${{ secrets.SERVERSAVE_0A1B2C3D4E_KEY }}") && w.contains("TOKEN: ${{ github.token }}")
        );
    }

    #[test]
    fn the_host_key_is_written_for_its_port() {
        assert_eq!(known_hosts("a.test", 22, "k"), "a.test k");
        assert_eq!(known_hosts("::1", 2222, "k"), "[::1]:2222 k");
    }
}
