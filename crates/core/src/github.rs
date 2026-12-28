//! The GitHub account: its repositories, and bringing one to a server.
//!
//! The token stays in the secret store. A server only receives it for the seconds a download lasts,
//! through the input of the command, and it is never written there.
mod api;
mod deploy;
mod projects;

pub(crate) use api::{readable, request, API};
pub use deploy::{Deploy, Plan, Reached};
pub use projects::Project;

use crate::{
    agent::MASK,
    error::{AppError, Code, Result},
    secrets::SecretStore,
    ssh::{q, Ssh},
};
use api::{header, Reply};
use reqwest::{redirect::Policy, Client, Method, Url};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{sync::Arc, time::Duration};

pub const KEY: &str = "github";
const SITE: &str = "https://github.com";
const MAX_PAGES: usize = 20;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Repository {
    /// `owner/name`
    pub full_name: String,
    #[serde(default)]
    pub description: Option<String>,
    pub private: bool,
    #[serde(default)]
    pub archived: bool,
    #[serde(default)]
    pub fork: bool,
    pub default_branch: String,
    #[serde(default)]
    pub language: Option<String>,
    #[serde(default)]
    pub pushed_at: Option<String>,
    pub html_url: String,
    #[serde(default, rename = "stargazers_count")]
    pub stars: u64,
    /// Issues and pull requests together, as GitHub counts them.
    #[serde(default, rename = "open_issues_count")]
    pub open: u64,
}

/// What GitHub itself says about the token.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Access {
    /// The scopes of a classic token. A fine-grained one has none, and says what it lacks only when it is used.
    pub scopes: Option<Vec<String>>,
    pub expires: Option<String>,
    /// How many private repositories the account has, when GitHub says it.
    pub private: Option<u64>,
}

/// Whether the token can read one part of a repository, from a real answer.
#[derive(Debug, Clone, Serialize)]
pub struct Ability {
    pub name: &'static str,
    /// Why not, in the words of GitHub.
    pub why: Option<AppError>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Overview {
    pub user: String,
    pub access: Access,
    pub repositories: Vec<Repository>,
}

pub struct GitHub {
    secrets: Arc<dyn SecretStore>,
    http: Client,
    /// Another address, only for tests.
    base: Option<String>,
    /// One automatic deploy is set up or removed at a time.
    deploying: tokio::sync::Mutex<()>,
}

fn fail(detail: impl Into<String>) -> AppError {
    AppError::new(Code::Cloud, detail)
}
fn invalid(m: impl Into<String>) -> AppError {
    AppError::new(Code::Invalid, m)
}

/// `owner/name`, from that or from the address of the repository.
pub fn repository(text: &str) -> Result<String> {
    let t = text.trim();
    let t = ["https://github.com/", "http://github.com/", "github.com/", "git@github.com:"]
        .iter()
        .find_map(|p| t.strip_prefix(p))
        .unwrap_or(t);
    let t = t.trim_end_matches('/');
    let t = t.strip_suffix(".git").unwrap_or(t);
    let good = |s: &str| {
        !s.is_empty()
            && s.len() <= 100
            && !s.starts_with(['-', '.'])
            && s.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
    };
    // A name may begin with a dot, such as `.github`, but it is never only dots.
    let name = |s: &str| good(s) || s.strip_prefix('.').is_some_and(good);
    match t.split_once('/') {
        Some((owner, n)) if good(owner) && name(n) => Ok(t.into()),
        _ => Err(invalid(format!("This is not a GitHub repository: {text}"))),
    }
}

fn branch(text: &str) -> Result<&str> {
    let bad = text.is_empty()
        || text.len() > 200
        || text.starts_with(['-', '/', '.'])
        || text.contains("..")
        || text.contains("@{")
        || !text.chars().all(|c| c.is_ascii_alphanumeric() || "-_./#+@".contains(c));
    if bad {
        return Err(invalid(format!("Invalid branch: {text}")));
    }
    Ok(text)
}

fn folder(path: &str) -> Result<&str> {
    let p = path.trim_end_matches('/');
    let deep = p.split('/').filter(|s| !s.is_empty()).count() >= 2;
    if !p.starts_with('/') || !deep || p.contains(char::is_control) || p.split('/').any(|s| s == "." || s == "..") {
        return Err(invalid("The folder must be a whole path inside another one, such as /opt/projects/name"));
    }
    Ok(p)
}

/// Runs git with the token only in its own environment. Settings of the user and of the system are
/// left out, because a hook or a filter written there would run with the token at hand.
const FETCH: &str = r#"
command -v git >/dev/null || { echo 'git is not installed on the server' >&2; exit 1; }
IFS= read -r T || T=
[ "$T" = - ] && T=
fetching() {
  if [ -n "$T" ]; then
    SERVERSAVE_T="$T" GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 GIT_TERMINAL_PROMPT=0 GIT_LFS_SKIP_SMUDGE=1 \
      git -c core.hooksPath=/dev/null -c core.fsmonitor=false -c credential.helper= \
      -c credential.helper='!f() { [ "$1" = get ] && printf "username=x-access-token\npassword=%s\n" "$SERVERSAVE_T"; }; f' "$@"
  else
    GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 GIT_TERMINAL_PROMPT=0 git -c core.hooksPath=/dev/null -c credential.helper= "$@"
  fi
}
"#;

/// `trust` and `g`, to work inside a folder of the server.
const PLACE: &str = r#"
# Git refuses folders of another user, and before 2.35.3 the exception only counts in a file of settings.
# Before 2.32 that file is the one in the home. Both are temporary, so nothing stays on the server.
held=; n=$(mktemp -d) || exit 1; trap 'rm -rf "$n" ${held:+"$held"}' EXIT
trust() { git config --file "$n/.gitconfig" --add safe.directory "$1"; }
g() { HOME="$n" XDG_CONFIG_HOME="$n" GIT_CONFIG_GLOBAL="$n/.gitconfig" git -c core.hooksPath=/dev/null -c core.fsmonitor=false "$@"; }
"#;

fn clone_script(site: &str, repo: &str, into: &str, at: Option<&str>) -> String {
    let at = at.map(|b| format!("--branch {} ", q(b))).unwrap_or_default();
    format!(
        r#"{FETCH}{PLACE}
d={into}
[ -e "$d" ] && [ -n "$(ls -A "$d" 2>/dev/null || echo x)" ] && {{ echo 'The folder already has something in it' >&2; exit 1; }}
p=$(dirname "$d")
[ -d "$p" ] || {{ echo "The folder $p does not exist" >&2; exit 1; }}
fetching clone --quiet --no-checkout --template= {at}-- {url} "$d" || exit $?
T=
trust "$(cd "$d" && pwd -P)"
cd "$d" && g checkout --quiet || exit $?
own=$(stat -c %u:%g "$p") && [ "$(id -u)" = 0 ] && chown -R "$own" "$d"
grep -qs 'filter=lfs' .gitattributes && [ -z "$(g config --get filter.lfs.smudge)" ] && echo 'It uses Git LFS, so its big files are only references'
g log -1 --format='Commit %h, %ad, %s' --date=short
echo 'Files:'; ls -A | head -60"#,
        into = q(into),
        url = q(&format!("{site}/{repo}.git")),
    )
}

/// Brings the branch `$b` of the repository `$r` into the current folder.
fn forward(site: &str) -> String {
    format!(
        r#"# A clean place for the download: the settings inside the folder could redirect it with the token.
fetching clone --quiet --bare --template= --single-branch --branch "$b" -- {site}/"$r" "$n/r" || exit $?
T=
old=$(g rev-parse --short HEAD); own=$(stat -c %u:%g .)
# Gives back only what git wrote: the folder can hold the data of a container, which has another owner.
back() {{
  [ "$(id -u)" = 0 ] || return 0
  chown -R "$own" .git
  g diff -z --name-only --no-renames "$old" HEAD | xargs -0 sh -c 'own=$1; shift
    for f; do while [ "$f" != . ]; do [ -O "$f" ] && chown -h "$own" "$f"; f=$(dirname "$f"); done; done' _ "$own"
}}
trap 'back; rm -rf "$n" ${{held:+"$held"}}' EXIT
g fetch --quiet --no-tags "$n/r" "$b" || exit $?
g merge --quiet --ff-only FETCH_HEAD || exit $?
echo "Branch $b, from $old to $(g log -1 --format='%h, %ad, %s' --date=short)""#
    )
}

/// Only moves forward, so local changes are never lost.
fn update_script(site: &str, into: &str) -> String {
    format!(
        r#"{FETCH}{PLACE}
d={into}; r=$(cd "$d" && pwd -P) || exit 1
trust "$r"; trust "$n/r"; cd "$d" || exit 1
u=$(g config --local --get remote.origin.url) || {{ echo 'This folder is not a repository with an origin' >&2; exit 1; }}
b=$(g symbolic-ref --quiet --short HEAD) || {{ echo 'The repository is not on a branch' >&2; exit 1; }}
case "$u" in {site}/*) r=${{u#{site}/}} ;; https://github.com/*) r=${{u#https://github.com/}} ;; git@github.com:*) r=${{u#git@github.com:}} ;; *) echo 'The origin is not on GitHub' >&2; exit 1 ;; esac
case "$r" in *[!A-Za-z0-9._/-]*|*..*|*/*/*|-*|'') echo 'The origin is not a repository of GitHub' >&2; exit 1 ;; esac
{forward}"#,
        into = q(into),
        forward = forward(site),
    )
}

impl GitHub {
    pub fn new(secrets: Arc<dyn SecretStore>, base: Option<String>) -> Result<Self> {
        let http = Client::builder()
            .connect_timeout(Duration::from_secs(20))
            .timeout(Duration::from_secs(60))
            // The token must never travel to another address.
            .redirect(Policy::none())
            .user_agent("ServerSave")
            .build()
            .map_err(|e| fail(e.to_string()))?;
        Ok(Self { secrets, http, base, deploying: Default::default() })
    }

    pub fn connected(&self) -> bool {
        matches!(self.secrets.get(KEY), Ok(Some(_)))
    }

    /// Checks the token before saving it. An empty one disconnects the account.
    pub async fn connect(&self, token: &str) -> Result<()> {
        let token = token.trim();
        if token.is_empty() {
            return self.secrets.delete(KEY);
        }
        if !token.chars().all(|c| c.is_ascii_graphic()) {
            return Err(invalid("The token has characters that do not belong to it"));
        }
        self.get("/user", &[], token).await?;
        self.secrets.set(KEY, token)
    }

    fn token(&self) -> Result<String> {
        self.secrets.get(KEY)?.ok_or_else(|| invalid("Connect the GitHub account first"))
    }

    /// `at` is a fixed address, or one made of checked names. Each of `parts` stays one part, whatever it has.
    fn address(&self, at: &str, parts: &[&str], query: &[(&str, &str)]) -> Result<Url> {
        let mut url = Url::parse(self.base.as_deref().unwrap_or(API)).map_err(|e| fail(e.to_string()))?;
        if parts.iter().any(|p| matches!(*p, "" | "." | "..")) {
            return Err(invalid("Invalid name in the address"));
        }
        let at = at.split('/').filter(|p| !p.is_empty());
        url.path_segments_mut().map_err(|_| fail("Invalid address"))?.pop_if_empty().extend(at).extend(parts);
        if !query.is_empty() {
            url.query_pairs_mut().extend_pairs(query);
        }
        Ok(url)
    }

    async fn api(&self, method: Method, url: Url, body: Option<Value>) -> Result<Reply> {
        request(&self.http, method, url, &self.token()?, body.as_ref()).await
    }

    async fn get(&self, path: &str, query: &[(&str, &str)], token: &str) -> Result<Reply> {
        request(&self.http, Method::GET, self.address(path, &[], query)?, token, None).await
    }

    /// The user and every repository the token reaches, the latest used first.
    pub async fn overview(&self) -> Result<Overview> {
        let token = self.token()?;
        let me = self.get("/user", &[], &token).await?;
        let list = |t: &str| t.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
        let access = Access {
            scopes: header(&me.headers, "x-oauth-scopes").filter(|_| !token.starts_with("github_pat_")).map(list),
            expires: header(&me.headers, "github-authentication-token-expiration").map(String::from),
            private: me.value["total_private_repos"].as_u64(),
        };
        let user = me.value["login"].as_str().unwrap_or("").to_string();
        let mut repositories: Vec<Repository> = Vec::new();
        for page in 1..=MAX_PAGES {
            let n = page.to_string();
            let v =
                self.get("/user/repos", &[("sort", "pushed"), ("per_page", "100"), ("page", &n)], &token).await?.value;
            let part: Vec<Repository> = serde_json::from_value(v)?;
            let last = part.len() < 100;
            repositories.extend(part);
            if last {
                break;
            }
        }
        Ok(Overview { user, access, repositories })
    }

    /// Asks for one thing of each kind. Only reading: what can be changed is known when it is tried.
    pub async fn abilities(&self, repo: &str) -> Result<Vec<Ability>> {
        let (repo, token) = (repository(repo)?, self.token()?);
        let asked = [
            ("Code", "commits"),
            ("Issues", "issues"),
            ("Pull requests", "pulls"),
            ("Actions", "actions/runs"),
            ("Secrets", "actions/secrets/public-key"),
            ("Webhooks", "hooks"),
            ("Administration", "actions/permissions"),
        ];
        let all = asked.map(|(name, path)| {
            let (path, token) = (format!("repos/{repo}/{path}"), &token);
            async move { Ability { name, why: self.get(&path, &[("per_page", "1")], token).await.err() } }
        });
        Ok(futures_util::future::join_all(all).await)
    }

    fn site(&self) -> &str {
        self.base.as_deref().unwrap_or(SITE)
    }

    async fn run(&self, ssh: &Ssh, script: &str) -> Result<String> {
        // Public repositories need no account.
        let token = self.secrets.get(KEY)?.unwrap_or_else(|| "-".into());
        let work = ssh.exec_input(script, format!("{token}\n"));
        let out = tokio::time::timeout(Duration::from_secs(900), work)
            .await
            .map_err(|_| AppError::new(Code::Remote, "The download did not end in 15 minutes"))??;
        let hide = |t: &str| t.replace(&token, MASK);
        match out.ok() {
            Ok(o) => Ok(o.text().trim_end().to_string()),
            Err(e) if token.len() > 1 => Err(AppError::new(e.code, hide(&e.detail))),
            Err(e) => Err(e),
        }
    }

    /// Downloads a repository into a new folder, which gets the owner of the one that holds it.
    pub async fn download(&self, ssh: &Ssh, repo: &str, into: &str, at: Option<&str>) -> Result<String> {
        let at = at.map(str::trim).filter(|b| !b.is_empty()).map(branch).transpose()?;
        self.run(ssh, &clone_script(self.site(), &repository(repo)?, folder(into)?, at)).await
    }

    /// Brings the new commits of the current branch of a folder.
    pub async fn update(&self, ssh: &Ssh, into: &str) -> Result<String> {
        self.run(ssh, &update_script(self.site(), folder(into)?)).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_folder_of_another_user_is_trusted_from_a_file() {
        // The data of a container inside the project keeps its owner.
        assert!(!update_script("https://x.test", "/opt/x").contains("chown -R \"$own\" \"$d\""));
        // On the command line, Ubuntu 22.04 ignores it.
        for s in [clone_script("https://x.test", "a/b", "/opt/x", None), update_script("https://x.test", "/opt/x")] {
            assert!(!s.contains("-c safe.directory") && s.contains("\ntrust "), "{s}");
        }
    }

    #[test]
    fn only_real_names_reach_the_server() {
        for good in ["https://github.com/ana/web.git", "git@github.com:ana/web", "ana/web", " github.com/ana/web/ "] {
            assert_eq!(repository(good).unwrap(), "ana/web", "{good}");
        }
        assert_eq!(repository("ana/.github").unwrap(), "ana/.github");
        for bad in [
            "https://evil.test/ana/web",
            "ana",
            "ana/..",
            "ana/web/tree",
            "-x/web",
            "ana/a b",
            "ana/$(x)",
            "ana/-x",
            "https://t@github.com/a/b",
        ] {
            assert!(repository(bad).is_err(), "{bad}");
        }
        for bad in ["-x", "a..b", "a b", "", "$(x)"] {
            assert!(branch(bad).is_err(), "{bad}");
        }
        assert_eq!(folder("/opt/projects/web/").unwrap(), "/opt/projects/web");
        for bad in ["/", "/opt", "opt/x", "/opt/../etc", "/opt/x\ny"] {
            assert!(folder(bad).is_err(), "{bad}");
        }
    }
}
