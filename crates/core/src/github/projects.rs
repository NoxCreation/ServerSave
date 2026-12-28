//! Which folders of a server are clones of GitHub repositories, and how far behind they are.
use super::{repository, GitHub, PLACE};
use crate::{
    config::{Server, SourceKind},
    error::{AppError, Code, Result},
    ssh::{q, Ssh},
};
use futures_util::{stream, StreamExt};
use reqwest::Method;
use serde::Serialize;
use std::{collections::HashSet, time::Duration};

/// Where projects usually live. The folders of the copies are added to these.
const USUAL: [&str; 7] = ["/opt", "/srv", "/var/www", "/home", "/root", "/data", "/apps"];
const FIELDS: usize = 6;

#[derive(Debug, Clone, Serialize)]
pub struct Project {
    pub folder: String,
    /// `owner/name`
    pub repository: String,
    /// None when it is not on a branch.
    pub branch: Option<String>,
    pub commit: String,
    pub at: String,
    pub subject: String,
    /// Commits of GitHub that the folder does not have. None when it cannot be known.
    pub behind: Option<u64>,
}

/// Only reads. Git needs a file of settings to look into folders of other users, so a temporary one is used.
fn script(folders: &[String]) -> String {
    let folders: Vec<String> = folders.iter().map(|f| q(f)).collect();
    format!(
        r#"command -v git >/dev/null || {{ echo 'git is not installed on the server' >&2; exit 1; }}
{PLACE}
{{ for d in {folders}; do
  [ -d "$d" ] && find "$d" -maxdepth 4 \( -name node_modules -o -name vendor -o -name overlay2 \) -prune -o -name .git -prune -print 2>/dev/null
done
command -v docker >/dev/null && docker ps -a --format '{{{{.Label "com.docker.compose.project.working_dir"}}}}' 2>/dev/null </dev/null | sort -u |
  while IFS= read -r d; do [ -n "$d" ] && [ -e "$d/.git" ] && printf '%s\n' "$d/.git"; done
}} | sort -u | head -300 | while IFS= read -r m; do
  r=$(cd "${{m%/.git}}" 2>/dev/null && pwd -P) || continue
  trust "$r"; cd "$r" || continue
  u=$(g config --local --get remote.origin.url 2>/dev/null) || continue
  printf '%s\0' "$r" "$u" "$(g symbolic-ref --quiet --short HEAD)" "$(g rev-parse HEAD 2>/dev/null)" "$(g log -1 --format=%cI 2>/dev/null)" "$(g log -1 --format=%s 2>/dev/null)"
done"#,
        folders = folders.join(" ")
    )
}

/// The repository of an origin. An address with a user or a password inside is understood, and never shown.
/// `site` is another one only in tests.
pub(super) fn origin(url: &str, site: &str) -> Option<String> {
    if let Some(r) = url.strip_prefix(site).and_then(|r| r.strip_prefix('/')) {
        return repository(r).ok();
    }
    let rest = url.strip_prefix("https://").or(url.strip_prefix("ssh://"));
    match rest.and_then(|r| r.split_once('@')) {
        Some((access, rest)) if !access.contains('/') && rest.starts_with("github.com/") => repository(rest).ok(),
        Some(_) => None,
        None => repository(url).ok().filter(|_| url.contains("github.com")),
    }
}

fn understood(out: &[u8], site: &str) -> Vec<Project> {
    let text = String::from_utf8_lossy(out);
    let all: Vec<&str> = text.split('\0').collect();
    let mut seen = HashSet::new();
    let known = all.as_chunks::<FIELDS>().0.iter().filter(|p| seen.insert(p[0])).filter_map(|p| {
        Some(Project {
            folder: p[0].into(),
            repository: origin(p[1], site)?,
            branch: Some(p[2].to_string()).filter(|b| !b.is_empty()),
            commit: p[3].into(),
            at: p[4].into(),
            subject: p[5].into(),
            behind: None,
        })
    });
    known.collect()
}

impl GitHub {
    pub async fn projects(&self, ssh: &Ssh, server: &Server) -> Result<Vec<Project>> {
        let mut folders: Vec<String> = USUAL.map(String::from).into();
        folders.extend(server.sources.iter().filter(|s| s.kind != SourceKind::DockerAuto).map(|s| s.path.clone()));
        let out = tokio::time::timeout(Duration::from_secs(90), ssh.exec(&script(&folders)))
            .await
            .map_err(|_| AppError::new(Code::Remote, "The server took too long to look for projects"))??;
        let found = understood(&out.ok()?.stdout, self.site());
        // `buffered` keeps the order.
        Ok(stream::iter(found).map(|p| self.compared(p)).buffered(6).collect().await)
    }

    async fn compared(&self, mut p: Project) -> Project {
        if let (Some(b), true, true) = (&p.branch, !p.commit.is_empty(), self.connected()) {
            // The second page leaves out the list of files, which can be long.
            let page = [("per_page", "1"), ("page", "2")];
            let url =
                self.address(&format!("repos/{}/compare", p.repository), &[&format!("{}...{b}", p.commit)], &page);
            let Ok(url) = url else { return p };
            let r = self.api(Method::GET, url, None).await;
            p.behind = r.ok().and_then(|r| r.value["ahead_by"].as_u64());
        }
        p
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origins_are_read_without_their_passwords() {
        for good in [
            "https://github.com/ana/web.git",
            "git@github.com:ana/web.git",
            "ssh://git@github.com/ana/web.git",
            "https://ana:ghp_x@github.com/ana/web",
            "https://ghp_x@github.com/ana/web.git",
        ] {
            assert_eq!(origin(good, "https://github.com").as_deref(), Some("ana/web"), "{good}");
        }
        for other in ["https://gitlab.com/ana/web", "https://x@evil.test/ana/web", "/srv/git/web.git", "ana/web", ""] {
            assert_eq!(origin(other, "https://github.com"), None, "{other}");
        }
    }
}
