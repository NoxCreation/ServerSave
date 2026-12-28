//! Certificates of Let's Encrypt with certbot, for an nginx that runs on the server itself. The screen and
//! the assistant start the same operations, one at a time for each server.
mod conf;
mod flow;
mod read;

pub use crate::work::{Said, State};
pub use read::{overview, Attempt, Certificate, Health, Installer, Outcome, Overview, Run, Site, Timer};

use crate::{
    engine::Engine,
    error::{AppError, Code, Result},
    nginx,
    ssh::{q, Ssh},
    work::{say, told, Desk, Shared},
};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::sync::{Arc, LazyLock};

/// Name of a certificate in certbot: a folder, and never an option.
static NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9_*][A-Za-z0-9_.*-]{0,250}$").expect("valid pattern"));
static DOMAIN: LazyLock<Regex> = LazyLock::new(|| {
    let label = "[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?";
    Regex::new(&format!(r"^({label}\.)+([a-z]{{2,63}}|xn--[a-z0-9-]{{1,59}})$")).expect("valid pattern")
});

pub type Work = crate::work::Work<Action>;

/// Where everything lives on the server. Tests change it.
#[derive(Debug, Clone)]
pub struct Place {
    pub etc: String,
    pub run: String,
    pub logs: String,
    pub webroot: String,
    /// The previous `.conf` of a site that loses HTTPS.
    pub removed: String,
}
impl Default for Place {
    fn default() -> Self {
        Self {
            etc: "/etc".into(),
            run: "/run".into(),
            logs: "/var/log/letsencrypt".into(),
            webroot: "/var/www/certbot".into(),
            removed: "/root/nginx-removed".into(),
        }
    }
}
impl Place {
    fn live(&self) -> String {
        format!("{}/letsencrypt/live", self.etc)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Action {
    Install,
    Issue {
        domains: Vec<String>,
        /// Only for the first certificate of a server, to create its account. It can be left empty.
        #[serde(default)]
        email: String,
        /// Sends HTTP to HTTPS. With Cloudflare in "Flexible" that never ends.
        #[serde(default)]
        redirect: bool,
        /// Asks the trial service first, which has no limits worth mentioning.
        #[serde(default = "yes")]
        trial: bool,
    },
    Renew {
        name: String,
        /// Also when it is not due yet.
        #[serde(default)]
        force: bool,
    },
    /// Rehearses the renewal of one, or of all of them.
    Trial {
        #[serde(default)]
        name: Option<String>,
    },
    /// Takes port 443 out of the sites that use a certificate, or only of one of them.
    Detach {
        name: String,
        #[serde(default)]
        path: Option<String>,
    },
    /// Revokes and deletes. With `detach`, the sites stop using it first.
    Remove {
        name: String,
        #[serde(default)]
        detach: bool,
    },
}
fn yes() -> bool {
    true
}

fn is_domain(name: &str) -> bool {
    name.len() <= 253 && DOMAIN.is_match(name)
}

fn invalid(m: String) -> AppError {
    AppError::new(Code::Invalid, m)
}

/// The domains as certbot wants them. What it could not check over port 80 is refused here.
fn domains(given: &[String]) -> Result<Vec<String>> {
    let mut out: Vec<String> = Vec::new();
    for d in given.iter().map(|d| d.trim().trim_end_matches('.').to_lowercase()) {
        if d.starts_with("*.") {
            return Err(invalid(format!("{d}: a certificate for every subdomain needs changes in the DNS, which ServerSave does not do. Write each domain")));
        }
        if !is_domain(&d) {
            return Err(invalid(format!("Invalid domain: {d}")));
        }
        if !out.contains(&d) {
            out.push(d);
        }
    }
    match out.len() {
        0 => Err(invalid("Choose at least one domain".into())),
        1..=100 => Ok(out),
        _ => Err(invalid("A certificate holds 100 domains at most".into())),
    }
}

fn named(name: &str) -> Result<()> {
    if NAME.is_match(name) && !name.contains("..") {
        Ok(())
    } else {
        Err(invalid(format!("Invalid certificate name: {name}")))
    }
}

/// Refuses what is wrong before anything starts, and leaves the domains in their usual form.
pub(crate) fn accepted(action: Action) -> Result<Action> {
    match &action {
        Action::Install | Action::Trial { name: None } => {}
        Action::Issue { domains: d, email, redirect, trial } => {
            static EMAIL: LazyLock<Regex> = LazyLock::new(|| {
                Regex::new(r"^[A-Za-z0-9_+][A-Za-z0-9._%+-]*@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$").expect("valid pattern")
            });
            let email = email.trim().to_string();
            if !email.is_empty() && !EMAIL.is_match(&email) {
                return Err(invalid(format!("Invalid mail address: {email}")));
            }
            return Ok(Action::Issue { domains: domains(d)?, email, redirect: *redirect, trial: *trial });
        }
        Action::Detach { name, path } => {
            named(name)?;
            if let Some(p) = path {
                crate::remote::checked(p)?;
            }
        }
        Action::Renew { name, .. } | Action::Trial { name: Some(name) } | Action::Remove { name, .. } => named(name)?,
    }
    Ok(action)
}

static DESK: LazyLock<Desk<Action>> =
    LazyLock::new(|| Desk::new("Another operation with certificates is still running on this server"));

fn begin(
    engine: &Arc<Engine>,
    server: &str,
    place: &Place,
    action: Action,
) -> Result<(Shared<Action>, tokio::task::JoinHandle<()>)> {
    let action = accepted(action)?;
    let (e, s, p, a) = (engine.clone(), server.to_string(), place.clone(), action.clone());
    DESK.begin(engine, server, action, |tell| async move { flow::Flow::new(e, s, p, tell).run(a).await })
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

/// What issuing would do to the file of a site, without doing it.
#[derive(Debug, Serialize)]
pub struct Plan {
    pub path: String,
    pub before: String,
    pub after: String,
    /// A certificate that already covers the domains, so none is asked for.
    pub ready: Option<String>,
    pub account: bool,
    /// The site answers on port 443 already.
    pub secure: bool,
}

pub async fn plan(ssh: &Ssh, place: &Place, given: &[String], redirect: bool) -> Result<Plan> {
    let (o, web) = read::read(ssh, place).await?;
    let p = flow::prepare(&o, web.as_ref(), place, &domains(given)?, redirect).map_err(AppError::from)?;
    Ok(Plan { path: p.path, before: p.before, after: p.after, ready: p.ready, account: o.account, secure: p.secure })
}

#[derive(Debug, Serialize)]
pub struct Detail {
    /// Configuration of the renewal, as certbot wrote it.
    pub renewal_path: String,
    pub renewal: String,
    /// Files of nginx that use the certificate, with their text.
    pub files: Vec<(String, String)>,
    /// Files of other programs that name it, such as a mail server.
    pub others: Vec<String>,
}

pub async fn detail(ssh: &Ssh, place: &Place, name: &str) -> Result<Detail> {
    named(name)?;
    let path = format!("{}/letsencrypt/renewal/{name}.conf", place.etc);
    let script = format!("cat {} 2>/dev/null; exit 0", q(&path));
    let folder = format!("{}/{name}/", place.live());
    let (renewal, web, others) =
        tokio::join!(ssh.exec(&script), nginx::overview(ssh, None), flow::others(ssh, place, name));
    let files = web.map(|w| w.files).unwrap_or_default().into_iter();
    Ok(Detail {
        renewal_path: path,
        renewal: renewal?.text(),
        files: files.filter(|f| f.enabled && conf::mentions(&f.text, &folder)).map(|f| (f.path, f.text)).collect(),
        others: others.unwrap_or_default(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn issue(domains: &[&str], email: &str) -> Action {
        let domains = domains.iter().map(|d| d.to_string()).collect();
        Action::Issue { domains, email: email.into(), redirect: false, trial: true }
    }

    #[test]
    fn only_real_domains_and_names_are_used() {
        let good = accepted(issue(&[" Shop.dev. ", "www.shop.dev", "shop.dev", "xn--caf-dma.xn--p1ai"], "")).unwrap();
        assert_eq!(good, issue(&["shop.dev", "www.shop.dev", "xn--caf-dma.xn--p1ai"], ""));
        for bad in [
            "",
            "localhost",
            "203.0.113.9",
            "a b.dev",
            "a.dev;reboot",
            "$(x).dev",
            "-d.dev",
            "a..dev",
            "a.dev/x",
            "*.a.dev",
            "--staging.dev",
            "a_b.dev",
            "café.dev",
            "a.dev\n-x.dev",
            "a'.dev",
        ] {
            assert!(accepted(issue(&[bad], "")).is_err(), "{bad}");
        }
        assert!(accepted(issue(&[], "")).is_err() && accepted(issue(&["a.dev"], "me@a.dev")).is_ok());
        for bad in ["me", "-m@a.dev", "a@b.dev' x", "a@b.dev\nx"] {
            assert!(accepted(issue(&["a.dev"], bad)).is_err(), "{bad}");
        }
        for bad in ["", "../x", "a/b", "-x", "a..b", ".x", "a b", "a;b"] {
            assert!(accepted(Action::Remove { name: bad.into(), detach: false }).is_err(), "{bad}");
        }
        assert!(accepted(Action::Renew { name: "a.dev-0001".into(), force: false }).is_ok());
        assert!(accepted(Action::Detach { name: "a.dev".into(), path: Some("../x".into()) }).is_err());
    }
}
