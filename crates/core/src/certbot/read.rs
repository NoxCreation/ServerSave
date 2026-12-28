//! What certbot has on a server: certificates, renewal timer, results of the last runs, and the sites of
//! nginx that still have no certificate.
use super::{conf, is_domain, say, Place, Said, NAME};
use crate::{
    error::{Code, Result},
    nginx,
    ssh::{q, Ssh},
};
use base64::{prelude::BASE64_STANDARD, Engine as _};
use chrono::{DateTime, NaiveDateTime, TimeZone, Utc};
use regex::Regex;
use serde::Serialize;
use std::sync::LazyLock;

const READ: &str = include_str!("read.sh");

#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Ok,
    Failed,
    /// It was not due yet, so nothing was asked for.
    Skipped,
}

/// One run of certbot, from its own log.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Run {
    pub at: DateTime<Utc>,
    /// Whether it renewed what it had, or asked for one certificate.
    pub renewal: bool,
    pub trial: bool,
    pub outcome: Outcome,
    pub error: String,
    pub certificates: Vec<(String, Outcome, String)>,
    /// The lines of the log that say something.
    pub lines: String,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Attempt {
    pub at: DateTime<Utc>,
    pub outcome: Outcome,
    pub error: String,
}

/// How it is seen at a glance: more than 30 days, 15 to 30, or less than 15 or with a failed renewal.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Health {
    Good,
    Soon,
    Bad,
}

#[derive(Debug, Clone, Serialize)]
pub struct Certificate {
    pub name: String,
    pub domains: Vec<String>,
    pub issuer: String,
    pub until: Option<DateTime<Utc>>,
    pub days: Option<i64>,
    pub health: Health,
    /// Whether it renews by itself, and the reason when it does not.
    pub renews: bool,
    pub why: Option<Said>,
    pub last: Option<Attempt>,
    /// The last attempt that was not skipped went wrong.
    pub failed: bool,
    /// It was issued by the trial service, so no browser trusts it.
    pub trial: bool,
    /// Something makes nginx load it after each renewal.
    pub reloads: bool,
    /// Files of nginx that use it.
    pub files: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Timer {
    /// The unit of systemd, or the file of cron.
    pub name: String,
    pub cron: bool,
    pub active: bool,
    pub next: Option<DateTime<Utc>>,
    pub last: Option<DateTime<Utc>>,
    /// The line of cron.
    pub schedule: String,
}

/// A block of nginx whose domains have no certificate in use.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Site {
    pub path: String,
    pub domains: Vec<String>,
    /// A certificate that already covers all of them, and that the site does not use.
    pub ready: Option<String>,
}

/// How ServerSave would install certbot.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Installer {
    /// AlmaLinux, Rocky and CentOS Stream 9, with EPEL from their own repositories.
    Dnf,
    /// Red Hat itself, where EPEL comes from its own address.
    Rhel,
    Apt,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Overview {
    /// Without it almost nothing can be read, and nothing can be changed.
    pub root: bool,
    pub system: String,
    pub installer: Option<Installer>,
    pub version: Option<String>,
    /// An account of Let's Encrypt exists already.
    pub account: bool,
    pub certificates: Vec<Certificate>,
    pub timer: Option<Timer>,
    pub runs: Vec<Run>,
    pub sites: Vec<Site>,
    /// `host`, `container`, `stopped`, `invalid`, `missing` or `failed`.
    pub nginx: &'static str,
    /// The containers with nginx, or what went wrong.
    pub nginx_detail: String,
    /// Each line of the loaded configuration that names a certificate: its file, the real one, and the line.
    #[serde(skip)]
    uses: Vec<[String; 3]>,
}

fn re(s: &str) -> Regex {
    Regex::new(s).expect("valid pattern")
}

fn plain(field: &str) -> String {
    String::from_utf8_lossy(&BASE64_STANDARD.decode(field).unwrap_or_default()).into_owned()
}

/// `KEY=value` lines, such as those of os-release and systemctl.
fn field<'a>(text: &'a str, key: &str) -> &'a str {
    let line = text.lines().find_map(|l| l.strip_prefix(key)?.strip_prefix('='));
    line.unwrap_or("").trim().trim_matches(['"', '\''])
}

fn installer(os: &str) -> Option<Installer> {
    let major = field(os, "VERSION_ID").split('.').next().unwrap_or("");
    match (field(os, "ID"), major) {
        ("almalinux" | "rocky" | "centos", "9") => Some(Installer::Dnf),
        ("rhel", "9") => Some(Installer::Rhel),
        ("debian" | "ubuntu", _) => Some(Installer::Apt),
        _ => None,
    }
}

/// As systemd writes it with the zone in UTC: `Sun 2026-12-27 03:41:00 UTC`.
fn moment(text: &str) -> Option<DateTime<Utc>> {
    let text = text.split_once(' ')?.1.strip_suffix(" UTC")?;
    Some(NaiveDateTime::parse_from_str(text, "%Y-%m-%d %H:%M:%S").ok()?.and_utc())
}

/// As OpenSSL writes it: `Mar  2 08:00:00 2027 GMT`.
fn until(text: &str) -> Option<DateTime<Utc>> {
    let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
    Some(NaiveDateTime::parse_from_str(&text, "%b %d %H:%M:%S %Y GMT").ok()?.and_utc())
}

/// The organisation and the name of who issued it, in the forms of OpenSSL 1.0, 1.1, 3.0 and 3.2.
pub(super) fn issuer(line: &str) -> String {
    static PART: LazyLock<Regex> = LazyLock::new(|| re(r#"(?:^|[,/=]\s*|\s)(O|CN)\s*=\s*("[^"]*"|[^,/]+)"#));
    let part = |k: &str| {
        let found = PART.captures_iter(line).find(|c| &c[1] == k);
        found.map(|c| c[2].trim().trim_matches('"').to_string())
    };
    match (part("O"), part("CN")) {
        (Some(o), Some(n)) if o != n => format!("{o} ({n})"),
        (o, n) => o.or(n).unwrap_or_default(),
    }
}

fn certificate(name: String, text: &str, renewal: &str, now: DateTime<Utc>) -> Certificate {
    let line = |k: &str| text.lines().find_map(|l| l.strip_prefix(k)).unwrap_or("");
    let mut domains: Vec<String> =
        text.lines().filter_map(|l| l.strip_prefix("DNS:")).map(|d| d.trim().to_lowercase()).collect();
    domains.dedup();
    let until = until(line("notAfter="));
    let option = |k: &str| {
        renewal
            .lines()
            .find_map(|l| Some(l.trim().strip_prefix(k)?.trim_start().strip_prefix('=')?.trim()))
            .unwrap_or("")
    };
    let why = if renewal.is_empty() {
        Some(say("It has no renewal configuration in certbot", &[]))
    } else if option("autorenew").eq_ignore_ascii_case("false") {
        Some(say("Its renewal is turned off in its configuration", &[]))
    } else if option("authenticator") == "manual" && option("manual_auth_hook").is_empty() {
        Some(say("It was issued by hand, so certbot cannot repeat it", &[]))
    } else {
        None
    };
    let issuer = issuer(line("issuer="));
    Certificate {
        name,
        domains,
        days: until.map(|u| (u - now).num_seconds().div_euclid(86400)),
        until,
        health: Health::Bad,
        renews: why.is_none(),
        why,
        last: None,
        failed: false,
        trial: issuer.contains("STAGING") || option("server").contains("staging"),
        issuer,
        reloads: ["renew_hook", "deploy_hook", "post_hook"].iter().any(|k| option(k).contains("nginx"))
            || option("installer") == "nginx",
        files: vec![],
    }
}

fn timer(unit: String, text: &str) -> Timer {
    Timer {
        name: unit,
        cron: false,
        active: field(text, "ActiveState") == "active",
        next: moment(field(text, "NextElapseUSecRealtime")),
        last: moment(field(text, "LastTriggerUSec")),
        schedule: String::new(),
    }
}

/// What a log says. Nothing for the runs that only looked, or that removed something.
pub(super) fn run(text: &str, zone: &str) -> Option<Run> {
    static WHEN: LazyLock<Regex> = LazyLock::new(|| re(r"(?m)^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d),\d+:"));
    static ARGUMENT: LazyLock<Regex> = LazyLock::new(|| re(r#"'([^']*)'|"([^"]*)""#));
    static PROCESSING: LazyLock<Regex> = LazyLock::new(|| re(r"Processing \S*/renewal/(\S+)\.conf"));
    static FAILED: LazyLock<Regex> = LazyLock::new(|| {
        re(
            r"Failed to renew certificate (\S+) with error: (.*)|Attempting to renew cert \((\S+)\) from .* produced an unexpected error: (.*)",
        )
    });
    static LISTED: LazyLock<Regex> =
        LazyLock::new(|| re(r"/live/([^/\s]+)/fullchain\.pem\b.*\((success|failure|skipped)\)"));
    static PROBLEM: LazyLock<Regex> = LazyLock::new(|| re(r"^\s*(Domain|Type|Detail): "));
    static PREFIX: LazyLock<Regex> = LazyLock::new(|| re(r"^\d{4}-\d\d-\d\d [\d:,]+:([A-Z]+):[\w.]+:"));

    let local = &WHEN.captures(text)?[1];
    let at = DateTime::parse_from_str(
        &format!("{local} {}", if zone.is_empty() { "+0000" } else { zone }),
        "%Y-%m-%d %H:%M:%S %z",
    );
    let given = text.lines().find_map(|l| l.split_once(":Arguments: ")).map_or("", |x| x.1);
    let given: Vec<&str> =
        ARGUMENT.captures_iter(given).filter_map(|c| c.get(1).or(c.get(2)).map(|m| m.as_str())).collect();
    let has = |a: &str| given.contains(&a);
    // The word of the action is not always among the arguments that certbot writes down.
    let renewal = has("renew") || PROCESSING.is_match(text) || text.contains("No renewals were attempted");
    let asks = ["certonly", "-d", "--domains", "--domain", "--webroot", "--nginx"].iter().any(|a| has(a));
    let removes = ["revoke", "delete", "--delete-after-revoke", "certificates"].iter().any(|a| has(a));
    if !(renewal || asks) || removes {
        return None;
    }
    let mut found: Vec<(String, Option<Outcome>, String)> = Vec::new();
    fn put(found: &mut Vec<(String, Option<Outcome>, String)>, name: &str, o: Option<Outcome>, error: String) {
        match found.iter_mut().find(|f| f.0 == name) {
            Some(f) => {
                f.1 = o.or(f.1);
                if f.2.is_empty() {
                    f.2 = error;
                }
            }
            None => found.push((name.into(), o, error)),
        }
    }
    if !renewal {
        let after = |k: &[&str]| given.iter().position(|a| k.contains(a)).and_then(|i| given.get(i + 1));
        let name = after(&["--cert-name"]).or(after(&["-d", "--domains", "--domain"]));
        put(&mut found, name?.split(',').next()?, None, String::new());
    }
    let (mut current, mut problems, mut errors) = (found.first().map(|f| f.0.clone()), Vec::new(), Vec::new());
    for l in text.lines() {
        let clean = PREFIX.replace(l, "").trim().to_string();
        if let Some(c) = PROCESSING.captures(l) {
            put(&mut found, &c[1], None, String::new());
            current = Some(c[1].into());
            problems.clear();
        } else if PROBLEM.is_match(l) {
            problems.push(clean);
        } else if let Some(c) = FAILED.captures(l) {
            let (name, why) = (c.get(1).or(c.get(3))?, c.get(2).or(c.get(4))?);
            let why = why.as_str().trim_end_matches(" Skipping.").to_string();
            let text = std::iter::once(why).chain(problems.drain(..)).collect::<Vec<_>>().join("\n");
            put(&mut found, name.as_str(), Some(Outcome::Failed), text);
        } else if let Some(c) = LISTED.captures(l) {
            let o = match &c[2] {
                "success" => Outcome::Ok,
                "failure" => Outcome::Failed,
                _ => Outcome::Skipped,
            };
            put(&mut found, &c[1], Some(o), String::new());
        } else if l.contains("not yet due") {
            if let Some(n) = &current {
                put(&mut found, n, Some(Outcome::Skipped), String::new());
            }
        } else if l.contains(":ERROR:") || l.contains(":CRITICAL:") {
            errors.push(clean);
        }
    }
    let good = text.contains("Successfully received")
        || text.contains("Congratulations")
        || text.contains("no renewal failures");
    for f in found.iter_mut().filter(|f| f.1.is_none()) {
        f.1 = match (errors.is_empty(), good) {
            (false, _) => Some(Outcome::Failed),
            (_, true) => Some(Outcome::Ok),
            _ => Some(Outcome::Skipped),
        };
        if f.1 == Some(Outcome::Failed) {
            f.2 = errors.iter().chain(&problems).cloned().collect::<Vec<_>>().join("\n");
        }
    }
    let certificates: Vec<_> = found.into_iter().filter_map(|(n, o, e)| Some((n, o?, e))).collect();
    let any = |o: Outcome| certificates.iter().any(|c| c.1 == o);
    let outcome = if any(Outcome::Failed) || (certificates.is_empty() && !errors.is_empty()) {
        Outcome::Failed
    } else if any(Outcome::Ok) {
        Outcome::Ok
    } else {
        Outcome::Skipped
    };
    let failures: Vec<_> =
        certificates.iter().filter(|c| c.1 == Outcome::Failed).map(|c| format!("{}: {}", c.0, c.2)).collect();
    let error = match outcome {
        Outcome::Failed if failures.is_empty() => errors.join("\n"),
        Outcome::Failed => failures.join("\n"),
        _ => String::new(),
    };
    let trial = given.iter().any(|a| a.starts_with("--dry") || *a == "--staging" || *a == "--test-cert");
    Some(Run { at: at.ok()?.to_utc(), renewal, trial, outcome, error, certificates, lines: text.into() })
}

/// How a certificate looks. The colour of the screen and the words of the assistant come from here.
fn health(days: Option<i64>, failed: bool) -> Health {
    match days {
        Some(d) if d > 30 && !failed => Health::Good,
        Some(d) if d >= 15 && !failed => Health::Soon,
        _ => Health::Bad,
    }
}

fn parse(out: &str) -> Overview {
    let mut o = Overview { nginx: "missing", ..Default::default() };
    let (mut zone, mut now, mut systemd, mut hooks) = (String::new(), Utc::now(), false, false);
    let (mut timers, mut crons) = (Vec::new(), Vec::new());
    for line in out.lines() {
        let part: Vec<&str> = line.split(' ').collect();
        match part.as_slice() {
            ["root", _] => o.root = true,
            ["system", v] => {
                let os = plain(v);
                (o.system, o.installer) = (field(&os, "PRETTY_NAME").into(), installer(&os));
            }
            ["certbot", _] => o.version = Some(String::new()),
            ["version", v] => o.version = Some(plain(v).trim().trim_start_matches("certbot ").to_string()),
            ["now", v] => now = plain(v).parse().ok().and_then(|s| Utc.timestamp_opt(s, 0).single()).unwrap_or(now),
            ["account", _] => o.account = true,
            ["uses", f, real, l] => o.uses.push([plain(f), plain(real).trim().into(), plain(l)]),
            ["hooks", _] => hooks = true,
            ["systemd", _] => systemd = true,
            ["zone", v] => zone = plain(v),
            ["cert", name, text, renewal] if NAME.is_match(&plain(name)) => {
                o.certificates.push(certificate(plain(name), &plain(text), &plain(renewal), now))
            }
            ["timer", unit, text] => timers.push(timer(plain(unit), &plain(text))),
            ["cron", file, line] => crons.push(Timer {
                name: plain(file),
                cron: true,
                active: true,
                next: None,
                last: None,
                schedule: plain(line).split_whitespace().take(5).collect::<Vec<_>>().join(" "),
            }),
            ["run", text] => o.runs.extend(run(&plain(text), &zone)),
            _ => {}
        }
    }
    o.runs.sort_by_key(|r| std::cmp::Reverse(r.at));
    // The file of Debian for cron does nothing where systemd runs.
    crons.retain(|c| !(systemd && c.name.ends_with("/cron.d/certbot")));
    timers.sort_by_key(|t| !t.active);
    let timer = timers.into_iter().next();
    o.timer = match (timer, crons.into_iter().next()) {
        (Some(t), _) if t.active => Some(t),
        (t, c) => c.or(t),
    };
    let ticking = o.timer.as_ref().is_some_and(|t| t.active);
    for c in &mut o.certificates {
        let real = o.runs.iter().filter(|r| !r.trial);
        let mine: Vec<Attempt> = real
            .filter_map(|r| {
                let (_, outcome, error) = r.certificates.iter().find(|x| x.0 == c.name)?;
                Some(Attempt { at: r.at, outcome: *outcome, error: error.clone() })
            })
            .collect();
        let told = mine.iter().find(|a| a.outcome != Outcome::Skipped);
        c.failed = told.is_some_and(|a| a.outcome == Outcome::Failed);
        // An error of an older run explains more than "it was not due".
        c.last = told.filter(|_| c.failed).or(mine.first()).cloned();
        c.health = health(c.days, c.failed);
        c.reloads |= hooks;
        if c.renews && !ticking {
            (c.renews, c.why) = (false, Some(say("Nothing starts the renewal: its timer is off", &[])));
        }
    }
    o.runs.truncate(12);
    o
}

/// Joins what certbot has with what nginx serves.
fn cross(o: &mut Overview, files: &[nginx::File], live: &str) {
    for f in files.iter().filter(|f| f.enabled) {
        for c in &mut o.certificates {
            if conf::mentions(&f.text, &format!("{live}/{}/", c.name)) {
                c.files.push(f.path.clone());
            }
        }
        let all = conf::blocks(&f.text);
        for b in all.iter().filter(|b| !b.tls || b.certificate.is_empty()) {
            let secure = |n: &String| all.iter().any(|x| x.tls && !x.certificate.is_empty() && x.names.contains(n));
            let domains: Vec<String> = b.names.iter().filter(|n| is_domain(n) && !secure(n)).cloned().collect();
            if domains.is_empty() || o.sites.iter().any(|s| s.domains == domains) {
                continue;
            }
            let covers = |c: &&Certificate| {
                !c.trial && c.days.is_some_and(|d| d > 0) && domains.iter().all(|d| c.domains.contains(d))
            };
            let ready = o.certificates.iter().find(covers).map(|c| c.name.clone());
            o.sites.push(Site { path: f.path.clone(), domains, ready });
        }
    }
    // The pieces that a site includes are not sites, but nginx does not start without what they name.
    for [f, real, line] in &o.uses {
        if files.iter().any(|x| x.enabled && (x.path == *f || x.path == *real)) {
            continue;
        }
        let archive = format!("{}/archive", live.trim_end_matches("/live"));
        let named = |c: &str| [live, archive.as_str()].iter().any(|at| line.contains(&format!("{at}/{c}/")));
        for c in o.certificates.iter_mut().filter(|c| named(&c.name)) {
            if !c.files.contains(f) {
                c.files.push(f.clone());
            }
        }
    }
    // The same domain can have its block with HTTPS in another file.
    let secure: Vec<String> = files
        .iter()
        .filter(|f| f.enabled)
        .flat_map(|f| conf::blocks(&f.text))
        .filter(|b| b.tls && !b.certificate.is_empty())
        .flat_map(|b| b.names)
        .collect();
    o.sites.retain_mut(|s| {
        s.domains.retain(|d| !secure.contains(d));
        !s.domains.is_empty()
    });
}

/// Everything, and the configuration of nginx as it was read at the same time.
pub(super) async fn read(ssh: &Ssh, place: &Place) -> Result<(Overview, Option<nginx::Overview>)> {
    let script = format!("etc={}; run={}; logs={}\n{READ}", q(&place.etc), q(&place.run), q(&place.logs));
    let (out, web) = tokio::join!(ssh.exec(&script), nginx::overview(ssh, None));
    let mut o = parse(&out?.ok()?.text());
    let web = match web {
        Ok(w) => {
            o.nginx = if !w.valid {
                o.nginx_detail = w.test.clone();
                "invalid"
            } else if w.running {
                "host"
            } else {
                "stopped"
            };
            cross(&mut o, &w.files, &place.live());
            Some(w)
        }
        Err(e) if e.code == Code::NotFound => {
            let boxes = nginx::containers(ssh).await.unwrap_or_default();
            if !boxes.is_empty() {
                (o.nginx, o.nginx_detail) = ("container", boxes.join(", "));
            }
            None
        }
        Err(e) => {
            (o.nginx, o.nginx_detail) = ("failed", e.detail);
            None
        }
    };
    Ok((o, web))
}

pub async fn overview(ssh: &Ssh, place: &Place) -> Result<Overview> {
    Ok(read(ssh, place).await?.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(s: &str) -> DateTime<Utc> {
        s.parse().unwrap()
    }

    /// AlmaLinux 9: `certbot-renew.timer` runs `certbot renew --noninteractive --no-random-sleep-on-renew`.
    const FAILED: &str = "2026-12-26 03:41:02,114:DEBUG:certbot._internal.main:certbot version: 3.1.0
2026-12-26 03:41:02,114:DEBUG:certbot._internal.main:Arguments: ['--noninteractive', '--no-random-sleep-on-renew']
2026-12-26 03:41:02,131:DEBUG:certbot._internal.display.obj:Notifying user: Processing /etc/letsencrypt/renewal/a.dev.conf
2026-12-26 03:41:02,150:INFO:certbot._internal.renewal:Certificate not yet due for renewal
2026-12-26 03:41:02,151:DEBUG:certbot._internal.display.obj:Notifying user: Processing /etc/letsencrypt/renewal/mail.x.dev.conf
  Domain: mail.x.dev
  Type:   unauthorized
  Detail: 203.0.113.9: Invalid response from http://mail.x.dev/.well-known/acme-challenge/abc: 404
2026-12-26 03:41:09,000:ERROR:certbot._internal.renewal:Failed to renew certificate mail.x.dev with error: Some challenges have failed.
2026-12-26 03:41:09,002:ERROR:certbot._internal.renewal:All renewals failed. The following certificates could not be renewed:
2026-12-26 03:41:09,002:ERROR:certbot._internal.renewal:  /etc/letsencrypt/live/mail.x.dev/fullchain.pem (failure)
2026-12-26 03:41:09,003:ERROR:certbot._internal.log:1 renew failure(s), 0 parse failure(s)";

    #[test]
    fn a_failed_renewal_says_which_and_why() {
        let r = run(FAILED, "-0500").unwrap();
        assert_eq!((r.at, r.renewal, r.trial, r.outcome), (at("2026-12-26T08:41:02Z"), true, false, Outcome::Failed));
        assert_eq!(r.certificates[0], ("a.dev".into(), Outcome::Skipped, String::new()));
        let (name, outcome, why) = &r.certificates[1];
        assert_eq!((name.as_str(), *outcome), ("mail.x.dev", Outcome::Failed));
        assert!(why.starts_with("Some challenges have failed.\nDomain: mail.x.dev") && why.contains("404"), "{why}");
        assert!(r.error.starts_with("mail.x.dev: Some challenges"));
    }

    #[test]
    fn other_forms_of_the_log_are_understood() {
        // Debian 11, with certbot 1.12.
        let old = "2026-12-01 00:10:00,1:DEBUG:certbot._internal.main:Arguments: ['-q', 'renew', '--dry-run']
2026-12-01 00:10:01,1:DEBUG:certbot.display.util:Notifying user: Processing /etc/letsencrypt/renewal/b.dev.conf
2026-12-01 00:10:02,1:WARNING:certbot._internal.renewal:Attempting to renew cert (b.dev) from /etc/letsencrypt/renewal/b.dev.conf produced an unexpected error: Connection refused. Skipping.";
        let r = run(old, "+0000").unwrap();
        assert!(r.trial && r.outcome == Outcome::Failed);
        assert_eq!(r.certificates, [("b.dev".into(), Outcome::Failed, "Connection refused.".into())]);

        let good = "2026-12-01 00:10:00,1:DEBUG:certbot._internal.main:Arguments: ['--dry-run']
2026-12-01 00:10:01,1:DEBUG:certbot._internal.display.obj:Notifying user: Processing /etc/letsencrypt/renewal/b.dev.conf
2026-12-01 00:10:09,1:DEBUG:certbot._internal.display.obj:Notifying user: Congratulations, all simulated renewals succeeded:
  /etc/letsencrypt/live/b.dev/fullchain.pem (success)";
        let r = run(good, "+0000").unwrap();
        assert!(r.trial && r.outcome == Outcome::Ok && r.error.is_empty());

        let issue = "2026-12-01 00:10:00,1:DEBUG:certbot._internal.main:Arguments: ['--webroot', '--cert-name', 'c.dev', '-w', '/w', '-d', 'www.c.dev']
2026-12-01 00:10:09,1:ERROR:certbot._internal.log:An unexpected error occurred:";
        let r = run(issue, "+0000").unwrap();
        assert!(!r.renewal && r.certificates[0].0 == "c.dev" && r.outcome == Outcome::Failed);
        for quiet in [
            "2026-12-01 00:10:00,1:DEBUG:certbot._internal.main:Arguments: []",
            "2026-12-01 00:10:00,1:DEBUG:certbot._internal.main:Arguments: ['--cert-name', 'x', '--delete-after-revoke', '-d', 'x']",
            "",
        ] {
            assert_eq!(run(quiet, "+0000"), None);
        }
    }

    #[test]
    fn certificates_are_read_in_every_form_of_openssl() {
        for (line, expected) in [
            ("C = US, O = Let's Encrypt, CN = R11", "Let's Encrypt (R11)"),
            ("C=US, O=Let's Encrypt, CN=R11", "Let's Encrypt (R11)"),
            (" /C=US/O=Let's Encrypt/CN=R3", "Let's Encrypt (R3)"),
            ("C = US, O = \"Cloudflare, Inc.\", CN = Cloudflare TLS", "Cloudflare, Inc. (Cloudflare TLS)"),
            ("CN = me", "me"),
        ] {
            assert_eq!(issuer(line), expected);
        }
        let now = at("2026-12-26T00:00:00Z");
        let text =
            "issuer=C = US, O = Let's Encrypt, CN = R11\nnotAfter=Mar  2 08:00:00 2027 GMT\nDNS:A.dev\nDNS:www.a.dev";
        let renewal = "version = 3.1.0\n[renewalparams]\nauthenticator = webroot\nrenew_hook = systemctl reload nginx\nserver = https://acme-v02.api.letsencrypt.org/directory\n";
        let c = certificate("a.dev".into(), text, renewal, now);
        assert_eq!((c.days, c.domains.join(" ").as_str()), (Some(66), "a.dev www.a.dev"));
        assert!(c.renews && c.reloads && !c.trial);
        let c = certificate("a.dev".into(), "", &format!("autorenew = False\n{renewal}"), now);
        assert!(!c.renews && c.days.is_none() && c.until.is_none());
        let old = certificate("a.dev".into(), "notAfter=Dec 25 23:00:00 2026 GMT", "", now);
        assert_eq!(old.days, Some(-1));
    }

    #[test]
    fn the_colour_follows_the_days_and_the_last_renewal() {
        for (days, failed, expected) in [
            (Some(31), false, Health::Good),
            (Some(30), false, Health::Soon),
            (Some(15), false, Health::Soon),
            (Some(14), false, Health::Bad),
            (Some(80), true, Health::Bad),
            (None, false, Health::Bad),
        ] {
            assert_eq!(health(days, failed), expected, "{days:?} {failed}");
        }
    }

    fn line(word: &str, values: &[&str]) -> String {
        let values: Vec<_> = values.iter().map(|v| BASE64_STANDARD.encode(v)).collect();
        format!("{word} {}\n", values.join(" "))
    }

    #[test]
    fn timers_of_each_system_are_found() {
        let alma = "LoadState=loaded\nActiveState=active\nUnitFileState=enabled\nNextElapseUSecRealtime=Sun 2026-12-27 03:41:00 UTC\nLastTriggerUSec=n/a";
        let off =
            "LoadState=loaded\nActiveState=inactive\nUnitFileState=disabled\nNextElapseUSecRealtime=\nLastTriggerUSec=";
        let system = "ID=\"almalinux\"\nVERSION_ID=\"9.9\"\nPRETTY_NAME=\"AlmaLinux 9.9 (Teal Serval)\"";
        let cert = line("cert", &["a.dev", "notAfter=Mar 12 08:00:00 2027 GMT\nDNS:a.dev", "authenticator = webroot"]);
        let now = line("now", &["1798243200"]);
        let o = parse(&(line("system", &[system]) + &now + &cert + &line("timer", &["certbot-renew.timer", alma])));
        let t = o.timer.unwrap();
        assert!(t.active && !t.cron && t.next == Some(at("2026-12-27T03:41:00Z")) && t.last.is_none());
        assert_eq!((o.installer, o.system.as_str()), (Some(Installer::Dnf), "AlmaLinux 9.9 (Teal Serval)"));
        assert!(o.certificates[0].renews && o.certificates[0].health == Health::Good);

        // Debian leaves a file for cron too, which only works without systemd.
        let cron =
            line("cron", &["/etc/cron.d/certbot", "0 */12 * * * root test -x /usr/bin/certbot && certbot -q renew"]);
        let o = parse(&(cert.clone() + "systemd -\n" + &line("timer", &["certbot.timer", off]) + &cron));
        assert!(!o.timer.unwrap().active && !o.certificates[0].renews && o.certificates[0].why.is_some());
        let o = parse(&(cert + &cron));
        assert_eq!(o.timer.unwrap().schedule, "0 */12 * * *");
        assert!(o.certificates[0].renews);
        // One line that cannot be read leaves the others.
        assert!(parse("cert x\ncert \nnow ?\nroot -\nversion Y2VydGJvdCAzLjEuMA==\n").version.unwrap() == "3.1.0");
        for (id, version, expected) in [
            ("rocky", "9.4", Some(Installer::Dnf)),
            ("rhel", "9.4", Some(Installer::Rhel)),
            ("ubuntu", "24.04", Some(Installer::Apt)),
            ("almalinux", "8.10", None),
            ("arch", "", None),
        ] {
            assert_eq!(installer(&format!("ID={id}\nVERSION_ID={version}")), expected, "{id}");
        }
    }

    #[test]
    fn a_later_run_that_was_not_due_does_not_hide_the_failure() {
        let later = FAILED
            .lines()
            .take(4)
            .collect::<Vec<_>>()
            .join("\n")
            .replace("2026-12-26", "2026-12-27")
            .replace("a.dev", "mail.x.dev");
        let cert = line("cert", &["mail.x.dev", "notAfter=Dec 12 08:00:00 2099 GMT", "authenticator = webroot"]);
        let o = parse(&(cert + &line("run", &[&later]) + &line("run", &[FAILED])));
        let c = &o.certificates[0];
        assert!(c.failed && c.health == Health::Bad && c.last.as_ref().unwrap().error.contains("404"));
        assert_eq!(o.runs[0].outcome, Outcome::Skipped);
    }

    #[test]
    fn sites_without_a_certificate_are_listed() {
        let file = |path: &str, enabled, text: &str| nginx::File {
            kind: "site".into(),
            enabled,
            path: path.into(),
            text: text.into(),
            seal: String::new(),
        };
        let files = [
            file("/m", true, "server { listen 443 ssl; server_name mail.x.dev; ssl_certificate /etc/letsencrypt/live/mail.x.dev/fullchain.pem; }\nserver { listen 80; server_name mail.x.dev; }"),
            file("/a", true, "server { listen 80; server_name a.dev www.a.dev; }\nserver { listen 80 default_server; server_name _ localhost *.a.dev ~^x; }"),
            file("/b", true, "server { listen 80; server_name b.dev; }"),
            file("/off", false, "server { listen 80; server_name off.dev; }"),
            file("/c", true, "server { listen 443 ssl; server_name c.dev; ssl_certificate /own/c.crt; }"),
        ];
        let cert = |n: &str| {
            line("cert", &[n, &format!("notAfter=Dec 12 08:00:00 2099 GMT\nDNS:{n}"), "authenticator = webroot"])
        };
        let mut o = parse(&(cert("mail.x.dev") + &cert("b.dev")));
        cross(&mut o, &files, "/etc/letsencrypt/live");
        assert_eq!(o.certificates[0].files, ["/m"]);
        let site = |path: &str, domains: &[&str], ready: Option<&str>| Site {
            path: path.into(),
            domains: domains.iter().map(|d| d.to_string()).collect(),
            ready: ready.map(String::from),
        };
        assert_eq!(o.sites, [site("/a", &["a.dev", "www.a.dev"], None), site("/b", &["b.dev"], Some("b.dev"))]);
    }
}
