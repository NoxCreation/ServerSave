//! Which domain leads to which site, port, program and database, and what is left over or broken. It only
//! reads, and it says how sure each link is.
mod conf;
mod graph;
mod known;
mod seen;

use crate::{
    docker,
    error::{Code, Result},
    firewall, nginx,
    ssh::{q, Ssh},
    work::{say, Said},
};
use serde::{Deserialize, Serialize};
use std::{collections::HashMap, net::IpAddr, time::Duration};
use tokio::time::timeout;

const READ: &str = include_str!("read.sh");
/// A server with more nginx in containers shows the first ones.
const MAX_WEBS: usize = 6;
const MAX_NAMES: usize = 150;

#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Domain,
    Site,
    Port,
    App,
    Folder,
    Database,
}

/// From the weakest to the strongest.
#[derive(Debug, Clone, Copy, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Sure {
    /// Only in the same network.
    Guess,
    /// A configuration says so.
    Written,
    /// It is happening now.
    Seen,
}

/// The screen where something is looked after.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Link {
    Site { path: String, at: Option<String> },
    Container { name: String },
    Folder { path: String },
    Firewall,
}

#[derive(Debug, Clone, Serialize)]
pub struct Node {
    pub id: String,
    pub kind: Kind,
    /// Empty for the site that answers to any other name.
    pub label: String,
    pub about: String,
    /// Whether it works. Missing when it is not known, or has no sense.
    pub on: Option<bool>,
    pub facts: Vec<(&'static str, String)>,
    pub link: Option<Link>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Edge {
    pub from: String,
    pub to: String,
    pub sure: Sure,
    pub why: Said,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    Bad,
    Warn,
    Info,
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub id: String,
    pub level: Level,
    pub what: Said,
    pub why: Said,
    pub nodes: Vec<String>,
    pub link: Option<Link>,
}

/// A site to be opened by `check`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Ask {
    pub site: String,
    pub names: Vec<String>,
    pub port: u16,
    pub tls: bool,
    /// The container where its nginx runs.
    pub at: Option<String>,
}

#[derive(Debug, Default, Serialize)]
pub struct Map {
    pub nodes: Vec<Node>,
    pub edges: Vec<Edge>,
    pub findings: Vec<Finding>,
    /// What could not be read, so its absence is not taken for an answer.
    pub notes: Vec<Said>,
    pub asks: Vec<Ask>,
}

struct Web {
    /// The container, or nothing when nginx is on the server itself.
    at: Option<String>,
    running: bool,
    files: Vec<nginx::File>,
    /// Files that nginx loads, send visitors somewhere and are not among `files`. Missing when it is not known.
    unread: Option<Vec<String>>,
}

/// Where the kernel and the firewall keep things. Tests change it.
#[derive(Debug, Clone)]
pub struct Place {
    pub proc: String,
    pub firewall: firewall::Place,
}
impl Default for Place {
    fn default() -> Self {
        Self { proc: "/proc".into(), firewall: firewall::Place::default() }
    }
}

/// Every file that nginx loads with something that sends visitors to another place.
const LOADED: &str = r#"
nginx -T 2>/dev/null > /dev/null || exit 1
nginx -T 2>/dev/null | awk '
  /^# configuration file .*:$/ { f = substr($0, 22, length($0) - 22); next }
  /^[^#]*(_pass|upstream)[ \t]/ || /^[^#]*(_by_lua|js_content)/ { if (!(f in s)) { s[f] = 1; print f } }'
"#;

async fn unread(ssh: &Ssh, at: Option<&str>, files: &[nginx::File]) -> Option<Vec<String>> {
    let script = match at {
        None => format!("PATH=\"$PATH:/usr/local/sbin:/usr/sbin:/sbin\"{LOADED}"),
        Some(c) => format!("docker exec {} sh -c {}", docker::checked(c).ok()?, q(LOADED)),
    };
    let out = ssh.exec(&script).await.ok()?.ok().ok()?.text();
    let known = |f: &str| files.iter().any(|x| x.enabled && x.path == f);
    // A site is loaded by the path of its link.
    let link = |f: &str| f.contains("/sites-enabled/");
    Some(out.lines().filter(|f| !known(f) && !link(f)).map(String::from).collect())
}

/// The ones that were read, and whether there are more.
async fn webs(ssh: &Ssh, notes: &mut Vec<Said>) -> (Vec<Web>, bool) {
    let (mut all, mut more) = (vec![], false);
    let (own, inner) = tokio::join!(nginx::overview(ssh, None), nginx::containers(ssh));
    match own {
        Ok(o) => {
            if !o.running {
                notes.push(say("nginx is stopped, so none of its sites answers", &[]));
            }
            if !o.valid {
                notes.push(say(
                    "nginx does not accept its files as they are now. What works may be an older version of them.",
                    &[],
                ));
            }
            more |= !o.valid;
            let unread = unread(ssh, None, &o.files).await;
            all.push(Web { at: None, running: o.running, files: o.files, unread });
        }
        Err(e) if e.code == Code::NotFound => {}
        Err(e) => {
            more = true;
            notes.push(say("nginx could not be read: {0}", &[&e.detail]));
        }
    }
    more |= inner.is_err();
    let mut inner = inner.unwrap_or_default();
    if inner.len() > MAX_WEBS {
        notes.push(say(
            "There are {0} containers with nginx. Only the first {1} were read.",
            &[&inner.len().to_string(), &MAX_WEBS.to_string()],
        ));
        inner.truncate(MAX_WEBS);
        more = true;
    }
    for name in inner {
        // Some images have no shell, and then only their ports are known.
        match nginx::overview(ssh, Some(&name)).await {
            Ok(o) => {
                more |= !o.valid;
                let unread = unread(ssh, Some(&name), &o.files).await;
                all.push(Web { at: Some(name), running: true, files: o.files, unread });
            }
            Err(_) => {
                more = true;
                notes.push(say(
                    "The nginx of the container {0} could not be read, so what is behind it is not shown",
                    &[&name],
                ));
            }
        }
    }
    (all, more)
}

pub async fn overview(ssh: &Ssh, ssh_port: u16, place: &Place) -> Result<Map> {
    let mut notes = vec![];
    let script = format!("proc={}\n{READ}", q(&place.proc));
    let wall = timeout(Duration::from_secs(20), firewall::overview(ssh, ssh_port, &place.firewall));
    let (out, (webs, more), wall) = tokio::join!(ssh.exec(&script), webs(ssh, &mut notes), wall);
    let seen = seen::read(&out?.ok()?.text());
    if !seen.root {
        notes.push(say("Without root, the server does not tell which program is behind each port. Turn on sudo in the settings of this server to see it.", &[]));
    }
    if seen.listening.is_none() {
        notes.push(say(
            "The ports of this server could not be read, so it is not known whether anybody listens on them",
            &[],
        ));
    }
    if let Some(why) = &seen.docker {
        notes.push(say("Docker does not answer, so its containers are missing here: {0}", &[why]));
    }
    if webs.is_empty() && !more {
        notes.push(say(
            "No nginx was found, so there are no sites to follow, nor a way to tell which ports are left over",
            &[],
        ));
    }
    let wall = wall.ok().and_then(|w| w.ok());
    if wall.is_none() && seen.root {
        notes
            .push(say("The firewall could not be read, so only the ports that Docker opens are known to be open", &[]));
    }
    let tools: Option<Vec<_>> =
        wall.as_ref().map(|w| w.tools.iter().filter(|t| t.in_charge).map(|t| (t.kind, &t.groups[..])).collect());
    let mut map = graph::build(&seen, &webs, more, tools.as_deref(), ssh_port);
    notes.append(&mut map.notes);
    map.notes = notes;
    Ok(map)
}

/// What `check` learned. Its findings join the ones of the map.
#[derive(Debug, Default, Serialize)]
pub struct Checked {
    pub findings: Vec<Finding>,
    /// What each site answered, as an HTTP status or 0.
    pub answers: Vec<(String, u16)>,
    pub notes: Vec<Said>,
}

/// Domains of a few in a few, because each one can take seconds when the DNS does not answer.
const NAMES: &str = r#"
own() { if command -v ip >/dev/null 2>&1; then ip -o addr show scope global | awk '{ sub("/.*", "", $4); print $4 }'; else hostname -I | tr ' ' '\n'; fi 2>/dev/null; }
command -v getent >/dev/null 2>&1 || exit 0
w=$(mktemp -d) || exit 1; trap 'rm -rf "$w"' EXIT
lim() { s=$1; shift; if command -v timeout >/dev/null 2>&1; then timeout "$s" "$@"; else "$@"; fi; }
ask() { lim 5 getent ahosts "$2" > "$w/$1" 2>/dev/null; echo "$?" > "$w/$1.c"; }
own | sed 's/^/own /'
"#;

type Found = HashMap<String, Option<Vec<IpAddr>>>;

/// The public addresses of the server and those of each name. `None` is a name that the DNS does not know.
async fn names(ssh: &Ssh, all: &[String]) -> Result<(Vec<IpAddr>, Found)> {
    let mut script = NAMES.to_string();
    for (i, n) in all.iter().enumerate() {
        script += &format!("ask {i} {} &\n{}", q(n), if i % 10 == 9 { "wait\n" } else { "" });
    }
    let n = all.len();
    script += &format!("wait; i=0; while [ $i -lt {n} ]; do echo \"code $i $(cat \"$w/$i.c\")\"; awk -v i=$i '{{ print \"at\", i, $1 }}' \"$w/$i\" | sort -u | head -n 20; i=$((i+1)); done");
    let out = ssh.exec(&script).await?.ok()?.text();
    let (mut own, mut found) = (vec![], Found::new());
    let name = |i: &str| i.parse::<usize>().ok().and_then(|i| all.get(i)).cloned();
    for l in out.lines() {
        match l.split(' ').collect::<Vec<_>>()[..] {
            ["own", a] => own.extend(a.parse::<IpAddr>().ok()),
            // 2 is a name that does not exist. A DNS that does not answer in time says nothing about it.
            ["code", i, "0"] => drop(name(i).map(|n| found.insert(n, Some(vec![])))),
            ["code", i, "2"] => drop(name(i).map(|n| found.insert(n, None))),
            ["at", i, a] => {
                if let (Some(n), Ok(a)) = (name(i), a.parse::<IpAddr>()) {
                    if let Some(Some(all)) = found.get_mut(&n) {
                        all.push(a.to_canonical());
                    }
                }
            }
            _ => {}
        }
    }
    own.retain(|a| known::is_public(*a));
    Ok((own, found))
}

fn is_name(n: &str) -> bool {
    let word = |c: char| c.is_ascii_alphanumeric() || ".-_".contains(c);
    !n.is_empty() && n.len() < 254 && !n.starts_with(['-', '.']) && n.chars().all(word)
}

/// Whether a domain leads somewhere else. `host` is the address that ServerSave uses.
fn astray(name: &str, own: &[IpAddr], found: &Found) -> Option<(Said, Said)> {
    match found.get(name)? {
        // With every name unknown, what fails is the DNS of the server.
        None if found.values().all(Option::is_none) && found.len() > 1 => None,
        None => Some((
            say("{0} has no address in the DNS, so nobody can open it", &[name]),
            say("Create its record pointing to this server, or remove the name from the site.", &[]),
        )),
        Some(at) => {
            let out: Vec<_> = at.iter().filter(|a| known::is_public(**a)).collect();
            let here =
                own.is_empty() || out.is_empty() || out.iter().any(|a| own.contains(a) || known::is_cloudflare(**a));
            (!here).then(|| {
                let to = out.iter().map(|a| a.to_string()).collect::<Vec<_>>().join(", ");
                (
                    say("{0} points to {1}, which is not this server", &[name, &to]),
                    say("If it goes through a proxy or a CDN that is not Cloudflare, it is right. If not, change its DNS record or remove the name from the site.", &[]),
                )
            })
        }
    }
}

/// Opens each site from the server itself and asks where its domains lead. Slower than the map, so apart.
pub async fn check(ssh: &Ssh, host: &str, asks: &[Ask]) -> Result<Checked> {
    let mut done = Checked::default();
    let asks: Vec<&Ask> = asks.iter().filter(|a| a.names.first().is_some_and(|n| is_name(n))).collect();
    let mut all: Vec<String> =
        asks.iter().flat_map(|a| &a.names).filter(|n| is_name(n) && n.contains('.')).cloned().collect();
    all.sort();
    all.dedup();
    if all.len() > MAX_NAMES {
        done.notes.push(say(
            "There are {0} domains. Only the first {1} were checked in the DNS.",
            &[&all.len().to_string(), &MAX_NAMES.to_string()],
        ));
        all.truncate(MAX_NAMES);
    }
    // A server behind a router does not know its public address, but ServerSave arrives at it.
    let direct = host.parse::<IpAddr>().ok();
    if direct.is_none() && is_name(host) && !all.iter().any(|n| n == host) {
        all.push(host.into());
    }
    let mut places: Vec<Option<&str>> = asks.iter().map(|a| a.at.as_deref()).collect();
    places.sort();
    places.dedup();
    let probes = async {
        let mut found = vec![];
        for at in places {
            let here: Vec<&&Ask> = asks.iter().filter(|a| a.at.as_deref() == at).collect();
            let probe = |a: &&&Ask| nginx::Probe { name: a.names[0].clone(), port: a.port, tls: a.tls };
            found.push((at, nginx::probe(ssh, at, &here.iter().map(probe).collect::<Vec<_>>()).await, here));
        }
        found
    };
    let (dns, probes) = tokio::join!(names(ssh, &all), probes);
    for (at, answers, here) in probes {
        let answers = match answers {
            Ok(a) => a,
            Err(e) if at.is_none() => {
                done.notes.push(say("The sites could not be opened from the server: {0}", &[&e.detail]));
                continue;
            }
            // Few images of nginx have curl.
            Err(_) => {
                let name = at.unwrap_or_default();
                done.notes.push(say("The sites of the container {0} could not be opened from inside it, so it is not known whether they answer", &[name]));
                continue;
            }
        };
        for (a, r) in here.into_iter().zip(answers) {
            done.answers.push((a.site.clone(), r.status));
            let status = r.status.to_string();
            let name = a.names[0].as_str();
            let (level, what, why) = match r.status {
                0 => (
                    Level::Bad,
                    say("{0} does not answer", &[name]),
                    say("The server itself could not open it: {0}", &[&r.error]),
                ),
                502..=504 => (
                    Level::Bad,
                    say("{0} answers with error {1}", &[name, &status]),
                    say("nginx works, but the program behind it does not answer.", &[]),
                ),
                500..=599 => (
                    Level::Warn,
                    say("{0} answers with error {1}", &[name, &status]),
                    say("The program behind it answers, but it fails. Its logs say why.", &[]),
                ),
                _ => continue,
            };
            // The path of the file belongs to the map, which joins this finding by its site.
            done.findings.push(Finding {
                id: format!("answer:{}", a.site),
                level,
                what,
                why,
                nodes: vec![a.site.clone()],
                link: None,
            });
        }
    }
    match dns {
        Ok((mut own, found)) => {
            own.extend(direct.filter(|a| known::is_public(*a)));
            own.extend(found.get(host).cloned().flatten().unwrap_or_default());
            for n in asks.iter().flat_map(|a| &a.names).filter(|n| n.contains('.')) {
                let id = format!("dns:{n}");
                if let (Some((what, why)), false) = (astray(n, &own, &found), done.findings.iter().any(|f| f.id == id))
                {
                    done.findings.push(Finding {
                        id,
                        level: Level::Warn,
                        what,
                        why,
                        nodes: vec![format!("d:{n}")],
                        link: None,
                    });
                }
            }
        }
        Err(e) => done.notes.push(say("The domains could not be checked in the DNS: {0}", &[&e.detail])),
    }
    Ok(done)
}

#[cfg(test)]
mod tests;
