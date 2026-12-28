//! Reads the blocks that `slow.sh` prints: containers as docker sees them, disks, services, security.
use super::{sample::Container, Missing, Reason, Sample};
use chrono::{DateTime, Duration, NaiveDateTime, Utc};
use serde::Serialize;
use std::collections::HashMap;

/// Everything is null until its first reading, or when it cannot be read.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Facts {
    pub host: Option<Host>,
    pub mounts: Option<Vec<Mount>>,
    pub services: Option<Vec<Service>>,
    pub sessions: Option<Vec<Session>>,
    pub attempts: Option<Attempts>,
    pub upkeep: Option<Upkeep>,
    pub certificates: Option<Vec<Certificate>>,
    pub missing: Missing,
}
#[derive(Debug, Clone, Default, Serialize)]
pub struct Host {
    pub os: String,
    pub kernel: String,
    pub name: String,
    pub model: String,
    pub cores: u32,
    pub zone: String,
    pub virt: String,
}
#[derive(Debug, Clone, Default, Serialize)]
pub struct Mount {
    pub path: String,
    pub device: String,
    pub kind: String,
    pub total: f64,
    pub used: f64,
    /// As `df` counts them, without what is kept for root.
    pub percent: Option<f64>,
    pub inodes: Option<f64>,
}
#[derive(Debug, Clone, Default, Serialize)]
pub struct Service {
    pub name: String,
    pub installed: bool,
    /// "active", "inactive", "failed"… as systemd says it.
    pub state: String,
}
#[derive(Debug, Clone, Default, Serialize)]
pub struct Session {
    pub user: String,
    pub terminal: String,
    pub since: String,
    pub from: String,
}
/// Of the last hour.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Attempts {
    pub failed: u64,
    /// The log is too long to see the whole hour.
    pub at_least: bool,
    pub addresses: Vec<(String, u64)>,
    pub users: Vec<(String, u64)>,
    pub accepted: u64,
    pub entries: Vec<Entry>,
}
#[derive(Debug, Clone, Default, Serialize)]
pub struct Entry {
    pub method: String,
    pub address: String,
    pub user: String,
    pub at: String,
}
#[derive(Debug, Clone, Default, Serialize)]
pub struct Upkeep {
    pub reboot: Option<bool>,
    pub because: Vec<String>,
    pub failed_units: Option<Vec<String>>,
    pub updates: Option<u32>,
    pub security_updates: Option<u32>,
}
#[derive(Debug, Clone, Default, Serialize)]
pub struct Certificate {
    pub name: String,
    pub until: DateTime<Utc>,
    pub days: i64,
    /// What the server answers with, instead of a file.
    pub served: bool,
}

#[derive(Default, Clone)]
struct Known {
    id: String,
    name: String,
    image: String,
    project: String,
    state: String,
    health: String,
    status: String,
    started: Option<DateTime<Utc>>,
    created: Option<DateTime<Utc>>,
    exit_code: Option<i64>,
    restarts: Option<u64>,
}

/// The last restart counter and each growth of it.
type Counted = (u64, Vec<(DateTime<Utc>, u32)>);

#[derive(Default)]
pub struct Slow {
    pub facts: Facts,
    block: Option<String>,
    lines: Vec<String>,
    known: Option<Vec<Known>>,
    /// When docker last gave that list.
    known_at: Option<DateTime<Utc>>,
    docker: Option<Reason>,
    /// Starts in the last hour that docker remembers.
    starts: Option<HashMap<String, u32>>,
    /// When the restart counter of each container was seen growing, and by how much.
    counted: HashMap<String, Counted>,
}

const DISKS: [&str; 14] =
    ["ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "f2fs", "jfs", "vfat", "nfs", "nfs4", "cifs", "ntfs", "bcachefs"];

fn time(s: &str) -> Option<DateTime<Utc>> {
    // Docker says "0001-01-01T00:00:00Z" for never.
    DateTime::parse_from_rfc3339(s).ok().map(|t| t.to_utc()).filter(|t| t.timestamp() > 0)
}
/// The mount is the last field and can hold spaces.
fn row(line: &str) -> Option<(Vec<&str>, String)> {
    let f: Vec<&str> = line.split_ascii_whitespace().collect();
    (f.len() >= 7 && f[6].starts_with('/')).then(|| (f[..6].to_vec(), f[6..].join(" ")))
}

impl Slow {
    /// Whether a block ended, so there is something new to show.
    pub fn line(&mut self, line: &str, now: DateTime<Utc>) -> bool {
        if line == "@." {
            let Some(name) = self.block.take() else { return false };
            let lines = std::mem::take(&mut self.lines);
            self.apply(&name, &lines, now);
            return true;
        }
        if let Some(name) = line.strip_prefix('@') {
            (self.block, self.lines) = (Some(name.into()), vec![]);
        } else if self.block.is_some() && self.lines.len() < 5000 {
            self.lines.push(line.into());
        }
        false
    }

    fn apply(&mut self, block: &str, lines: &[String], now: DateTime<Utc>) {
        let why = lines.iter().find_map(|l| l.strip_prefix("! ")).map(Reason::read);
        let pairs = || lines.iter().filter_map(|l| l.split_once(' ')).map(|(k, v)| (k, v.trim()));
        let f = &mut self.facts;
        let (field, found) = match block {
            "host" => {
                let get = |key: &str| pairs().find(|(k, _)| *k == key).map(|(_, v)| v.to_string()).unwrap_or_default();
                f.host = Some(Host {
                    os: get("os"),
                    kernel: get("kernel"),
                    name: get("name"),
                    model: get("model"),
                    cores: get("cores").parse().unwrap_or(0),
                    zone: get("zone"),
                    virt: get("virt"),
                });
                ("host", true)
            }
            "containers" => {
                self.docker = why;
                return self.containers(lines, now);
            }
            "starts" => {
                self.starts = why.is_none().then(|| {
                    let count = |l: &String| {
                        let (n, id) = l.trim().split_once(' ')?;
                        Some((id.to_string(), n.parse().ok()?))
                    };
                    lines.iter().filter_map(count).collect()
                });
                return;
            }
            "disks" => {
                let old = f.mounts.take().unwrap_or_default();
                let mut all: Vec<Mount> = vec![];
                for (c, path) in lines.iter().filter_map(|l| row(l)) {
                    let real = DISKS.contains(&c[1]) || path == "/";
                    // The same disk can be mounted in several places.
                    if !real || all.iter().any(|m| m.device == c[0]) {
                        continue;
                    }
                    let (Ok(total), Ok(used)) = (c[2].parse::<f64>(), c[3].parse::<f64>()) else { continue };
                    let inodes = old.iter().find(|m| m.path == path).and_then(|m| m.inodes);
                    let percent = c[5].trim_end_matches('%').parse().ok();
                    let (total, used) = (total * 1024.0, used * 1024.0);
                    all.push(Mount { path, device: c[0].into(), kind: c[1].into(), total, used, percent, inodes });
                }
                f.mounts = (!all.is_empty()).then_some(all);
                ("mounts", f.mounts.is_some())
            }
            "inodes" => {
                for (c, path) in lines.iter().filter_map(|l| row(l)) {
                    if let Some(m) = f.mounts.iter_mut().flatten().find(|m| m.path == path) {
                        // btrfs and others have no fixed number of them.
                        m.inodes = c[5].trim_end_matches('%').parse().ok().filter(|_| c[2] != "0");
                    }
                }
                ("inodes", f.mounts.iter().flatten().any(|m| m.inodes.is_some()))
            }
            "services" => {
                let mut all: Vec<Service> = vec![];
                for l in lines {
                    match l.split_once('=') {
                        Some(("Id", v)) => {
                            all.push(Service { name: v.trim_end_matches(".service").into(), ..Default::default() })
                        }
                        Some((k, v)) => {
                            if let Some(s) = all.last_mut() {
                                match k {
                                    "LoadState" => s.installed = v != "not-found",
                                    "ActiveState" => s.state = v.into(),
                                    _ => {}
                                }
                            }
                        }
                        None => {}
                    }
                }
                // The unit of ufw is active even when the firewall is off.
                if let Some(on) = lines.iter().find_map(|l| l.strip_prefix("ufw ")) {
                    all.retain(|s| s.name != "ufw");
                    let state = if on.trim_matches('"') == "yes" { "active" } else { "inactive" };
                    all.push(Service { name: "ufw".into(), installed: true, state: state.into() });
                }
                // ssh and sshd are the same one in some systems.
                let mut seen = vec![];
                all.retain(|s| !seen.contains(&s.name) && (seen.push(s.name.clone()), true).1);
                f.services = (!all.is_empty()).then_some(all);
                ("services", f.services.is_some())
            }
            "sessions" => {
                f.sessions = why.is_none().then(|| lines.iter().filter_map(|l| session(l)).collect());
                ("sessions", why.is_none())
            }
            "attempts" => {
                f.attempts = why.is_none().then(|| attempts(lines));
                ("attempts", why.is_none())
            }
            "upkeep" => {
                let units = lines.iter().any(|l| l == "units");
                let of = |key: &str| pairs().filter(|(k, _)| *k == key).map(|(_, v)| v.to_string()).collect::<Vec<_>>();
                let number = |key: &str| of(key).first().and_then(|v| v.parse().ok());
                let updates = number("updates");
                f.upkeep = Some(Upkeep {
                    reboot: of("reboot").first().map(|v| v == "yes"),
                    because: of("because"),
                    failed_units: units.then(|| of("unit")),
                    updates,
                    // The system only mentions them when there are some.
                    security_updates: number("security").or(updates.map(|_| 0)),
                });
                ("upkeep", true)
            }
            "certificates" => {
                let read = |l: &String| {
                    let (kind, rest) = l.split_once(' ').filter(|(k, _)| ["file", "served"].contains(k))?;
                    let (name, until) = rest.rsplit_once("|notAfter=")?;
                    let until = until.trim().trim_end_matches(" GMT");
                    let until = NaiveDateTime::parse_from_str(until, "%b %e %H:%M:%S %Y").ok()?.and_utc();
                    let days = (until - now).num_seconds().div_euclid(86400);
                    Some(Certificate { name: name.into(), until, days, served: kind == "served" })
                };
                let all: Vec<_> = lines.iter().filter_map(read).collect();
                f.certificates = (!all.is_empty() || why.is_none()).then_some(all);
                ("certificates", f.certificates.is_some())
            }
            _ => return,
        };
        if found {
            f.missing.remove(field);
        } else {
            f.missing.insert(field.into(), why.unwrap_or_else(|| Reason::new("failed")));
        }
    }

    fn containers(&mut self, lines: &[String], now: DateTime<Utc>) {
        if self.docker.is_some() {
            // A busy server can take too long to answer once. The list does not disappear for that.
            if self.known_at.is_none_or(|at| now - at > Duration::minutes(1)) {
                self.known = None;
            }
            return;
        }
        let old = self.known.take().unwrap_or_default();
        let mut all = vec![];
        for l in lines.iter().filter_map(|l| l.strip_prefix("ps ")) {
            let c: Vec<&str> = l.splitn(5, '|').collect();
            let [id, state, status, image, name] = c[..] else { continue };
            let before = old.iter().find(|k| k.id == id).cloned().unwrap_or_default();
            let health =
                ["unhealthy", "healthy", "health: starting"].into_iter().find(|h| status.contains(&format!("({h})")));
            all.push(Known {
                id: id.into(),
                state: state.into(),
                status: status.into(),
                image: image.into(),
                // With links it has several names, and the one with a slash belongs to another container.
                name: name.split(',').find(|n| !n.contains('/')).unwrap_or(name).into(),
                health: health.unwrap_or_default().trim_start_matches("health: ").into(),
                ..before
            });
        }
        for l in lines.iter().filter_map(|l| l.strip_prefix("in ")) {
            let c: Vec<&str> = l.splitn(9, '|').collect();
            let Some(k) = all.iter_mut().find(|k| k.id == c[0]).filter(|_| c.len() == 9) else { continue };
            k.restarts = c[1].parse().ok();
            k.started = time(c[2]);
            k.created = time(c[3]);
            k.exit_code = c[4].parse().ok();
            k.project = c[8].into();
            if let Some(n) = k.restarts {
                let seen = self.counted.entry(k.id.clone()).or_insert((n, vec![]));
                // It goes back to zero when somebody starts the container by hand.
                if n > seen.0 {
                    seen.1.push((now, (n - seen.0) as u32));
                }
                seen.0 = n;
                seen.1.retain(|(at, _)| now - *at < Duration::hours(1));
            }
        }
        self.counted.retain(|id, _| all.iter().any(|k| k.id == *id));
        self.known = Some(all);
        self.known_at = Some(now);
    }

    /// Restarts in the last hour, and whether there can be more. Docker keeps few events, so what they say is
    /// completed with what is known for sure.
    fn restarts(&self, k: &Known, now: DateTime<Utc>) -> (Option<u32>, bool) {
        let hour = |t: DateTime<Utc>| now - t < Duration::hours(1);
        let Some(started) = k.started else { return (k.restarts.map(|_| 0), false) };
        if !hour(started) {
            return (Some(0), false);
        }
        let new = k.created.is_some_and(hour);
        let total = k.restarts.unwrap_or(0) as u32;
        let events = self.starts.as_ref().and_then(|s| s.get(&k.id)).map_or(0, |n| n - new as u32);
        let seen: u32 = self.counted.get(&k.id).map_or(0, |c| c.1.iter().map(|x| x.1).sum());
        if new {
            return (Some(events.max(total)), false);
        }
        // It started within the hour and is older than that, so there was one at least.
        (Some(events.max(seen).max(1)), true)
    }

    /// Joins what docker says with the measures of the kernel.
    pub fn name(&self, s: &mut Sample) {
        let measured = s.containers.take().unwrap_or_default();
        let Some(known) = &self.known else {
            if let Some(r) = &self.docker {
                s.missing.insert("docker".into(), r.clone());
            }
            // The kernel shows them even when docker does not answer.
            let none = measured.is_empty() && self.docker.is_some();
            s.running = (!none).then_some(measured.len());
            s.containers = (!none).then_some(measured);
            return;
        };
        if let Some(r) = &self.docker {
            s.missing.insert("docker".into(), r.clone());
        }
        let now = Utc::now();
        let mut measured: HashMap<String, Container> = measured.into_iter().map(|c| (c.id.clone(), c)).collect();
        let mut all: Vec<Container> = vec![];
        for k in known {
            let (restarts, at_least) = self.restarts(k, now);
            let up = matches!(k.state.as_str(), "running" | "paused" | "restarting");
            let mut c = measured.remove(&k.id).unwrap_or_else(|| {
                let mut c = Container { id: k.id.clone(), ..Default::default() };
                if up {
                    c.missing.insert("cpu".into(), Reason::new("no_group"));
                }
                c
            });
            c.name = k.name.clone();
            c.image = k.image.clone();
            c.project = k.project.clone();
            c.state = k.state.clone();
            c.health = k.health.clone();
            c.status = k.status.clone();
            c.started = k.started.map(|t| t.to_rfc3339()).unwrap_or_default();
            c.exit_code = k.exit_code.filter(|_| !up);
            (c.restarts, c.at_least) = (restarts, at_least);
            all.push(c);
        }
        // The ones left just started, or last less than a moment. They appear when docker gives their names:
        // without that, the list would grow and shrink at each sample.
        for p in s.processes.by_cpu.iter_mut().chain(&mut s.processes.by_memory) {
            if let Some(c) = p.container.as_ref().and_then(|id| all.iter().find(|c| c.id == *id)) {
                p.container = Some(c.name.clone());
            }
        }
        s.running = Some(all.iter().filter(|c| c.state == "running").count());
        s.containers = Some(all);
    }
}

/// "root  pts/0  2026-12-26 10:00 (203.0.113.7)", or "Dec 26 10:00" as the time.
fn session(l: &str) -> Option<Session> {
    let (rest, from) = match l.trim_end().strip_suffix(')').and_then(|r| r.rsplit_once('(')) {
        Some((r, f)) => (r, f),
        None => (l, ""),
    };
    let f: Vec<&str> = rest.split_ascii_whitespace().collect();
    (f.len() >= 3).then(|| Session {
        user: f[0].into(),
        terminal: f[1].into(),
        since: f[2..].join(" "),
        from: from.into(),
    })
}

fn attempts(lines: &[String]) -> Attempts {
    let mut a = Attempts::default();
    for (k, v) in lines.iter().filter_map(|l| l.split_once(' ')) {
        let count = || v.split_once(' ').and_then(|(n, x)| Some((x.to_string(), n.parse().ok()?)));
        match k {
            "failed" => {
                a.failed = v.split(' ').next().and_then(|n| n.parse().ok()).unwrap_or(0);
                a.at_least = v.ends_with("part");
            }
            "ip" => a.addresses.extend(count()),
            "user" => a.users.extend(count()),
            "accepted" => a.accepted = v.trim().parse().unwrap_or(0),
            "in" => {
                let (who, at) = v.split_once('|').unwrap_or((v, ""));
                if let [method, address, user] = who.splitn(3, ' ').collect::<Vec<_>>()[..] {
                    let (method, address) = (method.into(), address.into());
                    a.entries.push(Entry { method, address, user: user.into(), at: at.into() });
                }
            }
            _ => {}
        }
    }
    a
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn block(s: &mut Slow, name: &str, text: &str) {
        let now = Utc::now();
        assert!(!s.line(&format!("@{name}"), now));
        text.lines().for_each(|l| assert!(!s.line(l.trim_start(), now)));
        assert!(s.line("@.", now));
    }
    fn ago(min: i64) -> String {
        (Utc::now() - Duration::minutes(min)).to_rfc3339()
    }
    fn one(s: &Slow) -> Container {
        let mut x = Sample::default();
        s.name(&mut x);
        x.containers.unwrap().remove(0)
    }

    #[test]
    fn disks_without_repeats_or_pseudo_filesystems() {
        let mut s = Slow::default();
        let df = "Filesystem Type 1024-blocks Used Available Capacity Mounted on
            tmpfs tmpfs 100 1 99 1% /run
            /dev/sda1 ext4 1000 400 550 43% /
            /dev/sda1 ext4 1000 400 550 43% /var/snap/x
            overlay overlay 1000 400 550 43% /var/lib/docker/overlay2/x/merged
            /dev/sdb xfs 2000 0 2000 0% /mnt/my disk";
        block(&mut s, "disks", df);
        block(&mut s, "inodes", "/dev/sda1 ext4 100 7 93 7% /\n/dev/sdb xfs 0 0 0 - /mnt/my disk");
        let m = s.facts.mounts.clone().unwrap();
        assert_eq!(m.iter().map(|m| m.path.as_str()).collect::<Vec<_>>(), ["/", "/mnt/my disk"]);
        assert_eq!((m[0].total, m[0].percent, m[0].inodes, m[1].inodes), (1_024_000.0, Some(43.0), Some(7.0), None));
        // Reading the space again keeps the other half until it comes.
        block(&mut s, "disks", df);
        assert_eq!(s.facts.mounts.as_ref().unwrap()[0].inodes, Some(7.0));
        block(&mut s, "disks", "! failed");
        assert!(s.facts.mounts.is_none() && s.facts.missing["mounts"].code == "failed");
        block(&mut s, "disks", df);
        assert!(!s.facts.missing.contains_key("mounts"));
    }

    #[test]
    fn services_and_the_truth_about_ufw() {
        let mut s = Slow::default();
        block(&mut s, "services", "Id=nginx.service\nLoadState=loaded\nActiveState=failed\nSubState=failed\n\nId=docker.service\nLoadState=not-found\nActiveState=inactive\n\nId=ufw.service\nLoadState=loaded\nActiveState=active\n\nId=ssh.service\nLoadState=loaded\nActiveState=active\n\nId=ssh.service\nLoadState=loaded\nActiveState=active\n\nufw no");
        let got: Vec<_> = s.facts.services.unwrap().into_iter().map(|x| (x.name, x.installed, x.state)).collect();
        let want = [
            ("nginx", true, "failed"),
            ("docker", false, "inactive"),
            ("ssh", true, "active"),
            ("ufw", true, "inactive"),
        ];
        assert_eq!(got, want.map(|(a, b, c)| (a.to_string(), b, c.to_string())));
    }

    #[test]
    fn restarts_of_the_last_hour() {
        let mut s = Slow::default();
        let seen = |s: &mut Slow, count: u32, started: i64, created: i64| {
            block(s, "containers", &format!("ps {A}|running|Up 5 minutes (unhealthy)|nginx:1|web,other/web\nin {A}|{count}|{}|{}|0|false|always|0|shop", ago(started), ago(created)));
            let c = one(s);
            (c.restarts.unwrap(), c.at_least)
        };
        assert_eq!(seen(&mut s, 7, 300, 9000), (0, false), "it has been up for longer than an hour");
        assert_eq!(seen(&mut s, 7, 5, 9000), (1, true));
        assert_eq!(seen(&mut s, 9, 5, 9000), (2, true), "two more while watching");
        block(&mut s, "starts", &format!("      4 {A}"));
        assert_eq!(seen(&mut s, 9, 5, 9000), (4, true));
        assert_eq!(seen(&mut s, 3, 5, 30), (3, false), "a new one starts once by itself");
        let c = one(&s);
        assert_eq!((c.name.as_str(), c.health.as_str(), c.project.as_str()), ("web", "unhealthy", "shop"));
        assert_eq!(c.missing["cpu"].code, "no_group");
        // Without the details, what was known stays.
        block(&mut s, "containers", &format!("ps {A}|exited|Exited (1) 2 seconds ago|nginx:1|web"));
        assert_eq!((one(&s).project.as_str(), one(&s).state.as_str()), ("shop", "exited"));
    }

    #[test]
    fn the_list_of_containers_is_steady() {
        let mut s = Slow::default();
        let long = |c: char| c.to_string().repeat(64);
        let measured = |ids: &[char]| Sample {
            containers: Some(ids.iter().map(|c| Container { id: long(*c), ..Default::default() }).collect()),
            ..Default::default()
        };
        let names = |x: Sample| x.containers.unwrap().into_iter().map(|c| c.name).collect::<Vec<_>>();
        let ps = format!("ps {}|running|Up 5 minutes|x|web\nps {}|exited|Exited (0)|x|job", long('a'), long('b'));
        block(&mut s, "containers", &ps);
        let mut x = measured(&['c', 'a', 'd']);
        s.name(&mut x);
        assert_eq!(names(x), ["web", "job"], "without a name yet, they wait");
        // Docker fails once: the list stays, and it says so.
        block(&mut s, "containers", "! timeout");
        let mut x = measured(&['a']);
        s.name(&mut x);
        assert_eq!(x.missing["docker"].code, "timeout");
        assert_eq!(names(x), ["web", "job"]);
        // If it goes on, what was known is too old.
        s.known_at = Some(Utc::now() - Duration::minutes(2));
        block(&mut s, "containers", "! timeout");
        let mut x = measured(&['a']);
        s.name(&mut x);
        assert_eq!(names(x), [""]);
    }

    #[test]
    fn without_docker_the_kernel_still_counts() {
        let mut s = Slow::default();
        block(&mut s, "containers", "! failed permission denied while trying to connect");
        let mut x =
            Sample { containers: Some(vec![Container { id: A.into(), ..Default::default() }]), ..Default::default() };
        s.name(&mut x);
        assert_eq!((x.running, x.containers.unwrap().len()), (Some(1), 1));
        assert_eq!(x.missing["docker"].detail, "permission denied while trying to connect");
        let mut x = Sample { containers: Some(vec![]), ..Default::default() };
        s.name(&mut x);
        assert!(x.running.is_none() && x.containers.is_none());
    }

    #[test]
    fn security_and_upkeep() {
        let mut s = Slow::default();
        block(&mut s, "attempts", "failed 12 part\nip 9 203.0.113.7\nip 3 2001:db8::1\nuser 12 root\naccepted 1\nin publickey 198.51.100.2 ana|Dec 26 10:00:00");
        let a = s.facts.attempts.clone().unwrap();
        assert_eq!((a.failed, a.at_least, a.addresses.len(), a.accepted), (12, true, 2, 1));
        assert_eq!((a.entries[0].user.as_str(), a.entries[0].at.as_str()), ("ana", "Dec 26 10:00:00"));
        block(&mut s, "attempts", "! forbidden");
        assert!(s.facts.attempts.is_none() && s.facts.missing["attempts"].code == "forbidden");
        block(
            &mut s,
            "sessions",
            "root     pts/0        2026-12-26 10:00 (203.0.113.7)\nmaria    tty1         Dec 26 18:02",
        );
        let l = s.facts.sessions.clone().unwrap();
        assert_eq!(
            (l[0].from.as_str(), l[0].since.as_str(), l[1].from.as_str()),
            ("203.0.113.7", "2026-12-26 10:00", "")
        );
        block(&mut s, "upkeep", "reboot yes\nbecause linux-image\nunits\nunit a.service\nupdates 14");
        let u = s.facts.upkeep.clone().unwrap();
        assert_eq!(
            (u.reboot, u.failed_units.unwrap().len(), u.updates, u.security_updates),
            (Some(true), 1, Some(14), Some(0))
        );
        block(&mut s, "upkeep", "");
        assert!(s.facts.upkeep.clone().unwrap().failed_units.is_none());
    }

    #[test]
    fn certificates_count_whole_days() {
        let mut s = Slow::default();
        let until = |d: i64| (Utc::now() + Duration::hours(d * 24 + 1)).format("%b %e %H:%M:%S %Y GMT").to_string();
        block(
            &mut s,
            "certificates",
            &format!("file a.dev|notAfter={}\nfile broken|\nserved b.dev|notAfter={}", until(30), until(-2)),
        );
        let c = s.facts.certificates.clone().unwrap();
        assert_eq!(
            c.iter().map(|c| (c.name.as_str(), c.days, c.served)).collect::<Vec<_>>(),
            [("a.dev", 30, false), ("b.dev", -2, true)]
        );
        block(&mut s, "certificates", "! forbidden");
        assert!(s.facts.certificates.is_none());
        block(&mut s, "certificates", "");
        assert_eq!(s.facts.certificates.unwrap().len(), 0);
    }
}
