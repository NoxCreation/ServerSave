//! Turns the counters that `fast.sh` prints into rates, one sample for each reading after the first.
use super::{Missing, Reason};
use serde::Serialize;
use std::{collections::HashMap, str::FromStr};

type N = Option<f64>;

/// Percentages go from 0 to 100 except those of processes and containers, where 100 is one whole core.
/// Everything that is "per second" is an average since the previous sample.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Sample {
    /// Milliseconds since 1970, by the clock of this computer.
    pub at: i64,
    /// How long the reading took on the server, in steps of 10 ms.
    pub took_ms: f64,
    /// Seconds since the previous one.
    pub since: f64,
    pub uptime: f64,
    pub cpu: Cpu,
    pub memory: Memory,
    pub disk: Disk,
    pub net: Net,
    /// Null without docker, which is not the same as none.
    pub containers: Option<Vec<Container>>,
    pub running: Option<usize>,
    pub processes: Processes,
    pub nginx: Option<Nginx>,
    pub files_open: N,
    pub files_max: N,
    /// Connections that the firewall follows, and how many fit.
    pub tracked: N,
    pub tracked_max: N,
    /// Processor that this reading takes, 100 is one whole core.
    pub own: N,
    pub missing: Missing,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Cpu {
    pub total: N,
    pub user: N,
    pub system: N,
    pub iowait: N,
    pub steal: N,
    pub cores: Vec<N>,
    pub load: Option<[f64; 3]>,
    /// Share of the last 10 seconds in which something waited for a processor.
    pub pressure: N,
    pub switches: N,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Memory {
    pub total: N,
    pub used: N,
    pub available: N,
    pub cache: N,
    pub dirty: N,
    pub swap_total: N,
    pub swap_used: N,
    /// Bytes per second.
    pub swap_in: N,
    pub swap_out: N,
    pub pressure: N,
    /// Processes that the kernel ended for lack of memory since it started.
    pub killed: N,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Disk {
    pub reads: N,
    pub writes: N,
    pub read_bytes: N,
    pub write_bytes: N,
    /// The slowest device.
    pub wait_ms: N,
    pub busy: N,
    pub pressure: N,
    pub devices: Vec<Device>,
}
#[derive(Debug, Clone, Default, Serialize)]
pub struct Device {
    pub name: String,
    pub reads: N,
    pub writes: N,
    pub read_bytes: N,
    pub write_bytes: N,
    /// Average wait of each operation. Null when there were none.
    pub wait_ms: N,
    pub busy: N,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Net {
    /// Through the interface that reaches the internet.
    pub rx: N,
    pub tx: N,
    pub ports: Vec<Port>,
    pub established: N,
    pub closing: N,
    /// Connections that arrive per second, and segments sent again.
    pub accepted: N,
    pub repeated: N,
}
#[derive(Debug, Clone, Default, Serialize)]
pub struct Port {
    pub name: String,
    pub main: bool,
    pub rx: N,
    pub tx: N,
    pub rx_packets: N,
    pub tx_packets: N,
    /// Failed or dropped packets per second, both ways.
    pub lost: N,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Container {
    pub id: String,
    pub name: String,
    pub image: String,
    pub project: String,
    pub cpu: N,
    /// How many cores it may use.
    pub cpu_limit: N,
    pub memory: N,
    /// The limit it has, or all the memory of the server.
    pub memory_limit: N,
    pub limited: bool,
    pub rx: N,
    pub tx: N,
    pub read: N,
    pub write: N,
    pub pids: N,
    pub killed: N,
    /// As docker says them: "running", "exited"; "healthy", "unhealthy", "starting" or nothing.
    pub state: String,
    pub health: String,
    pub status: String,
    pub started: String,
    pub exit_code: Option<i64>,
    /// Restarts in the last hour. `at_least` when docker no longer remembers the whole hour.
    pub restarts: Option<u32>,
    pub at_least: bool,
    pub missing: Missing,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Processes {
    pub total: N,
    pub threads: N,
    pub running: N,
    /// Waiting for a disk, and finished but not collected.
    pub blocked: N,
    pub zombie: N,
    pub by_cpu: Vec<Process>,
    pub by_memory: Vec<Process>,
}
#[derive(Debug, Clone, Default, Serialize)]
pub struct Process {
    pub pid: u32,
    pub name: String,
    pub cpu: N,
    pub memory: f64,
    /// Identifier first, and the name once docker says it.
    pub container: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Nginx {
    /// Per second.
    pub requests: f64,
    /// Per second by class: 2xx, 3xx, 4xx, 5xx and the rest.
    pub classes: [f64; 5],
    /// "host", or "container" when only a container keeps a log.
    pub source: String,
    /// New lines of the logs of errors, the last five. Plain text.
    pub errors: Vec<Tail>,
    pub error_rate: f64,
}
#[derive(Debug, Clone, Default, Serialize)]
pub struct Tail {
    pub text: String,
    /// It was already there when the reading started.
    pub old: bool,
}

#[derive(Default, Clone, Copy, PartialEq)]
struct Proc {
    start: u64,
    ticks: u64,
    pages: u64,
}

#[derive(Default)]
struct Raw {
    begin: f64,
    end: f64,
    /// By name of the line: "cpu", "cpu0"…
    cpu: Vec<(String, Vec<u64>)>,
    switches: Option<u64>,
    memory: HashMap<String, f64>,
    vm: HashMap<String, u64>,
    load: Option<[f64; 3]>,
    ports: Vec<(String, Vec<u64>)>,
    tcp: HashMap<String, u64>,
    closing: N,
    disks: Vec<(String, Vec<u64>)>,
    pressure: HashMap<&'static str, f64>,
    files: [N; 2],
    tracked: [N; 2],
    procs: Vec<f64>,
    containers: HashMap<String, Group>,
    order: Vec<String>,
    hits: Option<([u64; 6], String)>,
    errors: Vec<Tail>,
    error_count: u64,
    own: Option<u64>,
    missing: Missing,
}

#[derive(Default, Clone)]
struct Group {
    cpu: Option<u64>,
    memory: N,
    idle: N,
    read: Option<u64>,
    write: Option<u64>,
    pids: N,
    rx: Option<u64>,
    tx: Option<u64>,
    shared: bool,
}
#[derive(Default, Clone)]
struct Limits {
    memory: N,
    killed: N,
    cores: N,
}

pub struct Fast {
    hz: f64,
    page: f64,
    tcp_names: Vec<String>,
    main: Option<String>,
    procs: HashMap<u32, (Proc, String)>,
    /// Ticks of each process in the previous reading, by when it started.
    before: HashMap<u32, (u64, u64)>,
    owner: HashMap<u32, String>,
    limits: HashMap<String, Limits>,
    now: Raw,
    last: Option<Raw>,
    /// Clock of this computer when the server started, in milliseconds.
    zero: Option<f64>,
}

impl Default for Fast {
    fn default() -> Self {
        Self {
            hz: 100.0,
            page: 4096.0,
            tcp_names: vec![],
            main: None,
            procs: HashMap::new(),
            before: HashMap::new(),
            owner: HashMap::new(),
            limits: HashMap::new(),
            now: Raw::default(),
            last: None,
            zero: None,
        }
    }
}

fn numbers<T: FromStr>(s: &str) -> Vec<T> {
    s.split_ascii_whitespace().filter_map(|x| x.parse().ok()).collect()
}
fn maybe<T: FromStr>(s: Option<&&str>) -> Option<T> {
    s.and_then(|x| x.parse().ok())
}
/// Growth of a counter. One that goes back started again, so there is nothing to compare with.
fn grown(was: Option<u64>, is: Option<u64>) -> Option<f64> {
    Some(is?.checked_sub(was?)? as f64)
}
fn part(n: f64, of: f64) -> N {
    (of > 0.0).then(|| (n / of * 100.0).clamp(0.0, 100.0))
}
fn sum(all: impl Iterator<Item = N>) -> N {
    all.flatten().fold(None, |a, x| Some(a.unwrap_or(0.0) + x))
}
fn most(all: impl Iterator<Item = N>) -> N {
    all.flatten().fold(None, |a: N, x| Some(a.map_or(x, |a| a.max(x))))
}

/// The devices that are not a part of another one: "sda" but not "sda1".
fn whole<'a>(names: &[&'a str]) -> Vec<&'a str> {
    let inside = |n: &str| {
        names.iter().any(|d| {
            n.strip_prefix(d).is_some_and(|rest| {
                let digits = rest.strip_prefix('p').unwrap_or(rest);
                let split = rest.len() != digits.len();
                !digits.is_empty()
                    && digits.bytes().all(|b| b.is_ascii_digit())
                    && split == d.ends_with(|c: char| c.is_ascii_digit())
            })
        })
    };
    names.iter().copied().filter(|n| !inside(n)).collect()
}
/// Made of other devices, whose traffic is already counted.
fn stacked(name: &str) -> bool {
    name.starts_with("dm-") || name.starts_with("md")
}
fn virtual_port(name: &str) -> bool {
    ["docker", "br-", "virbr", "tun", "tap", "wg", "tailscale", "cni", "flannel", "dummy", "ifb"]
        .iter()
        .any(|p| name.starts_with(p))
}

impl Fast {
    /// One line of the script. The one that closes a reading gives its sample, except in the first.
    pub fn line(&mut self, line: &str, clock: i64) -> Option<Sample> {
        let (tag, rest) = line.split_once(' ').unwrap_or((line, ""));
        let f: Vec<&str> = rest.split_ascii_whitespace().collect();
        let now = &mut self.now;
        match tag {
            "H" => {
                self.hz = maybe(f.first()).filter(|n| *n > 0.0).unwrap_or(100.0);
                self.page = maybe(f.get(1)).filter(|n| *n > 0.0).unwrap_or(4096.0);
            }
            "T" => *now = Raw { begin: maybe(f.first()).unwrap_or(0.0), ..Default::default() },
            "stat" => match f.first() {
                Some(&"ctxt") => now.switches = maybe(f.get(1)),
                Some(n) if n.starts_with("cpu") => now.cpu.push((n.to_string(), numbers(rest))),
                _ => {}
            },
            "mem" => {
                if let (Some(k), Some(v)) = (f.first(), maybe::<f64>(f.get(1))) {
                    now.memory.insert(k.trim_end_matches(':').into(), v * 1024.0);
                }
            }
            "vm" => {
                if let (Some(k), Some(v)) = (f.first(), maybe(f.get(1))) {
                    now.vm.insert(k.to_string(), v);
                }
            }
            "load" => now.load = numbers(rest).get(..3).and_then(|l| l.try_into().ok()),
            "dev" => {
                if let Some((name, v)) = rest.split_once(':') {
                    let name = name.trim();
                    if name != "lo" && !name.starts_with("veth") {
                        now.ports.push((name.into(), numbers(v)));
                    }
                }
            }
            "snmp" => {
                let v = f.get(1..).unwrap_or_default();
                if v.iter().any(|x| x.starts_with(|c: char| c.is_ascii_alphabetic())) {
                    self.tcp_names = v.iter().map(|x| x.to_string()).collect();
                } else {
                    let pairs = self.tcp_names.iter().cloned().zip(v);
                    now.tcp = pairs.filter_map(|(k, x)| Some((k, x.parse().ok()?))).collect();
                }
            }
            "sock" => now.closing = maybe(f.iter().position(|x| *x == "tw").and_then(|i| f.get(i + 1))),
            "disk" => {
                if let Some(name) = f.get(2) {
                    let v: Vec<u64> = numbers(&f[3..].join(" "));
                    if v.len() >= 11 {
                        now.disks.push((name.to_string(), v));
                    }
                }
            }
            "cpu" | "memory" | "io" => {
                let key = ["cpu", "memory", "io"].into_iter().find(|k| *k == tag).unwrap();
                if let Some(v) = f.iter().find_map(|x| x.strip_prefix("avg10=")?.parse().ok()) {
                    now.pressure.insert(key, v);
                }
            }
            "file" => now.files = [maybe(f.first()), maybe(f.get(2))],
            "track" => now.tracked = [maybe(f.first()), maybe(f.get(1))],
            "route" => {
                if f.get(1) == Some(&"00000000") && f.get(7) == Some(&"00000000") {
                    self.main = f.first().map(|s| s.to_string());
                }
            }
            "P" => {
                let mut it = rest.splitn(5, ' ');
                let mut n = || it.next().and_then(|x| x.parse::<u64>().ok());
                if let (Some(pid), Some(start), Some(ticks), Some(pages)) = (n(), n(), n(), n()) {
                    let name = it.next().unwrap_or("").to_string();
                    self.procs.insert(pid as u32, (Proc { start, ticks, pages }, name));
                }
            }
            "X" => {
                if let Some(pid) = maybe(f.first()) {
                    self.procs.remove(&pid);
                    self.before.remove(&pid);
                }
            }
            "procs" => now.procs = numbers(rest),
            "K" => {
                if let Some((id, pids)) = f.split_first() {
                    self.owner.retain(|_, c| c != id);
                    self.owner.extend(pids.iter().filter_map(|p| Some((p.parse().ok()?, id.to_string()))));
                }
            }
            "C" if f.len() >= 9 => {
                let g = Group {
                    cpu: maybe(f.get(1)),
                    memory: maybe(f.get(2)),
                    idle: maybe(f.get(3)),
                    read: maybe(f.get(4)),
                    write: maybe(f.get(5)),
                    pids: maybe(f.get(6)),
                    rx: maybe(f.get(7)),
                    tx: maybe(f.get(8)),
                    shared: f[7] == "host",
                };
                now.order.push(f[0].into());
                now.containers.insert(f[0].into(), g);
            }
            "M" if f.len() >= 4 => {
                // Version 1 writes "no limit" as a number close to 2^63.
                let memory = maybe::<f64>(f.get(1)).filter(|n| *n < 1e18);
                let cores = maybe::<f64>(f.get(3)).zip(maybe::<f64>(f.get(4))).map(|(q, p)| q / p);
                self.limits.insert(f[0].into(), Limits { memory, killed: maybe(f.get(2)), cores });
            }
            "A" => {
                let n: Vec<u64> = numbers(rest);
                if let Ok(n) = <[u64; 6]>::try_from(n) {
                    now.hits = Some((n, f[f.len() - 1].into()));
                }
            }
            "N" => now.error_count = maybe(f.first()).unwrap_or(0),
            "E" | "e" => now.errors.push(Tail { text: rest.into(), old: tag == "e" }),
            "S" => now.own = maybe(f.first()),
            "!" => {
                let (field, why) = rest.split_once(' ').unwrap_or((rest, "no_file"));
                now.missing.insert(field.into(), Reason::read(why));
            }
            "Z" => {
                now.end = maybe(f.first()).unwrap_or(now.begin);
                let now = std::mem::take(&mut self.now);
                let at = self.stamp(now.begin, clock);
                let sample = self.last.take().filter(|p| now.begin > p.begin).map(|p| self.compare(&p, &now, at));
                self.before = self.procs.iter().map(|(p, (x, _))| (*p, (x.start, x.ticks))).collect();
                self.last = Some(now);
                return sample;
            }
            _ => {}
        }
        None
    }

    /// Samples can arrive together after a slow moment, so their time comes from the clock of the server,
    /// adjusted to the one of this computer by the quickest arrival.
    fn stamp(&mut self, uptime: f64, clock: i64) -> i64 {
        let zero = clock as f64 - uptime * 1000.0;
        // It gives way slowly, because both clocks drift apart in a day.
        let zero = self.zero.map_or(zero, |z| zero.min(z + 1.0));
        self.zero = Some(zero);
        (zero + uptime * 1000.0) as i64
    }

    fn compare(&mut self, was: &Raw, now: &Raw, at: i64) -> Sample {
        let dt = now.begin - was.begin;
        let per = |n: N| n.map(|n| n / dt);
        let mut missing = now.missing.clone();
        let nothing = |field: &str, code: &str, missing: &mut Missing| {
            missing.entry(field.into()).or_insert_with(|| Reason::new(code));
        };

        // Processor
        let usage = |name: &str| -> Option<[f64; 5]> {
            let find = |r: &Raw| r.cpu.iter().find(|c| c.0 == name).map(|c| c.1.clone());
            let (a, b) = (find(was)?, find(now)?);
            if a.len() < 4 || b.len() < 4 {
                return None;
            }
            // Idle time and waits can go back a little by design; the others only when the counter restarts.
            let d = |i: usize| -> N {
                let (x, y) = (a.get(i).copied().unwrap_or(0), b.get(i).copied().unwrap_or(0));
                if i == 3 || i == 4 {
                    Some(y.saturating_sub(x) as f64)
                } else {
                    grown(Some(x), Some(y))
                }
            };
            let v: Vec<f64> = (0..8).map(d).collect::<Option<_>>()?;
            let all: f64 = v.iter().sum();
            Some([
                part(all - v[3] - v[4], all)?,
                part(v[0] + v[1], all)?,
                part(v[2] + v[5] + v[6], all)?,
                part(v[4], all)?,
                part(v[7], all)?,
            ])
        };
        let mut cpu = Cpu { load: now.load, pressure: now.pressure.get("cpu").copied(), ..Default::default() };
        match usage("cpu") {
            Some([total, user, system, iowait, steal]) => {
                (cpu.total, cpu.user, cpu.system) = (Some(total), Some(user), Some(system));
                (cpu.iowait, cpu.steal) = (Some(iowait), Some(steal));
            }
            None => nothing("stat", "reset", &mut missing),
        }
        cpu.cores = now.cpu.iter().filter(|c| c.0 != "cpu").map(|c| usage(&c.0).map(|u| u[0])).collect();
        cpu.switches = per(grown(was.switches, now.switches));

        // Memory
        let m = |k: &str| now.memory.get(k).copied();
        let page = self.page;
        let swap = |k: &str| per(grown(was.vm.get(k).copied(), now.vm.get(k).copied())).map(|n| n * page);
        let cache = m("Cached").map(|c| c + m("Buffers").unwrap_or(0.0) + m("SReclaimable").unwrap_or(0.0));
        let shared = m("Shmem").unwrap_or(0.0);
        // Kernels before 3.14 do not say how much is available.
        let available = m("MemAvailable").or_else(|| Some(m("MemFree")? + cache? - shared));
        let memory = Memory {
            total: m("MemTotal"),
            used: m("MemTotal").zip(available).map(|(t, a)| t - a),
            available,
            cache: cache.map(|c| (c - shared).max(0.0)),
            dirty: m("Dirty"),
            swap_total: m("SwapTotal"),
            swap_used: m("SwapTotal").zip(m("SwapFree")).map(|(t, f)| t - f),
            swap_in: swap("pswpin"),
            swap_out: swap("pswpout"),
            pressure: now.pressure.get("memory").copied(),
            killed: now.vm.get("oom_kill").map(|n| *n as f64),
        };

        // Disks
        // One that was never used, as the spare ones of the system, says nothing.
        let used = now.disks.iter().filter(|d| d.1.iter().any(|n| *n > 0));
        let names: Vec<&str> = used.map(|d| d.0.as_str()).collect();
        let devices: Vec<Device> = whole(&names)
            .into_iter()
            .map(|name| {
                let find = |r: &Raw, i: usize| r.disks.iter().find(|d| d.0 == name).map(|d| d.1[i]);
                let d = |i: usize| grown(find(was, i), find(now, i));
                let (reads, writes) = (d(0), d(4));
                let count = reads.zip(writes).map(|(r, w)| r + w).filter(|n| *n > 0.0);
                Device {
                    name: name.into(),
                    reads: per(reads),
                    writes: per(writes),
                    read_bytes: per(d(2)).map(|n| n * 512.0),
                    write_bytes: per(d(6)).map(|n| n * 512.0),
                    wait_ms: count.and_then(|n| Some((d(3)? + d(7)?) / n)),
                    busy: d(9).and_then(|ms| part(ms, dt * 1000.0)),
                }
            })
            .collect();
        let basic: Vec<&Device> = match devices.iter().filter(|d| !stacked(&d.name)).collect::<Vec<_>>() {
            v if v.is_empty() => devices.iter().collect(),
            v => v,
        };
        if devices.is_empty() {
            nothing("disk", "no_file", &mut missing);
        }
        let disk = Disk {
            reads: sum(basic.iter().map(|d| d.reads)),
            writes: sum(basic.iter().map(|d| d.writes)),
            read_bytes: sum(basic.iter().map(|d| d.read_bytes)),
            write_bytes: sum(basic.iter().map(|d| d.write_bytes)),
            wait_ms: most(basic.iter().map(|d| d.wait_ms)),
            busy: most(basic.iter().map(|d| d.busy)),
            pressure: now.pressure.get("io").copied(),
            devices: devices.clone(),
        };

        // Network
        let known = self.main.as_ref().filter(|m| now.ports.iter().any(|p| p.0 == **m));
        let ports: Vec<Port> = now
            .ports
            .iter()
            .map(|(name, v)| {
                let old = was.ports.iter().find(|p| p.0 == *name).map(|p| &p.1);
                let d = |i: usize| grown(old.and_then(|o| o.get(i).copied()), v.get(i).copied());
                Port {
                    name: name.clone(),
                    main: known.map_or(!virtual_port(name), |m| m == name),
                    rx: per(d(0)),
                    tx: per(d(8)),
                    rx_packets: per(d(1)),
                    tx_packets: per(d(9)),
                    lost: per(sum([2, 3, 10, 11].into_iter().map(d))),
                }
            })
            .collect();
        let tcp = |k: &str| per(grown(was.tcp.get(k).copied(), now.tcp.get(k).copied()));
        let net = Net {
            rx: sum(ports.iter().filter(|p| p.main).map(|p| p.rx)),
            tx: sum(ports.iter().filter(|p| p.main).map(|p| p.tx)),
            established: now.tcp.get("CurrEstab").map(|n| *n as f64),
            closing: now.closing,
            accepted: tcp("PassiveOpens"),
            repeated: tcp("RetransSegs"),
            ports,
        };
        if net.rx.is_none() && !now.ports.is_empty() {
            nothing("dev", "reset", &mut missing);
        }

        // Containers
        self.limits.retain(|id, _| now.containers.contains_key(id));
        let containers = now
            .order
            .iter()
            .map(|id| {
                let g = &now.containers[id];
                let old = was.containers.get(id).cloned().unwrap_or_default();
                let limits = self.limits.get(id).cloned().unwrap_or_default();
                let mut missing = Missing::new();
                if g.shared {
                    nothing("net", "host_network", &mut missing);
                }
                if g.read.is_none() {
                    nothing("disk", "no_file", &mut missing);
                }
                let limit = limits.memory.filter(|l| memory.total.is_none_or(|t| *l < t));
                Container {
                    id: id.clone(),
                    name: id[..id.len().min(12)].into(),
                    // Microseconds of processor.
                    cpu: per(grown(old.cpu, g.cpu)).map(|n| n / 10_000.0),
                    cpu_limit: limits.cores,
                    memory: g.memory.map(|m| (m - g.idle.unwrap_or(0.0)).max(0.0)),
                    memory_limit: limit.or(memory.total),
                    limited: limit.is_some(),
                    rx: per(grown(old.rx, g.rx)),
                    tx: per(grown(old.tx, g.tx)),
                    read: per(grown(old.read, g.read)),
                    write: per(grown(old.write, g.write)),
                    pids: g.pids,
                    killed: limits.killed,
                    state: "running".into(),
                    missing,
                    ..Default::default()
                }
            })
            .collect::<Vec<_>>();

        // Processes
        let mut list: Vec<Process> = self
            .procs
            .iter()
            .map(|(pid, (p, name))| {
                let old = match self.before.get(pid) {
                    Some((start, ticks)) if *start == p.start => Some(*ticks),
                    // Born since the previous reading.
                    _ => Some(0),
                };
                Process {
                    pid: *pid,
                    name: name.clone(),
                    cpu: per(grown(old, Some(p.ticks))).map(|t| t / self.hz * 100.0),
                    memory: p.pages as f64 * page,
                    container: self.owner.get(pid).cloned(),
                }
            })
            .collect();
        list.sort_by(|a, b| b.memory.total_cmp(&a.memory).then(a.pid.cmp(&b.pid)));
        let by_memory = list.iter().take(10).cloned().collect();
        list.sort_by(|a, b| b.cpu.unwrap_or(0.0).total_cmp(&a.cpu.unwrap_or(0.0)));
        list.truncate(10);
        let count = |i: usize| now.procs.get(i).copied();
        let processes = Processes {
            total: count(0),
            threads: count(1),
            running: count(2),
            blocked: count(3),
            zombie: count(4),
            by_cpu: list,
            by_memory,
        };

        let nginx = now.hits.as_ref().map(|(n, source)| Nginx {
            requests: n.iter().sum::<u64>() as f64 / dt,
            classes: [n[0], n[1], n[2], n[3], n[4] + n[5]].map(|n| n as f64 / dt),
            source: source.clone(),
            errors: now.errors.clone(),
            error_rate: now.error_count as f64 / dt,
        });
        let nginx = nginx.filter(|_| !missing.contains_key("nginx"));
        Sample {
            at,
            took_ms: ((now.end - now.begin) * 1000.0).round(),
            since: dt,
            uptime: now.end,
            cpu,
            memory,
            disk,
            net,
            running: Some(containers.len()),
            containers: Some(containers),
            processes,
            nginx,
            files_open: now.files[0],
            files_max: now.files[1],
            tracked: now.tracked[0],
            tracked_max: now.tracked[1],
            own: per(grown(was.own, now.own)).map(|t| t / self.hz * 100.0),
            missing,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn feed(f: &mut Fast, text: &str, clock: i64) -> Option<Sample> {
        text.lines().map(|l| f.line(l.trim_start(), clock)).fold(None, |a, s| s.or(a))
    }
    fn near(got: N, want: f64) {
        let got = got.unwrap_or_else(|| panic!("nothing instead of {want}"));
        assert!((got - want).abs() < 0.01, "{got} instead of {want}");
    }
    /// A reading at `at` seconds where every counter is `n` steps ahead.
    fn tick(at: f64, n: u64) -> String {
        format!(
            "T {at}
            stat cpu  {} 0 {} {} {} 0 0 {} 0 0
            stat cpu0 {} 0 0 {} 0 0 0 0 0 0
            stat ctxt {}
            mem MemTotal: 1000 kB
            mem MemAvailable: 600 kB
            mem Cached: 300 kB
            mem Buffers: 50 kB
            mem Shmem: 100 kB
            mem SwapTotal: 200 kB
            mem SwapFree: 150 kB
            vm pswpin {}
            vm pswpout 0
            load 0.50 0.40 0.30 1/300 999
            dev   eth0: {} {} 0 0 0 0 0 0 {} 5 0 0 0 0 0 0
            dev docker0: 7 1 0 0 0 0 0 0 7 1 0 0 0 0 0 0
            dev vethab: 9 1 0 0 0 0 0 0 9 1 0 0 0 0 0 0
            snmp Tcp: RtoAlgorithm MaxConn PassiveOpens CurrEstab RetransSegs
            snmp Tcp: 1 -1 {} 42 0
            disk    8   0 sda {} 0 {} {} 0 0 0 0 0 {} 0
            disk    8   1 sda1 {} 0 5 5 0 0 0 0 0 5 0
            route eth0 00000000 0101A8C0 0003 0 0 0 00000000 0 0 0
            route docker0 000011AC 00000000 0001 0 0 0 0000FFFF 0 0 0
            procs 2 9 1 0 0
            C {ID} {} 5000 1000 {} 0 3 {} 0
            A {} 0 1 0 0 0 host
            Z {}",
            100 + 40 * n,
            100 + 10 * n,
            100 + 30 * n,
            100 + 15 * n,
            100 + 5 * n,
            10 * n,
            90 * n,
            500 * n,
            2 * n,
            1000 * n,
            4 * n,
            2000 * n,
            3 * n,
            10 * n,
            100 * n,
            50 * n,
            500 * n,
            10 * n,
            500_000 * n,
            4096 * n,
            300 * n,
            if n == 0 { 0 } else { 9 },
            at + 0.02,
        )
    }

    #[test]
    fn rates_come_from_two_readings() {
        let mut f = Fast::default();
        assert!(feed(
            &mut f,
            &format!("H 100 4096\nM {ID} 9223372036854771712 0 200000 100000\n{}", tick(50.0, 0)),
            1_000_000
        )
        .is_none());
        let s = feed(&mut f, &tick(51.0, 1), 1_001_050).unwrap();
        near(s.cpu.total, 55.0);
        near(s.cpu.user, 40.0);
        near(s.cpu.iowait, 15.0);
        near(s.cpu.steal, 5.0);
        near(s.cpu.cores[0], 10.0);
        near(s.cpu.switches, 500.0);
        assert_eq!(s.cpu.load, Some([0.5, 0.4, 0.3]));
        near(s.memory.used, 400.0 * 1024.0);
        near(s.memory.cache, 250.0 * 1024.0);
        near(s.memory.swap_used, 50.0 * 1024.0);
        near(s.memory.swap_in, 2.0 * 4096.0);
        assert_eq!(
            s.net.ports.iter().map(|p| (p.name.as_str(), p.main)).collect::<Vec<_>>(),
            [("eth0", true), ("docker0", false)]
        );
        near(s.net.rx, 1000.0);
        near(s.net.tx, 2000.0);
        near(s.net.ports[0].rx_packets, 4.0);
        near(s.net.established, 42.0);
        near(s.net.accepted, 3.0);
        assert_eq!(s.disk.devices.len(), 1, "a partition is not another disk");
        near(s.disk.reads, 10.0);
        near(s.disk.read_bytes, 51200.0);
        near(s.disk.wait_ms, 5.0);
        near(s.disk.busy, 50.0);
        let c = &s.containers.as_ref().unwrap()[0];
        near(c.cpu, 50.0);
        near(c.memory, 4000.0);
        near(c.memory_limit, 1000.0 * 1024.0);
        assert!(!c.limited, "the number that means no limit is not a limit");
        near(c.cpu_limit, 2.0);
        near(c.rx, 300.0);
        near(c.read, 4096.0);
        let n = s.nginx.unwrap();
        assert_eq!((n.requests, n.classes), (10.0, [9.0, 0.0, 1.0, 0.0, 0.0]));
        assert_eq!((s.took_ms, s.since), (20.0, 1.0));
        // 50 ms later than its turn is the way here, not another time.
        assert_eq!(s.at, 1_001_001);
    }

    #[test]
    fn a_counter_that_starts_again_is_not_a_rate() {
        let mut f = Fast::default();
        feed(&mut f, &tick(50.0, 9), 0);
        let s = feed(&mut f, &tick(51.0, 1), 0).unwrap();
        assert_eq!((s.cpu.total, s.net.rx, s.disk.reads, s.memory.swap_in), (None, None, None, None));
        assert_eq!(s.containers.unwrap()[0].cpu, None);
        assert_eq!((s.missing["stat"].code.as_str(), s.missing["dev"].code.as_str()), ("reset", "reset"));
        // What is not a rate is still there, and the next one is normal.
        near(s.memory.total, 1000.0 * 1024.0);
        near(feed(&mut f, &tick(52.0, 2), 0).unwrap().cpu.total, 55.0);
    }

    #[test]
    fn what_fails_does_not_stop_the_rest() {
        let mut f = Fast::default();
        let broken = |at: f64| {
            format!("T {at}\n! stat\n! mem\n! disk\n! cpu\n! nginx no_log\nload 1 2\ndisk x\nP a b\nC short\nsnmp\nsnmp Tcp:\nloadx\n\nZ {at}")
        };
        feed(&mut f, &broken(5.0), 0);
        let s = feed(&mut f, &broken(6.0), 0).unwrap();
        assert!(s.cpu.total.is_none() && s.memory.used.is_none() && s.cpu.load.is_none() && s.nginx.is_none());
        assert_eq!(s.missing["mem"], Reason::new("no_file"));
        assert_eq!(s.missing["nginx"], Reason::new("no_log"));
        assert_eq!(s.missing["disk"], Reason::new("no_file"));
        // A half reading, as when the connection is cut, does not mix with the next one.
        assert!(feed(&mut f, "T 7\nstat cpu 1 2 3 4", 0).is_none());
        assert!(feed(&mut f, &tick(8.0, 1), 0).unwrap().cpu.total.is_none());
    }

    #[test]
    fn processes_keep_their_odd_names_and_reused_numbers() {
        let mut f = Fast::default();
        feed(&mut f, &format!("T 1\nP 7 10 100 20 tmux: server (1) x\nP 8 10 50 5 old\nK {ID} 7 9\nZ 1"), 0);
        // 8 is now another program, 9 is new and 7 did not change.
        let s = feed(&mut f, "T 2\nP 8 900 30 6 new\nP 9 950 10 1 (sd-pam)\nZ 2", 0).unwrap();
        let got: Vec<_> = s.processes.by_cpu.iter().map(|p| (p.pid, p.name.as_str(), p.cpu.unwrap())).collect();
        assert_eq!(got, [(8, "new", 30.0), (9, "(sd-pam)", 10.0), (7, "tmux: server (1) x", 0.0)]);
        assert_eq!(s.processes.by_memory[0].memory, 20.0 * 4096.0);
        assert_eq!(s.processes.by_memory[0].container.as_deref(), Some(ID));
        let s = feed(&mut f, "T 3\nX 8\nX 7\nZ 3", 0).unwrap();
        assert_eq!(s.processes.by_cpu.len(), 1);
    }

    #[test]
    fn a_container_can_share_the_network_or_miss_its_disk() {
        let mut f = Fast::default();
        let t = |n: u64| {
            format!(
                "T {n}\nmem MemTotal: 1000 kB\nM {ID} 102400 2 max 100000\nC {ID} {} 2048 - - - 4 host host\nZ {n}",
                n * 10_000
            )
        };
        feed(&mut f, &t(1), 0);
        let c = feed(&mut f, &t(2), 0).unwrap().containers.unwrap().remove(0);
        near(c.cpu, 1.0);
        assert_eq!((c.memory, c.memory_limit, c.limited, c.killed), (Some(2048.0), Some(102400.0), true, Some(2.0)));
        assert_eq!((c.rx, c.read, c.cpu_limit), (None, None, None));
        assert_eq!((c.missing["net"].code.as_str(), c.missing["disk"].code.as_str()), ("host_network", "no_file"));
    }

    #[test]
    fn errors_of_nginx_are_only_text() {
        let mut f = Fast::default();
        feed(&mut f, "T 1\nZ 1", 0);
        let s = feed(&mut f, "T 2\nA 0 0 0 1 0 2 container\nN 9\nE <b>x</b> Z 9\ne before\nZ 2", 0).unwrap();
        let n = s.nginx.unwrap();
        assert_eq!((n.errors[0].text.as_str(), n.errors[0].old, n.errors[1].old), ("<b>x</b> Z 9", false, true));
        assert_eq!((n.error_rate, n.classes, n.source.as_str()), (9.0, [0.0, 0.0, 0.0, 1.0, 2.0], "container"));
    }

    #[test]
    fn whole_devices() {
        assert_eq!(
            whole(&["sda", "sda1", "sda14", "nvme0n1", "nvme0n1p1", "vdb1", "dm-0", "dm-01", "md0", "md0p1"]),
            ["sda", "nvme0n1", "vdb1", "dm-0", "dm-01", "md0"]
        );
    }

    #[test]
    fn samples_that_arrive_together_keep_their_time() {
        let mut f = Fast::default();
        let times: Vec<i64> = [(10.0, 100_000), (11.0, 101_000), (12.0, 104_500), (13.0, 104_510), (14.0, 104_520)]
            .into_iter()
            .map(|(up, clock)| f.stamp(up, clock))
            .collect();
        assert_eq!(times, [100_000, 101_000, 102_001, 103_002, 104_003]);
    }
}
