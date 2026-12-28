//! What `read.sh` says about a server, put in order: who listens, who is connected and which containers there are.
use crate::work::plain;
use serde_json::Value;
use std::{collections::HashMap, net::IpAddr};

#[derive(Debug, Clone, PartialEq)]
pub struct Listener {
    /// Missing when it listens on every address.
    pub address: Option<IpAddr>,
    pub port: u16,
    pub program: String,
    pub pids: Vec<u32>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Talk {
    pub pids: Vec<u32>,
    pub to: (IpAddr, u16),
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Home {
    /// The container it runs in.
    pub container: Option<String>,
    /// The service of systemd.
    pub unit: Option<String>,
    pub folder: String,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Network {
    pub name: String,
    pub addresses: Vec<IpAddr>,
    pub gateway: Option<IpAddr>,
    pub bits: u8,
    /// The names it has there for the other containers.
    pub aliases: Vec<String>,
}

impl Network {
    pub fn holds(&self, ip: IpAddr) -> bool {
        self.gateway.is_some_and(|g| within(ip, g, self.bits))
    }
}

pub fn within(ip: IpAddr, net: IpAddr, bits: u8) -> bool {
    let (a, b, len) = match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(b)) => (u32::from(a).into(), u32::from(b).into(), 32),
        (IpAddr::V6(a), IpAddr::V6(b)) => (u128::from(a), u128::from(b), 128),
        _ => return false,
    };
    bits > 0 && bits <= len && a >> (len - bits) == b >> (len - bits)
}

/// A port of the server that Docker sends to one of the container.
#[derive(Debug, Clone, PartialEq)]
pub struct Published {
    pub address: Option<IpAddr>,
    pub port: u16,
    pub inner: u16,
}

#[derive(Debug, Clone, Default)]
pub struct Container {
    pub id: String,
    pub name: String,
    pub image: String,
    pub state: String,
    pub pid: u32,
    /// Uses the network of the server itself.
    pub host: bool,
    pub published: Vec<Published>,
    pub networks: Vec<Network>,
    pub project: String,
    pub service: String,
    /// Missing when it cannot be read.
    pub listens: Option<Vec<(IpAddr, u16)>>,
    pub talks: Vec<(IpAddr, u16)>,
}

impl Container {
    pub fn running(&self) -> bool {
        self.state == "running"
    }
    pub fn has(&self, ip: IpAddr) -> bool {
        self.networks.iter().any(|n| n.addresses.contains(&ip))
    }
    pub fn shared(&self, other: &Container) -> Option<&str> {
        let own = self.networks.iter().map(|n| n.name.as_str());
        // In the one that Docker makes by itself, containers do not find each other by name.
        own.filter(|n| !matches!(*n, "bridge" | "host" | "none")).find(|n| other.networks.iter().any(|o| o.name == **n))
    }
    pub fn answers_to(&self, name: &str) -> bool {
        let own = [&self.name, &self.service];
        own.iter().any(|n| n.to_lowercase() == name)
            || self.networks.iter().flat_map(|n| &n.aliases).any(|a| a.to_lowercase() == name)
    }
}

#[derive(Debug, Default)]
pub struct Seen {
    pub root: bool,
    pub own: Vec<IpAddr>,
    /// Missing when the server cannot tell.
    pub listening: Option<Vec<Listener>>,
    pub sockets: Option<Vec<(String, String, Vec<u32>)>>,
    /// Ports of the server with somebody connected.
    pub busy: Vec<u16>,
    pub talks: Vec<Talk>,
    pub homes: HashMap<u32, Home>,
    pub containers: Vec<Container>,
    /// Lists that are not whole: `listen`, `sockets`, `talks` or `boxes`.
    pub cut: Vec<String>,
    /// Why Docker does not answer. Without Docker there is nothing to say.
    pub docker: Option<String>,
}

impl Seen {
    pub fn lacks(&self, list: &str) -> bool {
        self.cut.iter().any(|c| c == list)
    }
}

/// `0.0.0.0:80`, `[::ffff:127.0.0.1]:3000`, `127.0.0.53%lo:53` or `*:22`.
fn place(text: &str) -> Option<(Option<IpAddr>, u16)> {
    let (address, port) = text.rsplit_once(':')?;
    let address = address.trim_matches(['[', ']']).split('%').next()?;
    let ip = match address {
        "*" => None,
        a => Some(a.parse::<IpAddr>().ok()?.to_canonical()).filter(|a| !a.is_unspecified()),
    };
    Some((ip, port.parse().ok()?))
}

/// `users:(("node",pid=12,fd=18),("node",pid=13,fd=18))`
fn users(text: &str) -> (String, Vec<u32>) {
    let program = text.split('"').nth(1).unwrap_or("").to_string();
    let mut pids: Vec<u32> = vec![];
    for p in text.split("pid=").skip(1) {
        let n = p.split(|c: char| !c.is_ascii_digit()).next().and_then(|n| n.parse().ok());
        pids.extend(n.filter(|n| !pids.contains(n)));
    }
    (program, pids)
}

/// As the kernel writes it: `0100007F:0BB8`, with the bytes of each group of four turned around.
fn hex(text: &str) -> Option<(IpAddr, u16)> {
    let (address, port) = text.split_once(':')?;
    let word = |i: usize| Some(u32::from_str_radix(address.get(i * 8..i * 8 + 8)?, 16).ok()?.to_le_bytes());
    let ip: IpAddr = match address.len() {
        8 => word(0)?.into(),
        32 => {
            let all: Vec<u8> = (0..4).map(word).collect::<Option<Vec<_>>>()?.concat();
            <[u8; 16]>::try_from(all).ok()?.into()
        }
        _ => return None,
    };
    Some((ip.to_canonical(), u16::from_str_radix(port, 16).ok()?))
}

fn home(cgroup: &str, folder: String) -> Home {
    let mut h = Home { folder, ..Default::default() };
    for part in cgroup.lines().flat_map(|l| l.split('/')) {
        let id = part.trim_start_matches("docker-").trim_end_matches(".scope");
        if id.len() == 64 && id.chars().all(|c| c.is_ascii_hexdigit()) {
            h.container = Some(id.into());
        } else if part.ends_with(".service") && !part.starts_with("user@") {
            h.unit = Some(part.into());
        }
    }
    h
}

fn published(v: &Value) -> Vec<Published> {
    let mut all: Vec<Published> = vec![];
    for (inner, to) in v.as_object().into_iter().flatten() {
        let Some(inner) = inner.strip_suffix("/tcp").and_then(|p| p.parse().ok()) else { continue };
        for one in to.as_array().into_iter().flatten() {
            let Some(port) = one["HostPort"].as_str().and_then(|p| p.parse().ok()) else { continue };
            let address = one["HostIp"].as_str().and_then(|a| a.parse::<IpAddr>().ok());
            let p = Published { address: address.filter(|a| !a.is_unspecified()), port, inner };
            if !all.contains(&p) {
                all.push(p);
            }
        }
    }
    all
}

fn container(v: &Value) -> Option<Container> {
    let text = |k: &str| v[k].as_str().unwrap_or("").to_string();
    let network = |(name, n): (&String, &Value)| {
        let ip = |k: &str| n[k].as_str().and_then(|a| a.parse::<IpAddr>().ok());
        let aliases = ["Aliases", "DNSNames"].iter().flat_map(|k| n[*k].as_array().into_iter().flatten());
        Network {
            name: name.clone(),
            addresses: [ip("IPAddress"), ip("GlobalIPv6Address")].into_iter().flatten().collect(),
            gateway: ip("Gateway"),
            bits: n["IPPrefixLen"].as_u64().and_then(|b| b.try_into().ok()).unwrap_or(0),
            aliases: aliases.filter_map(|a| a.as_str().map(String::from)).collect(),
        }
    };
    // What a stopped container would publish is only in its definition.
    let now = published(&v["ports"]);
    Some(Container {
        id: v["id"].as_str()?.into(),
        name: v["name"].as_str()?.trim_start_matches('/').into(),
        image: text("image"),
        state: text("state"),
        pid: v["pid"].as_u64().and_then(|p| p.try_into().ok()).unwrap_or(0),
        host: v["mode"] == "host",
        published: if now.is_empty() { published(&v["bindings"]) } else { now },
        networks: v["networks"].as_object().into_iter().flatten().map(network).collect(),
        project: text("project"),
        service: text("service"),
        ..Default::default()
    })
}

pub fn read(out: &str) -> Seen {
    let mut s = Seen::default();
    let mut inside: HashMap<u32, String> = HashMap::new();
    for line in out.lines() {
        match line.split(' ').collect::<Vec<_>>()[..] {
            ["root", _] => s.root = true,
            ["own", v] => {
                s.own =
                    plain(v).lines().filter_map(|a| a.trim().parse::<IpAddr>().ok()).map(|a| a.to_canonical()).collect()
            }
            ["ss", v] => {
                let one = |l: &str| {
                    let part: Vec<&str> = l.split_whitespace().collect();
                    let (address, port) = place(part.get(3)?)?;
                    let (program, pids) = users(l);
                    Some(Listener { address, port, program, pids })
                };
                s.listening = Some(plain(v).lines().filter_map(one).collect());
            }
            ["sockets", v] => {
                let one = |l: &str| {
                    let (path, who) = l.split_once(' ')?;
                    let (program, pids) = users(who);
                    Some((path.to_string(), program, pids))
                };
                s.sockets = Some(plain(v).lines().filter_map(one).collect());
            }
            ["talks", v] => {
                for l in plain(v).lines() {
                    match l.split_whitespace().collect::<Vec<_>>()[..] {
                        ["in", port] => s.busy.extend(port.parse::<u16>().ok()),
                        ["out", to, ref who @ ..] => {
                            if let Some((Some(ip), port)) = place(to) {
                                s.talks.push(Talk { pids: users(&who.concat()).1, to: (ip, port) });
                            }
                        }
                        _ => {}
                    }
                }
            }
            ["proc", pid, cgroup, folder] => {
                if let Ok(pid) = pid.parse() {
                    s.homes.insert(pid, home(&plain(cgroup), plain(folder).trim_end().into()));
                }
            }
            ["cut", list] => s.cut.push(list.into()),
            ["docker", "failed", why] => s.docker = Some(plain(why).trim().into()),
            ["box", v] => {
                s.containers.extend(serde_json::from_str::<Value>(&plain(v)).ok().as_ref().and_then(container))
            }
            ["inside", pid, v] => {
                if let Ok(pid) = pid.parse() {
                    inside.insert(pid, plain(v));
                }
            }
            _ => {}
        }
    }
    for c in s.containers.iter_mut().filter(|c| c.running() && !c.host) {
        // Without its connections it is not known what it uses. With this many, some are missing.
        let text = inside.get(&c.pid);
        if text.is_none_or(|t| t.lines().count() >= 400) {
            s.cut.push("talks".into());
        }
        let Some(text) = text else { continue };
        let of = |mark: &str| {
            let all = text.lines().filter_map(|l| l.strip_prefix(mark)).filter_map(|l| hex(l.trim()));
            all.collect::<Vec<_>>()
        };
        (c.listens, c.talks) = (Some(of("L ")), of("C "));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_are_read_as_each_tool_writes_them() {
        let ip = |s: &str| Some(s.parse::<IpAddr>().unwrap());
        assert_eq!(place("0.0.0.0:80"), Some((None, 80)));
        assert_eq!(place("[::]:80"), Some((None, 80)));
        assert_eq!(place("*:22"), Some((None, 22)));
        assert_eq!(place("127.0.0.53%lo:53"), Some((ip("127.0.0.53"), 53)));
        assert_eq!(place("[::ffff:127.0.0.1]:3000"), Some((ip("127.0.0.1"), 3000)));
        assert_eq!(place("[fe80::1%eth0]:9"), Some((ip("fe80::1"), 9)));
        for bad in ["", "80", "x:80", "1.2.3.4:99999", "[::1]"] {
            assert_eq!(place(bad), None, "{bad}");
        }
        assert_eq!(hex("0100007F:0BB8"), Some(("127.0.0.1".parse().unwrap(), 3000)));
        assert_eq!(hex("0000000000000000FFFF0000020012AC:1538"), Some(("172.18.0.2".parse().unwrap(), 5432)));
        assert_eq!(hex("00000000000000000000000001000000:0016"), Some(("::1".parse().unwrap(), 22)));
        for bad in ["", "zz:1", "0100007F", "0100007F:XYZ", "ñ100007:0BB8"] {
            assert_eq!(hex(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_process_is_known_by_its_container_or_service() {
        let id = "ab".repeat(32);
        assert_eq!(home(&format!("0::/system.slice/docker-{id}.scope\n"), String::new()).container, Some(id.clone()));
        assert_eq!(home(&format!("12:pids:/docker/{id}\n"), String::new()).container, Some(id));
        let h = home("0::/system.slice/gunicorn.service\n", "/srv/app".into());
        assert_eq!((h.container, h.unit.as_deref(), h.folder.as_str()), (None, Some("gunicorn.service"), "/srv/app"));
        assert_eq!(
            users(r#"users:(("node",pid=12,fd=18),("node",pid=13,fd=18),("node",pid=12,fd=19))"#),
            ("node".into(), vec![12, 13])
        );
    }

    #[test]
    fn noise_is_left_out_without_losing_the_rest() {
        let s =
            read("root -\nss !!!\nbox bm90IGpzb24=\nproc x y z\ninside 1 zz\n\nwhat is this\ndocker failed bm8gZ28=\n");
        assert!(s.root && s.listening.unwrap().is_empty() && s.containers.is_empty());
        assert_eq!(s.docker.as_deref(), Some("no go"));
    }

    #[test]
    fn networks_know_their_addresses() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert!(within(ip("172.18.3.4"), ip("172.18.0.1"), 16) && !within(ip("172.19.0.1"), ip("172.18.0.1"), 16));
        assert!(!within(ip("1.1.1.1"), ip("2.2.2.2"), 0) && !within(ip("::1"), ip("1.1.1.1"), 8));
        assert!(!within(ip("1.1.1.1"), ip("1.1.1.1"), 200));
    }
}
