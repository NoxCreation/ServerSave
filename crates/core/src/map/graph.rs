//! Joins what was seen into one map: domain, site, port, program and database, and what does not fit.
use super::{
    conf::{self, Address, Site},
    known,
    seen::{Container, Seen},
    Edge, Finding, Kind, Level, Link, Map, Node, Sure, Web,
};
use crate::{
    firewall,
    work::{say, Said},
};
use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
};

/// The firewalls that are filtering. Missing when they could not be read.
pub type Wall<'a> = Option<&'a [(firewall::Kind, &'a [firewall::Group])]>;

/// Programs of the server that listen by themselves, without a container.
struct Process {
    program: String,
    pids: Vec<u32>,
    unit: Option<String>,
    folder: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Owner {
    Container(usize),
    Process(usize),
    /// Only root can see who it is.
    Unknown,
}

struct Port {
    port: u16,
    /// Empty when it listens on every address.
    addresses: Vec<IpAddr>,
    everywhere: bool,
    owner: Owner,
    /// The port of the container behind it.
    inner: Option<u16>,
    /// Docker opens it by itself, without asking the firewall.
    docker: bool,
    /// A site sends visitors to it.
    used: bool,
    /// A program is connected to it.
    talked: bool,
}

impl Port {
    fn takes(&self, ip: Option<IpAddr>) -> bool {
        self.everywhere
            || match ip {
                None => true,
                Some(ip) => {
                    self.addresses.contains(&ip) || ip.is_loopback() && self.addresses.iter().any(IpAddr::is_loopback)
                }
            }
    }
    /// Whether somebody from outside could arrive, leaving the firewall apart.
    fn faces_out(&self) -> bool {
        self.everywhere || self.addresses.iter().any(|a| known::is_public(*a))
    }
}

enum Dest {
    Host(Option<IpAddr>, u16),
    Inside(usize, u16),
    /// An address of a network of Docker that no container has.
    Gone,
    Missing(String),
    Outside,
}

enum Trouble {
    Silent,
    Stopped(usize),
    Gone,
    Missing(String),
    /// The container works, but nothing listens on that port inside.
    Quiet(usize, u16),
    /// It listens only on the 127.0.0.1 of its own container.
    Itself(usize, u16),
}

/// Where one address of a site leads.
struct Arrival {
    port: Node,
    end: Option<(Owner, Sure, Said)>,
    trouble: Option<Trouble>,
}

struct Builder<'a> {
    seen: &'a Seen,
    processes: Vec<Process>,
    ports: Vec<Port>,
    map: Map,
    ids: HashSet<String>,
    /// What keeps from saying that nobody uses a port.
    doubts: Vec<Said>,
    /// Ports of addresses that look like another server and could be this one.
    away: Vec<(String, u16)>,
    /// The nginx that is being followed has files that were not read.
    partial: bool,
}

fn list(all: impl IntoIterator<Item = impl ToString>) -> String {
    all.into_iter().map(|x| x.to_string()).collect::<Vec<_>>().join(", ")
}

fn node(id: String, kind: Kind, label: &str) -> Node {
    Node { id, kind, label: label.into(), about: String::new(), on: None, facts: vec![], link: None }
}

impl<'a> Builder<'a> {
    fn new(seen: &'a Seen) -> Self {
        let mut b = Self {
            seen,
            processes: vec![],
            ports: vec![],
            map: Map::default(),
            ids: HashSet::new(),
            doubts: vec![],
            away: vec![],
            partial: false,
        };
        for l in seen.listening.iter().flatten() {
            let inside = l.pids.iter().find_map(|p| seen.homes.get(p)?.container.as_deref());
            let inside = inside.and_then(|id| seen.containers.iter().position(|c| c.id == id));
            let publishes = |c: &Container| c.running() && c.published.iter().any(|p| p.port == l.port);
            let (owner, inner, docker) = if l.program == "docker-proxy" {
                match seen.containers.iter().position(publishes) {
                    // The rest is in what the container publishes.
                    Some(_) => continue,
                    None => (Owner::Unknown, None, true),
                }
            } else if let Some(i) = inside {
                (Owner::Container(i), Some(l.port), false)
            } else if l.program.is_empty() {
                if seen.containers.iter().any(publishes) {
                    continue;
                }
                (Owner::Unknown, None, false)
            } else {
                (b.process(&l.program, &l.pids), None, false)
            };
            b.listens(l.port, l.address, owner, inner, docker);
        }
        for (i, c) in seen.containers.iter().enumerate().filter(|(_, c)| c.running()) {
            for p in &c.published {
                b.listens(p.port, p.address, Owner::Container(i), Some(p.inner), true);
            }
        }
        for (_, program, pids) in seen.sockets.iter().flatten().filter(|s| !s.2.is_empty()) {
            b.process(program, pids);
        }
        b
    }

    fn process(&mut self, program: &str, pids: &[u32]) -> Owner {
        // One program can listen on several ports, and its processes share them.
        let at = self.processes.iter().position(|p| p.pids.iter().any(|x| pids.contains(x)));
        let at = at.unwrap_or_else(|| {
            let home = pids.iter().find_map(|p| self.seen.homes.get(p)).cloned().unwrap_or_default();
            self.processes.push(Process {
                program: program.into(),
                pids: vec![],
                unit: home.unit,
                folder: home.folder,
            });
            self.processes.len() - 1
        });
        let all = &mut self.processes[at].pids;
        all.extend(pids);
        all.sort_unstable();
        all.dedup();
        Owner::Process(at)
    }

    fn listens(&mut self, port: u16, address: Option<IpAddr>, owner: Owner, inner: Option<u16>, docker: bool) {
        let same = self.ports.iter().position(|p| p.port == port && p.owner == owner);
        let at = same.unwrap_or_else(|| {
            let (addresses, everywhere, used, talked) = (vec![], false, false, false);
            self.ports.push(Port { port, addresses, everywhere, owner, inner, docker, used, talked });
            self.ports.len() - 1
        });
        let p = &mut self.ports[at];
        match address {
            None => p.everywhere = true,
            Some(a) if !p.addresses.contains(&a) => p.addresses.push(a),
            _ => {}
        }
    }

    fn add(&mut self, n: Node) -> String {
        let id = n.id.clone();
        if self.ids.insert(id.clone()) {
            self.map.nodes.push(n);
        }
        id
    }

    fn join(&mut self, from: &str, to: &str, sure: Sure, why: Said) {
        if from == to {
            return;
        }
        match self.map.edges.iter_mut().find(|e| e.from == from && e.to == to) {
            Some(e) if e.sure < sure => (e.sure, e.why) = (sure, why),
            Some(_) => {}
            None => self.map.edges.push(Edge { from: from.into(), to: to.into(), sure, why }),
        }
    }

    fn found(&mut self, id: String, level: Level, what: Said, why: Said, nodes: Vec<String>, link: Option<Link>) {
        if !self.map.findings.iter().any(|f| f.id == id) {
            self.map.findings.push(Finding { id, level, what, why, nodes, link });
        }
    }

    fn doubt(&mut self, why: Said) {
        if !self.doubts.contains(&why) {
            self.doubts.push(why);
        }
    }

    fn base(&self, owner: Owner) -> Option<&'static str> {
        match owner {
            Owner::Container(i) => known::database_image(&self.seen.containers[i].image),
            Owner::Process(i) => known::database_program(&self.processes[i].program),
            Owner::Unknown => None,
        }
    }

    fn name(&self, owner: Owner) -> String {
        match owner {
            Owner::Container(i) => self.seen.containers[i].name.clone(),
            Owner::Process(i) => match &self.processes[i].unit {
                // Everything started by hand or by pm2 shares one service, so its name says nothing.
                Some(u) if self.processes.iter().filter(|p| p.unit.as_ref() == Some(u)).count() == 1 => {
                    u.trim_end_matches(".service").into()
                }
                _ => self.processes[i].program.clone(),
            },
            Owner::Unknown => String::new(),
        }
    }

    /// The program or the database, which enters the map when something leads to it.
    fn owner(&mut self, owner: Owner) -> Option<String> {
        let base = self.base(owner);
        let kind = if base.is_some() { Kind::Database } else { Kind::App };
        let mut n = match owner {
            Owner::Unknown => return None,
            Owner::Container(i) => {
                let c = &self.seen.containers[i];
                let mut n = node(format!("c:{}", c.name), kind, &c.name);
                n.about = c.image.clone();
                n.on = Some(c.running());
                n.facts.push(("Image", c.image.clone()));
                n.facts.push(("Project", c.project.clone()));
                n.facts.push(("Networks", list(c.networks.iter().map(|n| &n.name))));
                let out = |p: &super::seen::Published| match p.address {
                    Some(a) => format!("{} → {}", std::net::SocketAddr::new(a, p.port), p.inner),
                    None => format!("{} → {}", p.port, p.inner),
                };
                n.facts.push(("Published ports", list(c.published.iter().map(out))));
                n.link = Some(Link::Container { name: c.name.clone() });
                n
            }
            Owner::Process(i) => {
                let p = &self.processes[i];
                let first = p.pids.first().copied().unwrap_or(0);
                let mut n = node(format!("h:{}:{first}", p.program), kind, &self.name(owner));
                n.about = p.program.clone();
                n.on = Some(true);
                n.facts.push(("Program", p.program.clone()));
                n.facts.push(("Service", p.unit.clone().unwrap_or_default()));
                n.facts.push(("Process", first.to_string()));
                if p.folder.len() > 1 {
                    n.facts.push(("Folder", p.folder.clone()));
                    n.link = Some(Link::Folder { path: p.folder.clone() });
                }
                n
            }
        };
        if let Some(b) = base {
            n.about = b.into();
            n.facts.insert(0, ("Database", b.into()));
        }
        Some(self.add(n))
    }

    fn port_node(&self, i: usize) -> Node {
        let p = &self.ports[i];
        let name = self.name(p.owner);
        let mut n = node(format!("p:{}:{name}", p.port), Kind::Port, &p.port.to_string());
        n.on = Some(true);
        n.about = if p.everywhere { String::new() } else { list(&p.addresses) };
        n.facts.push(("Listens on", if p.everywhere { "*".into() } else { list(&p.addresses) }));
        n.facts.push(("Port of the container", p.inner.map(|p| p.to_string()).unwrap_or_default()));
        n.link = Some(Link::Firewall);
        n
    }

    /// `at` is the container where nginx runs.
    fn dest(&self, at: Option<usize>, host: &str, port: u16) -> Dest {
        let all = &self.seen.containers;
        let inner = at.filter(|i| !all[*i].host);
        let own = |ip| match inner {
            Some(i) => Dest::Inside(i, port),
            None => Dest::Host(ip, port),
        };
        if let Ok(ip) = host.parse::<IpAddr>().map(|ip| ip.to_canonical()) {
            let of_docker = |n: &super::seen::Network| n.gateway == Some(ip);
            return if ip.is_loopback() || ip.is_unspecified() {
                own(Some(ip).filter(|ip| ip.is_loopback()))
            } else if self.seen.own.contains(&ip) || all.iter().flat_map(|c| &c.networks).any(of_docker) {
                Dest::Host(Some(ip), port)
            } else if let Some(i) = all.iter().position(|c| c.running() && c.has(ip)) {
                Dest::Inside(i, port)
            } else if !self.seen.lacks("boxes") && all.iter().flat_map(|c| &c.networks).any(|n| n.holds(ip)) {
                Dest::Gone
            } else {
                Dest::Outside
            };
        }
        match (host, inner) {
            ("localhost", _) => own(Some(std::net::Ipv4Addr::LOCALHOST.into())),
            ("host.docker.internal", _) => Dest::Host(None, port),
            // The server itself does not know the names of the containers.
            (_, None) => Dest::Outside,
            (name, Some(i)) => {
                let near = |c: &Container| c.answers_to(name) && all[i].shared(c).is_some();
                match all.iter().position(|c| c.running() && near(c)).or_else(|| all.iter().position(near)) {
                    Some(c) => Dest::Inside(c, port),
                    // It can also be a group of servers of a file that was not read.
                    None if name.contains('.') || self.partial || self.seen.lacks("boxes") => Dest::Outside,
                    None => Dest::Missing(name.into()),
                }
            }
        }
    }

    fn inside(&self, i: usize, port: u16) -> Option<Trouble> {
        let c = &self.seen.containers[i];
        if !c.running() {
            return Some(Trouble::Stopped(i));
        }
        let on: Vec<_> = c.listens.as_ref()?.iter().filter(|l| l.1 == port).collect();
        match on.iter().all(|l| l.0.is_loopback()) {
            true if on.is_empty() => Some(Trouble::Quiet(i, port)),
            true => Some(Trouble::Itself(i, port)),
            false => None,
        }
    }

    fn arrive(&mut self, at: Option<usize>, a: &Address) -> Arrival {
        let mut plain =
            node(format!("a:{}:{a}", at.map_or("", |i| &self.seen.containers[i].name)), Kind::Port, &a.to_string());
        let (host, port) = match a {
            Address::Port { host, port } => (host, *port),
            Address::Unknown(to) => {
                self.doubt(say("nginx sends visitors to {0}, an address that is only known while it runs, so no port is called left over", &[to]));
                return Arrival { port: plain, end: None, trouble: None };
            }
            Address::Socket(path) => {
                plain.label = path.rsplit('/').next().unwrap_or(path).into();
                plain.about = path.clone();
                let here = self.seen.sockets.as_ref().filter(|_| at.is_none());
                let who = here.map(|all| all.iter().find(|s| &s.0 == path));
                let who = who.filter(|w| w.is_some() || !self.seen.lacks("sockets"));
                let trouble = matches!(who, Some(None)).then_some(Trouble::Silent);
                plain.on = who.map(|w| w.is_some());
                let end = who.flatten().filter(|s| !s.2.is_empty()).map(|(_, program, pids)| {
                    (self.process(program, pids), Sure::Seen, say("It is listening now", &[]))
                });
                return Arrival { port: plain, end, trouble };
            }
        };
        match self.dest(at, host, port) {
            Dest::Outside => {
                let name = host.parse::<IpAddr>().is_err();
                if name && !host.contains('.') {
                    self.doubt(say("nginx sends visitors to {0}, a name that ServerSave could not follow, so no port is called left over", &[host]));
                }
                self.away.push((a.to_string(), port));
                plain.facts.push(("Listens on", a.to_string()));
                Arrival { port: plain, end: None, trouble: None }
            }
            Dest::Gone => Arrival { port: Node { on: Some(false), ..plain }, end: None, trouble: Some(Trouble::Gone) },
            Dest::Missing(n) => {
                Arrival { port: Node { on: Some(false), ..plain }, end: None, trouble: Some(Trouble::Missing(n)) }
            }
            Dest::Inside(i, port) => {
                let trouble = self.inside(i, port).filter(|t| at != Some(i) || !matches!(t, Trouble::Itself(..)));
                let c = &self.seen.containers[i];
                let mut n = node(format!("i:{port}:{}", c.name), Kind::Port, &port.to_string());
                (n.about, n.on) = (c.name.clone(), Some(trouble.is_none()));
                n.facts.push(("Port of the container", port.to_string()));
                n.link = Some(Link::Container { name: c.name.clone() });
                let (sure, why) = if trouble.is_none() && c.listens.is_some() {
                    (Sure::Seen, say("It is listening now, inside the container", &[]))
                } else {
                    (Sure::Written, say("That address belongs to this container", &[]))
                };
                Arrival { port: n, end: Some((Owner::Container(i), sure, why)), trouble }
            }
            Dest::Host(ip, port) => {
                let on = self.ports.iter().position(|p| p.port == port && p.takes(ip));
                if let Some(i) = on {
                    self.ports[i].used = true;
                    let p = &self.ports[i];
                    let why = if p.docker { "Docker publishes this port" } else { "It is listening now" };
                    let trouble = match (p.owner, p.inner) {
                        (Owner::Container(c), Some(inner)) => self.inside(c, inner),
                        _ => None,
                    };
                    let end = Some((p.owner, Sure::Seen, say(why, &[])));
                    return Arrival { port: self.port_node(i), end, trouble };
                }
                let stopped = |c: &Container| !c.running() && c.published.iter().any(|p| p.port == port);
                let was = self.seen.containers.iter().position(stopped);
                let known = self.seen.listening.is_some() && !self.seen.lacks("listen");
                let mut n = node(format!("p:{port}:"), Kind::Port, &port.to_string());
                n.on = known.then_some(false);
                let end = was.map(|i| {
                    (Owner::Container(i), Sure::Written, say("This container publishes that port when it runs", &[]))
                });
                let trouble = match was {
                    Some(i) => Some(Trouble::Stopped(i)),
                    None => known.then_some(Trouble::Silent),
                };
                Arrival { port: n, end, trouble }
            }
        }
    }

    fn explain(&mut self, who: &str, a: &Address, t: Trouble, all: bool, nodes: [String; 2], link: &Link) {
        let to = a.to_string();
        let box_name = |i: usize| self.seen.containers[i].name.clone();
        let container = |i: usize| Some(Link::Container { name: box_name(i) });
        let (what, why, link) = match t {
            Trouble::Silent => (
                say("{0} sends visitors to {1}, where nothing listens", &[who, &to]),
                say("The program is stopped or uses another port. Start it, or change the site if it is no longer used.", &[]),
                Some(link.clone()),
            ),
            Trouble::Stopped(i) => (
                say("{0} needs the container {1}, which is not running", &[who, &box_name(i)]),
                say("Start the container, or turn the site off if it is no longer used.", &[]),
                container(i),
            ),
            Trouble::Gone => (
                say("{0} sends visitors to {1}, an address that no container has", &[who, &to]),
                say("Docker can change the address of a container each time it is created again. Use a port that it publishes instead.", &[]),
                Some(link.clone()),
            ),
            Trouble::Missing(name) => (
                say("{0} looks for the container {1}, which is not in its network", &[who, &name]),
                say("The container was removed, has another name or is in another network of Docker.", &[]),
                Some(link.clone()),
            ),
            Trouble::Quiet(i, p) => (
                say("{0} arrives at the container {1}, but nothing listens on its port {2}", &[who, &box_name(i), &p.to_string()]),
                say("The container runs, but its program is starting, failed or uses another port. Its logs tell which.", &[]),
                container(i),
            ),
            Trouble::Itself(i, p) => (
                say("The container {0} only accepts connections from itself on port {1}, so {2} cannot use it", &[&box_name(i), &p.to_string(), who]),
                say("Its program has to listen on 0.0.0.0 inside the container, not on 127.0.0.1.", &[]),
                container(i),
            ),
        };
        let why = if all {
            why
        } else {
            say("Other addresses of the same group still work, so visitors may not notice it yet.", &[])
        };
        let level = if all { Level::Bad } else { Level::Warn };
        self.found(format!("site:{}:{to}", nodes[0]), level, what, why, nodes.into(), link);
    }

    /// Follows every address of a site. A site inside a container that is itself behind another one starts
    /// at its container, so the way goes on instead of starting again.
    fn follow(&mut self, at: Option<usize>, site: &Site, who: &str, from: &str, link: &Link, relay: bool) {
        for group in &site.groups {
            let mut arrivals = vec![];
            for a in group {
                arrivals.push((a, self.arrive(at, a)));
            }
            let all = arrivals.iter().all(|(_, x)| x.trouble.is_some());
            for (a, x) in arrivals {
                let end = x.end.and_then(|(o, sure, why)| Some((self.owner(o)?, sure, why)));
                let mut port = x.port.id.clone();
                match end {
                    Some((id, ..)) if relay => {
                        self.join(from, &id, Sure::Written, say("The nginx inside sends visitors there", &[]));
                        port = id;
                    }
                    end => {
                        self.add(x.port);
                        self.join(from, &port, Sure::Written, say("So says the configuration of the site", &[]));
                        if let Some((id, sure, why)) = end {
                            self.join(&port, &id, sure, why);
                        }
                    }
                }
                if let Some(t) = x.trouble {
                    self.explain(who, a, t, all, [from.into(), port], link);
                }
            }
        }
    }

    fn sites(&mut self, web: &Web) {
        let at = web.at.as_ref().and_then(|n| self.seen.containers.iter().position(|c| &c.name == n));
        let on = || web.files.iter().filter(|f| f.enabled);
        let groups: conf::Upstreams = on().flat_map(|f| conf::upstreams(&f.text)).collect();
        let place = web.at.clone().unwrap_or_default();
        self.partial = web.unread.as_ref().is_none_or(|u| !u.is_empty());
        for f in web.unread.iter().flatten() {
            self.doubt(say("The file {0} of nginx also sends visitors somewhere, and ServerSave does not follow it, so no port is called left over", &[f]));
        }
        for f in on() {
            if conf::decides(&f.text) {
                self.doubt(say(
                    "A program inside nginx decides where to send visitors in {0}, so no port is called left over",
                    &[&f.path],
                ));
            }
            let file = f.path.rsplit('/').next().unwrap_or(&f.path);
            let link = Link::Site { path: f.path.clone(), at: web.at.clone() };
            let all = conf::sites(&f.text, &groups);
            let many = all.len() > 1;
            for (n, s) in all.iter().enumerate() {
                if s.elsewhere && web.unread.is_none() {
                    self.doubt(say(
                        "The file {0} of nginx includes others that could not be read, so no port is called left over",
                        &[&f.path],
                    ));
                }
                let inner = at.is_some() && s.names.iter().all(|n| n == "localhost");
                if let (true, Some(i)) = (inner, at) {
                    let name = self.seen.containers[i].name.clone();
                    if let Some(from) = self.owner(Owner::Container(i)) {
                        self.follow(at, s, &name, &from, &link, true);
                    }
                    continue;
                }
                let id = format!("s:{place}:{}:{n}", f.path);
                let first = s.names.first().map(String::as_str);
                let label = if many { first.unwrap_or(file) } else { file };
                let mut site = node(id.clone(), Kind::Site, label);
                let ports =
                    list(s.listens.iter().map(|(p, tls)| if *tls { format!("{p} HTTPS") } else { p.to_string() }));
                site.about = ports.clone();
                site.on = web.running.then_some(true);
                site.facts.push(("File", f.path.clone()));
                site.facts.push(("Container", place.clone()));
                site.facts.push(("Listens on", ports));
                site.facts.push(("Sends to", s.sends.clone().unwrap_or_default()));
                site.link = Some(link.clone());
                self.add(site);
                for d in &s.names {
                    let mut domain = node(format!("d:{d}"), Kind::Domain, d);
                    domain.link = Some(link.clone());
                    let d = self.add(domain);
                    self.join(&d, &id, Sure::Written, say("So says the configuration of the site", &[]));
                }
                if s.names.is_empty() && !s.stream {
                    // The screen writes its name, because it is not one.
                    let any = Node { link: Some(link.clone()), ..node(format!("d::{id}"), Kind::Domain, "") };
                    let d = self.add(any);
                    self.join(&d, &id, Sure::Written, say("So says the configuration of the site", &[]));
                }
                self.follow(at, s, first.unwrap_or(file), &id, &link, false);
                // The folder counts only when nothing else answers.
                for path in s.folders.iter().filter(|_| s.groups.is_empty()) {
                    let mut folder =
                        node(format!("f:{place}:{path}"), Kind::Folder, path.rsplit('/').next().unwrap_or(path));
                    folder.about = path.clone();
                    folder.link = web.at.is_none().then(|| Link::Folder { path: path.clone() });
                    let folder = self.add(folder);
                    self.join(&id, &folder, Sure::Written, say("The site shows the files of this folder", &[]));
                }
                self.map.asks.extend(first_ask(s, &id, web.at.clone()));
            }
        }
    }

    /// Who uses each database: the connections of this moment, and the network when there are none.
    fn talks(&mut self) {
        let mut seen: Vec<(Owner, IpAddr, u16)> = vec![];
        for (i, c) in self.seen.containers.iter().enumerate() {
            seen.extend(c.talks.iter().map(|(ip, port)| (Owner::Container(i), *ip, *port)));
        }
        for t in &self.seen.talks {
            let who = self.processes.iter().position(|p| p.pids.iter().any(|x| t.pids.contains(x)));
            // nginx is already in the map by its sites, and sshd carries what others send.
            let who = who.filter(|i| !matches!(self.processes[*i].program.as_str(), "nginx" | "sshd"));
            seen.extend(who.map(|i| (Owner::Process(i), t.to.0, t.to.1)));
        }
        let mut uses: HashSet<(Owner, &str)> = HashSet::new();
        for (from, ip, port) in seen {
            let at = if let Owner::Container(i) = from { Some(i) } else { None };
            let to = match self.dest(at, &ip.to_string(), port) {
                Dest::Inside(i, _) => Owner::Container(i),
                Dest::Host(ip, port) => match self.ports.iter_mut().find(|p| p.port == port && p.takes(ip)) {
                    Some(p) => {
                        p.talked = true;
                        p.owner
                    }
                    None => continue,
                },
                _ => continue,
            };
            uses.extend(self.base(to).map(|b| (from, b)));
            if let (true, Some(a), Some(b)) = (from != to, self.owner(from), self.owner(to)) {
                self.join(&a, &b, Sure::Seen, say("Connected now", &[]));
            }
        }
        let all = &self.seen.containers;
        for (i, c) in all.iter().enumerate().filter(|(_, c)| known::database_image(&c.image).is_none()) {
            let near: Vec<_> = all.iter().enumerate().filter_map(|(j, d)| Some((j, d, c.shared(d)?))).collect();
            let bases = near.iter().copied().filter(|(_, d, _)| known::database_image(&d.image).is_some());
            let free = bases.filter(|(j, ..)| {
                self.base(Owner::Container(*j)).is_some_and(|b| !uses.contains(&(Owner::Container(i), b)))
            });
            let (own, others): (Vec<_>, Vec<_>) =
                free.partition(|(_, d, _)| !c.project.is_empty() && d.project == c.project);
            // Many projects in one network do not say who uses what.
            let likely = if !own.is_empty() {
                own
            } else if others.len() == 1 {
                others
            } else {
                vec![]
            };
            let likely: Vec<_> = likely.into_iter().map(|(j, _, n)| (j, n.to_string())).collect();
            for (j, net) in likely {
                if let (Some(a), Some(b)) = (self.owner(Owner::Container(i)), self.owner(Owner::Container(j))) {
                    let why = say("Both are in the Docker network {0}, but no connection was seen now", &[&net]);
                    self.join(&a, &b, Sure::Guess, why);
                }
            }
        }
        for o in (0..all.len()).map(Owner::Container).chain((0..self.processes.len()).map(Owner::Process)) {
            if self.base(o).is_some() {
                self.owner(o);
            }
        }
    }

    /// Ports that nobody seems to need, and ports that the internet should not reach.
    fn loose(&mut self, webs: &[Web], more: bool, wall: Wall, ssh_port: u16) {
        if more {
            self.doubt(say(
                "Not every nginx of this server could be read as it works now, so no port is called left over",
                &[],
            ));
        }
        if self.seen.docker.is_some() || self.seen.lacks("boxes") {
            self.doubt(say("Not every container could be read, so no port is called left over", &[]));
        }
        if self.seen.lacks("talks") {
            self.doubt(say(
                "The connections of this moment could not be read whole, so no port is called left over",
                &[],
            ));
        }
        let mut told = vec![];
        let mut off: HashMap<u16, String> = HashMap::new();
        for f in webs.iter().filter(|w| w.at.is_none()).flat_map(|w| &w.files).filter(|f| !f.enabled) {
            for s in conf::sites(&f.text, &conf::upstreams(&f.text)) {
                for a in s.groups.iter().flatten() {
                    if let Address::Port { port, .. } = a {
                        off.insert(*port, f.path.clone());
                    }
                }
            }
        }
        let linked: HashSet<&str> = self.map.edges.iter().map(|e| e.to.as_str()).collect();
        let linked: HashSet<String> = linked.into_iter().map(String::from).collect();
        let used: HashSet<Owner> = self.ports.iter().filter(|p| p.used || p.talked).map(|p| p.owner).collect();
        for i in 0..self.ports.len() {
            let p = &self.ports[i];
            let (port, owner, docker, name) = (p.port, p.owner, p.docker, self.name(p.owner));
            let base = self.base(owner);
            let expected = port == ssh_port
                || known::is_service_port(port)
                || p.inner.is_some_and(known::is_service_port) && !matches!(p.inner, Some(80 | 443))
                || match owner {
                    Owner::Process(i) => known::is_service(&self.processes[i].program),
                    Owner::Container(c) => webs.iter().any(|w| w.at.as_ref() == Some(&self.seen.containers[c].name)),
                    Owner::Unknown => true,
                };
            let exposed = p.faces_out() && (docker || wall.and_then(|w| known::lets_in(w, port)) == Some(true));
            let link = match owner {
                Owner::Container(c) if docker => Some(Link::Container { name: self.seen.containers[c].name.clone() }),
                _ => Some(Link::Firewall),
            };
            let n = port.to_string();
            let how = if docker {
                say("Docker opens the ports that it publishes without asking the firewall. Publish it as 127.0.0.1:{0} in the compose file and create the container again.", &[&n])
            } else {
                say("Close it in the firewall, or make the program listen only on 127.0.0.1.", &[])
            };
            let own = self.port_node(i);
            if let (Some(_), true) = (base, exposed) {
                let what = say("The database {0} can be reached from the internet on port {1}", &[&name, &n]);
                self.found(format!("open:{n}:{name}"), Level::Bad, what, how, vec![own.id.clone()], link);
            } else if p.used && exposed && !known::is_service_port(port) && !matches!(owner, Owner::Unknown) {
                let what =
                    say("Port {0} of {1} can be reached from the internet, and only nginx should use it", &[&n, &name]);
                self.found(format!("open:{n}:{name}"), Level::Warn, what, how, vec![own.id.clone()], link);
            } else if webs.is_empty() && !expected {
                // Without sites there is nothing to compare with, but the ports are still worth seeing.
            } else if webs.is_empty()
                || base.is_some()
                || expected
                || used.contains(&owner)
                || self.seen.busy.contains(&port)
            {
                continue;
            } else {
                let id = match owner {
                    Owner::Container(c) => format!("c:{}", self.seen.containers[c].name),
                    _ => String::new(),
                };
                if linked.contains(&id) {
                    continue;
                }
                let away = self.away.iter().find(|a| a.1 == port).map(|a| {
                    say("nginx sends visitors to {0}, which may be this same server, so that port is not called left over", &[&a.0])
                });
                let doubts: Vec<Said> = self.doubts.iter().cloned().chain(away).collect();
                if doubts.is_empty() {
                    let what = say("Nobody seems to use port {0} of {1}", &[&n, &name]);
                    let why = match off.get(&port) {
                    Some(file) => say("Only a site that is turned off sends visitors there: {0}. If it is not coming back, the program can be stopped too.", &[file]),
                    None if exposed => say("No site of nginx sends visitors there and nobody is connected now, and it can be reached from the internet. If you do not open it by its port, it may be left over.", &[]),
                    None => say("No site of nginx sends visitors there and nobody is connected now. If you do not use it in another way, it may be left over.", &[]),
                };
                    self.found(format!("orphan:{n}:{name}"), Level::Info, what, why, vec![own.id.clone()], link);
                }
                told.extend(doubts);
            }
            let id = self.add(own);
            if let Some(o) = self.owner(owner) {
                let why = if docker { "Docker publishes this port" } else { "It is listening now" };
                self.join(&id, &o, Sure::Seen, say(why, &[]));
            }
        }
        // Only when it left something out. The first reasons are enough.
        for why in told {
            if self.map.notes.len() < 5 && !self.map.notes.contains(&why) {
                self.map.notes.push(why);
            }
        }
    }
}

/// The address that says whether the site answers. HTTPS first, because HTTP is often only a redirect.
fn first_ask(s: &Site, id: &str, at: Option<String>) -> Option<super::Ask> {
    let real = |n: &&String| {
        !n.is_empty()
            && n.len() < 254
            && n.chars().all(|c| c.is_ascii_alphanumeric() || ".-_".contains(c))
            && !n.starts_with(['.', '-'])
    };
    let names: Vec<String> = s.names.iter().filter(real).cloned().collect();
    let (port, tls) = s.listens.iter().find(|l| l.1).or(s.listens.first()).copied()?;
    (!s.stream && !names.is_empty()).then(|| super::Ask { site: id.into(), names, port, tls, at })
}

/// `more` is that some nginx could not be read.
pub fn build(seen: &Seen, webs: &[Web], more: bool, wall: Wall, ssh_port: u16) -> Map {
    let mut b = Builder::new(seen);
    for w in webs {
        b.sites(w);
    }
    b.talks();
    b.loose(webs, more, wall, ssh_port);
    let mut map = b.map;
    for n in &mut map.nodes {
        n.facts.retain(|f| !f.1.is_empty());
    }
    map.findings.sort_by_key(|f| f.level);
    map
}
