use super::*;
use crate::firewall::{Group, Kind as Fw, Policy};
use base64::{prelude::BASE64_STANDARD, Engine as _};
use serde_json::json;

/// The server of the tests, written as `read.sh` tells it.
#[derive(Default)]
struct Server(String);

impl Server {
    fn new(ss: &str) -> Self {
        Self::default().put("root -").say("own", "127.0.0.1\n203.0.113.9\n172.17.0.1\n172.18.0.1").say("ss", ss)
    }
    fn put(mut self, line: &str) -> Self {
        self.0 += &format!("{line}\n");
        self
    }
    fn say(self, word: &str, text: &str) -> Self {
        self.put(&format!("{word} {}", BASE64_STANDARD.encode(text)))
    }
    /// `ports` as `8080:80` or `127.0.0.1:8080:80`, and `nets` as `shop=172.18.0.2`.
    fn container(self, name: &str, image: &str, state: &str, ports: &[&str], nets: &[&str], project: &str) -> Self {
        let mut binds = serde_json::Map::new();
        for p in ports {
            let (rest, inner) = p.rsplit_once(':').unwrap();
            let (ip, port) = rest.rsplit_once(':').unwrap_or(("0.0.0.0", rest));
            binds.insert(format!("{inner}/tcp"), json!([{ "HostIp": ip, "HostPort": port }]));
        }
        let running = state == "running";
        let net = |n: &&str| {
            let (net, ip) = n.split_once('=').unwrap();
            let gateway = if running { "172.18.0.1" } else { "" };
            let ip = if running { ip } else { "" };
            (
                net.to_string(),
                json!({ "IPAddress": ip, "Gateway": gateway, "IPPrefixLen": 16, "Aliases": [name], "GlobalIPv6Address": "" }),
            )
        };
        let pid = if running { 1000 + name.len() + name.bytes().map(usize::from).sum::<usize>() } else { 0 };
        let v = json!({ "id": id(name), "name": format!("/{name}"), "image": image, "state": state, "pid": pid, "mode": "bridge", "bindings": binds,
            "ports": if running { json!(binds) } else { json!({}) }, "networks": nets.iter().map(net).collect::<serde_json::Map<_, _>>(), "project": project, "service": name });
        self.say("box", &v.to_string())
    }
    fn inside(self, name: &str, text: &str) -> Self {
        let pid = 1000 + name.len() + name.bytes().map(usize::from).sum::<usize>();
        self.say(&format!("inside {pid}"), text)
    }
    fn map(&self, sites: &[(&str, &str)]) -> Map {
        self.with(&[web(None, sites)], None)
    }
    fn with(&self, webs: &[Web], wall: graph::Wall) -> Map {
        graph::build(&seen::read(&self.0), webs, false, wall, 2222)
    }
}

fn id(name: &str) -> String {
    let hex: String = name.bytes().map(|b| format!("{b:02x}")).collect();
    format!("{hex:0<64}")
}

fn web(at: Option<&str>, sites: &[(&str, &str)]) -> Web {
    let file = |(path, text): &(&str, &str)| nginx::File {
        kind: "site".into(),
        enabled: !path.ends_with(".disabled"),
        path: path.to_string(),
        text: text.to_string(),
        seal: String::new(),
    };
    Web { at: at.map(String::from), running: true, files: sites.iter().map(file).collect(), unread: at.map(|_| vec![]) }
}

fn line(address: &str, users: &str) -> String {
    format!("LISTEN 0 511 {address} 0.0.0.0:* {users}\n")
}
fn users(program: &str, pid: u32) -> String {
    format!("users:((\"{program}\",pid={pid},fd=3))")
}
fn site(name: &str, to: &str) -> String {
    format!("server {{ listen 80; server_name {name}; location / {{ proxy_pass {to}; }} }}")
}

impl Map {
    fn edge(&self, from: &str, to: &str) -> Option<Sure> {
        self.edges.iter().find(|e| e.from == from && e.to == to).map(|e| e.sure)
    }
    fn has(&self, id: &str) -> bool {
        self.nodes.iter().any(|n| n.id == id)
    }
    fn found(&self) -> Vec<String> {
        self.findings.iter().map(|f| f.what.to_string()).collect()
    }
}

const NGINX: &str = "LISTEN 0 511 0.0.0.0:80 0.0.0.0:* users:((\"nginx\",pid=5,fd=6),(\"nginx\",pid=6,fd=6))\n";

#[test]
fn a_visit_is_followed_from_the_domain_to_the_database() {
    let ss = NGINX.to_string()
        + &line("127.0.0.1:3000", &users("docker-proxy", 70))
        + &line("127.0.0.1:4000", &users("node", 80));
    let s = Server::new(&ss)
        .container("api", "shop/api:1", "running", &["127.0.0.1:3000:8080"], &["shop=172.18.0.2"], "shop")
        .container("db", "postgres:16", "running", &[], &["shop=172.18.0.3"], "shop")
        .container("cache", "redis:7", "running", &[], &["shop=172.18.0.4"], "shop")
        .inside("api", "L 00000000:1F90\nC 030012AC:1538")
        .say("talks", "out 172.18.0.4:6379 users:((\"node\",pid=80,fd=20))");
    let m = s.map(&[
        ("/etc/nginx/conf.d/shop.conf", &site("shop.dev www.shop.dev", "http://127.0.0.1:3000")),
        ("/etc/nginx/conf.d/b.conf", &site("b.dev", "http://localhost:4000/")),
    ]);
    let shop = "s::/etc/nginx/conf.d/shop.conf:0";
    assert_eq!(m.edge("d:shop.dev", shop), Some(Sure::Written));
    assert_eq!(m.edge("d:www.shop.dev", shop), Some(Sure::Written));
    assert_eq!(m.edge(shop, "p:3000:api"), Some(Sure::Written));
    assert_eq!(m.edge("p:3000:api", "c:api"), Some(Sure::Seen));
    // Seen connected, against only being in the same network.
    assert_eq!(m.edge("c:api", "c:db"), Some(Sure::Seen));
    assert_eq!(m.edge("c:api", "c:cache"), Some(Sure::Guess));
    // A program of the server, connected to a container.
    assert_eq!(m.edge("p:4000:node", "h:node:80"), Some(Sure::Seen));
    assert_eq!(m.edge("h:node:80", "c:cache"), Some(Sure::Seen));
    assert_eq!(m.nodes.iter().filter(|n| n.kind == Kind::Database).count(), 2);
    assert!(m.findings.is_empty(), "{:?}", m.found());
    assert_eq!(m.asks.len(), 2);
}

#[test]
fn each_broken_way_says_what_is_wrong() {
    let s = Server::new(&(NGINX.to_string() + &line("172.17.0.1:3100", &users("node", 81))))
        .put("docker ok")
        .say("sockets", "/run/php/a.sock users:((\"php-fpm\",pid=9,fd=1))")
        .container("old", "old:1", "exited", &["127.0.0.1:3001:80"], &["web=x"], "")
        .container("quiet", "q:1", "running", &["127.0.0.1:3002:80"], &["web=172.18.0.5"], "")
        .container("selfish", "s:1", "running", &["127.0.0.1:3003:80"], &["web=172.18.0.6"], "")
        .inside("quiet", "L 00000000:1F90")
        .inside("selfish", "L 0100007F:0050");
    let of = |to: &str| {
        let m = s.map(&[("/a.conf", &site("a.dev", to))]);
        assert!(
            m.findings.iter().all(|f| f.level != Level::Bad || f.nodes[0] == "s::/a.conf:0" && m.has(&f.nodes[1])),
            "{to}"
        );
        m.findings
            .into_iter()
            .filter(|f| f.id.starts_with("site:"))
            .map(|f| (f.what.to_string(), f.link))
            .collect::<Vec<_>>()
    };
    let one = |to: &str| {
        let mut all = of(to);
        assert_eq!(all.len(), 1, "{to}: {all:?}");
        all.remove(0)
    };
    let file = Some(Link::Site { path: "/a.conf".into(), at: None });
    let container = |n: &str| Some(Link::Container { name: n.into() });
    assert_eq!(
        one("http://127.0.0.1:3000"),
        ("a.dev sends visitors to 127.0.0.1:3000, where nothing listens".into(), file.clone())
    );
    // It listens, but on another address.
    assert_eq!(one("http://127.0.0.1:3100").1, file);
    assert_eq!(
        one("http://127.0.0.1:3001"),
        ("a.dev needs the container old, which is not running".into(), container("old"))
    );
    assert_eq!(
        one("http://127.0.0.1:3002"),
        ("a.dev arrives at the container quiet, but nothing listens on its port 80".into(), container("quiet"))
    );
    assert!(one("http://127.0.0.1:3003")
        .0
        .starts_with("The container selfish only accepts connections from itself on port 80"));
    assert!(one("http://172.18.0.77:80").0.contains("an address that no container has"));
    assert!(one("http://unix:/run/gone.sock:/").0.contains("/run/gone.sock"));
    // What is outside, or only nginx knows, is not a problem.
    for fine in [
        "http://unix:/run/php/a.sock",
        "https://api.example.com",
        "http://$host:1",
        "http://172.17.0.1:3100",
        "http://10.9.9.9:1",
    ] {
        assert_eq!(of(fine), [], "{fine}");
    }
}

#[test]
fn one_of_several_addresses_down_is_only_a_warning() {
    let s = Server::new(&(NGINX.to_string() + &line("127.0.0.1:3000", &users("node", 80))));
    let text =
        "upstream app { server 127.0.0.1:3000; server 127.0.0.1:3001; }".to_string() + &site("a.dev", "http://app");
    let m = s.map(&[("/a.conf", &text)]);
    assert_eq!(m.findings.iter().map(|f| f.level).collect::<Vec<_>>(), [Level::Warn]);
}

#[test]
fn nothing_is_claimed_about_what_could_not_be_read() {
    // Neither ss nor docker.
    let s = Server::default().put("docker none");
    let m = s.map(&[("/a.conf", &site("a.dev", "http://127.0.0.1:3000"))]);
    assert!(m.findings.is_empty() && m.has("p:3000:"));
    // Without root there are no names, and a port without a name is not called an orphan.
    let s = Server::default().say("ss", &line("0.0.0.0:9000", ""));
    assert!(s.map(&[("/a.conf", "")]).findings.is_empty());
    // Without nginx, everything would look like an orphan.
    let s = Server::new(&line("127.0.0.1:9000", &users("node", 1)));
    assert!(s.with(&[], None).findings.is_empty());
}

#[test]
fn only_what_nobody_uses_is_an_orphan() {
    let ss = [
        NGINX.to_string(),
        line("127.0.0.1:9100", &users("node", 1)),
        line("127.0.0.1:9101", &users("node", 2)),
        line("127.0.0.1:9102", &users("node", 3)),
        line("127.0.0.1:9229", &users("node", 3)),
        line("0.0.0.0:2222", &users("something", 4)),
        line("127.0.0.53%lo:53", &users("systemd-resolve", 7)),
        line("127.0.0.1:5432", &users("postgres", 8)),
        line("0.0.0.0:25", &users("master", 9)),
        line("127.0.0.1:46223", &users("containerd", 10)),
        line("*:9090", &users("systemd", 1000)),
        line("0.0.0.0:8443", ""),
    ]
    .concat();
    let s = Server::new(&ss)
        .say("talks", "in 9101\nin 22")
        .inside("mail", "L 00000000:008F")
        .inside("old", "L 00000000:0050")
        .inside("used", "L 00000000:0050")
        .container("mail", "billionmail/dovecot:1", "running", &["143:143", "8993:993"], &["m=172.18.0.8"], "mail")
        .container("old", "old/app:1", "running", &["127.0.0.1:7000:80"], &["o=172.18.0.9"], "")
        .container("used", "used/app:1", "running", &["127.0.0.1:7001:80"], &["o=172.18.0.10"], "")
        .container("front", "front:1", "running", &[], &["o=172.18.0.11"], "")
        .inside("front", "C 0A0012AC:0050");
    let c = site("c.dev", "http://127.0.0.1:9102");
    let off = site("off.dev", "http://127.0.0.1:9100");
    let m = s.map(&[("/c.conf", &c), ("/off.conf.disabled", &off)]);
    let mut found = m.found();
    found.sort();
    assert_eq!(found, ["Nobody seems to use port 7000 of old", "Nobody seems to use port 9100 of node"]);
    assert!(m.findings.iter().all(|f| f.level == Level::Info));
    let why = &m.findings.iter().find(|f| f.id.starts_with("orphan:9100")).unwrap().why;
    assert!(why.to_string().contains("/off.conf.disabled"));
    assert_eq!(m.edge("c:front", "c:used"), Some(Sure::Seen));

    // Each thing that is not known leaves them out, with its reason, and the ports are still shown.
    let orphans = |m: &Map| m.findings.iter().filter(|f| f.id.starts_with("orphan:")).count();
    let site = |extra: &str| format!("{c} server {{ server_name x.dev; {extra} }}");
    for (extra, why) in [
        ("include snippets/x.conf;", "includes others"),
        ("proxy_pass http://$to;", "$to"),
        ("proxy_pass http://app;", "could not follow"),
        ("content_by_lua_block { x }", "A program inside nginx"),
    ] {
        let m = s.map(&[("/c.conf", &site(extra))]);
        let told = m.notes.iter().any(|n| n.to_string().contains(why));
        assert!(orphans(&m) == 0 && told && m.has("p:9100:node"), "{extra}: {:?} {:?}", m.found(), m.notes);
    }
    // A name that can be of this server leaves out only its port.
    let m = s.map(&[("/c.conf", &site("proxy_pass http://api.x.dev:9100;"))]);
    assert_eq!(m.found(), ["Nobody seems to use port 7000 of old"]);
    assert!(m.notes.len() == 1 && m.notes[0].to_string().contains("api.x.dev:9100"), "{:?}", m.notes);
    for cut in ["talks", "boxes"] {
        let s = Server(s.0.clone()).put(&format!("cut {cut}"));
        assert!(orphans(&s.map(&[("/c.conf", &c)])) == 0, "{cut}");
    }
    let whole = seen::read(&s.0);
    assert_eq!(orphans(&graph::build(&whole, &[web(None, &[("/c.conf", &c)])], true, None, 2222)), 0);
}

#[test]
fn a_list_that_is_not_whole_accuses_nobody() {
    let base = Server::new(NGINX).say("sockets", "/run/a.sock x").container(
        "api",
        "api:1",
        "running",
        &[],
        &["web=172.18.0.3"],
        "",
    );
    let count = |s: &Server, to: &str| s.map(&[("/a.conf", &site("a.dev", to))]).findings.len();
    for (list, to) in [
        ("listen", "http://127.0.0.1:3000"),
        ("sockets", "http://unix:/run/b.sock"),
        ("boxes", "http://172.18.0.77:80"),
    ] {
        assert_eq!(count(&base, to), 1, "{list}");
        assert_eq!(count(&Server(base.0.clone()).put(&format!("cut {list}")), to), 0, "{list}");
    }
}

#[test]
fn an_open_port_is_told_only_when_the_firewall_lets_it_in() {
    let ss = NGINX.to_string()
        + &line("0.0.0.0:3000", &users("node", 1))
        + &line("0.0.0.0:5432", &users("postgres", 2))
        + &line("127.0.0.1:6379", &users("redis-server", 3));
    let s = Server::new(&ss).container("api", "api:1", "running", &["3005:80"], &["a=172.18.0.2"], "").container(
        "sql",
        "mysql:8",
        "running",
        &["3306:3306"],
        &["b=172.18.0.3"],
        "",
    );
    let text = site("a.dev", "http://127.0.0.1:3000") + &site("b.dev", "http://127.0.0.1:3005");
    let wall = |value: &str| {
        vec![Group {
            policies: vec![Policy { id: "incoming".into(), value: value.into(), options: vec![] }],
            ..Default::default()
        }]
    };
    let of = |value: &str| {
        let groups = wall(value);
        let m = s.with(&[web(None, &[("/a.conf", &text)])], Some(&[(Fw::Ufw, &groups[..])]));
        m.findings.iter().map(|f| (f.id.clone(), f.level, f.link.clone().unwrap())).collect::<Vec<_>>()
    };
    let container = |n: &str| Link::Container { name: n.into() };
    // Docker does not ask the firewall.
    let docker = [
        ("open:3306:sql".to_string(), Level::Bad, container("sql")),
        ("open:3005:api".into(), Level::Warn, container("api")),
    ];
    assert_eq!(of("deny"), docker);
    let all = of("allow");
    assert_eq!(all.len(), 4);
    assert!(all.contains(&("open:5432:postgres".into(), Level::Bad, Link::Firewall)));
    assert!(all.contains(&("open:3000:node".into(), Level::Warn, Link::Firewall)));
}

#[test]
fn an_nginx_inside_a_container_follows_the_names_of_docker() {
    let s = Server::new(&line("0.0.0.0:80", &users("docker-proxy", 1)))
        .container("proxy", "nginx:1", "running", &["80:80"], &["web=172.18.0.2"], "")
        .container("api", "api:1", "running", &[], &["web=172.18.0.3"], "")
        .container("far", "far:1", "running", &[], &["other=172.19.0.3"], "")
        .container("front", "nginx:1", "running", &[], &["web=172.18.0.4"], "")
        .inside("api", "L 00000000:0BB8")
        .inside("front", "L 00000000:0050")
        .inside("proxy", "L 00000000:0050");
    let outer = site("a.dev", "http://api:3000")
        + &site("b.dev", "http://far:3000")
        + &site("c.dev", "http://front")
        + &site("d.dev", "http://nobody:1")
        + &site("e.dev", "http://localhost:9");
    let webs =
        [web(Some("proxy"), &[("/p.conf", &outer)]), web(Some("front"), &[("/f.conf", &site("_", "http://api:3000"))])];
    let m = s.with(&webs, None);
    assert_eq!(m.edge("i:3000:api", "c:api"), Some(Sure::Seen));
    // Behind another one, the way goes on.
    assert_eq!(m.edge("c:front", "c:api"), Some(Sure::Written));
    assert!(!m.nodes.iter().any(|n| n.id.contains("/f.conf")));
    let found = m.found();
    assert_eq!(found.len(), 3, "{found:?}");
    assert!(found.contains(&"b.dev looks for the container far, which is not in its network".into()));
    assert!(found.contains(&"d.dev looks for the container nobody, which is not in its network".into()));
    assert_eq!(m.asks[0].at.as_deref(), Some("proxy"));
}

#[test]
fn a_network_of_many_projects_says_nothing_about_databases() {
    let mut s = Server::new(NGINX).container("app", "app:1", "running", &[], &["web=172.18.0.2"], "one");
    for (i, n) in ["db1", "db2"].iter().enumerate() {
        s = s.container(n, "postgres:16", "running", &[], &[&format!("web=172.18.0.{}", i + 3)], n);
    }
    let m = s.map(&[]);
    assert!(m.edges.is_empty() && m.has("c:db1") && m.has("c:db2"));
}

#[test]
fn a_domain_is_astray_only_when_it_is_certain() {
    let ip = |s: &str| s.parse::<IpAddr>().unwrap();
    let own = [ip("203.0.113.9")];
    let found: Found = [
        ("here.dev", Some(vec![ip("203.0.113.9"), ip("2a02::9")])),
        ("cloud.dev", Some(vec![ip("104.21.3.4")])),
        ("local.dev", Some(vec![ip("127.0.1.1")])),
        ("far.dev", Some(vec![ip("198.51.100.7")])),
        ("none.dev", None),
    ]
    .into_iter()
    .map(|(n, a)| (n.to_string(), a))
    .collect();
    let of = |n: &str| astray(n, &own, &found).map(|s| s.0.to_string());
    for n in ["here.dev", "cloud.dev", "local.dev", "unknown.dev"] {
        assert_eq!(of(n), None, "{n}");
    }
    assert_eq!(of("far.dev").unwrap(), "far.dev points to 198.51.100.7, which is not this server");
    assert!(of("none.dev").is_some());
    // Without its public address there is nothing to compare with.
    assert!(astray("far.dev", &[], &found).is_none());
    let dead: Found = [("a.dev".to_string(), None), ("b.dev".to_string(), None)].into();
    assert!(astray("a.dev", &own, &dead).is_none());
}
