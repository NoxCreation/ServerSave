//! The map of a server over a real OpenSSH, with imitations of ss, docker, nginx, the DNS and curl.
mod common;
use common::*;
use serversave_core::{
    engine::Engine,
    map::{check, overview, Kind, Level, Link, Map, Place, Sure},
    secrets::MemorySecrets,
    ssh::{probe, Ssh},
};
use std::{collections::BTreeMap, fs, path::Path, sync::Arc};

const LISTEN: &str = r#"LISTEN 0 511 0.0.0.0:80 0.0.0.0:* users:(("nginx",pid=10,fd=6))
LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=11,fd=3))
LISTEN 0 4096 127.0.0.1:3000 0.0.0.0:* users:(("docker-proxy",pid=20,fd=4))
LISTEN 0 4096 0.0.0.0:3306 0.0.0.0:* users:(("docker-proxy",pid=21,fd=4))
LISTEN 0 511 127.0.0.1:3005 0.0.0.0:* users:(("node",pid=30,fd=18))
LISTEN 0 511 127.0.0.1:3009 0.0.0.0:* users:(("node",pid=31,fd=18))
LISTEN 0 244 127.0.0.1:5432 0.0.0.0:* users:(("postgres",pid=50,fd=5))
"#;

fn site(name: &str, to: &str) -> String {
    format!("server {{\n    listen 80;\n    server_name {name};\n    location / {{ proxy_pass {to}; }}\n}}\n")
}

/// Every file of a folder with its content.
fn tree(at: &Path, all: &mut BTreeMap<String, Vec<u8>>) {
    for e in fs::read_dir(at).unwrap().flatten() {
        let p = e.path();
        if p.is_dir() {
            tree(&p, all);
        } else {
            all.insert(p.display().to_string(), fs::read(&p).unwrap_or_default());
        }
    }
}

struct World {
    ssh: Arc<Ssh>,
    place: Place,
    sshd: Sshd,
    _dir: tempfile::TempDir,
}

impl World {
    async fn start(tools: &[&str]) -> Self {
        let sshd = Sshd::start();
        let (d, base) = (sshd.dir.path().to_path_buf(), unix(sshd.dir.path()));
        for p in ["vps/nginx/conf.d", "proc/30", "proc/40/net", "proc/41/net", "etc"] {
            fs::create_dir_all(d.join(p)).unwrap();
        }
        fs::write(d.join("vps/nginx/nginx.conf"), format!("pid {base}/vps/nginx/pid;\nhttp {{}}\n")).unwrap();
        fs::write(d.join("vps/nginx/pid"), "self\n").unwrap();
        let sites = [
            ("shop.dev", "http://127.0.0.1:3000"),
            ("away.dev", "http://127.0.0.1:3005"),
            ("gone.dev", "http://127.0.0.1:3001"),
            ("old.dev", "http://127.0.0.1:4000"),
        ];
        for (n, to) in sites {
            fs::write(d.join(format!("vps/nginx/conf.d/{n}.conf")), site(n, to)).unwrap();
        }
        fs::write(d.join("listen"), LISTEN).unwrap();
        fs::write(d.join("proc/30/cgroup"), "0::/system.slice/away.service\n").unwrap();
        let tcp = "  sl  local_address rem_address   st\n   0: 00000000:0BB8 00000000:0000 0A 0\n   1: 020012AC:C350 030012AC:0CEA 01 0\n";
        fs::write(d.join("proc/40/net/tcp"), tcp).unwrap();
        fs::write(
            d.join("proc/41/net/tcp"),
            "  sl  local_address rem_address   st\n   0: 00000000:0CEA 00000000:0000 0A 0\n",
        )
        .unwrap();
        fs::remove_file(d.join("bin/docker")).unwrap();
        for t in tools {
            fs::write(d.join("bin").join(t), include_str!("fake-map.sh")).unwrap();
        }
        let dir = tempfile::tempdir().unwrap();
        let secrets = Arc::new(MemorySecrets::default());
        let engine =
            Engine::open(dir.path().join("cfg"), dir.path().join("copies"), secrets, Arc::new(|_| {})).unwrap();
        engine.save_server(sshd.server(Some(probe("127.0.0.1", sshd.port).await.unwrap()), vec![]), None).unwrap();
        let ssh = engine.ssh("s").await.unwrap();
        let mut place = Place { proc: format!("{base}/proc"), ..Default::default() };
        place.firewall.etc = format!("{base}/etc");
        Self { ssh, place, sshd, _dir: dir }
    }
    /// The map, checking that reading it leaves the server as it was.
    async fn map(&self) -> Map {
        let state = || {
            let mut all = BTreeMap::new();
            for p in ["vps", "etc", "proc", "bin"] {
                tree(&self.sshd.dir.path().join(p), &mut all);
            }
            all
        };
        let before = state();
        let m = overview(&self.ssh, 22, &self.place).await.unwrap();
        assert!(before == state(), "a map changes nothing");
        m
    }
}

fn found(m: &Map) -> Vec<&str> {
    m.findings.iter().map(|f| f.id.as_str()).collect()
}
fn edge(m: &Map, from: &str, to: &str) -> Option<Sure> {
    m.edges.iter().find(|e| e.from == from && e.to == to).map(|e| e.sure)
}

const ALL: [&str; 6] = ["id", "ip", "ss", "docker", "getent", "curl"];

#[tokio::test(flavor = "multi_thread")]
async fn from_the_domain_to_the_database() {
    let w = World::start(&ALL).await;
    let m = w.map().await;
    let site = m.edges.iter().find(|e| e.from == "d:shop.dev").unwrap().to.clone();
    let port = m.edges.iter().find(|e| e.from == site).unwrap().to.clone();
    assert!(port.starts_with("p:3000:"), "{port}");
    assert_eq!(edge(&m, &port, "c:api"), Some(Sure::Seen));
    // Seen in the connections of the container itself, not only in its network.
    assert_eq!(edge(&m, "c:api", "c:sql"), Some(Sure::Seen), "{:#?}", m.edges);
    assert!(m.nodes.iter().any(|n| n.id == "c:sql" && n.kind == Kind::Database));
    // A program without a container, known by its service.
    let node = m.nodes.iter().find(|n| n.id.starts_with("h:") && n.id.ends_with(":30")).unwrap();
    assert!(node.facts.iter().any(|(k, v)| *k == "Service" && v.contains("away")), "{node:?}");
    let pg = m.nodes.iter().find(|n| n.kind == Kind::Database && n.id.starts_with("h:")).unwrap();
    assert_eq!(edge(&m, &node.id, &pg.id), Some(Sure::Seen));

    let all = found(&m);
    let of = |part: &str| m.findings.iter().find(|f| f.id.contains(part)).unwrap_or_else(|| panic!("{part}: {all:?}"));
    let gone = of("gone.dev.conf");
    let its = matches!(&gone.link, Some(Link::Site { path, at: None }) if path.ends_with("gone.dev.conf"));
    assert!(gone.level == Level::Bad && its, "{gone:?}");
    let old = of("old.dev.conf");
    assert!(old.level == Level::Bad && old.link == Some(Link::Container { name: "old".into() }), "{old:?}");
    assert_eq!(of("open:3306").link, Some(Link::Container { name: "sql".into() }));
    assert!(of("orphan:3009").level != Level::Bad);
    assert_eq!(all.len(), 4, "{all:?}");

    let sent = serde_json::to_string(&m).unwrap();
    let calls = fs::read_to_string(w.sshd.dir.path().join("calls")).unwrap();
    assert!(!sent.contains("hunter2") && !calls.contains(".Env"), "{calls}");
    for l in calls.lines().filter_map(|l| l.strip_prefix("docker ")) {
        assert!(["ps ", "inspect --type container --format "].iter().any(|o| l.starts_with(o)), "docker {l}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn each_site_is_opened_and_each_domain_looked_for() {
    let w = World::start(&ALL).await;
    let m = w.map().await;
    let c = check(&w.ssh, "vps.dev", &m.asks).await.unwrap();
    let id = |part: &str| c.findings.iter().find(|f| f.id.starts_with(part)).unwrap_or_else(|| panic!("{part}: {c:?}"));
    assert_eq!(c.answers.iter().filter(|a| a.1 == 200).count(), 2, "{c:?}");
    let bad: Vec<_> = c.findings.iter().filter(|f| f.id.starts_with("answer:")).map(|f| f.id.clone()).collect();
    assert!(bad.len() == 2 && bad.iter().any(|b| b.contains("gone.dev")) && bad.iter().any(|b| b.contains("old.dev")));
    assert_eq!(id("dns:away.dev").what.args[1], "198.51.100.7");
    assert_eq!(id("dns:gone.dev").nodes, ["d:gone.dev"]);
    assert!(!c.findings.iter().any(|f| f.id == "dns:shop.dev"), "{c:?}");

    // What comes from the screen does not become a command.
    let mut asks = m.asks.clone();
    asks.truncate(1);
    asks[0].names = vec!["-x$(touch pwned)".into(), "a;touch pwned".into()];
    let c = check(&w.ssh, "'; touch pwned; '", &asks).await.unwrap();
    assert!(c.findings.is_empty() && c.answers.is_empty());
    assert!(!w.sshd.dir.path().join("pwned").exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn what_is_missing_is_told_and_the_rest_is_shown() {
    let notes = |m: &Map| serde_json::to_string(&m.notes).unwrap();
    let w = World::start(&ALL).await;
    fs::write(w.sshd.dir.path().join("dead"), "").unwrap();
    let m = w.map().await;
    assert!(notes(&m).contains("Docker does not answer") && m.nodes.iter().any(|n| n.id == "d:shop.dev"));
    assert!(!found(&m).iter().any(|f| f.contains("shop.dev")), "its port is still listened on");

    // Without docker, nginx nor root.
    let w = World::start(&["ip", "ss"]).await;
    fs::remove_file(w.sshd.dir.path().join("bin/nginx")).unwrap();
    let m = w.map().await;
    assert!(notes(&m).contains("Without root") && notes(&m).contains("No nginx was found"), "{:?}", m.notes);
    assert!(!notes(&m).contains("Docker does not"));
    assert!(m.nodes.iter().any(|n| n.kind == Kind::Port), "{:?}", m.nodes);
    assert!(!found(&m).iter().any(|f| f.starts_with("orphan:")), "nothing is left over without sites to compare");

    // Not even ss.
    let w = World::start(&[]).await;
    let m = w.map().await;
    assert!(notes(&m).contains("The ports of this server could not be read"), "{:?}", m.notes);
    assert!(m.nodes.iter().any(|n| n.id == "d:gone.dev"));
    assert!(m.findings.is_empty(), "nobody knows whether they work: {:?}", found(&m));
}

/// "Nobody uses this port" needs to have read everything that could use it.
#[tokio::test(flavor = "multi_thread")]
async fn a_port_is_not_left_over_when_something_was_not_read() {
    let w = World::start(&ALL).await;
    let at = |p: &str| w.sshd.dir.path().join(p);
    let orphans = |m: &Map| found(m).iter().filter(|f| f.starts_with("orphan:")).count();
    let told = |m: &Map, why: &str| m.notes.iter().any(|n| n.text.contains("left over") && n.to_string().contains(why));
    let m = w.map().await;
    assert!(orphans(&m) == 1 && !told(&m, ""), "{:?}", m.notes);

    let conf = "server {\n    listen 80;\n    server_name var.dev;\n    location / { proxy_pass http://$app; }\n}\nmap $host $app {\n    default 127.0.0.1:3009;\n}\n";
    fs::write(at("vps/nginx/conf.d/var.dev.conf"), conf).unwrap();
    let m = w.map().await;
    assert!(orphans(&m) == 0 && told(&m, "$app"), "{:?} {:?}", found(&m), m.notes);
    // The port is still there to be seen.
    assert!(m.nodes.iter().any(|n| n.id.starts_with("p:3009:")));
    fs::remove_file(at("vps/nginx/conf.d/var.dev.conf")).unwrap();

    // A piece of a site that is in another file, without a name of its own.
    fs::create_dir_all(at("vps/nginx/other")).unwrap();
    fs::write(at("vps/nginx/other/app.inc"), "location /a { proxy_pass http://127.0.0.1:3009; }\n").unwrap();
    let m = w.map().await;
    assert!(orphans(&m) == 0 && told(&m, "app.inc"), "{:?} {:?}", found(&m), m.notes);
    // One that sends nobody anywhere hides nothing.
    fs::write(at("vps/nginx/other/app.inc"), "# proxy_pass http://x;\nproxy_pass_header Server;\n").unwrap();
    assert_eq!(orphans(&w.map().await), 1);

    // An nginx in a container without a shell, Docker that does not answer, a list of containers that is
    // not whole, and connections that could not be read.
    for flag in ["edge", "dead", "partial", "mute"] {
        fs::write(at(flag), "").unwrap();
        let m = w.map().await;
        assert!(orphans(&m) == 0 && told(&m, ""), "{flag}: {:?} {:?}", found(&m), m.notes);
        fs::remove_file(at(flag)).unwrap();
    }
    assert_eq!(orphans(&w.map().await), 1);

    // An nginx that is there and could not be read is not one that is missing.
    fs::remove_file(at("bin/nginx")).unwrap();
    fs::write(at("edge"), "").unwrap();
    let m = w.map().await;
    assert!(!m.notes.iter().any(|n| n.text.contains("No nginx was found")), "{:?}", m.notes);
}
