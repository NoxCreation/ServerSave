//! The live reading over a real OpenSSH server: what it measures, how it comes back and how it leaves.
mod common;
use common::*;
use serversave_core::{
    error::{AppError, Code, Result},
    monitor::{follow, Event, Facts, Plan, Sample},
    secrets::MemorySecrets,
    ssh::{probe as host_key, Ssh},
};
use std::{
    fs,
    future::Future,
    io::Write,
    path::Path,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::{
    sync::{mpsc, Notify},
    task::JoinHandle,
    time::timeout,
};
use tokio_util::sync::CancellationToken;

const V2: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const V1: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

struct Watching {
    events: mpsc::UnboundedReceiver<Event>,
    stop: CancellationToken,
    task: JoinHandle<()>,
}

fn watch<C, Fut>(connect: C, plan: Plan) -> Watching
where
    C: Fn() -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<Ssh>> + Send + 'static,
{
    let (tx, events) = mpsc::unbounded_channel();
    let stop = CancellationToken::new();
    let token = stop.clone();
    let task = tokio::spawn(async move { follow(connect, token, &plan, move |e| drop(tx.send(e))).await });
    Watching { events, stop, task }
}

impl Watching {
    async fn next(&mut self) -> Event {
        timeout(Duration::from_secs(90), self.events.recv()).await.expect("nothing arrives").expect("it ended")
    }
    async fn sample(&mut self) -> Sample {
        loop {
            match self.next().await {
                Event::Sample { sample } => return *sample,
                Event::Down { detail, .. } => panic!("lost: {detail}"),
                _ => {}
            }
        }
    }
    /// The first sample that has what is wanted.
    async fn until(&mut self, what: impl Fn(&Sample) -> bool) -> Sample {
        for _ in 0..20 {
            let s = self.sample().await;
            if what(&s) {
                return s;
            }
        }
        panic!("it never came");
    }
    async fn facts(&mut self, what: impl Fn(&Facts) -> bool) -> Facts {
        loop {
            match self.next().await {
                Event::Facts { facts } if what(&facts) => return *facts,
                Event::Down { detail, .. } => panic!("lost: {detail}"),
                _ => {}
            }
        }
    }
    async fn down(&mut self) -> (Code, String, Option<u64>) {
        loop {
            if let Event::Down { code, detail, retry_in } = self.next().await {
                return (code, detail, retry_in);
            }
        }
    }
}

/// The real scripts, with the folders that a test can write in place of those of the system.
fn plan(root: &str) -> Plan {
    let real = Plan::default();
    let moved = |s: &str| {
        s.replace("/sys/fs/cgroup", &format!("{root}/cgroup"))
            .replace("/var/log/", &format!("{root}/log/"))
            .replace("/var/lib/docker/containers", &format!("{root}/json"))
            .replace("/etc/letsencrypt/live", &format!("{root}/live"))
    };
    Plan {
        fast: moved(&real.fast).into(),
        slow: moved(&real.slow).into(),
        waits: vec![1],
        silence: Duration::from_secs(90),
    }
}

fn put(root: &Path, path: &str, text: &str) {
    let path = root.join(path);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, text).unwrap();
}
fn add(root: &Path, path: &str, text: &str) {
    fs::OpenOptions::new().append(true).open(root.join(path)).unwrap().write_all(text.as_bytes()).unwrap();
}
fn hit(status: u32) -> String {
    format!("203.0.113.7 - - [26/Dec/2026:10:00:00 +0000] \"GET /a?b=\\x22 HTTP/1.1\" {status} 612 \"-\" \"x\"\n")
}

/// Two containers, one in each version of the groups, and the logs of nginx.
fn fixtures(root: &Path) {
    let v2 = format!("cgroup/system.slice/docker-{V2}.scope");
    for (file, text) in [
        ("cgroup.procs", "999999\n999998\n"),
        ("cpu.stat", "usage_usec 1000\nuser_usec 1\n"),
        ("memory.current", "5000\n"),
        ("memory.max", "100000\n"),
        ("memory.stat", "anon 1\ninactive_file 1000\n"),
        ("memory.events", "low 0\noom_kill 3\n"),
        ("cpu.max", "50000 100000\n"),
        ("io.stat", "8:0 rbytes=100 wbytes=200 rios=1 wios=1\n8:16 rbytes=1 wbytes=2 rios=1 wios=1\n"),
        ("pids.current", "7\n"),
    ] {
        put(root, &format!("{v2}/{file}"), text);
    }
    for (file, text) in [
        ("memory/docker/ID/cgroup.procs", "999997\n"),
        ("memory/docker/ID/memory.usage_in_bytes", "9000\n"),
        ("memory/docker/ID/memory.limit_in_bytes", "9223372036854771712\n"),
        ("memory/docker/ID/memory.stat", "cache 1\ntotal_inactive_file 2000\n"),
        ("cpuacct/docker/ID/cpuacct.usage", "5000000\n"),
        ("pids/docker/ID/pids.current", "2\n"),
    ] {
        put(root, &format!("cgroup/{}", file.replace("ID", V1)), text);
    }
    // Something that is not a container.
    put(root, "cgroup/docker/buildx/cgroup.procs", "1\n");
    put(root, "log/nginx/access.log", &hit(200).repeat(500));
    put(root, "log/nginx/shop.access.log", "");
    put(root, "log/nginx/error.log", "one\ntwo\n");
    put(root, "log/nginx/$(touch bad)access.log", &hit(200));
}

async fn checks(w: &mut Watching, root: &Path) {
    let first = w.sample().await;
    let n = first.nginx.expect("nginx");
    assert_eq!((n.requests, n.source.as_str()), (0.0, "host"), "what was there before does not count");
    let c = first.containers.unwrap();
    assert_eq!(c.len(), 2, "{c:?}");
    let v2 = c.iter().find(|c| c.id == V2).unwrap();
    assert_eq!((v2.memory, v2.memory_limit, v2.cpu_limit), (Some(4000.0), Some(100000.0), Some(0.5)));
    assert_eq!((v2.killed, v2.pids, v2.cpu, v2.read), (Some(3.0), Some(7.0), Some(0.0), Some(0.0)));
    let v1 = c.iter().find(|c| c.id == V1).unwrap();
    assert_eq!((v1.memory, v1.limited, v1.pids, v1.read), (Some(7000.0), false, Some(2.0), None));
    assert!(v1.missing.contains_key("disk"));

    // Written in halves, and to two logs at once.
    let line = hit(502);
    add(root, "log/nginx/access.log", &format!("{}{}{}", hit(200), hit(404), &line[..40]));
    add(root, "log/nginx/shop.access.log", &hit(301));
    let error = "2026/12/26 10:00:00 [error] 7#7: *1 connect() failed\t<script>\n";
    add(root, "log/nginx/error.log", &(1..=7).map(|i| format!("{i} {error}")).collect::<String>());
    put(root, &format!("cgroup/system.slice/docker-{V2}.scope/cpu.stat"), "usage_usec 501000\n");
    let s = w.until(|s| s.nginx.as_ref().is_some_and(|n| n.requests > 0.0)).await;
    let n = s.nginx.unwrap();
    let count = n.classes.map(|c| (c * s.since).round());
    assert_eq!(count, [1.0, 1.0, 1.0, 0.0, 0.0], "the half line waits for the rest");
    let errors: Vec<_> = n.errors.iter().map(|e| (&e.text[..1], e.old)).collect();
    assert_eq!(errors, [("3", false), ("4", false), ("5", false), ("6", false), ("7", false)]);
    assert!(n.errors[0].text.ends_with("failed <script>"), "{}", n.errors[0].text);
    let cpu = s.containers.unwrap().iter().find(|c| c.id == V2).unwrap().cpu.unwrap();
    assert_eq!((cpu * s.since).round(), 50.0);
    add(root, "log/nginx/access.log", &line[40..]);
    let s = w.until(|s| s.nginx.as_ref().is_some_and(|n| n.requests > 0.0)).await;
    assert_eq!((s.nginx.unwrap().classes[3] * s.since).round(), 1.0);

    // Rotated: another file with the same name. Then emptied in place.
    fs::rename(root.join("log/nginx/access.log"), root.join("log/nginx/access.log.1")).unwrap();
    put(root, "log/nginx/access.log", &hit(200).repeat(3));
    let s = w.until(|s| s.nginx.as_ref().is_some_and(|n| n.requests > 0.0)).await;
    assert_eq!((s.nginx.unwrap().classes[0] * s.since).round(), 3.0);
    fs::write(root.join("log/nginx/access.log"), hit(500)).unwrap();
    let s = w.until(|s| s.nginx.as_ref().is_some_and(|n| n.classes[3] > 0.0)).await;
    assert_eq!((s.nginx.unwrap().requests * s.since).round(), 1.0);

    // Without logs it says why, and everything else goes on.
    fs::remove_dir_all(root.join("log/nginx")).unwrap();
    let s = w.until(|s| s.nginx.is_none()).await;
    assert_eq!(s.missing["nginx"].code, "no_log");
    assert!(s.cpu.total.is_some() && s.memory.total.is_some());
}

async fn direct(sshd: &Sshd) -> impl Fn() -> std::pin::Pin<Box<dyn Future<Output = Result<Ssh>> + Send>> {
    let server = sshd.server(Some(host_key("127.0.0.1", sshd.port).await.unwrap()), vec![]);
    move || {
        let server = server.clone();
        Box::pin(async move { Ssh::connect(&server, &MemorySecrets::default()).await })
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn reads_containers_and_logs_without_repeating_them() {
    let sshd = Sshd::start();
    let root = sshd.dir.path().join("x");
    fixtures(&root);
    let docker = format!(
        "#!/bin/sh\ncase $1 in\n\
         ps) echo '{V2}|running|Up 2 days (healthy)|nginx:1|web'; echo '{V1}|exited|Exited (1) 2 days ago|x|old one';;\n\
         inspect) echo '{V2}|2|2026-01-01T00:00:00.5Z|2025-01-01T00:00:00Z|0|false|always|0|shop';;\n\
         *) echo 'permission denied' >&2; exit 1;;\nesac\n"
    );
    fs::write(sshd.dir.path().join("bin/docker"), docker).unwrap();
    // Three connections that failed, of which one says it twice and another is from another day.
    let line = |min: i64, iso: bool, text: &str| {
        let at = chrono::Local::now() - chrono::Duration::minutes(min);
        let at = at.format(if iso { "%Y-%m-%dT%H:%M:%S%.6f%:z" } else { "%b %e %H:%M:%S" });
        format!("{at} vps {text}\n")
    };
    for iso in [false, true] {
        let log = [
            line(3000, iso, "sshd[1]: Failed password for root from 203.0.113.9 port 1 ssh2"),
            line(50, iso, "sshd[2]: Invalid user a from 9.9.9.9 port 1 from 203.0.113.7 port 2"),
            line(50, iso, "sshd[2]: Failed password for invalid user a from 203.0.113.7 port 2 ssh2"),
            line(49, iso, "sshd[2]: Connection closed by invalid user a 203.0.113.7 port 2 [preauth]"),
            line(
                40,
                iso,
                "sshd-session[3]: Connection closed by authenticating user root 2001:db8::1 port 3 [preauth]",
            ),
            line(
                39,
                iso,
                "sshd[4]: message repeated 3 times: [ Failed password for root from 203.0.113.7 port 4 ssh2]",
            ),
            line(30, iso, "sshd[5]: Accepted publickey for ana from 198.51.100.2 port 5 ssh2: ED25519 SHA256:x"),
            line(20, iso, "cron[6]: Failed password for root from 203.0.113.8 port 1 ssh2"),
        ];
        put(&root, "log/auth.log", &log.concat());
        let mut w = watch(direct(&sshd).await, plan(&unix(&root)));
        let a = w.facts(|f| f.attempts.is_some()).await.attempts.unwrap();
        assert_eq!((a.failed, a.at_least), (5, false));
        assert_eq!(a.addresses, [("203.0.113.7".to_string(), 4), ("2001:db8::1".into(), 1)]);
        assert_eq!(a.users, [("root".to_string(), 4), ("a".into(), 1)]);
        assert_eq!((a.accepted, a.entries[0].user.as_str(), a.entries[0].address.as_str()), (1, "ana", "198.51.100.2"));
        w.stop.cancel();
        w.task.await.unwrap();
    }
    let mut w = watch(direct(&sshd).await, plan(&unix(&root)));
    checks(&mut w, &root).await;
    let s = w.until(|s| s.containers.iter().flatten().any(|c| c.name == "web")).await;
    let c = s.containers.unwrap();
    let web = c.iter().find(|c| c.name == "web").unwrap();
    assert_eq!((web.health.as_str(), web.project.as_str(), web.restarts), ("healthy", "shop", Some(0)));
    assert!(web.cpu.is_some() && c.iter().any(|c| c.name == "old one" && c.state == "exited") && s.running == Some(1));
    assert!(!root.join("bad").exists() && !sshd.dir.path().join("bad").exists());
    w.stop.cancel();
    timeout(Duration::from_secs(5), w.task).await.expect("it does not stop").unwrap();
}

/// A way to the server that the test can cut.
struct Road {
    port: u16,
    open: Arc<AtomicBool>,
    cut: Arc<Notify>,
}
impl Road {
    async fn to(port: u16) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let road = Self {
            port: listener.local_addr().unwrap().port(),
            open: Arc::new(AtomicBool::new(true)),
            cut: Arc::default(),
        };
        let (open, cut) = (road.open.clone(), road.cut.clone());
        tokio::spawn(async move {
            while let Ok((mut a, _)) = listener.accept().await {
                if !open.load(Ordering::SeqCst) {
                    continue;
                }
                let cut = cut.clone();
                tokio::spawn(async move {
                    let mut b = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
                    tokio::select! { _ = tokio::io::copy_bidirectional(&mut a, &mut b) => {}, () = cut.notified() => {} }
                });
            }
        });
        road
    }
}

/// How many programs of the server name this folder.
async fn running(ssh: &Ssh, root: &str) -> usize {
    // The brackets keep the search from finding itself.
    let (head, last) = root.split_at(root.len() - 1);
    let find = format!("cat /proc/[0-9]*/cmdline 2>/dev/null | tr '\\0' '\\n' | grep -c '{head}[{last}]/cgroup'");
    ssh.exec(&find).await.unwrap().text().trim().parse().unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lost_connection_comes_back_and_leaving_ends_everything() {
    let sshd = Sshd::start();
    let road = Road::to(sshd.port).await;
    let mut server = sshd.server(Some(host_key("127.0.0.1", sshd.port).await.unwrap()), vec![]);
    let spare = Ssh::connect(&server, &MemorySecrets::default()).await.unwrap();
    server.port = road.port;
    let root = unix(&sshd.dir.path().join("x"));
    let connect = move || {
        let server = server.clone();
        async move { Ssh::connect(&server, &MemorySecrets::default()).await }
    };
    let mut w = watch(connect, plan(&root));
    assert!(matches!(w.next().await, Event::Up));
    w.sample().await;
    let f = w.facts(|f| f.mounts.is_some() || f.missing.contains_key("mounts")).await;
    assert!(f.host.is_some_and(|h| !h.kernel.is_empty()));
    assert!(running(&spare, &root).await > 0);

    road.open.store(false, Ordering::SeqCst);
    road.cut.notify_waiters();
    for _ in 0..2 {
        let (code, _, retry) = w.down().await;
        assert_eq!((code, retry), (Code::Network, Some(1)));
    }
    road.open.store(true, Ordering::SeqCst);
    while !matches!(w.next().await, Event::Up) {}
    w.sample().await;

    w.stop.cancel();
    timeout(Duration::from_secs(5), w.task).await.expect("it does not stop").unwrap();
    let mut left = 1;
    for _ in 0..40 {
        left = running(&spare, &root).await;
        if left == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    assert_eq!(left, 0, "the scripts stay on the server");
}

#[tokio::test(flavor = "multi_thread")]
async fn waits_longer_each_time_and_does_not_insist_when_refused() {
    assert_eq!(Plan::default().waits, [1, 2, 5, 10]);
    let fails = |code: Code| {
        let calls = Arc::new(AtomicUsize::new(0));
        let mine = calls.clone();
        let connect = move || {
            mine.fetch_add(1, Ordering::SeqCst);
            async move { Err(AppError::new(code, "no")) }
        };
        (watch(connect, Plan { waits: vec![0, 1, 2], ..Default::default() }), calls)
    };
    for code in [Code::Auth, Code::HostKeyChanged, Code::HostKeyUnknown, Code::NotFound] {
        let (mut w, calls) = fails(code);
        assert_eq!(w.down().await, (code, "no".into(), None));
        w.task.await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }
    let (mut w, _) = fails(Code::Network);
    let mut waits = vec![];
    for _ in 0..4 {
        waits.push(w.down().await.2.unwrap());
    }
    assert_eq!(waits, [0, 1, 2, 2]);
    // Also while it waits.
    w.stop.cancel();
    timeout(Duration::from_millis(500), w.task).await.unwrap().unwrap();

    let sshd = Sshd::start();
    let with = |fast: &'static str, silence| Plan {
        fast: fast.into(),
        slow: "exit 1".into(),
        waits: vec![0, 7],
        silence: Duration::from_secs(silence),
    };
    let mut w = watch(direct(&sshd).await, with("echo H 100 4096; sleep 30", 2));
    let (code, detail, _) = w.down().await;
    assert!(code == Code::Network && detail.contains("stopped answering"), "{detail}");
    w.stop.cancel();
    // A sample puts the wait back to the first one, and a script that ends is told with its words.
    let mut w =
        watch(direct(&sshd).await, with("printf 'T 1\\nZ 1\\nT 2\\nZ 2\\n'; echo 'awk: not found' >&2; exit 127", 60));
    for _ in 0..2 {
        assert_eq!(w.down().await, (Code::Remote, "awk: not found".into(), Some(0)));
    }
    w.stop.cancel();
}

/// Needs `MONITOR_LINUX`, a program that runs `sh -c SCRIPT` in a Linux. It takes the place of the shell of the
/// test server.
#[tokio::test(flavor = "multi_thread")]
#[ignore]
async fn real_linux() {
    let sshd = Sshd::start();
    fs::copy(std::env::var("MONITOR_LINUX").unwrap(), sshd.dir.path().join("bin/sh")).unwrap();
    let mut w = watch(direct(&sshd).await, Plan::default());
    let f = w.facts(|f| f.certificates.is_some() || f.missing.contains_key("certificates")).await;
    println!("{}", serde_json::to_string_pretty(&f).unwrap());
    let h = f.host.as_ref().unwrap();
    assert!(h.cores > 0 && !h.os.is_empty());
    assert!(f.mounts.as_ref().unwrap().iter().any(|m| m.path == "/" && m.inodes.is_some()));
    assert!(f.attempts.is_some() || f.missing.contains_key("attempts"));
    assert!(f.services.is_some() && f.upkeep.unwrap().failed_units.is_some());
    let mut last = w.sample().await;
    for _ in 0..5 {
        let s = w.sample().await;
        assert!((0.8..1.5).contains(&s.since), "{}", s.since);
        assert!(s.at > last.at);
        last = s;
    }
    println!("{}", serde_json::to_string_pretty(&last).unwrap());
    assert_eq!(last.cpu.cores.len() as u32, h.cores);
    assert!(last.cpu.total.is_some() && last.cpu.steal.is_some() && last.memory.swap_in.is_some());
    assert!(last.net.rx.is_some() && last.net.established.is_some() && last.disk.reads.is_some());
    assert!(last.processes.by_cpu.len() == 10 && last.processes.by_memory[0].memory > 0.0);
    w.stop.cancel();
    w.task.await.unwrap();
}
