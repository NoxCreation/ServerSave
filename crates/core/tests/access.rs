//! SSH access over a real OpenSSH server with two ports. Its configuration, its reloads and every connection
//! are real; systemd, firewalld, SELinux and fail2ban are imitations. What matters most is what is left on the
//! "server" each time that something goes wrong.
mod common;
use common::*;
use serversave_core::{
    access::{self, overview, run, start, work, Action, Change, Jail, Place, Stage},
    config::SshAuth,
    engine::Engine,
    error::{Code, Result},
    secrets::MemorySecrets,
    ssh::{probe, Ssh},
};
use std::{
    fs,
    net::TcpStream,
    path::PathBuf,
    process::{Command, Stdio},
    sync::Arc,
    time::Duration,
};

const TOOLS: [&str; 13] = [
    "sshd",
    "systemctl",
    "ss",
    "getenforce",
    "semanage",
    "firewall-cmd",
    "getent",
    "chown",
    "restorecon",
    "id",
    "last",
    "dnf",
    "setpriv",
];
const WALL: &str = "service=ssh\nport=443/tcp\n";

struct World {
    engine: Arc<Engine>,
    place: Place,
    sshd: Sshd,
    /// The port of always and the one it changes to.
    old: u16,
    new: u16,
    dir: tempfile::TempDir,
}

fn free() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}
fn open(port: u16) -> bool {
    TcpStream::connect(("127.0.0.1", port)).is_ok()
}

impl World {
    /// `main` is the rest of the main file, after its include, and `cloud` a file of the folder.
    async fn start(main: impl Fn(u16, u16) -> String, cloud: impl Fn(u16) -> String) -> Self {
        // Only its folder, keys and tools are used. The server that matters is the one below.
        let sshd = Sshd::start();
        let (d, base) = (sshd.dir.path(), unix(sshd.dir.path()));
        let (old, new) = (free(), free());
        for p in
            ["vps/etc/ssh/sshd_config.d", "vps/run/systemd/system", "vps/log", "vps/etc/firewalld", "home", "web/.ssh"]
        {
            fs::create_dir_all(d.join(p)).unwrap();
        }
        for t in TOOLS {
            fs::write(d.join("bin").join(t), include_str!("fake-access.sh")).unwrap();
        }
        fs::write(d.join("vps/etc/os-release"), "ID=almalinux\nVERSION_ID=\"9.9\"\nPRETTY_NAME=\"AlmaLinux 9.9\"\n")
            .unwrap();
        for f in ["wall-now", "wall-saved"] {
            // The port of the test takes the place of 22, which only has the name of the service there.
            fs::write(d.join(f), format!("{WALL}port={old}/tcp\n")).unwrap();
        }
        let common = fs::read_to_string(d.join("config")).unwrap();
        let common: Vec<&str> = common
            .lines()
            .filter(|l| !["Port ", "PidFile ", "PasswordAuthentication "].iter().any(|k| l.starts_with(k)))
            .collect();
        let text = format!(
            "# Main file\nInclude {base}/vps/etc/ssh/sshd_config.d/*.conf\n{}\nPidFile {base}/sshd.pid\n{}",
            common.join("\n"),
            main(old, new)
        );
        fs::write(d.join("vps/etc/ssh/sshd_config"), text).unwrap();
        fs::write(d.join("vps/etc/ssh/sshd_config.d/50-cloud-init.conf"), cloud(old)).unwrap();
        let place = Place {
            etc: format!("{base}/vps/etc"),
            run: format!("{base}/vps/run"),
            logs: format!("{base}/vps/log"),
            wait: 300,
            finish: 90,
        };
        let log = fs::File::create(d.join("log2")).unwrap();
        // It is stopped by its own number, because a reload gives it another process.
        #[allow(clippy::zombie_processes)]
        let _child = Command::new(root().join("usr/bin/sshd.exe"))
            .args(["-D", "-e", "-f", &format!("{base}/vps/etc/ssh/sshd_config")])
            .stdin(Stdio::null())
            .stderr(log)
            .spawn()
            .unwrap();
        for _ in 0..100 {
            if open(old) && d.join("sshd.pid").exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let dir = tempfile::tempdir().unwrap();
        let me = Self { engine: engine(&dir), place, sshd, old, new, dir };
        let mut s = me.sshd.server(Some(probe("127.0.0.1", old).await.unwrap()), vec![]);
        s.port = old;
        me.engine.save_server(s, None).unwrap();
        me
    }
    async fn plain() -> Self {
        Self::start(|old, _| format!("Port {old}\n"), |_| "PasswordAuthentication yes\n".into()).await
    }
    fn path(&self, p: &str) -> PathBuf {
        self.sshd.dir.path().join(p)
    }
    fn read(&self, p: &str) -> String {
        fs::read_to_string(self.path(p)).unwrap_or_default()
    }
    fn flag(&self, p: &str) {
        fs::write(self.path(p), "").unwrap();
    }
    async fn run(&self, action: Action) -> Result<String> {
        run(&self.engine, "s", &self.place, action).await
    }
    async fn see(&self) -> access::Overview {
        overview(&self.engine, "s", &self.place).await.unwrap()
    }
    async fn token(&self) -> String {
        self.see().await.waiting.unwrap().token
    }
    /// Everything that a change touches.
    fn all(&self) -> Vec<String> {
        let mut all = vec![self.read("vps/etc/ssh/sshd_config")];
        let mut names: Vec<_> = fs::read_dir(self.path("vps/etc/ssh/sshd_config.d")).unwrap().flatten().collect();
        names.sort_by_key(|e| e.path());
        all.extend(names.iter().map(|e| format!("{:?} {}", e.file_name(), fs::read_to_string(e.path()).unwrap())));
        all.extend(["wall-now", "wall-saved", "labels"].map(|f| {
            let mut l: Vec<String> = self.read(f).lines().map(String::from).collect();
            l.sort();
            l.join("\n")
        }));
        all
    }
    fn calls(&self, start: &str) -> usize {
        self.read("calls").lines().filter(|l| l.starts_with(start)).count()
    }
    /// A brand-new connection, as another program would open it.
    async fn enters(&self, port: u16) -> Result<()> {
        let mut s = self.engine.config().server("s")?.clone();
        s.port = port;
        Ssh::connect(&s, &MemorySecrets::default()).await?.exec("exit 0").await?.ok().map(drop)
    }
}

fn engine(dir: &tempfile::TempDir) -> Arc<Engine> {
    let secrets = Arc::new(MemorySecrets::default());
    Engine::open(dir.path().join("cfg"), dir.path().join("copies"), secrets, Arc::new(|_| {})).unwrap()
}

impl Drop for World {
    fn drop(&mut self) {
        let end = format!("kill $(cat {}/sshd.pid)", unix(self.sshd.dir.path()));
        let _ = Command::new(root().join("usr/bin/sh.exe")).args(["-c", &format!("PATH=/usr/bin; {end}")]).status();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_port_changes_in_two_steps() {
    let w = World::plain().await;
    fs::write(w.path("selinux"), "Enforcing\n").unwrap();
    // The same server again, with another name, and one that only shares the port.
    let mut twin = w.engine.config().server("s").unwrap().clone();
    (twin.id, twin.name) = ("t".into(), "again".into());
    w.engine.save_server(twin.clone(), None).unwrap();
    (twin.id, twin.host) = ("u".into(), "other.example".into());
    w.engine.save_server(twin, None).unwrap();
    // fail2ban is there, with the file of ServerSave.
    w.run(Action::Install { spare: false }).await.unwrap();
    let before = w.engine.config().server("s").unwrap().host_key.clone();

    let story = w.run(Action::Port { to: w.new }).await.unwrap();
    assert!(story.contains("is still open too"), "{story}");
    assert!(open(w.old) && open(w.new));
    w.enters(w.old).await.unwrap();
    w.enters(w.new).await.unwrap();
    for f in ["wall-now", "wall-saved"] {
        assert!(w.read(f).contains(&format!("port={}/tcp", w.new)), "{}", w.read(f));
    }
    assert_eq!(w.read("labels").trim(), w.new.to_string());
    assert_eq!(w.engine.config().server("s").unwrap().port, w.old);

    // ServerSave closes and opens again: the change is still there, with its time.
    let again = engine(&w.dir);
    let seen = overview(&again, "s", &w.place).await.unwrap().waiting.unwrap();
    assert_eq!((seen.stage, seen.change), (Stage::Waiting, Change::Port { from: w.old, to: w.new }));
    assert!((60..=300).contains(&seen.left), "{}", seen.left);
    // Only one waits at a time.
    for a in [Action::Port { to: free() }, Action::Root { value: "no".into() }] {
        assert!(w.run(a).await.unwrap_err().detail.contains("waiting for your confirmation"));
    }
    drop(again);

    let story = w.run(Action::Confirm { token: seen.token.clone() }).await.unwrap();
    assert!(story.contains("uses only port"), "{story}");
    assert!(!open(w.old) && open(w.new));
    let c = w.engine.config();
    let port = |id: &str| c.server(id).unwrap().port;
    assert_eq!((port("s"), port("t"), port("u")), (w.new, w.new, w.old));
    assert_eq!(c.server("s").unwrap().host_key, before);
    for f in ["wall-now", "wall-saved"] {
        let t = w.read(f);
        assert!(t.contains(&format!("port={}/tcp", w.new)) && !t.contains(&format!("port={}/tcp", w.old)), "{t}");
        assert!(t.contains("service=ssh") && t.contains("port=443/tcp"), "{t}");
    }
    let jail = w.read("vps/etc/fail2ban/jail.d/zz-serversave.local");
    assert!(jail.contains(&format!("\nport = {}\n", w.new)), "{jail}");
    // The result is still told, although the address of the server is another one now.
    assert!(work(&w.engine, "s").unwrap().unwrap().result.is_some());

    // Repeated, there is nothing to confirm, and nothing moves.
    let now = w.all();
    let e = w.run(Action::Confirm { token: seen.token.clone() }).await.unwrap_err();
    assert!(e.detail.contains("no change waiting"), "{e:?}");
    assert!(w.run(Action::Undo { token: seen.token }).await.is_err());
    assert_eq!(w.all(), now);
    assert!(w.see().await.waiting.is_none());
    assert_eq!(w.see().await.settings.ports, [w.new]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_change_that_nobody_confirms_is_undone_by_the_server() {
    let w = World::plain().await;
    fs::write(w.path("selinux"), "Enforcing\n").unwrap();
    let before = w.all();
    let short = Place { wait: 25, ..w.place.clone() };
    run(&w.engine, "s", &short, Action::Port { to: w.new }).await.unwrap();
    let token = w.token().await;
    assert_ne!(w.all(), before);
    let mut stage = Stage::Waiting;
    for _ in 0..90 {
        tokio::time::sleep(Duration::from_secs(1)).await;
        stage = w.see().await.waiting.unwrap().stage;
        if stage == Stage::Undone {
            break;
        }
    }
    assert_eq!(stage, Stage::Undone);
    assert_eq!(w.all(), before);
    // sshd closes its ports for a moment while it loads its files.
    for _ in 0..30 {
        if open(w.old) && !open(w.new) {
            break;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    assert!(open(w.old) && !open(w.new));
    w.enters(w.old).await.unwrap();
    // Late.
    let e = w.run(Action::Confirm { token: token.clone() }).await.unwrap_err();
    assert_eq!(e.code, Code::Undone);
    assert_eq!(w.all(), before);
    assert!(w.see().await.waiting.unwrap().at.is_some());
    access::seen(&w.engine.ssh("s").await.unwrap(), &w.place, &token).await.unwrap();
    assert!(w.see().await.waiting.is_none());
    // And it can be asked for again, and taken back by hand.
    w.run(Action::Port { to: w.new }).await.unwrap();
    w.run(Action::Undo { token: w.token().await }).await.unwrap();
    assert_eq!(w.all(), before);
    assert!(open(w.old) && !open(w.new));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_port_that_does_not_let_in_is_undone_at_once() {
    let w =
        World::start(|old, new| format!("Port {old}\nMatch LocalPort {new}\n  DenyUsers *\n"), |_| String::new()).await;
    let before = w.all();
    let e = w.run(Action::Port { to: w.new }).await.unwrap_err();
    assert!(e.code == Code::Undone && e.detail.contains("could not enter on port"), "{e:?}");
    assert_eq!(w.all(), before);
    assert!(open(w.old) && !open(w.new));
    w.enters(w.old).await.unwrap();
    assert_eq!(w.engine.config().server("s").unwrap().port, w.old);
}

/// Each of these stops before sshd reads anything new.
#[tokio::test(flavor = "multi_thread")]
async fn what_the_server_refuses_changes_nothing() {
    let w = World::plain().await;
    let before = w.all();
    let untouched = |why: &str| {
        assert_eq!(w.all(), before, "{why}");
        assert!(open(w.old) && !open(w.new), "{why}");
    };
    w.flag("bad-config");
    let e = w.run(Action::Port { to: w.new }).await.unwrap_err();
    assert!(e.detail.contains("Bad configuration option"), "{e:?}");
    fs::remove_file(w.path("bad-config")).unwrap();
    untouched("sshd -t");
    assert!(w.see().await.waiting.is_none());

    w.flag("wall-refuses");
    let e = w.run(Action::Port { to: w.new }).await.unwrap_err();
    assert!(e.detail.contains("COMMAND_FAILED"), "{e:?}");
    untouched("firewall");
    fs::remove_file(w.path("wall-refuses")).unwrap();
    assert!(w.see().await.waiting.is_none());

    fs::write(w.path("selinux"), "Enforcing\n").unwrap();
    let e = w.run(Action::Port { to: 443 }).await.unwrap_err();
    assert!(e.detail.contains("http_port_t"), "{e:?}");
    fs::remove_file(w.path("bin/semanage")).unwrap();
    let e = w.run(Action::Port { to: w.new }).await.unwrap_err();
    assert!(e.detail.contains("policycoreutils-python-utils"), "{e:?}");
    untouched("SELinux");
    fs::write(w.path("selinux"), "Disabled\n").unwrap();

    let other = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let e = w.run(Action::Port { to: other.local_addr().unwrap().port() }).await.unwrap_err();
    assert!(e.detail.contains("already in use"), "{e:?}");
    assert!(w.run(Action::Port { to: w.old }).await.is_err());
    untouched("port in use");

    // And without any of that it works.
    w.run(Action::Port { to: w.new }).await.unwrap();
    assert!(open(w.new));
    w.run(Action::Undo { token: w.token().await }).await.unwrap();
    untouched("undone");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_connection_lost_in_the_middle_leaves_the_change_waiting() {
    let w = World::plain().await;
    let before = w.all();
    w.flag("cut");
    let e = w.run(Action::Port { to: w.new }).await.unwrap_err();
    assert!(e.code == Code::Network && e.detail.contains("lost in the middle"), "{e:?}");
    let mut seen = None;
    for _ in 0..40 {
        seen = w.see().await.waiting;
        if seen.is_some() && open(w.new) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let seen = seen.unwrap();
    assert_eq!(seen.stage, Stage::Waiting);
    // It never was proved, and confirming proves it first. Here the second step is also cut.
    w.flag("cut");
    let e = w.run(Action::Confirm { token: seen.token.clone() }).await.unwrap_err();
    assert!(e.code == Code::Network, "{e:?}");
    assert_eq!(w.engine.config().server("s").unwrap().port, w.old);
    // The port of always is closed now, and only the server can bring it back. The user would wait; here the
    // time is made to run out.
    for _ in 0..40 {
        if !open(w.old) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    assert!(!open(w.old) && open(w.new));
    let d = w.path(".serversave-firewall").join(&seen.token);
    let more = d.join("more.new");
    fs::write(&more, "1\n").unwrap();
    fs::rename(&more, d.join("more")).unwrap();
    for _ in 0..120 {
        if d.join("undone").exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    assert_eq!(fs::read_to_string(d.join("undone")).unwrap().trim(), "0", "{}", w.read("calls"));
    assert_eq!(w.all(), before);
    assert!(open(w.old) && !open(w.new));
    w.enters(w.old).await.unwrap();
}

/// The port that closes is named in a file of the folder, and systemd listens instead of sshd.
#[tokio::test(flavor = "multi_thread")]
async fn a_port_of_another_file_and_a_socket_of_systemd() {
    let w = World::start(|_, _| "UsePAM no\n".into(), |old| format!("port={old}\n")).await;
    w.flag("socket");
    let before = w.all();
    w.run(Action::Port { to: w.new }).await.unwrap();
    let socket = "vps/etc/systemd/system/sshd.socket.d/zz-serversave.conf";
    assert!(w.read(socket).contains(&format!("ListenStream=\nListenStream={}\nListenStream={}\n", w.old, w.new)));
    assert!(w.calls("systemctl restart sshd.socket") == 1 && w.calls("systemctl reload") == 0);
    let calls = w.read("calls");
    let at = |t: &str| calls.lines().collect::<Vec<_>>().iter().rposition(|l| *l == t).unwrap_or_else(|| panic!("{t}"));
    assert!(at("sshd -t") < at("systemctl daemon-reload"));
    w.run(Action::Undo { token: w.token().await }).await.unwrap();
    assert!(!w.path(socket).exists() && w.all() == before && !open(w.new));
    w.run(Action::Port { to: w.new }).await.unwrap();
    w.run(Action::Confirm { token: w.token().await }).await.unwrap();
    assert!(!open(w.old) && open(w.new));
    assert!(w.read(socket).ends_with(&format!("ListenStream=\nListenStream={}\n", w.new)));
    let cloud = w.read("vps/etc/ssh/sshd_config.d/50-cloud-init.conf");
    assert_eq!(cloud, format!("# ServerSave turned this off: port={}\n", w.old));
}

#[tokio::test(flavor = "multi_thread")]
async fn passwords_go_off_only_when_the_key_opens() {
    let w = World::plain().await;
    assert!(w.see().await.settings.password);
    // An entry of the same server that needs the password.
    let mut twin = w.engine.config().server("s").unwrap().clone();
    (twin.id, twin.name, twin.auth) = ("t".into(), "old entry".into(), SshAuth::Password);
    w.engine.save_server(twin.clone(), None).unwrap();
    let e = w.run(Action::Passwords { on: false }).await.unwrap_err();
    assert!(e.detail.contains("old entry"), "{e:?}");
    twin.user = "root".into();
    w.engine.save_server(twin.clone(), None).unwrap();
    for v in ["no", "prohibit-password"] {
        assert!(w.run(Action::Root { value: v.into() }).await.unwrap_err().detail.contains("old entry"), "{v}");
    }
    w.engine.remove_server("t").unwrap();
    let before = w.all();
    assert_eq!(w.calls("systemctl reload"), 0);

    w.run(Action::Passwords { on: false }).await.unwrap();
    let s = w.see().await;
    // The file of the cloud says yes, and it does not win.
    assert!(!s.settings.password && !s.settings.interactive, "{:?}", s.settings);
    assert_eq!(s.waiting.as_ref().unwrap().change, Change::Passwords { on: false });
    assert!(w.read("vps/etc/ssh/sshd_config.d/50-cloud-init.conf").contains("PasswordAuthentication yes"));
    w.run(Action::Undo { token: w.token().await }).await.unwrap();
    assert!(w.see().await.settings.password && w.all() == before);

    w.run(Action::Passwords { on: false }).await.unwrap();
    w.run(Action::Confirm { token: w.token().await }).await.unwrap();
    assert!(!w.see().await.settings.password && w.see().await.waiting.is_none());
    w.run(Action::Root { value: "prohibit-password".into() }).await.unwrap();
    w.run(Action::Confirm { token: w.token().await }).await.unwrap();
    let s = w.see().await.settings;
    assert!(s.root == "prohibit-password" && !s.password);
    w.run(Action::Passwords { on: true }).await.unwrap();
    w.run(Action::Confirm { token: w.token().await }).await.unwrap();
    let s = w.see().await.settings;
    assert!(s.password && s.root == "prohibit-password");
    w.enters(w.old).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_key_is_added_and_revoked_without_touching_the_others() {
    let w = World::start(|old, _| format!("Port {old}\n"), |_| String::new()).await;
    let path = format!("{}/authorized", unix(w.sshd.dir.path()));
    let own = w.read("authorized");
    let print = |f: &str| {
        let f = w.path(f);
        let o = Command::new(root().join("usr/bin/ssh-keygen.exe")).arg("-lf").arg(f).output().unwrap();
        String::from_utf8(o.stdout).unwrap().split(' ').nth(1).unwrap().to_string()
    };
    let (mine, host) = (print("client.pub"), print("host.pub"));
    let log = format!(
        "Dec 20 08:00:00 vps sshd[10]: Accepted publickey for root from 192.0.2.7 port 50 ssh2: ED25519 {host}\n\
         Dec 20 08:05:00 vps sshd[10]: pam_unix(sshd:session): session closed for user root\n\
         Dec 21 08:00:00 vps sshd[11]: Failed password for invalid user admin from 1.1.1.1 port 1 ssh2 from 192.0.2.66 port 51 ssh2\n\
         Dec 21 08:00:01 vps sshd[11]: message repeated 2 times: [ Failed password for root from 192.0.2.66 port 51 ssh2]\n\
         Dec 21 08:00:02 vps sshd[11]: Connection closed by authenticating user root 192.0.2.66 port 51 [preauth]\n\
         Dec 21 08:00:03 vps sshd-session[12]: Connection closed by authenticating user root 192.0.2.67 port 52 [preauth]\n\
         Dec 21 08:00:04 vps sudo[13]: Failed password for root from 192.0.2.68 port 51 ssh2\n"
    );
    fs::write(w.path("vps/log/secure"), log).unwrap();
    let keys = || async { access::keys(&w.engine, "s", &w.place).await.unwrap() };
    let user = std::env::var("USERNAME").unwrap();
    // Who enters in the test is who the imitation calls root.
    let names =
        fs::read_to_string(w.path("bin/getent")).unwrap().replace("'root:x:0:0:root", &format!("'{user}:x:0:0:root"));
    fs::write(w.path("bin/getent"), names).unwrap();

    let k = keys().await;
    let u = k.users.iter().find(|u| u.name == user).unwrap();
    assert!(u.keys.len() == 1 && u.keys[0].mine && u.keys[0].print == mine && u.keys[0].last.is_none(), "{u:?}");
    assert!(k.since.is_some() && !k.unsure);
    let add = |t: String| {
        let (w, user) = (&w, user.clone());
        async move { access::add_key(&w.engine, "s", &w.place, &user, &t).await }
    };
    // A private key goes nowhere.
    let private = w.read("client");
    let e = add(private.clone()).await.unwrap_err();
    assert!(e.detail.contains("private key") && !e.detail.contains(private.lines().nth(1).unwrap()));
    assert_eq!(w.read("authorized"), own);
    assert!(add(own.clone()).await.is_err());

    let kept = add(w.read("host.pub")).await.unwrap();
    assert!(kept.contains("serversave"), "{kept}");
    assert_eq!(w.read("authorized"), format!("{own}{}", w.read("host.pub")));
    let k = keys().await;
    let new = k.users.iter().flat_map(|u| &u.keys).find(|k| k.print == host).unwrap();
    assert!(!new.mine && new.from == "192.0.2.7" && new.last.is_some() && new.path == path);

    let revoke = |p: String| {
        let (w, user, path) = (&w, user.clone(), path.clone());
        async move { access::revoke_key(&w.engine, "s", &w.place, &user, &path, &p).await }
    };
    let e = revoke(mine.clone()).await.unwrap_err();
    assert!(e.detail.contains("ServerSave enters this server with this key"), "{e:?}");
    revoke(host.clone()).await.unwrap();
    assert_eq!(w.read("authorized"), own);
    assert_eq!(revoke(host).await.unwrap_err().code, Code::NotFound);
    w.enters(w.old).await.unwrap();

    let v = access::visits(&w.engine.ssh("s").await.unwrap(), &w.place).await.unwrap();
    assert_eq!((v.signins.len(), v.failed, v.addresses), (2, 4, 2), "{v:?}");
    assert!(v.signins[0].until.is_some() && v.signins[1].address == "192.0.2.9");
    assert_eq!((v.attempts[0].address.as_str(), v.attempts[0].times), ("192.0.2.66", 3));
    assert_eq!(v.me, "127.0.0.1");
}

#[tokio::test(flavor = "multi_thread")]
async fn fail2ban_bans_with_firewalld_and_never_this_computer() {
    let w = World::plain().await;
    let ssh = w.engine.ssh("s").await.unwrap();
    let bans = || async { access::bans(&ssh, &w.place).await.unwrap() };
    let file = "vps/etc/fail2ban/jail.d/zz-serversave.local";
    let b = bans().await;
    assert!(b.version.is_none() && b.installer.is_some() && b.wall == "firewalld");
    w.flag("refuse-dnf");
    let e = w.run(Action::Install { spare: true }).await.unwrap_err();
    assert!(e.detail.contains("no space left"), "{e:?}");
    fs::remove_file(w.path("refuse-dnf")).unwrap();

    w.run(Action::Install { spare: true }).await.unwrap();
    let first = w.read(file);
    assert!(first.contains("banaction = firewallcmd-rich-rules") && first.contains(&format!("port = {}\n", w.old)));
    assert!(first.contains("ignoreip = 127.0.0.1/8 ::1 127.0.0.1\n"), "{first}");
    let b = bans().await;
    assert!(b.running && b.own && b.jail.on && !b.apart, "{b:?}");

    // What fail2ban does not take is not left behind.
    w.flag("f2b-refuses");
    let jail = Jail { maxretry: 3, bantime: -1, findtime: 900, ..b.jail.clone() };
    let e = w.run(Action::Jail { jail: jail.clone() }).await.unwrap_err();
    assert!(e.detail.contains("Failed during configuration"), "{e:?}");
    assert_eq!(w.read(file), first);
    fs::remove_file(w.path("f2b-refuses")).unwrap();
    w.run(Action::Jail { jail }).await.unwrap();
    let j = bans().await.jail;
    assert_eq!((j.on, j.maxretry, j.bantime, j.findtime), (true, 3, -1, 900));

    access::ban(&ssh, &w.place, "sshd", "192.0.2.66", true).await.unwrap();
    assert_eq!(bans().await.jails[0].banned, ["192.0.2.66"]);
    for (jail, bad) in [("sshd", "127.0.0.1"), ("sshd", "--help"), ("sshd", "1.2.3.4;reboot"), ("--x", "192.0.2.1")] {
        assert!(access::ban(&ssh, &w.place, jail, bad, true).await.is_err(), "{bad}");
    }
    assert_eq!(w.read("banned").trim(), "192.0.2.66");
    access::ban(&ssh, &w.place, "sshd", "192.0.2.66", false).await.unwrap();
    assert!(bans().await.jails[0].banned.is_empty());

    w.run(Action::Jail { jail: Jail { on: false, ..j } }).await.unwrap();
    let b = bans().await;
    assert!(!b.jail.on && b.jail.maxretry == 3 && b.jails.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn one_operation_at_a_time() {
    let w = World::plain().await;
    let first = start(&w.engine, "s", &w.place, Action::Port { to: w.new }).unwrap();
    assert!(first.running);
    let e = start(&w.engine, "s", &w.place, Action::Root { value: "no".into() }).unwrap_err();
    assert_eq!(e.code, Code::Busy);
    while work(&w.engine, "s").unwrap().unwrap().running {
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let done = work(&w.engine, "s").unwrap().unwrap();
    assert!(done.fault.is_none(), "{:?}", done.fault);
    w.run(Action::Undo { token: w.token().await }).await.unwrap();
}

impl World {
    /// Its firewall is iptables, with these rules and that policy, saved as they are.
    fn iptables(&self, policy: &str, rules: &str) -> String {
        for t in ["iptables", "iptables-save", "iptables-restore"] {
            fs::write(self.path("bin").join(t), include_str!("fake-iptables.sh")).unwrap();
        }
        // The imitation does not insert, and only deletes by number.
        let more = r#"  -I) shift 3; { echo "$*"; cat "$f"; } > "$f.n"; cp "$f.n" "$f"; exit ;;
  -C) shift 2; grep -qxF -- "$*" "$f"; exit ;;
  -D) case "$3" in -*) shift 2; grep -vxF -- "$*" "$f" > "$f.n"; cp "$f.n" "$f"; exit ;; esac; sed -i "$3d" "$f" ;;
  -A) shift 2;"#;
        fs::write(self.path("bin/iptables"), self.read("bin/iptables").replace("  -A) shift 2;", more)).unwrap();
        fs::remove_file(self.path("bin/firewall-cmd")).unwrap();
        fs::write(self.path("fwpolicy"), format!("{policy}\n")).unwrap();
        fs::write(self.path("fw"), rules).unwrap();
        fs::create_dir_all(self.path("vps/etc/iptables")).unwrap();
        let all: String = rules.lines().map(|l| format!("-A INPUT {l}\n")).collect();
        let saved = format!("# by hand\n*filter\n:INPUT {policy} [0:0]\n{all}COMMIT\n");
        fs::write(self.path(RULES), &saved).unwrap();
        saved
    }
    /// Makes the time of a change run out, and waits until the server took it back.
    async fn runs_out(&self, token: &str) {
        let d = self.path(".serversave-firewall").join(token);
        fs::write(d.join("more.new"), "1\n").unwrap();
        fs::rename(d.join("more.new"), d.join("more")).unwrap();
        for _ in 0..240 {
            if d.join("undone").exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        assert_eq!(fs::read_to_string(d.join("undone")).unwrap().trim(), "0", "{}", self.read("calls"));
    }
}
const RULES: &str = "vps/etc/iptables/rules.v4";

fn accepts(port: u16) -> String {
    format!("-p tcp -m tcp --dport {port} -j ACCEPT")
}

/// Whoever closes ServerSave, and whenever the server restarts, the saved rules let into a port of SSH.
#[tokio::test(flavor = "multi_thread")]
async fn the_rules_are_saved_before_the_old_port_closes() {
    let w = World::plain().await;
    let before = w.iptables("DROP", &format!("{}\n", accepts(w.old)));
    let live = w.read("fw");
    // What there is when the server is told to keep the change, which is the last thing that has to go well.
    let look = format!("#!/bin/sh\ncase \"$1\" in */decided) cp \"$FAKE/{RULES}\" \"$FAKE/at-keep\" ;; esac\nexec /usr/bin/mkdir \"$@\"\n");
    fs::write(w.path("bin/mkdir"), look).unwrap();
    w.run(Action::Port { to: w.new }).await.unwrap();
    assert_eq!(w.read(RULES), before);
    assert!(w.read("fw").contains(&accepts(w.new)));

    // Lost in the middle, the server takes back also what was saved.
    w.flag("cut");
    let token = w.token().await;
    assert_eq!(w.run(Action::Confirm { token: token.clone() }).await.unwrap_err().code, Code::Network);
    let saved = w.read(RULES);
    assert!(saved.contains(&accepts(w.new)) && saved.contains(&accepts(w.old)), "{saved}");
    w.runs_out(&token).await;
    assert_eq!((w.read(RULES), w.read("fw")), (before, live));
    for _ in 0..30 {
        if open(w.old) {
            break;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    fs::remove_file(w.path("at-keep")).unwrap();

    w.run(Action::Port { to: w.new }).await.unwrap();
    w.run(Action::Confirm { token: w.token().await }).await.unwrap();
    let kept = w.read("at-keep");
    assert!(kept.contains(&accepts(w.new)), "{kept}");
    let saved = w.read(RULES);
    assert!(saved.contains(&accepts(w.new)) && !saved.contains(&accepts(w.old)), "{saved}");
    assert!(!open(w.old) && open(w.new));
}

#[tokio::test(flavor = "multi_thread")]
async fn rules_that_did_not_change_are_not_saved() {
    let w = World::plain().await;
    let before = w.iptables("ACCEPT", &format!("{}\n", accepts(443)));
    // Somebody is trying a rule, and has not saved it.
    fs::write(w.path("fw"), w.read("fw") + "-p tcp -m tcp --dport 81 -j ACCEPT\n").unwrap();
    w.run(Action::Port { to: w.new }).await.unwrap();
    let story = w.run(Action::Confirm { token: w.token().await }).await.unwrap();
    assert!(!story.contains("Saving the rules"), "{story}");
    assert_eq!(w.read(RULES), before);
    assert!(!open(w.old) && open(w.new));
}

/// The new port was already allowed, but only until the next restart.
#[tokio::test(flavor = "multi_thread")]
async fn a_port_that_was_only_running_is_saved() {
    let w = World::plain().await;
    w.iptables("DROP", &format!("{}\n", accepts(443)));
    let both = format!("-p tcp -m multiport --dports {},{} -j ACCEPT\n", w.old, w.new);
    fs::write(w.path("fw"), w.read("fw") + &both).unwrap();
    w.run(Action::Port { to: w.new }).await.unwrap();
    w.run(Action::Confirm { token: w.token().await }).await.unwrap();
    let saved = w.read(RULES);
    assert!(saved.contains(both.trim()), "{saved}");
    assert!(!open(w.old) && open(w.new));
}

/// The answer to "keep it" never arrives. What ServerSave says afterwards is what the server really did.
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_answer_is_looked_for_on_both_ports() {
    for (flag, text) in [("mute", ""), ("mute", "all"), ("late", "")] {
        let w = World::plain().await;
        let before = w.all();
        for t in ["rm", "mkdir"] {
            fs::write(w.path("bin").join(t), include_str!("fake-access.sh")).unwrap();
        }
        let short = Place { finish: 50, ..w.place.clone() };
        w.run(Action::Port { to: w.new }).await.unwrap();
        let token = w.token().await;
        fs::write(w.path(flag), text).unwrap();
        let r = run(&w.engine, "s", &short, Action::Confirm { token }).await;
        assert!(!w.path(flag).exists(), "{r:?}");
        let port = w.engine.config().server("s").unwrap().port;
        match (flag, text) {
            // It was in time.
            ("mute", "") => {
                r.unwrap();
                assert_eq!(port, w.new);
                assert!(!open(w.old));
            }
            // Nobody answers any more.
            ("mute", _) => {
                let e = r.unwrap_err();
                assert!(e.code == Code::Network && e.detail.contains("not known whether"), "{e:?}");
                let ports = [w.new, w.old].map(|p| e.detail.contains(&format!("port {p}")));
                assert!(ports == [true, true] && !e.detail.contains("by itself"), "{e:?}");
                assert_eq!(port, w.old);
            }
            // The time was over.
            _ => {
                let e = r.unwrap_err();
                assert!(e.code == Code::Undone && e.detail.contains("already put everything back"), "{e:?}");
                assert_eq!(port, w.old);
                assert_eq!(w.all(), before);
                w.enters(w.old).await.unwrap();
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stopped_fail2ban_keeps_its_protection_for_the_new_port() {
    let w = World::plain().await;
    w.run(Action::Install { spare: true }).await.unwrap();
    let file = "vps/etc/fail2ban/jail.d/zz-serversave.local";
    let before = w.read(file);
    assert!(before.contains("enabled = true"));
    fs::remove_file(w.path("f2b-up")).unwrap();
    let b = access::bans(&w.engine.ssh("s").await.unwrap(), &w.place).await.unwrap();
    assert!(!b.running && b.jail.on, "{b:?}");
    w.run(Action::Port { to: w.new }).await.unwrap();
    let story = w.run(Action::Confirm { token: w.token().await }).await.unwrap();
    assert!(story.contains("fail2ban is stopped"), "{story}");
    assert_eq!(w.read(file), before.replace(&format!("port = {}\n", w.old), &format!("port = {}\n", w.new)));
    assert!(!w.path("f2b-up").exists(), "it was started");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_socket_of_systemd_is_never_stopped() {
    let w = World::plain().await;
    w.flag("socket");
    assert!(w.see().await.settings.socket);
    w.run(Action::Passwords { on: false }).await.unwrap();
    w.run(Action::Undo { token: w.token().await }).await.unwrap();
    assert!(w.path("socket").exists() && w.calls("systemctl restart") == 0, "{}", w.read("calls"));

    // It does not listen now, but it will after a restart, and has to know the port.
    fs::remove_file(w.path("socket")).unwrap();
    w.flag("socket-enabled");
    assert!(!w.see().await.settings.socket);
    w.run(Action::Port { to: w.new }).await.unwrap();
    let socket = "vps/etc/systemd/system/sshd.socket.d/zz-serversave.conf";
    assert!(w.read(socket).ends_with(&format!("ListenStream={}\nListenStream={}\n", w.old, w.new)));
    assert_eq!((w.calls("systemctl restart"), w.calls("systemctl reload sshd.service")), (0, 1));
    w.run(Action::Undo { token: w.token().await }).await.unwrap();
    assert!(!w.path(socket).exists());
}

/// The same server saved with another name of its host.
#[tokio::test(flavor = "multi_thread")]
async fn an_entry_with_another_name_of_the_server_also_counts() {
    let w = World::plain().await;
    let mut twin = w.engine.config().server("s").unwrap().clone();
    (twin.id, twin.name, twin.host, twin.auth) = ("t".into(), "alias".into(), "localhost".into(), SshAuth::Password);
    w.engine.save_server(twin.clone(), None).unwrap();
    let before = w.all();
    let e = w.run(Action::Passwords { on: false }).await.unwrap_err();
    assert!(e.detail.contains("alias"), "{e:?}");
    twin.user = "root".into();
    w.engine.save_server(twin.clone(), None).unwrap();
    assert!(w.run(Action::Root { value: "no".into() }).await.unwrap_err().detail.contains("alias"));
    assert_eq!(w.all(), before);
    // Another server does not count.
    twin.host_key = Some("SHA256:other".into());
    w.engine.save_server(twin, None).unwrap();
    w.run(Action::Passwords { on: false }).await.unwrap();
    w.run(Action::Undo { token: w.token().await }).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn the_file_of_keys_of_two_users_and_the_home_of_one() {
    let w = World::plain().await;
    let user = std::env::var("USERNAME").unwrap();
    // Both read the same file, which is in the home of the second one.
    let names = w.read("bin/getent").replace("'root:x:0:0:root", &format!("'{user}:x:0:0:root"));
    fs::write(w.path("bin/getent"), names.replace("x:%s/web:", "x:%s:")).unwrap();
    let k = access::keys(&w.engine, "s", &w.place).await.unwrap();
    let web = k.users.iter().find(|u| u.name == "web").unwrap();
    assert!(k.users.iter().any(|u| u.name == user) && web.keys[0].mine, "{k:?}");
    let own = w.read("authorized");
    let (path, mine) = (web.keys[0].path.clone(), web.keys[0].print.clone());
    let e = access::revoke_key(&w.engine, "s", &w.place, "web", &path, &mine).await.unwrap_err();
    assert!(e.detail.contains("ServerSave enters this server with this key"), "{e:?}");
    assert_eq!(w.read("authorized"), own);

    // Written as its owner. What that user cannot do, root does not do instead.
    let new = w.read("host.pub");
    let add = || access::add_key(&w.engine, "s", &w.place, "web", &new);
    w.flag("no-writes");
    assert!(add().await.unwrap_err().detail.contains("Permission denied"));
    assert_eq!(w.read("authorized"), own);
    fs::remove_file(w.path("no-writes")).unwrap();
    let kept = add().await.unwrap();
    assert_eq!(w.read("authorized"), format!("{own}{new}"));
    assert!(kept.contains("serversave"), "{kept}");
    assert!(w.calls("setpriv --reuid=33 --regid=33 --init-groups sh -c") == 2, "{}", w.read("calls"));
    let left = fs::read_dir(w.sshd.dir.path()).unwrap().flatten();
    assert!(!left.into_iter().any(|f| f.file_name().to_string_lossy().starts_with(".serversave.")));
    w.enters(w.old).await.unwrap();
}

/// A new target for the zone, which needs to load everything again.
async fn policy(w: &World, works: bool) -> Result<String> {
    use serversave_core::firewall::{self, Kind};
    let ssh = w.engine.ssh("s").await.unwrap();
    let place = firewall::Place { etc: w.place.etc.clone(), seconds: 80 };
    let now = firewall::overview(&ssh, w.old, &place).await.unwrap();
    let g = &now.tools.iter().find(|t| t.kind == Kind::Firewalld).unwrap().groups[0];
    let (group, seal) = (g.id.clone(), g.seal.clone());
    let c = firewall::Change::Policy { group, seal, id: "target".into(), value: "DROP".into() };
    let s = w.engine.config().server("s").unwrap().clone();
    let again = || async {
        if !works {
            return Err(serversave_core::error::AppError::new(Code::Network, "no"));
        }
        Ssh::connect(&s, &MemorySecrets::default()).await
    };
    firewall::change(&ssh, again, w.old, Kind::Firewalld, &c, &place).await
}

#[tokio::test(flavor = "multi_thread")]
async fn fail2ban_blocks_again_after_each_load_of_firewalld() {
    let w = World::plain().await;
    let hand = "rich-rule=rule family=\"ipv4\" source address=\"203.0.113.0/24\" port port=\"5432\" protocol=\"tcp\" reject type=\"icmp-port-unreachable\"\n";
    let wall = w.read("wall-now");
    fs::write(w.path("wall-now"), format!("{wall}{hand}")).unwrap();
    // Without fail2ban, somebody wrote it and would lose it.
    let e = policy(&w, true).await.unwrap_err();
    assert!(e.detail.contains("running but not saved") && w.calls("firewall-cmd --reload") == 0, "{e:?}");
    w.run(Action::Install { spare: true }).await.unwrap();
    policy(&w, true).await.unwrap();
    assert_eq!((w.calls("firewall-cmd --reload"), w.calls("systemctl try-restart fail2ban")), (1, 1));
    // The way back loads it too.
    assert_eq!(policy(&w, false).await.unwrap_err().code, Code::Undone);
    assert_eq!((w.calls("firewall-cmd --reload"), w.calls("systemctl try-restart fail2ban")), (3, 3));
}

/// A `Match` gives the user of ServerSave a file of keys that another user reads too.
#[tokio::test(flavor = "multi_thread")]
async fn the_own_key_behind_a_match_is_not_revoked() {
    let w = World::plain().await;
    let user = std::env::var("USERNAME").unwrap();
    let names = w.read("bin/getent").replace("'root:x:0:0:root", &format!("'{user}:x:0:0:root"));
    fs::write(w.path("bin/getent"), names).unwrap();
    let base = unix(w.sshd.dir.path());
    fs::create_dir_all(w.path("web/.ssh")).unwrap();
    fs::rename(w.path("authorized"), w.path("web/.ssh/authorized_keys")).unwrap();
    let main = w.read("vps/etc/ssh/sshd_config");
    let line = main.lines().find(|l| l.starts_with("AuthorizedKeysFile")).unwrap().to_string();
    let main = main.replace(&line, "AuthorizedKeysFile .ssh/authorized_keys")
        + &format!("\nMatch User {user}\nAuthorizedKeysFile {base}/web/.ssh/authorized_keys\n");
    fs::write(w.path("vps/etc/ssh/sshd_config"), main).unwrap();
    let pid = w.read("sshd.pid");
    Command::new(root().join("usr/bin/sh.exe"))
        .args(["-c", &format!("PATH=/usr/bin; kill -HUP {}", pid.trim())])
        .status()
        .unwrap();
    tokio::time::sleep(Duration::from_secs(2)).await;
    w.enters(w.old).await.expect("enters before");
    let k = access::keys(&w.engine, "s", &w.place).await.unwrap();
    let web = k.users.iter().find(|u| u.name == "web").unwrap();
    let (path, print, mine) = (web.keys[0].path.clone(), web.keys[0].print.clone(), web.keys[0].mine);
    let r = access::revoke_key(&w.engine, "s", &w.place, "web", &path, &print).await;
    assert!(mine);
    assert!(r.unwrap_err().detail.contains("ServerSave"));
    w.enters(w.old).await.unwrap();
}
