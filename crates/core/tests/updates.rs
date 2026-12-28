//! Updates over a real OpenSSH server, with imitations of the package managers and of Docker.
mod common;
use common::*;
use serversave_core::{
    engine::Engine,
    error::{Code, Result},
    secrets::MemorySecrets,
    ssh::{probe, Ssh},
    updates::{self, Action, Kind, News, Place, Scope},
    work::State,
};
use std::{fs, path::PathBuf, sync::Arc, time::Duration};

const TOOLS: [&str; 9] = ["df", "timeout", "dnf", "rpm", "systemctl", "docker", "setsid", "sshd", "needs-restarting"];
const INSTALL: &str = "dnf --setopt=metadata_expire=never -y -C install";

struct World {
    engine: Arc<Engine>,
    ssh: Arc<Ssh>,
    place: Place,
    sshd: Sshd,
    _dir: tempfile::TempDir,
}

/// ServerSave, opened for the first time. It knows the server as `host`.
async fn open(sshd: &Sshd, host: &str) -> (tempfile::TempDir, Arc<Engine>) {
    let dir = tempfile::tempdir().unwrap();
    let secrets = Arc::new(MemorySecrets::default());
    let engine = Engine::open(dir.path().join("cfg"), dir.path().join("copies"), secrets, Arc::new(|_| {})).unwrap();
    let mut server = sshd.server(Some(probe("127.0.0.1", sshd.port).await.unwrap()), vec![]);
    server.host = host.into();
    engine.save_server(server, None).unwrap();
    (dir, engine)
}

impl World {
    async fn start() -> Self {
        let sshd = Sshd::start();
        let (d, base) = (sshd.dir.path().to_path_buf(), unix(sshd.dir.path()));
        for p in ["up/shop", "etc", "run", "var/cache/dnf", "var/lib/dpkg"] {
            fs::create_dir_all(d.join(p)).unwrap();
        }
        fs::write(d.join("etc/os-release"), "PRETTY_NAME=\"AlmaLinux 9.9\"\n").unwrap();
        fs::write(d.join("up/shop/compose.yml"), "services: {}\n").unwrap();
        for t in TOOLS {
            fs::write(d.join("bin").join(t), include_str!("fake-updates.sh")).unwrap();
        }
        fs::write(d.join("bin/id"), "#!/bin/sh\necho 0\n").unwrap();
        let place = Place {
            state: format!("{base}/state"),
            etc: format!("{base}/etc"),
            run: format!("{base}/run"),
            var: format!("{base}/var"),
            waits: 2,
            checks: 1,
            calm: 2,
            pause: 0,
        };
        let (dir, engine) = open(&sshd, "127.0.0.1").await;
        let ssh = engine.ssh("s").await.unwrap();
        Self { engine, ssh, place, sshd, _dir: dir }
    }
    fn path(&self, p: &str) -> PathBuf {
        self.sshd.dir.path().join(p)
    }
    /// Something is so on the server.
    fn set(&self, p: &str) {
        fs::write(self.path("up").join(p), "").unwrap();
    }
    fn put(&self, p: &str, text: &str) {
        fs::write(self.path("up").join(p), format!("{text}\n")).unwrap();
    }
    fn unset(&self, p: &str) {
        fs::remove_file(self.path("up").join(p)).unwrap();
    }
    fn is(&self, p: &str) -> bool {
        self.path("up").join(p).exists()
    }
    fn calls(&self, with: &str) -> usize {
        let all = fs::read(self.path("up/calls")).unwrap_or_default();
        String::from_utf8_lossy(&all).lines().filter(|l| l.contains(with)).count()
    }
    async fn seal(&self, scope: Scope) -> Action {
        let seal = updates::plan(&self.ssh, &self.place, &scope).await.unwrap().seal;
        Action::System { scope, seal }
    }
    /// The update of the container, as the user sees it now.
    async fn update(&self) -> Action {
        update_to("shop", &updates::image_plan(&self.ssh, &self.place, "shop").await.unwrap().seal)
    }
    async fn back(&self) -> Action {
        let all = updates::images(&self.ssh, &self.place, false).await.unwrap().containers;
        let c = all.iter().find(|c| c.name == "shop").unwrap();
        back_to(&c.image_id, &c.previous_id)
    }
    async fn run(&self, action: Action) -> Result<String> {
        updates::run(&self.engine, "s", &self.place, action).await
    }
    async fn overview(&self, fresh: bool) -> updates::Overview {
        updates::overview(&self.engine, "s", &self.place, fresh).await.unwrap()
    }
    fn last(&self) -> updates::Work {
        updates::work(&self.engine, "s").unwrap().unwrap()
    }
    fn running(&self) -> String {
        fs::read_to_string(self.path("up/running")).unwrap_or("sha256:old".into()).trim().into()
    }
}

fn update_to(name: &str, seal: &str) -> Action {
    Action::Container { name: name.into(), seal: seal.into() }
}
fn back_to(current: &str, previous: &str) -> Action {
    Action::Back { name: "shop".into(), current: current.into(), previous: previous.into() }
}

async fn until(what: &str, mut ready: impl FnMut() -> bool) {
    for _ in 0..900 {
        if ready() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("{what}");
}

#[tokio::test(flavor = "multi_thread")]
async fn what_is_pending_is_seen_then_installed_exactly() {
    let w = World::start().await;
    let o = w.overview(false).await;
    assert!(o.root && o.problem.is_empty() && o.docker.as_deref() == Some("29.1.0"), "{o:?}");
    let names: Vec<_> = o.pending.iter().map(|p| (p.name.as_str(), p.security, p.from.as_str())).collect();
    assert_eq!(names, [("openssl-libs", true, "1:3.0.7-27.el9"), ("nginx", false, "2:1.26.0-1.el9")]);
    assert_eq!((o.reboot, o.automatic.as_str(), o.last.unwrap().timestamp()), (Some(false), "off", 1766000000));

    let p = updates::plan(&w.ssh, &w.place, &Scope::All).await.unwrap();
    let kinds: Vec<_> = p.changes.iter().map(|c| (c.kind, c.name.as_str())).collect();
    assert_eq!(kinds, [(Kind::Upgrade, "nginx"), (Kind::Remove, "old-thing")]);
    assert!(p.warnings.iter().any(|s| s.to_string().contains("removes these packages: old-thing")));
    assert!(!w.is("new"), "looking installs nothing");

    // The time of the metadata changes from one rehearsal to the next, and it is not a change.
    fs::write(w.path("up/clock"), "later").unwrap();
    let said = w.run(Action::System { scope: Scope::All, seal: p.seal }).await.unwrap();
    assert!(said.ends_with("They still run: sshd, nginx, docker, and all the containers (2)."), "{said}");
    assert!(said.contains("The server has to restart to finish"), "{said}");
    assert!(w.is("new"));
    assert_eq!(w.calls("-C install nginx-2:1.28.0-1.el9.x86_64"), 1, "that version, from what was downloaded");
    let o = w.overview(false).await;
    assert!(o.pending.is_empty() && o.reboot == Some(true) && o.stale == ["crond.service"], "{o:?}");
    assert_eq!(o.because, ["glibc"]);
    let p = updates::plan(&w.ssh, &w.place, &Scope::All).await.unwrap();
    assert!(p.changes.is_empty(), "nothing pending is not an error");
}

#[tokio::test(flavor = "multi_thread")]
async fn nothing_is_installed_when_something_is_not_as_seen() {
    let w = World::start().await;
    let seen = w.seal(Scope::All).await;
    w.set("more");
    let e = w.run(seen).await.unwrap_err();
    assert!(e.code == Code::Changed && e.detail.contains("no longer what you saw"), "{e:?}");
    w.unset("more");

    w.set("fail-fetch");
    let e = w.run(w.seal(Scope::All).await).await.unwrap_err();
    let said = e.detail.contains("could not be downloaded. Nothing was changed") && e.detail.contains("Timeout");
    assert!(said, "{e:?}");
    w.unset("fail-fetch");

    // Another program holds the lock, and it stays alive.
    let pid = w.ssh.exec("nohup sleep 120 > /dev/null 2>&1 & echo $!").await.unwrap().text();
    fs::write(w.path("var/cache/dnf/metadata_lock.pid"), pid.trim()).unwrap();
    let e = w.run(w.seal(Scope::All).await).await.unwrap_err();
    assert!(e.code == Code::Busy && e.detail.contains("which is installing packages. It is not cut"), "{e:?}");
    w.ssh.exec(&format!("kill {}", pid.trim())).await.unwrap();
    assert!(!w.is("new") && w.calls(INSTALL) == 0);

    // Another program refreshes the list while the packages come.
    w.set("late");
    let e = w.run(w.seal(Scope::All).await).await.unwrap_err();
    assert!(e.code == Code::Changed && w.calls("--downloadonly") == 2, "{e:?}");
    w.unset("late");
    w.unset("more");
    assert!(!w.is("new") && w.calls(INSTALL) == 0);
    w.set("refuses");
    let e = w.run(w.seal(Scope::All).await).await.unwrap_err();
    assert!(e.detail.contains("did not accept the installation. Nothing was changed"), "{e:?}");
    w.unset("refuses");

    // A lock that a dead program left does not count.
    w.run(w.seal(Scope::All).await).await.unwrap();
    assert!(w.is("new"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failure_halfway_says_how_to_repair_and_what_stopped() {
    let w = World::start().await;
    w.set("fail-apply");
    let e = w.run(w.seal(Scope::All).await).await.unwrap_err();
    for part in ["may be half installed", "dnf distro-sync", "Transaction failed"] {
        assert!(e.detail.contains(part), "{part}: {e:?}");
    }
    w.unset("fail-apply");
    for x in ["kills-nginx", "kills-shop", "bad-ssh"] {
        w.set(x);
    }
    let said = w.run(w.seal(Scope::All).await).await.unwrap();
    for part in [
        "These services were running and no longer do: nginx.service",
        "These containers were running and no longer do: shop",
        "SSH does not accept its own configuration",
        "not everything that was running runs now",
    ] {
        assert!(said.contains(part), "{part}: {said}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn it_is_only_offered_when_it_fits_and_nobody_else_installs() {
    let w = World::start().await;
    let plan = async || updates::plan(&w.ssh, &w.place, &Scope::All).await;
    let said = |p: &updates::Plan| p.warnings.iter().map(|s| s.to_string()).collect::<Vec<_>>().join("\n");
    let p = plan().await.unwrap();
    assert!(!said(&p).contains("free space") && !said(&p).contains("firewall"), "{p:?}");
    w.set("network");
    w.put("free", "200");
    let p = plan().await.unwrap();
    assert!(said(&p).contains("little free space in /: 200 MB"), "{p:?}");
    assert!(said(&p).contains("the firewall of the server is updated (firewalld)"), "{p:?}");
    w.put("free", "20");
    let e = plan().await.unwrap_err();
    assert!(e.detail.contains("It does not fit in") && e.detail.contains("20 MB free"), "{e:?}");
    // It filled up after it was seen.
    let e = w.run(Action::System { scope: Scope::All, seal: p.seal }).await.unwrap_err();
    assert!(e.detail.contains("It does not fit in") && w.calls("--downloadonly") == 0 && !w.is("new"), "{e:?}");
    w.unset("free");
    w.set("locked");
    let e = plan().await.unwrap_err();
    assert!(e.code == Code::Busy && e.detail.contains("did not answer in time"), "{e:?}");
}

/// Every session of the SSH of the server dies, as when it restarts. The process that listens stays.
const CUT: &str = r#"
s=$$; while ! grep -q sshd "/proc/$s/exename"; do s=$(cat "/proc/$s/ppid"); done
l=$(cat "/proc/$s/ppid")
for p in /proc/[0-9]*; do if [ "$(cat "$p/ppid" 2>/dev/null)" = "$l" ]; then echo "${p#/proc/}"; fi; done | xargs kill -9
"#;

#[tokio::test(flavor = "multi_thread")]
async fn it_goes_on_without_connection() {
    let w = World::start().await;
    w.set("hang");
    let action = w.seal(Scope::All).await;
    updates::start(&w.engine, "s", &w.place, action.clone()).unwrap();
    until("it did not start", || w.calls(INSTALL) == 1).await;
    let e = w.run(action).await.unwrap_err();
    assert!(e.code == Code::Busy, "only one at a time: {e:?}");

    let cut = tokio::time::timeout(Duration::from_secs(20), w.ssh.exec(CUT)).await;
    assert!(!matches!(cut, Ok(Ok(_))), "the connection survived");
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert!(w.last().running, "it is still followed: {:?}", w.last());
    w.unset("hang");
    until("it did not end", || !w.last().running).await;
    assert!(w.last().fault.is_none() && w.is("new"), "{:?}", w.last());
    assert_eq!(w.calls(INSTALL), 1, "it is never repeated");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_that_restarts_leaves_a_clear_answer() {
    let w = World::start().await;
    w.set("hang");
    updates::start(&w.engine, "s", &w.place, w.seal(Scope::All).await).unwrap();
    until("it did not start", || w.calls(INSTALL) == 1).await;
    // Its number is now that of another process, and nothing says how it ended.
    fs::write(w.path("state/work/begun"), "another start\n").unwrap();
    until("it did not notice", || !w.last().running).await;
    let end = w.last();
    assert!(end.fault.is_some() && end.steps.iter().any(|s| s.state == State::Failed), "{end:?}");
    assert!(end.steps.iter().any(|s| s.what.text.contains("dnf history")), "{end:?}");
    w.unset("hang");
    until("it did not end", || w.is("new")).await;
}

/// The memory of this process is that of the first ServerSave, so the second one knows the server by another name.
#[tokio::test(flavor = "multi_thread")]
async fn it_is_found_again_after_closing_serversave() {
    let w = World::start().await;
    w.set("hang");
    updates::start(&w.engine, "s", &w.place, w.seal(Scope::All).await).unwrap();
    until("it did not start", || w.calls(INSTALL) == 1).await;
    let (_dir, other) = open(&w.sshd, "localhost").await;
    assert!(updates::work(&other, "s").unwrap().is_none());
    let e = updates::run(&other, "s", &w.place, w.update().await).await.unwrap_err();
    assert!(e.code == Code::Busy, "the server says it too: {e:?}");
    // That one failed without touching the record of the first.
    let (_dir, third) = open(&w.sshd, "LOCALHOST").await;
    assert!(!updates::overview(&third, "s", &w.place, false).await.unwrap().pending.is_empty());
    let found = || updates::work(&third, "s").unwrap().unwrap();
    assert!(found().running && matches!(found().action, Action::System { .. }), "{:?}", found());
    w.unset("hang");
    until("it did not end", || !found().running).await;
    assert!(found().fault.is_none() && found().steps[0].what.text.starts_with("Looking whether"), "{:?}", found());
    assert!(w.path("state/work/told").exists(), "its end is told once");
}

#[tokio::test(flavor = "multi_thread")]
async fn without_root_the_list_is_seen_and_nothing_is_touched() {
    let w = World::start().await;
    let (action, update) = (w.seal(Scope::All).await, w.update().await);
    fs::write(w.path("bin/id"), "#!/bin/sh\necho 1000\n").unwrap();
    let o = w.overview(false).await;
    assert!(!o.root && o.pending.len() == 2, "{o:?}");
    assert!(o.unsure.iter().any(|s| s.text.starts_with("Which services")), "only root sees them: {o:?}");
    assert_eq!(updates::plan(&w.ssh, &w.place, &Scope::All).await.unwrap_err().code, Code::Forbidden);
    assert_eq!(w.run(action).await.unwrap_err().code, Code::Forbidden);
    assert_eq!(w.run(update).await.unwrap_err().code, Code::Forbidden);
    assert!(!w.is("new") && w.running() == "sha256:old");
    w.set("offline");
    let o = w.overview(true).await;
    assert!(o.problem.contains("Failed to download metadata"), "{o:?}");
    assert_eq!(o.system, "AlmaLinux 9.9", "the rest still shows");
}

#[tokio::test(flavor = "multi_thread")]
async fn apt_repairs_before_anything_else() {
    let w = World::start().await;
    fs::remove_file(w.path("bin/dnf")).unwrap();
    for t in ["apt-get", "apt-config", "apt-mark", "dpkg"] {
        fs::write(w.path("bin").join(t), include_str!("fake-updates.sh")).unwrap();
    }
    let o = w.overview(false).await;
    assert!(o.pending.len() == 1 && o.pending[0].security && o.automatic == "installs", "{o:?}");
    w.set("half");
    let e = w.run(w.seal(Scope::Security).await).await.unwrap_err();
    assert!(e.detail.contains("dpkg --configure -a") && e.detail.contains("half configured"), "{e:?}");
    w.unset("half");
    // Whether something began to be installed is what decides between the two answers.
    for (flag, text) in [("missing", "Nothing was changed"), ("cut", "half installed")] {
        w.set(flag);
        let e = w.run(w.seal(Scope::Security).await).await.unwrap_err();
        assert!(e.detail.contains(text), "{flag} {e:?}");
        w.unset(flag);
    }
    w.run(w.seal(Scope::Security).await).await.unwrap();
    assert_eq!(w.calls("--force-confold -d install --only-upgrade libssl3"), 3);
    assert_eq!(w.calls("--force-confold --no-download install libssl3=3.0.2-0ubuntu1.21"), 3);
    assert_eq!(w.calls("apt-mark auto libssl3"), 3, "it was not chosen by anybody, and it stays so");
    assert!(w.last().log.contains("asked with noninteractive"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_container_goes_to_the_new_image_and_back() {
    let w = World::start().await;
    let i = updates::images(&w.ssh, &w.place, false).await.unwrap();
    assert!(i.asked.is_none() && i.containers.iter().all(|c| c.news == News::Unasked), "{i:?}");
    let i = updates::images(&w.ssh, &w.place, true).await.unwrap();
    let get = |n: &str| i.containers.iter().find(|c| c.name == n).unwrap();
    assert!(get("shop").news == News::Newer && get("shop").updates && get("shop").previous.is_none(), "{i:?}");
    assert!(get("hand").news == News::Unknown && !get("hand").updates, "{i:?}");
    assert_eq!(get("hand").database, "postgres 16");
    assert!(get("hand").why.as_ref().unwrap().text.contains("does not answer more questions"));
    assert!(!serde_json::to_string(&i).unwrap().contains("hunter2"));
    let kept = updates::images(&w.ssh, &w.place, false).await.unwrap();
    assert!(kept.asked.is_some() && kept.containers.iter().any(|c| c.news == News::Newer), "{kept:?}");

    let p = updates::image_plan(&w.ssh, &w.place, "shop").await.unwrap();
    assert!(p.changed == Some(true) && p.service == "web" && p.others.is_empty(), "{p:?}");
    let e = updates::image_plan(&w.ssh, &w.place, "hand").await.unwrap_err();
    assert!(e.detail.contains("started by hand"), "{e:?}");
    let e = w.run(update_to("hand", &p.seal)).await.unwrap_err();
    assert!(e.detail.contains("started by hand"), "{e:?}");

    let e = w.run(back_to("sha256:old", "sha256:old")).await.unwrap_err();
    assert!(e.detail.contains("previous image is no longer"), "{e:?}");
    let said = w.run(w.update().await).await.unwrap();
    assert!(said.contains("shop runs with the new image") && w.running() == "sha256:new", "{said}");
    assert_eq!((w.calls(" pull web"), w.calls("--no-deps --pull never web")), (1, 1));
    assert_eq!(w.calls("docker tag sha256:old serversave/previous:"), 1);
    let i = updates::images(&w.ssh, &w.place, false).await.unwrap();
    assert!(i.containers.iter().any(|c| c.name == "shop" && c.previous.is_some()), "{i:?}");
    let said = w.run(w.update().await).await.unwrap();
    assert!(said.contains("already had the newest image"), "{said}");

    let said = w.run(w.back().await).await.unwrap();
    assert!(said.contains("runs again with the image it had before") && w.running() == "sha256:old", "{said}");
    assert_eq!(w.calls("prune") + w.calls(" rm") + w.calls(" down"), 0, "nothing is deleted");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_container_that_does_not_come_back_keeps_its_way_back() {
    let w = World::start().await;
    w.set("fail-pull");
    let e = w.run(w.update().await).await.unwrap_err();
    assert!(e.detail.contains("The container goes on as it was") && w.running() == "sha256:old", "{e:?}");
    assert!(e.detail.contains("TLS handshake") && !e.detail.contains("hunter2"), "{e:?}");
    w.unset("fail-pull");
    for (how, text) in [("sick", "does not stay well"), ("falls", "exited"), ("fail-up", "port is already allocated")] {
        w.set(how);
        let e = w.run(w.update().await).await.unwrap_err();
        assert!(e.detail.contains(text) && e.detail.contains("Go back"), "{how}: {e:?}");
        assert!(!w.last().log.contains("hunter2") && !e.detail.contains("hunter2"), "{how}: {e:?}");
        w.unset(how);
        w.run(w.back().await).await.unwrap();
        assert_eq!(w.running(), "sha256:old", "{how}");
    }
    let seen = w.update().await;
    w.set("no-compose");
    let e = updates::image_plan(&w.ssh, &w.place, "shop").await.unwrap_err();
    assert!(e.detail.contains("docker compose"), "{e:?}");
    w.unset("no-compose");
    fs::remove_file(w.path("up/shop/compose.yml")).unwrap();
    let e = updates::image_plan(&w.ssh, &w.place, "shop").await.unwrap_err();
    assert!(e.detail.contains("no longer there"), "{e:?}");
    let e = w.run(seen).await.unwrap_err();
    assert!(e.detail.contains("no longer there") && w.running() == "sha256:old", "{e:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_database_does_not_jump_to_another_major_version() {
    let w = World::start().await;
    w.set("database");
    w.set("major");
    let e = w.run(w.update().await).await.unwrap_err();
    assert!(e.detail.contains("postgres 17 instead of postgres 16"), "{e:?}");
    assert_eq!(w.running(), "sha256:old");
    let tag = fs::read_to_string(w.path("up/tag")).unwrap();
    assert_eq!(tag.trim(), "sha256:old", "the tag is again that of the image in use");
    assert_eq!(w.calls(" up "), 0);
    w.unset("major");
    w.run(w.update().await).await.unwrap();
    assert_eq!(w.running(), "sha256:new");
}

/// Nothing was downloaded into use, and the container is the same.
fn untouched(w: &World) {
    assert!(w.running() == "sha256:old" && w.calls(" up --detach") == 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_version_that_counts_is_that_of_the_image_the_file_names() {
    let w = World::start().await;
    w.put("image", "postgres:16");
    w.put("wants", "postgres:17");
    w.put("env-old", "PG_MAJOR=16");
    w.put("env-seventeen", "PG_MAJOR=17");
    w.put("next", "sha256:seventeen");
    // The old tag already has a newer image of its own version.
    w.put("tag", "sha256:new");
    w.put("env-new", "PG_MAJOR=16");
    let p = updates::image_plan(&w.ssh, &w.place, "shop").await.unwrap();
    assert_eq!(p.image, "postgres:16 → postgres:17");
    let e = w.run(update_to("shop", &p.seal)).await.unwrap_err();
    assert!(e.detail.contains("postgres 17 instead of postgres 16"), "{e:?}");
    untouched(&w);

    // The same image under another name.
    w.put("next", "sha256:old");
    let said = w.run(w.update().await).await.unwrap();
    assert!(said.contains("name another image now (postgres:17)") && !said.contains("newest"), "{said}");
    // And one that does open the data.
    w.put("next", "sha256:sixteen");
    w.put("env-sixteen", "PG_MAJOR=16");
    let said = w.run(w.update().await).await.unwrap();
    assert!(said.contains("runs with the new image") && w.running() == "sha256:sixteen", "{said}");
    w.put("wants", "postgres:18");
    let e = w.run(w.back().await).await.unwrap_err();
    assert!(e.detail.contains("name another image now (postgres:18)") && w.running() == "sha256:sixteen", "{e:?}");
    w.put("wants", "postgres:17");
    w.run(w.back().await).await.unwrap();
    assert_eq!(w.running(), "sha256:old");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_store_does_not_change_its_version_without_saying_it() {
    let w = World::start().await;
    w.put("image", "redis:latest");
    w.put("env-old", "REDIS_VERSION=7.2.5");
    w.put("env-new", "REDIS_VERSION=8.2.0");
    let p = updates::image_plan(&w.ssh, &w.place, "shop").await.unwrap();
    assert_eq!(p.database, "redis");
    let e = w.run(update_to("shop", &p.seal)).await.unwrap_err();
    assert!(e.detail.contains("redis 8 instead of redis 7"), "{e:?}");
    untouched(&w);
    w.put("env-new", "PATH=/bin");
    let e = w.run(w.update().await).await.unwrap_err();
    assert!(e.detail.contains("does not say which version it is"), "{e:?}");
    untouched(&w);
    let tag = fs::read_to_string(w.path("up/tag")).unwrap();
    assert_eq!(tag.trim(), "sha256:old", "the tag is again that of the image in use");

    // The one of Bitnami has no version among its variables.
    let pulls = w.calls(" pull web");
    w.put("image", "bitnami/postgresql:16");
    w.put("env-old", "APP=x");
    let e = updates::image_plan(&w.ssh, &w.place, "shop").await.unwrap_err();
    assert!(e.detail.contains("It keeps data (postgres)") && !e.detail.contains('?'), "{e:?}");
    assert_eq!(w.calls(" pull web"), pulls, "nothing is downloaded");
    w.put("env-new", "REDIS_VERSION=7.4.0");
    w.put("env-old", "REDIS_VERSION=7.2.5");
    w.put("image", "redis:latest");
    w.run(w.update().await).await.unwrap();
    assert_eq!(w.running(), "sha256:new");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_container_never_starts_without_its_data() {
    let w = World::start().await;
    let config = |from: &str| {
        let volume = format!(r#"{{"type":"bind","source":"{from}","target":"/data"}}"#);
        format!(r#"{{"services":{{"web":{{"image":"ghcr.io/me/shop:1","volumes":[{volume}]}}}}}}"#)
    };
    w.put("mounts", r#"[{"Type":"bind","Source":"/home/bob/data","Destination":"/data"}]"#);
    w.put("config", &config("/home/bob/data"));
    let seen = w.update().await;
    w.put("config", &config("/root/data"));
    for e in [updates::image_plan(&w.ssh, &w.place, "shop").await.unwrap_err(), w.run(seen).await.unwrap_err()] {
        assert!(e.detail.contains("/data: /home/bob/data → /root/data") && e.detail.contains("compose up -d"), "{e:?}");
    }
    untouched(&w);
    w.put("config", &config("/home/bob/data"));
    w.run(w.update().await).await.unwrap();
    let back = w.back().await;
    w.put("config", &config("/root/data"));
    let e = w.run(back).await.unwrap_err();
    assert!(e.detail.contains("would not have the same data") && w.running() == "sha256:new", "{e:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn after_two_bad_updates_it_goes_back_to_the_one_that_worked() {
    let w = World::start().await;
    w.set("sick");
    w.run(w.update().await).await.unwrap_err();
    w.put("next", "sha256:third");
    w.run(w.update().await).await.unwrap_err();
    assert_eq!(w.running(), "sha256:third");
    let said = w.run(w.back().await).await.unwrap();
    assert!(said.contains("runs again") && w.running() == "sha256:old", "{said}");
    // When the one that runs is well, the way back is that one.
    w.unset("sick");
    w.unset("next");
    w.run(w.update().await).await.unwrap();
    w.put("next", "sha256:third");
    w.run(w.update().await).await.unwrap();
    w.run(w.back().await).await.unwrap();
    assert_eq!(w.running(), "sha256:new");
}

#[tokio::test(flavor = "multi_thread")]
async fn what_compose_says_does_not_show_a_value() {
    let w = World::start().await;
    let seen = w.update().await;
    for (how, parts) in [("bad-env", ["shop/.env", "line 2"]), ("bad-value", ["services.web.environment.DB_PASS"; 2])] {
        w.set(how);
        for e in
            [updates::image_plan(&w.ssh, &w.place, "shop").await.unwrap_err(), w.run(seen.clone()).await.unwrap_err()]
        {
            let all = format!("{e:?}");
            assert!(all.contains("does not accept the files") && parts.iter().all(|p| all.contains(p)), "{all}");
            assert!(!all.contains("hunter2") && !all.contains("DB PASSWORD"), "{all}");
        }
        w.unset(how);
    }
    // A service that only exists with its profile.
    w.set("profile");
    w.run(w.update().await).await.unwrap();
    assert_eq!(w.running(), "sha256:new");
}

#[tokio::test(flavor = "multi_thread")]
async fn only_what_was_seen_is_changed() {
    let w = World::start().await;
    let changed = async |action: Action| {
        let e = w.run(action).await.unwrap_err();
        assert!(e.code == Code::Changed && e.detail.contains("no longer as you saw it"), "{e:?}");
    };
    // Another file, or another image, under the same names.
    let seen = w.update().await;
    fs::write(w.path("up/shop/compose.yml"), "services: {web: {}}\n").unwrap();
    changed(seen).await;
    let seen = w.update().await;
    fs::write(w.path("up/running"), "sha256:other\n").unwrap();
    changed(seen).await;
    assert_eq!((w.calls(" pull web"), w.calls(" up ")), (0, 0));
    // While the image was coming.
    fs::write(w.path("up/running"), "sha256:old\n").unwrap();
    w.set("meanwhile");
    changed(w.update().await).await;
    assert_eq!((w.calls(" pull web"), w.calls(" up "), w.running().as_str()), (1, 0, "sha256:other"));
    w.unset("meanwhile");

    fs::write(w.path("up/running"), "sha256:old\n").unwrap();
    w.run(w.update().await).await.unwrap();
    changed(back_to("sha256:new", "sha256:older")).await;
    changed(back_to("sha256:old", "sha256:old")).await;
    assert_eq!(w.running(), "sha256:new");
}

#[tokio::test(flavor = "multi_thread")]
async fn what_cannot_be_known_is_said() {
    let w = World::start().await;
    let o = w.overview(false).await;
    assert!(o.unsure.is_empty(), "{o:?}");
    w.set("silent");
    let o = w.overview(false).await;
    assert!(o.pending.is_empty() && o.problem.contains("did not answer in time"), "{o:?}");
    w.unset("silent");
    w.set("blind");
    let o = w.overview(false).await;
    let said = o.unsure.iter().map(|s| s.to_string()).collect::<Vec<_>>().join("\n");
    for part in ["fix security problems", "still use the version before", "has to restart"] {
        assert!(said.contains(part), "{part}: {said}");
    }
    assert!(o.reboot.is_none() && o.pending.len() == 2, "{o:?}");
    let p = updates::image_plan(&w.ssh, &w.place, "shop").await.unwrap();
    assert!(p.changed.is_none(), "{p:?}");
    let said = w.run(w.seal(Scope::All).await).await.unwrap();
    for part in ["whether the services that were running", "Docker did not answer", "It could not be known whether"] {
        assert!(said.contains(part), "{part}: {said}");
    }
    assert!(!said.contains("They still run") && !said.contains("no longer do"), "{said}");
}
