//! Trivy over a real OpenSSH server, with imitations of Trivy, of the package managers and of Docker.
mod common;
use common::*;
use serversave_core::{
    engine::Engine,
    error::{Code, Result},
    secrets::MemorySecrets,
    ssh::{probe, Ssh},
    trivy::{self, Action, Checks, Place, Target},
    work::State,
};
use std::{fs, path::PathBuf, sync::Arc, time::Duration};

const DNF: [&str; 8] = ["timeout", "dnf", "rpm", "docker", "curl", "uname", "sha256sum", "setsid"];
const APT: [&str; 9] = ["timeout", "apt-get", "dpkg", "dpkg-query", "docker", "curl", "uname", "sha256sum", "setsid"];
const ALL: Checks = Checks { vulnerabilities: true, configuration: true, secrets: true };
const REAL: &str = include_str!("trivy-folder.json");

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
    async fn start(tools: &[&str], installed: bool) -> Self {
        let sshd = Sshd::start();
        let (d, base) = (sshd.dir.path().to_path_buf(), unix(sshd.dir.path()));
        for p in ["up", "etc", "usr", "proc", "app"] {
            fs::create_dir_all(d.join(p)).unwrap();
        }
        fs::write(d.join("etc/os-release"), "PRETTY_NAME=\"AlmaLinux 9.9\"\n").unwrap();
        fs::write(d.join("proc/meminfo"), "MemTotal: 4000000 kB\nMemAvailable: 2048000 kB\n").unwrap();
        fs::write(d.join("up/result"), REAL).unwrap();
        let fake = include_str!("fake-trivy.sh").replace("\r\n", "\n");
        for t in tools {
            fs::write(d.join("bin").join(t), &fake).unwrap();
        }
        // Its own name does not say that it is Trivy until it is installed.
        fs::write(d.join("bin/trivy-program"), &fake).unwrap();
        if installed {
            fs::write(d.join("usr/trivy"), &fake).unwrap();
        }
        fs::write(d.join("bin/id"), "#!/bin/sh\necho 0\n").unwrap();
        let place = Place {
            state: format!("{base}/state"),
            etc: format!("{base}/etc"),
            proc: format!("{base}/proc"),
            trivy: format!("{base}/usr/trivy"),
            root: "/".into(),
            room: 1,
        };
        let (dir, engine) = open(&sshd, "127.0.0.1").await;
        let ssh = engine.ssh("s").await.unwrap();
        Self { engine, ssh, place, sshd, _dir: dir }
    }
    fn path(&self, p: &str) -> PathBuf {
        self.sshd.dir.path().join(p)
    }
    fn set(&self, p: &str) {
        fs::write(self.path("up").join(p), "").unwrap();
    }
    fn unset(&self, p: &str) {
        fs::remove_file(self.path("up").join(p)).unwrap();
    }
    fn calls(&self) -> String {
        String::from_utf8_lossy(&fs::read(self.path("up/calls")).unwrap_or_default()).into_owned()
    }
    async fn run(&self, action: Action) -> Result<String> {
        trivy::run(&self.engine, "s", &self.place, action).await
    }
    async fn folder(&self) -> Result<String> {
        self.run(folder(&self.place)).await
    }
    async fn overview(&self) -> trivy::Overview {
        trivy::overview(&self.engine, "s", &self.place).await.unwrap()
    }
    async fn report(&self) -> trivy::Report {
        let key = &self.overview().await.scanned[0].key;
        trivy::report(&self.ssh, &self.place, key).await.unwrap()
    }
}

fn scan(target: Target) -> Action {
    Action::Scan { target, checks: ALL }
}
fn folder(place: &Place) -> Action {
    scan(Target::Folder { path: place.state.replace("/state", "/app") })
}

async fn until(what: &str, mut ready: impl FnMut() -> bool) {
    for _ in 0..3000 {
        if ready() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("{what}");
}

#[tokio::test(flavor = "multi_thread")]
async fn it_is_installed_from_its_makers_and_removed_whole() {
    let w = World::start(&DNF, false).await;
    let o = w.overview().await;
    assert!(o.root && o.version.is_none() && !o.ours && o.installer.as_deref() == Some("dnf"), "{o:?}");
    let e = w.run(Action::Database).await.unwrap_err();
    assert!(e.detail.contains("Trivy is not installed"), "{e:?}");
    let e = w.run(Action::Uninstall).await.unwrap_err();
    assert!(e.detail.contains("did not install this Trivy"), "{e:?}");

    let files = ["etc/yum.repos.d/serversave-trivy.repo", "etc/pki/rpm-gpg/RPM-GPG-KEY-serversave-trivy"];
    for (how, said) in [
        ("no-network", "could not download the key"),
        ("other-key", "not the one of the makers"),
        ("fail-install", "What was added for it was removed"),
        ("odd-machine", "publish no package for this system"),
    ] {
        w.set(how);
        let e = w.run(Action::Install).await.unwrap_err();
        assert!(e.detail.contains(said), "{how}: {e:?}");
        assert!(files.iter().all(|f| !w.path(f).exists()) && !w.path("state/installed").exists(), "{how}");
        w.unset(how);
    }
    assert_eq!(w.calls().matches("dnf ").count(), 1, "with another key it is not even tried");

    let said = w.run(Action::Install).await.unwrap();
    assert!(said.ends_with("Trivy 0.77.0 is installed"), "{said}");
    let repo = fs::read_to_string(w.path(files[0])).unwrap();
    assert!(repo.contains("gpgcheck=1\n") && repo.contains("releases/$basearch/\n"), "{repo}");
    assert!(repo.contains("excludepkgs=trivy-0.69.4* trivy-0.69.5* trivy-0.69.6* \n"), "{repo}");
    assert!(w.calls().contains("--disablerepo=* --enablerepo=serversave-trivy install trivy"));
    let o = w.overview().await;
    assert!(o.version.as_deref() == Some("0.77.0") && o.ours && o.database.is_none(), "{o:?}");
    assert!(w.run(Action::Install).await.unwrap().ends_with("was already installed"));

    w.run(Action::Database).await.unwrap();
    assert_eq!(w.overview().await.database.unwrap().to_rfc3339(), "2026-12-27T06:00:00+00:00");
    w.folder().await.unwrap();
    w.set("fail-remove");
    assert!(w.run(Action::Uninstall).await.unwrap_err().detail.contains("could not remove Trivy"));
    assert!(w.overview().await.ours);
    w.unset("fail-remove");
    w.run(Action::Uninstall).await.unwrap();
    assert!(files.iter().all(|f| !w.path(f).exists()) && !w.path("state/cache").exists());
    let o = w.overview().await;
    assert!(o.version.is_none() && !o.ours && o.scanned.len() == 1, "the results stay: {o:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn with_apt_only_that_repository_is_used() {
    let w = World::start(&APT, false).await;
    w.run(Action::Install).await.unwrap();
    let list = fs::read_to_string(w.path("etc/apt/sources.list.d/serversave-trivy.list")).unwrap();
    assert!(list.starts_with("deb [signed-by=") && list.ends_with("/deb generic main\n"), "{list}");
    let pin = fs::read_to_string(w.path("etc/apt/preferences.d/serversave-trivy")).unwrap();
    assert_eq!(pin.matches("Pin-Priority: -1").count(), 3);
    assert!(w.calls().contains("Dir::Etc::sourceparts=- -o APT::Get::List-Cleanup=0 --no-install-recommends install"));
    assert!(w.overview().await.version.as_deref() == Some("0.77.0"));
    w.run(Action::Uninstall).await.unwrap();
    assert!(!w.path("etc/apt/sources.list.d/serversave-trivy.list").exists() && w.calls().contains("purge trivy"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_dangerous_or_unknown_program_never_runs() {
    let w = World::start(&DNF, true).await;
    fs::write(w.path("up/version"), "0.69.4").unwrap();
    let o = w.overview().await;
    assert!(o.stolen && o.version.as_deref() == Some("0.69.4"), "{o:?}");
    for action in [Action::Database, Action::Install, scan(Target::System)] {
        let e = w.run(action).await.unwrap_err();
        assert!(e.detail.contains("published by an attacker"), "{e:?}");
    }
    fs::write(w.path("up/version"), "0.69.40").unwrap();
    assert!(!w.overview().await.stolen);
    // One that is not from a package.
    w.set("copied");
    assert!(w.overview().await.version.is_none());
    assert!(w.run(Action::Database).await.is_err());
    assert!(!w.calls().contains("trivy image"), "{}", w.calls());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_scan_is_kept_compared_and_never_shows_a_secret() {
    let w = World::start(&DNF, true).await;
    let said = w.folder().await.unwrap();
    assert!(said.contains("findings:") && said.contains("critical"), "{said}");
    let calls = w.calls();
    let call = calls.lines().find(|l| l.starts_with("trivy fs")).unwrap();
    assert!(call.contains("--scanners vuln,misconfig,secret --skip-db-update"), "{call}");

    let o = w.overview().await;
    let s = &o.scanned[0];
    assert!(s.kind == "folder" && s.name.ends_with("/app") && s.at.is_some(), "{s:?}");
    let sum = s.summary.clone().unwrap();
    assert!(sum.counts.secrets == 2 && !sum.compared, "{sum:?}");
    // The count was left on the server, so the screen does not wait for it.
    assert!(w.path(&format!("state/targets/{}/summary", s.key)).exists());

    // Everything that reaches the screen, and what stays in the log.
    let r = w.report().await;
    let work = trivy::work(&w.engine, "s").unwrap().unwrap();
    let all = [serde_json::to_string(&r), serde_json::to_string(&o), serde_json::to_string(&work)];
    for text in all.map(|t| t.unwrap()) {
        for word in ["THE-VALUE", "const k", "const gh", "*****", "\"Match\"", "\"Code\""] {
            assert!(!text.contains(word), "{word}: {text}");
        }
    }

    // The next one no longer has lodash.
    fs::write(w.path("up/result"), REAL.replace("\"lodash\"", "\"other\"")).unwrap();
    w.folder().await.unwrap();
    let r = w.report().await;
    assert!(r.summary.compared && r.summary.new > 0 && r.summary.gone == r.summary.new, "{:?}", r.summary);
    assert!(r.gone.iter().all(|f| f.package == "lodash"));

    trivy::forget(&w.ssh, &w.place, &r.key).await.unwrap();
    assert!(w.overview().await.scanned.is_empty());
    assert_eq!(trivy::report(&w.ssh, &w.place, &r.key).await.unwrap_err().code, Code::NotFound);
    assert!(trivy::forget(&w.ssh, &w.place, "../../etc").await.is_err() && w.path("etc").exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_finding_is_accepted_and_looked_at_again() {
    let w = World::start(&DNF, true).await;
    w.folder().await.unwrap();
    let r = w.report().await;
    let (before, f) = (r.summary.counts.clone(), r.findings[0].clone());
    let accept = |reason: Option<&'static str>| {
        let (ssh, place, what) = (w.ssh.clone(), w.place.clone(), f.what.clone());
        async move { trivy::ignore(&ssh, &place, &what, "it's \"this\"\n$(reboot)", reason).await }
    };
    assert!(accept(Some("  ")).await.is_err());
    assert_eq!(accept(Some("nobody's use; $(x)")).await.unwrap().len(), 1);
    assert_eq!(accept(Some("other reason")).await.unwrap().len(), 1, "it is not repeated");
    let o = w.overview().await;
    let s = o.scanned[0].summary.clone().unwrap();
    assert!(s.ignored == 1 && s.counts != before && o.ignored[0].reason == "other reason", "{o:?}");
    assert!(w.report().await.findings.iter().any(|x| x.ignored.as_deref() == Some("other reason")));
    assert!(accept(None).await.unwrap().is_empty());
    assert_eq!(w.overview().await.scanned[0].summary.clone().unwrap().counts, before);
    assert!(trivy::ignore(&w.ssh, &w.place, "secret|$(x)|a", "", Some("a")).await.is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn one_that_fails_does_not_stop_the_rest() {
    let w = World::start(&DNF, true).await;
    w.set("fail-db-image");
    fs::write(w.path("proc/meminfo"), "MemAvailable: 300000 kB\n").unwrap();
    let said = w.run(scan(Target::Running)).await.unwrap();
    // The two containers with the same image are one scan.
    for part in [
        "Looking at shop/web:1 (1 of 2)",
        "Looking at postgres:16 (2 of 2)",
        "postgres:16: Trivy could not look at it",
        "unable to find the specified image",
        "little free memory (292 MB)",
    ] {
        assert!(said.contains(part), "{part}: {said}");
    }
    let o = w.overview().await;
    assert_eq!((o.scanned.len(), o.scanned[0].name.as_str()), (1, "shop/web:1"));
    assert_eq!((o.images.len(), o.containers.len(), o.containers[0].updates), (2, 3, true));

    // Without connection to the list, the one from before is enough.
    w.set("no-network");
    let said = w.run(scan(Target::Image { name: "shop/web:1".into() })).await.unwrap();
    assert!(said.contains("The one from 2026-12-27 was used"), "{said}");
    let key = w.overview().await.scanned.iter().find(|s| s.name == "shop/web:1").unwrap().key.clone();
    let saved = trivy::report(&w.ssh, &w.place, &key).await.unwrap();
    assert!(saved.notes.iter().any(|m| m.to_string().contains("The one from 2026-12-27 was used")), "{saved:?}");
    fs::remove_dir_all(w.path("state/cache")).unwrap();
    assert!(w.folder().await.unwrap_err().detail.contains("could not be downloaded"));
    w.unset("no-network");

    for (how, said) in [("slow", "took too long"), ("out-of-memory", "ran out of memory")] {
        w.set(how);
        let e = w.folder().await.unwrap_err();
        assert!(e.detail.contains(said) && e.detail.contains("Nothing could be looked at"), "{how}: {e:?}");
        w.unset(how);
    }
    w.set("empty");
    assert!(w.run(scan(Target::Running)).await.unwrap_err().detail.contains("No container is running"));
    let gone = scan(Target::Image { name: "gone:1".into() });
    assert!(w.run(gone).await.unwrap_err().detail.contains("no longer on the server"));
    let gone = scan(Target::Folder { path: "/not/here".into() });
    assert!(w.run(gone).await.unwrap_err().detail.contains("no longer on the server"));
    let place = Place { room: u32::MAX, ..w.place.clone() };
    let e = trivy::run(&w.engine, "s", &place, scan(Target::System)).await.unwrap_err();
    assert!(e.detail.contains("not enough room on the disk"), "{e:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_scan_is_stopped_and_an_installation_is_not() {
    let w = World::start(&DNF, true).await;
    w.folder().await.unwrap();
    fs::remove_file(w.path("up/scanning")).unwrap();
    w.set("hang");
    trivy::start(&w.engine, "s", &w.place, folder(&w.place)).unwrap();
    until("it looks", || w.path("up/scanning").exists()).await;
    let e = trivy::start(&w.engine, "s", &w.place, Action::Database).unwrap_err();
    assert_eq!(e.code, Code::Busy);
    trivy::stop(&w.ssh, &w.place).await.unwrap();
    until("it stopped", || !trivy::work(&w.engine, "s").unwrap().unwrap().running).await;
    let last = trivy::work(&w.engine, "s").unwrap().unwrap();
    assert!(last.fault.unwrap().what.unwrap().text.starts_with("It was stopped"));
    assert!(!w.path("state/work/tmp").exists());
    let o = w.overview().await;
    assert!(o.scanned.len() == 1 && o.scanned[0].summary.is_some(), "the result from before stays");

    fs::remove_file(w.path("usr/trivy")).unwrap();
    trivy::start(&w.engine, "s", &w.place, Action::Install).unwrap();
    until("it installs", || w.calls().contains("install trivy")).await;
    let e = trivy::stop(&w.ssh, &w.place).await.unwrap_err();
    assert!(e.detail.contains("not stopped halfway"), "{e:?}");
    w.unset("hang");
    until("it is installed", || !trivy::work(&w.engine, "s").unwrap().unwrap().running).await;
    assert!(w.overview().await.version.is_some());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_scan_goes_on_without_connection_and_is_picked_up() {
    let w = World::start(&DNF, true).await;
    w.set("hang");
    trivy::start(&w.engine, "s", &w.place, folder(&w.place)).unwrap();
    until("it looks", || w.path("up/scanning").exists()).await;
    // Another ServerSave, which knows nothing of what this one started.
    let (_dir, other) = open(&w.sshd, "localhost").await;
    trivy::overview(&other, "s", &w.place).await.unwrap();
    let seen = trivy::work(&other, "s").unwrap().unwrap();
    assert!(seen.running && matches!(seen.action, Action::Scan { target: Target::Folder { .. }, .. }), "{seen:?}");
    w.unset("hang");
    until("it ended", || !trivy::work(&other, "s").unwrap().unwrap().running).await;
    let seen = trivy::work(&other, "s").unwrap().unwrap();
    assert!(seen.result.is_some() && seen.steps.iter().all(|s| s.state != State::Failed), "{seen:?}");
    let o = trivy::overview(&other, "s", &w.place).await.unwrap();
    assert!(o.scanned[0].summary.is_some());
}

#[tokio::test(flavor = "multi_thread")]
async fn without_root_it_says_so() {
    let w = World::start(&DNF, true).await;
    fs::write(w.path("bin/id"), "#!/bin/sh\necho 1000\n").unwrap();
    let o = w.overview().await;
    assert!(!o.root && o.version.is_some());
    let e = w.folder().await.unwrap_err();
    assert_eq!(e.code, Code::Forbidden);
    assert!(!w.calls().contains("trivy fs"));
}

#[tokio::test(flavor = "multi_thread")]
async fn what_was_not_looked_at_is_not_a_clean_result() {
    let w = World::start(&DNF, true).await;
    let notes = async || w.report().await.notes.iter().map(|n| n.to_string()).collect::<Vec<_>>().join("\n");
    // As the real one answers for a folder with nothing that it knows.
    fs::write(w.path("up/result"), r#"{"SchemaVersion":2,"CreatedAt":"2026-12-27T16:46:12Z"}"#).unwrap();
    let said = w.folder().await.unwrap();
    assert!(said.contains("Nothing was found in what could be looked at"), "{said}");
    let said = notes().await;
    assert!(said.contains("no library was checked") && said.contains("no option was checked"), "{said}");
    assert!(w.overview().await.scanned[0].summary.as_ref().unwrap().partial);
    // And for one with a list of libraries without problems.
    let clean = r#"{"Results":[{"Target":"package-lock.json","Class":"lang-pkgs","Type":"npm"},{"Target":"Dockerfile","Class":"config"}]}"#;
    fs::write(w.path("up/result"), clean).unwrap();
    assert!(w.folder().await.unwrap().ends_with("Nothing was found") && notes().await.is_empty());

    // The one before is damaged, and so is the list of the accepted ones.
    let key = w.overview().await.scanned[0].key.clone();
    fs::write(w.path(&format!("state/targets/{key}/previous.json.gz")), "no").unwrap();
    fs::write(w.path("state/ignored"), "{").unwrap();
    let said = notes().await;
    assert!(said.contains("not known what changed") && said.contains("all of them are counted"), "{said}");
    let o = w.overview().await;
    assert!(o.docker && o.unread.len() == 1 && o.unread[0].text.contains("accepted"), "{o:?}");
    fs::remove_file(w.path("state/ignored")).unwrap();

    // One whose result cannot be read is not one without problems.
    fs::write(w.path("up/result"), "{ cut").unwrap();
    let said = w.folder().await.unwrap();
    assert!(said.contains("could not be counted") && !said.contains("Nothing was found"), "{said}");

    w.set("no-docker");
    let o = w.overview().await;
    assert!(!o.docker && o.unread.len() == 2 && o.version.is_some(), "{o:?}");
    for target in [Target::Running, Target::Image { name: "shop/web:1".into() }] {
        assert!(w.run(scan(target)).await.unwrap_err().detail.contains("Docker does not answer"));
    }
}
