//! The space of a server over a real OpenSSH. Files, links and folders are real ones, in a folder of the test;
//! dnf, apt, journalctl, docker and df are imitations. Every cleaning is judged by the whole tree that is left.
mod common;
use common::*;
use serversave_core::{
    engine::Engine,
    error::Code,
    secrets::MemorySecrets,
    space::{biggest, cancel, folder, overview, run, scan, start, work, Action, Kind, Place, Scan, Sort},
    ssh::{probe, Ssh},
    work::State,
};
use std::{fs, path::PathBuf, sync::Arc, time::Duration};

const DNF: [&str; 9] = ["id", "uname", "df", "dnf", "rpm", "journalctl", "runuser", "docker", "dd"];

struct World {
    engine: Arc<Engine>,
    ssh: Arc<Ssh>,
    place: Place,
    sshd: Sshd,
    _dir: tempfile::TempDir,
}

impl World {
    async fn start(tools: &[&str]) -> Self {
        let sshd = Sshd::start();
        let base = unix(sshd.dir.path());
        fs::remove_file(sshd.dir.path().join("bin/docker")).unwrap();
        for t in tools {
            fs::write(sshd.dir.path().join("bin").join(t), include_str!("fake-space.sh")).unwrap();
        }
        let dir = tempfile::tempdir().unwrap();
        let secrets = Arc::new(MemorySecrets::default());
        let engine =
            Engine::open(dir.path().join("cfg"), dir.path().join("copies"), secrets, Arc::new(|_| {})).unwrap();
        engine.save_server(sshd.server(Some(probe("127.0.0.1", sshd.port).await.unwrap()), vec![]), None).unwrap();
        let ssh = engine.ssh("s").await.unwrap();
        // Everything is written and read during the test, so only the date of the content is an old one.
        let place = Place {
            root: format!("{base}/vps"),
            proc: format!("{base}/proc"),
            days: 10,
            changed: 0,
            big_log: 8,
            container_log: 8,
        };
        let w = Self { engine, ssh, place, sshd, _dir: dir };
        w.sh("mkdir -p proc/1/fd proc/self; echo '1 0 8:1 / / rw - ext4 /dev/sda1 rw' > proc/self/mountinfo; mkdir -p vps/tmp vps/var/tmp vps/var/log vps/var/crash vps/var/cache vps/root vps/etc outside; echo precious > outside/syslog.1; echo x > outside/keep; touch -d '90 days ago' outside/*").await;
        w
    }
    fn path(&self, p: &str) -> PathBuf {
        self.sshd.dir.path().join(p)
    }
    /// Runs something in the folder of the test, on the "server".
    async fn sh(&self, script: &str) -> String {
        let all = format!("cd {} || exit 1\nold() {{ mkdir -p \"$(dirname \"$1\")\"; head -c \"${{2:-9000}}\" /dev/urandom > \"$1\"; touch -d '90 days ago' -- \"$1\"; }}\n{script}", unix(self.sshd.dir.path()));
        self.ssh.exec(&all).await.unwrap().ok().unwrap().text()
    }
    /// Everything that is on the "server": folders, files with their content, and links.
    async fn tree(&self) -> Vec<String> {
        let out = self.sh("find vps outside \\( -type l -printf 'l %p %l\\0' \\) -o \\( -type d -printf 'd %p\\0' \\) -o \\( -type f -printf 'f %p %s\\0' \\) | sort -z | tr '\\n\\0' '?\\n'").await;
        out.lines().map(String::from).collect()
    }
    fn calls(&self) -> String {
        fs::read_to_string(self.path("calls")).unwrap_or_default()
    }
    async fn scan(&self) -> Scan {
        scan(&self.engine, "s", &self.place).await.unwrap()
    }
    async fn clean(&self, s: &Scan, kinds: &[Kind]) -> serversave_core::error::Result<String> {
        run(&self.engine, "s", &self.place, Action::Clean { scan: s.id.clone(), kinds: kinds.to_vec() }).await
    }
}

/// What is no longer there, without the folder of the test in the names.
fn lost(before: &[String], after: &[String]) -> Vec<String> {
    assert!(after.iter().all(|a| before.contains(a)), "nothing new: {after:#?}");
    before.iter().filter(|b| !after.contains(b)).map(|b| b[2..].rsplit_once(' ').unwrap().0.to_string()).collect()
}

fn names(s: &Scan, kind: Kind) -> Vec<String> {
    let all = s.junk.iter().filter(|j| j.kind == kind).flat_map(|j| &j.items);
    let mut all: Vec<_> =
        all.map(|i| i.name.split_once("/vps/").map_or(i.name.as_str(), |x| x.1).to_string()).collect();
    all.sort();
    all
}

/// Names as hostile as they can be, links that lead outside, and neighbours that only look like junk.
const HOSTILE: &str = r#"
old "vps/tmp/a file"; old "vps/tmp/it's \"q\" \$(touch pwned) ;x"; old "vps/tmp/-rf"; old "vps/tmp/line
break"; old "vps/tmp/deep/er/x"; old vps/var/tmp/y
echo new > vps/tmp/new; old vps/tmp/systemd-private-1/tmp/z; old vps/tmp/db/PG_VERSION; old vps/tmp/db/base/1; old vps/tmp/volume/data; old "vps/tmp/two
lines/data"
old "vps/var/log/syslog.1"; old "vps/var/log/my app/-x.log.2.gz"; old vps/var/log/mysql/mysql-bin.123; old vps/var/log/mysql/error.log.1; old vps/var/log/syslog 100; old vps/var/log/dump-20260101.sql
echo now > vps/var/log/fresh.log.1
ln -s ../../../outside vps/var/log/out; ln -s ../../../outside/syslog.1 vps/var/log/link.log.1; ln -s ../../outside vps/tmp/out; ln -s ../../outside/keep vps/tmp/link
touch -h -d '90 days ago' vps/var/log/link.log.1 vps/tmp/link vps/tmp/out
old vps/var/crash/127.0.0.1-2026/vmcore; ln -s ../../../outside vps/var/crash/out
"#;

#[tokio::test(flavor = "multi_thread")]
async fn only_junk_goes_and_everything_else_stays() {
    let w = World::start(&DNF).await;
    w.sh(HOSTILE).await;
    let before = w.tree().await;
    let s = w.scan().await;
    assert!(before == w.tree().await, "looking changes nothing");
    let tmp =
        ["tmp/-rf", "tmp/a file", "tmp/deep/er/x", "tmp/it's \"q\" $(touch pwned) ;x", "tmp/line\nbreak", "var/tmp/y"];
    assert_eq!(names(&s, Kind::Temporary), tmp);
    assert_eq!(names(&s, Kind::OldLogs), ["var/log/my app/-x.log.2.gz", "var/log/syslog.1"]);
    assert_eq!(names(&s, Kind::Dumps), ["var/crash/127.0.0.1-2026/vmcore"]);

    // Only what was chosen.
    w.clean(&s, &[Kind::Dumps]).await.unwrap();
    assert_eq!(lost(&before, &w.tree().await), ["vps/var/crash/127.0.0.1-2026/vmcore"]);
    let told = w.clean(&s, &[Kind::Temporary, Kind::OldLogs]).await.unwrap();
    let mut gone = lost(&before, &w.tree().await);
    gone.sort();
    let mut wanted: Vec<String> = tmp
        .iter()
        .chain(&["var/log/my app/-x.log.2.gz", "var/log/syslog.1", "var/crash/127.0.0.1-2026/vmcore"])
        .map(|p| format!("vps/{}", p.replace('\n', "?")))
        .collect();
    wanted.sort();
    assert_eq!(gone, wanted, "{told}");
    assert!(!w.path("pwned").exists());
    // Six files of 9000 bytes take three pieces of 4 KiB each, and here a block is two of the ones of Linux.
    assert!(
        told.contains("36 KB freed") && told.contains("12 KB freed") && told.contains("48 KB freed in total"),
        "{told}"
    );
    // The list was spent.
    assert!(w.scan().await.junk.iter().all(|j| !matches!(j.kind, Kind::Temporary | Kind::OldLogs | Kind::Dumps)));
}

#[tokio::test(flavor = "multi_thread")]
async fn what_changes_after_the_list_stays() {
    let w = World::start(&DNF).await;
    w.sh("for f in same grown touched linked gone used; do old vps/tmp/$f; done; old vps/tmp/dir/a; old outside/a; cp -p vps/tmp/dir/a outside/a").await;
    let s = w.scan().await;
    assert_eq!(names(&s, Kind::Temporary).len(), 7);
    w.sh("echo more >> vps/tmp/grown; touch -d '90 days ago' vps/tmp/grown; touch vps/tmp/touched; rm vps/tmp/linked vps/tmp/gone; ln -s ../../outside/keep vps/tmp/linked; touch -h -d '90 days ago' vps/tmp/linked
        mv vps/tmp/dir away; ln -s ../../outside vps/tmp/dir; old vps/tmp/later; ln -s \"$PWD/vps/tmp/used\" proc/1/fd/3").await;
    let before = w.tree().await;
    let told = w.clean(&s, &[Kind::Temporary]).await.unwrap();
    // Neither the new one, which the user did not see, nor any that is not the same.
    assert_eq!(lost(&before, &w.tree().await), ["vps/tmp/same"], "{told}");
    assert!(told.contains("6 stayed"), "{told}");
}

/// The list can change between the second look and the moment of deleting.
#[tokio::test(flavor = "multi_thread")]
async fn a_folder_that_changes_while_it_is_cleaned() {
    let w = World::start(&DNF).await;
    w.sh("for i in 1 2 3 4 5 6; do old vps/tmp/d$i/f; mkdir outside/d$i; cp -p vps/tmp/d$i/f outside/d$i/f; done")
        .await;
    let s = w.scan().await;
    // `rm` changes the next folder for a link to one that has a file with the same name.
    fs::write(w.path("bin/rm"), "#!/bin/sh\ncase \"$PWD\" in */vps/tmp/d1) mv ../d2 ../../moved; ln -s ../../outside/d2 ../d2; echo x >> ../d3/f ;; esac\nexec /usr/bin/rm \"$@\"\n").unwrap();
    let told = w.clean(&s, &[Kind::Temporary]).await.unwrap();
    fs::remove_file(w.path("bin/rm")).unwrap();
    let left = w.sh("find outside vps -type f | sort").await;
    let all: Vec<_> = left.lines().collect();
    let kept: Vec<String> = (1..=6)
        .map(|i| format!("outside/d{i}/f"))
        .chain(["outside/keep".into(), "outside/syslog.1".into(), "vps/moved/f".into(), "vps/tmp/d3/f".into()])
        .collect();
    assert_eq!(all, kept, "{told}");
    assert!(told.contains("2 stayed"), "{told}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_folder_that_is_a_link_is_not_entered() {
    let w = World::start(&DNF).await;
    w.sh("rm -r vps/var/log vps/tmp; ln -s ../../outside vps/var/log; ln -s ../outside vps/tmp; mkdir -p vps/var/lib vps/home/ana outside/cache; old outside/cache/x 2000000; ln -s ../../../outside/cache vps/home/ana/.npm
        printf 'ana:x:%s:1000::%s:/bin/sh\\n' \"$(stat -c %u vps)\" \"$PWD/vps/home/ana\" > vps/etc/passwd; mv outside/cache outside/_cacache; ln -sfn ../../../outside vps/home/ana/.npm").await;
    let before = w.tree().await;
    let s = w.scan().await;
    for k in [Kind::Temporary, Kind::OldLogs, Kind::BigLogs, Kind::UserCaches] {
        assert!(names(&s, k).is_empty(), "{k:?}: {:?}", names(&s, k));
    }
    assert!(before == w.tree().await);
}

#[tokio::test(flavor = "multi_thread")]
async fn logs_in_use_are_emptied_and_go_on() {
    let w = World::start(&DNF).await;
    let id = "ab".repeat(32);
    w.sh(&format!("old vps/var/log/app.log 50000; old vps/var/log/small.log 100; old vps/var/log/mysql/slow.log 50000; old outside/big.log 50000; ln outside/big.log vps/var/log/twin.log
        d=vps/var/lib/docker; old $d/containers/{id}/{id}-json.log 60000; old $d/containers/{id}/other.log 60000; old $d/volumes/v/_data/x-json.log 60000; old $d/overlay2/a/b 60000")).await;
    let s = w.scan().await;
    assert_eq!(names(&s, Kind::BigLogs), ["var/log/app.log", "var/log/twin.log"]);
    assert_eq!(names(&s, Kind::DockerLogs), [format!("var/lib/docker/containers/{id}/{id}-json.log")]);
    // They go on growing, and that does not matter.
    w.sh("echo more >> vps/var/log/app.log").await;
    let before = w.tree().await;
    let told = w.clean(&s, &[Kind::BigLogs, Kind::DockerLogs]).await.unwrap();
    let after = w.tree().await;
    let changed: Vec<_> = after.iter().filter(|a| !before.contains(a)).cloned().collect();
    // One with another name outside stays, because emptying it would empty that one.
    assert_eq!(
        changed,
        [format!("f vps/var/lib/docker/containers/{id}/{id}-json.log 0"), "f vps/var/log/app.log 0".into()],
        "{told}"
    );
    assert!(before.len() == after.len() && told.contains("1 stayed"), "{told}");
}

#[tokio::test(flavor = "multi_thread")]
async fn packages_caches_and_docker() {
    let w = World::start(&DNF).await;
    w.sh("old vps/var/cache/dnf/a.rpm 50000; old vps/var/log/journal/m/system.journal 1000; old vps/home/ana/.npm/_cacache/x 1500000; ln -s ../../../../../outside vps/home/ana/.npm/_cacache/out; old vps/home/ana/.npm/keep; old vps/home/ana/papers 1500000
        old vps/home/eva/.npm/_cacache/x 1500000
        u=$(stat -c %u vps); printf 'ana:x:%s:1::%s:/bin/sh\\neva:x:5555555:1::%s:/bin/sh\\ndaemon:x:2:2::/:/bin/false\\n' \"$u\" \"$PWD/vps/home/ana\" \"$PWD/vps/home/eva\" > vps/etc/passwd").await;
    fs::write(w.path("unused"), " libold     x86_64   1.0-1.el9   @baseos   2.0 M\n").unwrap();
    fs::write(w.path("kernels.table"), " kernel-core   x86_64   5.14.0-1.el9   @baseos   1.0 k\n").unwrap();
    let s = w.scan().await;
    assert_eq!(names(&s, Kind::Unused), ["libold 1.0-1.el9"]);
    assert_eq!(names(&s, Kind::Kernels), ["kernel-core 5.14.0-1.el9.x86_64"]);
    assert_eq!(names(&s, Kind::Images), ["shop:1"]);
    // The folder of eva is not hers.
    assert_eq!(names(&s, Kind::UserCaches), ["home/ana/.npm/_cacache"]);
    assert!(s.junk.iter().all(|j| j.why_not.is_none()), "{s:#?}");
    let before = w.tree().await;
    let kinds = [Kind::Packages, Kind::Unused, Kind::Kernels, Kind::UserCaches, Kind::BuildCache, Kind::Images];
    let told = w.clean(&s, &kinds).await.unwrap();
    let mut gone = lost(&before, &w.tree().await);
    gone.sort();
    assert_eq!(
        gone,
        ["vps/home/ana/.npm/_cacache/out", "vps/home/ana/.npm/_cacache/x", "vps/var/cache/dnf/a.rpm"],
        "{told}"
    );
    let calls = w.calls();
    for c in [
        "dnf clean all",
        "dnf -y --disablerepo=* autoremove",
        "dnf -y --disablerepo=* remove kernel-core-5.14.0-1.el9.x86_64",
        "docker builder prune --all --force",
        "docker image rm sha256:old",
        "as ana",
    ] {
        assert_eq!(calls.lines().filter(|l| *l == c).count(), 1, "{c}: {calls}");
    }
    assert!(!calls.contains("volume") && !calls.contains("system prune") && !calls.contains("journalctl"), "{calls}");
    // What df says, not what the packages said.
    assert!(told.contains("2.0 MB freed") && told.contains("4.0 MB freed"), "{told}");
}

#[tokio::test(flavor = "multi_thread")]
async fn packages_that_are_not_the_ones_shown_are_not_removed() {
    let w = World::start(&DNF).await;
    fs::write(w.path("unused"), " libold     x86_64   1.0-1.el9   @baseos   2.0 M\n").unwrap();
    fs::write(
        w.path("greedy"),
        " kernel-core   x86_64   5.14.0-1.el9   @baseos   1.0 k\n nginx   x86_64   1   @baseos   1.0 k\n",
    )
    .unwrap();
    let s = w.scan().await;
    let kernels = s.junk.iter().find(|j| j.kind == Kind::Kernels).unwrap();
    assert!(kernels.why_not.is_some());
    assert_eq!(w.clean(&s, &[Kind::Kernels]).await.unwrap_err().code, Code::Invalid);
    fs::write(
        w.path("unused"),
        " libold   x86_64   1.0-1.el9   @baseos   2.0 M\n libnew   x86_64   1   @baseos   2.0 M\n",
    )
    .unwrap();
    let e = w.clean(&s, &[Kind::Unused]).await.unwrap_err();
    assert!(e.detail.contains("not the one that you saw"), "{e:?}");
    assert!(!w.calls().contains("dnf -y"), "{}", w.calls());

    // One that fails does not stop the others.
    fs::remove_file(w.path("greedy")).unwrap();
    fs::write(w.path("kernels.table"), " kernel-core   x86_64   5.14.0-1.el9   @baseos   1.0 k\n").unwrap();
    fs::write(w.path("broken"), "").unwrap();
    w.sh("old vps/tmp/a").await;
    let s = w.scan().await;
    let told = w.clean(&s, &[Kind::Temporary, Kind::Kernels]).await.unwrap();
    assert!(told.contains("[failed] Removing old versions") && told.contains("6.0 KB freed in total"), "{told}");
    let last = work(&w.engine, "s").unwrap().unwrap();
    assert!(
        last.log.contains("Transaction failed") && last.steps.iter().any(|s| s.state == State::Failed) && !last.running
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_debian_without_docker_and_a_user_without_root() {
    let w = World::start(&["id", "uname", "df", "apt-get", "dpkg-query"]).await;
    w.sh("old vps/var/cache/apt/archives/a.deb 50000; old vps/var/cache/apt/pkgcache.bin 5000").await;
    let s = w.scan().await;
    let mut kinds: Vec<_> = s.junk.iter().map(|j| format!("{:?}", j.kind)).collect();
    kinds.sort();
    assert_eq!(kinds, ["Packages", "Unused"]);
    assert_eq!((names(&s, Kind::Unused), s.notes.len()), (vec!["libold 1.0".to_string()], 0));
    w.clean(&s, &[Kind::Packages, Kind::Unused]).await.unwrap();
    assert!(w.calls().contains("apt-get clean") && w.sh("find vps/var/cache/apt -type f").await.is_empty());

    let w = World::start(&["df"]).await;
    w.sh("old vps/tmp/a").await;
    assert_eq!(scan(&w.engine, "s", &w.place).await.unwrap_err().code, Code::Forbidden);
    let o = overview(&w.ssh, &w.place).await.unwrap();
    assert!(!o.root && o.disks.len() == 1 && o.docker.is_none() && o.notes.len() == 1, "{o:?}");
    assert!(w.path("vps/tmp/a").exists());

    let w = World::start(&DNF).await;
    fs::write(w.path("dead"), "").unwrap();
    let o = overview(&w.ssh, &w.place).await.unwrap();
    assert!(o.root && o.docker.is_none() && o.notes[0].args[0].contains("Cannot connect"), "{o:?}");
    let s = w.scan().await;
    assert!(s.notes.len() == 1 && names(&s, Kind::Images).is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn how_full_it_is_and_who_holds_deleted_files() {
    let w = World::start(&DNF).await;
    w.sh("mkdir -p proc/77/fd proc/78/fd; echo node > proc/77/comm; head -c 3000000 /dev/urandom > 'big log (deleted)'; ln -s \"$PWD/big log (deleted)\" proc/77/fd/9; ln -s \"$PWD/big log (deleted)\" proc/78/fd/1; ln -s '/memfd:x (deleted)' proc/78/fd/2; ln -s /etc proc/78/fd/3").await;
    let o = overview(&w.ssh, &w.place).await.unwrap();
    assert_eq!(o.disks.iter().map(|d| (d.path.as_str(), d.files)).collect::<Vec<_>>(), [("/", Some(97.0))]);
    assert_eq!(o.docker.unwrap()[1].free, 200_000_000);
    assert_eq!(o.gone.len(), 1, "two programs with the same file count once: {:?}", o.gone);
    let g = &o.gone[0];
    assert!(g.path.ends_with("/big log") && g.program == "node" && g.pid == 77 && g.bytes >= 1_500_000, "{g:?}");
    assert!(w.path("big log (deleted)").exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn folders_and_big_files_with_strange_names() {
    let w = World::start(&DNF).await;
    w.sh("mkdir -p 'vps/srv/a b' vps/srv/-x; old 'vps/srv/a b/f' 100000; old vps/srv/-x/f 50000; old 'vps/srv/line\nbreak'; ln -s ../../outside vps/srv/out; head -c 25000000 /dev/urandom > \"vps/srv/a b/it's big\"").await;
    let at = format!("{}/srv", w.place.root);
    let f = folder(&w.ssh, &at, "one").await.unwrap();
    let all: Vec<_> = f.entries.iter().map(|e| (e.name.as_str(), e.kind)).collect();
    assert_eq!(all, [("a b", Sort::Folder), ("-x", Sort::Folder), ("line\nbreak", Sort::File), ("out", Sort::Link)]);
    assert!(!f.partial && f.entries[0].bytes >= Some(25_100_000), "{f:?}");
    let b = biggest(&w.ssh, &at, "two").await.unwrap();
    assert!(b.files.len() == 1 && b.files[0].path.ends_with("/a b/it's big") && !b.partial, "{b:?}");
    let e = folder(&w.ssh, &format!("{at}/out"), "x").await.unwrap_err();
    assert_eq!(e.code, Code::Invalid);
    assert_eq!(folder(&w.ssh, &format!("{at}/none"), "x").await.unwrap_err().code, Code::NotFound);
    assert!(folder(&w.ssh, "/a/../b", "x").await.is_err());

    // A slow one is stopped on the server too.
    fs::write(w.path("bin/du"), "#!/bin/sh\necho $$ > \"$FAKE/du.pid\"\nexec sleep 60\n").unwrap();
    let (ssh, path) = (w.ssh.clone(), at.clone());
    let slow = tokio::spawn(async move { folder(&ssh, &path, "slow").await });
    for _ in 0..100 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if fs::read_to_string(w.path("du.pid")).is_ok_and(|p| p.ends_with('\n')) {
            break;
        }
    }
    let alive = "kill -0 $(cat du.pid) 2>/dev/null && echo yes || echo no";
    assert_eq!(w.sh(alive).await.trim(), "yes");
    cancel("slow");
    let e = tokio::time::timeout(Duration::from_secs(5), slow).await.unwrap().unwrap().unwrap_err();
    assert!(e.detail.contains("stopped"), "{e:?}");
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(w.sh(alive).await.trim(), "no", "it goes on by itself on the server");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cleaning_is_only_of_the_list_that_was_seen() {
    let w = World::start(&DNF).await;
    w.sh("old vps/tmp/a").await;
    let first = w.scan().await;
    let second = w.scan().await;
    assert_eq!(w.clean(&first, &[Kind::Temporary]).await.unwrap_err().code, Code::Changed);
    assert_eq!(w.clean(&second, &[Kind::OldLogs]).await.unwrap_err().code, Code::Invalid);
    assert_eq!(w.clean(&second, &[]).await.unwrap_err().code, Code::Invalid);
    assert!(w.path("vps/tmp/a").exists());
    let go =
        || start(&w.engine, "s", &w.place, Action::Clean { scan: second.id.clone(), kinds: vec![Kind::Temporary] });
    assert!(go().unwrap().running);
    assert_eq!(go().unwrap_err().code, Code::Busy);
    for _ in 0..300 {
        tokio::time::sleep(Duration::from_millis(200)).await;
        if !work(&w.engine, "s").unwrap().unwrap().running {
            break;
        }
    }
    let end = work(&w.engine, "s").unwrap().unwrap();
    assert!(end.fault.is_none() && end.result.is_some() && !w.path("vps/tmp/a").exists(), "{end:?}");
}

/// A tag is only a name: the image behind it can be another one when the cleaning arrives.
#[tokio::test(flavor = "multi_thread")]
async fn an_image_built_again_with_the_same_tag_stays() {
    let w = World::start(&DNF).await;
    let removed =
        |w: &World| w.calls().lines().filter(|l| l.contains("image rm")).map(String::from).collect::<Vec<_>>();
    // Built after the list.
    let s = w.scan().await;
    assert_eq!(names(&s, Kind::Images), ["shop:1"]);
    fs::write(w.path("images"), "sha256:used|shop|2|500MB\nsha256:justbuilt|shop|1|999MB\n").unwrap();
    let told = w.clean(&s, &[Kind::Images]).await.unwrap();
    assert!(removed(&w).is_empty() && told.contains("1 stayed"), "{told}");

    // Built after the second look, right before it goes.
    fs::remove_file(w.path("images")).unwrap();
    let s = w.scan().await;
    fs::write(w.path("tagged"), "sha256:justbuilt 1\n").unwrap();
    let told = w.clean(&s, &[Kind::Images]).await.unwrap();
    assert!(removed(&w).is_empty() && told.contains("1 stayed"), "{told}");

    // With another tag, only this one goes, because the image is still in the list by the other.
    let s = w.scan().await;
    fs::write(w.path("tagged"), "sha256:old 2\n").unwrap();
    w.clean(&s, &[Kind::Images]).await.unwrap();
    assert_eq!(removed(&w), ["docker image rm shop:1"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn what_docker_could_be_using_is_not_offered_when_it_does_not_answer() {
    let w = World::start(&DNF).await;
    w.sh("old vps/tmp/volume/data; old vps/tmp/a; old vps/var/log/syslog.1").await;
    let before = w.scan().await;
    assert_eq!(names(&before, Kind::Temporary), ["tmp/a"]);
    let tree = w.tree().await;
    fs::write(w.path("dead"), "").unwrap();
    // It stopped answering after the list.
    let e = w.clean(&before, &[Kind::Temporary]).await.unwrap_err();
    assert!(e.detail.contains("Nothing could be cleaned") || e.detail.contains("Docker does not answer"), "{e:?}");
    let s = w.scan().await;
    let tmp = s.junk.iter().find(|j| j.kind == Kind::Temporary).unwrap();
    let why = tmp.why_not.as_ref().unwrap().to_string();
    assert!(tmp.items.is_empty() && why.contains("Docker does not answer") && why.contains("Cannot connect"), "{why}");
    assert_eq!(w.clean(&s, &[Kind::Temporary]).await.unwrap_err().code, Code::Invalid);
    assert!(tree == w.tree().await);
    // Docker has nothing to do with the logs of the system.
    assert_eq!(names(&s, Kind::OldLogs), ["var/log/syslog.1"]);
    // And when it stops answering in the middle, its images did not "change".
    let e = w.clean(&before, &[Kind::Images]).await.unwrap_err();
    assert_eq!(e.code, Code::Changed);
}

/// Adds mounts of the same disk, which look like any other folder. Paths go from the folder of the test.
fn mount(w: &World, all: &[(&str, &str)]) {
    let base = unix(w.sshd.dir.path());
    let mut text = fs::read_to_string(w.path("proc/self/mountinfo")).unwrap();
    for (from, to) in all {
        let to = to.replace(' ', "\\040").replace('\n', "\\012");
        text += &format!("2 1 8:1 {from} {base}/{to} rw - ext4 /dev/sda1 rw\n");
    }
    fs::write(w.path("proc/self/mountinfo"), text).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn nothing_of_another_mount_is_junk() {
    let w = World::start(&DNF).await;
    w.sh("old 'vps/tmp/my\nmount/papers'; old 'vps/tmp/up/in ner/papers'; old vps/tmp/up/own; old vps/tmp/up2; old vps/tmp/lent/x; old vps/tmp/file
        old vps/var/log/app/a.log.1; old vps/var/log/app/a.log 50000; old vps/var/log/app2/a.log.1; old vps/var/crash/m/core; old vps/var/crash/own
        old vps/var/cache/dnf/a.rpm 50000; old vps/home/ana/.npm/_cacache/m/x 1500000; old vps/home/ana/.cache/pip/x 1500000
        printf 'ana:x:%s:1::%s:/bin/sh\n' \"$(stat -c %u vps)\" \"$PWD/vps/home/ana\" > vps/etc/passwd").await;
    let base = unix(w.sshd.dir.path());
    let root = w.scan().await;
    assert_eq!(names(&root, Kind::Temporary).len(), 6);
    assert!(names(&root, Kind::UserCaches).len() == 2 && names(&root, Kind::Packages).len() == 1);
    mount(
        &w,
        &[
            ("/srv/papers", "vps/tmp/my\nmount"),
            ("/srv/papers", "vps/tmp/up/in ner"),
            ("/srv/one", "vps/tmp/file"),
            ("/srv/logs", "vps/var/log/app"),
            ("/srv/m", "vps/var/crash/m"),
            ("/srv/m", "vps/var/cache/dnf"),
            ("/srv/m", "vps/home/ana/.npm/_cacache/m"),
            // The folder is in /tmp, and it is used in another place.
            (&format!("{base}/vps/tmp/lent"), "elsewhere"),
            // A log folder with a disk of its own is as usual.
            ("/", "vps/var/log"),
        ],
    );
    let before = w.tree().await;
    let s = w.scan().await;
    assert_eq!(names(&s, Kind::Temporary), ["tmp/up2"]);
    assert_eq!(names(&s, Kind::OldLogs), ["var/log/app2/a.log.1"]);
    assert_eq!((names(&s, Kind::BigLogs), names(&s, Kind::Dumps)), (vec![], vec!["var/crash/own".to_string()]));
    assert_eq!(names(&s, Kind::UserCaches), ["home/ana/.cache/pip"]);
    assert!(s.junk.iter().any(|j| j.kind == Kind::Packages && j.why_not.is_some()));
    // The list of before the mounts takes nothing of them either.
    drop(root);
    assert!(before == w.tree().await);
    w.clean(&s, &[Kind::Temporary, Kind::OldLogs, Kind::Dumps, Kind::UserCaches]).await.unwrap();
    let mut gone = lost(&before, &w.tree().await);
    gone.sort();
    assert_eq!(gone, ["vps/home/ana/.cache/pip/x", "vps/tmp/up2", "vps/var/crash/own", "vps/var/log/app2/a.log.1"]);

    // Without that list nobody knows what is inside, so nothing is offered.
    w.sh("old vps/tmp/again").await;
    fs::remove_file(w.path("proc/self/mountinfo")).unwrap();
    let s = w.scan().await;
    assert!(s
        .junk
        .iter()
        .all(|j| !matches!(j.kind, Kind::Temporary | Kind::OldLogs | Kind::UserCaches | Kind::Packages)));
    assert!(s.notes.iter().any(|n| n.text.contains("which folders are mounted")), "{:?}", s.notes);
}

/// A mount that arrives after the list, and one that arrives after the second look.
#[tokio::test(flavor = "multi_thread")]
async fn a_mount_that_arrives_later_is_not_entered() {
    let w = World::start(&DNF).await;
    w.sh("old vps/tmp/a/f; old vps/tmp/b/f; old vps/tmp/c/f").await;
    let s = w.scan().await;
    mount(&w, &[("/srv/papers", "vps/tmp/a")]);
    // `rm` of the first one mounts something on the next.
    fs::write(w.path("bin/rm"), "#!/bin/sh\ncase \"$PWD\" in */vps/tmp/b) echo \"3 1 8:1 /srv/x ${PWD%b}c rw - ext4 /dev/sda1 rw\" >> \"$FAKE/proc/self/mountinfo\" ;; esac\nexec /usr/bin/rm \"$@\"\n").unwrap();
    let told = w.clean(&s, &[Kind::Temporary]).await.unwrap();
    fs::remove_file(w.path("bin/rm")).unwrap();
    assert_eq!(w.sh("find vps/tmp -type f | sort").await, "vps/tmp/a/f\nvps/tmp/c/f\n", "{told}");
    assert!(told.contains("2 stayed"), "{told}");
}
