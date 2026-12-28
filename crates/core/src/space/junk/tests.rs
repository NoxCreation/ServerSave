use super::*;

const DAY: i64 = 86400;
const NOW: i64 = 1_800_000_000;

/// The answer of a server, with the marks of `scan.sh`.
fn raw(sections: &[(&str, &[&str])]) -> Raw {
    let mut out = "=mounts\x008:1 / /\0".to_string();
    for (name, all) in sections {
        out += &format!("={name}\0");
        for a in *all {
            out += &format!("{a}\0");
        }
    }
    Raw::read(out.as_bytes())
}
fn file(id: u32, days: i64, path: &str) -> String {
    format!("8:{id} 16 8000 {}.5 1 {path}", NOW - days * DAY)
}
fn names(raw: &Raw, kind: Kind) -> Vec<String> {
    let mut all: Vec<_> = decide(raw, &[kind]).into_iter().flat_map(|j| j.items).map(|i| i.name).collect();
    all.sort();
    all
}
fn files(section: &str, paths: &[&str]) -> Raw {
    let all: Vec<_> = paths.iter().enumerate().map(|(i, p)| file(i as u32, 90, p)).collect();
    raw(&[(section, &all.iter().map(String::as_str).collect::<Vec<_>>()), ("values", &[&format!("now {NOW}")])])
}

#[test]
fn only_what_the_rotation_of_logs_wrote_is_an_old_log() {
    let yes = [
        "/var/log/syslog.1",
        "/var/log/syslog.2.gz",
        "/var/log/messages-20261201",
        "/var/log/secure-20261201.xz",
        "/var/log/nginx/access.log.14.gz",
        "/var/log/httpd/access_log-20261201",
        "/var/log/my app/it's.log.1",
        "/var/log/-rf.log.1",
        "/var/log/a\nb.log.1",
        "/var/log/btmp-20261201",
        "/var/log/dnf.rpm.log.old",
        "/var/log/firewall.log.3",
    ];
    let no = [
        "/var/log/syslog",
        "/var/log/nginx/access.log",
        "/var/log/mysql/mysql-slow.log.1",
        "/var/log/app/mysql-bin.000123",
        "/var/log/app/mysql-bin.123",
        "/var/log/app/relay-log.123",
        "/var/log/journal/x/system.log.1",
        "/var/log/PostgreSQL/postgresql.log.1",
        "/var/log/audit/audit.log.1",
        "/var/log/backup-20261201",
        "/var/log/shop-20261201.sql.gz",
        "/var/log/db.log.1.sql",
        "/var/log/notes.txt",
        "/etc/syslog.1",
        "/var/logs/syslog.1",
        "/var/log/../../etc/syslog.1",
        "relative.log.1",
    ];
    let mut all = yes.to_vec();
    all.extend(no);
    let mut wanted = yes.map(String::from).to_vec();
    wanted.sort();
    assert_eq!(names(&files("old_logs", &all), Kind::OldLogs), wanted);
}

#[test]
fn only_logs_that_go_on_are_emptied() {
    let all = [
        "/var/log/a/access.log",
        "/var/log/btmp",
        "/var/log/wtmp",
        "/var/log/lastlog",
        "/var/log/mysql/error.log",
        "/var/log/data.bin",
        "/var/log/catalog",
    ];
    assert_eq!(names(&files("big_logs", &all), Kind::BigLogs), ["/var/log/a/access.log", "/var/log/btmp"]);
    let id = "a".repeat(64);
    let good = format!("/data/docker/containers/{id}/{id}-json.log");
    let other = format!("/data/docker/containers/{id}/{}-json.log", "b".repeat(64));
    let all =
        [good.as_str(), &other, "/data/docker/containers/x/x-json.log", "/data/docker/volumes/x/_data/a-json.log"];
    assert_eq!(names(&files("docker_logs", &all), Kind::DockerLogs), [good.as_str()]);
}

#[test]
fn temporary_files_of_what_runs_stay() {
    let (a, b, c) = (file(1, 20, "/tmp/old file"), file(2, 20, "/tmp/open"), file(3, 20, "/tmp/pg/base/1"));
    let (d, e, f) =
        (file(4, 20, "/var/tmp/x/y\nz"), file(5, 20, "/tmp/systemd-private-1/tmp/a"), file(6, 20, "/tmpfoo/a"));
    let (g, h) = (file(7, 20, "/tmp/.X11-unix/a"), file(8, 20, "/var/tmp/x2/a"));
    let r = raw(&[
        ("root", &[""]),
        ("open", &["8:2", "8:77"]),
        ("held", &["/tmp/pg/PG_VERSION", "/var/tmp/x2", "/tmp/open.not"]),
        ("temporary", &[&a, &b, &c, &d, &e, &f, &g, &h]),
    ]);
    assert_eq!(names(&r, Kind::Temporary), ["/tmp/old file", "/var/tmp/x/y\nz"]);
    // With a prefix, what is outside of it does not count.
    let r = raw(&[("root", &["/t"]), ("temporary", &[&a, &file(1, 20, "/t/tmp/a")])]);
    assert_eq!(names(&r, Kind::Temporary), ["/t/tmp/a"]);
}

#[test]
fn a_name_that_is_not_utf8_or_was_cut_stays() {
    let mut out = b"=mounts\x008:1 / /\0=root\0\0=temporary\0".to_vec();
    out.extend_from_slice(b"8:1 16 8000 1.0 1 /tmp/a\xff\0");
    out.extend_from_slice(b"8:2 16 8000 1.0 2 /tmp/two names\0");
    out.extend_from_slice(b"8:3 16 8000 1.0 1 /tmp/cut in the mid");
    let j = decide(&Raw::read(&out), &[Kind::Temporary]);
    assert_eq!(j[0].items.iter().map(|i| i.name.as_str()).collect::<Vec<_>>(), ["/tmp/two names"]);
    assert_eq!(j[0].bytes, 0, "its other name keeps the space");
    assert_eq!(j[0].items[0].key, "8:2:8000:1");
}

#[test]
fn a_huge_folder_is_cleaned_in_several_times() {
    let all: Vec<_> = (0..MAX_FILES as u32 + 7).map(|i| file(i, 20, &format!("/tmp/{i}"))).collect();
    let j = decide(&raw(&[("temporary", &all.iter().map(String::as_str).collect::<Vec<_>>())]), &[Kind::Temporary]);
    assert!(j[0].items.len() == MAX_FILES && j[0].more == 7 && j[0].bytes == MAX_FILES as u64 * 8192);
}

#[test]
fn the_last_copies_and_what_is_not_a_copy_stay() {
    let b = "/var/backups/serversave";
    let mut all: Vec<String> =
        (1..=6).map(|m| file(m, 400 - m as i64 * 60, &format!("{b}/20260{m}01-101010_etc_nginx_a.conf"))).collect();
    all.push(file(20, 5, &format!("{b}/20251201-101010-2_etc_nginx_a.conf")));
    all.push(file(21, 400, &format!("{b}/20250101-101010_etc_hosts")));
    all.push(file(22, 400, &format!("{b}/links_etc_nginx_a.conf")));
    all.push(file(23, 400, &format!("{b}/mine_20250101-101010_x")));
    all.extend((1..=5).map(|m| file(30 + m, 300, &format!("/root/nginx-removed/a.conf.20260{m}01-101010"))));
    all.push(file(40, 300, "/root/nginx-removed/a.conf"));
    all.push(file(41, 300, "/root/other/a.conf.20200101-101010"));
    let r =
        raw(&[("copies", &all.iter().map(String::as_str).collect::<Vec<_>>()), ("values", &[&format!("now {NOW}")])]);
    assert_eq!(
        names(&r, Kind::Copies),
        [
            "/root/nginx-removed/a.conf.20260101-101010",
            "/root/nginx-removed/a.conf.20260201-101010",
            "/var/backups/serversave/20260101-101010_etc_nginx_a.conf",
            "/var/backups/serversave/20260201-101010_etc_nginx_a.conf",
            "/var/backups/serversave/20260301-101010_etc_nginx_a.conf",
        ]
    );
}

const DNF: &str = "Dependencies resolved.
================================================================================
 Package             Arch       Version                   Repository       Size
================================================================================
Removing:
 libfoo              x86_64     1.2.3-4.el9               @baseos         1.5 M
 a-package-with-a-very-long-name-that-does-not-fit
                     noarch     2:20261201-1.el9          @epel            45 k
 empty               x86_64     1-1                       @baseos           0  

Transaction Summary
================================================================================
Remove  3 Packages

Freed space: 1.5 M
Operation aborted.
";

#[test]
fn dnf_says_exactly_what_would_go() {
    let all = dnf_table(DNF).unwrap();
    let keys: Vec<_> = all.iter().map(|i| (i.key.as_str(), i.bytes)).collect();
    assert_eq!(
        keys,
        [
            ("libfoo-1.2.3-4.el9.x86_64", 1572864),
            ("a-package-with-a-very-long-name-that-does-not-fit-20261201-1.el9.noarch", 46080),
            ("empty-1-1.x86_64", 0)
        ]
    );
    assert_eq!(dnf_table("Dependencies resolved.\nNothing to do.\nComplete!\n"), Some(vec![]));
    // In another language, or with something else than a removal, nothing is taken for granted.
    for bad in [
        DNF.replace("Removing:", "Eliminando:"),
        DNF.replace("Removing:", "Installing:\n x x86_64 1 a 1 k\nRemoving:"),
        DNF.replace("libfoo ", "$(reboot)"),
        DNF.replace("1.5 M", "much"),
        "Error: Could not run transaction\n".into(),
        String::new(),
    ] {
        assert_eq!(dnf_table(&bad), None, "{bad}");
    }
    let r = |running: &str, text: &str| {
        raw(&[("values", &["manager dnf", &format!("running {running}"), &format!("unused {text}")])])
    };
    let j = decide(&r("5.14.0-1", DNF), &[Kind::Unused]);
    assert!(j[0].why_not.is_none() && j[0].items.len() == 3 && j[0].command.as_deref() == Some("dnf autoremove"));
    let needed = decide(&r("5.14.0-1", &DNF.replace("libfoo ", "nginx  ")), &[Kind::Unused]);
    assert!(needed[0].why_not.as_ref().unwrap().args[0] == "nginx" && needed[0].items.len() == 3);
    assert!(decide(&r("1.2.3-4.el9.x86_64", DNF), &[Kind::Unused])[0].why_not.is_some(), "of the running kernel");
    assert!(decide(&r("x", "Nothing to do."), &[Kind::Unused]).is_empty());
    assert!(decide(&r("x", "Error: broken"), &[Kind::Unused])[0].why_not.is_some());
}

#[test]
fn apt_says_exactly_what_would_go() {
    let text = "Reading package lists...\nThe following packages will be REMOVED:\n  libfoo1 linux-image-5.15.0-91-generic\n0 upgraded, 0 newly installed, 2 to remove and 3 not upgraded.\n\
        Remv linux-image-5.15.0-91-generic [5.15.0-91.101]\nRemv libfoo1:amd64 [1.2-3ubuntu1] [other:amd64 ]\n";
    let r = |running: &str, text: &str| {
        let v = [
            "manager apt".to_string(),
            format!("running {running}"),
            format!("unused {text}"),
            "sizes libfoo1 100\nlinux-image-5.15.0-91-generic 2000".into(),
        ];
        raw(&[("values", &v.iter().map(String::as_str).collect::<Vec<_>>())])
    };
    let j = decide(&r("5.15.0-99-generic", text), &[Kind::Unused]);
    assert_eq!(j[0].bytes, 2100 * 1024);
    assert_eq!(j[0].items[1].name, "libfoo1:amd64 1.2-3ubuntu1");
    assert!(decide(&r("5.15.0-91-generic", text), &[Kind::Unused])[0].why_not.is_some());
    let none = "0 upgraded, 0 newly installed, 0 to remove and 3 not upgraded.\n";
    assert!(decide(&r("x", none), &[Kind::Unused]).is_empty());
    for bad in [
        "E: Could not get lock",
        "0 actualizados, 0 nuevos se instalarán, 0 para eliminar",
        &format!("{text}Inst x [1]\n"),
        "Remv $(reboot) [1]",
    ] {
        assert!(decide(&r("x", bad), &[Kind::Unused])[0].why_not.is_some(), "{bad}");
    }
}

#[test]
fn the_running_kernel_and_the_two_newest_stay() {
    let list = |all: &[u32]| {
        let one = |v: &u32| {
            format!("kernel-core 5.14.0-{v}.el9.x86_64 {} 1000\nkernel-modules 5.14.0-{v}.el9.x86_64 {} 10\nkernel-tools 5.14.0-{v}.el9.x86_64 {} 5\n", v * 10, v * 10, v * 10)
        };
        all.iter().map(one).collect::<String>()
    };
    let r = |running: &str, all: &[u32]| {
        names(&raw(&[("values", &[&format!("running {running}"), &format!("kernels {}", list(all))])]), Kind::Kernels)
    };
    assert_eq!(r("5.14.0-4.el9.x86_64", &[1, 2, 3, 4]).len(), 4);
    // Started with the oldest one.
    let old = r("5.14.0-1.el9.x86_64", &[1, 2, 3, 4]);
    assert_eq!(old, ["kernel-core 5.14.0-2.el9.x86_64", "kernel-modules 5.14.0-2.el9.x86_64"]);
    assert!(r("5.14.0-3.el9.x86_64", &[3, 4]).is_empty());
    assert!(r("6.1.0-provider", &[1, 2, 3, 4]).is_empty(), "nobody knows which one runs");
}

#[test]
fn what_docker_would_free() {
    assert_eq!(
        (docker_size("1.2GB (50%)"), docker_size("0B"), docker_size("12.5kB"), docker_size("?")),
        (1_200_000_000, 0, 12_500, 0)
    );
    let df = r#"{"Active":"1","Reclaimable":"300MB (30%)","Size":"1GB","TotalCount":"4","Type":"Images"}
{"Active":"0","Reclaimable":"2GB","Size":"2GB","TotalCount":"9","Type":"Build Cache"}"#;
    let used = docker_use(df);
    assert!(used.len() == 2 && used[0].count == 4 && used[0].free == 300_000_000 && used[1].kind == "Build Cache");
    let images = "sha256:aaaaaaaaaaaaaaaa|shop|1|500MB\nsha256:bbbbbbbbbbbbbbbb|shop|2|400MB\nsha256:cccccccccccccccc|<none>|<none>|10MB\nsha256:d|-rf|x|1MB\nsha256:e|a;reboot|x|1MB";
    let r = |used: Option<&str>| {
        let mut v = vec![format!("df {df}"), format!("images {images}")];
        v.extend(used.map(|u| format!("used {u}")));
        decide(
            &raw(&[("docker", &v.iter().map(String::as_str).collect::<Vec<_>>())]),
            &[Kind::Images, Kind::BuildCache],
        )
    };
    let all = r(Some("sha256:aaaaaaaaaaaaaaaa"));
    assert_eq!(all[0].kind, Kind::BuildCache);
    assert_eq!(
        all[1].items.iter().map(|i| i.key.as_str()).collect::<Vec<_>>(),
        ["sha256:bbbbbbbbbbbbbbbb shop:2", "sha256:cccccccccccccccc sha256:cccccccccccccccc"]
    );
    assert_eq!(all[1].bytes, 300_000_000, "they share pieces");
    assert_eq!(r(None).len(), 1, "without the images in use, none is offered");
}

#[test]
fn a_program_only_says_how_much() {
    let r = raw(&[("values", &["manager apt", "packages 2048", "packages ", "journal 512000", "archived 100000"])]);
    let all = decide(&r, &[Kind::Packages, Kind::Journal, Kind::Dumps]);
    assert_eq!(
        all.iter().map(|j| (j.kind, j.bytes / 1024)).collect::<Vec<_>>(),
        [(Kind::Journal, 100000), (Kind::Packages, 2048)]
    );
    let small = raw(&[("values", &["manager none", "journal 100", "archived 100"])]);
    assert!(decide(&small, &Kind::ALL).is_empty());
}

#[test]
fn what_is_mounted_or_lent_is_held_whole() {
    assert_eq!(octal(r"/a\040b\011\012\134040\04"), "/a b\t\n\\040\\04");
    let all = ["/tmp/a/x", "/tmp/a/m/y", "/tmp/am/x", "/tmp/one", "/tmp/lent/x", "/tmp/box/in/x", "/tmp/free"];
    let files: Vec<_> = all.iter().enumerate().map(|(i, p)| file(i as u32, 90, p)).collect();
    let files: Vec<_> = files.iter().map(String::as_str).collect();
    let r = |mounts: &[&str], lent: &[&str]| {
        names(&raw(&[("mounts", mounts), ("lent", lent), ("temporary", &files)]), Kind::Temporary)
    };
    assert_eq!(r(&[], &[]).len(), 7);
    assert_eq!(
        // The last one has the disk of the server, from `/@` as btrfs does.
        r(
            &["8:2 /@ /", "8:2 /@/srv/p /tmp/a/m", "8:1 / /tmp/one", "8:2 /@/tmp/lent /srv/seen"],
            &["8:2 /@/tmp/box/in -", "9:9 /tmp/free -"]
        ),
        ["/tmp/am/x", "/tmp/free"].map(String::from)
    );
    // /tmp in its own disk, or in a folder of another one, is still /tmp.
    assert_eq!(r(&["8:3 / /tmp", "8:3 /lent /srv/seen"], &[]).len(), 6);
}

#[test]
fn what_is_not_known_is_not_offered_and_says_why() {
    let f = |p: &str| file(1, 90, p);
    let (tmp, log, core) = (f("/tmp/a"), f("/var/log/syslog.1"), f("/var/crash/a/core"));
    let kinds = [Kind::Temporary, Kind::OldLogs, Kind::Dumps];
    let why = |unsure: &str| {
        let r = raw(&[("unsure", &[unsure]), ("temporary", &[&tmp]), ("old_logs", &[&log]), ("dumps", &[&core])]);
        let all = decide(&r, &kinds);
        assert_eq!(all.len(), 3);
        let all = all.into_iter().filter(|j| j.why_not.is_some());
        all.map(|j| (j.kind, j.items.len())).collect::<Vec<_>>()
    };
    assert_eq!(why("unsure docker no socket"), [(Kind::Temporary, 0)]);
    assert_eq!(why("unsure time"), kinds.map(|k| (k, 0)));
    // With nothing to offer there is nothing to excuse.
    assert!(decide(&raw(&[("unsure", &["unsure docker x"])]), &kinds).is_empty());

    let mut blind = raw(&[("temporary", &[&tmp]), ("values", &["manager apt", "packages 2048"])]);
    let all = [Kind::Temporary, Kind::Packages];
    assert_eq!(decide(&blind, &all).len(), 2);
    blind.sections.remove("mounts");
    assert!(blind.blind() && decide(&blind, &all).is_empty());
}
