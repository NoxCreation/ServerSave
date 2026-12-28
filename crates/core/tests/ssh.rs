//! Runs against a real OpenSSH server started on a loopback port. Uses the one shipped with Git
//! for Windows, or `SSHD_ROOT` pointing to a folder with `usr/bin/sshd.exe`.
mod common;
use common::*;
use serversave_core::{
    config::{Source, SourceKind},
    docker,
    error::Code,
    files::{backup, export_tar, FilesManifest, OnProgress},
    secrets::MemorySecrets,
    ssh::{probe, Ssh},
    store::Store,
};
use std::{fs, sync::Arc};

fn source(id: &str, kind: SourceKind, path: &str, include: &[&str]) -> Source {
    Source {
        id: id.into(),
        name: id.into(),
        kind,
        path: path.into(),
        include: include.iter().map(|s| s.to_string()).collect(),
        exclude: vec!["node_modules".into()],
        enabled: true,
    }
}

fn quiet() -> OnProgress {
    Arc::new(|_| {})
}

/// What a terminal in `folder` writes after `typed`.
async fn typed_in(ssh: &Ssh, folder: &str, typed: &str) -> String {
    let mut term = ssh.shell_in(folder, 200, 24).await.unwrap();
    term.data_bytes(format!("{typed}\nexit\n").into_bytes()).await.unwrap();
    let mut text = String::new();
    while let Some(m) = term.wait().await {
        if let russh::ChannelMsg::Data { data } | russh::ChannelMsg::ExtendedData { data, .. } = m {
            text += &String::from_utf8_lossy(&data);
        }
    }
    text
}

#[tokio::test(flavor = "multi_thread")]
async fn a_terminal_starts_in_the_folder_that_was_asked() {
    let sshd = Sshd::start();
    let print = probe("127.0.0.1", sshd.port).await.unwrap();
    let mut server = sshd.server(Some(print), vec![]);
    let name = "my $(touch never) 'site'; x";
    fs::create_dir_all(sshd.dir.path().join(name)).unwrap();
    let folder = format!("{}/{name}", unix(sshd.dir.path()));
    // With sudo the terminal is still that of the user, as when it opens in no folder.
    for sudo in [false, true] {
        server.use_sudo = sudo;
        let ssh = Ssh::connect(&server, &MemorySecrets::default()).await.unwrap();
        let text = typed_in(&ssh, &folder, "echo \"<$PWD>\"").await;
        assert!(text.contains(&format!("<{folder}>")), "{text}");
        assert!(!sshd.dir.path().join("never").exists() && !sshd.dir.path().join(name).join("never").exists());
        // A folder that is gone says so, and the terminal is useful anyway.
        let text = typed_in(&ssh, "/not/there", "echo \"still-$((1+1))\"").await;
        assert!(text.contains("/not/there") && text.contains("still-2"), "{text}");
        for bad in ["", "relative", "/a\0b"] {
            assert_eq!(ssh.shell_in(bad, 80, 24).await.err().unwrap().code, Code::Invalid);
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn files_docker_and_host_keys_over_ssh() {
    let sshd = Sshd::start();
    let secrets = MemorySecrets::default();
    let print = probe("127.0.0.1", sshd.port).await.unwrap();
    assert!(print.starts_with("SHA256:"));

    // Unknown and changed host keys are refused before any credential is sent.
    let e = Ssh::connect(&sshd.server(None, vec![]), &secrets).await.err().unwrap();
    assert_eq!(e.code, Code::HostKeyUnknown);
    let e = Ssh::connect(&sshd.server(Some("SHA256:other".into()), vec![]), &secrets).await.err().unwrap();
    assert_eq!(e.code, Code::HostKeyChanged);

    let work = sshd.dir.path().join("vps");
    let w = unix(&work);
    for (p, body) in [
        ("nginx/nginx.conf", "events {}"),
        ("nginx/sites/a b.conf", "server {}"),
        ("nginx/empty", ""),
        ("apps/one/Dockerfile", "FROM scratch"),
        ("apps/one/docker-compose.yml", "services: {}"),
        ("apps/one/main.js", "x"),
        ("apps/one/node_modules/p/Dockerfile", "no"),
        ("stack/compose.yml", "services: {web: {}}"),
        ("stack/.env", "A=1"),
    ] {
        let f = work.join(p);
        fs::create_dir_all(f.parent().unwrap()).unwrap();
        fs::write(f, body).unwrap();
    }
    fs::write(work.join("nginx/large.bin"), vec![7u8; 3 * 1024 * 1024]).unwrap();
    fs::write(work.join("nginx/huge.bin"), vec![7u8; 6 * 1024 * 1024]).unwrap();

    let sources = vec![
        source("nginx", SourceKind::Folder, &format!("{w}/nginx"), &[]),
        source("apps", SourceKind::Projects, &format!("{w}/apps"), &["Dockerfile*", "docker-compose*.yml"]),
        source("docker", SourceKind::DockerAuto, "", &[]),
    ];
    let mut server = sshd.server(Some(print), sources);
    let ssh = Ssh::connect(&server, &secrets).await.unwrap();
    let repo = tempfile::tempdir().unwrap();
    let store = Store::open(repo.path()).unwrap();

    let r = backup(&ssh, &server, &store, 5, &quiet()).await.unwrap();
    println!("warnings: {:?}", r.warnings);
    assert!(
        r.warnings.iter().any(|w| w.contains("huge.bin")) && r.warnings.iter().any(|w| w.contains("/data/compose/9"))
    );
    let (_, m) = store.latest::<FilesManifest>().unwrap().unwrap();
    let paths: Vec<String> = m.entries.iter().map(|e| e.path.replace(&w, "")).collect();
    assert_eq!(
        paths.iter().filter(|p| !p.starts_with("/docker-definitions")).collect::<Vec<_>>(),
        [
            "/apps/one/Dockerfile",
            "/apps/one/docker-compose.yml",
            "/nginx/empty",
            "/nginx/large.bin",
            "/nginx/nginx.conf",
            "/nginx/sites/a b.conf",
            "/stack/.env",
            "/stack/compose.yml",
        ]
    );
    assert!(paths.contains(&"/docker-definitions/containers/web.json".to_string()));
    let conf = m.entries.iter().find(|e| e.path.ends_with("a b.conf")).unwrap();
    assert_eq!(store.get(conf.blob.as_ref().unwrap()).unwrap(), b"server {}");

    // Nothing changed.
    let r = backup(&ssh, &server, &store, 5, &quiet()).await.unwrap();
    assert_eq!((r.downloaded, r.snapshot), (0, None));

    // Only the edited file travels, and the deletion is recorded.
    fs::write(work.join("nginx/nginx.conf"), "events {} # 2").unwrap();
    fs::remove_file(work.join("nginx/empty")).unwrap();
    let r = backup(&ssh, &server, &store, 5, &quiet()).await.unwrap();
    assert_eq!(r.downloaded, 13);
    let (_, m) = store.latest::<FilesManifest>().unwrap().unwrap();
    assert_eq!((m.added, m.modified, m.removed), (0, 1, 1));

    // A folder that disappears keeps its last good copy and warns.
    server.sources[1].path = format!("{w}/moved");
    let r = backup(&ssh, &server, &store, 5, &quiet()).await.unwrap();
    assert!(r.warnings.iter().any(|w| w.contains("does not exist")));
    let (_, m) = store.latest::<FilesManifest>().unwrap().unwrap();
    assert!(m.entries.iter().any(|e| e.path.ends_with("/apps/one/Dockerfile")));

    let mut tar = Vec::new();
    export_tar(&store, &m, &mut tar).unwrap();
    let mut a = tar::Archive::new(flate2::read::GzDecoder::new(&tar[..]));
    assert_eq!(
        a.entries().unwrap().map(|e| e.unwrap().header().size().unwrap()).filter(|s| *s == 3 * 1024 * 1024).count(),
        1
    );

    // Docker commands and exit codes.
    let list = docker::list(&ssh, docker::List::Containers).await.unwrap();
    assert_eq!(list[0]["Names"], "web");
    docker::act(&ssh, docker::Action::Restart, "web").await.unwrap();
    let e = docker::act(&ssh, docker::Action::Restart, "ghost").await.err().unwrap();
    assert!(e.code == Code::Remote && e.detail.contains("No such container"));
    let l = docker::logs(&ssh, "web", "6h", 2).await.unwrap();
    let line = |at: &str, text: &str| (at.to_string(), text.to_string());
    assert_eq!(
        l.lines,
        [line("2026-01-02T10:00:01.000000001Z", "started"), line("2026-01-02T10:00:02.000000002Z", "failed: a b")]
    );
    assert!(l.more && !l.cut);
    let l = docker::logs(&ssh, "web", "", 500).await.unwrap();
    assert!(l.lines.is_empty() && !l.more);
    let e = docker::logs(&ssh, "ghost", "", 500).await.err().unwrap();
    assert!(e.code == Code::Remote && e.detail.contains("No such container"));
    assert_eq!(docker::logs(&ssh, "web", "1h; rm x", 5).await.err().unwrap().code, Code::Invalid);
    docker::stack(&ssh, "shop", docker::StackAction::Up).await.unwrap();
    let calls = fs::read_to_string(sshd.dir.path().join("calls")).unwrap();
    assert!(calls.contains(&format!("{w}/stack> compose -p shop -f {w}/stack/compose.yml up --detach")), "{calls}");
    let found = docker::find_postgres(&ssh).await.unwrap();
    assert_eq!((found.len(), found[0].container.as_str(), found[0].password.as_deref()), (1, "db", Some("p'w")));

    // An interactive terminal and a TCP tunnel share the connection.
    let mut term = ssh.terminal(Some("echo ready; read x; echo got-$x"), 80, 24).await.unwrap();
    term.data_bytes(&b"hi\n"[..]).await.unwrap();
    let mut text = String::new();
    while let Some(m) = term.wait().await {
        if let russh::ChannelMsg::Data { data } = m {
            text += &String::from_utf8_lossy(&data);
        }
    }
    assert!(text.contains("got-hi"), "{text}");
    let echo = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = echo.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut s, _) = echo.accept().await.unwrap();
        let (mut r, mut w) = s.split();
        tokio::io::copy(&mut r, &mut w).await.unwrap();
    });
    let mut t = ssh.tunnel("127.0.0.1", port).await.unwrap();
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    t.write_all(b"ping").await.unwrap();
    let mut b = [0; 4];
    t.read_exact(&mut b).await.unwrap();
    assert_eq!(&b, b"ping");
}
