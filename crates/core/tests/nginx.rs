//! Changes to the nginx configuration against a real OpenSSH server and an imitation of nginx.
mod common;
use common::*;
use serversave_core::{
    error::Code,
    nginx::{change, containers, control, overview, probe, Change, Control, Overview, Probe},
    secrets::MemorySecrets,
    ssh::{probe as host_key, Ssh},
};
use std::{
    fs,
    path::{Path, PathBuf},
};

async fn start(sshd: &Sshd) -> (Ssh, PathBuf, String) {
    let print = host_key("127.0.0.1", sshd.port).await.unwrap();
    let ssh = Ssh::connect(&sshd.server(Some(print), vec![]), &MemorySecrets::default()).await.unwrap();
    let dir = sshd.dir.path().join("vps/nginx");
    for d in ["sites-available", "sites-enabled", "conf.d", "other"] {
        fs::create_dir_all(dir.join(d)).unwrap();
    }
    let d = unix(&dir);
    fs::write(dir.join("nginx.conf"), format!("pid {d}/pid;\nhttp {{}}\n")).unwrap();
    fs::write(dir.join("pid"), "self\n").unwrap();
    (ssh, dir, d)
}

fn text(p: &Path) -> String {
    fs::read_to_string(p).unwrap()
}
fn file<'a>(o: &'a Overview, end: &str) -> &'a serversave_core::nginx::File {
    let all: Vec<_> = o.files.iter().filter(|f| f.path.ends_with(end)).collect();
    assert_eq!(all.len(), 1, "{end}");
    all[0]
}
fn new(name: &str, text: &str) -> Change {
    Change::Create { name: name.into(), text: text.into() }
}

#[tokio::test(flavor = "multi_thread")]
async fn changes_that_nginx_rejects_are_undone() {
    let sshd = Sshd::start();
    let (ssh, dir, d) = start(&sshd).await;
    fs::write(dir.join("sites-available/shop"), "server { server_name shop.dev; }\n").unwrap();
    fs::write(dir.join("conf.d/a.conf"), "# a ñ\n").unwrap();
    fs::write(dir.join("conf.d/b.conf.disabled"), "# b\n").unwrap();
    fs::write(dir.join("other/x"), "server_name x.dev;\n").unwrap();

    let o = overview(&ssh, None).await.unwrap();
    assert!(o.running && o.valid && o.test.contains("successful"), "{o:?}");
    assert_eq!((o.version.as_str(), o.root.as_str()), ("nginx/1.24.0 (Ubuntu)", d.as_str()));
    let found: Vec<_> =
        o.files.iter().map(|f| (f.kind.as_str(), f.enabled, f.path.strip_prefix(&d).unwrap())).collect();
    let expected = [
        ("main", true, "/nginx.conf"),
        ("site", false, "/sites-available/shop"),
        ("site", true, "/conf.d/a.conf"),
        ("site", false, "/conf.d/b.conf.disabled"),
        ("other", true, "/other/x"),
    ];
    assert_eq!(found, expected);
    let a = file(&o, "a.conf");
    assert_eq!(a.text, "# a ñ\n");

    // A good change is applied and nginx reloads. A bad one leaves everything as it was.
    let save = |text: &str, seal: &str| Change::Save { path: a.path.clone(), text: text.into(), seal: seal.into() };
    let done = change(&ssh, None, &save("# better\n", &a.seal)).await.unwrap();
    assert!(done.valid && done.reloaded && done.running && done.kept.is_some(), "{done:?}");
    assert_eq!(text(&dir.join("conf.d/a.conf")), "# better\n");
    assert!(text(&sshd.dir.path().join("calls")).contains("nginx -s reload"));
    assert_eq!(change(&ssh, None, &save("x", &a.seal)).await.err().unwrap().code, Code::Busy);
    let now = overview(&ssh, None).await.unwrap();
    let e = change(&ssh, None, &save("BROKEN", &file(&now, "a.conf").seal)).await.err().unwrap();
    assert!(e.code == Code::Invalid && e.detail.contains("unknown directive"), "{e:?}");
    assert_eq!(text(&dir.join("conf.d/a.conf")), "# better\n");

    // Links of Debian: on, off, a rejected one, and deleting with its link.
    let shop = format!("{d}/sites-available/shop");
    let on = |on| Change::Enable { path: shop.clone(), on };
    change(&ssh, None, &on(true)).await.unwrap();
    assert!(file(&overview(&ssh, None).await.unwrap(), "shop").enabled);
    assert_eq!(change(&ssh, None, &on(true)).await.err().unwrap().code, Code::Invalid);
    change(&ssh, None, &on(false)).await.unwrap();
    assert!(!file(&overview(&ssh, None).await.unwrap(), "shop").enabled);
    fs::write(dir.join("sites-available/shop"), "BROKEN\n").unwrap();
    assert!(change(&ssh, None, &on(true)).await.is_err());
    let o = overview(&ssh, None).await.unwrap();
    assert!(!file(&o, "shop").enabled && o.valid);
    fs::write(dir.join("sites-available/shop"), "# good\n").unwrap();
    change(&ssh, None, &on(true)).await.unwrap();
    let o = overview(&ssh, None).await.unwrap();
    change(&ssh, None, &Change::Delete { path: shop.clone(), seal: file(&o, "shop").seal.clone() }).await.unwrap();
    assert!(!dir.join("sites-available/shop").exists());
    assert_eq!(fs::read_dir(dir.join("sites-enabled")).unwrap().count(), 0);
    let main = file(&o, "nginx.conf");
    let e = change(&ssh, None, &Change::Delete { path: main.path.clone(), seal: main.seal.clone() }).await;
    assert!(e.is_err() && dir.join("nginx.conf").exists());

    // Files of conf.d change their name.
    let b = |end: &str, on| Change::Enable { path: format!("{d}/conf.d/{end}"), on };
    let done = change(&ssh, None, &b("b.conf.disabled", true)).await.unwrap();
    assert!(done.path.ends_with("/b.conf") && dir.join("conf.d/b.conf").exists());
    change(&ssh, None, &b("b.conf", false)).await.unwrap();
    assert!(dir.join("conf.d/b.conf.disabled").exists() && !dir.join("conf.d/b.conf").exists());

    // A new one is enabled, or leaves nothing behind.
    let done = change(&ssh, None, &new("nuevo.dev", "# new\n")).await.unwrap();
    assert!(done.path.ends_with("/sites-available/nuevo.dev") && done.valid);
    assert!(file(&overview(&ssh, None).await.unwrap(), "nuevo.dev").enabled);
    assert_eq!(change(&ssh, None, &new("nuevo.dev", "")).await.err().unwrap().code, Code::Invalid);
    assert!(change(&ssh, None, &new("bad.dev", "BROKEN")).await.is_err());
    assert!(!dir.join("sites-available/bad.dev").exists());
    for bad in ["../x", "", ".x", "a b", "a;b"] {
        assert!(change(&ssh, None, &new(bad, "")).await.is_err(), "{bad}");
    }

    // A configuration that was already broken can be repaired step by step, but not restarted.
    fs::write(dir.join("other/x"), "BROKEN").unwrap();
    assert_eq!(control(&ssh, None, Control::Restart).await.err().unwrap().code, Code::Invalid);
    assert!(dir.join("pid").exists(), "it keeps running");
    let now = overview(&ssh, None).await.unwrap();
    assert!(!now.valid && now.running && now.test.contains("BROKEN"));
    let done = change(&ssh, None, &save("# fixed\n", &file(&now, "a.conf").seal)).await.unwrap();
    assert!(!done.valid && !done.reloaded && done.running);
    fs::write(dir.join("other/x"), "").unwrap();
    for c in [Control::Reload, Control::Restart, Control::Start] {
        control(&ssh, None, c).await.unwrap();
    }
    assert!(overview(&ssh, None).await.unwrap().running);

    // Without the Debian folders new sites go to conf.d.
    ssh.exec(&format!("rm -r '{d}/sites-enabled'")).await.unwrap().ok().unwrap();
    let done = change(&ssh, None, &new("c.dev", "# c\n")).await.unwrap();
    assert!(done.path.ends_with("/conf.d/c.dev.conf"));
}

#[tokio::test(flavor = "multi_thread")]
async fn links_survive_and_nginx_has_the_last_word() {
    let sshd = Sshd::start();
    let (ssh, dir, d) = start(&sshd).await;
    let sh = |s: String| {
        let ssh = &ssh;
        async move { ssh.exec(&s).await.unwrap().ok().unwrap().text() }
    };
    fs::write(dir.join("ext"), "# outside\n").unwrap();
    fs::write(dir.join("sites-available/shop"), "# shop\n").unwrap();
    fs::write(dir.join("other/x"), format!("# needs {d}/sites-enabled/ext\n")).unwrap();
    sh(format!("cd '{d}/sites-enabled' && ln -s ../ext ext && ln -s ../sites-available/shop 00-shop")).await;

    // A rejected delete leaves the link as a link.
    let o = overview(&ssh, None).await.unwrap();
    let ext = file(&o, "sites-enabled/ext");
    let gone = change(&ssh, None, &Change::Delete { path: ext.path.clone(), seal: ext.seal.clone() }).await;
    assert_eq!(gone.err().unwrap().code, Code::Invalid);
    assert_eq!(sh(format!("readlink '{d}/sites-enabled/ext'")).await.trim(), "../ext");

    // Off and on brings the link back with its name, which decides the order.
    for on in [false, true] {
        change(&ssh, None, &Change::Enable { path: format!("{d}/sites-available/shop"), on }).await.unwrap();
    }
    assert_eq!(sh(format!("readlink '{d}/sites-enabled/00-shop'")).await.trim(), "../sites-available/shop");
    assert_eq!(fs::read_dir(dir.join("sites-enabled")).unwrap().count(), 2);

    // The test passes, but the port is taken: it is known only after reloading.
    let e = change(&ssh, None, &new("busy", "# BUSY\n")).await.err().unwrap();
    assert!(e.code == Code::Invalid && e.detail.contains("already in use"), "{e:?}");
    assert!(!dir.join("sites-available/busy").exists());

    // Built without paths, as OpenResty is.
    let bare = sshd.dir.path().join("vps/bare");
    fs::create_dir_all(bare.join("conf")).unwrap();
    fs::create_dir_all(bare.join("logs")).unwrap();
    fs::write(bare.join("conf/nginx.conf"), "http {}\n").unwrap();
    fs::write(bare.join("logs/nginx.pid"), "self\n").unwrap();
    fs::write(sshd.dir.path().join("bare"), "").unwrap();
    let o = overview(&ssh, None).await.unwrap();
    assert!(o.running && o.root == format!("{}/conf", unix(&bare)), "{o:?}");
    assert_eq!(file(&o, "nginx.conf").kind, "main");
}

#[tokio::test(flavor = "multi_thread")]
async fn containers_and_answers_of_the_sites() {
    let sshd = Sshd::start();
    let (ssh, dir, _) = start(&sshd).await;
    assert_eq!(containers(&ssh).await.unwrap(), ["proxy"]);
    let proxy = Some("proxy");
    let o = overview(&ssh, proxy).await.unwrap();
    assert!(o.valid && o.files.len() == 1);
    assert!(change(&ssh, proxy, &new("it's", "")).await.is_err());
    change(&ssh, proxy, &new("in.dev", "# 'quoted' $x\n")).await.unwrap();
    assert_eq!(text(&dir.join("sites-available/in.dev")), "# 'quoted' $x\n");
    assert!(overview(&ssh, Some("-x")).await.is_err());
    control(&ssh, proxy, Control::Restart).await.unwrap();
    assert!(text(&sshd.dir.path().join("calls")).contains("> restart proxy"));

    // One answers, the other port is closed.
    let web = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = web.local_addr().unwrap().port();
    tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        while let Ok((mut c, _)) = web.accept().await {
            let mut b = [0; 1024];
            let _ = c.read(&mut b).await;
            let right = String::from_utf8_lossy(&b).contains("Host: shop.dev");
            let status = if right { "204 No Content" } else { "500 Wrong" };
            let answer = format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            let _ = c.write_all(answer.as_bytes()).await;
        }
    });
    let site = |port, name: &str| Probe { name: name.into(), port, tls: false };
    let a = probe(&ssh, None, &[site(port, "shop.dev"), site(1, "shop.dev")]).await.unwrap();
    assert_eq!((a[0].status, a[0].error.as_str()), (204, ""));
    assert!(a[1].status == 0 && a[1].error.contains("curl"), "{a:?}");
    assert!(probe(&ssh, None, &[site(80, "$(x)")]).await.is_err());
}
