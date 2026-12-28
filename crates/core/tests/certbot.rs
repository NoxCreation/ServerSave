//! Certificates over a real OpenSSH server, with imitations of nginx, certbot and what surrounds them.
mod common;
use common::*;
use serversave_core::{
    certbot::{self, overview, run, start, work, Action, Health, Place, State, Work},
    engine::Engine,
    error::{Code, Result},
    secrets::MemorySecrets,
    ssh::{probe, Ssh},
};
use std::{fs, path::PathBuf, sync::Arc, time::Duration};

const SITE: &str =
    "server {\n    listen 80;\n    server_name shop.dev;\n    location / { proxy_pass http://127.0.0.1:3000; }\n}\n";
const TOOLS: [&str; 7] = ["certbot", "openssl", "systemctl", "getent", "ip", "dnf", "curl"];

struct World {
    engine: Arc<Engine>,
    ssh: Arc<Ssh>,
    place: Place,
    sshd: Sshd,
    _dir: tempfile::TempDir,
}

impl World {
    async fn start() -> Self {
        let sshd = Sshd::start();
        let (d, base) = (sshd.dir.path().join("vps"), unix(sshd.dir.path()));
        for p in ["nginx/conf.d", "etc/letsencrypt", "run/systemd/system", "logs"] {
            fs::create_dir_all(d.join(p)).unwrap();
        }
        fs::write(d.join("nginx/nginx.conf"), format!("pid {base}/vps/nginx/pid;\nhttp {{}}\n")).unwrap();
        fs::write(d.join("nginx/pid"), "self\n").unwrap();
        fs::write(d.join("nginx/conf.d/shop.dev.conf"), SITE).unwrap();
        let system = "ID=almalinux\nVERSION_ID=\"9.9\"\nPRETTY_NAME=\"AlmaLinux 9.9\"\n";
        fs::write(d.join("etc/os-release"), system).unwrap();
        for t in TOOLS {
            fs::write(sshd.dir.path().join("bin").join(t), include_str!("fake-certbot.sh")).unwrap();
        }
        fs::write(sshd.dir.path().join("bin/id"), "#!/bin/sh\necho 0\n").unwrap();
        let place = Place {
            etc: format!("{base}/vps/etc"),
            run: format!("{base}/vps/run"),
            logs: format!("{base}/vps/logs"),
            webroot: format!("{base}/vps/www"),
            removed: format!("{base}/vps/removed"),
        };
        let dir = tempfile::tempdir().unwrap();
        let secrets = Arc::new(MemorySecrets::default());
        let engine =
            Engine::open(dir.path().join("cfg"), dir.path().join("copies"), secrets, Arc::new(|_| {})).unwrap();
        engine.save_server(sshd.server(Some(probe("127.0.0.1", sshd.port).await.unwrap()), vec![]), None).unwrap();
        let ssh = engine.ssh("s").await.unwrap();
        Self { engine, ssh, place, sshd, _dir: dir }
    }
    fn path(&self, p: &str) -> PathBuf {
        self.sshd.dir.path().join(p)
    }
    fn site(&self) -> String {
        fs::read_to_string(self.path("vps/nginx/conf.d/shop.dev.conf")).unwrap()
    }
    /// What certbot was asked for, in order.
    fn calls(&self) -> Vec<String> {
        let all = fs::read_to_string(self.path("calls")).unwrap_or_default();
        let asked = |l: &&str| l.starts_with("certbot ") && *l != "certbot --version";
        all.lines().filter(asked).map(String::from).collect()
    }
    async fn run(&self, action: Action) -> Result<String> {
        run(&self.engine, "s", &self.place, action).await
    }
    fn last(&self) -> Work {
        work(&self.engine, "s").unwrap().unwrap()
    }
}

fn issue(domains: &[&str]) -> Action {
    let domains = domains.iter().map(|d| d.to_string()).collect();
    Action::Issue { domains, email: String::new(), redirect: false, trial: true }
}
fn remove(detach: bool) -> Action {
    Action::Remove { name: "shop.dev".into(), detach }
}

/// Many sites keep the lines of the certificate in a file of their own.
#[tokio::test(flavor = "multi_thread")]
async fn a_certificate_used_from_an_included_file_is_not_removed() {
    let w = World::start().await;
    w.run(issue(&["shop.dev"])).await.unwrap();
    let live = format!("{}/letsencrypt/live/shop.dev", w.place.etc);
    fs::create_dir_all(w.path("vps/nginx/other")).unwrap();
    let piece = format!("ssl_certificate {live}/fullchain.pem;\nssl_certificate_key {live}/privkey.pem;\n");
    fs::write(w.path("vps/nginx/other/ssl.conf"), piece).unwrap();
    let site = "server {\n    listen 443 ssl;\n    server_name shop.dev;\n    include other/ssl.conf;\n}\n";
    fs::write(w.path("vps/nginx/conf.d/shop.dev.conf"), site).unwrap();
    let o = overview(&w.ssh, &w.place).await.unwrap();
    assert!(o.certificates[0].files.iter().any(|f| f.ends_with("other/ssl.conf")), "{:?}", o.certificates[0].files);
    let before = w.calls().len();
    for detach in [false, true] {
        let e = w.run(remove(detach)).await.unwrap_err();
        assert!(e.detail.contains("other/ssl.conf"), "{e:?}");
    }
    assert!(w.calls().len() == before && w.site() == site && w.path("vps/etc/letsencrypt/live/shop.dev").exists());
}

/// The site would be left sending to an HTTPS that is gone, or with a certificate that is gone.
#[tokio::test(flavor = "multi_thread")]
async fn a_certificate_stays_when_port_80_still_needs_it() {
    let w = World::start().await;
    w.run(issue(&["shop.dev"])).await.unwrap();
    let le = format!("{}/letsencrypt", w.place.etc);
    let write = |certificate: &str| {
        let site = format!(
            "server {{\n    listen 443 ssl;\n    server_name shop.dev;\n    ssl_certificate {certificate};\n    location / {{ proxy_pass http://127.0.0.1:3000; }}\n}}\n"
        );
        fs::write(w.path("vps/nginx/conf.d/shop.dev.conf"), &site).unwrap();
        site
    };
    let kept = |site: &str| w.site() == site && w.path("vps/etc/letsencrypt/live/shop.dev").exists();
    let site = write(&format!("{le}/live/shop.dev/fullchain.pem"));
    let before = w.calls().len();

    // The redirect is in another file.
    let other = w.path("vps/nginx/conf.d/a-redirect.conf");
    let sends = "server {\n    listen 80;\n    server_name shop.dev;\n    return 301 https://$host$request_uri;\n}\n";
    fs::write(&other, sends).unwrap();
    let e = w.run(remove(true)).await.unwrap_err();
    assert!(e.detail.contains("a-redirect.conf") && kept(&site), "{e:?}");
    fs::remove_file(other).unwrap();

    // Another name of the same file sends there.
    let both = sends.replace("server_name shop.dev", "server_name shop.dev www.shop.dev").replace("$host", "shop.dev");
    let www = format!("{both}{site}");
    fs::write(w.path("vps/nginx/conf.d/shop.dev.conf"), &www).unwrap();
    let e = w.run(remove(true)).await.unwrap_err();
    assert!(e.detail.contains("shop.dev.conf") && kept(&www), "{e:?}");
    let site = write(&format!("{le}/live/shop.dev/fullchain.pem"));

    // Nothing in the files tells it, but the site answers so.
    fs::write(w.path("forces"), "").unwrap();
    let e = w.run(remove(true)).await.unwrap_err();
    assert!(e.detail.contains("https://shop.dev/") && kept(&site), "{e:?}");
    fs::remove_file(w.path("forces")).unwrap();

    for hidden in ["live/$ssl_server_name/fullchain.pem", "archive/shop.dev/fullchain1.pem"] {
        let site = write(&format!("{le}/{hidden}"));
        let e = w.run(remove(true)).await.unwrap_err();
        assert!(e.detail.contains("shop.dev.conf") && kept(&site), "{hidden}: {e:?}");
    }
    fs::create_dir_all(w.path("vps/nginx/other")).unwrap();
    let piece = format!("ssl_certificate {le}/archive/shop.dev/fullchain1.pem;\n");
    fs::write(w.path("vps/nginx/other/ssl.conf"), piece).unwrap();
    let site = "server {\n    listen 443 ssl;\n    server_name shop.dev;\n    include other/ssl.conf;\n}\n";
    fs::write(w.path("vps/nginx/conf.d/shop.dev.conf"), site).unwrap();
    let e = w.run(remove(true)).await.unwrap_err();
    assert!(e.detail.contains("other/ssl.conf") && kept(site), "{e:?}");
    assert_eq!(w.calls().len(), before, "certbot is not called");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_certificate_from_the_first_step_to_the_last() {
    let w = World::start().await;
    let o = overview(&w.ssh, &w.place).await.unwrap();
    assert!(o.root && o.version.as_deref() == Some("3.1.0") && !o.account && o.nginx == "host", "{o:?}");
    assert_eq!(o.sites[0].domains, ["shop.dev"]);

    let plan = certbot::plan(&w.ssh, &w.place, &["shop.dev".into()], false).await.unwrap();
    assert!(plan.before == SITE && plan.after.contains("listen 443 ssl;") && !plan.secure && plan.ready.is_none());
    assert_eq!(w.site(), SITE, "a plan changes nothing");

    let told = w.run(issue(&["shop.dev"])).await.unwrap();
    assert_eq!(w.site(), plan.after);
    let calls = w.calls();
    assert_eq!(calls.len(), 2, "{calls:?}");
    assert!(calls[0].ends_with("--dry-run") && calls[0].contains("--register-unsafely-without-email"), "{calls:?}");
    let asked = format!("--cert-name shop.dev --register-unsafely-without-email -w {} -d shop.dev", w.place.webroot);
    assert!(calls[1].starts_with("certbot certonly --webroot --non-interactive --agree-tos"), "{calls:?}");
    assert!(calls[1].contains(&asked) && calls[1].ends_with("--deploy-hook nginx -s reload"), "{calls:?}");
    // Checked before asking, and served only once there is a certificate.
    let order =
        ["Letting Let's Encrypt", "Checking that", "Rehearsing", "Asking Let's Encrypt", "on port 443", "as a visitor"];
    let at: Vec<_> = order.iter().map(|s| told.find(s).unwrap_or_else(|| panic!("{s}: {told}"))).collect();
    assert!(at.is_sorted(), "{told}");
    assert!(told.contains("no folders to copy"), "{told}");
    let left = fs::read_dir(w.path("vps/www/.well-known/acme-challenge")).unwrap().count();
    assert_eq!(left, 0, "the file of the check stays behind");
    let o = overview(&w.ssh, &w.place).await.unwrap();
    let c = &o.certificates[0];
    assert!(c.issuer.contains("Let's Encrypt") && c.days >= Some(88) && c.files.len() == 1, "{c:?}");
    assert!(!c.renews && c.why.is_some() && c.health == Health::Good && o.sites.is_empty(), "{o:?}");
    let detail = certbot::detail(&w.ssh, &w.place, "shop.dev").await.unwrap();
    assert!(detail.renewal.contains("webroot") && detail.files[0].1 == plan.after, "{detail:?}");

    // One that is still good is not asked for again.
    w.run(issue(&["shop.dev"])).await.unwrap();
    assert_eq!(w.calls().len(), 2);

    let told = w.run(Action::Renew { name: "shop.dev".into(), force: false }).await.unwrap();
    assert!(told.contains("not due for renewal"), "{told}");
    assert!(w.calls().last().unwrap().contains("--no-random-sleep-on-renew"));
    let told = w.run(Action::Renew { name: "shop.dev".into(), force: true }).await.unwrap();
    assert!(told.contains("was renewed"), "{told}");
    w.run(Action::Trial { name: None }).await.unwrap();
    assert!(w.calls().last().unwrap().contains("renew --dry-run"));

    // In use, it is not deleted. With the site out of the way it is, and the old file is kept.
    let before = w.calls().len();
    let e = w.run(remove(false)).await.err().unwrap();
    assert!(e.detail.contains("still uses this certificate") && w.calls().len() == before, "{e:?}");
    // If certbot cannot, the site gets its HTTPS back.
    let secure = w.site();
    fs::write(w.path("refuse-revoke"), "boom\n").unwrap();
    assert!(w.run(remove(true)).await.err().unwrap().detail.contains("boom"));
    assert_eq!(w.site(), secure);
    fs::remove_file(w.path("refuse-revoke")).unwrap();
    w.run(remove(true)).await.unwrap();
    assert!(!w.site().contains("443") && w.site().contains("proxy_pass"));
    assert!(w.calls().last().unwrap().contains("revoke --non-interactive --cert-name shop.dev --delete-after-revoke"));
    let kept: Vec<_> = fs::read_dir(w.path("vps/removed")).unwrap().flatten().collect();
    assert!(kept.iter().any(|f| fs::read_to_string(f.path()).unwrap() == secure), "{kept:?}");
    assert!(overview(&w.ssh, &w.place).await.unwrap().certificates.is_empty());
    assert_eq!(w.run(remove(true)).await.err().unwrap().code, Code::NotFound);
}

#[tokio::test(flavor = "multi_thread")]
async fn whatever_fails_leaves_the_site_as_it_was() {
    let w = World::start().await;
    // The domain goes to another server: nothing is asked for.
    fs::write(w.path("dns"), "198.51.100.7\n").unwrap();
    let e = w.run(issue(&["shop.dev"])).await.err().unwrap();
    assert!(e.detail.contains("points to 198.51.100.7, and this server is 203.0.113.9"), "{e:?}");
    assert!(w.calls().is_empty() && w.site() == SITE);
    fs::remove_file(w.path("dns")).unwrap();

    // Let's Encrypt says no.
    fs::write(w.path("refuse-certonly"), "too many certificates (5) already issued\n").unwrap();
    let e = w.run(issue(&["shop.dev"])).await.err().unwrap();
    assert!(e.detail.contains("Do not try again") && e.detail.contains("Putting"), "{e:?}");
    assert_eq!((w.calls().len(), w.site()), (1, SITE.to_string()), "it must not be tried again");
    fs::remove_file(w.path("refuse-certonly")).unwrap();

    // nginx does not accept the site with HTTPS. The certificate stays for the next time.
    let nginx = fs::read_to_string(w.path("bin/nginx")).unwrap();
    fs::write(w.path("bin/nginx"), nginx.replace("grep -q BROKEN", "grep -q 'listen 443'")).unwrap();
    let e = w.run(issue(&["shop.dev"])).await.err().unwrap();
    assert!(e.detail.contains("did not accept the change"), "{e:?}");
    assert_eq!(w.site(), SITE);
    let failed = w.last();
    assert!(!failed.running && failed.steps.iter().any(|s| s.state == State::Failed), "{failed:?}");
    fs::write(w.path("bin/nginx"), nginx).unwrap();
    assert_eq!(overview(&w.ssh, &w.place).await.unwrap().sites[0].ready.as_deref(), Some("shop.dev"));

    // Port 443 closed from outside is told, and the site keeps its HTTPS.
    fs::write(w.path("closed"), "").unwrap();
    let told = w.run(issue(&["shop.dev"])).await.unwrap();
    assert!(told.contains("Nobody answers on port 443") && told.contains("already covers"), "{told}");
    assert!(w.site().contains("443"));

    let detach = Action::Detach { name: "shop.dev".into(), path: None };
    w.run(detach.clone()).await.unwrap();
    assert!(!w.site().contains("443") && overview(&w.ssh, &w.place).await.unwrap().certificates.len() == 1);
    assert!(w.run(detach).await.is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn one_operation_at_a_time_and_only_with_root() {
    let w = World::start().await;
    assert_eq!(w.run(issue(&["shop.dev; reboot"])).await.err().unwrap().code, Code::Invalid);
    assert!(work(&w.engine, "s").unwrap().is_none(), "a wrong domain never starts");
    let e = w.run(issue(&["other.dev"])).await.err().unwrap();
    assert!(e.detail.contains("No active site"), "{e:?}");

    // With folders to copy, that copy comes first.
    let mut server = w.engine.config().server("s").unwrap().clone();
    let path = format!("{}/vps/nginx", unix(w.sshd.dir.path()));
    server.sources =
        vec![serde_json::from_value(serde_json::json!({ "id": "n", "name": "nginx", "kind": "folder", "path": path }))
            .unwrap()];
    w.engine.save_server(server, None).unwrap();
    fs::write(w.path("slow"), "3").unwrap();
    let first = start(&w.engine, "s", &w.place, issue(&["shop.dev"])).unwrap();
    assert!(first.running);
    let second = start(&w.engine, "s", &w.place, Action::Trial { name: None });
    assert_eq!(second.err().unwrap().code, Code::Busy);
    // The one who asked does not wait, and it ends alone. The limit is wide because the other tests run at the same time.
    for _ in 0..960 {
        if !w.last().running {
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    let done = w.last();
    assert!(!done.running && done.fault.is_none() && done.log.contains("Working"), "{done:?}");
    let copy = done.steps.iter().find(|s| s.what.text.starts_with("Copying the files")).unwrap();
    assert_eq!(copy.state, State::Done, "{done:?}");
    fs::remove_file(w.path("slow")).unwrap();

    fs::write(w.path("bin/id"), "#!/bin/sh\necho 1000\n").unwrap();
    let calls = w.calls().len();
    for a in [Action::Install, Action::Trial { name: None }, remove(true)] {
        assert_eq!(w.run(a).await.err().unwrap().code, Code::Forbidden);
    }
    assert_eq!(w.calls().len(), calls);
}

#[tokio::test(flavor = "multi_thread")]
async fn certbot_is_installed_with_its_timer() {
    let w = World::start().await;
    fs::remove_file(w.path("bin/certbot")).unwrap();
    let o = overview(&w.ssh, &w.place).await.unwrap();
    assert!(o.version.is_none() && o.installer.is_some(), "{o:?}");
    assert!(w.run(issue(&["shop.dev"])).await.err().unwrap().detail.contains("not installed"));
    fs::write(w.path("refuse-dnf"), "").unwrap();
    assert!(w.run(Action::Install).await.err().unwrap().detail.contains("no space left"));
    fs::remove_file(w.path("refuse-dnf")).unwrap();
    let told = w.run(Action::Install).await.unwrap();
    assert!(told.contains("Certbot 3.1.0 is installed"), "{told}");
    let calls = fs::read_to_string(w.path("calls")).unwrap();
    let at = |s: &str| calls.rfind(s).unwrap_or_else(|| panic!("{s}: {calls}"));
    assert!(at("install -y epel-release") < at("install -y certbot"));
    assert!(at("install -y certbot") < at("systemctl enable --now certbot-renew.timer"));
    assert!(overview(&w.ssh, &w.place).await.unwrap().timer.unwrap().active);
    assert!(w.run(Action::Install).await.is_err());

    fs::remove_file(w.path("bin/certbot")).unwrap();
    fs::write(w.path("vps/etc/os-release"), "ID=arch\nPRETTY_NAME=\"Arch Linux\"\n").unwrap();
    assert!(w.run(Action::Install).await.err().unwrap().detail.contains("Arch Linux"));
}
