//! GitHub against an imitation that serves private repositories, and a real SSH server and git.
mod common;
use base64::Engine as _;
use common::*;
use serde_json::{json, Value};
use serversave_core::{
    cloud::{Cloud, Service},
    engine::Engine,
    error::Code,
    github::{GitHub, Plan, Reached, KEY},
    secrets::{MemorySecrets, SecretStore},
    ssh::{probe, Ssh},
};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    process::Command,
    sync::{Arc, Mutex},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

const TOKEN: &str = "github_pat_11ABCDEFG0123456789";

/// What the imitation keeps: secrets and files by their address, and what it must refuse.
#[derive(Default)]
struct Store {
    kept: BTreeMap<String, Value>,
    refuse: Vec<(&'static str, &'static str)>,
    away: String,
}

type Kept = Arc<Mutex<Store>>;

const LOCK: [u8; 32] = [7; 32];

/// The part of the API that keeps things. None when it is another address.
fn api(s: &mut Store, method: &str, file: &str, body: &Value) -> Option<(&'static str, Value)> {
    if let Some((_, code)) = s.refuse.iter().find(|(what, _)| format!("{method} {file}").contains(what)) {
        return Some((code, json!({ "message": "Resource not accessible by personal access token" })));
    }
    let rest = file.strip_prefix("/repos/ana/web")?;
    let missing = Some(("404 Not Found", json!({ "message": "Not Found" })));
    let base64 = &base64::engine::general_purpose::STANDARD;
    Some(match (method, rest) {
        ("GET", "") => ("200 OK", json!({ "full_name": "ana/web", "default_branch": "main" })),
        ("GET", "/branches/main") => ("200 OK", json!({ "name": "main" })),
        ("GET", "/actions/secrets/public-key") => {
            let key = crypto_box::SecretKey::from(LOCK).public_key();
            ("200 OK", json!({ "key": base64.encode(key.as_bytes()), "key_id": "k1" }))
        }
        ("GET", c) if c.starts_with("/compare/") => ("200 OK", json!({ "ahead_by": 2, "commits": [] })),
        ("POST", d) if d.ends_with("/dispatches") => ("204 No Content", Value::Null),
        ("PUT", _) if s.kept.contains_key(file) && !file.contains("/secrets/") => {
            ("422 Unprocessable Entity", json!({ "message": "\"sha\" wasn't supplied." }))
        }
        ("PUT", _) => {
            s.kept.insert(file.into(), body.clone());
            ("201 Created", Value::Null)
        }
        ("GET", _) => match s.kept.get(file) {
            Some(b) => ("200 OK", json!({ "content": b["content"], "encoding": "base64", "sha": "s1" })),
            None => return missing,
        },
        ("DELETE", _) => match s.kept.remove(file) {
            Some(_) => ("204 No Content", Value::Null),
            None => return missing,
        },
        _ => return missing,
    })
}

async fn fake(root: PathBuf) -> (String, Arc<Mutex<Vec<String>>>) {
    let (base, seen, _) = hub(root).await;
    (base, seen)
}

/// Answers the API, and the files of the repositories below `root` to who has the token.
async fn hub(root: PathBuf) -> (String, Arc<Mutex<Vec<String>>>, Kept) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let seen = Arc::new(Mutex::new(vec![]));
    let log = seen.clone();
    let store = Kept::default();
    let kept = store.clone();
    tokio::spawn(async move {
        let basic = base64::engine::general_purpose::STANDARD.encode(format!("x-access-token:{TOKEN}"));
        while let Ok((mut c, _)) = listener.accept().await {
            let (mut raw, mut buf) = (vec![], [0; 4096]);
            while !raw.windows(4).any(|w| w == b"\r\n\r\n") {
                match c.read(&mut buf).await {
                    Ok(n) if n > 0 => raw.extend_from_slice(&buf[..n]),
                    _ => break,
                }
            }
            let head = String::from_utf8_lossy(&raw).into_owned();
            let path = head.split(' ').nth(1).unwrap_or("/").to_string();
            log.lock().unwrap().push(head.clone());
            // Header names arrive in any case.
            let known = head.contains(&format!("Bearer {TOKEN}")) || head.contains(&format!("Basic {basic}"));
            let file = path.split('?').next().unwrap();
            let field =
                |k: &str| head.lines().find_map(|l| l.to_lowercase().strip_prefix(k).map(|v| v.trim().to_string()));
            let long: usize = field("content-length:").and_then(|v| v.parse().ok()).unwrap_or(0);
            let start = raw.windows(4).position(|w| w == b"\r\n\r\n").map_or(raw.len(), |i| i + 4);
            while raw.len() < start + long {
                match c.read(&mut buf).await {
                    Ok(n) if n > 0 => raw.extend_from_slice(&buf[..n]),
                    _ => break,
                }
            }
            let sent: Value = serde_json::from_slice(&raw[start..]).unwrap_or_default();
            let mut more = String::new();
            let method = head.split(' ').next().unwrap();
            let answer = if known { api(&mut kept.lock().unwrap(), method, file, &sent) } else { None };
            let (code, body) = if file == "/blob" {
                ("200 OK", b"line one\nTOKEN=abc\n".to_vec())
            } else if file.ends_with("/logs") {
                more = format!("Location: {}/blob?sig=1\r\n", kept.lock().unwrap().away);
                ("302 Found", vec![])
            } else if known && file.starts_with("/repos/ana/old") {
                more = format!("Location: {}\r\n", file.replace("/old", "/web"));
                ("301 Moved Permanently", vec![])
            } else if let Some((code, v)) = answer {
                if code.starts_with("403") {
                    more = "X-Accepted-GitHub-Permissions: contents=write,workflows=write\r\n".into();
                }
                (code, if v.is_null() { vec![] } else { v.to_string().into_bytes() })
            } else if !known {
                ("401 Unauthorized", br#"{"message":"Bad credentials"}"#.to_vec())
            } else if file == "/user" {
                ("200 OK", br#"{"login":"ana"}"#.to_vec())
            } else if file == "/user/repos" {
                let n = if path.ends_with("page=1") { 100 } else { 1 };
                let one = r#"{"full_name":"ana/web","private":true,"default_branch":"main","html_url":"https://github.com/ana/web","description":null}"#;
                ("200 OK", format!("[{}]", vec![one; n].join(",")).into_bytes())
            } else {
                match fs::read(root.join(file.trim_start_matches('/'))) {
                    Ok(b) => ("200 OK", b),
                    Err(_) => ("404 Not Found", vec![]),
                }
            };
            let head = format!(
                "HTTP/1.1 {code}\r\nWWW-Authenticate: Basic realm=\"x\"\r\n{more}Content-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = c.write_all(head.as_bytes()).await;
            let _ = c.write_all(&body).await;
            let _ = c.shutdown().await;
        }
    });
    (base, seen, store)
}

fn git(dir: &Path, args: &[&str]) -> String {
    let o = Command::new(root().join("cmd/git.exe"))
        .current_dir(dir)
        .env("GIT_CONFIG_GLOBAL", "NUL")
        .args(["-c", "user.name=t", "-c", "user.email=t@t.test", "-c", "init.defaultBranch=main"])
        .args(args)
        .output()
        .unwrap();
    assert!(o.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&o.stderr));
    String::from_utf8_lossy(&o.stdout).trim().to_string()
}

/// Whether any file below a folder has that text.
fn holds(dir: &Path, text: &str) -> bool {
    fs::read_dir(dir).unwrap().flatten().any(|e| {
        let p = e.path();
        if p.is_dir() {
            holds(&p, text)
        } else {
            String::from_utf8_lossy(&fs::read(&p).unwrap_or_default()).contains(text)
        }
    })
}

#[tokio::test]
async fn a_private_repository_arrives_without_leaving_the_token() {
    let dir = tempfile::tempdir().unwrap();
    let work = dir.path().join("work");
    fs::create_dir(&work).unwrap();
    git(&work, &["init", "-q"]);
    let commit = |text: &str, name: &str| {
        fs::write(work.join("compose.yml"), text).unwrap();
        git(&work, &["add", "."]);
        git(&work, &["commit", "-qm", name]);
    };
    commit("one", "first");
    git(&work, &["branch", "dev"]);
    let bare = dir.path().join("site/ana/web.git");
    fs::create_dir_all(bare.parent().unwrap()).unwrap();
    git(&work, &["clone", "-q", "--bare", ".", bare.to_str().unwrap()]);
    git(&bare, &["update-server-info"]);
    let publish = || {
        git(&work, &["push", "-q", bare.to_str().unwrap(), "main"]);
        git(&bare, &["update-server-info"]);
    };
    let (base, seen) = fake(dir.path().join("site")).await;

    let secrets = Arc::new(MemorySecrets::default());
    let hub = GitHub::new(secrets.clone(), Some(base)).unwrap();
    assert_eq!(hub.connect("wrong").await.unwrap_err().code, Code::Cloud);
    assert!(!hub.connected());
    hub.connect(TOKEN).await.unwrap();
    let all = hub.overview().await.unwrap();
    assert_eq!((all.user.as_str(), all.repositories.len()), ("ana", 101));

    let sshd = Sshd::start();
    let server = sshd.server(Some(probe("127.0.0.1", sshd.port).await.unwrap()), vec![]);
    let ssh = Ssh::connect(&server, &*secrets).await.unwrap();
    let home = sshd.dir.path().join("projects");
    fs::create_dir(&home).unwrap();
    let into = format!("{}/we b$(touch x)", unix(&home));
    // A hook of the user would run with the token at hand: it must not run at all.
    let hooks = sshd.dir.path().join("hooks");
    fs::create_dir(&hooks).unwrap();
    fs::write(hooks.join("post-checkout"), format!("#!/bin/sh\nenv > {}/leak\n", unix(sshd.dir.path()))).unwrap();
    fs::write(sshd.dir.path().join(".gitconfig"), format!("[core]\nhooksPath = {}\n", unix(&hooks))).unwrap();

    let said = hub.download(&ssh, "https://github.com/ana/web.git", &into, None).await.unwrap();
    assert!(said.contains("first") && said.contains("compose.yml") && !said.contains(TOKEN), "{said}");
    let here = home.join("we b$(touch x)");
    assert_eq!(fs::read_to_string(here.join("compose.yml")).unwrap(), "one");
    assert!(!holds(sshd.dir.path(), TOKEN) && !sshd.dir.path().join("leak").exists());
    assert!(seen.lock().unwrap().iter().any(|h| h.contains("/ana/web.git/") && h.contains("Basic ")));
    // It never writes over something.
    assert!(hub.download(&ssh, "ana/web", &into, None).await.unwrap_err().detail.contains("already has something"));
    let e = hub.download(&ssh, "ana/none", &format!("{}/n", unix(&home)), None).await.unwrap_err();
    assert!(!e.detail.contains(TOKEN) && !home.join("n/.git").exists(), "{e:?}");
    hub.download(&ssh, "ana/web", &format!("{}/dev", unix(&home)), Some("dev")).await.unwrap();
    assert_eq!(git(&home.join("dev"), &["branch", "--show-current"]), "dev");

    // New commits arrive, and changes made on the server are never lost.
    commit("two", "second");
    publish();
    let said = hub.update(&ssh, &into).await.unwrap();
    assert!(said.contains("second"), "{said}");
    assert_eq!(fs::read_to_string(here.join("compose.yml")).unwrap(), "two");
    commit("three", "third");
    publish();
    fs::write(here.join("compose.yml"), "mine").unwrap();
    hub.update(&ssh, &into).await.unwrap_err();
    assert_eq!(fs::read_to_string(here.join("compose.yml")).unwrap(), "mine");
    // A folder whose settings send the download elsewhere does not get the token there.
    git(&here, &["remote", "set-url", "origin", "https://evil.test/ana/web"]);
    assert!(hub.update(&ssh, &into).await.unwrap_err().detail.contains("not on GitHub"));
    assert!(!holds(sshd.dir.path(), TOKEN));

    hub.connect("").await.unwrap();
    assert!(secrets.get(KEY).unwrap().is_none());
}

#[tokio::test]
async fn the_token_never_follows_to_another_address() {
    let (away, there, _) = hub(PathBuf::from("none")).await;
    let (base, _, store) = hub(PathBuf::from("none")).await;
    store.lock().unwrap().away = away;
    let secrets = Arc::new(MemorySecrets::default());
    secrets.set(KEY, TOKEN).unwrap();
    let cloud = Cloud::new(secrets, Some(base)).unwrap();
    let at = |repo: &str, more: Value| {
        let mut v = json!({ "owner": "ana", "repo": repo });
        v.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        v.as_object().unwrap().clone()
    };
    let log = "actions/download-job-logs-for-workflow-run";
    let v = cloud.call(Service::Github, log, &at("web", json!({ "job_id": 5 })), None).await.unwrap();
    assert_eq!(v, "line one\nTOKEN=abc\n");
    let seen = there.lock().unwrap().join("\n");
    assert!(seen.contains("/blob?sig=1") && !seen.contains(TOKEN) && !seen.to_lowercase().contains("authorization"));
    // A renamed repository is still read, but nothing is changed in one that was not named.
    let v = cloud.call(Service::Github, "repos/get", &at("old", json!({})), None).await.unwrap();
    assert_eq!(v["full_name"], "ana/web");
    let body = Some(json!({ "message": "m", "content": "eA==" }));
    let p = at("old", json!({ "path": "a.txt" }));
    let e = cloud.call(Service::Github, "repos/create-or-update-file-contents", &p, body).await.unwrap_err();
    assert!(e.detail.contains("moved") && store.lock().unwrap().kept.is_empty(), "{e:?}");
    // What the token lacks is told in the words of GitHub.
    store.lock().unwrap().refuse = vec![("GET /repos/ana/web", "403 Forbidden")];
    let e = cloud.call(Service::Github, "repos/get", &at("web", json!({})), None).await.unwrap_err();
    assert!(e.code == Code::Permission && e.detail.contains("Contents (read and write) and Workflows"), "{e:?}");
}

/// A repository on the imitation, a server, and an account that reaches both.
struct World {
    dir: tempfile::TempDir,
    sshd: Sshd,
    engine: Arc<Engine>,
    hub: GitHub,
    seen: Arc<Mutex<Vec<String>>>,
    store: Kept,
}

impl World {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let work = dir.path().join("work");
        fs::create_dir(&work).unwrap();
        git(&work, &["init", "-q"]);
        let bare = dir.path().join("site/ana/web.git");
        fs::create_dir_all(&bare).unwrap();
        git(&bare, &["init", "-q", "--bare"]);
        let (base, seen, store) = hub(dir.path().join("site")).await;
        let (secrets, sshd) = (Arc::new(MemorySecrets::default()), Sshd::start());
        secrets.set(KEY, TOKEN).unwrap();
        let (cfg, copies) = (dir.path().join("cfg"), dir.path().join("copies"));
        let engine = Engine::open(cfg, copies, secrets.clone(), Arc::new(|_| {})).unwrap();
        let print = probe("127.0.0.1", sshd.port).await.unwrap();
        engine.save_server(sshd.server(Some(print), vec![]), None).unwrap();
        fs::create_dir(sshd.dir.path().join("projects")).unwrap();
        let w = Self { hub: GitHub::new(secrets, Some(base)).unwrap(), dir, sshd, engine, seen, store };
        w.push("one");
        w
    }

    fn push(&self, text: &str) {
        let (work, bare) = (self.dir.path().join("work"), self.dir.path().join("site/ana/web.git"));
        fs::write(work.join("app.txt"), text).unwrap();
        git(&work, &["add", "."]);
        git(&work, &["commit", "-qm", text]);
        git(&work, &["push", "-q", bare.to_str().unwrap(), "main"]);
        git(&bare, &["update-server-info"]);
    }

    fn home(&self, path: &str) -> PathBuf {
        self.sshd.dir.path().join(path)
    }

    fn plan(&self, command: &str) -> Plan {
        Plan {
            repository: "ana/web".into(),
            branch: "main".into(),
            server_id: "s".into(),
            folder: unix(&self.home("projects/web")),
            command: command.into(),
            address: None,
        }
    }

    /// Opens the secrets as GitHub does, and runs the step of the workflow. `ask` goes to the server as a command.
    fn run(&self, id: &str, ask: &str) -> std::process::Child {
        let store = self.store.lock().unwrap();
        let plain = base64::engine::general_purpose::STANDARD;
        let file = store.kept.iter().find(|(k, _)| k.ends_with(&format!("serversave-{id}.yml"))).unwrap().1;
        let file = String::from_utf8(plain.decode(file["content"].as_str().unwrap()).unwrap()).unwrap();
        let step = file.split_once("run: |\n").unwrap().1.replace("\n          ", "\n").trim_start().to_string();
        assert!(step.contains("-- \"$HOST\""));
        let step = step.replace("-- \"$HOST\"", &format!("-- \"$HOST\" {ask}"));
        let mut c = Command::new(root().join("usr/bin/sh.exe"));
        c.arg("-c").arg(step).env("PATH", root().join("usr/bin")).env("TOKEN", TOKEN);
        for (name, secret) in
            [("KEY", "KEY"), ("HOST", "HOST"), ("PORT", "PORT"), ("LOGIN", "USER"), ("KNOWN_HOSTS", "KNOWN_HOSTS")]
        {
            let id = id.to_uppercase();
            let v = &store.kept[&format!("/repos/ana/web/actions/secrets/SERVERSAVE_{id}_{secret}")];
            assert_eq!(v["key_id"], "k1");
            let sealed = plain.decode(v["encrypted_value"].as_str().unwrap()).unwrap();
            let text = crypto_box::SecretKey::from(LOCK).unseal(&sealed).unwrap();
            c.env(name, String::from_utf8(text).unwrap());
        }
        c.stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped()).spawn().unwrap()
    }

    fn ran(&self, id: &str, ask: &str) -> (bool, String) {
        let o = self.run(id, ask).wait_with_output().unwrap();
        (o.status.success(), String::from_utf8_lossy(&[o.stdout, o.stderr].concat()).into_owned())
    }
}

const FOREIGN: &[u8] = b"# note \xff\r\nssh-rsa AAAAnotreal other\r\n";

#[tokio::test(flavor = "multi_thread")]
async fn a_push_deploys_with_a_key_that_can_do_nothing_else() {
    let w = World::new().await;
    fs::create_dir(w.home(".ssh")).unwrap();
    fs::write(w.home(".ssh/authorized_keys"), FOREIGN).unwrap();
    let command =
        "cat app.txt; echo \"asked:$SSH_ORIGINAL_COMMAND.\"; echo in >> ../runs; sleep 1; echo out >> ../runs";
    let d = w.hub.deploy(&w.engine, w.plan(command)).await.unwrap();
    assert_eq!(d.reached, Reached::Ready);
    // Setting it up downloads the project and runs nothing.
    assert_eq!(fs::read_to_string(w.home("projects/web/app.txt")).unwrap(), "one");
    assert!(!w.home("projects/runs").exists());
    let keys = fs::read(w.home(".ssh/authorized_keys")).unwrap();
    assert!(keys.starts_with(FOREIGN));
    let line = String::from_utf8_lossy(&keys[FOREIGN.len()..]).into_owned();
    assert!(line.starts_with("restrict,command=\"sh /") && line.lines().count() == 1, "{line}");
    // The private key is in no file of either computer.
    for place in ["cfg", "copies"] {
        let place = w.dir.path().join(place);
        assert!(!place.exists() || !holds(&place, "PRIVATE KEY"));
    }
    assert!(!holds(&w.home(".serversave"), "PRIVATE KEY") && !holds(&w.home(".serversave"), TOKEN));

    let (ok, said) = w.ran(&d.id, "");
    assert!(ok && said.contains("one") && said.contains("asked:.") && said.contains("code 0"), "{said}");
    w.push("two");
    let evil = unix(&w.home("evil"));
    let (ok, said) = w.ran(&d.id, &format!("'touch {evil}; sh -i'"));
    assert!(ok && said.contains("two") && said.contains("asked:."), "{said}");
    assert!(!w.home("evil").exists() && !holds(&w.home("projects"), TOKEN) && !said.contains(TOKEN));

    // Two at once wait for each other.
    let (a, b) = (w.run(&d.id, ""), w.run(&d.id, ""));
    assert!(a.wait_with_output().unwrap().status.success() && b.wait_with_output().unwrap().status.success());
    let runs = fs::read_to_string(w.home("projects/runs")).unwrap();
    assert_eq!(runs.split_whitespace().collect::<Vec<_>>(), ["in", "out"].repeat(4));

    // A change made on the server is not lost, and the command does not run over it.
    w.push("three");
    fs::write(w.home("projects/web/app.txt"), "mine").unwrap();
    let (ok, said) = w.ran(&d.id, "");
    assert!(!ok && !said.contains("code 0"), "{said}");
    assert_eq!(fs::read_to_string(w.home("projects/web/app.txt")).unwrap(), "mine");
    assert_eq!(fs::read_to_string(w.home("projects/runs")).unwrap(), runs);

    w.hub.deploy_test(&w.engine, &d.id).await.unwrap();
    assert!(w.seen.lock().unwrap().iter().any(|h| h.starts_with("POST ") && h.contains(".yml/dispatches ")));
    assert!(w.hub.deploy(&w.engine, w.plan("true")).await.unwrap_err().detail.contains("already has"));

    assert_eq!(w.hub.deploy_remove(&w.engine, &d.id).await.unwrap(), Vec::<String>::new());
    assert_eq!(fs::read(w.home(".ssh/authorized_keys")).unwrap(), FOREIGN);
    assert!(w.store.lock().unwrap().kept.is_empty() && w.hub.deploys(&w.engine).unwrap().is_empty());
    assert_eq!(fs::read_dir(w.home(".serversave/deploy")).unwrap().count(), 0);
    assert!(w.home("projects/web/app.txt").exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_long_output_is_cut_and_a_failure_is_told() {
    let w = World::new().await;
    let command = "i=0; while [ $i -lt 3000 ]; do echo \"line $i 0123456789012345678901234567890123456789\"; i=$((i+1)); done; exit 4";
    let d = w.hub.deploy(&w.engine, w.plan(command)).await.unwrap();
    let (ok, said) = w.ran(&d.id, "");
    assert!(!ok && said.contains("ended with code 4") && said.contains("the rest is in"), "{said}");
    assert!(said.len() < 62_000 && said.contains("line 0 ") && said.contains("line 2999 "), "{}", said.len());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_set_up_that_fails_leaves_nothing_or_says_what() {
    let w = World::new().await;
    fs::create_dir(w.home(".ssh")).unwrap();
    fs::write(w.home(".ssh/authorized_keys"), FOREIGN).unwrap();
    // The last step is refused.
    w.store.lock().unwrap().refuse = vec![("PUT /repos/ana/web/contents/", "403 Forbidden")];
    let e = w.hub.deploy(&w.engine, w.plan("true")).await.unwrap_err();
    assert!(e.code == Code::Permission && e.detail.contains("Workflows (read and write)"), "{e:?}");
    assert!(e.detail.contains("Nothing of the deploy was left") && e.detail.contains("stays downloaded"), "{e:?}");
    assert_eq!(fs::read(w.home(".ssh/authorized_keys")).unwrap(), FOREIGN);
    assert!(w.store.lock().unwrap().kept.is_empty() && w.hub.deploys(&w.engine).unwrap().is_empty());

    // Its secrets cannot be removed either: they are named, and it stays in the list to try again.
    w.store.lock().unwrap().refuse.push(("DELETE /repos/ana/web/actions/secrets/", "500 Oops"));
    let e = w.hub.deploy(&w.engine, w.plan("true")).await.unwrap_err();
    let kept = w.hub.deploys(&w.engine).unwrap();
    assert_eq!((kept.len(), kept[0].left.len()), (1, 5), "{e:?}");
    let name = format!("SERVERSAVE_{}_KEY", kept[0].id.to_uppercase());
    assert!(e.detail.contains(&name) && kept[0].left[0].contains(&name), "{e:?}");
    assert_eq!(fs::read(w.home(".ssh/authorized_keys")).unwrap(), FOREIGN);
    w.store.lock().unwrap().refuse.clear();
    assert!(w.hub.deploy_remove(&w.engine, &kept[0].id).await.unwrap().is_empty());
    assert!(w.store.lock().unwrap().kept.is_empty() && w.hub.deploys(&w.engine).unwrap().is_empty());

    // A workflow that somebody rewrote is not ours any more.
    let d = w.hub.deploy(&w.engine, w.plan("true")).await.unwrap();
    let file = format!("/repos/ana/web/contents/.github/workflows/{}", d.workflow());
    w.store.lock().unwrap().kept.insert(file.clone(), json!({ "content": "bWluZQ==" }));
    let left = w.hub.deploy_remove(&w.engine, &d.id).await.unwrap();
    assert!(left.len() == 1 && left[0].contains(&d.workflow()), "{left:?}");
    assert_eq!(w.store.lock().unwrap().kept.len(), 1);
    w.hub.deploy_forget(&w.engine, &d.id).await.unwrap();
    assert!(w.hub.deploys(&w.engine).unwrap().is_empty());

    // The folder must be that repository, on that branch.
    let web = w.home("projects/web");
    git(&web, &["checkout", "-qb", "other"]);
    assert!(w.hub.deploy(&w.engine, w.plan("true")).await.unwrap_err().detail.contains("not on the branch"));
    git(&web, &["remote", "set-url", "origin", "https://github.com/ana/shop"]);
    assert!(w.hub.deploy(&w.engine, w.plan("true")).await.unwrap_err().detail.contains("not a clone"));
}

#[tokio::test(flavor = "multi_thread")]
async fn the_projects_of_a_server_are_found_without_their_passwords() {
    use serversave_core::config::{Source, SourceKind};
    let w = World::new().await;
    let ssh = w.engine.ssh("s").await.unwrap();
    let into = unix(&w.home("projects/web"));
    w.hub.download(&ssh, "ana/web", &into, None).await.unwrap();
    for (name, origin) in [("pass", "https://ana:s3cr3t@github.com/ana/shop.git"), ("lab", "https://gitlab.com/a/b")] {
        let p = w.home("projects").join(name);
        fs::create_dir(&p).unwrap();
        git(&p, &["init", "-q"]);
        git(&p, &["remote", "add", "origin", origin]);
    }
    let source = Source {
        id: "p".into(),
        name: "p".into(),
        kind: SourceKind::Projects,
        path: unix(&w.home("projects")),
        include: vec![],
        exclude: vec![],
        enabled: true,
    };
    let server = serversave_core::config::Server { sources: vec![source], ..w.engine.config().servers[0].clone() };
    let found = w.hub.projects(&ssh, &server).await.unwrap();
    let mine: Vec<_> = found.iter().filter(|p| p.folder.contains("/projects/")).collect();
    let short: Vec<_> = mine.iter().map(|p| (p.repository.as_str(), p.branch.as_deref(), p.behind)).collect();
    assert_eq!(short, [("ana/shop", Some("main"), None), ("ana/web", Some("main"), Some(2))]);
    assert!(mine[1].subject == "one" && mine[1].commit.len() == 40);
    assert!(!serde_json::to_string(&found).unwrap().contains("s3cr3t"));
}
