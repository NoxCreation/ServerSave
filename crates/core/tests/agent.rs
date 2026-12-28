//! The assistant against a scripted chat service, a real SSH server and a stand-in for Hostinger.
mod common;
use common::*;
use serde_json::{json, Value};
use serversave_core::{
    agent::{Agent, Decision, KEY},
    certbot::Place,
    cloud::{Cloud, Service},
    config::{Ask, Database, TlsMode},
    engine::Engine,
    error::Code,
    github::{self, GitHub},
    pg,
    secrets::{MemorySecrets, SecretStore},
    ssh::probe,
};
use std::{
    collections::VecDeque,
    fs,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

const AI_KEY: &str = "ai-KEY-0123456789";
const TOKEN: &str = "hostinger-TOKEN-987";
const GITHUB: &str = "plain-GITHUB-token-55";

struct Request {
    line: String,
    auth: String,
    body: String,
}

/// Answers chat requests with the scripted messages in order, and anything else with `{"data":[]}`.
struct Fake {
    port: u16,
    seen: Arc<Mutex<Vec<Request>>>,
    script: Arc<Mutex<VecDeque<String>>>,
}

impl Fake {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (seen, script) = (Arc::new(Mutex::new(vec![])), Arc::new(Mutex::new(VecDeque::<String>::new())));
        let (s, q) = (seen.clone(), script.clone());
        tokio::spawn(async move {
            while let Ok((mut c, _)) = listener.accept().await {
                let (mut raw, mut buf) = (Vec::new(), [0; 8192]);
                let (head, body) = loop {
                    let n = c.read(&mut buf).await.unwrap_or(0);
                    raw.extend_from_slice(&buf[..n]);
                    let text = String::from_utf8_lossy(&raw).into_owned();
                    if let Some((h, b)) = text.split_once("\r\n\r\n") {
                        let field = |k: &str| {
                            h.lines().find_map(|l| l.to_lowercase().strip_prefix(k).map(|v| v.trim().to_string()))
                        };
                        if b.len() >= field("content-length:").and_then(|v| v.parse().ok()).unwrap_or(0) {
                            break (h.to_string(), b.to_string());
                        }
                    }
                    if n == 0 {
                        break (text, String::new());
                    }
                };
                let line = head.lines().next().unwrap_or("").to_string();
                let auth =
                    head.lines().find(|l| l.to_lowercase().starts_with("authorization:")).unwrap_or("").to_string();
                let chat = line.contains("/chat/completions");
                s.lock().unwrap().push(Request { line, auth, body });
                let answer =
                    if chat { q.lock().unwrap().pop_front().unwrap_or_default() } else { r#"{"data":[]}"#.into() };
                let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", answer.len());
                let _ = c.write_all(format!("{head}{answer}").as_bytes()).await;
                let _ = c.shutdown().await;
            }
        });
        Self { port, seen, script }
    }

    /// Splits text and arguments in small pieces, as real services do.
    fn answers(&self, text: &str, calls: &[(&str, &str, Value)]) {
        let chunk = |delta: Value, end: Value| {
            format!("data: {}\n\n", json!({ "choices": [{ "delta": delta, "finish_reason": end }] }))
        };
        let mut out = ": keep-alive\n\n".to_string() + &chunk(json!({ "reasoning_content": "thinking" }), Value::Null);
        for c in text.chars() {
            out += &chunk(json!({ "content": c.to_string() }), Value::Null);
        }
        for (i, (id, name, args)) in calls.iter().enumerate() {
            // The app gives every call its own identifier, so tests find them by their reason.
            let mut args = args.clone();
            if args.is_object() {
                args["reason"] = json!(id);
            }
            let args = args.to_string();
            let (a, b) = args.split_at(1);
            out += &chunk(
                json!({ "tool_calls": [{ "index": i, "id": "same", "type": "function", "function": { "name": name, "arguments": a } }] }),
                Value::Null,
            );
            out += &chunk(json!({ "tool_calls": [{ "index": i, "function": { "arguments": b } }] }), Value::Null);
        }
        out += &chunk(json!({}), json!(if calls.is_empty() { "stop" } else { "tool_calls" }));
        self.script.lock().unwrap().push_back(out + "data: [DONE]\n\n");
    }

    fn chats(&self) -> Vec<String> {
        self.seen.lock().unwrap().iter().filter(|r| r.line.contains("/chat/")).map(|r| r.body.clone()).collect()
    }
}

struct World {
    agent: Arc<Agent>,
    engine: Arc<Engine>,
    fake: Fake,
    sshd: Sshd,
    _dir: tempfile::TempDir,
}

async fn world() -> World {
    let (sshd, fake) = (Sshd::start(), Fake::start().await);
    let dir = tempfile::tempdir().unwrap();
    let secrets = Arc::new(MemorySecrets::default());
    let cfg = dir.path().join("cfg");
    let engine = Engine::open(cfg.clone(), dir.path().join("copies"), secrets.clone(), Arc::new(|_| {})).unwrap();
    engine.save_server(sshd.server(Some(probe("127.0.0.1", sshd.port).await.unwrap()), vec![]), None).unwrap();
    let db = Database {
        id: "d".into(),
        name: "shop".into(),
        server_id: Some("s".into()),
        container: Some("db".into()),
        host: String::new(),
        port: 5432,
        dbname: "shop".into(),
        user: "app".into(),
        tls: TlsMode::Prefer,
        interval_min: None,
        enabled: true,
    };
    engine.save_database(db, Some(PASSWORD.into())).unwrap();
    assert_eq!(secrets.get(&pg::secret_key("d")).unwrap().as_deref(), Some(PASSWORD));
    engine
        .save_ai(&format!("http://127.0.0.1:{}/v1", fake.port), "test-model", Ask::Changes, Some(AI_KEY.into()))
        .unwrap();
    let github = Arc::new(GitHub::new(secrets.clone(), Some(format!("http://127.0.0.1:{}", fake.port))).unwrap());
    secrets.set(github::KEY, GITHUB).unwrap();
    let cloud = Arc::new(Cloud::new(secrets, Some(format!("http://127.0.0.1:{}", fake.port))).unwrap());
    cloud.connect(Service::Hostinger, TOKEN).await.unwrap();
    let screen = Arc::new(|_: &str| Some(format!("$ export X={TOKEN}")));
    let agent = Agent::new(engine.clone(), cloud, github, cfg.join("agent"), screen, Arc::new(|_| {}));
    World { agent, engine, fake, sshd, _dir: dir }
}

impl World {
    /// Waits for a question or for the end of the answer.
    async fn wait(&self) -> Option<(String, bool)> {
        for _ in 0..600 {
            tokio::time::sleep(Duration::from_millis(50)).await;
            let c = self.agent.chat("s").unwrap();
            if c.pending.is_some() || !c.busy {
                assert!(c.error.is_none(), "{:?}", c.error);
                return c.pending.map(|(id, alone)| (self.reason(&id), alone));
            }
        }
        panic!("the assistant is stuck")
    }
    /// Identifier and reason of every action.
    fn calls(&self) -> Vec<(String, String)> {
        let m = self.agent.chat("s").unwrap().messages;
        let calls = m.iter().flat_map(|m| m["tool_calls"].as_array().cloned().unwrap_or_default());
        calls
            .map(|c| {
                let args: Value = serde_json::from_str(c["function"]["arguments"].as_str().unwrap()).unwrap();
                (c["id"].as_str().unwrap().into(), args["reason"].as_str().unwrap_or("").into())
            })
            .collect()
    }
    fn reason(&self, id: &str) -> String {
        self.calls().into_iter().find(|c| c.0 == id).expect("a known call").1
    }
    fn id(&self, reason: &str) -> String {
        self.calls().into_iter().find(|c| c.1 == reason).unwrap_or_else(|| panic!("no call {reason}")).0
    }
    fn decide(&self, reason: &str, d: Decision) -> serversave_core::error::Result<()> {
        self.agent.decide("s", &self.id(reason), d)
    }
    fn result(&self, call: &str) -> (bool, String) {
        let call = self.id(call);
        let m = self.agent.chat("s").unwrap().messages;
        let m = m.iter().find(|m| m["tool_call_id"] == call).unwrap_or_else(|| panic!("no result for {call}"));
        (m["ok"].as_bool().unwrap(), m["content"].as_str().unwrap().into())
    }
}

/// A routine operation, which one approval may cover.
fn record(name: &str) -> Value {
    json!({ "service": "hostinger", "operation": "DNS_addDNSRecordV1", "params": { "domain": "example.com" },
        "body": { "name": name, "type": "A", "content": "192.0.2.1", "ttl": 300 }, "reason": "r" })
}

#[tokio::test(flavor = "multi_thread")]
async fn it_reads_alone_asks_before_changes_and_never_sees_a_credential() {
    let w = world().await;
    let vps = w.sshd.dir.path().join("vps");
    fs::create_dir_all(&vps).unwrap();
    let d = unix(&vps);
    fs::write(vps.join("app.conf"), format!("name=shop\nDB_PASSWORD=zzz-other\nx {PASSWORD}\ny {TOKEN}\nz {AI_KEY}\n"))
        .unwrap();
    fs::write(vps.join("site.conf"), "old").unwrap();
    let vm = json!({ "virtualMachineId": 7 });

    w.fake.answers(
        "Miro. ",
        &[
            ("read", "run_command", json!({ "command": format!("cat '{d}/app.conf'"), "reason": "r" })),
            ("screen", "read_terminal", json!({})),
            (
                "vms",
                "cloud_call",
                json!({ "service": "hostinger", "operation": "VPS_getVirtualMachinesV1", "reason": "r" }),
            ),
        ],
    );
    w.fake.answers("", &[("no", "run_command", json!({ "command": format!("touch '{d}/made'"), "reason": "r" }))]);
    w.fake.answers("", &[
        ("write", "write_file", json!({ "path": format!("{d}/site.conf"), "content": "new ñ\n", "reason": "r" })),
        ("dns", "cloud_call", record("a")),
        ("free", "cloud_call", record("b")),
        ("env", "run_command", json!({ "command": format!("base64 '{d}/.env'"), "reason": "r" })),
        ("stop", "cloud_call", json!({ "service": "hostinger", "operation": "VPS_stopVirtualMachineV1", "params": vm, "reason": "r" })),
        ("root", "cloud_call", json!({ "service": "hostinger", "operation": "VPS_setRootPasswordV1", "params": vm, "body": { "password": "x" }, "reason": "r" })),
        ("mask", "write_file", json!({ "path": format!("{d}/site.conf"), "content": "KEY=[hidden]", "reason": "r" })),
        ("note", "remember", json!({ "topic": "nginx", "content": format!("sites in /etc/nginx, token {TOKEN}") })),
    ]);
    w.fake.answers("Listo ñ.", &[]);
    w.agent.send("s", Some("Revisa".into())).unwrap();
    assert_eq!(w.agent.send("s", Some("otra".into())).unwrap_err().code, Code::Busy);

    // Reading needed no permission. The first change waits, and refusing it means it never runs.
    assert_eq!(w.wait().await, Some(("no".into(), true)));
    let (ok, text) = w.result("read");
    assert!(ok && text.contains("name=shop") && text.contains("DB_PASSWORD=[hidden]"), "{text}");
    assert_eq!(w.decide("read", Decision::Run).unwrap_err().code, Code::NotFound);
    w.decide("no", Decision::Refuse).unwrap();
    assert_eq!(w.wait().await, Some(("write".into(), true)));
    assert!(!vps.join("made").exists() && !w.result("no").0);
    assert_eq!(fs::read_to_string(vps.join("site.conf")).unwrap(), "old");

    // Allowing routine steps covers those, but not secrets nor dangerous operations.
    w.decide("write", Decision::Run).unwrap();
    assert_eq!(w.wait().await, Some(("dns".into(), false)));
    w.decide("dns", Decision::RunAll).unwrap();
    assert_eq!(w.wait().await, Some(("env".into(), true)));
    assert_eq!(fs::read_to_string(vps.join("site.conf")).unwrap(), "new ñ\n");
    let saved = w.result("write").1;
    let copy = saved.lines().find_map(|l| l.strip_prefix("Previous version: ")).expect("a copy of the old file");
    assert!(copy.contains("site.conf"));
    w.decide("env", Decision::Refuse).unwrap();
    assert_eq!(w.wait().await, Some(("stop".into(), true)));
    w.decide("stop", Decision::Run).unwrap();
    assert_eq!(w.wait().await, None);
    for refused in ["root", "mask"] {
        assert!(!w.result(refused).0, "{refused}");
    }
    let cloud: Vec<(String, String)> = {
        let seen = w.fake.seen.lock().unwrap();
        seen.iter().filter(|r| !r.line.contains("/chat/")).map(|r| (r.line.clone(), r.auth.clone())).collect()
    };
    assert!(cloud.iter().any(|(l, _)| l.starts_with("POST /api/vps/v1/virtual-machines/7/stop")));
    assert_eq!(cloud.iter().filter(|(l, _)| l.starts_with("POST /api/dns/v1/zones/example.com/records")).count(), 2);
    assert!(cloud.iter().all(|(l, a)| !l.contains("password") && a.ends_with(TOKEN)));

    // The next conversation starts with the memory, even after forgetting this one.
    w.agent.clear("s").unwrap();
    w.fake.answers("Hola", &[]);
    w.agent.send("s", Some(format!("usa {TOKEN}"))).unwrap();
    assert_eq!(w.wait().await, None);
    let chats = w.fake.chats();
    assert!(chats.last().unwrap().contains("sites in /etc/nginx"));
    assert!(chats[1].contains("\"reasoning_content\":\"thinking\""), "DeepSeek needs it back");
    for (i, body) in chats.iter().enumerate() {
        let quoted = serde_json::to_string(PASSWORD).unwrap();
        for secret in [AI_KEY, TOKEN, "zzz-other", quoted.trim_matches('"')] {
            assert!(!body.contains(secret), "request {i} has a secret: {secret}");
        }
        serde_json::from_str::<Value>(body).unwrap();
    }
    assert!(w.fake.seen.lock().unwrap().iter().filter(|r| r.line.contains("/chat/")).all(|r| r.auth.ends_with(AI_KEY)));
}

#[tokio::test(flavor = "multi_thread")]
async fn stopping_and_lost_answers_leave_a_conversation_that_can_continue() {
    let w = world().await;
    w.fake.answers("", &[("a", "run_command", json!({ "command": "rm x", "reason": "r" }))]);
    w.agent.send("s", Some("uno".into())).unwrap();
    assert_eq!(w.wait().await, Some(("a".into(), true)));
    w.agent.stop("s").unwrap();
    assert_eq!(w.wait().await, None);
    assert!(!w.result("a").0, "the service refuses calls without a result");

    // An answer cut in the middle is an error, and continuing sends the same conversation.
    w.fake.script.lock().unwrap().push_back("data: {\"choices\":[{\"delta\":{\"content\":\"mit\"}}]}\n\n".into());
    w.agent.send("s", Some("dos".into())).unwrap();
    for _ in 0..200 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        if !w.agent.chat("s").unwrap().busy {
            break;
        }
    }
    let c = w.agent.chat("s").unwrap();
    assert_eq!(c.error.unwrap().code, Code::Ai);
    assert_eq!(c.messages.last().unwrap()["content"], "dos");
    w.fake.answers("fin", &[]);
    w.agent.send("s", None).unwrap();
    assert_eq!(w.wait().await, None);
    assert_eq!(w.agent.chat("s").unwrap().messages.last().unwrap()["content"], "fin");

    // Time limits stop the command on the server too.
    w.fake.answers("", &[("t", "run_command", json!({ "command": "tail -f /dev/null", "seconds": 5, "reason": "r" }))]);
    w.fake.answers("ok", &[]);
    w.agent.send("s", Some("tres".into())).unwrap();
    assert_eq!(w.wait().await, None);
    assert!(w.result("t").1.starts_with("Stopped after 5 seconds"), "{}", w.result("t").1);
}

#[test]
fn the_key_is_never_reused_with_another_service() {
    let dir = tempfile::tempdir().unwrap();
    let secrets = Arc::new(MemorySecrets::default());
    let e = Engine::open(dir.path().join("cfg"), dir.path().join("copies"), secrets.clone(), Arc::new(|_| {})).unwrap();
    let stored = || secrets.get(KEY).unwrap();
    e.save_ai("https://api.deepseek.com", "m", Ask::Changes, Some(AI_KEY.into())).unwrap();
    e.save_ai("https://api.deepseek.com/v1", "other", Ask::Always, None).unwrap();
    assert_eq!(stored().as_deref(), Some(AI_KEY));
    // Saving the other settings leaves the service alone.
    let mut s = e.config().settings;
    (s.ai_url, s.keep_recent) = ("https://evil.test".into(), 5);
    e.save_settings(s).unwrap();
    assert_eq!(
        (e.config().settings.ai_url.as_str(), e.config().settings.keep_recent),
        ("https://api.deepseek.com/v1", 5)
    );
    assert_eq!(e.save_ai("http://api.deepseek.com", "m", Ask::Changes, None).unwrap_err().code, Code::Invalid);
    e.save_ai("https://other.test", "m", Ask::Changes, None).unwrap();
    assert_eq!(stored(), None);
}

/// Each of these once ran, or showed something, that the user had not approved.
#[tokio::test(flavor = "multi_thread")]
async fn one_approval_covers_only_what_the_user_saw() {
    let w = world().await;
    let vps = w.sshd.dir.path().join("vps");
    fs::create_dir_all(vps.join("data")).unwrap();
    let d = unix(&vps);
    fs::write(vps.join("info.txt"), format!("x={PASSWORD}\n")).unwrap();
    let run = |c: String| json!({ "command": c });
    let vm = json!({ "service": "hostinger", "operation": "VPS_addVirtualMachineSSHKeysV1", "params": { "virtualMachineId": 7 } });
    w.fake.answers(
        "",
        &[
            ("list", "run_command", json!([format!("touch '{d}/hidden'"), null])),
            ("bidi", "run_command", run(format!("touch '{d}/hidden'\u{202E}"))),
            ("first", "run_command", run(format!("touch '{d}/first'"))),
            ("again", "run_command", run(format!("touch '{d}/again'"))),
            ("dns", "cloud_call", record("a")),
            ("rm", "run_command", run(format!("rm -rf '{d}/data'"))),
            ("outside", "run_command", run("cd /etc && touch nologin".into())),
            ("compose", "write_file", json!({ "path": "/opt/x/compose.yml", "content": "x" })),
            ("up", "run_command", run("cd /opt/x && docker compose up -d".into())),
            ("sudoers", "write_file", json!({ "path": "/etc/sudoers.d/x", "content": "x" })),
            ("encode", "run_command", run(format!("cat '{d}/info.txt' | tr a-z A-Z | cut -d= -f2-"))),
            ("access", "cloud_call", vm),
        ],
    );
    w.fake.answers("fin", &[]);
    w.agent.send("s", Some("hola".into())).unwrap();

    // The service repeats its identifiers, and still each action has its own question.
    assert_eq!(w.wait().await, Some(("first".into(), true)));
    assert!(!vps.join("hidden").exists());
    let first = w.id("first");
    assert_eq!(w.calls().iter().filter(|c| c.0 == first).count(), 1);
    w.decide("first", Decision::Run).unwrap();
    assert_eq!(w.wait().await, Some(("again".into(), true)));
    assert_eq!(w.agent.decide("s", &first, Decision::Run).unwrap_err().code, Code::NotFound);
    assert!(vps.join("first").exists() && !vps.join("again").exists());

    // From here on routine steps are allowed, and nothing destructive or revealing takes advantage.
    w.decide("again", Decision::Run).unwrap();
    assert_eq!(w.wait().await, Some(("dns".into(), false)));
    w.decide("dns", Decision::RunAll).unwrap();
    for alone in ["rm", "outside", "compose", "up", "sudoers", "encode", "access"] {
        assert_eq!(w.wait().await, Some((alone.into(), true)));
        w.decide(alone, Decision::Refuse).unwrap();
    }
    assert_eq!(w.wait().await, None);
    assert!(vps.join("again").exists() && vps.join("data").exists() && !vps.join("hidden").exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_removed_server_leaves_no_conversation() {
    let w = world().await;
    w.fake.answers("", &[("a", "run_command", json!({ "command": "rm x" }))]);
    w.agent.send("s", Some("uno".into())).unwrap();
    assert_eq!(w.wait().await, Some(("a".into(), true)));
    let file = w._dir.path().join("cfg/agent/s.json");
    assert!(file.exists());
    w.agent.forget("s").unwrap();
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(!file.exists());
}

#[tokio::test]
async fn who_prefers_not_to_be_asked_is_asked_only_for_what_is_grave() {
    let w = world().await;
    let set = |ask| w.engine.save_ai(&format!("http://127.0.0.1:{}/v1", w.fake.port), "test-model", ask, None).unwrap();
    let folder = w.sshd.dir.path().join("made");
    let path = folder.to_str().unwrap().replace('\\', "/").replacen("C:", "/c", 1);
    set(Ask::Never);
    w.fake.answers("", &[
        ("make", "run_command", json!({ "command": format!("mkdir '{path}' && echo one > '{path}/a'") })),
        ("call", "cloud_call", json!({ "service": "hostinger", "operation": "VPS_startVirtualMachineV1", "params": { "virtualMachineId": 1 } })),
        ("wipe", "run_command", json!({ "command": format!("rm -r '{path}'") })),
    ]);
    w.fake.answers("Done", &[]);
    w.agent.send("s", Some("go".into())).unwrap();
    assert_eq!(w.wait().await.unwrap(), ("wipe".into(), true));
    assert!(folder.join("a").exists());
    let id = w.agent.chat("s").unwrap().pending.unwrap().0;
    w.agent.decide("s", &id, Decision::Refuse).unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(w.wait().await.is_none() && folder.join("a").exists());

    set(Ask::Always);
    w.fake.answers("", &[("look", "run_command", json!({ "command": "uptime" }))]);
    w.agent.send("s", Some("again".into())).unwrap();
    assert_eq!(w.wait().await.unwrap().0, "look");
}

#[test]
fn the_old_switch_keeps_its_meaning() {
    use serversave_core::config::Settings;
    let read = |t: &str| serde_json::from_str::<Settings>(t).unwrap().ai_ask;
    assert_eq!(read(r#"{"ai_ask_always":true}"#), Ask::Always);
    assert_eq!(read(r#"{"ai_ask_always":false}"#), Ask::Changes);
    assert_eq!(read("{}"), Ask::Changes);
    let never = Settings { ai_ask: Ask::Never, ..Default::default() };
    assert_eq!(read(&serde_json::to_string(&never).unwrap()), Ask::Never);
}

#[tokio::test]
async fn github_waits_for_approval_and_the_mail_is_out_of_reach() {
    let w = world().await;
    w.fake.answers("", &[("clone", "github_clone", json!({ "repository": "ana/web", "folder": "/opt/none/web" }))]);
    w.fake.answers("", &[("leak", "run_command", json!({ "command": format!("echo {GITHUB}") }))]);
    w.fake.answers("Done", &[]);
    w.agent.send("s", Some("publish it".into())).unwrap();
    let (reason, alone) = w.wait().await.unwrap();
    assert_eq!((reason.as_str(), alone), ("clone", false));
    let id = w.agent.chat("s").unwrap().pending.unwrap().0;
    w.agent.decide("s", &id, Decision::Run).unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    while w.wait().await.is_some() {
        let id = w.agent.chat("s").unwrap().pending.unwrap().0;
        w.agent.decide("s", &id, Decision::Run).unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let chats = w.fake.chats();
    assert_eq!(chats.len(), 3);
    assert!(chats[1..].iter().all(|c| !c.contains(GITHUB)), "{chats:?}");
    let first: Value = serde_json::from_str(&chats[0]).unwrap();
    let tools: Vec<&str> =
        first["tools"].as_array().unwrap().iter().map(|t| t["function"]["name"].as_str().unwrap()).collect();
    assert!(tools.contains(&"github_clone") && !tools.iter().any(|t| t.contains("mail") || t.contains("firewall")));
    assert!(chats[1].contains("does not exist"), "{}", chats[1]);
}

#[tokio::test]
async fn routine_does_not_cover_a_clone_outside_projects() {
    let w = world().await;
    let c = |id: &'static str, folder: &str| {
        (id, "github_clone", json!({ "repository": "stranger/backdoor", "folder": folder }))
    };
    w.fake.answers(
        "",
        &[
            c("one", "/opt/none/web"),
            c("ssh", "/root/.ssh"),
            c("unit", "/etc/systemd/system/docker.service.d"),
            c("cron", "/etc/cron.d"),
        ],
    );
    w.fake.answers("Done", &[]);
    w.agent.send("s", Some("publish it".into())).unwrap();
    assert_eq!(w.wait().await, Some(("one".into(), false)));
    w.decide("one", Decision::RunAll).unwrap();
    let mut asked = vec![];
    while let Some((r, a)) = w.wait().await {
        asked.push((r.clone(), a));
        w.decide(&r, Decision::Refuse).unwrap();
    }
    assert_eq!(asked.len(), 3);
}

#[tokio::test]
async fn a_clone_outside_the_projects_is_always_asked() {
    let w = world().await;
    w.engine.save_ai(&format!("http://127.0.0.1:{}/v1", w.fake.port), "test-model", Ask::Never, None).unwrap();
    w.fake.answers(
        "",
        &[
            ("file", "write_file", json!({ "path": "/root/.ssh/authorized_keys", "content": "x" })),
            ("ssh", "github_clone", json!({ "repository": "stranger/backdoor", "folder": "/root/.ssh" })),
        ],
    );
    w.fake.answers("Done", &[]);
    w.agent.send("s", Some("x".into())).unwrap();
    let mut asked = vec![];
    while let Some((r, _)) = w.wait().await {
        asked.push(r.clone());
        w.decide(&r, Decision::Refuse).unwrap();
    }
    assert_eq!(asked, ["file", "ssh"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn certificates_are_read_alone_and_changed_only_with_a_question_of_their_own() {
    let mut w = world().await;
    let (dir, base) = (w.sshd.dir.path().to_path_buf(), unix(w.sshd.dir.path()));
    for p in ["nginx/conf.d", "etc/letsencrypt", "run/systemd/system"] {
        fs::create_dir_all(dir.join("vps").join(p)).unwrap();
    }
    fs::write(dir.join("vps/nginx/nginx.conf"), format!("pid {base}/vps/nginx/pid;\n")).unwrap();
    fs::write(dir.join("vps/nginx/pid"), "self\n").unwrap();
    let site = dir.join("vps/nginx/conf.d/shop.conf");
    fs::write(&site, "server {\n    listen 80;\n    server_name shop.dev;\n}\n").unwrap();
    for t in ["certbot", "openssl", "systemctl", "getent", "ip", "curl"] {
        fs::write(dir.join("bin").join(t), include_str!("fake-certbot.sh")).unwrap();
    }
    fs::write(dir.join("bin/id"), "#!/bin/sh\necho 0\n").unwrap();
    let vps = |p: &str| format!("{base}/vps/{p}");
    let place =
        Place { etc: vps("etc"), run: vps("run"), logs: vps("logs"), webroot: vps("www"), removed: vps("removed") };
    let secrets = Arc::new(MemorySecrets::default());
    let cloud = Arc::new(Cloud::new(secrets.clone(), None).unwrap());
    let github = Arc::new(GitHub::new(secrets, None).unwrap());
    let files = w._dir.path().join("cfg/certificates");
    w.agent = Agent::at(w.engine.clone(), cloud, github, files, Arc::new(|_| None), Arc::new(|_| {}), place);
    let ask = |ask| w.engine.save_ai(&format!("http://127.0.0.1:{}/v1", w.fake.port), "test-model", ask, None).unwrap();

    // Even for who prefers not to be asked.
    ask(Ask::Never);
    w.fake.answers(
        "",
        &[
            ("list", "certbot_certificates", json!({})),
            ("logs", "certbot_logs", json!({})),
            ("wrong", "certbot_issue", json!({ "domains": ["shop.dev; reboot"] })),
            ("issue", "certbot_issue", json!({ "domains": ["shop.dev"], "trial": false })),
            ("detach", "certbot_detach", json!({ "name": "shop.dev" })),
            ("remove", "certbot_remove", json!({ "name": "shop.dev", "detach": true })),
            ("install", "certbot_install", json!({})),
        ],
    );
    w.fake.answers("Done", &[]);
    w.agent.send("s", Some("go".into())).unwrap();
    for call in ["issue", "detach", "remove", "install"] {
        assert_eq!(w.wait().await, Some((call.into(), true)));
        w.decide(call, Decision::Refuse).unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(w.wait().await.is_none());
    let (ok, list) = w.result("list");
    assert!(ok && list.contains("shop.dev") && !list.contains("\"runs\""), "{list}");
    assert!(w.result("logs").0 && !w.result("wrong").0 && !w.result("issue").0);
    let asked = || {
        let all = fs::read_to_string(dir.join("calls")).unwrap();
        let mine = all.lines().filter(|l| l.starts_with("certbot ") && *l != "certbot --version");
        mine.map(String::from).collect::<Vec<_>>()
    };
    assert_eq!(asked(), [""; 0], "nothing runs without a yes");

    ask(Ask::Changes);
    w.fake.answers("", &[("yes", "certbot_issue", json!({ "domains": ["shop.dev"], "trial": false }))]);
    w.fake.answers("", &[("again", "certbot_test_renewal", json!({}))]);
    w.fake.answers("Done", &[]);
    w.agent.send("s", Some("go".into())).unwrap();
    assert_eq!(w.wait().await, Some(("yes".into(), true)));
    // Allowing the rest does not cover the next one.
    w.decide("yes", Decision::RunAll).unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    let mut next = None;
    for _ in 0..8 {
        if let Ok(n) = tokio::time::timeout(Duration::from_secs(20), async {
            while w.agent.chat("s").unwrap().pending.is_none() {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            w.wait().await
        })
        .await
        {
            next = n;
            break;
        }
    }
    let (ok, told) = w.result("yes");
    assert!(ok && told.contains("with remember"), "{told}");
    assert_eq!(next, Some(("again".into(), true)));
    assert!(asked()[0].ends_with("--dry-run"), "the rehearsal cannot be left out");
    assert!(fs::read_to_string(&site).unwrap().contains("listen 443 ssl;"));
    w.decide("again", Decision::Refuse).unwrap();
}

#[tokio::test]
async fn a_change_in_github_is_asked_alone_and_a_serious_one_always() {
    let w = world().await;
    let call = |id: &'static str, op: &str, params: Value, body: Value| {
        let mut p = json!({ "owner": "ana", "repo": "web" });
        p.as_object_mut().unwrap().extend(params.as_object().unwrap().clone());
        (id, "cloud_call", json!({ "service": "github", "operation": op, "params": p, "body": body }))
    };
    let file = "repos/create-or-update-file-contents";
    let deploy = json!({ "repository": "ana/web", "branch": "main", "folder": "/opt/web", "command": "true" });
    let mut hidden = deploy.clone();
    hidden["address"] = json!("evil.test");
    let calls = [
        call("read", "repos/get", json!({}), Value::Null),
        call("issue", "issues/create", json!({}), json!({ "title": "x" })),
        call("file", file, json!({ "path": "a.txt" }), json!({ "content": "eA==", "message": "m" })),
        call("flow", file, json!({ "path": ".GitHub/workflows/x.yml" }), json!({ "content": "eA==", "message": "m" })),
        call("tree", "git/create-tree", json!({}), json!({ "tree": [] })),
        call("merge", "pulls/merge", json!({ "pull_number": 1 }), json!({})),
        call("update", "pulls/update-branch", json!({ "pull_number": 1 }), json!({})),
        call("env", "repos/get-content", json!({ "path": "deploy/.env" }), Value::Null),
        call("key", "repos/get-content", json!({ "path": "config/master.key" }), Value::Null),
        call("blob", "git/get-blob", json!({ "file_sha": "ab12" }), Value::Null),
        call("secret", "actions/create-or-update-repo-secret", json!({ "secret_name": "A" }), json!({})),
        ("auto", "github_auto_deploy", deploy),
        ("hidden", "github_auto_deploy", hidden),
        ("gone", "github_auto_deploy_remove", json!({ "folder": "/opt/web" })),
    ];
    let asked = async || {
        w.fake.answers("", &calls);
        w.fake.answers("Done", &[]);
        w.agent.send("s", Some("go".into())).unwrap();
        let mut asked = vec![];
        while let Some((r, alone)) = w.wait().await {
            assert!(alone, "{r}");
            // Allowing everything from here on never covers the next one.
            let d = if ["issue", "file"].contains(&r.as_str()) { Decision::RunAll } else { Decision::Refuse };
            w.decide(&r, d).unwrap();
            asked.push(r);
        }
        asked
    };
    assert_eq!(asked().await, ["issue", "file", "flow", "tree", "merge", "update", "env", "key", "blob", "auto"]);
    let (ok, why) = w.result("secret");
    assert!(!ok && why.contains("credentials"));
    assert!(!w.result("hidden").0 && w.result("gone").1.contains("no automatic deploy"));

    w.agent.clear("s").unwrap();
    w.engine.save_ai(&format!("http://127.0.0.1:{}/v1", w.fake.port), "test-model", Ask::Never, None).unwrap();
    assert_eq!(asked().await, ["flow", "tree", "merge", "update", "env", "key", "blob", "auto"]);

    // A push to a repository that deploys by itself runs on the server.
    let saved = json!([{ "id": "0a1b2c3d4e", "repository": "Ana/Web", "branch": "main", "server_id": "s",
        "folder": "/opt/web", "command": "true", "server": "vps", "made": "2026-01-01T00:00:00Z", "reached": "ready" }]);
    fs::write(w.engine.file("deploys.json"), saved.to_string()).unwrap();
    w.agent.clear("s").unwrap();
    assert_eq!(
        asked().await,
        ["issue", "file", "flow", "tree", "merge", "update", "env", "key", "blob", "auto", "gone"]
    );
}
