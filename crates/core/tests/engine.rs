use serversave_core::{
    config::{Database, Server, SshAuth, TlsMode},
    engine::{Engine, Event, Job, Phase},
    error::Code,
    secrets::MemorySecrets,
};
use std::{sync::Arc, time::Duration};
use tokio::sync::mpsc;

fn database(id: &str, port: u16) -> Database {
    Database {
        id: id.into(),
        name: id.into(),
        server_id: None,
        container: None,
        host: "127.0.0.1".into(),
        port,
        dbname: "x".into(),
        user: "u".into(),
        tls: TlsMode::Disable,
        interval_min: None,
        enabled: true,
    }
}

fn engine(dir: &tempfile::TempDir) -> (Arc<Engine>, mpsc::UnboundedReceiver<Event>) {
    let (tx, rx) = mpsc::unbounded_channel();
    let sink = Arc::new(move |e| drop(tx.send(e)));
    let e = Engine::open(dir.path().join("cfg"), dir.path().join("copies"), Arc::new(MemorySecrets::default()), sink);
    (e.unwrap(), rx)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_database_is_copied_without_asking() {
    let dir = tempfile::tempdir().unwrap();
    let (engine, mut events) = engine(&dir);
    engine.save_database(database("db-1", 1), Some("hunter2".into())).unwrap();
    let scheduler = tokio::spawn(engine.clone().run_scheduler());
    let attempt = async {
        loop {
            match events.recv().await.unwrap() {
                Event::Status { key, status } if status.phase == Phase::WaitingNetwork => return (key, status),
                _ => {}
            }
        }
    };
    let (key, status) = tokio::time::timeout(Duration::from_secs(20), attempt).await.expect("the job never started");
    scheduler.abort();
    assert_eq!(key, "db:db-1");
    assert_eq!(status.error_code.as_deref(), Some("network"));
    // Offline copies are retried within seconds, not after the whole interval.
    assert!(status.next.unwrap() - status.last_attempt.unwrap() <= chrono::Duration::seconds(30));
    let saved = std::fs::read_to_string(dir.path().join("cfg/config.json")).unwrap();
    assert!(!saved.contains("hunter2"), "the password must not be written to the configuration");
}

#[tokio::test(flavor = "multi_thread")]
async fn invalid_changes_are_rejected_and_servers_in_use_are_kept() {
    let dir = tempfile::tempdir().unwrap();
    let (engine, _events) = engine(&dir);
    let server = Server {
        id: "s-1".into(),
        name: "vps".into(),
        host: "h".into(),
        port: 22,
        user: "root".into(),
        auth: SshAuth::Password,
        host_key: None,
        use_sudo: false,
        sources: vec![],
        interval_min: None,
        enabled: true,
    };
    engine.save_server(server, None).unwrap();
    let mut db = database("db-1", 5432);
    db.server_id = Some("s-1".into());
    engine.save_database(db, None).unwrap();
    assert_eq!(engine.remove_server("s-1").unwrap_err().code, Code::Busy);

    let mut settings = engine.config().settings;
    settings.db_interval_min = 0;
    assert_eq!(engine.save_settings(settings).unwrap_err().code, Code::Invalid);
    assert_eq!(engine.config().settings.db_interval_min, 15);
    assert_eq!(engine.store(&Job::Files("../x".into())).err().unwrap().code, Code::Invalid);
}
