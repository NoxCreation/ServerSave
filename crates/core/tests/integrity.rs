//! Situations where a restore point could look correct and hold the wrong content.
mod common;
use common::*;
use serversave_core::{
    config::{Source, SourceKind},
    engine::{Engine, Job, Phase},
    files::{self, FileEntry, FilesManifest, OnProgress},
    pg::{backup, restore, Options, PgManifest, Target},
    secrets::MemorySecrets,
    ssh::{probe, Ssh},
    store::Store,
};
use std::{path::Path, sync::Arc, time::Duration};

fn quiet() -> OnProgress {
    Arc::new(|_| {})
}

fn opt() -> Options {
    Options { pg_dump: bin("pg_dump.exe").display().to_string() }
}

fn store(dir: &tempfile::TempDir) -> Store {
    Store::open(dir.path().join("copies")).unwrap()
}

fn blob_path(root: &Path, id: &str) -> std::path::PathBuf {
    root.join("blobs").join(&id[..2]).join(id)
}

/// Some definitions change the values of rows without counting as a write to the table.
#[tokio::test(flavor = "multi_thread")]
async fn definition_changes_that_alter_rows_are_copied() {
    let pg = Cluster::start();
    for d in ["src", "copy"] {
        pg.psql("postgres", &["-c", &format!("CREATE DATABASE {d}")]);
    }
    pg.sql(
        "src",
        "CREATE TYPE mood AS ENUM('a','b'); CREATE TABLE u(id int primary key, role text); \
         INSERT INTO u VALUES (1,'old'),(2,'old'); CREATE TABLE v(m mood); INSERT INTO v VALUES ('a')",
    );
    let dir = tempfile::tempdir().unwrap();
    let (store, db) = (store(&dir), pg.db("src"));
    let from = Target::new(&db, PASSWORD.into(), None).await.unwrap();
    backup(&from, &store, &opt(), &quiet()).await.unwrap();
    pg.sql(
        "src",
        "ALTER TABLE u DROP COLUMN role, ADD COLUMN role text NOT NULL DEFAULT 'new'; ALTER TYPE mood RENAME VALUE 'a' TO 'z'",
    );
    backup(&from, &store, &opt(), &quiet()).await.unwrap();
    let (_, m) = store.latest::<PgManifest>().unwrap().unwrap();
    let copy = pg.db("copy");
    let into = Target::new(&copy, PASSWORD.into(), None).await.unwrap();
    restore(&into, &store, &m, &quiet()).await.unwrap();
    let show = "SELECT string_agg(concat(id, role, m), ',' ORDER BY id) FROM u, v";
    assert_eq!(pg.psql("copy", &["-c", show]), "1newz,2newz");
}

/// A pooled connection reports its write counters late. All tables must still be from one moment.
#[tokio::test(flavor = "multi_thread")]
async fn late_statistics_never_mix_moments() {
    let pg = Cluster::start();
    pg.psql("postgres", &["-c", "CREATE DATABASE src"]);
    pg.sql("src", "CREATE TABLE a(id int); CREATE TABLE b(id int); INSERT INTO a VALUES (0); INSERT INTO b VALUES (0)");
    let dir = tempfile::tempdir().unwrap();
    let (store, db) = (store(&dir), pg.db("src"));
    let t = Target::new(&db, PASSWORD.into(), None).await.unwrap();
    backup(&t, &store, &opt(), &quiet()).await.unwrap();
    let app = t.connect().await.unwrap();
    tokio::time::sleep(Duration::from_millis(1500)).await;
    app.batch_execute("INSERT INTO public.a VALUES (1)").await.unwrap();
    app.batch_execute("INSERT INTO public.b VALUES (1)").await.unwrap();
    tokio::time::sleep(Duration::from_secs(3)).await;
    backup(&t, &store, &opt(), &quiet()).await.unwrap();
    let (_, m) = store.latest::<PgManifest>().unwrap().unwrap();
    assert_eq!(m.tables.iter().map(|t| t.rows()).collect::<Vec<_>>(), [2, 2]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_damaged_block_found_by_verify_is_copied_again() {
    let pg = Cluster::start();
    pg.psql("postgres", &["-c", "CREATE DATABASE src"]);
    pg.sql("src", "CREATE TABLE u(id int primary key, v text); INSERT INTO u VALUES (1,'one')");
    let dir = tempfile::tempdir().unwrap();
    let (store, db) = (store(&dir), pg.db("src"));
    let t = Target::new(&db, PASSWORD.into(), None).await.unwrap();
    backup(&t, &store, &opt(), &quiet()).await.unwrap();
    let (id, m) = store.latest::<PgManifest>().unwrap().unwrap();
    std::fs::write(blob_path(store.root(), &m.tables[0].chunks[0].blob), b"").unwrap();
    assert!(store.verify::<PgManifest>(&id).is_err());
    backup(&t, &store, &opt(), &quiet()).await.unwrap();
    store.verify::<PgManifest>(&id).expect("the damaged block was not replaced");
}

async fn finished(e: &Engine) -> Phase {
    for _ in 0..800 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let p = e.statuses()["db:d"].phase;
        if !matches!(p, Phase::Queued | Phase::Running | Phase::New) {
            return p;
        }
    }
    panic!("the job never finished")
}

/// Cancelling while old points are being deleted must not let that deletion reach a newer copy.
#[tokio::test(flavor = "multi_thread")]
async fn cancelling_the_cleanup_keeps_the_next_copy_whole() {
    let pg = Cluster::start();
    pg.psql("postgres", &["-c", "CREATE DATABASE src"]);
    pg.sql("src", "CREATE TABLE a(id int); INSERT INTO a VALUES (0)");
    let dir = tempfile::tempdir().unwrap();
    let (cfg, copies) = (dir.path().join("cfg"), dir.path().join("copies"));
    let e = Engine::open(cfg, copies, Arc::new(MemorySecrets::default()), Arc::new(|_| {})).unwrap();
    let mut s = e.config().settings;
    (s.keep_recent, s.keep_daily, s.pg_dump_path) = (1, 0, opt().pg_dump);
    e.save_settings(s).unwrap();
    let mut db = pg.db("src");
    db.id = "d".into();
    e.save_database(db, Some(PASSWORD.into())).unwrap();
    let job = Job::Database("d".into());
    let store = e.store(&job).unwrap();
    e.start(job.clone()).unwrap();
    assert_eq!(finished(&e).await, Phase::Ok);
    // Stands for a large repository, so the cleanup takes a while.
    for i in 0..12_000u32 {
        let p = blob_path(store.root(), &format!("{:02x}{i:062x}", i % 256));
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, b"").unwrap();
    }
    pg.sql("src", "INSERT INTO a VALUES (1)");
    let first = store.snapshots().unwrap()[0].0.clone();
    e.start(job.clone()).unwrap();
    while store.snapshots().unwrap().iter().any(|x| x.0 == first) {
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    e.cancel(&job);
    pg.sql("src", "INSERT INTO a VALUES (2)");
    while e.start(job.clone()).is_err() {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(finished(&e).await, Phase::Ok, "{:?}", e.statuses()["db:d"].error);
    for (id, _) in store.snapshots().unwrap() {
        store.verify::<PgManifest>(&id).unwrap();
    }
}

/// systemd escapes names with backslashes, which Windows would take for folders.
#[test]
fn exported_names_are_exactly_the_ones_on_the_server() {
    let dir = tempfile::tempdir().unwrap();
    let store = store(&dir);
    let long = format!("/srv/{}/{}\\x2d.conf", "d".repeat(90), "f".repeat(60));
    let entry = |path: &str, target: Option<&str>| FileEntry {
        source: "s".into(),
        path: path.into(),
        kind: if target.is_some() { "l" } else { "f" }.into(),
        size: 1,
        stamp: String::new(),
        mtime: 1,
        mode: 0o640,
        user: "root".into(),
        group: "www-data".into(),
        target: target.map(String::from),
        blob: target.is_none().then(|| store.put(b"x").unwrap()),
    };
    let unit = r"/etc/systemd/system/my\x2dapp.service";
    let entries =
        vec![entry(unit, None), entry("/etc/a.service", Some(unit)), entry(&long, None), entry("/l", Some(&long))];
    let mut out = vec![];
    files::export_tar(&store, &FilesManifest { entries, ..Default::default() }, &mut out).unwrap();
    let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(&out[..]));
    let text = |b: &[u8]| String::from_utf8(b.to_vec()).unwrap();
    let found: Vec<(String, String, u32)> = archive
        .entries()
        .unwrap()
        .map(|e| {
            let e = e.unwrap();
            let link = e.link_name_bytes().map(|l| text(&l)).unwrap_or_default();
            (text(&e.path_bytes()), link, e.header().mode().unwrap())
        })
        .collect();
    let bare = |s: &str| s[1..].to_string();
    assert_eq!(
        found,
        [
            (bare(unit), String::new(), 0o640),
            ("etc/a.service".into(), unit.into(), 0o640),
            (bare(&long), String::new(), 0o640),
            ("l".into(), long.clone(), 0o640)
        ]
    );
}

/// When Docker stops, its last good copy is kept without hiding newer files found by another source.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_source_never_replaces_fresh_files() {
    let sshd = Sshd::start();
    let print = probe("127.0.0.1", sshd.port).await.unwrap();
    let stack = sshd.dir.path().join("vps/stack");
    std::fs::create_dir_all(&stack).unwrap();
    std::fs::write(stack.join("compose.yml"), "OLD").unwrap();
    let source = |id: &str, kind, path: String| Source {
        id: id.into(),
        name: id.into(),
        kind,
        path,
        include: vec![],
        exclude: vec![],
        enabled: true,
    };
    let sources = vec![
        source("folder", SourceKind::Folder, unix(&stack)),
        source("docker", SourceKind::DockerAuto, String::new()),
    ];
    let server = sshd.server(Some(print), sources);
    let ssh = Ssh::connect(&server, &MemorySecrets::default()).await.unwrap();
    let dir = tempfile::tempdir().unwrap();
    let store = store(&dir);
    files::backup(&ssh, &server, &store, 5, &quiet()).await.unwrap();
    std::fs::write(stack.join("compose.yml"), "NEW CONTENT").unwrap();
    std::fs::write(sshd.dir.path().join("bin/docker"), "#!/bin/sh\necho 'No Docker daemon' >&2; exit 1\n").unwrap();
    files::backup(&ssh, &server, &store, 5, &quiet()).await.unwrap();
    let (_, m) = store.latest::<FilesManifest>().unwrap().unwrap();
    let f = m.entries.iter().find(|e| e.path.ends_with("stack/compose.yml")).unwrap();
    assert_eq!(store.get(f.blob.as_ref().unwrap()).unwrap(), b"NEW CONTENT");
}
