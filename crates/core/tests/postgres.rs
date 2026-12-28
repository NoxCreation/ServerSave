//! Runs against a real, temporary PostgreSQL cluster. Needs the PostgreSQL programs in
//! `PG_BIN`, or in `C:\Program Files\PostgreSQL\15\bin`.
mod common;
use common::*;
use serversave_core::{
    error::Code,
    files::OnProgress,
    pg::{backup, export_sql, restore, Options, PgManifest, Target},
    secrets::MemorySecrets,
    ssh::{probe, Ssh},
    store::Store,
};
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};

const SCHEMA: &str = r#"
CREATE TYPE mood AS ENUM ('ok', 'so "so"');
CREATE TABLE customers (id int GENERATED ALWAYS AS IDENTITY PRIMARY KEY, gone text, name text NOT NULL, m mood, extra jsonb,
  raw bytea, tags text[], amount numeric(20,6), ratio float8, at timestamptz, span interval, upper_name text GENERATED ALWAYS AS (upper(name)) STORED);
ALTER TABLE customers DROP COLUMN gone;
CREATE TABLE orders (id bigserial PRIMARY KEY, customer int NOT NULL REFERENCES customers(id), note text);
CREATE TABLE "Odd ""Name""" ("order" int, "t" text, "_x y" text);
CREATE SCHEMA other;
CREATE TABLE other.log (at date NOT NULL, msg text) PARTITION BY RANGE (at);
CREATE TABLE other.log_a PARTITION OF other.log FOR VALUES FROM ('2025-01-01') TO ('2026-01-01');
CREATE TABLE other.log_b PARTITION OF other.log FOR VALUES FROM ('2026-01-01') TO ('2027-01-01');
CREATE TABLE empty_one (id int);
CREATE TABLE no_columns ();
CREATE TABLE big (id int PRIMARY KEY, body text);
CREATE INDEX big_body ON big (md5(body));
CREATE FUNCTION forbid() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.note = 'fire' THEN RAISE EXCEPTION 'fired'; END IF; RETURN NEW; END $$;
INSERT INTO customers (name, m, extra, raw, tags, amount, ratio, at, span)
  SELECT E'ñandú \t tab \n line \\ back \\. ' || i, 'so "so"', '{"a": [1, null]}', '\x00ff0a', ARRAY['x,y', NULL, '"q"'], i / 7.0, i / 3.0,
         '2026-01-01 10:00:00.123456-05', '1 day 02:03:04' FROM generate_series(1, 500) i;
INSERT INTO customers (name) VALUES (''), (E'\\.'), ('\N');
INSERT INTO orders (customer, note) SELECT 1 + i % 500, 'fire' FROM generate_series(1, 1000) i;
CREATE TRIGGER t BEFORE INSERT ON orders FOR EACH ROW EXECUTE FUNCTION forbid();
INSERT INTO "Odd ""Name""" VALUES (1, 'a', NULL), (2, NULL, 'b');
INSERT INTO other.log SELECT '2025-06-01'::date + i, 'm' || i FROM generate_series(0, 400) i;
INSERT INTO big SELECT i, repeat(md5(i::text), 8) FROM generate_series(1, 120000) i;
CREATE MATERIALIZED VIEW totals AS SELECT customer, count(*) n FROM orders GROUP BY 1;
CREATE VIEW named AS SELECT o.id, c.name FROM orders o JOIN customers c ON c.id = o.customer;
SELECT setval('orders_id_seq', 5000);
"#;

const TABLES: &[&str] = &[
    "customers",
    "orders",
    r#""Odd ""Name""""#,
    "other.log",
    "other.log_a",
    "other.log_b",
    "empty_one",
    "big",
    "totals",
    "named",
];

fn fingerprint(c: &Cluster, db: &str) -> String {
    let parts: Vec<String> = TABLES.iter()
        .map(|t| format!("SELECT (SELECT count(*) || ':' || coalesce(md5(string_agg(x::text, '|' ORDER BY x::text)), '-') FROM {t} x)")).collect();
    c.psql(
        db,
        &[
            "-c",
            &format!(
                "SET extra_float_digits=3; {} UNION ALL SELECT last_value::text FROM orders_id_seq",
                parts.join(" UNION ALL ")
            ),
        ],
    )
}

fn quiet() -> OnProgress {
    Arc::new(|_| {})
}

#[tokio::test(flavor = "multi_thread")]
async fn incremental_backup_and_restore() {
    let pg = Cluster::start();
    let opt = Options { pg_dump: bin("pg_dump.exe").display().to_string() };
    for d in ["src", "copy", "copy2", "old"] {
        pg.psql("postgres", &["-c", &format!("CREATE DATABASE {d}")]);
    }
    let script = pg.dir.path().join("schema.sql");
    std::fs::write(&script, SCHEMA).unwrap();
    pg.psql("src", &["-f", script.to_str().unwrap()]);
    pg.sql("src", "SELECT 1");

    let repo = tempfile::tempdir().unwrap();
    let store = Store::open(repo.path()).unwrap();
    let db = pg.db("src");
    let target = Target::new(&db, PASSWORD.into(), None).await.unwrap();

    // An interrupted first copy continues where it stopped.
    let seen = Arc::new(AtomicU64::new(0));
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let tx = std::sync::Mutex::new(Some(tx));
    let s2 = seen.clone();
    let on: OnProgress = Arc::new(move |p| {
        if p.phase == "downloading" && p.done >= 10 {
            s2.store(p.bytes, Ordering::SeqCst);
            tx.lock().unwrap().take().map(|t| t.send(()));
        }
    });
    tokio::select! {
        r = backup(&target, &store, &opt, &on) => panic!("finished before the interruption: {:?}", r.map(|r| r.downloaded)),
        _ = rx => {}
    }
    assert!(store.snapshots().unwrap().is_empty(), "an incomplete copy must not look like a restore point");
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;

    let first = backup(&target, &store, &opt, &quiet()).await.unwrap();
    let total: u64 = 120_000 * 256;
    println!("interrupted at {} bytes, then downloaded {}", seen.load(Ordering::SeqCst), first.downloaded);
    assert!(first.snapshot.is_some() && first.warnings.is_empty(), "{:?}", first.warnings);
    assert!(first.downloaded < total * 95 / 100, "the resumed copy started from zero");
    let original = fingerprint(&pg, "src");

    // Nothing changed: nothing is downloaded and no restore point is added.
    let same = backup(&target, &store, &opt, &quiet()).await.unwrap();
    assert_eq!((same.downloaded, same.snapshot), (0, None));

    // Small changes download a small part of the data.
    pg.sql("src", "INSERT INTO big SELECT i, 'new' FROM generate_series(200001, 200010) i; UPDATE big SET body='changed' WHERE id=60000; \
                   DELETE FROM big WHERE id=30000; UPDATE customers SET amount=-1 WHERE id=7;");
    let delta = backup(&target, &store, &opt, &quiet()).await.unwrap();
    println!("full {total} bytes, incremental {} bytes", delta.downloaded);
    assert!(delta.snapshot.is_some());
    assert!(delta.downloaded > 0 && delta.downloaded < total * 15 / 100, "downloaded {}", delta.downloaded);

    // A schema change alone is captured too, without downloading rows.
    pg.sql("src", "CREATE INDEX extra_idx ON orders (note)");
    let ddl = backup(&target, &store, &opt, &quiet()).await.unwrap();
    assert!(ddl.snapshot.is_some() && ddl.downloaded == 0);

    // TRUNCATE leaves the write counters untouched and must still be noticed.
    pg.sql("src", "TRUNCATE empty_one, \"Odd \"\"Name\"\"\"");
    assert!(backup(&target, &store, &opt, &quiet()).await.unwrap().snapshot.is_some());

    // The latest point restores exactly, inside the app and through psql.
    pg.sql("src", "REFRESH MATERIALIZED VIEW totals");
    let (id, manifest) = store.latest::<PgManifest>().unwrap().unwrap();
    assert!(store.verify::<PgManifest>(&id).unwrap() > 10);
    let now = fingerprint(&pg, "src");
    let copy = pg.db("copy");
    let into = Target::new(&copy, PASSWORD.into(), None).await.unwrap();
    restore(&into, &store, &manifest, &quiet()).await.unwrap();
    assert_eq!(fingerprint(&pg, "copy"), now);
    assert_eq!(
        pg.psql("copy", &["-c", "SELECT count(*) FROM pg_indexes WHERE indexname IN ('extra_idx','big_body')"]),
        "2"
    );
    assert_eq!(pg.psql("copy", &["-c", "SELECT count(*) FROM pg_constraint WHERE contype='f'"]), "1");
    assert_eq!(pg.psql("copy", &["-c", "SELECT nextval('orders_id_seq')"]), "5001");
    assert_eq!(restore(&into, &store, &manifest, &quiet()).await.unwrap_err().code, Code::TargetNotEmpty);

    let file = pg.dir.path().join("copy.sql");
    export_sql(&store, &manifest, std::fs::File::create(&file).unwrap()).unwrap();
    pg.psql("copy2", &["-1", "-f", file.to_str().unwrap()]);
    assert_eq!(fingerprint(&pg, "copy2"), now);

    // Older points stay complete after later changes.
    let oldest = store.snapshots().unwrap().pop().unwrap().0;
    let old = pg.db("old");
    let into = Target::new(&old, PASSWORD.into(), None).await.unwrap();
    restore(&into, &store, &store.load_snapshot(&oldest).unwrap(), &quiet()).await.unwrap();
    assert_eq!(fingerprint(&pg, "old"), original);

    // A damaged or missing block is downloaded again.
    let (_, m) = store.latest::<PgManifest>().unwrap().unwrap();
    let victim = &m.tables.iter().find(|t| t.ident == "public.big").unwrap().chunks[3].blob;
    std::fs::remove_file(repo.path().join("blobs").join(&victim[..2]).join(victim)).unwrap();
    let healed = backup(&target, &store, &opt, &quiet()).await.unwrap();
    assert!(healed.downloaded > 0 && store.has(victim));

    // Failures are told apart, because only a lost network is retried quickly.
    let t = Target::new(&db, "wrong".into(), None).await.unwrap();
    assert_eq!(t.connect().await.err().unwrap().code, Code::Auth);
    let mut closed = pg.db("src");
    closed.port = 1;
    let t = Target::new(&closed, PASSWORD.into(), None).await.unwrap();
    assert_eq!(t.connect().await.err().unwrap().code, Code::Network);
    // A user without access must fail loudly rather than save a partial copy.
    pg.psql("src", &["-c", "CREATE ROLE limited LOGIN PASSWORD 'x'"]);
    let mut limited = pg.db("src");
    limited.user = "limited".into();
    let t = Target::new(&limited, "x".into(), None).await.unwrap();
    assert_eq!(backup(&t, &store, &opt, &quiet()).await.err().unwrap().code, Code::Database);
}

/// The structure comes from the `pg_dump` inside the container; nothing is needed on this computer.
#[tokio::test(flavor = "multi_thread")]
async fn database_in_a_container_through_ssh() {
    let pg = Cluster::start();
    let sshd = Sshd::start();
    pg.psql("postgres", &["-c", "CREATE DATABASE src", "-c", "CREATE DATABASE copy"]);
    let sql =
        "CREATE TABLE t (id int PRIMARY KEY, v text); INSERT INTO t SELECT i, 'v' || i FROM generate_series(1, 5000) i";
    pg.psql("src", &["-c", sql]);
    let print = probe("127.0.0.1", sshd.port).await.unwrap();
    let server = sshd.server(Some(print), vec![]);
    let ssh = Arc::new(Ssh::connect(&server, &MemorySecrets::default()).await.unwrap());
    let mut db = pg.db("src");
    (db.server_id, db.container, db.host) = (Some("s".into()), Some("db".into()), String::new());
    let target = Target::new(&db, PASSWORD.into(), Some(ssh.clone())).await.unwrap();
    let repo = tempfile::tempdir().unwrap();
    let store = Store::open(repo.path()).unwrap();
    let r = backup(&target, &store, &Options { pg_dump: String::new() }, &quiet()).await.unwrap();
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);
    let calls = std::fs::read_to_string(sshd.dir.path().join("calls")).unwrap();
    assert_eq!(calls.matches("--section=").count(), 2, "{calls}");
    assert!(!calls.contains("c$(r)et"), "the password must not appear in the command line");
    let (_, m) = store.latest::<PgManifest>().unwrap().unwrap();
    db.dbname = "copy".into();
    let into = Target::new(&db, PASSWORD.into(), Some(ssh)).await.unwrap();
    restore(&into, &store, &m, &quiet()).await.unwrap();
    assert_eq!(pg.psql("copy", &["-c", "SELECT count(*), max(id) FROM t"]), "5000|5000");
}
