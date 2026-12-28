//! The database browser against a real, temporary PostgreSQL. See `postgres.rs` for what it needs.
mod common;
use common::*;
use serversave_core::{
    data::{Data, Edit, Filter, Grid, Mark, Op, View, MOST, PAGE},
    engine::{Engine, Job, Phase},
    error::Code,
    secrets::MemorySecrets,
};
use std::{sync::Arc, time::Duration};
use tokio::time::{sleep, timeout};

const SCHEMA: &str = r#"
CREATE TYPE mood AS ENUM ('ok', 'so "so"');
CREATE TABLE people (id int GENERATED ALWAYS AS IDENTITY PRIMARY KEY, name text NOT NULL, m mood DEFAULT 'ok', extra jsonb,
  born date, loud text GENERATED ALWAYS AS (upper(name)) STORED);
CREATE TABLE pets (id serial PRIMARY KEY, owner int REFERENCES people(id) ON DELETE CASCADE, name text);
CREATE TABLE "Odd ""Name""" ("or'der" int, "t" text);
CREATE TABLE logs (at date NOT NULL, msg text) PARTITION BY RANGE (at);
CREATE TABLE logs_a PARTITION OF logs FOR VALUES FROM ('2025-01-01') TO ('2026-01-01');
CREATE TABLE logs_b PARTITION OF logs FOR VALUES FROM ('2026-01-01') TO ('2027-01-01');
CREATE VIEW named AS SELECT p.name, t.name AS pet FROM people p JOIN pets t ON t.owner=p.id;
INSERT INTO people (name, born) SELECT 'p' || i, '2000-01-01'::date + i FROM generate_series(1, 250) i;
INSERT INTO pets (owner, name) VALUES (1, 'a'), (1, 'b'), (2, 'c');
INSERT INTO "Odd ""Name""" VALUES (1, 'x'), (1, 'x');
INSERT INTO logs VALUES ('2025-05-05', 'old'), ('2026-05-05', 'new');
COMMENT ON COLUMN people.born IS 'Day of birth';
"#;

struct World {
    pg: Cluster,
    _dir: tempfile::TempDir,
    engine: Arc<Engine>,
    data: Arc<Data>,
}
impl World {
    fn new() -> Self {
        let pg = Cluster::start();
        pg.psql("postgres", &["-c", "CREATE DATABASE src"]);
        let script = pg.dir.path().join("schema.sql");
        std::fs::write(&script, SCHEMA).unwrap();
        pg.psql("src", &["-f", script.to_str().unwrap()]);
        let dir = tempfile::tempdir().unwrap();
        let (cfg, copies) = (dir.path().join("cfg"), dir.path().join("copies"));
        let engine = Engine::open(cfg, copies, Arc::new(MemorySecrets::default()), Arc::new(|_| {})).unwrap();
        let mut settings = engine.config().settings;
        settings.pg_dump_path = bin("pg_dump.exe").display().to_string();
        engine.save_settings(settings).unwrap();
        engine.save_database(pg.db("src"), Some(PASSWORD.into())).unwrap();
        let data = Arc::new(Data::new(engine.clone()));
        Self { pg, _dir: dir, engine, data }
    }
    async fn rows(&self, name: &str, view: View) -> Grid {
        self.data.rows("x", "public", name, &view).await.unwrap()
    }
    async fn change(&self, name: &str, edits: &[Edit]) -> serversave_core::error::Result<bool> {
        self.data.change("x", "public", name, edits).await
    }
    /// The names of the people in the newest restore point, once it has `name`.
    async fn copied(&self, name: &str) -> Vec<String> {
        let wait = async {
            loop {
                if self.engine.statuses()["db:x"].phase == Phase::Ok {
                    let last = self.engine.snapshots(Job::Database("x".into())).await.unwrap().remove(0).id;
                    let mut all = vec![];
                    loop {
                        let g = self.data.saved("x", last.clone(), "public.people".into(), all.len()).await.unwrap();
                        all.extend(g.rows.into_iter().map(|r| r[1].clone().unwrap()));
                        if !g.more {
                            break;
                        }
                    }
                    if all.iter().any(|n| n == name) {
                        return all;
                    }
                }
                sleep(Duration::from_millis(100)).await;
            }
        };
        timeout(Duration::from_secs(30), wait).await.expect("the change did not reach the copy")
    }
}
fn set(column: &str, value: Option<&str>) -> (String, Option<String>) {
    (column.into(), value.map(String::from))
}
fn only(column: &str, op: Op, value: &str) -> View {
    View { filters: vec![Filter { column: column.into(), op, value: value.into() }], ..Default::default() }
}

#[tokio::test(flavor = "multi_thread")]
async fn looks_and_changes_with_the_copy_behind() {
    let w = World::new();
    let all = w.data.objects("x").await.unwrap();
    let kind = |n: &str| all.iter().find(|o| o.name == n).map(|o| (o.kind.as_str(), o.part)).unwrap();
    assert_eq!((kind("people"), kind("named"), kind("logs_a")), (("table", false), ("view", false), ("table", true)));

    let d = w.data.describe("x", "public", "people").await.unwrap();
    let c = &d.columns;
    assert!(c[0].key && c[0].automatic && c[5].automatic && !c[1].nullable && c[3].nullable);
    assert_eq!((c[2].options.len(), c[2].default.as_deref()), (2, Some("'ok'::mood")));
    assert_eq!(c[4].comment.as_deref(), Some("Day of birth"));
    assert_eq!(d.used_by, [("pets".to_string(), "cascade".to_string())]);
    assert!(d.insert && d.update && d.delete && d.indexes.len() == 1);
    let v = w.data.describe("x", "public", "named").await.unwrap();
    assert!(!v.update && v.definition.unwrap().contains("JOIN"));

    // Pages, order and filters.
    let g = w.rows("people", View::default()).await;
    assert_eq!((g.rows.len(), g.more, g.marks.len()), (PAGE, true, PAGE));
    let last = w.rows("people", View { skip: 200, ..Default::default() }).await;
    assert_eq!((last.rows.len(), last.more, last.rows[49][1].as_deref()), (50, false, Some("p250")));
    let sorted = w.rows("people", View { sort: Some(("born".into(), true)), ..Default::default() }).await;
    assert_eq!(sorted.rows[0][1].as_deref(), Some("p250"));
    for (view, n) in [
        (only("name", Op::Contains, "P25"), 2),
        (only("name", Op::Equal, "p7"), 1),
        (only("name", Op::Equal, "' OR true --"), 0),
        (only("born", Op::Less, "2000-01-04"), 2),
        (only("extra", Op::Filled, ""), 0),
        (only("id", Op::Different, "3"), PAGE),
    ] {
        assert_eq!(w.rows("people", view.clone()).await.rows.len(), n, "{view:?}");
    }
    assert_eq!(w.data.count("x", "public", "people", &View::default()).await.unwrap(), Some(250));
    assert!(w.rows("named", View::default()).await.marks.is_empty());

    // Create, change and delete, all in one go, with values that try to leave their place.
    let nasty = "it's \\ \"x\"\n\tñ'; DROP TABLE pets; --";
    let long = "ñ".repeat(3000);
    let done = w
        .change(
            "people",
            &[
                Edit::Insert {
                    values: vec![set("name", Some(nasty)), set("m", None), set("extra", Some("{\"a\": 1}"))],
                },
                Edit::Update { mark: g.marks[2].clone(), values: vec![set("name", Some(&long))] },
                Edit::Delete { mark: g.marks[0].clone() },
            ],
        )
        .await;
    assert!(done.unwrap(), "a copy must follow");
    let new = w.rows("people", only("extra", Op::Filled, "")).await;
    assert_eq!(new.rows[0][1..3], [Some(nasty.to_string()), None]);
    assert_eq!(w.pg.psql("src", &["-c", "SELECT count(*) FROM pets"]), "1", "deleted with their owner");
    let cut = w.rows("people", only("id", Op::Equal, "3")).await;
    assert_eq!((cut.cut.clone(), cut.rows[0][1].as_ref().unwrap().chars().count()), (vec![(0, 1), (0, 5)], 500));
    assert_eq!(w.data.cell("x", "public", "people", &cut.marks[0], "name").await.unwrap(), Some(long.clone()));

    // The copy has it all, and not what was deleted.
    let names = w.copied(nasty).await;
    assert!(names.len() == 250 && !names.contains(&"p1".into()) && names.iter().any(|n| n.starts_with("ñññ")));

    // A row that changed since it was read is not touched, nor the others of the same change.
    w.pg.psql("src", &["-c", "UPDATE people SET name='moved' WHERE id=5"]);
    let edits = [
        Edit::Update { mark: g.marks[5].clone(), values: vec![set("name", Some("lost"))] },
        Edit::Update { mark: g.marks[4].clone(), values: vec![set("name", Some("lost"))] },
    ];
    assert_eq!(w.change("people", &edits).await.unwrap_err().code, Code::Changed);
    let bad = [Edit::Update { mark: g.marks[5].clone(), values: vec![set("born", Some("yesterday-ish"))] }];
    assert_eq!(w.change("people", &bad).await.unwrap_err().code, Code::Database);
    assert_eq!(
        w.pg.psql("src", &["-c", "SELECT string_agg(name, ',' ORDER BY id) FROM people WHERE id IN (5,6)"]),
        "moved,p6"
    );

    // Without a key, equal rows are still told apart. And each piece of a table knows its own.
    let odd = w.rows("Odd \"Name\"", View::default()).await;
    w.change("Odd \"Name\"", &[Edit::Update { mark: odd.marks[1].clone(), values: vec![set("or'der", Some("2"))] }])
        .await
        .unwrap();
    assert_eq!(
        w.pg.psql("src", &["-c", r#"SELECT string_agg("or'der"::text, ',' ORDER BY 1) FROM "Odd ""Name""""#]),
        "1,2"
    );
    let logs = w.rows("logs", only("msg", Op::Equal, "new")).await;
    assert_eq!(logs.marks[0].place, "(0,1)", "both pieces have a row in that place");
    w.change("logs", &[Edit::Delete { mark: logs.marks[0].clone() }]).await.unwrap();
    assert_eq!(w.pg.psql("src", &["-c", "SELECT string_agg(msg, ',') FROM logs"]), "old");
    let forged = Mark { place: "(0,1)'::tid OR true --".into(), ..logs.marks[0].clone() };
    assert_eq!(w.change("logs", &[Edit::Delete { mark: forged }]).await.unwrap_err().code, Code::Invalid);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_console_only_writes_when_told() {
    let w = World::new();
    let run = async |sql: &str, write: bool| w.data.query("x", sql, write).await;
    let count = || w.pg.psql("src", &["-c", "SELECT count(*) FROM pets"]);

    let a = run("SELECT 1 AS uno, NULL AS nada; SELECT name FROM people WHERE false; SHOW server_version", false)
        .await
        .unwrap();
    assert_eq!(a.results.len(), 3);
    let g = a.results[0].grid.as_ref().unwrap();
    assert_eq!((g.columns.join(","), g.rows[0].clone()), ("uno,nada".into(), vec![Some("1".into()), None]));
    assert_eq!(a.results[1].grid.as_ref().unwrap().columns, ["name"]);
    assert!(!a.copied && !a.undone);

    for sql in ["DELETE FROM pets", "BEGIN; DELETE FROM pets; COMMIT", "CREATE TABLE no (a int)"] {
        let e = run(sql, false).await.unwrap_err();
        assert!(e.code == Code::Database && e.detail.contains("25006"), "{e:?}");
    }
    // Nothing that is written there can turn the changes on.
    for sql in [
        "SET TRANSACTION READ WRITE; DELETE FROM pets",
        "BEGIN READ WRITE; DELETE FROM pets; COMMIT",
        "SET default_transaction_read_only=off; COMMIT; DELETE FROM pets",
        "SELECT set_config('transaction_read_only', 'off', false); DELETE FROM pets",
        "SELECT set_config('default_transaction_read_only', 'off', false); /* ; */ END; DELETE FROM pets",
        "DO $$ BEGIN PERFORM set_config('transaction_read_only', 'off', false); DELETE FROM pets; END $$",
    ] {
        let e = run(sql, false).await.unwrap_err();
        let known = e.detail.contains("25006") || e.detail.contains("25001");
        assert!(e.code == Code::Database && known, "{sql}: {e:?}");
    }
    assert!(run("SELECT CASE WHEN true THEN 1 END;", false).await.is_ok());
    assert_eq!(count(), "3");

    // A result without end stops by itself, and so does what the user cancels.
    let a = run("SELECT generate_series(1, 2000000000)", false).await.unwrap();
    let g = a.results[0].grid.as_ref().unwrap();
    assert!(g.more && g.rows.len() == MOST && a.seconds < 20.0);
    let data = w.data.clone();
    let slow = tokio::spawn(async move { data.query("x", "SELECT pg_sleep(60)", false).await });
    sleep(Duration::from_millis(700)).await;
    w.data.cancel("x").await.unwrap();
    let e = timeout(Duration::from_secs(10), slow).await.unwrap().unwrap().unwrap_err();
    assert!(e.detail.contains("57014"), "{e:?}");

    let a = run("SHOW temp_file_limit", false).await.unwrap();
    assert_eq!(a.results[0].grid.as_ref().unwrap().rows[0][0].as_deref(), Some("1GB"), "a query cannot fill the disk");

    // Told to write, it does, and the copy follows. What it leaves behind does not reach the next one.
    let a = run("UPDATE people SET name='from the console' WHERE id=9; SET search_path=''", true).await.unwrap();
    assert_eq!((a.results[0].affected, a.copied, a.undone), (1, true, false));
    assert!(run("SELECT 1 FROM people", false).await.is_ok());
    assert!(w.copied("from the console").await.len() == 250);

    // A transaction left open is undone and it says so, also when it failed inside.
    let a = run("BEGIN; DELETE FROM pets", true).await.unwrap();
    assert!(a.undone && count() == "3");
    assert!(run("BEGIN; DELETE FROM nothing", true).await.is_err());
    run("DELETE FROM pets WHERE id=1", true).await.unwrap();
    assert_eq!(count(), "2");

    // With the copies off the change is made, and it tells that no copy follows.
    let mut off = w.pg.db("src");
    off.enabled = false;
    w.engine.save_database(off, None).unwrap();
    assert!(!run("DELETE FROM pets", true).await.unwrap().copied && count() == "0");
}
