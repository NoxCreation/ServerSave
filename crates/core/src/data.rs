//! Looks inside a database: tables, structure, rows and SQL. Works on the database of the server, so a change is
//! made there and a copy of it starts at once. The rows of a restore point can be read too, without a connection.
use crate::{
    config::Database,
    engine::{Engine, Job},
    error::{AppError, Code, Result},
    pg::{self, PgManifest},
    store::Store,
};
use futures_util::TryStreamExt;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    io::{BufRead, BufReader},
    sync::{Arc, LazyLock, Mutex},
    time::{Duration, Instant},
};
use tokio::time::{sleep, timeout};
use tokio_postgres::{error::SqlState, Client, SimpleQueryMessage as Msg};

/// Rows of a page, and letters of a cell. What is longer is read on its own.
pub const PAGE: usize = 100;
const CELL: usize = 500;
/// Rows of each result in the console, and letters of its cells.
pub const MOST: usize = 1000;
const LONG: usize = 20_000;
const IDLE: Duration = Duration::from_secs(300);
const WAIT: Duration = Duration::from_secs(45);

/// Unlike in the copies, names are looked up as the user expects, and nothing waits forever.
const SESSION: &str = "RESET ALL; SET client_encoding='UTF8'; SET DateStyle='ISO'; SET bytea_output='hex'; \
SET statement_timeout='40s'; SET lock_timeout='10s'; SET idle_in_transaction_session_timeout='60s';";

#[derive(Debug, Clone, Serialize)]
pub struct Object {
    pub schema: String,
    pub name: String,
    /// "table", "view", "materialized" or "foreign".
    pub kind: String,
    /// A piece of a partitioned table.
    pub part: bool,
    /// Estimated by the server. Unknown until it analyzes the table.
    pub rows: Option<i64>,
    pub size: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct Column {
    pub name: String,
    pub kind: String,
    pub nullable: bool,
    pub default: Option<String>,
    /// The server fills it and does not take a value: "always" identities and computed columns.
    pub automatic: bool,
    pub key: bool,
    pub options: Vec<String>,
    pub comment: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Details {
    pub columns: Vec<Column>,
    pub indexes: Vec<String>,
    /// Name and definition.
    pub constraints: Vec<(String, String)>,
    pub triggers: Vec<String>,
    /// The query of a view.
    pub definition: Option<String>,
    /// Tables that point to this one, and what happens to their rows when one is deleted here:
    /// "cascade", "clear" or "refuse".
    pub used_by: Vec<(String, String)>,
    pub insert: bool,
    pub update: bool,
    pub delete: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Filter {
    pub column: String,
    pub op: Op,
    #[serde(default)]
    pub value: String,
}
#[derive(Debug, Clone, Copy, PartialEq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Op {
    Contains,
    Equal,
    Different,
    Less,
    More,
    Empty,
    Filled,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct View {
    pub filters: Vec<Filter>,
    /// Column, and whether it goes from high to low.
    pub sort: Option<(String, bool)>,
    pub skip: usize,
}

/// Where a row was read and its content then. It is only changed if it is still the same.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Mark {
    pub table: i64,
    pub place: String,
    pub seal: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Grid {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<Option<String>>>,
    /// One for each row. Empty when they cannot be changed.
    pub marks: Vec<Mark>,
    /// Cells, by row and column, of which only the beginning is here.
    pub cut: Vec<(usize, usize)>,
    pub more: bool,
}

type Named = (String, Option<String>);
pub type Values = Vec<Named>;

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Edit {
    /// Columns that are not named take their default value.
    Insert {
        values: Values,
    },
    Update {
        mark: Mark,
        values: Values,
    },
    Delete {
        mark: Mark,
    },
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Answer {
    pub results: Vec<Outcome>,
    /// The query left a transaction open, so what it did was undone.
    pub undone: bool,
    pub seconds: f64,
    /// Whether a copy starts because of it.
    pub copied: bool,
}
#[derive(Debug, Clone, Default, Serialize)]
pub struct Outcome {
    pub grid: Option<Grid>,
    pub affected: u64,
}

async fn prepare(c: &Client) -> Result<()> {
    c.batch_execute(SESSION).await?;
    // A careless query could fill the disk of the server. Only an administrator of the database can set it.
    let _ = c.batch_execute("SET temp_file_limit='1GB'").await;
    Ok(())
}

fn ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}
/// Valid whatever the server does with backslashes.
fn literal(value: &str) -> String {
    format!("E'{}'", value.replace('\\', "\\\\").replace('\'', "''"))
}
fn value(v: &Option<String>) -> String {
    v.as_deref().map_or("NULL".into(), literal)
}
fn full(schema: &str, name: &str) -> String {
    format!("{}.{}", ident(schema), ident(name))
}

/// Only its first letters, and whether there were more.
fn shorten(text: &str, most: usize) -> (String, bool) {
    match text.char_indices().nth(most) {
        Some((i, _)) => (text[..i].into(), true),
        None => (text.into(), false),
    }
}

fn stopped_by_time(e: &tokio_postgres::Error) -> bool {
    e.code().is_some_and(|c| c.code() == "57014")
}

impl View {
    fn conditions(&self) -> String {
        let one = |f: &Filter| {
            let (c, v) = (format!("_ss_row.{}", ident(&f.column)), literal(&f.value));
            match f.op {
                Op::Contains => format!("pg_catalog.strpos(pg_catalog.lower({c}::text), pg_catalog.lower({v})) > 0"),
                Op::Equal => format!("{c} = {v}"),
                Op::Different => format!("{c} IS DISTINCT FROM {v}"),
                Op::Less => format!("{c} < {v}"),
                Op::More => format!("{c} > {v}"),
                Op::Empty => format!("{c} IS NULL"),
                Op::Filled => format!("{c} IS NOT NULL"),
            }
        };
        match self.filters.iter().map(one).collect::<Vec<_>>().join(" AND ") {
            all if all.is_empty() => all,
            all => format!(" WHERE {all}"),
        }
    }
}

// ---------------------------------------------------------------- reading

async fn objects(c: &Client) -> Result<Vec<Object>> {
    let sql = format!(
        "SELECT n.nspname::text, c.relname::text, CASE c.relkind WHEN 'v' THEN 'view' WHEN 'm' THEN 'materialized' \
         WHEN 'f' THEN 'foreign' ELSE 'table' END, c.relispartition, \
         CASE WHEN c.reltuples >= 0 AND c.relpages > 0 THEN c.reltuples::bigint END, \
         CASE WHEN c.relkind IN ('r','m') THEN pg_catalog.pg_total_relation_size(c.oid) ELSE 0 END::bigint \
         FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace \
         WHERE c.relkind IN ('r','p','v','m','f') AND c.relpersistence<>'t' AND {} \
         AND pg_catalog.has_schema_privilege(n.oid,'USAGE') ORDER BY 1, 2",
        pg::USER_SCHEMA
    );
    let object = |r: &tokio_postgres::Row| Object {
        schema: r.get(0),
        name: r.get(1),
        kind: r.get(2),
        part: r.get(3),
        rows: r.get(4),
        size: r.get::<_, Option<i64>>(5).unwrap_or(0),
    };
    Ok(c.query(&sql, &[]).await?.iter().map(object).collect())
}

/// Its number and its kind, as PostgreSQL writes it.
async fn find(c: &Client, schema: &str, name: &str) -> Result<(i64, String)> {
    let sql = "SELECT c.oid::bigint, c.relkind::text FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n \
               ON n.oid=c.relnamespace WHERE n.nspname::text=$1 AND c.relname::text=$2 AND c.relkind IN ('r','p','v','m','f')";
    let r = c.query_opt(sql, &[&schema, &name]).await?;
    r.map(|r| (r.get(0), r.get(1)))
        .ok_or_else(|| AppError::new(Code::NotFound, format!("{schema}.{name} is no longer in the database")))
}

async fn key(c: &Client, oid: i64) -> Result<Vec<String>> {
    let sql =
        "SELECT a.attname::text FROM pg_catalog.pg_index i JOIN pg_catalog.pg_attribute a ON a.attrelid=i.indrelid \
               AND a.attnum=ANY(i.indkey) WHERE i.indrelid::bigint=$1 AND i.indisprimary ORDER BY a.attnum";
    Ok(c.query(sql, &[&oid]).await?.iter().map(|r| r.get(0)).collect())
}

async fn describe(c: &Client, schema: &str, name: &str) -> Result<Details> {
    let (oid, kind) = find(c, schema, name).await?;
    let version = pg::server_version(c).await?;
    let identity = if version >= 100_000 { "a.attidentity='a'" } else { "false" };
    let generated = if version >= 120_000 { "a.attgenerated<>''" } else { "false" };
    let keys = key(c, oid).await?;
    let sql = format!(
        "SELECT a.attname::text, pg_catalog.format_type(a.atttypid, a.atttypmod), NOT a.attnotnull, \
         pg_catalog.pg_get_expr(d.adbin, d.adrelid), ({identity} OR {generated}), \
         ARRAY(SELECT e.enumlabel::text FROM pg_catalog.pg_enum e WHERE e.enumtypid=a.atttypid ORDER BY e.enumsortorder)::text[], \
         pg_catalog.col_description(a.attrelid, a.attnum) FROM pg_catalog.pg_attribute a \
         LEFT JOIN pg_catalog.pg_attrdef d ON d.adrelid=a.attrelid AND d.adnum=a.attnum \
         WHERE a.attrelid::bigint=$1 AND a.attnum>0 AND NOT a.attisdropped ORDER BY a.attnum"
    );
    let column = |r: &tokio_postgres::Row| {
        let name: String = r.get(0);
        Column {
            key: keys.contains(&name),
            name,
            kind: r.get(1),
            nullable: r.get(2),
            default: r.get(3),
            automatic: r.get(4),
            options: r.get(5),
            comment: r.get(6),
        }
    };
    let columns = c.query(&sql, &[&oid]).await?.iter().map(column).collect();
    let pairs = async |sql: &str| -> Result<Vec<(String, String)>> {
        Ok(c.query(sql, &[&oid]).await?.iter().map(|r| (r.get(0), r.get(1))).collect())
    };
    let indexes = pairs(
        "SELECT '', pg_catalog.pg_get_indexdef(indexrelid) FROM pg_catalog.pg_index WHERE indrelid::bigint=$1 \
         ORDER BY NOT indisprimary, 2",
    )
    .await?;
    let constraints = pairs(
        "SELECT conname::text, pg_catalog.pg_get_constraintdef(oid) FROM pg_catalog.pg_constraint \
         WHERE conrelid::bigint=$1 AND contype<>'n' ORDER BY contype<>'p', 1",
    )
    .await?;
    let triggers = pairs(
        "SELECT '', pg_catalog.pg_get_triggerdef(oid) FROM pg_catalog.pg_trigger \
         WHERE tgrelid::bigint=$1 AND NOT tgisinternal ORDER BY 2",
    )
    .await?;
    let used_by = pairs(
        "SELECT DISTINCT conrelid::regclass::text, CASE confdeltype WHEN 'c' THEN 'cascade' WHEN 'n' THEN 'clear' \
         WHEN 'd' THEN 'clear' ELSE 'refuse' END FROM pg_catalog.pg_constraint \
         WHERE confrelid::bigint=$1 AND contype='f' ORDER BY 1",
    )
    .await?;
    let r = c
        .query_one(
            "SELECT NOT pg_catalog.pg_is_in_recovery(), pg_catalog.has_table_privilege(c.oid,'INSERT'), \
             pg_catalog.has_table_privilege(c.oid,'UPDATE'), pg_catalog.has_table_privilege(c.oid,'DELETE'), \
             CASE WHEN c.relkind IN ('v','m') THEN pg_catalog.pg_get_viewdef(c.oid, true) END \
             FROM pg_catalog.pg_class c WHERE c.oid::bigint=$1",
            &[&oid],
        )
        .await?;
    let may = |i: usize| matches!(kind.as_str(), "r" | "p") && r.get(0) && r.get(i);
    let second = |l: Vec<(String, String)>| l.into_iter().map(|x| x.1).collect();
    Ok(Details {
        columns,
        indexes: second(indexes),
        constraints,
        triggers: second(triggers),
        definition: r.get(4),
        used_by,
        insert: may(1),
        update: may(2),
        delete: may(3),
    })
}

async fn rows(c: &Client, schema: &str, name: &str, view: &View) -> Result<Grid> {
    let (oid, kind) = find(c, schema, name).await?;
    let sql = "SELECT attname::text FROM pg_catalog.pg_attribute WHERE attrelid::bigint=$1 AND attnum>0 \
               AND NOT attisdropped ORDER BY attnum";
    let columns: Vec<String> = c.query(sql, &[&oid]).await?.iter().map(|r| r.get(0)).collect();
    let real = matches!(kind.as_str(), "r" | "p");
    let mark = if real {
        "_ss_row.tableoid::bigint::text, _ss_row.ctid::text, pg_catalog.md5(_ss_row::text)"
    } else {
        "NULL, NULL, NULL"
    };
    let cells: String =
        columns.iter().map(|x| format!(", pg_catalog.left(_ss_row.{}::text, {})", ident(x), CELL + 1)).collect();
    // Without a fixed order, a page could repeat rows of the one before.
    let mut order: Vec<String> = vec![];
    if let Some((by, down)) = &view.sort {
        order.push(format!("_ss_row.{}{}", ident(by), if *down { " DESC NULLS LAST" } else { "" }));
    }
    let key = key(c, oid).await?;
    order.extend(key.iter().map(|k| format!("_ss_row.{}", ident(k))));
    if key.is_empty() && real && view.sort.is_some() {
        order.push("_ss_row.ctid".into());
    }
    let order = if order.is_empty() { String::new() } else { format!(" ORDER BY {}", order.join(", ")) };
    let sql = format!(
        "SELECT {mark}{cells} FROM {} _ss_row{}{order} LIMIT {} OFFSET {}",
        full(schema, name),
        view.conditions(),
        PAGE + 1,
        view.skip
    );
    let mut g = Grid { columns, ..Default::default() };
    for m in c.simple_query(&sql).await? {
        let Msg::Row(r) = m else { continue };
        if g.rows.len() == PAGE {
            g.more = true;
            break;
        }
        if let (Some(t), Some(place), Some(seal)) = (r.get(0), r.get(1), r.get(2)) {
            g.marks.push(Mark { table: t.parse().unwrap_or(0), place: place.into(), seal: seal.into() });
        }
        g.push((3..r.len()).map(|i| r.get(i)), CELL);
    }
    Ok(g)
}

impl Grid {
    fn push<'a>(&mut self, cells: impl Iterator<Item = Option<&'a str>>, most: usize) {
        let n = self.rows.len();
        let mut row = vec![];
        for (i, v) in cells.enumerate() {
            let v = v.map(|v| shorten(v, most));
            if v.as_ref().is_some_and(|v| v.1) {
                self.cut.push((n, i));
            }
            row.push(v.map(|v| v.0));
        }
        self.rows.push(row);
    }
}

// ---------------------------------------------------------------- changing

fn same_row(m: &Mark) -> Result<String> {
    // The server gave all this, but it went through the screen.
    let place = m.place.bytes().all(|b| b.is_ascii_digit() || matches!(b, b'(' | b',' | b')'));
    if !place || !m.seal.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(AppError::new(Code::Invalid, "That row does not exist"));
    }
    Ok(format!(
        " WHERE _ss_row.tableoid={}::bigint::oid AND _ss_row.ctid='{}'::tid AND pg_catalog.md5(_ss_row::text)='{}'",
        m.table, m.place, m.seal
    ))
}

fn statement(table: &str, e: &Edit) -> Result<String> {
    let join = |values: &Values, f: &dyn Fn(&Named) -> String| values.iter().map(f).collect::<Vec<_>>().join(", ");
    Ok(match e {
        Edit::Insert { values } if values.is_empty() => format!("INSERT INTO {table} DEFAULT VALUES"),
        Edit::Insert { values } => format!(
            "INSERT INTO {table} ({}) VALUES ({})",
            join(values, &|v| ident(&v.0)),
            join(values, &|v| value(&v.1))
        ),
        Edit::Update { values, .. } if values.is_empty() => {
            return Err(AppError::new(Code::Invalid, "There is nothing to change"))
        }
        Edit::Update { mark, values } => format!(
            "UPDATE {table} AS _ss_row SET {}{}",
            join(values, &|v| format!("{}={}", ident(&v.0), value(&v.1))),
            same_row(mark)?
        ),
        Edit::Delete { mark } => format!("DELETE FROM {table} AS _ss_row{}", same_row(mark)?),
    })
}

/// All or nothing.
async fn change(c: &Client, schema: &str, name: &str, edits: &[Edit]) -> Result<()> {
    let table = full(schema, name);
    let all = edits.iter().map(|e| statement(&table, e)).collect::<Result<Vec<_>>>()?;
    c.batch_execute("BEGIN").await?;
    for sql in &all {
        let done =
            c.simple_query(sql).await.map_err(AppError::from).map(|m| {
                m.iter().find_map(|m| if let Msg::CommandComplete(n) = m { Some(*n) } else { None }).unwrap_or(0)
            });
        if !matches!(done, Ok(1)) {
            let _ = c.batch_execute("ROLLBACK").await;
            return Err(done.err().unwrap_or_else(|| {
                AppError::new(
                    Code::Changed,
                    "Someone changed that row after it was shown, or a trigger of the table refused the change. Nothing was changed",
                )
            }));
        }
    }
    c.batch_execute("COMMIT").await.map_err(|e| match AppError::from(e) {
        e if e.is_network() => {
            AppError::new(Code::Network, "The connection was lost while saving. Refresh to see whether it was done")
        }
        e => e,
    })
}

// ---------------------------------------------------------------- restore points

/// A line as `COPY` writes it.
fn fields(line: &str) -> Vec<Option<String>> {
    let read = |f: &str| {
        let mut out = String::with_capacity(f.len());
        let mut chars = f.chars();
        while let Some(c) = chars.next() {
            out.push(match c {
                '\\' => match chars.next() {
                    Some('b') => '\u{8}',
                    Some('f') => '\u{c}',
                    Some('n') => '\n',
                    Some('r') => '\r',
                    Some('t') => '\t',
                    Some('v') => '\u{b}',
                    Some(x) => x,
                    None => '\\',
                },
                c => c,
            });
        }
        out
    };
    line.split('\t').map(|f| (f != "\\N").then(|| read(f))).collect()
}

fn unquoted(name: &str) -> String {
    match name.strip_prefix('"').and_then(|n| n.strip_suffix('"')) {
        Some(n) => n.replace("\"\"", "\""),
        None => name.into(),
    }
}

/// A page of a table of a restore point. `table` is its name as the copy keeps it.
pub fn saved_rows(store: &Store, m: &PgManifest, table: &str, skip: usize) -> Result<Grid> {
    let t = m.tables.iter().find(|t| t.ident == table);
    let t = t.ok_or_else(|| AppError::new(Code::NotFound, "That table is not in this copy"))?;
    let mut g = Grid { columns: t.columns.iter().map(|c| unquoted(c)).collect(), ..Default::default() };
    let mut before = skip;
    for c in &t.chunks {
        if before >= c.rows as usize {
            before -= c.rows as usize;
            continue;
        }
        // Not `lines`, which would also take away an "\r" that belongs to the value.
        for line in BufReader::new(store.reader(&c.blob)?).split(b'\n').skip(std::mem::take(&mut before)) {
            let line = line?;
            if g.rows.len() == PAGE {
                g.more = true;
                return Ok(g);
            }
            // A table without columns has empty lines.
            let cells = if g.columns.is_empty() { vec![] } else { fields(&String::from_utf8_lossy(&line)) };
            g.push(cells.iter().map(Option::as_deref), CELL);
        }
    }
    Ok(g)
}

// ---------------------------------------------------------------- connections

struct Link {
    client: Client,
    db: Database,
    pid: i32,
    used: Instant,
}
type Slot = Arc<tokio::sync::Mutex<Option<Link>>>;

pub struct Data {
    engine: Arc<Engine>,
    slots: Mutex<HashMap<String, Slot>>,
    /// What the console of each database is running.
    running: Mutex<HashMap<String, i32>>,
}

impl Data {
    pub fn new(engine: Arc<Engine>) -> Self {
        Self { engine, slots: Default::default(), running: Default::default() }
    }

    fn database(&self, id: &str) -> Result<Database> {
        Ok(self.engine.config().database(id)?.clone())
    }

    async fn connect(&self, db: &Database) -> Result<Link> {
        let client = self.engine.target(db, None).await?.connect().await?;
        prepare(&client).await?;
        let pid = client.query_one("SELECT pg_catalog.pg_backend_pid()", &[]).await?.get(0);
        Ok(Link { client, db: db.clone(), pid, used: Instant::now() })
    }

    /// Runs `work` in the connection of this database, which stays open for the next time.
    async fn with<T>(&self, id: &str, most: Duration, work: impl AsyncFnOnce(&Link) -> Result<T>) -> Result<T> {
        let db = self.database(id)?;
        let slot = self.slots.lock().unwrap().entry(id.into()).or_default().clone();
        let mut held = slot.clone().lock_owned().await;
        let good = match &*held {
            Some(l) if l.client.is_closed() || l.db != db => false,
            Some(l) if l.used.elapsed() < Duration::from_secs(10) => true,
            // The network can have changed since the last time.
            Some(l) => matches!(timeout(Duration::from_secs(5), l.client.batch_execute("")).await, Ok(Ok(()))),
            None => false,
        };
        if !good {
            *held = None;
            *held = Some(self.connect(&db).await?);
        }
        let link = held.as_ref().expect("just connected");
        let result = timeout(most, work(link))
            .await
            .unwrap_or_else(|_| Err(AppError::new(Code::Network, "PostgreSQL: the database takes too long to answer")));
        // After other failures nobody knows in what state it was left.
        let known = |e: &AppError| matches!(e.code, Code::Database | Code::Invalid | Code::NotFound | Code::Changed);
        if result.as_ref().is_err_and(|e| !known(e)) {
            *held = None;
        } else if let Some(l) = held.as_mut() {
            l.used = Instant::now();
        }
        drop(held);
        tokio::spawn(async move {
            sleep(IDLE).await;
            let mut held = slot.lock().await;
            if held.as_ref().is_some_and(|l| l.used.elapsed() >= IDLE) {
                *held = None;
            }
        });
        result
    }

    pub async fn objects(&self, id: &str) -> Result<Vec<Object>> {
        self.with(id, WAIT, async |l| objects(&l.client).await).await
    }

    pub async fn describe(&self, id: &str, schema: &str, name: &str) -> Result<Details> {
        self.with(id, WAIT, async |l| describe(&l.client, schema, name).await).await
    }

    pub async fn rows(&self, id: &str, schema: &str, name: &str, view: &View) -> Result<Grid> {
        self.with(id, WAIT, async |l| rows(&l.client, schema, name, view).await).await
    }

    /// How many rows there are, if that is known in a moment.
    pub async fn count(&self, id: &str, schema: &str, name: &str, view: &View) -> Result<Option<i64>> {
        let sql = format!("SELECT count(*) FROM {} _ss_row{}", full(schema, name), view.conditions());
        self.with(id, WAIT, async |l| {
            l.client.batch_execute("SET statement_timeout='3s'").await?;
            let r = l.client.simple_query(&sql).await;
            l.client.batch_execute("SET statement_timeout='40s'").await?;
            match r {
                Ok(all) => Ok(all.iter().find_map(|m| if let Msg::Row(r) = m { r.get(0)?.parse().ok() } else { None })),
                Err(e) if stopped_by_time(&e) => Ok(None),
                Err(e) => Err(e.into()),
            }
        })
        .await
    }

    /// The whole value of a cell that was cut.
    pub async fn cell(&self, id: &str, schema: &str, name: &str, mark: &Mark, column: &str) -> Result<Option<String>> {
        let sql =
            format!("SELECT _ss_row.{}::text FROM {} _ss_row{}", ident(column), full(schema, name), same_row(mark)?);
        self.with(id, WAIT, async |l| {
            let all = l.client.simple_query(&sql).await?;
            all.iter()
                .find_map(|m| if let Msg::Row(r) = m { Some(r.get(0).map(String::from)) } else { None })
                .ok_or_else(|| AppError::new(Code::Changed, "Someone changed that row after it was shown"))
        })
        .await
    }

    /// Changes rows in the server, all or none, and starts a copy. Tells whether the copy will be made.
    pub async fn change(self: &Arc<Self>, id: &str, schema: &str, name: &str, edits: &[Edit]) -> Result<bool> {
        let done = self.with(id, Duration::from_secs(60), async |l| change(&l.client, schema, name, edits).await).await;
        // Without an answer it can have been saved, so the copy looks too.
        if done.as_ref().map_or_else(AppError::is_network, |_| true) {
            let copied = self.copy(id).await;
            return done.map(|_| copied);
        }
        done.map(|_| false)
    }

    /// Runs what the user wrote. Without `write` the server refuses any change.
    pub async fn query(self: &Arc<Self>, id: &str, sql: &str, write: bool) -> Result<Answer> {
        let answer = self
            .with(id, Duration::from_secs(330), async |l| {
                let c = &l.client;
                let only = if write { "off" } else { "on" };
                c.batch_execute(&format!("SET statement_timeout='300s'; SET default_transaction_read_only={only}"))
                    .await?;
                self.running.lock().unwrap().insert(id.into(), l.pid);
                let clock = Instant::now();
                let result = if write { self.run(l, sql, true).await } else { self.look(l, sql).await };
                let seconds = clock.elapsed().as_secs_f64();
                self.running.lock().unwrap().remove(id);
                if let Err(e) = &result {
                    if e.code != Code::Database {
                        return Err(e.clone());
                    }
                }
                // Outside a transaction both times are the same. In one that failed, this fails too.
                let own = c.simple_query("SELECT now() = statement_timestamp()").await;
                let open = !own.is_ok_and(|m| m.iter().any(|m| matches!(m, Msg::Row(r) if r.get(0) == Some("t"))));
                let undone = open && write;
                if open {
                    c.batch_execute("ROLLBACK").await?;
                }
                // Whatever the query left behind must not affect the next one.
                c.batch_execute("DISCARD ALL").await?;
                prepare(c).await?;
                Ok(Answer { results: result?, undone, seconds, copied: false })
            })
            .await;
        self.running.lock().unwrap().remove(id);
        // Also after an error: part of it can have been saved.
        let copied = write && self.copy(id).await;
        answer.map(|a| Answer { copied, ..a })
    }

    /// Runs what only reads. Once a transaction that cannot write has looked at something, PostgreSQL does
    /// not let it write any more, so the only way out is to end it. The server itself says whether there is
    /// more than one instruction, and then none of the words that end it may be there.
    async fn look(&self, l: &Link, sql: &str) -> Result<Vec<Outcome>> {
        static ENDS: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"(?i)\b(commit|rollback|abort|end|prepare)\b").expect("valid pattern"));
        let one = l.client.prepare(sql).await;
        let several = one.as_ref().is_err_and(|e| {
            e.as_db_error().is_some_and(|e| *e.code() == SqlState::SYNTAX_ERROR && e.position().is_none())
        });
        if several && ENDS.is_match(sql) {
            return Err(AppError::new(
                Code::Database,
                "25006: several instructions with END, COMMIT, ROLLBACK or PREPARE only run with changes allowed. Run them one at a time",
            ));
        }
        l.client.batch_execute("BEGIN READ ONLY; SELECT 1").await?;
        self.run(l, sql, false).await
    }

    async fn run(&self, l: &Link, sql: &str, write: bool) -> Result<Vec<Outcome>> {
        let mut stream = Box::pin(l.client.simple_query_raw(sql).await?);
        let mut all: Vec<Outcome> = vec![];
        let mut grid: Option<Grid> = None;
        let mut stopped = false;
        loop {
            match stream.try_next().await {
                Ok(None) => break,
                Err(e) if stopped && stopped_by_time(&e) => {
                    all.push(Outcome { grid: grid.take(), affected: MOST as u64 });
                    break;
                }
                Err(e) => return Err(e.into()),
                Ok(Some(Msg::RowDescription(cols))) => {
                    grid = Some(Grid { columns: cols.iter().map(|c| c.name().into()).collect(), ..Default::default() });
                }
                Ok(Some(Msg::Row(r))) => {
                    let g = grid.get_or_insert_default();
                    if g.rows.len() < MOST {
                        g.push((0..r.len()).map(|i| r.get(i)), LONG);
                    } else if !g.more {
                        g.more = true;
                        // When it writes, it goes on to the end: stopping it would undo what it did.
                        if !write {
                            stopped = true;
                            self.stop(&l.db, l.pid).await?;
                        }
                    }
                }
                Ok(Some(Msg::CommandComplete(affected))) => all.push(Outcome { grid: grid.take(), affected }),
                Ok(Some(_)) => {}
            }
        }
        Ok(all)
    }

    /// Asks the server to stop it, from another connection.
    async fn stop(&self, db: &Database, pid: i32) -> Result<()> {
        let c = self.engine.target(db, None).await?.connect().await?;
        c.execute("SELECT pg_catalog.pg_cancel_backend($1)", &[&pid]).await?;
        Ok(())
    }

    pub async fn cancel(&self, id: &str) -> Result<()> {
        let pid = self.running.lock().unwrap().get(id).copied();
        match pid {
            Some(pid) => self.stop(&self.database(id)?, pid).await,
            None => Ok(()),
        }
    }

    /// Copies what changed as soon as possible, unless the user turned the copies off.
    async fn copy(self: &Arc<Self>, id: &str) -> bool {
        let cfg = self.engine.config();
        if cfg.settings.paused || !cfg.database(id).is_ok_and(|d| d.enabled) {
            return false;
        }
        // The server publishes what a connection wrote when it ends. Before that, the copy could see no change.
        let slot = self.slots.lock().unwrap().get(id).cloned();
        if let Some(s) = slot {
            *s.lock().await = None;
        }
        let (me, id) = (self.clone(), id.to_string());
        tokio::spawn(async move {
            sleep(Duration::from_secs(1)).await;
            // One that was already running can have looked before the change.
            while matches!(me.engine.start(Job::Database(id.clone())), Err(e) if e.code == Code::Busy) {
                sleep(Duration::from_secs(1)).await;
            }
        });
        true
    }

    pub async fn saved(&self, id: &str, snapshot: String, table: String, skip: usize) -> Result<Grid> {
        let store = self.engine.store(&Job::Database(id.into()))?;
        tokio::task::spawn_blocking(move || saved_rows(&store, &store.load_snapshot(&snapshot)?, &table, skip)).await?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_cannot_leave_their_quotes() {
        assert_eq!(literal(r"a'b\'c"), r"E'a''b\\''c'");
        assert_eq!(full("a\"b", "c.d"), "\"a\"\"b\".\"c.d\"");
        let bad = Mark { table: 1, place: "(0,1)' OR true --".into(), seal: "ab".into() };
        assert!(statement("t", &Edit::Delete { mark: bad }).is_err());
        let values = vec![("a".to_string(), None), ("b".into(), Some("x".into()))];
        let sql = statement("t", &Edit::Insert { values }).unwrap();
        assert_eq!(sql, "INSERT INTO t (\"a\", \"b\") VALUES (NULL, E'x')");
    }

    #[test]
    fn lines_of_a_copy_are_read_back() {
        let got = fields("a\\tb\\\\N\t\\N\t\tl\\nm");
        assert_eq!(got, [Some("a\tb\\N".to_string()), None, Some(String::new()), Some("l\nm".into())]);
        assert_eq!((unquoted("\"a\"\"b\""), unquoted("x")), ("a\"b".into(), "x".into()));
        assert_eq!((shorten("ñandú", 3), shorten("ñan", 3)), (("ñan".into(), true), ("ñan".into(), false)));
    }
}
