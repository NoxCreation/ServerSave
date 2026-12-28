//! Images of the containers: which have a newer one with the same tag, and how a service of Docker Compose
//! goes to it and back. Nothing is ever deleted.
use super::Place;
use crate::{
    docker::checked,
    error::{AppError, Code, Result as Plain},
    ssh::{q, Ssh},
    work::{no_root, plain, say, Fault, Result, Said, Seen, Teller, NOT_ROOT, START},
};
use chrono::{DateTime, Utc};
use regex::Regex;
use serde::Serialize;
use serde_json::Value;
use std::{collections::HashMap, sync::LazyLock};

const NO_DOCKER: u32 = 85;
/// Images asked for to their registries each time, which limit how many questions they answer.
const MOST: usize = 40;

const NO_FILES: i32 = 100;
const NO_COMPOSE: i32 = 101;
const NO_SERVICE: i32 = 102;
const NOT_PULLED: i32 = 103;
const MAJOR: i32 = 104;
const NOT_UP: i32 = 105;
const NO_PREVIOUS: i32 = 106;
const SICK: i32 = 107;
const STAYED: i32 = 108;
const OTHER: i32 = 109;
const UNNAMED: i32 = 110;
const BAD_FILES: i32 = 111;
const OTHER_FILE: i32 = 112;

/// Only what is needed. The rest of the environment and the labels can hold passwords.
const FACTS: &str = r#"{{json .Name}} {{json .Image}} {{json .Config.Image}} {{json .State.Status}} {{json (index .Config.Labels "com.docker.compose.project")}} {{json (index .Config.Labels "com.docker.compose.service")}} {{json (index .Config.Labels "com.docker.compose.project.working_dir")}} {{json (index .Config.Labels "com.docker.compose.project.config_files")}} {{json (index .Config.Labels "com.docker.compose.project.environment_file")}} {{json (index .Config.Labels "com.docker.compose.config-hash")}} {{json (index .Config.Labels "com.docker.compose.oneoff")}} {{range .Config.Env}}{{$p := split . "="}}{{if eq (index $p 0) "PG_MAJOR" "MYSQL_MAJOR" "MYSQL_VERSION" "MARIADB_VERSION" "MONGO_VERSION"}}{{index $p 0}}={{index $p 1}},{{end}}{{end}}"#;

/// The variables with the version of the official image of each store, and of the ones made from it, with how
/// many of its numbers have to stay. The first one that is there counts.
const VERSIONS: [(&str, &str, usize); 11] = [
    ("PG_MAJOR", "postgres", 1),
    ("MARIADB_VERSION", "mariadb", 2),
    ("MYSQL_VERSION", "mysql", 2),
    ("MYSQL_MAJOR", "mysql", 2),
    ("MONGO_VERSION", "mongo", 2),
    ("REDIS_VERSION", "redis", 1),
    ("VALKEY_VERSION", "valkey", 1),
    ("INFLUXDB_VERSION", "influxdb", 1),
    ("CASSANDRA_VERSION", "cassandra", 1),
    ("COUCHDB_VERSION", "couchdb", 1),
    ("RABBITMQ_VERSION", "rabbitmq", 1),
];

/// The same on the server, for an image that was not there before. Nothing when its version is not known.
fn series_script() -> String {
    let known: Vec<String> = VERSIONS.iter().map(|(v, name, n)| format!("{v}:{name}:{n}")).collect();
    format!(
        r#"
series() {{
  docker image inspect --format '{{{{range .Config.Env}}}}{{{{println .}}}}{{{{end}}}}' "$1" 2>/dev/null | awk -v known='{}' '
    {{ i = index($0, "="); has[substr($0, 1, i - 1)] = substr($0, i + 1) }}
    END {{ n = split(known, all, " "); for (i = 1; i <= n; i++) {{ split(all[i], k, ":"); v = has[k[1]]; sub(/^[0-9]+:/, "", v)
      if (v !~ /^[0-9]/) continue; split(v, x, "."); print k[2] " " x[1] + 0 (k[3] > 1 ? "." x[2] + 0 : ""); exit }} }}'
}}
"#,
        known.join(" ")
    )
}

const LIST: &str = r#"
has docker || exit 85
ids=$(lim 20 docker ps --all --quiet --no-trunc) || exit 1
[ -n "$ids" ] || exit 0
lim 30 docker inspect --format "$facts" $ids > "$w/facts" 2> "$w/err"
if [ ! -s "$w/facts" ]; then cat "$w/err" >&2; exit 1; fi
say facts "$(cat "$w/facts")"
say images "$(cut -d' ' -f2 "$w/facts" | tr -d '"' | sort -u | while read -r i; do lim 10 docker image inspect --format '{{json .Id}} {{json .RepoDigests}} {{json .Os}} {{json .Architecture}} {{json .Created}}' "$i" 2>/dev/null; done)"
if [ -d "$state/previous" ]; then
  for f in "$state/previous"/*; do if [ -s "$f" ]; then say previous "$(cat "$f")"; fi; done
fi
"#;

/// Asks each registry only for the identity of the image, not for the image.
const ASK: &str = r#"
if lim 10 docker buildx version > /dev/null 2>&1; then how=buildx; else how=manifest; fi
until=$(( $(date +%s) + 140 ))
: > "$w/found"
while read -r ref; do
  [ -n "$ref" ] || continue
  if [ "$(date +%s)" -ge "$until" ]; then printf 'late %s\n' "$ref" >> "$w/found"; continue; fi
  if [ $how = buildx ]; then lim 20 docker buildx imagetools inspect --format '{{json .Manifest}}' "$ref" > "$w/o" 2> "$w/e"; c=$?
  else lim 20 docker manifest inspect -v "$ref" > "$w/o" 2> "$w/e"; c=$?; fi
  printf '%s %s %s %s:%s\n' "$how" "$ref" "$c" "$(head -c 60000 "$w/o" | b64)" "$(tail -c 600 "$w/e" | b64)" >> "$w/found"
done
cat "$w/found"
umask 077; mkdir -p "$state" && chmod 700 "$state" && { date +%s; cat "$w/found"; } > "$state/images.new" && mv "$state/images.new" "$state/images"
"#;

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum News {
    /// Nobody asked yet.
    Unasked,
    Newer,
    Same,
    /// It names one exact image, so there is nothing to compare with.
    Fixed,
    Unknown,
}

#[derive(Debug, Clone, Serialize)]
pub struct Container {
    pub name: String,
    pub image: String,
    /// The identity of the image that it uses now.
    pub image_id: String,
    pub running: bool,
    pub project: String,
    pub service: String,
    pub news: News,
    /// Why it is not known, or why it cannot be updated from here.
    pub why: Option<Said>,
    /// What the registry answered.
    pub detail: String,
    /// ServerSave can update it: it belongs to a project of Compose.
    pub updates: bool,
    /// `postgres 16`, for example. Empty when it is not a database.
    pub database: String,
    pub made: Option<DateTime<Utc>>,
    /// There is an image before the last update, and since when.
    pub previous: Option<DateTime<Utc>>,
    pub previous_id: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Images {
    pub containers: Vec<Container>,
    pub asked: Option<DateTime<Utc>>,
    /// Containers that Docker told in a way that is not understood.
    pub unread: usize,
}

/// A container as Docker tells it.
#[derive(Debug, Clone, Default)]
pub(super) struct Facts {
    name: String,
    image_id: String,
    image: String,
    running: bool,
    pub project: String,
    pub service: String,
    dir: String,
    files: Vec<String>,
    env_files: Vec<String>,
    hash: String,
    once: bool,
    database: String,
}

/// Values in JSON one after another, and what is left at the end.
fn values(line: &str, count: usize) -> Option<(Vec<Value>, &str)> {
    let mut it = serde_json::Deserializer::from_str(line).into_iter::<Value>();
    let all: Vec<Value> = it.by_ref().take(count).collect::<std::result::Result<_, _>>().ok()?;
    (all.len() == count).then(|| (all, line[it.byte_offset()..].trim()))
}

fn series(env: &str) -> String {
    let get = |k: &str| env.split(',').find_map(|e| e.strip_prefix(k)?.strip_prefix('='));
    let number = |p: Option<&str>| {
        let digits: String = p.unwrap_or("").chars().take_while(char::is_ascii_digit).collect();
        digits.parse::<u64>().unwrap_or(0).to_string()
    };
    let one = |(variable, name, numbers): &(&str, &str, usize)| {
        let v = get(variable)?;
        let v = v.split_once(':').map_or(v, |x| x.1);
        let mut parts = v.split('.');
        let kept: Vec<String> = (0..*numbers).map(|_| number(parts.next())).collect();
        v.starts_with(|c: char| c.is_ascii_digit()).then(|| format!("{name} {}", kept.join(".")))
    };
    VERSIONS.iter().find_map(one).unwrap_or_default()
}

/// The name of an image says that it is a database, even when nothing tells its version.
fn sounds_like_database(image: &str) -> Option<&'static str> {
    let name = image.split('@').next()?.to_lowercase();
    if name.contains("/mssql/") {
        return Some("mssql");
    }
    let last = name.rsplit('/').next()?.split(':').next()?;
    let known = [
        ("postg", "postgres"),
        ("mariadb", "mariadb"),
        ("mysql", "mysql"),
        ("percona", "mysql"),
        ("mongo", "mongo"),
        ("timescale", "postgres"),
        ("pgvector", "postgres"),
        ("redis", "redis"),
        ("valkey", "valkey"),
        ("keydb", "keydb"),
        ("dragonfly", "dragonfly"),
        ("influxdb", "influxdb"),
        ("elasticsearch", "elasticsearch"),
        ("opensearch", "opensearch"),
        ("clickhouse", "clickhouse"),
        ("neo4j", "neo4j"),
        ("meilisearch", "meilisearch"),
        ("typesense", "typesense"),
        ("qdrant", "qdrant"),
        ("weaviate", "weaviate"),
        ("cassandra", "cassandra"),
        ("scylla", "scylla"),
        ("couchdb", "couchdb"),
        ("couchbase", "couchbase"),
        ("cockroach", "cockroach"),
        ("arangodb", "arangodb"),
        ("surrealdb", "surrealdb"),
        ("rethinkdb", "rethinkdb"),
        ("questdb", "questdb"),
        ("solr", "solr"),
        ("etcd", "etcd"),
        ("rabbitmq", "rabbitmq"),
        ("kafka", "kafka"),
        ("minio", "minio"),
    ];
    // Their web consoles keep no data.
    if [
        "express",
        "admin",
        "exporter",
        "bouncer",
        "rest",
        "dashboard",
        "insight",
        "commander",
        "console",
        "backup",
        "proxy",
        "-ui",
    ]
    .iter()
    .any(|w| last.contains(w))
    {
        return None;
    }
    known.iter().find(|(p, _)| last.starts_with(p) || last.contains(&format!("-{p}"))).map(|k| k.1)
}

fn facts(line: &str) -> Option<Facts> {
    let (v, env) = values(line, 11)?;
    let s = |i: usize| v[i].as_str().unwrap_or("").to_string();
    let list = |i: usize| s(i).split(',').filter(|f| !f.is_empty()).map(String::from).collect();
    let mut database = series(env);
    if database.is_empty() {
        database = sounds_like_database(&s(2)).unwrap_or("").into();
    }
    Some(Facts {
        name: s(0).trim_start_matches('/').into(),
        image_id: s(1),
        image: s(2),
        running: s(3) == "running",
        project: s(4),
        service: s(5),
        dir: s(6),
        files: list(7),
        env_files: list(8),
        hash: s(9),
        once: s(10).eq_ignore_ascii_case("true"),
        database,
    })
}

struct Local {
    digests: Vec<String>,
    platform: (String, String),
    made: Option<DateTime<Utc>>,
}

/// Whether what the registry has is what the container uses. `None` when the answer does not tell.
fn same(how: &str, answer: &str, id: &str, local: &Local) -> Option<bool> {
    let v: Value = serde_json::from_str(answer).ok()?;
    let has = |d: &str| d == id || local.digests.iter().any(|l| l.rsplit_once('@').is_some_and(|(_, x)| x == d));
    if how == "buildx" {
        return Some(has(v["digest"].as_str().filter(|d| d.starts_with("sha256:"))?));
    }
    // Without buildx there is no identity of the whole, only that of the image for each kind of machine.
    let all = v.as_array().cloned().unwrap_or_else(|| vec![v]);
    let (os, cpu) = (&local.platform.0, &local.platform.1);
    let mine = all.iter().find(|m| {
        let p = &m["Descriptor"]["platform"];
        all.len() == 1 || p["os"].as_str() == Some(os) && p["architecture"].as_str() == Some(cpu)
    })?;
    let config = ["SchemaV2Manifest", "OCIManifest"].iter().find_map(|k| mine[*k]["config"]["digest"].as_str())?;
    Some(has(config) || mine["Descriptor"]["digest"].as_str().is_some_and(has))
}

fn why_unknown(error: &str) -> Said {
    let e = error.to_lowercase();
    let any = |all: &[&str]| all.iter().any(|w| e.contains(w));
    if any(&["toomanyrequests", "rate limit", "429"]) {
        say("The registry does not answer more questions for now. Try again in some hours.", &[])
    } else if any(&["unauthorized", "denied", "authentication required", "403", "401"]) {
        say("It is private, or its registry asks to sign in", &[])
    } else if any(&["not found", "manifest unknown", "no such manifest", "404"]) {
        say("Its registry no longer has this tag, or it was built on this server", &[])
    } else {
        say("Its registry did not answer", &[])
    }
}

/// Reads the list, and what the registries said the last time.
fn read(text: &str, found: &str) -> Images {
    let get = |k: &str| {
        let line = text.lines().find_map(|l| l.strip_prefix(k)?.strip_prefix(' '));
        line.map(plain).unwrap_or_default()
    };
    let mut lines = found.lines();
    let asked = lines.next().and_then(|l| DateTime::from_timestamp(l.trim().parse().ok()?, 0));
    let answers: HashMap<&str, Vec<&str>> =
        lines.map(|l| l.split(' ').collect::<Vec<_>>()).filter(|w| w.len() >= 2).map(|w| (w[1], w)).collect();
    let locals: HashMap<String, Local> = get("images")
        .lines()
        .filter_map(|l| {
            let (v, _) = values(l, 5)?;
            let digests = v[1].as_array().into_iter().flatten().filter_map(|d| Some(d.as_str()?.to_string())).collect();
            let s = |i: usize| v[i].as_str().unwrap_or("").to_string();
            let made = DateTime::parse_from_rfc3339(&s(4)).ok().map(|d| d.to_utc());
            Some((s(0), Local { digests, platform: (s(2), s(3)), made }))
        })
        .collect();
    let previous: Vec<Previous> = text.lines().filter_map(|l| previous(&plain(l.strip_prefix("previous ")?))).collect();
    let all = get("facts");
    let unread = all.lines().filter(|l| !l.trim().is_empty() && facts(l).is_none()).count();
    let mut containers: Vec<Container> = all
        .lines()
        .filter_map(facts)
        .filter(|f| !f.once)
        .map(|f| {
            let local = locals.get(&f.image_id);
            let (mut news, mut why, mut detail) = (News::Unknown, None, String::new());
            if f.image.contains("@sha256:") {
                (news, why) =
                    (News::Fixed, Some(say("It is fixed to one exact image, so it never changes by itself", &[])));
            } else if local.is_none() {
                why = Some(say("Docker did not tell which image it is", &[]));
            } else if askable(&f.image).is_none() || local.is_none_or(|l| l.digests.is_empty()) {
                why = Some(say("It was built on this server, so there is no registry to compare with", &[]));
            } else if let Some(a) = answers.get(f.image.as_str()) {
                let (out, error) = a
                    .get(3)
                    .and_then(|x| x.split_once(':'))
                    .map_or_else(Default::default, |(o, e)| (plain(o), plain(e)));
                match local.and_then(|l| same(a[0], &out, &f.image_id, l)).filter(|_| a.get(2) == Some(&"0")) {
                    Some(true) => news = News::Same,
                    Some(false) => news = News::Newer,
                    None if a[0] == "late" => {
                        why = Some(say("There was no time to ask for all of them. Look again.", &[]))
                    }
                    None => {
                        why = Some(why_unknown(&error));
                        detail = error.trim().to_string();
                    }
                }
            } else {
                news = News::Unasked;
            }
            let updates = by_hand(&f).is_none();
            let mine = previous.iter().find(|p| p.project == f.project && p.service == f.service && updates);
            let why = why.or_else(|| by_hand(&f));
            Container {
                running: f.running,
                previous: mine.map(|p| p.at),
                previous_id: mine.map(|p| p.id.clone()).unwrap_or_default(),
                image_id: f.image_id,
                made: local.and_then(|l| l.made),
                why,
                name: f.name,
                image: f.image,
                project: f.project,
                service: f.service,
                database: f.database,
                updates,
                news,
                detail,
            }
        })
        .collect();
    containers
        .sort_by(|a, b| (a.project.is_empty(), &a.project, &a.name).cmp(&(b.project.is_empty(), &b.project, &b.name)));
    Images { containers, asked, unread }
}

/// Why ServerSave does not create a container again.
fn by_hand(f: &Facts) -> Option<Said> {
    if f.project.is_empty() || f.service.is_empty() {
        Some(say("It was started by hand, not with Docker Compose. Creating it again needs the exact options it was started with, and losing one could lose data.", &[]))
    } else if !f.dir.starts_with('/') || f.files.is_empty() || f.files.iter().any(|p| !p.starts_with('/')) {
        Some(say("Its project does not say in which folder it is, so it has to be updated from there by hand", &[]))
    } else {
        None
    }
}

/// An image that can be asked for: with a name, and not only an identity.
fn askable(image: &str) -> Option<&str> {
    let named = !image.starts_with("sha256:") && !image.contains('@') && checked(image).is_ok();
    named.then_some(image)
}

fn head(place: &Place, root: bool) -> String {
    let start = if root { START.to_string() } else { START.replace("[ \"$(id -u)\" = 0 ] || exit 82\n", "") };
    format!("{start}state={}; facts={}\n", q(&place.state), q(FACTS))
}

/// The containers and what is known of their images. With `fresh` it asks the registries.
pub(super) async fn list(ssh: &Ssh, place: &Place, fresh: bool) -> Plain<Images> {
    let out =
        ssh.exec(&format!("{}{LIST}\nsay asked \"$(cat \"$state/images\" 2>/dev/null)\"", head(place, false))).await?;
    if out.code == NO_DOCKER {
        return Err(AppError::new(Code::NotFound, "Docker is not installed on this server"));
    }
    let text = out.ok()?.text();
    let mut found = text.lines().find_map(|l| l.strip_prefix("asked ")).map(plain).unwrap_or_default();
    if fresh {
        let asked: std::collections::BTreeSet<String> = read(&text, "")
            .containers
            .into_iter()
            .filter(|c| c.news == News::Unasked)
            .map(|c| c.image)
            .take(400)
            .collect();
        let refs: String = asked.iter().take(MOST).map(|r| format!("{r}\n")).collect();
        let out = ssh.exec_input(&format!("{}{ASK}", head(place, false)), refs).await?;
        // Not being able to keep the answer is not a reason to lose it.
        found = format!("{}\n{}", Utc::now().timestamp(), out.text());
        found.extend(asked.iter().skip(MOST).map(|r| format!("late {r}\n")));
    }
    Ok(read(&text, &found))
}

/// What the update of a container would do.
#[derive(Debug, Serialize)]
pub struct Plan {
    pub image: String,
    pub project: String,
    pub service: String,
    pub folder: String,
    pub database: String,
    /// The files of the project changed since the container was created, and that would be applied too.
    /// Missing when it cannot be known.
    pub changed: Option<bool>,
    /// Other containers of the same service, which change with it.
    pub others: Vec<String>,
    /// Identifies all of it, so nothing else is changed.
    pub seal: String,
}

/// Compose, the same in every session: `~` and `$HOME` in the files of a project are those of root.
const COMPOSE: &str = r#"
HOME=$(awk -F: '$3 == 0 { print $6; exit }' /etc/passwd 2>/dev/null); HOME=${HOME:-/root}; USER=root; LOGNAME=root; LC_ALL=C
export HOME USER LOGNAME LC_ALL
# What Compose says can carry a line of `.env`, so only the file, the line and the option come out.
explain() {
  printf '%s\n' "$files" "$envs" "$dir/.env" | while read -r f; do if [ -n "$f" ] && grep -Fq -- "$f" "$w/why"; then echo "$f"; fi; done | sort -u | head -n 3
  grep -Eo 'line [0-9]+' "$w/why" | head -n 1
  grep -Eo '(services|networks|volumes|secrets|configs)\.[A-Za-z0-9_-]+(\.[a-z_]+(\.[A-Za-z_][A-Za-z0-9_]*)?)?' "$w/why" | head -n 1
}
# A service with a profile is only there when its profile is asked for.
known() {
  c config --services > "$w/services" 2> "$w/why" || { explain >&2; return 111; }
  if ! grep -Fxq -- "$service" "$w/services"; then
    COMPOSE_PROFILES=$(c config --profiles 2>/dev/null | paste -s -d, -); export COMPOSE_PROFILES
    c config --services 2>/dev/null | grep -Fxq -- "$service" || return 102
  fi
}
"#;

/// The containers that would change with the image that each one uses, and what the files that create them say
/// now. A name or a tag can become another thing while somebody reads, and these cannot.
const SEEN: &str = r#"
seen() {
  ids=$(c ps --all --quiet "$service" 2>/dev/null) && [ -n "$ids" ] && whole=$(c config --format json 2>/dev/null) && [ -n "$whole" ] || return 1
  { printf '%s\n' "$name" "$project" "$service" "$image" "$dir" "$files" "$whole"
    for i in $ids; do docker inspect --format '{{.Id}} {{.Image}}' "$i" || echo gone; done | sort
    printf '%s\n' "$files" | while read -r f; do sha256sum < "$f"; done
  } | sha256sum | cut -c1-64
}
"#;

const LOOK: &str = r#"
printf '%s\n' "$files" | while read -r f; do [ -f "$f" ] || { echo "$f" >&2; exit 1; }; done || exit 100
cd "$dir" 2>/dev/null || { echo "$dir" >&2; exit 100; }
lim 10 docker compose version > /dev/null 2>&1 || exit 101
known || exit $?
s=$(seen) || exit 109
say seal "$s"; say hash "$(c config --hash "$service" 2>/dev/null)"; say config "$(c config --format json 2>/dev/null)"
say mounts "$(for i in $(c ps --all --quiet "$service" 2>/dev/null); do docker inspect --format '{{json .Mounts}}' "$i"; done)"
say series "$(series "$(docker inspect --format '{{.Image}}' "$name")")"
"#;

/// What the files of the project say now of the service of a container.
struct Resolved {
    seal: String,
    /// The image that they name.
    image: String,
    hash: String,
    /// Of the image in use, when it is a store whose version is known.
    series: String,
}

/// Where each folder and volume comes from, by its place inside the container. An anonymous volume is empty.
type Mounts = std::collections::BTreeMap<String, String>;

/// Of what the files say. The second one says that it also takes those of other containers.
fn wanted(config: &Value, service: &str) -> Option<(Mounts, bool)> {
    let s = config["services"].get(service)?;
    let mut all = Mounts::new();
    for v in s["volumes"].as_array().into_iter().flatten() {
        let (kind, source) = (v["type"].as_str()?, v["source"].as_str().unwrap_or(""));
        let from = match kind {
            "bind" => source.to_string(),
            "volume" if source.is_empty() => String::new(),
            "volume" => config["volumes"][source]["name"].as_str().unwrap_or(source).to_string(),
            _ => continue,
        };
        all.insert(tidy(v["target"].as_str()?), if kind == "bind" { tidy(&from) } else { from });
    }
    Some((all, s["volumes_from"].as_array().is_some_and(|v| !v.is_empty())))
}

/// As Docker keeps it: `/opt//shop/../data/` is `/opt/data`.
fn tidy(path: &str) -> String {
    if !path.starts_with('/') {
        return path.into();
    }
    let mut all: Vec<&str> = vec![];
    for p in path.split('/') {
        match p {
            "" | "." => {}
            ".." => drop(all.pop()),
            p => all.push(p),
        }
    }
    format!("/{}", all.join("/"))
}

/// Of the container that runs, without the files of secrets and settings, which keep no data.
fn mounted(line: &str, config: &Value, service: &str) -> Option<Mounts> {
    let all: Value = serde_json::from_str(line).ok()?;
    let s = &config["services"][service];
    let mut small = Vec::new();
    for (kind, home) in [("secrets", "/run/secrets/"), ("configs", "/")] {
        for x in s[kind].as_array().into_iter().flatten() {
            let to = x["target"].as_str().or(x["source"].as_str()).unwrap_or("");
            small.push(if to.starts_with('/') { to.to_string() } else { format!("{home}{to}") });
        }
    }
    let anonymous = |n: &str| n.len() == 64 && n.bytes().all(|b| b.is_ascii_hexdigit());
    let one = |m: &Value| {
        let to = tidy(m["Destination"].as_str()?);
        let from = match m["Type"].as_str()? {
            "bind" => tidy(m["Source"].as_str()?),
            "volume" => m["Name"].as_str().filter(|n| !anonymous(n)).unwrap_or("").to_string(),
            _ => return None,
        };
        (!small.contains(&to)).then_some((to, from))
    };
    // `null` when it has none.
    Some(all.as_array().into_iter().flatten().filter_map(one).collect())
}

/// The first place of the container that would have other data.
fn moved(now: &Mounts, then: &Mounts, more: bool) -> Option<String> {
    let word = |s: &String| if s.is_empty() { "—".to_string() } else { s.clone() };
    let both: std::collections::BTreeSet<&String> = now.keys().chain(then.keys()).collect();
    both.into_iter().find_map(|at| match (now.get(at), then.get(at)) {
        (Some(a), Some(b)) if a == b => None,
        // An image has volumes of its own, which Compose carries over.
        (Some(a), None) if a.is_empty() || more => None,
        (None, Some(b)) if b.is_empty() => None,
        (a, b) => Some(format!("{at}: {} → {}", a.map_or("—".into(), word), b.map_or("—".into(), word))),
    })
}

/// Reads them, and refuses when the container would start without its data.
async fn resolve(ssh: &Ssh, place: &Place, name: &str, f: &Facts) -> Plain<Resolved> {
    let set = settings(place, name, f, "lim 30 ")?;
    let script = format!("{}{set}{COMPOSE}{}{SEEN}{LOOK}", head(place, true), series_script());
    let out = ssh.exec(&script).await?;
    let said = out.stderr.trim();
    match out.code as i32 {
        NO_FILES => return Err(Fault::from(no_files(said)).into()),
        NO_COMPOSE => return Err(Fault::from(no_compose()).into()),
        NO_SERVICE => return Err(Fault::from(no_service()).into()),
        BAD_FILES => {
            let detail = said.lines().collect::<Vec<_>>().join(", ");
            return Err(Fault { code: Code::Invalid, what: Some(bad_files()), detail }.into());
        }
        OTHER => {
            return Err(Fault::from(say(
                "Docker Compose does not tell how the project is now. Nothing was changed.",
                &[],
            ))
            .into())
        }
        _ => {}
    }
    let text = out.ok()?.text();
    let get = |k: &str| text.lines().find_map(|l| l.strip_prefix(k)?.strip_prefix(' ')).map(plain).unwrap_or_default();
    // Its text has passwords, so the reason why it cannot be read is not said.
    let config: Value = serde_json::from_str(&get("config")).unwrap_or_default();
    let unclear = || AppError::from(Fault::from(bad_files()));
    let (then, more) = wanted(&config, &f.service).ok_or_else(unclear)?;
    for line in get("mounts").lines().filter(|l| !l.trim().is_empty()) {
        let now = mounted(line, &config, &f.service).ok_or_else(unclear)?;
        if let Some(what) = moved(&now, &then, more) {
            return Err(Fault::from(say("With the files of its project as root reads them, {0} would not have the same data ({1}). Nothing was changed. If somebody edited those files, correct that first. If they are as always and another user started it, update it with that user, from its folder: docker compose pull, and then: docker compose up -d", &[&f.name, &what])).into());
        }
    }
    let image = config["services"][&f.service]["image"].as_str().unwrap_or("").to_string();
    Ok(Resolved { seal: get("seal"), image, hash: get("hash"), series: get("series").trim().into() })
}

/// The image that it would go to can be asked for, and a store says which version it is.
fn able(f: &Facts, r: &Resolved) -> Plain<()> {
    if r.image.is_empty() {
        return Err(
            Fault::from(say("Its project builds this image on the server, so there is none to download", &[])).into()
        );
    }
    if askable(&r.image).is_none() {
        return Err(Fault::from(say("It is fixed to one exact image, so it never changes by itself", &[])).into());
    }
    if !f.database.is_empty() && r.series.is_empty() {
        return Err(Fault::from(unnamed(&f.database)).into());
    }
    Ok(())
}

async fn find(ssh: &Ssh, place: &Place, name: &str) -> Plain<(Facts, Vec<Facts>, String)> {
    checked(name)?;
    let out = ssh.exec(&format!("{}{LIST}", head(place, true))).await?;
    match out.code {
        NOT_ROOT => return Err(no_root().into()),
        NO_DOCKER => return Err(AppError::new(Code::NotFound, "Docker is not installed on this server")),
        _ => {}
    }
    let text = out.ok()?.text();
    let lines = text.lines().find_map(|l| l.strip_prefix("facts ")).map(plain).unwrap_or_default();
    let all: Vec<Facts> = lines.lines().filter_map(facts).collect();
    let f = all.iter().find(|f| f.name == name).cloned();
    let f = f.ok_or_else(|| AppError::new(Code::NotFound, format!("The container {name} no longer exists")))?;
    if let Some(why) = by_hand(&f) {
        return Err(Fault::from(why).into());
    }
    let same = all.into_iter().filter(|o| o.project == f.project && o.service == f.service && !o.once).collect();
    Ok((f, same, text))
}

/// The arguments of Compose that choose the same project, with the files it was created with.
fn project(f: &Facts) -> Plain<String> {
    let folder = crate::remote::checked(&f.dir)?;
    let mut args = format!("-p {} --project-directory {}", checked(&f.project)?, q(&folder));
    for file in &f.files {
        args += &format!(" -f {}", q(&crate::remote::checked(file)?));
    }
    for file in &f.env_files {
        args += &format!(" --env-file {}", q(&crate::remote::checked(file)?));
    }
    Ok(args)
}

pub(super) async fn plan(ssh: &Ssh, place: &Place, name: &str) -> Plain<Plan> {
    let (f, same, _) = find(ssh, place, name).await?;
    ready(&f)?;
    let r = resolve(ssh, place, name, &f).await?;
    able(&f, &r)?;
    let now = r.hash.split_whitespace().last().unwrap_or("");
    Ok(Plan {
        seal: r.seal,
        changed: (!now.is_empty() && !f.hash.is_empty()).then(|| now != f.hash),
        others: same.into_iter().map(|o| o.name).filter(|n| *n != f.name).collect(),
        // The files can name another one since then.
        image: if r.image == f.image { f.image } else { format!("{} → {}", f.image, r.image) },
        project: f.project,
        service: f.service,
        folder: f.dir,
        database: f.database,
    })
}

fn ready(f: &Facts) -> Plain<()> {
    if !f.running {
        return Err(
            Fault::from(say("{0} is stopped. Start it first, so it can be checked afterwards.", &[&f.name])).into()
        );
    }
    if askable(&f.image).is_none() {
        return Err(Fault::from(say("It is fixed to one exact image, so it never changes by itself", &[])).into());
    }
    Ok(())
}

fn no_files(which: &str) -> Said {
    say("The files of its project are no longer there: {0}. Update it from the program that created it.", &[which])
}
fn no_service() -> Said {
    say("The files of its project no longer have this service. Nothing was changed.", &[])
}
fn bad_files() -> Said {
    say("Docker Compose does not accept the files of the project. Nothing was changed. Look at what is wrong with: docker compose config --quiet", &[])
}
fn unnamed(what: &str) -> Said {
    say("It keeps data ({0}), and its image does not say which version it is. A newer one could be unable to open that data, so it was not changed. Make a copy, read what changes in the new version, and update it from its folder: docker compose pull, and then: docker compose up -d", &[what])
}
fn no_compose() -> Said {
    say("This server does not have “docker compose”, so ServerSave cannot create the container again", &[])
}

/// The image before an update, to go back to it.
struct Previous {
    project: String,
    service: String,
    id: String,
    at: DateTime<Utc>,
}

fn previous(text: &str) -> Option<Previous> {
    let mut w = text.lines();
    let (project, service, _, id) = (w.next()?.into(), w.next()?.into(), w.next()?, w.next()?.into());
    Some(Previous { project, service, id, at: DateTime::from_timestamp(w.next()?.trim().parse().ok()?, 0)? })
}

const COMMON: &str = r#"
kept="$state/previous/$key"
printf '%s\n' "$files" | while read -r f; do [ -f "$f" ] || { out missing "$f"; exit 1; }; done || exit 100
cd "$dir" || { out missing "$dir"; exit 100; }
docker compose version > /dev/null 2>&1 || exit 101
known || exit $?
# What Docker says without anything that can be a value: neither what goes in quotes nor what follows a `=`.
veil() {
  sed -u -e 's#//[^/@ ]*@#//<***>@#g' -e '/\\"/s/".*/<***>/' -e 's/"[^"]*"/<***>/g' -e 's/".*/<***>/' -e 's/`[^`]*`/<***>/g' -e "s/ '[^']*'/ <***>/g" -e 's/=.*/=<***>/'
}
told() { { "$@"; echo $? > "$w/ended"; } 2>&1 | veil; [ "$(cat "$w/ended")" = 0 ]; }
up() {
  if docker compose up --help 2>/dev/null | grep -q -- '--pull'; then told c up --detach --no-deps --pull never "$service"; else told c up --detach --no-deps "$service"; fi
}
id_of() { docker image inspect --format '{{.Id}}' "$1" 2>/dev/null; }
using() { for i in $(c ps --quiet "$service"); do docker inspect --format '{{.Image}}' "$i"; done | sort -u; }
# Running, healthy if it knows how to tell, and without restarting for a while.
steady() {
  i=0; good=0; bad=0; last=
  while [ $i -lt 90 ]; do
    i=$((i+1)); now=; for b in $(c ps --all --quiet "$service"); do now="$now $(docker inspect --format '{{.State.Status}}:{{.RestartCount}}:{{if .State.Health}}{{.State.Health.Status}}{{end}}' "$b")"; done
    case $now in
      '') good=0; bad=$((bad+1));;
      *exited*|*dead*|*restarting*|*unhealthy*|*created*|*paused*) good=0; bad=$((bad+1));;
      *starting*) good=0;;
      *) if [ "$now" = "$last" ]; then good=$((good+1)); else good=0; fi;;
    esac
    last=$now
    if [ $good -ge "$calm" ]; then return 0; fi
    if [ $bad -ge "$calm" ]; then break; fi
    sleep "$pause"
  done
  return 1
}
well() { steady && return 0; out state "$now"; told c logs --no-color --tail 15 "$service"; return 1; }
"#;

const UPDATE: &str = r#"
[ "$(seen)" = "$seal" ] || exit 109
old=$(docker inspect --format '{{.Image}}' "$name") || exit 1
was=$(series "$old")
if [ -n "$database" ] && [ -z "$was" ]; then exit 110; fi
had=$old; if [ "$ref" != "$image" ]; then had=$(id_of "$ref"); fi
step pull "$ref"
told c pull "$service" || exit 103
new=$(id_of "$ref"); [ -n "$new" ] || exit 103
if [ "$new" = "$old" ]; then if [ "$ref" = "$image" ]; then out same; else out same "$ref"; fi; exit 0; fi
now=$(series "$new")
if [ -n "$database$was" ] && [ "$was" != "$now" ]; then
  # The data of a store only opens with its own version. The tag goes back to the image it had.
  if [ -n "$had" ]; then docker tag "$had" "$ref"; fi
  if [ -z "$now" ]; then exit 110; fi
  out major "$was" "$now"; exit 104
fi
# The way back stays that of the last one that worked: going back to one that does not is of no use.
keep=1; if [ -s "$kept" ] && docker image inspect "$(sed -n 4p "$kept")" > /dev/null 2>&1 && ! steady; then keep=; fi
# The download takes minutes, and somebody else could have changed it meanwhile.
[ "$(seen)" = "$seal" ] && [ "$(id_of "$ref")" = "$new" ] || exit 109
if [ -n "$keep" ]; then
(umask 077; mkdir -p "$state/previous" && printf '%s\n%s\n%s\n%s\n%s\n' "$project" "$service" "$ref" "$old" "$(date +%s)" > "$kept") || exit 1
docker tag "$old" "serversave/previous:$key" || exit 1
fi
step up "$service"
up || { out kept; exit 105; }
step well "$service"
well || { out kept; exit 107; }
[ "$(using)" = "$new" ] || { out kept; exit 108; }
"#;

const BACK: &str = r#"
[ -s "$kept" ] || exit 106
old=$(sed -n 4p "$kept")
[ "$old" = "$previous" ] && [ "$(docker inspect --format '{{.Image}}' "$name")" = "$current" ] || exit 109
docker image inspect "$old" > /dev/null 2>&1 || exit 106
[ "$(sed -n 3p "$kept")" = "$ref" ] || { out names "$ref"; exit 112; }
was=$(series "$current"); now=$(series "$old")
if [ "$was" != "$now" ]; then out major "$was" "$now"; exit 104; fi
[ "$(seen)" = "$seal" ] || exit 109
step back "$ref"
docker tag "$old" "$ref" || exit 1
step up "$service"
up || exit 105
step well "$service"
well || exit 107
[ "$(using)" = "$old" ] || exit 108
rm -f "$kept"
"#;

/// The script that updates the service of a container, if it is still what the user saw.
pub(super) async fn update(ssh: &Ssh, place: &Place, name: &str, seal: &str) -> Plain<String> {
    let (f, _, _) = find(ssh, place, name).await?;
    ready(&f)?;
    let r = resolve(ssh, place, name, &f).await?;
    if r.seal != seal {
        return Err(Fault { code: Code::Changed, what: Some(other(name)), detail: String::new() }.into());
    }
    able(&f, &r)?;
    Ok(format!("{}{UPDATE}", job(place, name, &f, &r)?))
}

/// The one that takes it from the image `current` back to `previous`.
pub(super) async fn back(ssh: &Ssh, place: &Place, name: &str, current: &str, previous: &str) -> Plain<String> {
    let (f, _, _) = find(ssh, place, name).await?;
    let r = resolve(ssh, place, name, &f).await?;
    Ok(format!("current={}; previous={}\n{}{BACK}", q(current), q(previous), job(place, name, &f, &r)?))
}

fn job(place: &Place, name: &str, f: &Facts, r: &Resolved) -> Plain<String> {
    let set = settings(place, name, f, "")?;
    Ok(format!("seal={}; ref={}; {set}{COMPOSE}{}{SEEN}{COMMON}", q(&r.seal), q(&r.image), series_script()))
}

fn other(name: &str) -> Said {
    say("{0} is no longer as you saw it, so it goes on as it was. Look at it again.", &[name])
}

fn settings(place: &Place, name: &str, f: &Facts, limit: &str) -> Plain<String> {
    // Two different services never share it, and it is also the tag that keeps the image.
    let key = &crate::remote::seal(format!("{}\n{}", f.project, f.service).as_bytes())[..24];
    Ok(format!(
        "state={}; key={key}; name={}; image={}; dir={}; project={}; service={}; database={}; files={}; envs={}; calm={}; pause={}\nc() {{ {limit}docker compose {} \"$@\"; }}\n",
        q(&place.state),
        checked(name)?,
        q(&f.image),
        q(&crate::remote::checked(&f.dir)?),
        checked(&f.project)?,
        checked(&f.service)?,
        q(&f.database),
        q(&f.files.join("\n")),
        q(&f.env_files.join("\n")),
        place.calm,
        place.pause,
        project(f)?,
    ))
}

pub(super) fn step(line: &[String]) -> Option<Said> {
    let of = line.get(1).map_or("", String::as_str);
    Some(match line[0].as_str() {
        "pull" => say("Downloading {0}. The container goes on working.", &[of]),
        "back" => say("Putting back the image that {0} had before", &[of]),
        "up" => say("Creating the container of {0} again with that image", &[of]),
        "well" => say("Checking that {0} runs and stays well", &[of]),
        _ => return None,
    })
}

pub(super) fn ending<A>(name: &str, back: bool, s: &Seen, tell: &Teller<A>) -> Result<Said> {
    let one = |k: &str| s.all(k).next().and_then(|v| v.first().cloned()).unwrap_or_default();
    let lines: Vec<&str> = s.log.lines().map(str::trim_end).filter(|l| !l.is_empty()).collect();
    let detail = lines[lines.len().saturating_sub(15)..].join("\n");
    let fault = |code, what| Err(Fault { code, what: Some(what), detail: detail.clone() });
    if s.all("kept").next().is_some() {
        tell.note(say("The previous image is still on the server. You can go back to it with “Go back”.", &[]));
    }
    match s.code {
        Some(0) if !one("same").is_empty() => Ok(say("The files of its project name another image now ({0}), and it is the same one that {1} already uses. Nothing was changed.", &[&one("same"), name])),
        Some(0) if s.all("same").next().is_some() => Ok(say("{0} already had the newest image. Nothing was changed.", &[name])),
        Some(0) if back => Ok(say("{0} runs again with the image it had before", &[name])),
        Some(0) => Ok(say("{0} runs with the new image. The previous one is kept, in case you want to go back.", &[name])),
        Some(OTHER) => fault(Code::Changed, other(name)),
        Some(NO_FILES) => fault(Code::NotFound, no_files(&one("missing"))),
        Some(NO_COMPOSE) => fault(Code::Invalid, no_compose()),
        Some(NO_SERVICE) => fault(Code::Invalid, no_service()),
        Some(BAD_FILES) => fault(Code::Invalid, bad_files()),
        Some(UNNAMED) => fault(Code::Invalid, unnamed(name)),
        Some(OTHER_FILE) => fault(Code::Invalid, say("The files of its project name another image now ({0}), so the previous one would not be used. Put back there the one it had, and update the container.", &[&one("names")])),
        Some(NOT_PULLED) => fault(Code::Remote, say("The image could not be downloaded. The container goes on as it was.", &[])),
        Some(MAJOR) => {
            let v = s.all("major").next().unwrap_or_default();
            let get = |i: usize| v.get(i).filter(|x| !x.is_empty()).map_or("?", String::as_str);
            if back {
                return fault(Code::Invalid, say("The previous image is another version of the store of data ({0} instead of {1}), and it would not open what there is now. The container goes on as it was.", &[get(1), get(0)]));
            }
            fault(Code::Invalid, say("The new image is another major version of the database ({0} instead of {1}), and its data would not open. The container goes on as it was. Make a copy and move the data by hand.", &[get(1), get(0)]))
        }
        Some(NOT_UP) => fault(Code::Remote, say("Docker Compose could not create the container of {0} again", &[name])),
        Some(NO_PREVIOUS) => fault(Code::NotFound, say("The previous image is no longer on the server", &[])),
        Some(SICK) => fault(Code::Remote, say("{0} does not stay well with this image ({1})", &[name, one("state").trim()])),
        Some(STAYED) => fault(Code::Remote, say("{0} runs, but not with the image that was expected. Look at the files of its project.", &[name])),
        None => fault(Code::Remote, say("It was cut halfway, perhaps because the server restarted. Look at how {0} is before repeating it.", &[name])),
        Some(c) => fault(Code::Remote, say("The update ended with code {0}", &[&c.to_string()])),
    }
}

static NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,250}$").expect("valid pattern"));
static IMAGE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^sha256:[0-9A-Za-z]{1,64}$").expect("valid pattern"));
pub(super) fn is_image(id: &str) -> bool {
    IMAGE.is_match(id)
}
pub(super) fn is_container(name: &str) -> bool {
    NAME.is_match(name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{prelude::BASE64_STANDARD, Engine as _};

    fn b(s: &str) -> String {
        BASE64_STANDARD.encode(s)
    }
    fn container(name: &str, id: &str, image: &str, labels: &str, env: &str) -> String {
        format!(r#""/{name}" "{id}" "{image}" "running" {labels} {env}"#)
    }
    const NONE: &str = r#""" "" "" "" "" "" """#;
    const SHOP: &str =
        r#""shop" "web" "/opt/shop" "/opt/shop/compose.yml,/opt/shop/b.yml" "/opt/shop/.env" "abc" "False""#;

    fn world(answers: &str) -> Images {
        let facts = [
            container("web", "sha256:old", "ghcr.io/me/web:1", SHOP, ""),
            container("db", "sha256:pg", "postgres:16", &SHOP.replace("web", "db"), "PG_MAJOR=16,"),
            container("own", "sha256:own", "shop/api:latest", SHOP, ""),
            container("hand", "sha256:pg", "postgres:16", NONE, "PG_MAJOR=16,"),
            container("fixed", "sha256:pg", "postgres@sha256:aa", NONE, ""),
            "garbage {".to_string(),
        ];
        let images = r#""sha256:old" ["ghcr.io/me/web@sha256:1111"] "linux" "amd64" "2026-01-02T03:04:05.123456789Z"
"sha256:pg" ["postgres@sha256:2222"] "linux" "amd64" "2026-01-02T03:04:05Z"
"sha256:own" [] "linux" "amd64" "2026-01-02T03:04:05Z""#;
        let text = format!(
            "facts {}\nimages {}\nprevious {}\n",
            b(&facts.join("\n")),
            b(images),
            b("shop\nweb\nghcr.io/me/web:1\nsha256:older\n1700000000\n")
        );
        read(&text, &format!("1766800000\n{answers}"))
    }

    #[test]
    fn a_newer_image_is_known_by_its_identity() {
        let ok = |r: &str, d: &str| {
            format!(
                "buildx {r} 0 {}:\n",
                b(&format!(
                    r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","digest":"{d}","size":1}}"#
                ))
            )
        };
        let i = world(&(ok("ghcr.io/me/web:1", "sha256:9999") + &ok("postgres:16", "sha256:2222")));
        let get = |n: &str| i.containers.iter().find(|c| c.name == n).unwrap();
        assert_eq!(i.containers.len(), 5, "a line that is not understood is left out");
        assert_eq!(
            (get("web").news.clone(), get("web").updates, get("web").previous.is_some()),
            (News::Newer, true, true)
        );
        assert_eq!((get("db").news.clone(), get("db").database.as_str()), (News::Same, "postgres 16"));
        assert!(
            get("own").news == News::Unknown && get("own").why.as_ref().unwrap().text.contains("built on this server")
        );
        assert!(
            !get("hand").updates
                && get("hand").news == News::Same
                && get("hand").why.as_ref().unwrap().text.contains("by hand")
        );
        assert!(get("fixed").news == News::Fixed && i.asked.is_some() && i.unread == 1);
        assert_eq!((get("web").image_id.as_str(), get("web").previous_id.as_str()), ("sha256:old", "sha256:older"));
        assert!(world("").containers.iter().filter(|c| c.news == News::Unasked).count() == 3);
    }

    #[test]
    fn what_a_registry_does_not_say_is_not_known() {
        for (code, out, error, said) in [
            ("1", "", "toomanyrequests: You have reached your pull rate limit", "does not answer more"),
            ("1", "", "ERROR: unexpected status: 403 Forbidden", "private"),
            ("1", "", "ghcr.io/me/web:1: not found", "no longer has"),
            ("124", "", "", "did not answer"),
            ("0", "<html>", "", "did not answer"),
            ("0", r#"{"digest":"evil"}"#, "", "did not answer"),
        ] {
            let i = world(&format!("buildx ghcr.io/me/web:1 {code} {}:{}\n", b(out), b(error)));
            let c = i.containers.iter().find(|c| c.name == "web").unwrap();
            assert!(c.news == News::Unknown && c.why.as_ref().unwrap().text.contains(said), "{c:?}");
        }
        let late = world("late ghcr.io/me/web:1\n");
        assert!(late.containers.iter().any(|c| c.why.as_ref().is_some_and(|w| w.text.contains("no time"))));
    }

    #[test]
    fn without_buildx_the_image_of_this_machine_is_compared() {
        let local =
            Local { digests: vec!["nginx@sha256:list".into()], platform: ("linux".into(), "arm64".into()), made: None };
        let one = |cpu: &str, config: &str| {
            format!(
                r#"{{"Ref":"x","Descriptor":{{"digest":"sha256:m{cpu}","platform":{{"architecture":"{cpu}","os":"linux"}}}},"OCIManifest":{{"config":{{"digest":"{config}"}}}}}}"#
            )
        };
        let answer = format!("[{},{}]", one("amd64", "sha256:a"), one("arm64", "sha256:b"));
        assert_eq!(same("manifest", &answer, "sha256:b", &local), Some(true));
        assert_eq!(same("manifest", &answer, "sha256:a", &local), Some(false));
        assert_eq!(same("manifest", "{}", "sha256:a", &local), None);
    }

    #[test]
    fn databases_are_recognised_with_their_series() {
        assert_eq!(series("PG_MAJOR=17,"), "postgres 17");
        assert_eq!(series("MARIADB_VERSION=1:11.4.2+maria~ubu2404,"), "mariadb 11.4");
        assert_eq!(series("MYSQL_MAJOR=innovation,MYSQL_VERSION=9.1.0-1.el9,"), "mysql 9.1");
        assert_eq!(series("MONGO_MAJOR=7.0,MONGO_VERSION=7.0.14,"), "mongo 7.0");
        for (image, known) in [
            ("docker.io/library/postgres", true),
            ("bitnami/mysql:8", true),
            ("mongo-express:1", false),
            ("mariadb@sha256:x", true),
            ("nginx", false),
            ("prom/mysqld-exporter", false),
        ] {
            assert_eq!(sounds_like_database(image).is_some(), known, "{image}");
        }
    }

    #[test]
    fn stores_are_recognised_by_their_name() {
        for name in [
            "redis:latest",
            "bitnami/redis:7",
            "redis/redis-stack-server",
            "valkey/valkey",
            "eqalpha/keydb",
            "influxdb:2",
            "docker.elastic.co/elasticsearch/elasticsearch:8.1.0",
            "opensearchproject/opensearch",
            "clickhouse/clickhouse-server",
            "neo4j",
            "getmeili/meilisearch:v1.5",
            "cassandra",
            "couchdb",
            "rabbitmq:3-management",
            "minio/minio",
            "mcr.microsoft.com/mssql/server:2022-latest",
        ] {
            assert!(sounds_like_database(name).is_some(), "{name}");
        }
        for name in [
            "redis/redisinsight",
            "rediscommander/redis-commander",
            "oliver006/redis_exporter",
            "minio/mc",
            "provectuslabs/kafka-ui",
        ] {
            assert!(sounds_like_database(name).is_none(), "{name}");
        }
        assert_eq!(series("REDIS_VERSION=7.2.5,"), "redis 7");
        assert_eq!(series("MONGO_VERSION=,REDIS_VERSION=x,"), "");
    }

    #[test]
    fn the_same_data_is_the_same_place_of_the_server() {
        for (path, clean) in
            [("/opt//data/", "/opt/data"), ("/opt/shop/../data/.", "/opt/data"), ("/", "/"), ("/..", "/")]
        {
            assert_eq!(tidy(path), clean);
        }
        let config = serde_json::json!({
            "services": {"web": {
                "volumes": [
                    {"type": "bind", "source": "/root/data/", "target": "/data"},
                    {"type": "volume", "source": "db", "target": "/db"},
                    {"type": "volume", "target": "/loose"},
                    {"type": "tmpfs", "target": "/tmp"},
                ],
                "secrets": [{"source": "key", "target": "key"}],
            }},
            "volumes": {"db": {"name": "shop_db"}},
        });
        let (then, more) = wanted(&config, "web").unwrap();
        assert!(!more && wanted(&config, "other").is_none());
        let now = |data: &str, db: &str| {
            let loose = "a".repeat(64);
            let line = serde_json::json!([
                {"Type": "bind", "Source": data, "Destination": "/data"},
                {"Type": "volume", "Name": db, "Destination": "/db"},
                {"Type": "volume", "Name": loose, "Destination": "/loose"},
                {"Type": "volume", "Name": loose, "Destination": "/of-the-image"},
                {"Type": "bind", "Source": "/x/key", "Destination": "/run/secrets/key"},
            ]);
            moved(&mounted(&line.to_string(), &config, "web").unwrap(), &then, more)
        };
        assert_eq!(now("/root/data", "shop_db"), None);
        assert_eq!(now("/home/bob/data", "shop_db").unwrap(), "/data: /home/bob/data → /root/data");
        assert_eq!(now("/root/data", "old_db").unwrap(), "/db: old_db → shop_db");
        assert_eq!(moved(&mounted("null", &config, "web").unwrap(), &then, false).unwrap(), "/data: — → /root/data");
    }

    #[test]
    fn hostile_labels_do_not_reach_the_shell() {
        let evil =
            facts(&container("web", "sha256:x", "nginx", r#""a;reboot" "web" "/opt/x" "/opt/x/c.yml" "" "" """#, ""))
                .unwrap();
        assert!(project(&evil).is_err());
        let evil =
            facts(&container("web", "sha256:x", "nginx", r#""a" "web" "/opt/x" "/opt/../etc/c.yml" "" "" """#, ""))
                .unwrap();
        assert!(project(&evil).is_err());
        let odd = facts(&container("web", "sha256:x", "nginx", r#""a" "web" "/opt/x" "/opt/a b'c.yml" "" "" """#, ""))
            .unwrap();
        assert_eq!(project(&odd).unwrap(), r"-p 'a' --project-directory '/opt/x' -f '/opt/a b'\''c.yml'");
        for bad in ["--privileged", "$(x)", "a b", "sha256:aa"] {
            assert!(askable(bad).is_none(), "{bad}");
        }
    }
}
