//! Docker management through the CLI of the server. Nothing has to be installed or exposed there.
use crate::{
    error::{AppError, Code, Result},
    ssh::{plain, q, Ssh},
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::BTreeSet;

const LABEL_DIR: &str = "com.docker.compose.project.working_dir";
const LABEL_FILES: &str = "com.docker.compose.project.config_files";

/// Rejects anything that could be read as an option or shell syntax.
pub(crate) fn checked(r: &str) -> Result<String> {
    let ok = r.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
        && r.chars().all(|c| c.is_ascii_alphanumeric() || "_.-/:@".contains(c));
    if ok {
        Ok(q(r))
    } else {
        Err(AppError::new(Code::Invalid, format!("Invalid Docker name: {r}")))
    }
}

async fn lines(ssh: &Ssh, script: &str) -> Result<Vec<Value>> {
    let out = ssh.exec(script).await?.ok()?.text();
    out.lines().filter(|l| !l.trim().is_empty()).map(|l| Ok(serde_json::from_str(l)?)).collect()
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum List {
    Containers,
    Images,
    Volumes,
    Networks,
    Stats,
}

pub async fn list(ssh: &Ssh, what: List) -> Result<Vec<Value>> {
    let cmd = match what {
        List::Containers => "ps --all --no-trunc",
        List::Images => "images",
        List::Volumes => "volume ls",
        List::Networks => "network ls",
        List::Stats => "stats --no-stream --no-trunc",
    };
    lines(ssh, &format!("docker {cmd} --format '{{{{json .}}}}'")).await
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Start,
    Stop,
    Restart,
    Pause,
    Unpause,
    Kill,
    Remove,
    RemoveImage,
    PullImage,
    RemoveVolume,
    RemoveNetwork,
    PruneImages,
    /// Stopped containers, unused networks, every image without a container and the build cache.
    Prune,
}

pub async fn act(ssh: &Ssh, action: Action, target: &str) -> Result<String> {
    let cmd = match action {
        Action::Start => "start",
        Action::Stop => "stop",
        Action::Restart => "restart",
        Action::Pause => "pause",
        Action::Unpause => "unpause",
        Action::Kill => "kill",
        Action::Remove => "rm --force",
        Action::RemoveImage => "rmi",
        Action::PullImage => "pull --quiet",
        Action::RemoveVolume => "volume rm",
        Action::RemoveNetwork => "network rm",
        Action::Prune => return Ok(ssh.exec("docker system prune --all --force").await?.ok()?.text()),
        Action::PruneImages => return Ok(ssh.exec("docker image prune --force").await?.ok()?.text()),
    };
    Ok(ssh.exec(&format!("docker {cmd} {}", checked(target)?)).await?.ok()?.text())
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StackAction {
    Up,
    Stop,
    Restart,
    Pull,
    Down,
}

/// Runs Compose with the same files and folder that created the project.
pub async fn stack(ssh: &Ssh, project: &str, action: StackAction) -> Result<String> {
    let p = checked(project)?;
    let filter = q(&format!("label=com.docker.compose.project={project}"));
    let ids = ssh
        .exec(&format!("docker ps --all --quiet --filter {filter} | head -n 1 | xargs -r docker inspect"))
        .await?
        .ok()?;
    let found: Vec<Value> = serde_json::from_slice(&ids.stdout).unwrap_or_default();
    let label = |k: &str| found.first().and_then(|c| c["Config"]["Labels"][k].as_str()).unwrap_or("").to_string();
    let (dir, files) = (label(LABEL_DIR), label(LABEL_FILES));
    if dir.is_empty() {
        return Err(AppError::new(Code::NotFound, format!("The folder of project {project} is unknown")));
    }
    let args: String = files.split(',').filter(|f| !f.is_empty()).map(|f| format!(" -f {}", q(f))).collect();
    let verb = match action {
        StackAction::Up => "up --detach",
        StackAction::Stop => "stop",
        StackAction::Restart => "restart",
        StackAction::Pull => "pull --quiet",
        StackAction::Down => "down",
    };
    let out = ssh.exec(&format!("cd {} && docker compose -p {p}{args} {verb} 2>&1", q(&dir))).await?;
    let text = out.text();
    if out.code != 0 {
        return Err(AppError::new(Code::Remote, text.trim().to_string()));
    }
    Ok(text)
}

pub async fn inspect(ssh: &Ssh, target: &str) -> Result<Value> {
    let out = ssh.exec(&format!("docker inspect {}", checked(target)?)).await?.ok()?;
    let mut v: Vec<Value> = serde_json::from_slice(&out.stdout)?;
    v.pop().ok_or_else(|| AppError::new(Code::NotFound, "Not found"))
}

pub fn shell_command(container: &str) -> Result<String> {
    let inner = q("command -v bash >/dev/null 2>&1 && exec bash; exec sh");
    Ok(format!("exec docker exec -it {} sh -c {inner}", checked(container)?))
}

#[derive(Debug, Serialize)]
pub struct Logs {
    /// Time and text of each line, oldest first.
    pub lines: Vec<(String, String)>,
    /// The period has older lines, which a larger `tail` would bring.
    pub more: bool,
    /// Older lines were left out because of their size, so a larger `tail` brings nothing.
    pub cut: bool,
}

const MAX_LOGS: usize = 8 * 1024 * 1024;

/// The last `tail` lines. `since` is a time, a period such as `6h`, or empty for everything.
pub async fn logs(ssh: &Ssh, container: &str, since: &str, tail: usize) -> Result<Logs> {
    let name = checked(container)?;
    if !since.chars().all(|c| c.is_ascii_digit() || "hmTZ:.+-".contains(c)) || since.starts_with('-') {
        return Err(AppError::new(Code::Invalid, format!("Invalid time: {since}")));
    }
    let since = if since.is_empty() { String::new() } else { format!(" --since {}", q(since)) };
    let tail = tail.clamp(1, 20_000);
    let out =
        ssh.exec(&format!("docker logs --timestamps --tail {tail}{since} {name} 2>&1 | tail -c {MAX_LOGS}")).await?;
    let cut = out.stdout.len() >= MAX_LOGS;
    let text = out.ok()?.text();
    // Anything without a time is an error of Docker, or half a line when the text was cut.
    let mut lines: Vec<_> = text
        .split('\n')
        .filter_map(|l| {
            let (at, rest) = l.split_once(' ').unwrap_or((l, ""));
            let timed = at.len() >= 20 && at.as_bytes()[4] == b'-' && at.as_bytes()[10] == b'T';
            timed.then(|| (at.to_string(), plain(rest.as_bytes())))
        })
        .collect();
    if lines.is_empty() && !text.trim().is_empty() {
        return Err(AppError::new(Code::Remote, text.trim().to_string()));
    }
    // Normal and error output arrive by separate ways and can be out of order.
    lines.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(Logs { more: lines.len() >= tail, cut, lines })
}

pub(crate) async fn inspect_all(ssh: &Ssh) -> Result<Vec<Value>> {
    let out = ssh
        .exec("ids=$(docker ps --all --quiet) || exit 1; [ -z \"$ids\" ] && echo '[]' || docker inspect $ids")
        .await?;
    // Exit code 1 with output means a container disappeared between both commands.
    if out.stdout.is_empty() {
        out.ok()?;
        return Ok(vec![]);
    }
    Ok(serde_json::from_slice(&out.stdout)?)
}

pub struct Inventory {
    pub definitions: Vec<(String, Value)>,
    pub compose_files: BTreeSet<String>,
    pub project_dirs: BTreeSet<String>,
}

fn name_of(c: &Value) -> String {
    c["Name"].as_str().unwrap_or("unknown").trim_start_matches('/').to_string()
}

/// Everything needed to recreate the containers. Volatile state is left out so that an
/// unchanged container never looks modified.
pub async fn inventory(ssh: &Ssh) -> Result<Inventory> {
    let mut inv = Inventory { definitions: vec![], compose_files: BTreeSet::new(), project_dirs: BTreeSet::new() };
    for c in inspect_all(ssh).await? {
        let label = |k: &str| c["Config"]["Labels"][k].as_str().unwrap_or("");
        inv.compose_files.extend(label(LABEL_FILES).split(',').filter(|f| f.starts_with('/')).map(String::from));
        if label(LABEL_DIR).starts_with('/') && label(LABEL_DIR) != "/" {
            inv.project_dirs.insert(label(LABEL_DIR).to_string());
        }
        let networks: Map<String, Value> = c["NetworkSettings"]["Networks"]
            .as_object()
            .map(|n| n.iter().map(|(k, v)| (k.clone(), json!({ "IPAMConfig": v["IPAMConfig"] }))).collect())
            .unwrap_or_default();
        // Docker lists them in any order, which would look like a change.
        let mut mounts = c["Mounts"].as_array().cloned().unwrap_or_default();
        mounts.sort_by_key(|m| m["Destination"].as_str().unwrap_or("").to_string());
        let def = json!({
            "Name": name_of(&c), "Image": c["Config"]["Image"], "Config": c["Config"], "HostConfig": c["HostConfig"],
            "Mounts": mounts, "Networks": networks,
        });
        inv.definitions.push((format!("/docker-definitions/containers/{}.json", name_of(&c)), def));
    }
    for (what, fields) in [
        ("network", &["Name", "Driver", "IPAM", "Internal", "Options", "Labels"][..]),
        ("volume", &["Name", "Driver", "Options", "Labels"][..]),
    ] {
        let out = ssh.exec(&format!("docker {what} ls --quiet | xargs -r docker {what} inspect")).await?.ok()?;
        let mut all: Vec<Value> = if out.stdout.is_empty() { vec![] } else { serde_json::from_slice(&out.stdout)? };
        all.sort_by_key(|v| v["Name"].as_str().unwrap_or("").to_string());
        let slim: Vec<Value> = all
            .iter()
            .map(|v| Value::Object(fields.iter().map(|f| (f.to_string(), v[*f].clone())).collect()))
            .collect();
        inv.definitions.push((format!("/docker-definitions/{what}s.json"), Value::Array(slim)));
    }
    Ok(inv)
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct PgContainer {
    pub container: String,
    pub image: String,
    pub running: bool,
    pub user: String,
    pub dbname: String,
    pub has_password: bool,
    #[serde(skip)]
    pub password: Option<String>,
}

fn as_postgres(c: &Value) -> Option<PgContainer> {
    let env = |k: &str| {
        c["Config"]["Env"]
            .as_array()?
            .iter()
            .find_map(|e| e.as_str()?.strip_prefix(k)?.strip_prefix('='))
            .map(String::from)
    };
    let image = c["Config"]["Image"].as_str().unwrap_or("").to_string();
    // The official image and its derivatives (PostGIS, TimescaleDB, pgvector) define PG_MAJOR or PGDATA.
    if env("PG_MAJOR").is_none() && env("PGDATA").is_none() {
        return None;
    }
    let user = env("POSTGRES_USER").filter(|s| !s.is_empty()).unwrap_or_else(|| "postgres".into());
    let password = env("POSTGRES_PASSWORD").filter(|s| !s.is_empty());
    Some(PgContainer {
        container: name_of(c),
        image,
        running: c["State"]["Running"].as_bool().unwrap_or(false),
        dbname: env("POSTGRES_DB").filter(|s| !s.is_empty()).unwrap_or_else(|| user.clone()),
        user,
        has_password: password.is_some(),
        password,
    })
}

/// PostgreSQL containers with the access data found in their environment.
pub async fn find_postgres(ssh: &Ssh) -> Result<Vec<PgContainer>> {
    Ok(inspect_all(ssh).await?.iter().filter_map(as_postgres).collect())
}

/// Address of a container as seen from the server.
pub async fn container_ip(ssh: &Ssh, container: &str) -> Result<String> {
    let c = inspect(ssh, container).await?;
    if !c["State"]["Running"].as_bool().unwrap_or(false) {
        return Err(AppError::new(Code::Remote, format!("The container {container} is not running")));
    }
    let ip = c["NetworkSettings"]["Networks"]
        .as_object()
        .and_then(|n| n.values().find_map(|v| v["IPAddress"].as_str().filter(|s| !s.is_empty())))
        .unwrap_or("127.0.0.1");
    Ok(ip.to_string())
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct HostInfo {
    pub os: String,
    pub uptime_s: u64,
    pub cpus: u32,
    pub load: f64,
    pub mem_total: u64,
    pub mem_used: u64,
    pub disk_total: u64,
    pub disk_used: u64,
    pub docker: Option<String>,
}

pub async fn host_info(ssh: &Ssh) -> Result<HostInfo> {
    let script = r#"[ -r /etc/os-release ] && . /etc/os-release; echo "os=${PRETTY_NAME:-$(uname -s)}"
echo "uptime=$(cut -d. -f1 /proc/uptime)"; echo "cpus=$(nproc)"; echo "load=$(cut -d' ' -f1 /proc/loadavg)"
awk '/^MemTotal/{print "mt="$2} /^MemAvailable/{print "ma="$2}' /proc/meminfo
df -P -k / | awk 'NR==2{print "dt="$(NF-4); print "du="$(NF-3)}'
echo "docker=$(docker version --format '{{.Server.Version}}' 2>/dev/null)""#;
    let text = ssh.exec(script).await?.ok()?.text();
    let get = |k: &str| text.lines().find_map(|l| l.strip_prefix(k)?.strip_prefix('=')).unwrap_or("").to_string();
    let kb = |k: &str| get(k).parse::<u64>().unwrap_or(0) * 1024;
    Ok(HostInfo {
        os: get("os"),
        uptime_s: get("uptime").parse().unwrap_or(0),
        cpus: get("cpus").parse().unwrap_or(0),
        load: get("load").parse().unwrap_or(0.0),
        mem_total: kb("mt"),
        mem_used: kb("mt").saturating_sub(kb("ma")),
        disk_total: kb("dt"),
        disk_used: kb("du"),
        docker: Some(get("docker")).filter(|s| !s.is_empty()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_cannot_become_options_or_shell_code() {
        assert!(checked("web-1").is_ok() && checked("ghcr.io/a/b:1@sha256:ab").is_ok());
        for bad in ["", "-f", "a;b", "a b", "$(x)", "--all"] {
            assert!(checked(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn postgres_access_comes_from_the_container_environment() {
        let c = json!({"Name": "/db", "State": {"Running": true}, "Config": {"Image": "postgres:16",
            "Env": ["POSTGRES_USER=app", "POSTGRES_PASSWORD=a=b", "PG_MAJOR=16"]}});
        let p = as_postgres(&c).unwrap();
        assert_eq!((p.user.as_str(), p.dbname.as_str(), p.password.as_deref()), ("app", "app", Some("a=b")));
        assert!(as_postgres(&json!({"Name": "/web", "Config": {"Image": "nginx", "Env": []}})).is_none());
    }
}
