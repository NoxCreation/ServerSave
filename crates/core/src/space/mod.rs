//! What takes the space of a server, and the cleaning of what is known to be junk. The screen only names
//! categories: which files and packages go is decided here, twice, before and during the cleaning.
mod clean;
mod junk;

pub use junk::{Item, Junk, Used};

use crate::{
    engine::Engine,
    error::{AppError, Code, Result},
    remote::checked,
    ssh::{q, Ssh},
    work::{plain, say, told, Desk, Fault, Said, Shared, NOT_ROOT, START},
};
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    sync::{Arc, LazyLock, Mutex},
};
use tokio_util::sync::CancellationToken;

const READ: &str = include_str!("read.sh");
const SCAN: &str = include_str!("scan.sh");
const MOUNTS: &str = include_str!("mounts.sh");
/// Things of one folder that are shown.
const MAX_ENTRIES: usize = 2000;
const MAX_BIG: usize = 60;
/// From here a file counts as big, in KiB.
const BIG_FILE: u64 = 20 * 1024;

pub type Work = crate::work::Work<Action>;

/// Where everything lives and from when it is old. Tests change it.
#[derive(Debug, Clone)]
pub struct Place {
    /// Goes before every path. Empty on a real server.
    pub root: String,
    pub proc: String,
    /// Days since a temporary file was written, and minutes since it was read or changed in any way.
    pub days: u32,
    pub changed: u32,
    /// From here a log is emptied, in KiB: one of the system and one of a container.
    pub big_log: u64,
    pub container_log: u64,
}
impl Default for Place {
    fn default() -> Self {
        let (root, proc) = (String::new(), "/proc".into());
        Self { root, proc, days: 10, changed: 10 * 1440, big_log: 100 * 1024, container_log: 50 * 1024 }
    }
}

/// The only things that are ever cleaned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Packages,
    Journal,
    OldLogs,
    BigLogs,
    DockerLogs,
    Temporary,
    Dumps,
    Kernels,
    Unused,
    UserCaches,
    BuildCache,
    Images,
    Copies,
}
impl Kind {
    pub const ALL: [Kind; 13] = [
        Kind::Packages,
        Kind::Journal,
        Kind::OldLogs,
        Kind::BigLogs,
        Kind::DockerLogs,
        Kind::Temporary,
        Kind::Dumps,
        Kind::Kernels,
        Kind::Unused,
        Kind::UserCaches,
        Kind::BuildCache,
        Kind::Images,
        Kind::Copies,
    ];
    fn word(self) -> String {
        serde_json::to_value(self).ok().and_then(|v| v.as_str().map(String::from)).unwrap_or_default()
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Disk {
    pub path: String,
    pub device: String,
    pub format: String,
    pub size: u64,
    pub used: u64,
    pub free: u64,
    /// Full for who is not root, as `df` counts it.
    pub percent: f64,
    /// How many of the files that it admits exist. Missing when it has no limit.
    pub files: Option<f64>,
}

/// A deleted file that still takes space, because a program has it open.
#[derive(Debug, Clone, Serialize)]
pub struct Gone {
    pub path: String,
    pub bytes: u64,
    pub program: String,
    pub pid: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct Overview {
    pub root: bool,
    pub disks: Vec<Disk>,
    pub gone: Vec<Gone>,
    /// Missing without Docker, or when it does not answer.
    pub docker: Option<Vec<Used>>,
    pub notes: Vec<Said>,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Sort {
    Folder,
    File,
    Link,
    Other,
}

#[derive(Debug, Clone, Serialize)]
pub struct Entry {
    pub name: String,
    pub kind: Sort,
    /// Missing in a folder that there was no time to measure.
    pub bytes: Option<u64>,
    /// Another disk begins there, and its size is not of this one.
    pub other_disk: bool,
    pub hint: Option<Said>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Folder {
    pub path: String,
    pub entries: Vec<Entry>,
    /// What is left out of the list, because there is too much.
    pub more: usize,
    /// Not everything was measured in time.
    pub partial: bool,
    pub hint: Option<Said>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Big {
    pub path: String,
    pub bytes: u64,
    /// Last change, in seconds since 1970.
    pub at: i64,
    pub hint: Option<Said>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Biggest {
    pub files: Vec<Big>,
    pub partial: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct Scan {
    /// What a cleaning refers to. The lists stay here.
    pub id: String,
    pub junk: Vec<Junk>,
    pub notes: Vec<Said>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Action {
    /// What the user saw in the scan `scan`, only of these kinds.
    Clean { scan: String, kinds: Vec<Kind> },
}

/// `Filesystem Type 1024-blocks Used Available Capacity Mounted on`
fn disks(sizes: &str, inodes: &str) -> Vec<Disk> {
    const NOT_DISKS: [&str; 9] =
        ["tmpfs", "devtmpfs", "overlay", "squashfs", "efivarfs", "ramfs", "iso9660", "fuse.lxcfs", "udf"];
    let rows = |text: &str| -> Vec<Vec<String>> {
        let row = |l: &str| {
            let mut w: Vec<String> = vec![];
            let mut rest = l.trim_start();
            for _ in 0..6 {
                let (a, b) = rest.split_once(char::is_whitespace)?;
                w.push(a.into());
                rest = b.trim_start();
            }
            // The path is the last one and can have spaces.
            w.push(rest.into());
            Some(w)
        };
        text.lines().skip(1).filter_map(row).collect()
    };
    let files: HashMap<String, f64> = rows(inodes)
        .into_iter()
        .filter_map(|r| {
            Some((r[6].clone(), r[3].parse::<f64>().ok()? / r[2].parse::<f64>().ok().filter(|t| *t > 0.0)?))
        })
        .collect();
    let mut all: Vec<Disk> = vec![];
    for r in rows(sizes) {
        let kb = |i: usize| r[i].parse::<u64>().unwrap_or(0) * 1024;
        let (size, used, free) = (kb(2), kb(3), kb(4));
        // The same disk can be mounted in several places. The first one is the shortest.
        if size == 0 || NOT_DISKS.contains(&r[1].as_str()) || all.iter().any(|d| d.device == r[0]) {
            continue;
        }
        let percent = used as f64 * 100.0 / (used + free).max(1) as f64;
        let files = files.get(&r[6]).map(|f| f * 100.0);
        all.push(Disk {
            path: r[6].clone(),
            device: r[0].clone(),
            format: r[1].clone(),
            size,
            used,
            free,
            percent,
            files,
        });
    }
    all
}

pub async fn overview(ssh: &Ssh, place: &Place) -> Result<Overview> {
    let out = ssh.exec(&format!("proc={}\n{READ}", q(&place.proc))).await?.ok()?.text();
    let lines: Vec<Vec<&str>> = out.lines().map(|l| l.split(' ').collect()).collect();
    let value = |k: &str| lines.iter().find(|l| l[0] == k).and_then(|l| l.get(1)).map(|v| plain(v));
    let root = value("root").is_some();
    let mut notes = vec![];
    if !root {
        notes.push(say("Without root, folders of other users are not measured and nothing can be cleaned. Turn on sudo in the settings of this server.", &[]));
    }
    let all = disks(&value("disks").unwrap_or_default(), &value("inodes").unwrap_or_default());
    if all.is_empty() {
        notes.push(say("The disks of this server could not be read", &[]));
    }
    if let Some(why) = value("failed") {
        notes.push(say("Docker does not answer, so what it uses is not known: {0}", &[why.trim()]));
    }
    let gone = lines.iter().filter_map(|l| match l[..] {
        ["gone", blocks, pid, program, path] => Some(Gone {
            bytes: blocks.parse::<u64>().ok()? * 512,
            pid: pid.parse().ok()?,
            program: plain(program).trim().into(),
            path: plain(path).trim_end_matches('\n').trim_end_matches(" (deleted)").into(),
        }),
        _ => None,
    });
    Ok(Overview {
        root,
        disks: all,
        gone: gone.collect(),
        docker: value("docker").map(|t| junk::docker_use(&t)),
        notes,
    })
}

/// A word about a path that nobody should delete by hand.
fn hint(path: &str) -> Option<Said> {
    let under =
        |all: &[&str]| all.iter().any(|b| path == *b || path.strip_prefix(b).is_some_and(|r| r.starts_with('/')));
    let text = if under(&["/var/lib/docker", "/var/lib/containerd"]) {
        "Docker keeps its images, containers and volumes here. Clean it from Docker, never by hand."
    } else if under(&[
        "/var/lib/mysql",
        "/var/lib/mariadb",
        "/var/lib/postgresql",
        "/var/lib/pgsql",
        "/var/lib/mongodb",
        "/var/lib/mongo",
        "/var/lib/redis",
    ]) {
        "Data of a database. Deleting files here breaks it."
    } else if under(&["/var/mail", "/var/spool/mail", "/var/vmail"]) {
        "Mail of the users"
    } else if under(&["/var/log/journal"]) {
        "Log of the system. It is made smaller in Cleaning."
    } else if under(&["/swapfile", "/swap.img", "/swap"]) {
        "Memory on disk (swap). The server uses it when its memory is full."
    } else if under(&["/usr", "/boot", "/lib", "/lib64", "/bin", "/sbin", "/etc"]) {
        "Part of the system. Remove programs with its packages, not by hand."
    } else {
        return None;
    };
    Some(say(text, &[]))
}

/// Readings that can be stopped, by the identifier that the window gave them.
static STOPS: LazyLock<Mutex<HashMap<String, CancellationToken>>> = LazyLock::new(Mutex::default);

pub fn cancel(id: &str) {
    if let Some(s) = STOPS.lock().unwrap().get(id) {
        s.cancel();
    }
}

struct Stop(String);
impl Stop {
    fn new(id: &str) -> (Self, CancellationToken) {
        let token = CancellationToken::new();
        STOPS.lock().unwrap().insert(id.into(), token.clone());
        (Self(id.into()), token)
    }
}
impl Drop for Stop {
    fn drop(&mut self) {
        STOPS.lock().unwrap().remove(&self.0);
    }
}

/// Runs `body` for at most `seconds`, with a zero byte every little while. When nobody takes it any more, the
/// server notices and stops the work. The answer is whether it had time to end, and what it wrote.
async fn patient(ssh: &Ssh, body: &str, seconds: u32, stop: &CancellationToken) -> Result<(bool, Vec<u8>)> {
    let script = format!(
        r#"trap '' HUP PIPE; LC_ALL=C; export LC_ALL
w=$(mktemp -d) || exit 1; trap 'rm -rf "$w"' EXIT
command -v timeout >/dev/null 2>&1 || {{ echo "timeout is not installed there" >&2; exit 1; }}
timeout -k 2 {seconds} sh -c {} > "$w/out" 2> "$w/err" < /dev/null & pid=$!
while kill -0 $pid 2>/dev/null; do
  sleep 0.3 2>/dev/null || sleep 1
  if ! printf '\0' 2>/dev/null; then kill $pid 2>/dev/null; wait $pid; exit 1; fi
done
wait $pid; c=$?; cat "$w/out"
if [ $c = 124 ] || [ $c = 137 ]; then exit 124; fi
if [ $c != 0 ] && [ ! -s "$w/out" ]; then head -c 2000 "$w/err" >&2; exit $c; fi
exit 0"#,
        q(body)
    );
    let mut all = Vec::new();
    let r = ssh
        .exec_stream(&script, Bytes::new(), |b| {
            all.extend_from_slice(&b);
            std::future::ready(if stop.is_cancelled() {
                Err(AppError::new(Code::Invalid, "It was stopped"))
            } else {
                Ok(())
            })
        })
        .await?;
    let start = all.iter().position(|b| *b != 0).unwrap_or(all.len());
    match r {
        (0, _) => Ok((true, all.split_off(start))),
        (124, _) => Ok((false, all.split_off(start))),
        (80, _) => Err(AppError::new(Code::NotFound, "That folder is no longer on the server")),
        (81, _) => Err(AppError::new(Code::Invalid, "It is a link to another place. Open that place itself.")),
        (_, e) => Err(AppError::new(Code::Remote, e.trim().to_string())),
    }
}

fn enter(path: &str) -> Result<(String, String)> {
    let path = checked(path)?;
    let go = format!("d={}; if [ -L \"$d\" ]; then exit 81; fi; cd -P -- \"$d\" || exit 80\n", q(&path));
    Ok((path, go))
}

/// What is directly inside a folder, with the size of everything below each thing. Other disks are not entered.
pub async fn folder(ssh: &Ssh, path: &str, id: &str) -> Result<Folder> {
    let (path, go) = enter(path)?;
    // One `du` for each folder, so what was measured before the end of the time is not lost.
    let body = format!(
        r#"{go}dev=$(stat -c %d .); export dev
find . -mindepth 1 -maxdepth 1 -printf 'e %y %D %b %f\0' 2>/dev/null
find . -mindepth 1 -maxdepth 1 -type d -exec sh -c 'for d do if [ "$(stat -c %d "$d")" = "$dev" ]; then du -xsk0 "$d" 2>/dev/null; fi; done' sh {{}} +
printf 'dev %s\0' "$dev""#
    );
    let (_stop, token) = Stop::new(id);
    let (whole, out) = patient(ssh, &body, 25, &token).await?;
    Ok(read_folder(path, whole, &out))
}

fn read_folder(path: String, whole: bool, out: &[u8]) -> Folder {
    let mut entries: Vec<(String, Entry)> = vec![];
    let mut sizes: HashMap<String, u64> = HashMap::new();
    for r in out.split(|b| *b == 0).map(String::from_utf8_lossy) {
        if let Some((kb, name)) = r.split_once("\t./") {
            sizes.extend(kb.parse::<u64>().ok().map(|kb| (name.to_string(), kb * 1024)));
        } else if let ["e", kind, dev, blocks, name] = r.splitn(5, ' ').collect::<Vec<_>>()[..] {
            let kind = match kind {
                "d" => Sort::Folder,
                "f" => Sort::File,
                "l" => Sort::Link,
                _ => Sort::Other,
            };
            let bytes = blocks.parse::<u64>().ok().filter(|_| kind != Sort::Folder).map(|b| b * 512);
            let hint = hint(&format!("{}/{name}", path.trim_end_matches('/')));
            entries.push((dev.into(), Entry { name: name.into(), kind, bytes, other_disk: false, hint }));
        }
    }
    // Most of what is inside is on the same disk as the folder. It is told apart by what was measured.
    let own =
        String::from_utf8_lossy(out).split('\0').filter_map(|r| r.strip_prefix("dev ")).next_back().map(String::from);
    let own = own.or_else(|| entries.iter().find(|e| sizes.contains_key(&e.1.name)).map(|e| e.0.clone()));
    let mut entries: Vec<Entry> = entries
        .into_iter()
        .map(|(dev, mut e)| {
            e.other_disk = own.as_ref().is_some_and(|o| *o != dev);
            if e.kind == Sort::Folder {
                e.bytes = sizes.get(&e.name).copied();
            }
            e
        })
        .collect();
    let partial = !whole || entries.iter().any(|e| e.bytes.is_none() && !e.other_disk);
    // What could not be measured goes first, because it can be the biggest.
    entries.sort_by(|a, b| {
        let key = |e: &Entry| (e.other_disk, e.bytes.is_some(), std::cmp::Reverse(e.bytes));
        key(a).cmp(&key(b)).then_with(|| a.name.cmp(&b.name))
    });
    let more = entries.len().saturating_sub(MAX_ENTRIES);
    entries.truncate(MAX_ENTRIES);
    Folder { hint: hint(&path), path, entries, more, partial }
}

/// The biggest files below a folder, without entering other disks.
pub async fn biggest(ssh: &Ssh, path: &str, id: &str) -> Result<Biggest> {
    let (_, go) = enter(path)?;
    let body = format!("{go}find \"$PWD\" -xdev -type f -size +{BIG_FILE}k -printf '%b %T@ %p\\0' 2>/dev/null");
    let (_stop, token) = Stop::new(id);
    let (whole, out) = patient(ssh, &body, 45, &token).await?;
    let mut files: Vec<Big> = vec![];
    for r in out.split(|b| *b == 0).map(String::from_utf8_lossy) {
        if let [blocks, at, path] = r.splitn(3, ' ').collect::<Vec<_>>()[..] {
            let at = at.split('.').next().and_then(|s| s.parse().ok()).unwrap_or(0);
            let bytes = blocks.parse::<u64>().unwrap_or(0) * 512;
            let path = if let Some(p) = path.strip_prefix("//") { format!("/{p}") } else { path.into() };
            files.push(Big { hint: hint(&path), path, bytes, at });
        }
    }
    files.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.path.cmp(&b.path)));
    files.truncate(MAX_BIG);
    Ok(Biggest { files, partial: !whole })
}

type Kept = (String, Vec<Junk>);
/// The last scan of each server: what a cleaning is allowed to take.
static SCANS: LazyLock<Mutex<HashMap<String, Kept>>> = LazyLock::new(Mutex::default);

fn address(engine: &Engine, server: &str) -> Result<String> {
    let config = engine.config();
    let s = config.server(server)?;
    Ok(format!("{}:{}", s.host.to_lowercase(), s.port))
}

/// Looks for junk of these kinds, without changing anything.
async fn look(ssh: &Ssh, place: &Place, kinds: &[Kind]) -> std::result::Result<(Vec<Junk>, Vec<Said>), Fault> {
    let want: Vec<String> = kinds.iter().map(|k| k.word()).collect();
    let script = format!(
        "{START}root={} proc={} want={} days={} changed={} big={} box={}\n{SCAN}",
        q(&place.root),
        q(&place.proc),
        q(&want.join(" ")),
        place.days,
        place.changed,
        place.big_log,
        place.container_log
    );
    let out = ssh.exec(&script).await?;
    if out.code == NOT_ROOT {
        return Err(crate::work::no_root());
    }
    let raw = junk::Raw::read(&out.ok()?.stdout);
    let mut all = junk::decide(&raw, kinds);
    if let Some(k) = all.iter_mut().find(|j| j.kind == Kind::Kernels) {
        // dnf could take something else with them.
        let names = k.items.iter().map(|i| q(&i.key)).collect::<Vec<_>>().join(" ");
        let out = ssh.exec(&format!("LC_ALL=C; export LC_ALL; PATH=\"$PATH:/usr/bin:/usr/sbin\"; timeout 90 dnf --disablerepo='*' --assumeno remove {names} 2>&1")).await?;
        let sorted = |mut v: Vec<String>| {
            v.sort();
            v
        };
        let asked = sorted(k.items.iter().map(|i| i.key.clone()).collect());
        let told = junk::dnf_table(&out.text()).map(|t| sorted(t.into_iter().map(|i| i.key).collect()));
        if told.as_ref() != Some(&asked) {
            k.why_not = Some(say("dnf would remove something else with the old kernels, so they are not touched. Look at them in the terminal.", &[]));
        }
    }
    let mut notes = vec![];
    if raw.blind() {
        notes.push(say("The server did not say which folders are mounted, so none of its files is offered", &[]));
    }
    if let Some(why) = junk::docker_failed(&raw) {
        notes.push(say("Docker does not answer, so what it uses is not known: {0}", &[why.trim()]));
    }
    Ok((all, notes))
}

/// Measures everything that can be cleaned and remembers it for the cleaning.
pub async fn scan(engine: &Engine, server: &str, place: &Place) -> Result<Scan> {
    let ssh = engine.ssh(server).await?;
    let key = address(engine, server)?;
    let (junk, notes) = look(&ssh, place, &Kind::ALL).await?;
    let id = uuid::Uuid::new_v4().to_string();
    SCANS.lock().unwrap().insert(key, (id.clone(), junk.clone()));
    Ok(Scan { id, junk, notes })
}

static DESK: LazyLock<Desk<Action>> =
    LazyLock::new(|| Desk::new("There is already a cleaning under way on this server. Wait for it to end."));

type Task = (Shared<Action>, tokio::task::JoinHandle<()>);

fn begin(engine: &Arc<Engine>, server: &str, place: &Place, action: Action) -> Result<Task> {
    let Action::Clean { scan, kinds } = &action;
    let changed = || AppError::new(Code::Changed, "That list is no longer the last one. Look for junk again.");
    let key = address(engine, server)?;
    let mut chosen = {
        let all = SCANS.lock().unwrap();
        let (_, junk) = all.get(&key).filter(|s| s.0 == *scan).ok_or_else(changed)?;
        junk.iter().filter(|j| kinds.contains(&j.kind) && j.why_not.is_none()).cloned().collect::<Vec<_>>()
    };
    if chosen.is_empty() {
        return Err(AppError::new(Code::Invalid, "Choose something to clean"));
    }
    // Always in the same order, with what depends on the system at the end.
    chosen.sort_by_key(|j| Kind::ALL.iter().position(|k| *k == j.kind));
    let (e, s, p) = (engine.clone(), server.to_string(), place.clone());
    DESK.begin(engine, server, action, |tell| async move { clean::run(e, s, p, tell, chosen).await })
}

/// Starts a cleaning and answers at once.
pub fn start(engine: &Arc<Engine>, server: &str, place: &Place, action: Action) -> Result<Work> {
    let (work, _) = begin(engine, server, place, action)?;
    let now = work.lock().unwrap().clone();
    Ok(now)
}

/// Starts it and waits, telling everything.
pub async fn run(engine: &Arc<Engine>, server: &str, place: &Place, action: Action) -> Result<String> {
    told(begin(engine, server, place, action)?).await
}

pub fn work(engine: &Engine, server: &str) -> Result<Option<Work>> {
    DESK.work(engine, server)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disks_without_repeats_or_what_is_not_a_disk() {
        let sizes = "Filesystem Type 1024-blocks Used Available Capacity Mounted on\n\
            tmpfs tmpfs 100 1 99 1% /run\n/dev/sda1 ext4 1000 850 100 90% /\n/dev/sda1 ext4 1000 850 100 90% /var/lib/docker/x\n\
            overlay overlay 1000 850 100 90% /var/lib/docker/overlay2/a/merged\n/dev/sdb xfs 2000 0 2000 0% /mnt/my disk\nbroken line\n";
        let inodes = "Filesystem Type Inodes IUsed IFree IUse% Mounted on\n/dev/sda1 ext4 100 97 3 97% /\n/dev/sdb xfs 0 0 0 - /mnt/my disk\n";
        let all = disks(sizes, inodes);
        assert_eq!(all.iter().map(|d| d.path.as_str()).collect::<Vec<_>>(), ["/", "/mnt/my disk"]);
        assert!((all[0].percent - 89.47).abs() < 0.01 && all[0].files == Some(97.0) && all[0].free == 102400);
        assert_eq!(all[1].files, None);
        assert!(disks("", "").is_empty());
    }

    #[test]
    fn a_folder_with_strange_names_and_one_that_was_not_measured() {
        let out = b"e d 8 8 a b\0e f 8 16 line\nbreak\0e d 9 0 other\0e l 8 0 -rf\0e d 8 8 slow\0e d 8 8 docker\x005\t./a b\0dev 8\0";
        let f = read_folder("/var/lib".into(), true, out);
        let names: Vec<_> = f.entries.iter().map(|e| (e.name.as_str(), e.bytes, e.other_disk)).collect();
        assert_eq!(
            names,
            [
                ("docker", None, false),
                ("slow", None, false),
                ("line\nbreak", Some(8192), false),
                ("a b", Some(5120), false),
                ("-rf", Some(0), false),
                ("other", None, true)
            ]
        );
        assert!(f.partial && f.entries[0].hint.is_some() && f.hint.is_none());
        assert!(read_folder("/x".into(), true, b"").entries.is_empty());
    }

    #[test]
    fn hints_are_of_whole_names() {
        assert!(hint("/var/lib/docker/overlay2").is_some() && hint("/var/lib/dockers").is_none());
        assert!(hint("/usr").is_some() && hint("/home/usr").is_none() && hint("/").is_none());
    }

    #[test]
    fn paths_stay_inside_their_quotes() {
        for bad in ["relative", "/a/../b", "-rf", "/a\0b", ""] {
            assert!(enter(bad).is_err(), "{bad:?}");
        }
        assert!(enter("/a'; touch x; '").unwrap().1.contains(r"'/a'\''; touch x; '\'''"));
    }
}
