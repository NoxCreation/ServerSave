//! What counts as junk. The server only lists and measures; every file and package is accepted here, against
//! rules that nobody can change from the screen.
use super::Kind;
use crate::work::{say, Said};
use regex::bytes::Regex as Bytes;
use regex::Regex;
use serde::Serialize;
use std::{
    collections::{HashMap, HashSet},
    sync::LazyLock,
};

/// Files that one cleaning takes. The others wait for the next one.
const MAX_FILES: usize = 5000;
/// Copies of the same file that always stay, and the days that any copy stays.
const COPIES: usize = 3;
const COPY_DAYS: i64 = 30;
/// What the log of the system keeps.
pub const JOURNAL_KB: u64 = 200 * 1024;

/// A name that the rotation of logs writes: what was a log, and its number or date.
static ROTATED: LazyLock<Regex> = LazyLock::new(|| {
    let known = "messages|secure|maillog|cron|spooler|syslog|btmp|wtmp|dmesg|debug|faillog|mail|user|daemon|kern|mail\\.(?:info|warn|err)";
    let log = format!(r"(?:[^/]*[._-](?:log|err|out)|{known})");
    let mark = r"(?:\.[0-9]{1,3}|[-.][0-9]{8}(?:-[0-9]{1,10})?|\.old)";
    Regex::new(&format!(r"(?s)^(?:{log}{mark}(?:\.(?:gz|xz|bz2|zst))?|[^/]*\.log\.(?:gz|xz|bz2|zst))$"))
        .expect("valid pattern")
});
/// Logs that a program goes on writing.
static LIVE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?s)^(?:[^/]+[._-]log|messages|secure|maillog|cron|syslog|btmp)$").expect("valid pattern")
});
/// Binary logs and journals of databases look like rotated logs, and losing one breaks the database.
static DATA: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)bin|relay|redo|undo|(?:^|[^a-z])wal|ib_log|audit|sql|dump|backup").expect("valid pattern")
});
const NOT_LOGS: [&str; 13] = [
    "journal",
    "mysql",
    "mariadb",
    "postgresql",
    "pgsql",
    "mongodb",
    "redis",
    "clickhouse-server",
    "clickhouse",
    "couchdb",
    "cassandra",
    "elasticsearch",
    "audit",
];
/// Folders of /tmp that belong to something that runs, even when nothing of them is open now.
const NOT_TEMPORARY: [&str; 16] = [
    "systemd-private-",
    "snap-private-tmp",
    "snap.",
    ".X",
    ".ICE-unix",
    ".font-unix",
    ".Test-unix",
    ".XIM-unix",
    "ssh-",
    "tmux-",
    "screen",
    "dbus-",
    "pulse-",
    "hsperfdata_",
    "docker",
    "containerd",
];
static CONTAINER_LOG: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^/([0-9a-f]{64})/([0-9a-f]{64})-json\.log$").expect("valid pattern"));
static COPY: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?s)^([0-9]{8}-[0-9]{6})(?:-[0-9]{1,3})?(_.+)$").expect("valid pattern"));
static RETIRED: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?s)^(.+)\.([0-9]{8}-[0-9]{6})(?:-n[0-9]{1,3})?$").expect("valid pattern"));
/// Neither an option nor anything of the shell.
static PACKAGE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9][A-Za-z0-9+._:~^-]{0,200}$").expect("valid pattern"));
static IMAGE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9][A-Za-z0-9_./:@-]{0,300}$").expect("valid pattern"));
/// Packages that a server would miss. A list with one of them is not removed from here.
static NEEDED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?x)^(?:openssh(?:-server)?|sudo|systemd|dnf|rpm|apt|dpkg|glibc|libc6|bash|grub2?(?:-.*)?|NetworkManager|netplan\.io|firewalld|ufw|nftables|iptables
        |nginx(?:-.*)?|httpd|apache2|docker(?:-.*)?|containerd(?:\.io)?|podman|certbot(?:-.*)?|postfix|dovecot(?:-.*)?|bind9?|named
        |(?:postgresql|mysql|mariadb|mongodb-org|redis|valkey)(?:[-0-9.].*)?|php[0-9.]*(?:-fpm)?|nodejs|python3(?:\.[0-9]+)?|fail2ban|cronie|cron)$")
    .expect("valid pattern")
});

/// Something that will go, as the user sees it. The rest of the fields are for the server.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Item {
    pub name: String,
    pub bytes: u64,
    #[serde(skip)]
    pub key: String,
    /// The folder of its category. Between it and the file there can be no other mount.
    #[serde(skip)]
    pub base: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Junk {
    pub kind: Kind,
    /// Measured on the server.
    pub bytes: u64,
    pub items: Vec<Item>,
    /// What was found and does not fit in one cleaning.
    pub more: usize,
    /// What the server runs, when it is a program that cleans.
    pub command: Option<String>,
    /// Why it cannot be cleaned from here.
    pub why_not: Option<Said>,
}

impl Junk {
    fn new(kind: Kind) -> Self {
        Self { kind, bytes: 0, items: vec![], more: 0, command: None, why_not: None }
    }
    fn refused(kind: Kind, items: Vec<Item>, why: Said) -> Self {
        let bytes = items.iter().map(|i| i.bytes).sum();
        Self { items, bytes, why_not: Some(why), ..Self::new(kind) }
    }
}

/// `dev:inode blocks size time links path`
#[derive(Debug, Clone, PartialEq)]
struct File {
    id: String,
    bytes: u64,
    size: u64,
    time: i64,
    path: String,
    base: String,
}

impl File {
    fn read(record: &[u8]) -> Option<Self> {
        // A name that is not UTF-8 could not be sent back as it is, so it stays.
        let text = std::str::from_utf8(record).ok()?;
        let mut f = text.splitn(6, ' ');
        let (id, blocks, size) = (f.next()?.to_string(), f.next()?.parse::<u64>().ok()?, f.next()?.parse().ok()?);
        let time = f.next()?.split('.').next()?.parse().ok()?;
        let links: u64 = f.next()?.parse().ok()?;
        let path = f.next()?.to_string();
        let safe = path.starts_with('/') && !path.split('/').any(|p| p == "..");
        safe.then(|| File {
            id,
            bytes: if links > 1 { 0 } else { blocks * 512 },
            size,
            time,
            path,
            base: String::new(),
        })
    }
    fn name(&self) -> &str {
        self.path.rsplit('/').next().unwrap_or_default()
    }
    fn item(self) -> Item {
        Item {
            key: format!("{}:{}:{}", self.id, self.size, self.time),
            bytes: self.bytes,
            name: self.path,
            base: self.base,
        }
    }
}

/// The folders where the files of each section are looked for.
const BASES: [(&str, &[&str]); 5] = [
    ("temporary", &["/tmp", "/var/tmp"]),
    ("old_logs", &["/var/log"]),
    ("big_logs", &["/var/log"]),
    ("dumps", &["/var/crash", "/var/lib/systemd/coredump", "/var/lib/apport/coredump"]),
    ("copies", &["/var/backups/serversave", "/root/nginx-removed"]),
];
pub const PACKAGES: [&str; 4] = ["/var/cache/dnf", "/var/cache/libdnf5", "/var/cache/apt", "/var/cache/libapt5"];
pub const JOURNAL: [&str; 1] = ["/var/log/journal"];
/// The caches of each user, from its home.
const CACHES: [&str; 6] =
    [".npm/_cacache", ".cache/pip", ".cache/yarn", ".cache/composer", ".cache/go-build", ".cache/node-gyp"];

fn under(path: &str, folder: &str) -> bool {
    path.strip_prefix(folder.trim_end_matches('/')).is_some_and(|r| r.starts_with('/') && r.len() > 1)
}

/// `major:minor root target`, as the kernel writes them, with `\040` for a space.
struct Mount {
    disk: String,
    /// The folder of the disk that is seen there.
    of: String,
    at: String,
}

impl Mount {
    fn read(line: &str) -> Option<Self> {
        let mut part = line.split(' ');
        let (disk, of, at) = (part.next()?.to_string(), octal(part.next()?), octal(part.next()?));
        Some(Mount { disk, of, at })
    }
}

fn octal(text: &str) -> String {
    let (mut out, mut rest) = (vec![], text.as_bytes());
    while let Some(b) = rest.first() {
        let code = rest.get(1..4).and_then(|d| u8::from_str_radix(std::str::from_utf8(d).ok()?, 8).ok());
        let (byte, used) = code.filter(|_| *b == b'\\').map_or((*b, 1), |c| (c, 4));
        out.push(byte);
        rest = &rest[used..];
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// What `scan.sh` answered, by section.
pub struct Raw {
    sections: HashMap<String, Vec<Vec<u8>>>,
}

impl Raw {
    pub fn read(out: &[u8]) -> Self {
        let mut sections: HashMap<String, Vec<Vec<u8>>> = HashMap::new();
        let mut now = String::new();
        let mut parts = out.split(|b| *b == 0).peekable();
        while let Some(p) = parts.next() {
            // What comes after the last mark was cut in the middle.
            if parts.peek().is_none() {
                break;
            }
            static HEAD: LazyLock<Bytes> = LazyLock::new(|| Bytes::new(r"^=[a-z_]+$").expect("valid pattern"));
            if HEAD.is_match(p) {
                now = String::from_utf8_lossy(&p[1..]).into_owned();
                sections.entry(now.clone()).or_default();
            } else {
                sections.entry(now.clone()).or_default().push(p.to_vec());
            }
        }
        Self { sections }
    }
    fn texts(&self, section: &str) -> Vec<String> {
        let all = self.sections.get(section).into_iter().flatten();
        all.map(|p| String::from_utf8_lossy(p).into_owned()).collect()
    }
    fn files(&self, section: &str) -> Vec<File> {
        let (root, mounts) = (self.root(), self.mounts());
        let all = self.sections.get(section).into_iter().flatten().filter_map(|p| File::read(p));
        all.filter_map(|mut f| {
            f.base = if section == "docker_logs" {
                f.path[..f.path.rfind("/containers/")? + "/containers".len()].into()
            } else {
                let mut known = BASES.iter().find(|b| b.0 == section)?.1.iter().map(|b| format!("{root}{b}"));
                known.find(|b| under(&f.path, b))?
            };
            // A mount can be of the same disk, and then nothing else tells that what is inside is not from there.
            let other = |m: &Mount| under(&m.at, &f.base) && (m.at == f.path || under(&f.path, &m.at));
            (!mounts.is_empty() && !mounts.iter().any(other)).then_some(f)
        })
        .collect()
    }
    fn mounts(&self) -> Vec<Mount> {
        self.texts("mounts").iter().filter_map(|l| Mount::read(l)).collect()
    }
    /// Without the list of mounts it is not known whose the files are.
    pub fn blind(&self) -> bool {
        self.mounts().is_empty()
    }
    /// Whether something else is mounted in a folder or between it and `base`.
    fn mixed(&self, folder: &str, base: &str) -> bool {
        let other = |m: &Mount| under(&m.at, base) && (m.at == folder || under(folder, &m.at) || under(&m.at, folder));
        self.blind() || self.mounts().iter().any(other)
    }
    /// Folders of this server that are also mounted in another place.
    fn lent(&self) -> Vec<String> {
        let own = self.mounts();
        let all = self.texts("lent");
        let all = all.iter().filter_map(|l| Mount::read(l)).chain(self.mounts());
        let seen = |m: Mount| {
            let from = own.iter().filter(|h| h.disk == m.disk && (h.of == m.of || under(&m.of, &h.of)));
            let path =
                |h: &Mount| format!("{}{}", h.at.trim_end_matches('/'), &m.of[h.of.trim_end_matches('/').len()..]);
            from.map(path).collect::<Vec<_>>()
        };
        all.flat_map(seen).collect()
    }
    /// Why it is not known what is in use.
    fn unsure(&self, docker: bool) -> Option<Said> {
        let all = self.texts("unsure");
        if all.iter().any(|l| l == "unsure time") {
            return Some(say("There was no time to see which files are in use, so none of these is touched", &[]));
        }
        let why = all.iter().find_map(|l| l.strip_prefix("unsure docker")).filter(|_| docker)?;
        Some(say(
            "Docker does not answer, so it is not known which of these files its containers use: {0}",
            &[why.trim()],
        ))
    }
    fn value(&self, key: &str) -> Option<String> {
        let all = self.texts("values").into_iter().chain(self.texts("docker"));
        all.filter_map(|l| l.split_once(' ').filter(|(k, _)| *k == key).map(|(_, v)| v.to_string())).next()
    }
    fn number(&self, key: &str) -> u64 {
        self.value(key).and_then(|v| v.trim().parse().ok()).unwrap_or(0)
    }
    fn root(&self) -> String {
        self.texts("root").first().cloned().unwrap_or_default()
    }
}

fn chosen(kind: Kind, mut files: Vec<File>) -> Option<Junk> {
    files.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.path.cmp(&b.path)));
    let more = files.len().saturating_sub(MAX_FILES);
    files.truncate(MAX_FILES);
    let bytes = files.iter().map(|f| f.bytes).sum();
    let items: Vec<_> = files.into_iter().map(File::item).collect();
    (!items.is_empty()).then(|| Junk { bytes, items, more, ..Junk::new(kind) })
}

fn temporary(raw: &Raw, root: &str, open: &HashSet<String>) -> Vec<File> {
    let bases = [format!("{root}/tmp/"), format!("{root}/var/tmp/")];
    // What is directly inside, that is, the folder with everything it has.
    let first = |path: &str| {
        let b = bases.iter().find(|b| path.starts_with(b.as_str()))?;
        Some(format!("{b}{}", path[b.len()..].split('/').next()?))
    };
    let mounted = raw.mounts().into_iter().map(|m| m.at).chain(raw.lent());
    let held: HashSet<String> = raw.texts("held").into_iter().chain(mounted).filter_map(|p| first(&p)).collect();
    let mut all = raw.files("temporary");
    all.retain(|f| {
        let Some(top) = first(&f.path) else { return false };
        let name = top.rsplit('/').next().unwrap_or_default();
        !held.contains(&top) && !open.contains(&f.id) && !NOT_TEMPORARY.iter().any(|n| name.starts_with(n))
    });
    all
}

fn logs(raw: &Raw, root: &str, section: &str, rule: &Regex) -> Vec<File> {
    let base = format!("{root}/var/log/");
    let mut all = raw.files(section);
    all.retain(|f| {
        let Some(inner) = f.path.strip_prefix(&base) else { return false };
        let folders = inner.split('/').rev().skip(1);
        rule.is_match(f.name())
            && !DATA.is_match(f.name())
            && !folders.into_iter().any(|d| NOT_LOGS.contains(&d.to_ascii_lowercase().as_str()))
    });
    all
}

/// The copies that ServerSave left, except the last ones of each file. What the user put there has other names.
fn copies(raw: &Raw, root: &str, now: i64) -> Vec<File> {
    let mut by: HashMap<(bool, String), Vec<(String, File)>> = HashMap::new();
    for f in raw.files("copies") {
        let folder = &f.path[..f.path.len() - f.name().len()];
        let own = folder == format!("{root}/var/backups/serversave/");
        let found = if own {
            COPY.captures(f.name()).map(|c| (c[2].to_string(), c[1].to_string()))
        } else if folder == format!("{root}/root/nginx-removed/") {
            RETIRED.captures(f.name()).map(|c| (c[1].to_string(), c[2].to_string()))
        } else {
            None
        };
        if let Some((of, date)) = found {
            by.entry((own, of)).or_default().push((date, f));
        }
    }
    let mut old = vec![];
    for mut all in by.into_values() {
        all.sort_by(|a, b| (&b.0, &b.1.path).cmp(&(&a.0, &a.1.path)));
        old.extend(all.into_iter().skip(COPIES).map(|x| x.1).filter(|f| now - f.time > COPY_DAYS * 86400));
    }
    old
}

/// `1.2GB`, as Docker writes it: with decimal units.
pub fn docker_size(text: &str) -> u64 {
    let text = text.split_whitespace().next().unwrap_or_default();
    let at = text.find(|c: char| c.is_ascii_alphabetic()).unwrap_or(text.len());
    let by = match text[at..].to_ascii_lowercase().as_str() {
        "kb" => 1e3,
        "mb" => 1e6,
        "gb" => 1e9,
        "tb" => 1e12,
        _ => 1.0,
    };
    (text[..at].parse::<f64>().unwrap_or(0.0) * by) as u64
}

/// One use of Docker: images, containers, volumes or the cache of the builds.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Used {
    pub kind: String,
    pub count: u64,
    pub bytes: u64,
    pub free: u64,
}
pub fn docker_use(text: &str) -> Vec<Used> {
    let line = |l: &str| {
        let v: serde_json::Value = serde_json::from_str(l).ok()?;
        let of = |k: &str| v[k].as_str().map(String::from).unwrap_or_else(|| v[k].to_string());
        Some(Used {
            kind: v["Type"].as_str()?.into(),
            count: of("TotalCount").parse().unwrap_or(0),
            bytes: docker_size(&of("Size")),
            free: docker_size(&of("Reclaimable")),
        })
    };
    text.lines().filter_map(line).collect()
}

fn images(raw: &Raw) -> Option<Junk> {
    let used = raw.value("used")?;
    let used: HashSet<&str> = used.lines().map(str::trim).collect();
    let mut items = vec![];
    for l in raw.value("images")?.lines() {
        let [id, repository, tag, size] = l.split('|').collect::<Vec<_>>()[..] else { continue };
        if used.contains(id) {
            continue;
        }
        let tag = if tag == "<none>" || repository == "<none>" { id.into() } else { format!("{repository}:{tag}") };
        if IMAGE.is_match(&tag) && IMAGE.is_match(id) {
            let name =
                if tag == id { format!("<none> {}", id.trim_start_matches("sha256:").get(..12)?) } else { tag.clone() };
            // A tag can be given to another image, so what is compared has both.
            items.push(Item { name, bytes: docker_size(size), key: format!("{id} {tag}"), ..Item::default() });
        }
    }
    items.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.name.cmp(&b.name)));
    // Images share pieces, so their sizes do not add up. Docker knows what would really go.
    let free = docker_use(&raw.value("df")?).iter().find(|u| u.kind == "Images").map_or(0, |u| u.free);
    let bytes = free.min(items.iter().map(|i| i.bytes).sum());
    (!items.is_empty()).then(|| Junk {
        bytes,
        items,
        command: Some("docker image rm".into()),
        ..Junk::new(Kind::Images)
    })
}

/// What dnf says that it would remove, from the table of `--assumeno`: name, version and size.
/// `None` when it does not say it in a way that can be trusted.
pub fn dnf_table(text: &str) -> Option<Vec<Item>> {
    if text.lines().any(|l| l.trim() == "Nothing to do.") {
        return Some(vec![]);
    }
    let mut rows: Vec<Vec<&str>> = vec![];
    let mut inside = false;
    for l in text.lines() {
        let words = l.split_whitespace();
        let head = !l.starts_with(' ') && l.trim_end().ends_with(':');
        if head && l.starts_with("Removing") {
            inside = true;
        } else if head && ["Installing", "Upgrading", "Downgrading", "Reinstalling"].iter().any(|w| l.starts_with(w)) {
            return None;
        } else if l.trim().is_empty() || l.starts_with("Transaction Summary") {
            inside = false;
        } else if inside && l.starts_with("  ") {
            // A long name leaves the rest of its row for the next line.
            rows.last_mut().filter(|r| r.len() == 1)?.extend(words);
        } else if inside {
            rows.push(words.collect());
        }
    }
    let row = |r: Vec<&str>| {
        let [name, arch, version, _, size, ..] = r[..] else { return None };
        let by = match r.get(5).map(|u| u.trim_end_matches("iB").trim_end_matches('B').to_ascii_lowercase()).as_deref()
        {
            None | Some("") => 1.0,
            Some("k") => 1024.0,
            Some("m") => 1048576.0,
            Some("g") => 1073741824.0,
            _ => return None,
        };
        let key = format!("{name}-{}.{arch}", version.split_once(':').map_or(version, |v| v.1));
        let good = PACKAGE.is_match(name) && PACKAGE.is_match(&key);
        good.then_some(Item {
            bytes: (size.parse::<f64>().ok()? * by) as u64,
            name: format!("{name} {version}"),
            key,
            ..Item::default()
        })
    };
    let items = rows.into_iter().map(row).collect::<Option<Vec<_>>>()?;
    (!items.is_empty()).then_some(items)
}

/// What apt says that it would remove, from `-s`: `Remv name [version] ...`.
fn apt_list(text: &str, sizes: &str) -> Option<Vec<Item>> {
    let sizes: HashMap<&str, u64> = sizes
        .lines()
        .filter_map(|l| l.split_once(' '))
        .filter_map(|(n, s)| Some((n, s.trim().parse().ok()?)))
        .collect();
    let mut items = vec![];
    for l in text.lines() {
        let w: Vec<&str> = l.split_whitespace().collect();
        match w[..] {
            ["Inst" | "Conf", ..] => return None,
            ["Remv" | "Purg", name, ref rest @ ..] => {
                let plain = name.split(':').next().unwrap_or(name);
                if !PACKAGE.is_match(name) {
                    return None;
                }
                let version = rest.first().map(|v| v.trim_matches(['[', ']'])).unwrap_or_default();
                let bytes = sizes.get(plain).copied().unwrap_or(0) * 1024;
                items.push(Item {
                    name: format!("{name} {version}").trim().into(),
                    bytes,
                    key: name.into(),
                    ..Item::default()
                });
            }
            _ => {}
        }
    }
    // Its summary is always there. Without it, what came is not the answer that was expected.
    (!items.is_empty() || text.contains(" to remove ")).then_some(items)
}

fn unused(raw: &Raw) -> Option<Junk> {
    let (manager, text) = (raw.value("manager")?, raw.value("unused")?);
    let (list, command) = match manager.as_str() {
        "dnf" => (dnf_table(&text), "dnf autoremove"),
        _ => (apt_list(&text, &raw.value("sizes").unwrap_or_default()), "apt-get autoremove"),
    };
    let Some(mut items) = list else {
        let why = say("The list of packages could not be read, so nothing is removed: {0}", &[last_line(&text)]);
        return Some(Junk::refused(Kind::Unused, vec![], why));
    };
    items.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.name.cmp(&b.name)));
    if items.is_empty() {
        return None;
    }
    let running = raw.value("running").unwrap_or_default();
    let version = running.trim();
    if let Some(i) =
        items.iter().find(|i| !version.is_empty() && (i.name.contains(version) || i.key.ends_with(version)))
    {
        let why = say("The list has {0}, of the kernel that is running now. Restart the server first.", &[&i.name]);
        return Some(Junk::refused(Kind::Unused, items.clone(), why));
    }
    let name = |i: &Item| i.name.split([' ', ':']).next().unwrap_or_default().to_string();
    if let Some(n) = items.iter().map(name).find(|n| NEEDED.is_match(n)) {
        let why = say("The list has {0}, which this server probably needs. Mark it as installed by hand, or remove the others in the terminal.", &[&n]);
        return Some(Junk::refused(Kind::Unused, items, why));
    }
    let bytes = items.iter().map(|i| i.bytes).sum();
    Some(Junk { bytes, items, command: Some(command.into()), ..Junk::new(Kind::Unused) })
}

fn last_line(text: &str) -> &str {
    text.lines().rev().map(str::trim).find(|l| !l.is_empty()).unwrap_or("-")
}

/// Kernels of dnf that are neither the running one nor the two newest. On Debian and Ubuntu they are among
/// the unused packages.
fn kernels(raw: &Raw) -> Option<Junk> {
    const NAMES: [&str; 6] =
        ["kernel", "kernel-core", "kernel-modules", "kernel-modules-core", "kernel-modules-extra", "kernel-devel"];
    let text = raw.value("kernels")?;
    let all: Vec<(&str, &str, u64, u64)> = text
        .lines()
        .filter_map(|l| match l.split(' ').collect::<Vec<_>>()[..] {
            [name, version, at, size] if NAMES.contains(&name) => {
                Some((name, version, at.parse().ok()?, size.parse().ok()?))
            }
            _ => None,
        })
        .collect();
    let running = raw.value("running").unwrap_or_default();
    let running = running.trim();
    let mut versions: Vec<(u64, &str)> = all.iter().filter(|k| k.0 == "kernel-core").map(|k| (k.2, k.1)).collect();
    versions.sort();
    versions.reverse();
    // Without knowing which one runs, for example inside a container, none is old.
    if !versions.iter().any(|v| v.1 == running) {
        return None;
    }
    let old: HashSet<&str> = versions.iter().skip(2).map(|v| v.1).filter(|v| *v != running).collect();
    let mut items: Vec<Item> = all
        .iter()
        .filter(|k| old.contains(k.1))
        .map(|k| Item {
            name: format!("{} {}", k.0, k.1),
            bytes: k.3,
            key: format!("{}-{}", k.0, k.1),
            ..Item::default()
        })
        .filter(|i| PACKAGE.is_match(&i.key))
        .collect();
    items.sort_by(|a, b| a.name.cmp(&b.name));
    let bytes = items.iter().map(|i| i.bytes).sum();
    (!items.is_empty()).then(|| Junk { bytes, items, command: Some("dnf remove".into()), ..Junk::new(Kind::Kernels) })
}

/// Everything that can be cleaned, with the biggest first.
pub fn decide(raw: &Raw, kinds: &[Kind]) -> Vec<Junk> {
    let root = raw.root();
    let open: HashSet<String> = raw.texts("open").into_iter().collect();
    let now = raw.number("now") as i64;
    let program = |kind, kb: u64, name: &str, command: &str| {
        let item = Item { name: name.into(), bytes: kb * 1024, ..Item::default() };
        (kb > 0).then(|| Junk { bytes: kb * 1024, items: vec![item], command: Some(command.into()), ..Junk::new(kind) })
    };
    // What nobody could look at is not junk, and is not told as if there were none.
    let sure = |kind, found: Option<Junk>, docker: bool| match (found, raw.unsure(docker)) {
        (Some(_), Some(why)) => Some(Junk::refused(kind, vec![], why)),
        (found, _) => found,
    };
    let apart = |kind, found: Option<Junk>, folders: &[&str]| {
        let mixed = folders.iter().any(|f| raw.mixed(&format!("{root}{f}"), &format!("{root}/var")));
        match found {
            Some(_) if raw.blind() => None,
            Some(j) if mixed => {
                let why = say("Another folder of this server is mounted there, so it is not touched", &[]);
                Some(Junk::refused(kind, j.items, why))
            }
            found => found,
        }
    };
    let one = |kind: Kind| match kind {
        Kind::Packages => {
            let all = raw.texts("values");
            let kb = all.iter().filter_map(|l| l.strip_prefix("packages ")?.trim().parse::<u64>().ok()).sum();
            let found = match raw.value("manager")?.as_str() {
                "dnf" => program(kind, kb, "/var/cache/dnf", "dnf clean all"),
                "apt" => program(kind, kb, "/var/cache/apt", "apt-get clean"),
                _ => None,
            };
            apart(kind, found, &PACKAGES)
        }
        Kind::Journal => {
            let kb = raw.number("journal").saturating_sub(JOURNAL_KB).min(raw.number("archived"));
            apart(kind, program(kind, kb, "/var/log/journal", "journalctl --vacuum-size=200M"), &JOURNAL)
        }
        Kind::OldLogs => {
            let mut all = logs(raw, &root, "old_logs", &ROTATED);
            all.retain(|f| !open.contains(&f.id));
            sure(kind, chosen(kind, all), false)
        }
        Kind::BigLogs => chosen(kind, logs(raw, &root, "big_logs", &LIVE)),
        Kind::DockerLogs => {
            let mut all = raw.files("docker_logs");
            all.retain(|f| {
                let at = f.path.rfind("/containers/").map(|i| &f.path[i + "/containers".len()..]);
                at.and_then(|t| CONTAINER_LOG.captures(t)).is_some_and(|c| c[1] == c[2])
            });
            chosen(kind, all)
        }
        Kind::Temporary => sure(kind, chosen(kind, temporary(raw, &root, &open)), true),
        Kind::Dumps => {
            let mut all = raw.files("dumps");
            let bases = ["/var/crash/", "/var/lib/systemd/coredump/", "/var/lib/apport/coredump/"];
            all.retain(|f| bases.iter().any(|b| f.path.starts_with(&format!("{root}{b}"))) && !open.contains(&f.id));
            sure(kind, chosen(kind, all), false)
        }
        Kind::Copies => chosen(kind, copies(raw, &root, now)),
        Kind::Kernels => kernels(raw),
        Kind::Unused => unused(raw),
        Kind::UserCaches => {
            let mut items = vec![];
            for l in raw.texts("user_caches") {
                let [kb, user, path] = l.splitn(3, ' ').collect::<Vec<_>>()[..] else { continue };
                let kb = kb.parse::<u64>().unwrap_or(0);
                // An empty one keeps a few folders.
                let home = CACHES.iter().find_map(|c| path.strip_suffix(c)?.strip_suffix('/'));
                let Some(home) = home.filter(|h| !raw.mixed(path, h)) else { continue };
                if kb >= 1024 && PACKAGE.is_match(user) {
                    let (name, key, base) = (path.into(), user.into(), home.into());
                    items.push(Item { name, bytes: kb * 1024, key, base });
                }
            }
            items.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.name.cmp(&b.name)));
            let bytes = items.iter().map(|i| i.bytes).sum();
            (!items.is_empty()).then(|| Junk { bytes, items, ..Junk::new(kind) })
        }
        Kind::BuildCache => {
            let free = docker_use(&raw.value("df")?).into_iter().find(|u| u.kind == "Build Cache")?.free;
            program(kind, free / 1024, "Docker", "docker builder prune --all")
        }
        Kind::Images => images(raw),
    };
    let mut all: Vec<Junk> = kinds.iter().filter_map(|k| one(*k)).collect();
    all.sort_by_key(|j| (j.why_not.is_some(), std::cmp::Reverse(j.bytes)));
    all
}

/// Why Docker could not be looked at, when it is there.
pub fn docker_failed(raw: &Raw) -> Option<String> {
    raw.value("failed")
}

#[cfg(test)]
mod tests;
