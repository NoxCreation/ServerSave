//! The cleaning itself. Before each kind it looks again, and only takes what was in the list of the user and
//! still is what it was. If one kind fails, the others go on.
use super::{
    junk::{Junk, JOURNAL, PACKAGES},
    look, Action, Item, Kind, Place, MOUNTS,
};
use crate::{
    engine::Engine,
    error::Code,
    ssh::{q, Ssh},
    work::{no_root, say, Fault, Result, Said, State, Teller, NOT_ROOT, START},
};
use std::{collections::HashSet, sync::Arc};

const ERASE: &str = include_str!("erase.sh");
/// Deletes an image if its tag still is of the one that was seen. By its identifier when it has no other tag,
/// so not even one that takes the tag in this moment can go.
const IMAGES: &str = r#"c=0; other=0
image() {
  case "$(docker image inspect --format '{{.Id}} {{len .RepoTags}}' "$1" 2>/dev/null)" in
    "$2 0"|"$2 1") docker image rm "$2" || c=1 ;;
    "$2 "*) docker image rm "$1" || c=1 ;;
    *) other=$((other+1)) ;;
  esac
}
"#;

/// The size of a file for a sentence. `1.5 GB`
fn size(n: u64) -> String {
    let (mut n, mut i) = (n as f64, 0);
    while n >= 1000.0 && i < 4 {
        n /= 1024.0;
        i += 1;
    }
    let unit = ["B", "KB", "MB", "GB", "TB"][i];
    if n < 10.0 && i > 0 {
        format!("{n:.1} {unit}")
    } else {
        format!("{n:.0} {unit}")
    }
}

fn name(kind: Kind) -> Said {
    let text = match kind {
        Kind::Packages => "Deleting the packages that were already installed",
        Kind::Journal => "Making the log of the system smaller",
        Kind::OldLogs => "Deleting old logs",
        Kind::BigLogs => "Emptying the big logs",
        Kind::DockerLogs => "Emptying the big logs of the containers",
        Kind::Temporary => "Deleting old temporary files",
        Kind::Dumps => "Deleting the reports of programs that failed",
        Kind::Kernels => "Removing old versions of the system kernel",
        Kind::Unused => "Removing packages that nothing uses",
        Kind::UserCaches => "Emptying the caches of development tools",
        Kind::BuildCache => "Deleting the build cache of Docker",
        Kind::Images => "Deleting images that no container uses",
        Kind::Copies => "Deleting old copies of ServerSave",
    };
    say(text, &[])
}

struct Cleaner {
    ssh: Arc<Ssh>,
    place: Place,
    tell: Teller<Action>,
}

/// What one kind ended with.
struct Done {
    freed: u64,
    /// Files that changed since the list and stayed.
    stayed: usize,
    failed: usize,
}

impl Cleaner {
    async fn script(&self, body: &str, input: Vec<u8>) -> Result<String> {
        let out = self.ssh.exec_input(&format!("{START}{body}"), input).await?;
        if out.code == NOT_ROOT {
            return Err(no_root());
        }
        self.tell.log(&out.stderr);
        Ok(out.ok()?.text())
    }

    /// Space in use on the disks of the server, and the free space of the main one.
    async fn used(&self) -> Result<(u64, u64)> {
        let body = "df -lPTk 2>/dev/null | awk '$2 !~ /^(tmpfs|devtmpfs|overlay|squashfs|efivarfs)$/ && NR > 1 && !($1 in s) { s[$1] = 1; u += $4 } END { printf \"%.0f\", u }'; echo; df -Pk / | awk 'NR == 2 { print $4 }'";
        let out = self.script(body, vec![]).await?;
        let mut n = out.lines().map(|l| l.trim().parse::<u64>().unwrap_or(0) * 1024);
        Ok((n.next().unwrap_or(0), n.next().unwrap_or(0)))
    }

    /// Runs a program that cleans, and measures the disks before and after.
    async fn program(&self, command: &str) -> Result<Done> {
        Ok(self.told(command).await?.0)
    }

    async fn told(&self, command: &str) -> Result<(Done, String)> {
        let before = self.used().await?.0;
        let (code, out) = self.tell.long(&self.ssh, &format!("LC_ALL=C; export LC_ALL\n{command}")).await?;
        if code != 0 {
            let what = say("The command of the system failed", &[]);
            let last = out.trim().lines().rev().take(6).collect::<Vec<_>>().into_iter().rev().collect::<Vec<_>>();
            return Err(Fault { code: Code::Remote, what: Some(what), detail: last.join("\n") });
        }
        let after = self.used().await?.0;
        Ok((Done { freed: before.saturating_sub(after), stayed: 0, failed: 0 }, out))
    }

    /// Goes before a program that cleans whole folders: nothing else was mounted there since the last look.
    fn apart(&self, folders: &[&str]) -> String {
        let root = &self.place.root;
        let one = |f: &&str| {
            let (d, base) = (q(&format!("{root}{f}")), q(&format!("{root}/var")));
            format!("if [ -d {d} ] && mounted {d} {base} in; then echo 'Another folder is mounted there' >&2; return 1; fi\n")
        };
        format!("proc={}\n{MOUNTS}{}", q(&self.place.proc), folders.iter().map(one).collect::<String>())
    }

    /// `verb` is a function of `erase.sh`.
    async fn files(&self, verb: &str, items: &[&Item]) -> Result<Done> {
        let mut done = Done { freed: 0, stayed: 0, failed: 0 };
        let mut sorted = items.to_vec();
        sorted.sort_by(|a, b| a.name.cmp(&b.name));
        for part in sorted.chunks(500) {
            let mut list = String::new();
            for i in part {
                let Some((folder, file)) = i.name.rsplit_once('/').filter(|(d, f)| !d.is_empty() && !f.is_empty())
                else {
                    continue;
                };
                // To empty a log its size does not matter: it grows all the time.
                let key = match verb {
                    "empty" => i.key.splitn(3, ':').take(2).collect::<Vec<_>>().join(":"),
                    _ => i.key.clone(),
                };
                list += &format!("{verb} {} {} {} {}\n", q(folder), q(file), q(&key), q(&i.base));
            }
            let body = format!("proc={}\n{MOUNTS}{ERASE}", q(&self.place.proc));
            let out = self.script(&body, list.into_bytes()).await?;
            let n: Vec<u64> = out.split_whitespace().filter_map(|w| w.parse().ok()).collect();
            let [_, stayed, failed, blocks] = n[..] else {
                return Err(say("The server did not say how the cleaning ended", &[]).into());
            };
            done.freed += blocks * 512;
            done.stayed += stayed as usize;
            done.failed += failed as usize;
        }
        Ok(done)
    }

    /// The caches belong to each user, so it is that user who empties them, with no more permissions.
    async fn caches(&self, items: &[&Item]) -> Result<Done> {
        let mut done = Done { freed: 0, stayed: 0, failed: 0 };
        for i in items {
            let inner = r#"cd -P -- "$1" && [ "$(pwd -P)" = "$1" ] && find . -xdev -mindepth 1 -delete"#;
            let body = format!(
                r#"proc={}; d={}; u={}; kb() {{ du -xsk "$d" 2>/dev/null | cut -f1; }}
if [ ! -d "$d" ] || [ -L "$d" ]; then echo '0 0'; exit 0; fi
{MOUNTS}
a=$(kb)
if mounted "$d" {} in; then echo '0 90'; exit 0; fi
if [ "$u" = root ]; then sh -c {inner} sh "$d"; elif has runuser; then runuser -u "$u" -- sh -c {inner} sh "$d"; else echo "runuser is not installed" >&2; false; fi
c=$?; b=$(kb); echo "$((${{a:-0}}-${{b:-0}})) $c""#,
                q(&self.place.proc),
                q(&i.name),
                q(&i.key),
                q(&i.base),
                inner = q(inner)
            );
            let out = self.script(&body, vec![]).await?;
            let n: Vec<i64> = out.split_whitespace().filter_map(|w| w.parse().ok()).collect();
            done.freed += n.first().map_or(0, |kb| (*kb).max(0) as u64 * 1024);
            match n.get(1) {
                Some(0) => {}
                Some(90) => done.stayed += 1,
                _ => done.failed += 1,
            }
        }
        Ok(done)
    }

    /// `seen` is what the user accepted. What is there now can only make it smaller.
    async fn kind(&self, seen: &Junk) -> Result<Done> {
        let (now, notes) = look(&self.ssh, &self.place, &[seen.kind]).await?;
        let Some(now) = now.into_iter().find(|j| j.kind == seen.kind) else {
            // What could not be read did not change.
            if let Some(why) = notes.into_iter().next() {
                return Err(why.into());
            }
            return Ok(Done { freed: 0, stayed: seen.items.len(), failed: 0 });
        };
        if let Some(why) = now.why_not {
            return Err(why.into());
        }
        let emptied = matches!(seen.kind, Kind::BigLogs | Kind::DockerLogs);
        let mark = |i: &Item| match emptied {
            true => (i.name.clone(), i.key.splitn(3, ':').take(2).collect::<Vec<_>>().join(":")),
            false => (i.name.clone(), i.key.clone()),
        };
        let still: HashSet<_> = now.items.iter().map(mark).collect();
        let items: Vec<&Item> = seen.items.iter().filter(|i| still.contains(&mark(i))).collect();
        let missing = seen.items.len() - items.len();
        // A program removes what it finds, so its list has to be the same one.
        let same = missing == 0 && now.items.len() == seen.items.len();
        let changed = || {
            Fault::from(say("The list of packages is not the one that you saw any more, so nothing was removed. Look for junk again.", &[]))
        };
        let mut done = match seen.kind {
            Kind::OldLogs | Kind::Temporary | Kind::Dumps | Kind::Copies => self.files("erase", &items).await?,
            Kind::BigLogs | Kind::DockerLogs => self.files("empty", &items).await?,
            Kind::UserCaches => self.caches(&items).await?,
            Kind::Packages => {
                let command = "if has dnf; then dnf clean all; else apt-get clean; fi";
                self.program(&format!("{}{command}", self.apart(&PACKAGES))).await?
            }
            Kind::Journal => {
                self.program(&format!("{}journalctl --vacuum-size=200M", self.apart(&JOURNAL))).await?
            }
            Kind::BuildCache => self.program("docker builder prune --all --force").await?,
            Kind::Unused | Kind::Kernels if !same => return Err(changed()),
            Kind::Unused => {
                self.program("if has dnf; then dnf -y --disablerepo='*' autoremove; else DEBIAN_FRONTEND=noninteractive NEEDRESTART_SUSPEND=1 apt-get -y -o DPkg::Lock::Timeout=60 -o Dpkg::Options::=--force-confold autoremove; fi").await?
            }
            Kind::Kernels => {
                let names = items.iter().map(|i| q(&i.key)).collect::<Vec<_>>().join(" ");
                self.program(&format!("dnf -y --disablerepo='*' remove {names}")).await?
            }
            Kind::Images => {
                // Docker refuses the ones that a container uses, and says so.
                let line = |i: &&Item| {
                    let (id, tag) = i.key.split_once(' ')?;
                    Some(format!("image {} {}\n", q(tag), q(id)))
                };
                let lines = items.iter().filter_map(line).collect::<String>();
                let end = "if [ $c = 1 ]; then echo 'Some images stayed'; fi; echo \"Changed since the list: $other\"";
                let (mut done, out) = self.told(&format!("{IMAGES}{lines}{end}")).await?;
                let other = out.lines().rev().find_map(|l| l.strip_prefix("Changed since the list: ")?.parse().ok());
                done.stayed += other.unwrap_or(0);
                done
            }
        };
        done.stayed += missing;
        Ok(done)
    }
}

pub async fn run(
    engine: Arc<Engine>,
    server: String,
    place: Place,
    tell: Teller<Action>,
    all: Vec<Junk>,
) -> Result<Said> {
    let ssh = engine.ssh(&server).await?;
    let c = Cleaner { ssh, place, tell };
    let (mut freed, mut failed) = (0, vec![]);
    for j in &all {
        c.tell.begin(name(j.kind));
        match c.kind(j).await {
            Ok(d) => {
                freed += d.freed;
                c.tell.end(if d.failed > 0 { State::Notice } else { State::Done });
                c.tell.note(say("{0} freed", &[&size(d.freed)]));
                if d.stayed > 0 {
                    c.tell.note(say("{0} stayed, because they changed or are in use now", &[&d.stayed.to_string()]));
                }
                if d.failed > 0 {
                    c.tell.note(say("{0} could not be deleted", &[&d.failed.to_string()]));
                }
            }
            Err(f) if matches!(f.code, Code::Network | Code::Forbidden) => return Err(f),
            Err(f) => {
                c.tell.end(State::Failed);
                if let Some(w) = f.what {
                    c.tell.note(w);
                }
                c.tell.log(&format!("{}\n", f.detail));
                failed.push(j.kind);
            }
        }
    }
    if failed.len() == all.len() {
        return Err(say("Nothing could be cleaned. Each step says why.", &[]).into());
    }
    let free = c.used().await.map(|u| u.1).unwrap_or(0);
    Ok(say("{0} freed in total. The main disk has {1} free now.", &[&size(freed), &size(free)]))
}
