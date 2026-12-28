//! Operations that take their time: they start, tell each step, and go on when nobody looks. Every module
//! that changes a server in several steps uses these, one operation at a time for each server.
use crate::{
    engine::{Engine, Job, Phase},
    error::{AppError, Code, Result as Plain},
    ssh::{q, Output, Ssh},
};
use base64::{prelude::BASE64_STANDARD, Engine as _};
use bytes::Bytes;
use chrono::{DateTime, Utc};
use serde::Serialize;
use std::{
    collections::HashMap,
    future::Future,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

pub type Result<T> = std::result::Result<T, Fault>;

/// What the end of the output of a long operation keeps.
const MAX_LOG: usize = 24_000;
/// Code of `START` when the user of the connection is not root.
pub const NOT_ROOT: u32 = 82;

/// Every script of an operation begins with this: root, a folder that goes away, and the usual helpers.
pub const START: &str = r#"trap '' HUP PIPE
PATH="$PATH:/usr/local/sbin:/usr/sbin:/sbin:/usr/local/bin:/snap/bin"; export PATH
[ "$(id -u)" = 0 ] || exit 82
w=$(mktemp -d) || exit 1; trap 'rm -rf "$w"' EXIT
has() { command -v "$1" >/dev/null 2>&1; }
b64() { base64 | tr -d '\n'; }
say() { printf '%s %s\n' "$1" "$(printf %s "$2" | b64)"; }
lim() { s=$1; shift; if has timeout; then timeout -k 10 "$s" "$@"; else "$@"; fi; }
"#;

/// Runs `work` in the background and shows what it writes, second by second. Its output goes to a file, so
/// it ends well even if the connection is lost in the middle.
const LONG: &str = r#"
n=0; : > "$w/out"
show() { s=$(wc -c < "$w/out"); if [ "$s" -gt "$n" ]; then tail -c "+$((n+1))" "$w/out" | head -c "$((s-n))"; n=$s; fi; }
{ work > "$w/out" 2>&1 < /dev/null; echo $? > "$w/code"; } &
pid=$!
while [ ! -s "$w/code" ] && kill -0 $pid 2>/dev/null; do sleep 1; show; done
wait $pid; show; c=$(cat "$w/code" 2>/dev/null); exit "${c:-1}"
"#;

/// A sentence for the user. The screen translates `text`, which has `{0}` where each value goes.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Said {
    pub text: &'static str,
    pub args: Vec<String>,
}

pub fn say(text: &'static str, args: &[&str]) -> Said {
    Said { text, args: args.iter().map(|a| a.to_string()).collect() }
}

impl std::fmt::Display for Said {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let all = self.args.iter().enumerate();
        f.write_str(&all.fold(self.text.to_string(), |t, (i, a)| t.replace(&format!("{{{i}}}"), a)))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Running,
    Done,
    /// Finished, with something that the user should know.
    Notice,
    Failed,
}

#[derive(Debug, Clone, Serialize)]
pub struct Step {
    pub what: Said,
    pub state: State,
}

#[derive(Debug, Clone, Serialize)]
pub struct Fault {
    pub code: Code,
    /// Missing when only the detail says it.
    pub what: Option<Said>,
    pub detail: String,
}

impl From<AppError> for Fault {
    fn from(e: AppError) -> Self {
        Self { code: e.code, what: None, detail: e.detail }
    }
}
impl From<Said> for Fault {
    fn from(what: Said) -> Self {
        Self { code: Code::Invalid, what: Some(what), detail: String::new() }
    }
}
impl From<Fault> for AppError {
    fn from(f: Fault) -> Self {
        let what = f.what.map(|w| w.to_string()).into_iter().chain(Some(f.detail)).filter(|t| !t.is_empty());
        AppError::new(f.code, what.collect::<Vec<_>>().join("\n"))
    }
}

/// An operation in progress, or the last one. It goes on when nobody looks at it.
#[derive(Debug, Clone, Serialize)]
pub struct Work<A> {
    pub id: u64,
    pub action: A,
    pub started: DateTime<Utc>,
    pub running: bool,
    pub steps: Vec<Step>,
    /// What the programs of the server wrote.
    pub log: String,
    pub result: Option<Said>,
    pub fault: Option<Fault>,
}

impl<A> Work<A> {
    /// The whole story in plain text, for the assistant.
    pub fn story(&self) -> String {
        let mark = |s: State| match s {
            State::Done => "done",
            State::Notice => "notice",
            State::Failed => "failed",
            State::Running => "not finished",
        };
        let steps = self.steps.iter().map(|s| format!("[{}] {}", mark(s.state), s.what));
        steps.chain(self.result.iter().map(Said::to_string)).collect::<Vec<_>>().join("\n")
    }
}

pub type Shared<A> = Arc<Mutex<Work<A>>>;

/// Closes the operation whatever happens, so a server is never left busy.
struct Ending<A>(Shared<A>);
impl<A> Drop for Ending<A> {
    fn drop(&mut self) {
        let mut w = self.0.lock().unwrap_or_else(|e| e.into_inner());
        w.running = false;
        if w.result.is_none() && w.fault.is_none() {
            w.fault = Some(
                say("The operation stopped halfway. Look at the state of the server before repeating it.", &[]).into(),
            );
        }
    }
}

fn address(engine: &Engine, server: &str) -> Plain<String> {
    let config = engine.config();
    let s = config.server(server)?;
    Ok(format!("{}:{}", s.host.to_lowercase(), s.port))
}

/// The operations of one module. By address, because the same server can be added twice.
pub struct Desk<A> {
    works: Mutex<HashMap<String, Shared<A>>>,
    /// Told to who asks for a second one.
    busy: &'static str,
}

impl<A: Clone + Send + 'static> Desk<A> {
    pub fn new(busy: &'static str) -> Self {
        Self { works: Mutex::default(), busy }
    }

    /// Starts an operation and does not wait for it. It is refused while another one runs on that server.
    pub fn begin<F, R>(
        &self,
        engine: &Engine,
        server: &str,
        action: A,
        job: F,
    ) -> Plain<(Shared<A>, tokio::task::JoinHandle<()>)>
    where
        F: FnOnce(Teller<A>) -> R + Send + 'static,
        R: Future<Output = Result<Said>> + Send + 'static,
    {
        let key = address(engine, server)?;
        let mut all = self.works.lock().unwrap();
        let last = all.get(&key).map(|w| w.lock().unwrap());
        if last.as_ref().is_some_and(|w| w.running) {
            return Err(AppError::new(Code::Busy, self.busy));
        }
        let id = last.map_or(1, |w| w.id + 1);
        let work = Arc::new(Mutex::new(Work {
            id,
            action,
            started: Utc::now(),
            running: true,
            steps: vec![],
            log: String::new(),
            result: None,
            fault: None,
        }));
        all.insert(key, work.clone());
        drop(all);
        let shared = work.clone();
        let task = tokio::spawn(async move {
            let ending = Ending(shared.clone());
            let r = job(Teller(shared.clone())).await;
            let mut w = shared.lock().unwrap();
            match r {
                Ok(said) => w.result = Some(said),
                Err(f) => {
                    for s in w.steps.iter_mut().filter(|s| s.state == State::Running) {
                        s.state = State::Failed;
                    }
                    w.fault = Some(f);
                }
            }
            drop(w);
            drop(ending);
        });
        Ok((work, task))
    }

    /// The operation in progress on a server, or the last one since ServerSave started.
    pub fn work(&self, engine: &Engine, server: &str) -> Plain<Option<Work<A>>> {
        let key = address(engine, server)?;
        Ok(self.works.lock().unwrap().get(&key).map(|w| w.lock().unwrap().clone()))
    }
}

/// Waits for an operation and tells it. It ends by itself even if nobody waits any more.
pub async fn told<A: Clone>((work, task): (Shared<A>, tokio::task::JoinHandle<()>)) -> Plain<String> {
    let _ = task.await;
    let w = work.lock().unwrap().clone();
    match w.fault.clone() {
        None => Ok(w.story()),
        Some(f) => {
            let e = AppError::from(f);
            Err(AppError::new(e.code, format!("{}\n{}", w.story(), e.detail).trim().to_string()))
        }
    }
}

/// How an operation tells what it does.
pub struct Teller<A>(Shared<A>);

impl<A> Teller<A> {
    pub fn begin(&self, what: Said) {
        self.0.lock().unwrap().steps.push(Step { what, state: State::Running });
    }
    pub fn end(&self, state: State) {
        if let Some(s) = self.0.lock().unwrap().steps.last_mut() {
            s.state = state;
        }
    }
    pub fn note(&self, what: Said) {
        self.0.lock().unwrap().steps.push(Step { what, state: State::Notice });
    }
    /// A notice while a step goes on, which stays the last one.
    fn aside(&self, what: Said) {
        let steps = &mut self.0.lock().unwrap().steps;
        let at = steps.len() - usize::from(steps.last().is_some_and(|s| s.state == State::Running));
        steps.insert(at, Step { what, state: State::Notice });
    }
    /// Ends the step in progress, if there is one.
    fn finish(&self, state: State) {
        if let Some(s) = self.0.lock().unwrap().steps.iter_mut().rfind(|s| s.state == State::Running) {
            s.state = state;
        }
    }
    pub fn log(&self, text: &str) {
        let log = &mut self.0.lock().unwrap().log;
        log.push_str(text);
        let mut cut = log.len().saturating_sub(MAX_LOG);
        while !log.is_char_boundary(cut) {
            cut += 1;
        }
        log.drain(..cut);
    }
    pub async fn step<T>(&self, what: Said, work: impl Future<Output = Result<T>>) -> Result<T> {
        self.begin(what);
        let r = work.await;
        self.end(if r.is_ok() { State::Done } else { State::Failed });
        r
    }

    /// Runs something that can take minutes. The answer is its code and what it wrote.
    pub async fn long(&self, ssh: &Ssh, work: &str) -> Result<(u32, String)> {
        let script = format!("{START}work() {{\n{work}\n}}\n{LONG}");
        let mut all = Vec::new();
        let (code, stderr) = ssh
            .exec_stream(&script, Bytes::new(), |b| {
                self.log(&String::from_utf8_lossy(&b));
                all.extend_from_slice(&b);
                std::future::ready(Ok(()))
            })
            .await?;
        if code == NOT_ROOT {
            return Err(no_root());
        }
        Ok((code, String::from_utf8_lossy(&all).into_owned() + &stderr))
    }

    /// The copy of the files on this computer comes before touching any. Without one, the previous version
    /// that stays on the server is what there is.
    pub async fn backup(&self, engine: &Arc<Engine>, server: &str) {
        let ready = engine.config().server(server).is_ok_and(|s| s.sources.iter().any(|x| x.enabled));
        if !ready {
            return self.note(say("This server has no folders to copy to this computer. Only the previous version of the file stays, on the server itself.", &[]));
        }
        self.begin(say("Copying the files of the server to this computer", &[]));
        let key = format!("files:{}", server);
        let status = || engine.statuses().remove(&key).unwrap_or_default();
        let before = status().last_attempt;
        let started = engine.start(Job::Files(server.to_string()));
        let mut state = State::Notice;
        if started.is_ok() || started.is_err_and(|e| e.code == Code::Busy) {
            // A copy that starts is not a copy yet.
            for _ in 0..600 {
                tokio::time::sleep(Duration::from_millis(300)).await;
                let s = status();
                if !matches!(s.phase, Phase::Running | Phase::Queued) && s.last_attempt != before {
                    state = if s.phase == Phase::Ok { State::Done } else { State::Notice };
                    break;
                }
            }
        }
        self.end(state);
        if state == State::Notice {
            self.note(say("That copy did not finish well or takes too long. The previous version of the file stays on the server.", &[]));
        }
    }
}

// ---------------------------------------------------------------- operations that the server runs by itself

/// Code of `LAUNCH` when another one is still running there.
const TAKEN: u32 = 84;
/// How long a server can stay out of reach before the operation is left alone.
const OUT_OF_REACH: Duration = Duration::from_secs(15 * 60);
/// Of what an operation wrote, what explains how it ended.
const KEPT: usize = 24_000;

/// Whether the process that wrote `pid` is still the same one. After a restart of the server it never is.
const ALIVE: &str = r#"
begun() { sed 's/.*) //' "/proc/$1/stat" 2>/dev/null | cut -d' ' -f20; cat /proc/sys/kernel/random/boot_id 2>/dev/null; }
alive() { p=$(cat "$d/pid" 2>/dev/null); [ -n "$p" ] && [ -r "/proc/$p/stat" ] && ! grep -q ') Z ' "/proc/$p/stat" && [ "$(begun "$p")" = "$(cat "$d/begun" 2>/dev/null)" ]; }
"#;

/// `$size` is that of the script, which comes by the standard input.
const LAUNCH: &str = r#"
umask 077
mkdir -p "$d" && chmod 700 "$d" || exit 1
mkdir "$d/launch" 2>/dev/null || [ -n "$(find "$d/launch" -maxdepth 0 -mmin +1 2>/dev/null)" ] || exit 84
trap 'rm -rf "$w"; rmdir "$d/launch" 2>/dev/null' EXIT
# With its code written it only has to leave.
if alive && [ ! -s "$d/code" ]; then exit 84; fi
cat > "$w/job"
[ "$(wc -c < "$w/job")" -eq "$size" ] || { echo "The operation did not arrive complete" >&2; exit 1; }
rm -f "$d/pid" "$d/begun" "$d/code" "$d/steps" "$d/told" "$d/stopped" "$d/result" "$d/log"
printf %s "$meta" > "$d/meta" && date +%s > "$d/started" && cat "$w/job" > "$d/job.sh" || exit 1
on=
if [ -d /run/systemd/system ] && has systemd-run; then
  # Turning the server off waits for it, instead of cutting it.
  systemd-run --quiet --collect --unit="$unit-$(date +%s)" -p KillMode=mixed -p TimeoutStopSec="$patience" /bin/sh "$d/job.sh" > "$w/run" 2>&1 && on=1
fi
if [ -z "$on" ]; then
  if has setsid; then setsid sh "$d/job.sh" < /dev/null > /dev/null 2>&1 &
  else nohup sh "$d/job.sh" < /dev/null > /dev/null 2>&1 & fi
fi
i=0
while [ ! -s "$d/pid" ] && [ ! -s "$d/code" ]; do
  i=$((i+1)); if [ $i -gt 75 ]; then cat "$w/run" >&2 2>/dev/null; echo "The operation did not start" >&2; exit 1; fi
  sleep 0.2
done
"#;

/// Goes before the work. `step` and `out` write a word and its values where ServerSave reads them.
const ALONE: &str = r#"
cd "$d" || exit 1
HOME="${HOME:-/root}"; LC_ALL=C; export HOME LC_ALL; umask 022
exec > "$d/log" 2>&1 < /dev/null
line() { l=$1; shift; for a in "$@"; do l="$l $(printf %s "$a" | b64)"; done; printf '%s\n' "$l"; }
step() { line "$@" >> "$d/steps"; }
out() { line "$@" >> "$d/result"; }
begun $$ > "$d/begun"; echo $$ > "$d/pid"
"#;

/// Whether it lives is asked before its code, which it writes before it ends.
const LOOK: &str = r#"
[ -s "$d/meta" ] || exit 0
say meta "$(cat "$d/meta")"; say started "$(cat "$d/started")"
if alive; then say live yes; fi
say code "$(cat "$d/code" 2>/dev/null)"
if [ -e "$d/told" ]; then say told yes; fi
if [ -e "$d/stopped" ]; then say stopped yes; fi
say steps "$(cat "$d/steps" 2>/dev/null)"; say result "$(head -c 200000 "$d/result" 2>/dev/null)"
s=0; if [ -f "$d/log" ]; then s=$(($(wc -c < "$d/log"))); fi
if [ "$from" -gt "$s" ]; then from=0; fi
if [ $((s-from)) -gt 60000 ]; then from=$((s-24000)); fi
say size "$s"; say log "$(tail -c "+$((from+1))" "$d/log" 2>/dev/null | head -c "$((s-from))"; echo .)"
"#;

const STOP: &str = r#"alive || exit 0
: > "$d/stopped"; kill -s TERM -- "-$p" 2>/dev/null || kill -TERM "$p"
i=0; while alive && [ $i -lt 25 ]; do i=$((i+1)); sleep 0.2; done
if alive; then kill -s KILL -- "-$p" 2>/dev/null || kill -KILL "$p"; fi
exit 0"#;

/// An operation that the server runs by itself. Neither a lost connection, a restart of its SSH nor closing
/// ServerSave touch it: `folder`, which only root reads, keeps what it does, what it wrote and how it ended.
#[derive(Debug, Clone)]
pub struct Detached {
    pub folder: String,
    pub unit: &'static str,
    /// Stopping it is safe. If not, not even turning the server off cuts it.
    pub stops: bool,
}

/// How an operation of the server goes. A line is a word and its values, from `step` or `out`.
#[derive(Debug, Clone, Default)]
pub struct Seen {
    /// What it was, as whoever started it wrote it.
    pub meta: String,
    pub live: bool,
    /// Missing while it runs, and for ever if something cut it.
    pub code: Option<i32>,
    /// Somebody asked to stop it.
    pub stopped: bool,
    pub steps: Vec<Vec<String>>,
    pub result: Vec<Vec<String>>,
    /// What it wrote since the last look, or its end once it is over.
    pub log: String,
    started: Option<DateTime<Utc>>,
    /// Its end was already shown.
    told: bool,
    size: u64,
}

impl Seen {
    /// The values of every line of the result that begins with `word`.
    pub fn all<'a>(&'a self, word: &'a str) -> impl Iterator<Item = &'a [String]> {
        self.result.iter().filter(move |l| l[0] == word).map(|l| &l[1..])
    }
}

fn words(text: &str) -> Vec<Vec<String>> {
    let line = |l: &str| {
        let mut parts = l.split(' ');
        let first = parts.next().filter(|p| !p.is_empty())?.to_string();
        Some(std::iter::once(first).chain(parts.map(plain)).collect())
    };
    text.lines().filter_map(line).collect()
}

fn seen(text: &str) -> Option<Seen> {
    let get = |k: &str| {
        let field = text.lines().find_map(|l| l.strip_prefix(k)?.strip_prefix(' '));
        field.map(plain).unwrap_or_default()
    };
    let meta = get("meta");
    if meta.is_empty() {
        return None;
    }
    Some(Seen {
        meta,
        live: get("live") == "yes",
        code: get("code").trim().parse().ok(),
        stopped: get("stopped") == "yes",
        steps: words(&get("steps")),
        result: words(&get("result")),
        // The dot keeps the last end of line, which the shell takes away.
        log: get("log").strip_suffix('.').unwrap_or_default().into(),
        started: get("started").trim().parse().ok().and_then(|s| DateTime::from_timestamp(s, 0)),
        told: get("told") == "yes",
        size: get("size").trim().parse().unwrap_or(0),
    })
}

fn rooted(out: Output) -> Plain<Output> {
    match out.code {
        NOT_ROOT => Err(no_root().into()),
        TAKEN => Err(AppError::new(Code::Busy, "Another operation is still running on this server")),
        _ => out.ok(),
    }
}

impl Detached {
    fn head(&self) -> String {
        format!("{START}{ALIVE}d={}\n", q(&self.folder))
    }

    /// Leaves it running. `work` is shell with `step`, `out` and the helpers of `START`; `meta` tells later what it was.
    async fn launch(&self, ssh: &Ssh, meta: &str, work: &str) -> Plain<()> {
        let end = r#"( work ); c=$?; echo $c > "$d/code.new"; mv "$d/code.new" "$d/code""#;
        // A stop that is not safe is not heard.
        let deaf = if self.stops { "" } else { "trap '' TERM INT" };
        let job = format!("{}{deaf}\n{ALONE}\nwork() {{\n{work}\n}}\n{end}\n", self.head());
        let patience = if self.stops { 10 } else { 1800 };
        let (unit, about, size) = (q(self.unit), q(meta), job.len());
        let set = format!("unit={unit}; meta={about}; size={size}; patience={patience}");
        rooted(ssh.exec_input(&format!("{}{set}\n{LAUNCH}", self.head()), job).await?).map(drop)
    }

    /// What it did so far. `from` is where the text of its log goes on. Nothing if there never was one.
    pub async fn look(&self, ssh: &Ssh, from: u64) -> Plain<Option<Seen>> {
        let out = rooted(ssh.exec(&format!("{}from={from}\n{LOOK}", self.head())).await?)?;
        Ok(seen(&out.text()))
    }

    /// Runs `work` on the server and follows it to the end.
    pub async fn run<A>(
        &self,
        engine: &Engine,
        server: &str,
        tell: &Teller<A>,
        (meta, work): (&str, &str),
        said: impl Fn(&[String]) -> Option<Said>,
    ) -> Result<Seen> {
        let ssh = engine.ssh(server).await?;
        if let Err(e) = self.launch(&ssh, meta, work).await {
            // The answer was lost, not necessarily the operation.
            let there = match e.code {
                Code::Network => self.look(&*engine.ssh(server).await?, 0).await?.is_some_and(|s| s.meta == meta),
                _ => false,
            };
            if !there {
                return Err(e.into());
            }
        }
        self.follow(engine, server, tell, said).await
    }

    /// Tells the steps of what runs on the server until it ends, however many times the connection drops.
    pub async fn follow<A>(
        &self,
        engine: &Engine,
        server: &str,
        tell: &Teller<A>,
        said: impl Fn(&[String]) -> Option<Said>,
    ) -> Result<Seen> {
        let (mut from, mut told, mut open) = (0, 0, false);
        let (mut lost, mut log): (Option<Instant>, String) = Default::default();
        loop {
            let look = async { self.look(&*engine.ssh(server).await?, from).await };
            let mut s = match look.await {
                Ok(Some(s)) => s,
                Ok(None) => return Err(say("The server no longer has the record of this operation", &[]).into()),
                Err(e) if e.code == Code::Network && lost.is_none_or(|t| t.elapsed() < OUT_OF_REACH) => {
                    if lost.is_none() {
                        tell.aside(say(
                            "The connection was lost. The server goes on by itself, and this looks again.",
                            &[],
                        ));
                        lost = Some(Instant::now());
                    }
                    tokio::time::sleep(Duration::from_secs(3)).await;
                    continue;
                }
                Err(e) => {
                    let what = say("ServerSave no longer reaches the server. The operation goes on there: open this screen again to see how it ended.", &[]);
                    return Err(Fault { code: e.code, what: Some(what), detail: e.detail });
                }
            };
            lost = None;
            from = s.size;
            tell.log(&s.log);
            log += &s.log;
            if let Some(cut) =
                log.len().checked_sub(KEPT).and_then(|c| (c..log.len()).find(|i| log.is_char_boundary(*i)))
            {
                log.drain(..cut);
            }
            for what in s.steps.iter().skip(told).filter_map(|l| said(l)) {
                if open {
                    tell.finish(State::Done);
                }
                tell.begin(what);
                open = true;
            }
            told = s.steps.len();
            if !s.live || s.code.is_some() {
                if open && s.code == Some(0) {
                    tell.finish(State::Done);
                }
                self.close(engine, server).await;
                s.log = log;
                return Ok(s);
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }

    /// Its end is known, so it is not told again the next time.
    async fn close(&self, engine: &Engine, server: &str) {
        if let Ok(ssh) = engine.ssh(server).await {
            let _ = ssh.exec(&format!(": > {}", q(&format!("{}/told", self.folder)))).await;
        }
    }

    /// Stops it with everything it started.
    pub async fn stop(&self, ssh: &Ssh) -> Plain<()> {
        if !self.stops {
            return Err(AppError::new(Code::Invalid, "This operation cannot be stopped halfway"));
        }
        rooted(ssh.exec(&format!("{}{STOP}", self.head())).await?).map(drop)
    }
}

impl<A: Clone + Send + 'static> Desk<A> {
    /// Takes up again what the server was doing, or ended, while ServerSave was closed or without connection.
    /// `known` reads what it was, and `job` follows it.
    pub async fn pick_up<F, R>(
        &self,
        engine: &Engine,
        server: &str,
        at: &Detached,
        known: impl FnOnce(&str) -> Option<A>,
        job: F,
    ) -> Plain<()>
    where
        F: FnOnce(A, Teller<A>) -> R + Send + 'static,
        R: Future<Output = Result<Said>> + Send + 'static,
    {
        if self.work(engine, server)?.is_some_and(|w| w.running) {
            return Ok(());
        }
        let left = at.look(&*engine.ssh(server).await?, 0).await?.filter(|s| !s.told);
        let Some((action, started)) = left.and_then(|s| Some((known(&s.meta)?, s.started))) else { return Ok(()) };
        // Somebody else may have started one in the meantime.
        let what = action.clone();
        if let Ok((work, _)) = self.begin(engine, server, action, |tell| job(what, tell)) {
            let mut w = work.lock().unwrap();
            w.started = started.unwrap_or(w.started);
        }
        Ok(())
    }
}

/// A field that came in base64.
pub fn plain(field: &str) -> String {
    String::from_utf8_lossy(&BASE64_STANDARD.decode(field).unwrap_or_default()).into_owned()
}

pub fn no_root() -> Fault {
    let what = say("This needs root. Use that user for this server, or one with sudo without password and turn on sudo in its settings.", &[]);
    Fault { code: Code::Forbidden, what: Some(what), detail: String::new() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_a_server_did_alone_is_read_back() {
        let b = |s: &str| BASE64_STANDARD.encode(s);
        let steps = format!("wait\nimage {} {}\n\n", b("a b"), b("1"));
        let text = format!(
            "meta {}\nstarted {}\nlive {}\ncode \nsteps {}\nsize {}\n",
            b("{}"),
            b("60\n"),
            b("yes"),
            b(&steps),
            b("7")
        );
        let s = seen(&text).unwrap();
        assert_eq!((s.steps[1].as_slice(), s.size), (&["image".to_string(), "a b".into(), "1".into()][..], 7));
        assert!(s.live && s.code.is_none() && !s.told && s.started.unwrap().timestamp() == 60, "{s:?}");
        assert!(seen("").is_none());
        let end = seen(&format!("meta {}\ncode {}\ntold {}\n", b("x"), b("91\n"), b("yes"))).unwrap();
        assert!(!end.live && end.code == Some(91) && end.told, "{end:?}");
    }

    #[test]
    fn a_sentence_puts_its_values_in_place() {
        assert_eq!(say("{0} points to {1}", &["a.dev", "192.0.2.1"]).to_string(), "a.dev points to 192.0.2.1");
    }
}
