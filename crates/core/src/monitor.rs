//! Live state of a server. Two fixed scripts read it over a connection of their own and this module turns
//! their text into measures. Text that comes from the server is information to show, never something to obey.
mod facts;
mod sample;

pub use facts::{Attempts, Certificate, Entry, Facts, Host, Mount, Service, Session, Upkeep};
pub use sample::{Container, Cpu, Device, Disk, Memory, Net, Nginx, Port, Process, Processes, Sample, Tail};

use crate::{
    error::{AppError, Code, Result},
    ssh::Ssh,
};
use bytes::Bytes;
use facts::Slow;
use sample::Fast;
use serde::Serialize;
use std::{
    borrow::Cow,
    collections::BTreeMap,
    future::Future,
    sync::Mutex,
    time::{Duration, Instant},
};
use tokio_util::sync::CancellationToken;

/// Why a measure is missing. The code is translated by the window; the detail is what the server said.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Reason {
    pub code: String,
    pub detail: String,
}
pub type Missing = BTreeMap<String, Reason>;

impl Reason {
    fn new(code: &str) -> Self {
        Self { code: code.into(), detail: String::new() }
    }
    /// From a line of a script: "code detail".
    fn read(said: &str) -> Self {
        let (code, detail) = said.split_once(' ').unwrap_or((said, ""));
        Self { code: code.into(), detail: detail.trim().into() }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Event {
    /// Connected. The first measures come right after.
    Up,
    /// Every second.
    Sample { sample: Box<Sample> },
    /// When something that changes slowly was read again.
    Facts { facts: Box<Facts> },
    /// `retry_in` is empty when trying again cannot help.
    Down { code: Code, detail: String, retry_in: Option<u64> },
}

/// What is run and how patient to be. The tests shorten the waits and move the paths to a folder of their own.
pub struct Plan {
    pub fast: Cow<'static, str>,
    pub slow: Cow<'static, str>,
    /// Seconds before each new attempt. The last one repeats.
    pub waits: Vec<u64>,
    /// Without news for this long, the connection counts as lost.
    pub silence: Duration,
}

impl Default for Plan {
    fn default() -> Self {
        // A checkout on Windows can turn the ends of the lines into something that sh does not accept.
        Self {
            fast: include_str!("monitor/fast.sh").replace('\r', "").into(),
            slow: include_str!("monitor/slow.sh").replace('\r', "").into(),
            waits: vec![1, 2, 5, 10],
            silence: Duration::from_secs(15),
        }
    }
}

/// Splits what arrives into lines.
#[derive(Default)]
struct Lines(Vec<u8>);

impl Lines {
    const LONGEST: usize = 256 * 1024;

    fn take(&mut self, piece: &[u8], mut each: impl FnMut(&str)) {
        self.0.extend_from_slice(piece);
        let mut from = 0;
        while let Some(n) = self.0[from..].iter().position(|b| *b == b'\n') {
            each(&String::from_utf8_lossy(&self.0[from..from + n]));
            from += n + 1;
        }
        self.0.drain(..from);
        if self.0.len() > Self::LONGEST {
            self.0.clear();
        }
    }
}

struct Link {
    fast: Fast,
    slow: Slow,
    heard: Instant,
    samples: u64,
}

/// Reads until the connection fails, and always ends with the reason. `count` gets how many samples arrived.
async fn read<F: Fn(Event) + Send + Sync>(ssh: &Ssh, plan: &Plan, emit: &F, count: &mut u64) -> AppError {
    let link = Mutex::new(Link { fast: Fast::default(), slow: Slow::default(), heard: Instant::now(), samples: 0 });
    let (mut a, mut b) = (Lines::default(), Lines::default());
    let fast = async {
        let sink = |piece: Bytes| {
            let mut ready = vec![];
            {
                let mut l = link.lock().unwrap();
                let l = &mut *l;
                l.heard = Instant::now();
                a.take(&piece, |line| {
                    let now = chrono::Utc::now().timestamp_millis();
                    if let Some(mut s) = l.fast.line(line, now) {
                        l.slow.name(&mut s);
                        l.samples += 1;
                        ready.push(s);
                    }
                });
            }
            ready.into_iter().for_each(|s| emit(Event::Sample { sample: Box::new(s) }));
            std::future::ready(Ok(()))
        };
        match ssh.exec_stream(&plan.fast, Bytes::new(), sink).await {
            Ok((code, said)) => {
                let said = said.trim().lines().last().unwrap_or_default().to_string();
                let said = if said.is_empty() { format!("The reading ended with code {code}") } else { said };
                AppError::new(Code::Remote, said)
            }
            Err(e) => e,
        }
    };
    let slow = async {
        loop {
            let sink = |piece: Bytes| {
                let mut news = None;
                {
                    let mut l = link.lock().unwrap();
                    b.take(&piece, |line| {
                        if l.slow.line(line, chrono::Utc::now()) {
                            news = Some(l.slow.facts.clone());
                        }
                    });
                }
                if let Some(facts) = news {
                    emit(Event::Facts { facts: Box::new(facts) });
                }
                std::future::ready(Ok(()))
            };
            // The rest goes on without it, so its failure only means another attempt later.
            let _ = ssh.exec_stream(&plan.slow, Bytes::new(), sink).await;
            tokio::time::sleep(Duration::from_secs(10)).await;
        }
    };
    let quiet = async {
        loop {
            tokio::time::sleep(Duration::from_millis(500)).await;
            if link.lock().unwrap().heard.elapsed() > plan.silence {
                return;
            }
        }
    };
    let e = tokio::select! {
        e = fast => e,
        () = quiet => AppError::new(Code::Network, "SSH: the server stopped answering"),
        () = slow => unreachable!(),
    };
    *count = link.lock().unwrap().samples;
    e
}

/// Follows a server until `stop`. A lost connection is opened again by itself, each time waiting longer.
pub async fn follow<C, Fut, F>(connect: C, stop: CancellationToken, plan: &Plan, emit: F)
where
    C: Fn() -> Fut,
    Fut: Future<Output = Result<Ssh>>,
    F: Fn(Event) + Send + Sync,
{
    let work = async {
        let mut tries = 0;
        loop {
            let e = match connect().await {
                Ok(ssh) => {
                    emit(Event::Up);
                    let mut samples = 0;
                    let e = read(&ssh, plan, &emit, &mut samples).await;
                    if samples > 0 {
                        tries = 0;
                    }
                    e
                }
                Err(e) => e,
            };
            // Refused credentials or another host key do not fix themselves, and insisting gets addresses banned.
            let again = matches!(e.code, Code::Network | Code::Remote);
            let wait = plan.waits.get(tries).or(plan.waits.last()).copied().filter(|_| again);
            emit(Event::Down { code: e.code, detail: e.detail, retry_in: wait });
            let Some(wait) = wait else { return };
            tries += 1;
            tokio::time::sleep(Duration::from_secs(wait)).await;
        }
    };
    // Leaving drops the connection, and without anybody to write to the scripts end.
    tokio::select! { () = work => {}, () = stop.cancelled() => {} }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_survive_any_cut() {
        let (mut l, mut got) = (Lines::default(), vec![]);
        for piece in ["ab", "c\nd", "\n\ne\u{f1}".split_at(3).0, "f\n"] {
            l.take(piece.as_bytes(), |s| got.push(s.to_string()));
        }
        assert_eq!(got, ["abc", "d", "", "ef"]);
        l.take(&vec![b'x'; Lines::LONGEST + 1], |_| panic!());
        assert!(l.0.is_empty(), "a line without end does not fill the memory");
    }

    #[test]
    fn the_scripts_only_read() {
        let plan = Plan::default();
        for s in [&plan.fast, &plan.slow] {
            let code: String = s.lines().filter(|l| !l.trim_start().starts_with('#')).collect::<Vec<_>>().join("\n");
            for never in [".env", "shadow", "privkey", "mktemp", "tee ", "rm ", " kill ", "docker exec", "\r"] {
                assert!(!code.contains(never), "{never}");
            }
            // The only redirection to a file is to nowhere.
            let quiet = code.replace("2>/dev/null", "").replace(">/dev/null", "").replace("2>&1", "");
            for (at, _) in quiet.match_indices('>') {
                let near = &quiet[at.saturating_sub(12)..(at + 8).min(quiet.len())];
                let compare = [" > ", ">=", "> 0", "-> "].iter().any(|c| near.contains(c));
                assert!(compare, "{near}");
            }
        }
    }
}
