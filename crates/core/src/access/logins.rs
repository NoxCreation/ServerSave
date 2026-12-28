//! Who came in and who tried. The log of sshd has everything; `last` only knows the sessions with a terminal.
use super::{fields, script, Place, ME};
use crate::{error::Result, ssh::Ssh};
use chrono::{DateTime, Duration, FixedOffset, NaiveDateTime, TimeZone, Utc};
use regex::Regex;
use serde::Serialize;
use std::{
    collections::{HashMap, HashSet},
    sync::LazyLock,
};

const MOST: usize = 500;

/// Leaves out of the log what is not about entering, on the server itself: with an open port 22 most of it
/// is noise, and it can be hundreds of thousands of lines. The address is always the last one of the line,
/// because the name of the user is written by whoever tries.
pub(super) const LOG: &str = r#"
for b in secure auth.log; do
  for f in $(ls -t "$logs/$b" "$logs/$b".1 "$logs/$b"-* 2>/dev/null | grep -Ev '\.(gz|xz|zst|bz2)$' | head -n 3); do list="$f ${list:-}"; done
done
if [ -n "${list:-}" ]; then cat $list 2>/dev/null | tail -c 30000000 | grep -aE 'sshd(-session)?\[[0-9]+\]: ' > "$w/log"; from=log; fi
if [ ! -s "$w/log" ] && has journalctl; then
  lim 30 journalctl -q -t sshd -t sshd-session --since '-30 days' -o short-unix --no-pager 2>/dev/null | tail -n 300000 > "$w/log"; from=journal
fi
"#;

const SIFT: &str = r#"
{
  if (!match($0, /sshd(-session)?\[[0-9]+\]: /)) next
  head = substr($0, 1, RSTART - 1); pid = substr($0, RSTART, RLENGTH); gsub(/[^0-9]/, "", pid); msg = substr($0, RSTART + RLENGTH)
  split(head, h, " "); at = (h[1] ~ /^[0-9]/) ? h[1] : h[1] " " h[2] " " h[3]
  if (!since) { since = at; print "since\t" at }
}
msg ~ /^Accepted / { print "in\t" pid "\t" at "\t" msg; next }
msg ~ /^pam_unix\(sshd:session\): session closed for user / || msg ~ /^Disconnected from user .* port [0-9]+$/ { print "out\t" pid "\t" at "\t" msg; next }
{
  times = 1; m = msg
  if (m ~ /^message repeated [0-9]+ times: \[ /) { split(m, r, " "); times = r[3]; sub(/^message repeated [0-9]+ times: \[ /, "", m); sub(/\]$/, "", m) }
  if (m ~ /^Failed [^ ]+ for / && match(m, / from [0-9a-fA-F.:]+ port [0-9]+( ssh2)?(: .*)?$/)) {
    split(substr(m, RSTART + 6), a, " "); who = substr(m, 1, RSTART - 1); sub(/^Failed [^ ]+ for (invalid user )?/, "", who); failed[pid] = 1
  } else if (m ~ /^(Connection closed by|Disconnected from|Connection reset by) (authenticating|invalid) user / && match(m, / [0-9a-fA-F.:]+ port [0-9]+ \[preauth\]$/)) {
    if (pid in failed) next
    split(substr(m, RSTART + 1), a, " "); who = substr(m, 1, RSTART - 1); sub(/^[A-Za-z ]* (authenticating|invalid) user /, "", who)
  } else next
  n[a[1]] += times; last[a[1]] = at; user[a[1]] = substr(who, 1, 40)
}
END { for (x in n) print "bad\t" n[x] "\t" x "\t" last[x] "\t" user[x] }
"#;

/// Of all that, the sign-ins and the hundred addresses that tried most.
const SHOW: &str = r#"
{ grep -a '^since' "$w/seen"; grep -aE '^(in|out)' "$w/seen" | tail -n 3000; grep -a '^bad' "$w/seen" | sort -t "$(printf '\t')" -k 2,2nr | head -n 100; } > "$w/few"
say log "$(cat "$w/few")"
say tried "$(awk -F '\t' '$1 == "bad" { n += $2; a++ } END { print n + 0, a + 0 }' "$w/seen")"
say from "$from"; say now "$(date '+%s %z')"
"#;

/// Sign-ins only, for the last use of each key.
pub(super) fn sift() -> String {
    format!("{LOG}awk '{SIFT}' \"$w/log\" > \"$w/seen\" 2>/dev/null\n{SHOW}")
}

const PEOPLE: &str = r#"
if has last; then say last "$(lim 10 last -F -w -i -n 300 2>/dev/null)"; fi
say alive "$(ps -eo pid=,args= 2>/dev/null | sed -n 's/^ *\([0-9]*\) sshd\(-session\)\{0,1\}: .*/\1/p')"
say me "$(me)"
p=$$; while [ "${p:-1}" -gt 1 ] 2>/dev/null; do echo "$p"; p=$(sed 's/^.*) [A-Za-z] \([0-9]*\) .*/\1/' "/proc/$p/stat" 2>/dev/null); done > "$w/up"
say up "$(cat "$w/up")"
exit 0"#;

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct SignIn {
    pub user: String,
    pub address: String,
    pub at: DateTime<Utc>,
    pub until: Option<DateTime<Utc>>,
    /// Inside now.
    pub open: bool,
    /// `publickey`, `password` and so on, or empty when only the terminal is known.
    pub method: String,
    /// Fingerprint of the key.
    pub key: Option<String>,
    /// It comes from the address of ServerSave.
    pub mine: bool,
    /// The connection that asked for this list.
    pub current: bool,
    #[serde(skip)]
    port: String,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Attempts {
    pub address: String,
    pub times: u64,
    pub last: Option<DateTime<Utc>>,
    /// The last name that was tried.
    pub user: String,
    pub mine: bool,
}

#[derive(Debug, Default, Serialize)]
pub struct Visits {
    /// The newest first.
    pub signins: Vec<SignIn>,
    pub attempts: Vec<Attempts>,
    /// All of them, also those of addresses that are not listed.
    pub failed: u64,
    pub addresses: u64,
    /// Nothing is known from before.
    pub since: Option<DateTime<Utc>>,
    /// `log`, `journal`, or empty when the server keeps neither.
    pub from: String,
    /// The address that ServerSave comes from, as the server sees it.
    pub me: String,
}

/// `1767000000.12`, `2026-12-27T10:11:12.5+01:00`, or `Dec 27 10:11:12`, which has neither year nor zone.
fn moment(text: &str, zone: FixedOffset, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
    if let Some(s) = text.split('.').next().and_then(|s| s.parse::<i64>().ok()) {
        return DateTime::from_timestamp(s, 0);
    }
    if text.starts_with(|c: char| c.is_ascii_digit()) {
        return DateTime::parse_from_rfc3339(text).ok().map(|d| d.to_utc());
    }
    let year = now.with_timezone(&zone).format("%Y").to_string().parse::<i32>().ok()?;
    let at = |y: i32| {
        let day = NaiveDateTime::parse_from_str(&format!("{y} {text}"), "%Y %b %e %H:%M:%S").ok()?;
        zone.from_local_datetime(&day).single().map(|d| d.to_utc())
    };
    at(year).filter(|d| *d <= now + Duration::days(1)).or_else(|| at(year - 1))
}

fn clock(text: &str) -> (DateTime<Utc>, FixedOffset) {
    let (s, z) = text.trim().split_once(' ').unwrap_or((text.trim(), "+0000"));
    let zone = z.get(1..3).zip(z.get(3..5)).and_then(|(h, m)| {
        let s = h.parse::<i32>().ok()? * 3600 + m.parse::<i32>().ok()? * 60;
        FixedOffset::east_opt(if z.starts_with('-') { -s } else { s })
    });
    let now = s.parse().ok().and_then(|s| DateTime::from_timestamp(s, 0)).unwrap_or_else(Utc::now);
    (now, zone.unwrap_or_else(|| FixedOffset::east_opt(0).expect("valid zone")))
}

/// `root pts/0 203.0.113.5 Fri Dec 26 20:00:00 2026 - Fri Dec 26 20:10:00 2026 (00:10)`
fn terminals(text: &str, zone: FixedOffset) -> Vec<SignIn> {
    static LINE: LazyLock<Regex> = LazyLock::new(|| {
        let day = r"\w{3} (\w{3} +\d+ \d\d:\d\d:\d\d \d{4})";
        Regex::new(&format!(r"^(\S+) +(?:pts/\d+|ssh) +([0-9a-fA-F.:]+) +{day}(?: +- +{day}| +(still|gone|-))?"))
            .expect("valid pattern")
    });
    let at = |t: &str| {
        let d = NaiveDateTime::parse_from_str(t, "%b %e %H:%M:%S %Y").ok()?;
        zone.from_local_datetime(&d).single().map(|d| d.to_utc())
    };
    let one = |l: &str| {
        let c = LINE.captures(l)?;
        let address = c[2].to_string();
        // Without an address it did not come over the network.
        if matches!(address.as_str(), "0.0.0.0" | "::") {
            return None;
        }
        Some(SignIn {
            user: c[1].into(),
            address,
            at: at(&c[3])?,
            until: c.get(4).and_then(|t| at(t.as_str())),
            open: c.get(5).is_some_and(|w| w.as_str() == "still"),
            ..Default::default()
        })
    };
    text.lines().filter_map(one).collect()
}

fn parse(out: &str) -> Visits {
    static ACCEPTED: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^Accepted (\S+) for (.+) from (\S+) port (\d+)(?: ssh2)?(?:: \S+ (SHA256:\S+).*)?$")
            .expect("valid pattern")
    });
    static LEFT: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^Disconnected from user .+ (\S+) port (\d+)$").expect("valid pattern"));
    let all: HashMap<&str, String> =
        fields(out).into_iter().map(|(k, v)| (k, v.into_iter().next().unwrap_or_default())).collect();
    let get = |k: &str| all.get(k).map(String::as_str).unwrap_or("");
    let (now, zone) = clock(get("now"));
    let alive: HashSet<&str> = get("alive").lines().collect();
    let up: HashSet<&str> = get("up").lines().collect();
    let mut v = Visits { from: get("from").into(), me: get("me").trim().into(), ..Default::default() };
    let mut inside: HashMap<&str, usize> = HashMap::new();
    for l in get("log").lines() {
        match l.split('\t').collect::<Vec<_>>()[..] {
            ["since", at] => v.since = moment(at, zone, now),
            ["in", pid, at, msg] => {
                let Some((c, at)) = ACCEPTED.captures(msg).zip(moment(at, zone, now)) else { continue };
                inside.insert(pid, v.signins.len());
                v.signins.push(SignIn {
                    user: c[2].into(),
                    address: c[3].into(),
                    at,
                    method: c[1].into(),
                    key: c.get(5).map(|k| k.as_str().into()),
                    port: c[4].into(),
                    ..Default::default()
                });
            }
            ["out", pid, at, msg] => {
                // The process that says goodbye is not always the one that let in.
                let who = LEFT.captures(msg);
                let found = match &who {
                    Some(c) => v.signins.iter().rposition(|s| s.address == c[1] && s.port == c[2]),
                    None => inside.remove(pid),
                };
                if let Some(s) = found.and_then(|i| v.signins.get_mut(i)).filter(|s| s.until.is_none()) {
                    s.until = moment(at, zone, now);
                }
            }
            ["bad", times, address, at, user] => v.attempts.push(Attempts {
                address: address.into(),
                times: times.parse().unwrap_or(1),
                last: moment(at, zone, now),
                user: user.into(),
                mine: address == v.me,
            }),
            _ => {}
        }
    }
    for (pid, i) in &inside {
        let s = &mut v.signins[*i];
        s.open = s.until.is_none() && alive.contains(pid);
        s.current = s.open && up.contains(pid);
    }
    // `last` goes further back than the log, or is all there is.
    let first = v.signins.first().map(|s| s.at);
    v.signins.extend(terminals(get("last"), zone).into_iter().filter(|s| first.is_none_or(|f| s.at < f)));
    if v.me.is_empty() {
        v.me = v.signins.iter().find(|s| s.current).map(|s| s.address.clone()).unwrap_or_default();
    }
    for s in &mut v.signins {
        s.mine = !v.me.is_empty() && s.address == v.me;
    }
    v.signins.sort_by_key(|s| std::cmp::Reverse(s.at));
    v.signins.truncate(MOST);
    let mut count = get("tried").split_whitespace().map(|n| n.parse().unwrap_or(0));
    (v.failed, v.addresses) = (count.next().unwrap_or(0), count.next().unwrap_or(0));
    v
}

pub(super) async fn read(ssh: &Ssh, place: &Place) -> Result<Visits> {
    Ok(parse(&script(ssh, place, &format!("{ME}{}{PEOPLE}", sift())).await?.ok()?.text()))
}

/// When each key was used last, and from where. Also since when the log knows it.
pub(super) type Uses = (HashMap<String, (DateTime<Utc>, String)>, Option<DateTime<Utc>>);
pub(super) async fn uses(ssh: &Ssh, place: &Place) -> Result<Uses> {
    let v = parse(&script(ssh, place, &format!("{}exit 0", sift())).await?.ok()?.text());
    let mut last = HashMap::new();
    for s in v.signins {
        if let Some(k) = s.key {
            last.entry(k).or_insert((s.at, s.address));
        }
    }
    Ok((last, v.since))
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{prelude::BASE64_STANDARD, Engine as _};

    fn utc(s: &str) -> DateTime<Utc> {
        s.parse().unwrap()
    }
    fn out(all: &[(&str, &str)]) -> String {
        all.iter().map(|(k, v)| format!("{k} {}\n", BASE64_STANDARD.encode(v))).collect()
    }

    #[test]
    fn every_form_of_the_time_is_read() {
        let (now, zone) = clock("1767866400 -0500"); // 2026-01-08 10:00 UTC
        assert_eq!(moment("Jan  8 04:59:00", zone, now), Some(utc("2026-01-08T09:59:00Z")));
        // From before New Year.
        assert_eq!(moment("Dec 30 10:00:00", zone, now), Some(utc("2025-12-30T15:00:00Z")));
        assert_eq!(moment("1767866399.123456", zone, now), Some(utc("2026-01-08T09:59:59Z")));
        assert_eq!(moment("2026-01-08T10:59:00.12+01:00", zone, now).unwrap().timestamp(), 1767866340);
        assert_eq!(moment("rubbish here now", zone, now), None);
    }

    #[test]
    fn a_sign_in_knows_how_long_it_was_and_with_which_key() {
        let log = "since\tDec 20 00:00:01\n\
            in\t100\tDec 26 20:00:00\tAccepted publickey for root from 203.0.113.5 port 5001 ssh2: ED25519 SHA256:abc/+x\n\
            in\t101\tDec 26 20:01:00\tAccepted password for deploy from 198.51.100.7 port 5002 ssh2\n\
            out\t100\tDec 26 20:10:00\tpam_unix(sshd:session): session closed for user root\n\
            out\t999\tDec 26 20:30:00\tDisconnected from user deploy 198.51.100.7 port 5002\n\
            in\t100\tDec 27 09:00:00\tAccepted publickey for root from 203.0.113.5 port 5003 ssh2: ED25519 SHA256:abc/+x\n\
            in\t102\tDec 27 09:30:00\tAccepted publickey for root from 203.0.113.5 port 5004 ssh2: RSA SHA256:zzz\n\
            bad\t812\t192.0.2.66\tDec 27 09:59:00\tadmin\n\
            bad\t2\t203.0.113.5\tDec 27 09:00:00\troot\n";
        let last =
            "root     pts/0        203.0.113.5      Fri Dec 19 08:00:00 2026 - Fri Dec 19 08:30:00 2026  (00:30)\n\
            root     pts/1        203.0.113.5      Sat Dec 27 09:00:01 2026   still logged in\n\
            reboot   system boot  0.0.0.0          Fri Dec 18 08:00:00 2026   still running\n\
            root     tty1         0.0.0.0          Fri Dec 18 08:00:00 2026 - crash                     (1+00:00)\n\
            \n\nwtmp begins Mon Dec  1 00:00:00 2026\n";
        let v = parse(&out(&[
            ("log", log),
            ("last", last),
            ("alive", "1\n100\n"),
            ("up", "777\n100\n"),
            ("me", "203.0.113.5"),
            ("tried", "900 40"),
            ("from", "log"),
            ("now", "1798365600 +0000"), // 2026-12-27 10:00
        ]));
        assert_eq!(v.signins.len(), 5, "{:#?}", v.signins);
        let of = |at: &str| v.signins.iter().find(|s| s.at == utc(at)).unwrap();
        let first = of("2026-12-26T20:00:00Z");
        assert!(first.until == Some(utc("2026-12-26T20:10:00Z")) && first.key.as_deref() == Some("SHA256:abc/+x"));
        assert!(!first.open && first.mine);
        let other = of("2026-12-26T20:01:00Z");
        assert!(other.until == Some(utc("2026-12-26T20:30:00Z")) && other.method == "password" && !other.mine);
        // The same process number, much later.
        let now = of("2026-12-27T09:00:00Z");
        assert!(now.open && now.current && now.until.is_none());
        // It left without saying so.
        let lost = of("2026-12-27T09:30:00Z");
        assert!(!lost.open && lost.until.is_none() && !lost.current);
        assert_eq!(v.signins.last().unwrap().until, Some(utc("2026-12-19T08:30:00Z")));
        assert_eq!((v.failed, v.addresses, v.attempts.len()), (900, 40, 2));
        assert!(!v.attempts[0].mine && v.attempts[1].mine && v.attempts[0].user == "admin");
    }

    #[test]
    fn without_a_log_the_terminals_are_what_there_is() {
        let last = "ana      pts/0        2001:db8::7      Sat Dec 27 09:00:01 2026   still logged in\n\
                    ana      pts/0        192.0.2.9        Fri Dec 26 09:00:01 2026 - crash                     (1+00:00)\n";
        let v = parse(&out(&[("last", last), ("now", "1798365600 +0000")]));
        assert_eq!(v.signins.len(), 2);
        assert!(v.signins[0].open && v.signins[0].address == "2001:db8::7" && !v.signins[0].mine);
        assert!(!v.signins[1].open && v.signins[1].until.is_none());
        let none = parse("");
        assert!(none.signins.is_empty() && none.from.is_empty() && none.since.is_none());
    }
}
