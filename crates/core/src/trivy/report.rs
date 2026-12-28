//! What Trivy found, made small enough for a screen. The text around a secret, which can hold its value, is
//! not even read into memory as such: no structure here has a place for it.
use crate::{
    error::{AppError, Code, Result},
    work::Said,
};
use chrono::{DateTime, Utc};
use flate2::read::GzDecoder;
use serde::{
    de::{IgnoredAny, SeqAccess, Visitor},
    Deserialize, Deserializer, Serialize,
};
use std::{
    collections::{HashMap, HashSet},
    io::{BufReader, Read},
    marker::PhantomData,
};

/// Bytes that a result has at most, compressed and open.
pub(super) const PACKED: u64 = 24_000_000;
const OPEN: u64 = 400_000_000;
/// Elements of a list that are read, and findings that reach the screen.
const READ: usize = 60_000;
const SHOWN: usize = 5_000;
const GONE: usize = 500;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Unknown,
}
impl Severity {
    fn named(name: &str) -> Self {
        match name {
            "CRITICAL" => Self::Critical,
            "HIGH" => Self::High,
            "MEDIUM" => Self::Medium,
            "LOW" => Self::Low,
            _ => Self::Unknown,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Vulnerability,
    Configuration,
    Secret,
}
impl Kind {
    fn word(self) -> &'static str {
        match self {
            Self::Vulnerability => "vulnerability",
            Self::Configuration => "configuration",
            Self::Secret => "secret",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Finding {
    /// Identifies it in the list of the accepted ones, whatever the target.
    pub what: String,
    pub kind: Kind,
    pub id: String,
    pub severity: Severity,
    pub package: String,
    pub file: String,
    /// Zero when it is not known.
    pub line: u64,
    pub installed: String,
    pub fixed: String,
    /// What the distribution says of it when there is no fix: `will_not_fix`, `affected`…
    pub status: String,
    pub title: String,
    pub help: String,
    pub url: String,
    /// It was not in the scan before.
    pub new: bool,
    /// Why somebody accepted it.
    pub ignored: Option<String>,
}

/// Without the accepted ones.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Counts {
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub unknown: usize,
    pub vulnerabilities: usize,
    pub configuration: usize,
    pub secrets: usize,
    pub fixable: usize,
    /// Only while several are added up: all of them could be looked at whole.
    #[serde(skip)]
    pub(super) whole: bool,
}
impl Counts {
    fn count(&mut self, f: &Finding) {
        *match f.severity {
            Severity::Critical => &mut self.critical,
            Severity::High => &mut self.high,
            Severity::Medium => &mut self.medium,
            Severity::Low => &mut self.low,
            Severity::Unknown => &mut self.unknown,
        } += 1;
        *match f.kind {
            Kind::Vulnerability => &mut self.vulnerabilities,
            Kind::Configuration => &mut self.configuration,
            Kind::Secret => &mut self.secrets,
        } += 1;
        self.fixable += usize::from(!f.fixed.is_empty());
    }
    pub(super) fn add(&mut self, o: &Self) {
        self.critical += o.critical;
        self.high += o.high;
        self.medium += o.medium;
        self.low += o.low;
        self.unknown += o.unknown;
        self.vulnerabilities += o.vulnerabilities;
        self.configuration += o.configuration;
        self.secrets += o.secrets;
        self.fixable += o.fixable;
    }
    pub(super) fn total(&self) -> usize {
        self.vulnerabilities + self.configuration + self.secrets
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Summary {
    pub counts: Counts,
    pub ignored: usize,
    /// There was a scan before to compare with.
    pub compared: bool,
    pub new: usize,
    pub gone: usize,
    pub os: String,
    /// Its distribution no longer publishes fixes.
    pub ended: bool,
    /// What was looked for: `vuln`, `misconfig`, `secret`, and `nojava` when Java programs were left out.
    pub looked: Vec<String>,
    /// Something was not looked at or not read, so finding nothing does not mean that there is nothing.
    #[serde(default)]
    pub partial: bool,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Report {
    pub key: String,
    pub kind: String,
    pub name: String,
    pub at: Option<DateTime<Utc>>,
    pub summary: Summary,
    pub findings: Vec<Finding>,
    /// What the scan before had and this one does not.
    pub gone: Vec<Finding>,
    /// Findings that did not fit. They are the least serious.
    pub left_out: usize,
    /// What was not looked at, or not known.
    pub notes: Vec<Said>,
    /// The kinds of things that Trivy looked at.
    #[serde(skip)]
    pub(super) classes: Vec<String>,
    /// Part of the result was not read.
    #[serde(skip)]
    pub(super) cut: bool,
    /// There is a result before this one, and it cannot be read.
    #[serde(skip)]
    pub(super) blind: bool,
    /// The list of accepted findings could be read.
    #[serde(skip)]
    pub(super) settled: bool,
}

/// A finding that somebody accepted, for the whole server.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Ignored {
    pub what: String,
    /// What it said when it was accepted.
    pub about: String,
    pub reason: String,
    pub at: DateTime<Utc>,
}

fn is_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 120 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
}

/// The identifier inside of a `what`, when it is a valid one.
pub(super) fn id_of(what: &str) -> Option<&str> {
    let mut parts = what.splitn(3, '|');
    let (kind, id, rest) = (parts.next()?, parts.next()?, parts.next()?);
    let known = ["vulnerability", "configuration", "secret"].contains(&kind);
    (known && is_id(id) && rest.len() <= 1000 && !rest.chars().any(char::is_control)).then_some(id)
}

/// A list of which only the first elements are kept, however long it is.
struct Capped<T>(Vec<T>, bool);
impl<T> Default for Capped<T> {
    fn default() -> Self {
        Self(vec![], false)
    }
}
impl<'de, T: Deserialize<'de>> Deserialize<'de> for Capped<T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct V<T>(PhantomData<T>);
        impl<'de, T: Deserialize<'de>> Visitor<'de> for V<T> {
            type Value = Capped<T>;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a list")
            }
            fn visit_unit<E>(self) -> std::result::Result<Self::Value, E> {
                Ok(Capped::default())
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> std::result::Result<Self::Value, A::Error> {
                let mut all = Vec::new();
                while all.len() < READ {
                    match seq.next_element()? {
                        Some(x) => all.push(x),
                        None => return Ok(Capped(all, false)),
                    }
                }
                let mut cut = false;
                while seq.next_element::<IgnoredAny>()?.is_some() {
                    cut = true;
                }
                Ok(Capped(all, cut))
            }
        }
        d.deserialize_any(V(PhantomData))
    }
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
struct Raw {
    created_at: String,
    metadata: Metadata,
    results: Capped<Group>,
}
#[derive(Default, Deserialize)]
#[serde(default)]
struct Metadata {
    #[serde(rename = "OS")]
    os: Os,
}
#[derive(Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
struct Os {
    family: String,
    name: String,
    #[serde(rename = "EOSL")]
    ended: bool,
}
#[derive(Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
struct Group {
    target: String,
    class: String,
    vulnerabilities: Capped<Vulnerability>,
    misconfigurations: Capped<Misconfiguration>,
    secrets: Capped<Secret>,
}
#[derive(Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
struct Vulnerability {
    #[serde(rename = "VulnerabilityID")]
    id: String,
    pkg_name: String,
    pkg_path: String,
    installed_version: String,
    fixed_version: String,
    status: String,
    severity: String,
    title: String,
    #[serde(rename = "PrimaryURL")]
    url: String,
}
#[derive(Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
struct Misconfiguration {
    #[serde(rename = "ID")]
    id: String,
    title: String,
    resolution: String,
    severity: String,
    status: String,
    #[serde(rename = "PrimaryURL")]
    url: String,
    cause_metadata: Cause,
}
#[derive(Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
struct Cause {
    start_line: u64,
}
/// `Match` and `Code` hold the line of the secret. They are left out on purpose.
#[derive(Default, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
struct Secret {
    #[serde(rename = "RuleID")]
    id: String,
    severity: String,
    title: String,
    start_line: u64,
}

/// Text of a stranger: one line, without characters that turn it around, and not too long.
fn clean(text: &str, most: usize) -> String {
    let odd =
        |c: char| matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}');
    let one = text.chars().filter(|c| !odd(*c)).map(|c| if c.is_control() { ' ' } else { c });
    one.take(most).collect::<String>().trim().to_string()
}

fn open(packed: &[u8]) -> Result<Raw> {
    let bad = |e: serde_json::Error| AppError::new(Code::Remote, format!("The result of Trivy cannot be read: {e}"));
    serde_json::from_reader(BufReader::with_capacity(1 << 16, GzDecoder::new(packed).take(OPEN))).map_err(bad)
}

/// The second one says that some of them were left out.
fn findings(groups: Capped<Group>) -> (Vec<Finding>, bool) {
    let (mut out, mut seen, mut cut) = (Vec::new(), HashSet::new(), groups.1);
    for g in &groups.0 {
        cut |= g.vulnerabilities.1 || g.misconfigurations.1 || g.secrets.1;
    }
    let mut push = |f: Finding| {
        if !is_id(&f.id) || out.len() >= READ {
            cut = true;
        } else if seen.insert((f.what.clone(), f.installed.clone(), f.line)) {
            out.push(f);
        }
    };
    let make = |kind: Kind, id: &str, severity: &str, title: &str, (package, file): (String, String)| Finding {
        what: format!("{}|{id}|{}", kind.word(), if package.is_empty() { &file } else { &package }),
        kind,
        id: id.into(),
        severity: Severity::named(severity),
        package,
        file,
        line: 0,
        installed: String::new(),
        fixed: String::new(),
        status: String::new(),
        title: clean(title, 300),
        help: String::new(),
        url: String::new(),
        new: false,
        ignored: None,
    };
    // Only addresses that a browser opens as a page.
    let link = |u: &str| if u.starts_with("https://") && u.len() < 500 { clean(u, 500) } else { String::new() };
    for g in groups.0 {
        let target = clean(&g.target, 400);
        for v in g.vulnerabilities.0 {
            // The packages of the system are not in a file of their own.
            let file = match (g.class.as_str(), v.pkg_path.is_empty()) {
                ("os-pkgs", _) => String::new(),
                (_, true) => target.clone(),
                _ => clean(&v.pkg_path, 400),
            };
            push(Finding {
                installed: clean(&v.installed_version, 120),
                fixed: clean(&v.fixed_version, 200),
                status: clean(&v.status, 40),
                url: link(&v.url),
                ..make(Kind::Vulnerability, &v.id, &v.severity, &v.title, (clean(&v.pkg_name, 200), file))
            });
        }
        for m in g.misconfigurations.0.into_iter().filter(|m| m.status.is_empty() || m.status == "FAIL") {
            push(Finding {
                line: m.cause_metadata.start_line,
                help: clean(&m.resolution, 500),
                url: link(&m.url),
                ..make(Kind::Configuration, &m.id, &m.severity, &m.title, (String::new(), target.clone()))
            });
        }
        for s in g.secrets.0 {
            push(Finding {
                line: s.start_line,
                ..make(Kind::Secret, &s.id, &s.severity, &s.title, (String::new(), target.clone()))
            });
        }
    }
    (out, cut)
}

/// Whether the two scans looked for this kind in the same way.
fn comparable(kind: Kind, now: &[String], before: &[String]) -> bool {
    let both = |w: &str| now.iter().any(|x| x == w) && before.iter().any(|x| x == w);
    let same = |w: &str| now.iter().any(|x| x == w) == before.iter().any(|x| x == w);
    match kind {
        Kind::Vulnerability => both("vuln") && same("nojava"),
        Kind::Configuration => both("misconfig"),
        Kind::Secret => both("secret"),
    }
}

/// A scan as the server keeps it, with what it looked for.
pub(super) struct Kept<'a> {
    pub packed: &'a [u8],
    pub looked: Vec<String>,
}

pub(super) fn read(last: Kept, before: Option<Kept>, ignored: &[Ignored]) -> Result<Report> {
    let raw = open(last.packed)?;
    let os = clean(&format!("{} {}", raw.metadata.os.family, raw.metadata.os.name), 100);
    let mut classes: Vec<String> = raw.results.0.iter().map(|g| g.class.clone()).collect();
    classes.sort();
    classes.dedup();
    let (found, cut) = findings(raw.results);
    let mut r = Report {
        at: DateTime::parse_from_rfc3339(&raw.created_at).ok().map(|d| d.to_utc()),
        summary: Summary { os, ended: raw.metadata.os.ended, looked: last.looked, ..Default::default() },
        findings: found,
        classes,
        cut,
        ..Default::default()
    };
    let accepted: HashMap<&str, &str> = ignored.iter().map(|i| (i.what.as_str(), i.reason.as_str())).collect();
    let before = before.and_then(|b| match open(b.packed) {
        Ok(raw) => Some((findings(raw.results).0, b.looked)),
        Err(_) => {
            r.blind = true;
            None
        }
    });
    if let Some((before, looked)) = before {
        let place = |f: &Finding| (f.what.clone(), f.file.clone());
        let had: HashSet<_> = before.iter().map(place).collect();
        let has: HashSet<_> = r.findings.iter().map(place).collect();
        let now = r.summary.looked.clone();
        r.summary.compared =
            [Kind::Vulnerability, Kind::Configuration, Kind::Secret].into_iter().any(|k| comparable(k, &now, &looked));
        for f in r.findings.iter_mut().filter(|f| comparable(f.kind, &now, &looked)) {
            f.new = !had.contains(&place(f));
        }
        let gone = |f: &Finding| comparable(f.kind, &now, &looked) && !has.contains(&place(f));
        r.gone = before.into_iter().filter(gone).filter(|f| !accepted.contains_key(f.what.as_str())).collect();
    }
    for f in &mut r.findings {
        f.ignored = accepted.get(f.what.as_str()).map(|r| r.to_string());
        if f.ignored.is_some() {
            r.summary.ignored += 1;
        } else {
            r.summary.counts.count(f);
            r.summary.new += usize::from(f.new);
        }
    }
    r.summary.gone = r.gone.len();
    let order = |a: &Finding, b: &Finding| {
        let key = |f: &Finding| (f.severity, f.fixed.is_empty(), f.kind);
        key(a).cmp(&key(b)).then_with(|| a.package.cmp(&b.package)).then_with(|| a.id.cmp(&b.id))
    };
    r.findings.sort_by(order);
    r.gone.sort_by(order);
    r.left_out = r.findings.len().saturating_sub(SHOWN);
    r.findings.truncate(SHOWN);
    r.gone.truncate(GONE);
    Ok(r)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{write::GzEncoder, Compression};
    use std::io::Write;

    fn pack(text: &str) -> Vec<u8> {
        let mut z = GzEncoder::new(Vec::new(), Compression::fast());
        z.write_all(text.as_bytes()).unwrap();
        z.finish().unwrap()
    }
    fn words(s: &str) -> Vec<String> {
        s.split(',').map(String::from).collect()
    }
    fn look(now: &str, before: Option<&str>, ignored: &[Ignored]) -> Report {
        let (a, b) = (pack(now), before.map(pack));
        let all = || words("vuln,misconfig,secret");
        let before = b.as_deref().map(|packed| Kept { packed, looked: all() });
        read(Kept { packed: &a, looked: all() }, before, ignored).unwrap()
    }

    // Written by Trivy 0.77.0 for a folder made for this, with less fields.
    const REAL: &str = include_str!("../../tests/trivy-folder.json");

    #[test]
    fn a_real_result_is_read_and_no_secret_gets_out() {
        let r = look(REAL, None, &[]);
        let c = &r.summary.counts;
        assert!(c.vulnerabilities > 0 && c.configuration > 0 && c.secrets == 2 && c.fixable > 0, "{c:?}");
        let s: Vec<_> = r.findings.iter().filter(|f| f.kind == Kind::Secret).collect();
        assert!(s.iter().all(|f| f.file == "src/config.js" && f.line > 0 && !f.title.is_empty()), "{s:?}");
        let text = serde_json::to_string(&r).unwrap();
        // The value, what is left of it, and the line where it is.
        for word in ["AKIA", "ghp_", "const k", "const gh", "*****", "\"Match\"", "\"Code\"", "THE-VALUE"] {
            assert!(!text.contains(word), "{word}");
        }
        let v = r.findings.iter().find(|f| f.package == "lodash").unwrap();
        assert!(v.installed == "4.17.4" && !v.fixed.is_empty() && v.file == "package-lock.json", "{v:?}");
        assert!(v.url.starts_with("https://"));
        assert!(r.findings.windows(2).all(|w| w[0].severity <= w[1].severity));
    }

    fn vulnerability(id: &str, package: &str, title: &str) -> String {
        serde_json::json!({"VulnerabilityID": id, "PkgName": package, "InstalledVersion": "1", "Severity": "HIGH", "Title": title, "PrimaryURL": "javascript:alert(1)"}).to_string()
    }
    fn result(all: &[String]) -> String {
        format!(
            r#"{{"CreatedAt":"2026-12-27T10:00:00Z","Metadata":{{"OS":{{"Family":"debian","Name":"10","EOSL":true}}}},"Results":[{{"Target":"x (debian 10)","Class":"os-pkgs","Vulnerabilities":[{}]}},{{"Target":"y","Vulnerabilities":null}}]}}"#,
            all.join(",")
        )
    }

    #[test]
    fn what_changed_is_told_and_only_for_what_both_looked_for() {
        let a = result(&[vulnerability("CVE-1", "a", ""), vulnerability("CVE-2", "b", "")]);
        let b = result(&[vulnerability("CVE-2", "b", ""), vulnerability("CVE-3", "c", "")]);
        let r = look(&b, Some(&a), &[]);
        let new: Vec<_> = r.findings.iter().filter(|f| f.new).map(|f| f.id.as_str()).collect();
        assert_eq!((new, r.gone[0].id.as_str()), (vec!["CVE-3"], "CVE-1"));
        assert_eq!((r.summary.new, r.summary.gone, r.summary.compared, r.summary.ended), (1, 1, true, true));
        // A scan that only looked for secrets says nothing about the vulnerabilities.
        let (a, b) = (pack(&a), pack(&result(&[])));
        let before = Some(Kept { packed: &a, looked: words("vuln") });
        let r = read(Kept { packed: &b, looked: words("secret") }, before, &[]).unwrap();
        assert!(!r.summary.compared && r.gone.is_empty());
        // An unreadable one before does not hide the last one.
        let before = Some(Kept { packed: b"no", looked: words("secret") });
        let r = read(Kept { packed: &b, looked: words("secret") }, before, &[]).unwrap();
        assert!(r.blind && !r.summary.compared);
    }

    #[test]
    fn an_accepted_finding_is_not_counted() {
        let text = result(&[vulnerability("CVE-1", "a", ""), vulnerability("CVE-1", "b", "")]);
        let i = Ignored {
            what: "vulnerability|CVE-1|a".into(),
            about: String::new(),
            reason: "not used".into(),
            at: Utc::now(),
        };
        let r = look(&text, Some(&result(&[])), &[i]);
        assert_eq!((r.summary.counts.high, r.summary.ignored, r.summary.new), (1, 1, 1));
        assert_eq!(r.findings.iter().find(|f| f.package == "a").unwrap().ignored.as_deref(), Some("not used"));
    }

    #[test]
    fn hostile_text_stays_text() {
        let evil = "<img src=x onerror=alert(1)>\u{202e}\n\u{1b}[31m'; reboot #";
        let r = look(&result(&[vulnerability("CVE-1", evil, evil), vulnerability("$(reboot)|x", "a", "")]), None, &[]);
        assert!(r.findings.len() == 1 && r.cut, "it is not left out in silence");
        let f = &r.findings[0];
        assert!(f.url.is_empty() && !f.title.contains(['\n', '\u{1b}', '\u{202e}']) && f.title.starts_with("<img"));
        assert!(id_of("vulnerability|CVE-1|a").is_some() && id_of("secret|aws|/a b|c").is_some());
        for bad in ["", "x|CVE-1|a", "secret||a", "secret|a", "secret|-- a|b", "secret|a|b\nc"] {
            assert!(id_of(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn a_huge_result_is_cut_and_the_worst_stays() {
        let mut all: Vec<_> = (0..70_000).map(|i| vulnerability(&format!("CVE-{i}"), "p", "t")).collect();
        all[50_000] = all[50_000].replace("HIGH", "CRITICAL");
        let r = look(&result(&all), None, &[]);
        assert_eq!((r.findings.len(), r.left_out, r.cut), (SHOWN, READ - SHOWN, true));
        assert_eq!(r.findings[0].id, "CVE-50000");
        let empties = format!(r#"{{"Results":[{}{{}}]}}"#, "{},".repeat(3_000_000));
        assert!(look(&empties, None, &[]).findings.is_empty());
    }

    #[test]
    fn a_cut_result_is_an_error_and_an_empty_one_is_not() {
        let cut = pack(&REAL[..REAL.len() / 2]);
        assert!(read(Kept { packed: &cut, looked: vec![] }, None, &[]).is_err());
        assert!(read(Kept { packed: b"", looked: vec![] }, None, &[]).is_err());
        let r = look(r#"{"SchemaVersion":2,"Results":null}"#, None, &[]);
        assert!(r.findings.is_empty() && r.summary.counts.total() == 0);
    }
}
