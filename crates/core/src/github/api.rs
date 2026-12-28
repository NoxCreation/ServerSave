//! One request to GitHub: where its token may go, how much is read, and what its refusals mean.
use super::fail;
use crate::{
    agent::MASK,
    error::{AppError, Code, Result},
};
use base64::{engine::general_purpose::STANDARD, Engine};
use regex::Regex;
use reqwest::{header::HeaderMap, Client, Method, Response, Url};
use serde_json::Value;
use std::sync::LazyLock;

pub(crate) const API: &str = "https://api.github.com";
/// The largest answer with data. The tree of a big repository takes some megabytes.
const MAX_DATA: usize = 12 * 1024 * 1024;
/// What is kept of a text such as a log: its end.
const MAX_TEXT: usize = 1024 * 1024;
/// A longer file is not worth reading to the end.
const MAX_READ: usize = 64 * 1024 * 1024;

pub(crate) struct Reply {
    pub value: Value,
    pub headers: HeaderMap,
}

pub(crate) fn header<'a>(h: &'a HeaderMap, name: &str) -> Option<&'a str> {
    h.get(name)?.to_str().ok()
}

pub(crate) async fn request(
    http: &Client,
    method: Method,
    mut url: Url,
    token: &str,
    body: Option<&Value>,
) -> Result<Reply> {
    let lost = |e: reqwest::Error| fail(e.without_url().to_string().replace(token, MASK));
    for _ in 0..4 {
        let mut r = http
            .request(method.clone(), url.clone())
            .bearer_auth(token)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28");
        if let Some(b) = body {
            r = r.json(b);
        }
        let r = r.send().await.map_err(lost)?;
        let status = r.status();
        if status.is_redirection() {
            let to = header(r.headers(), "location").and_then(|l| url.join(l).ok());
            let to = to.ok_or_else(|| fail(format!("{status}. GitHub did not say where it moved")))?;
            // A change goes only to what it names, never to where that moved.
            if method != Method::GET {
                return Err(fail("This moved to another address. Use the new name of the repository"));
            }
            if to.origin() == url.origin() {
                url = to;
                continue;
            }
            return elsewhere(http, &url, to).await;
        }
        let headers = r.headers().clone();
        let (bytes, before) = read(r, MAX_DATA).await?;
        if before > 0 {
            return Err(fail("The answer is too large. Ask for less, for example fewer items per page"));
        }
        let value = match serde_json::from_slice::<Value>(&bytes) {
            Ok(v) => v,
            Err(_) if bytes.iter().all(u8::is_ascii_whitespace) => Value::Null,
            Err(_) => text(&bytes, 0)?,
        };
        if status.is_success() {
            return Ok(Reply { value: tidy(value), headers });
        }
        let e = refusal(status.as_u16(), &headers, &value);
        return Err(AppError::new(e.code, e.detail.replace(token, MASK)));
    }
    Err(fail("GitHub sends this address around in circles"))
}

/// Logs and files live in other places, behind an address that already gives access. The token stays here.
async fn elsewhere(http: &Client, from: &Url, to: Url) -> Result<Reply> {
    if to.scheme() != "https" && to.scheme() != from.scheme() {
        return Err(fail("GitHub answered with an address that is not safe"));
    }
    // The address is a credential too, so it never appears in an error.
    let r = http.get(to).send().await.map_err(|e| fail(e.without_url().to_string()))?;
    if !r.status().is_success() {
        return Err(fail(format!("{}. The file is not available any more", r.status())));
    }
    let headers = r.headers().clone();
    let (bytes, before) = read(r, MAX_TEXT).await?;
    Ok(Reply { value: text(&bytes, before)?, headers })
}

/// The last `keep` bytes of an answer, and how many came before.
async fn read(mut r: Response, keep: usize) -> Result<(Vec<u8>, usize)> {
    let (mut all, mut before) = (Vec::new(), 0);
    while let Some(b) = r.chunk().await.map_err(|e| fail(e.without_url().to_string()))? {
        all.extend_from_slice(&b);
        if all.len() > keep * 2 {
            let extra = all.len() - keep;
            all.drain(..extra);
            before += extra;
        }
        if before + all.len() > MAX_READ {
            return Err(fail("The file is too large to show here. Open it in GitHub"));
        }
    }
    let extra = all.len().saturating_sub(keep);
    all.drain(..extra);
    Ok((all, before + extra))
}

fn text(bytes: &[u8], before: usize) -> Result<Value> {
    if bytes.contains(&0) {
        return Err(fail("This is a file to download, not a text. Open it in GitHub"));
    }
    let t = String::from_utf8_lossy(bytes);
    let t = t.trim_start_matches(['\u{FEFF}', char::REPLACEMENT_CHARACTER]);
    if before == 0 {
        return Ok(t.into());
    }
    // The first line is cut, and half a secret would not be recognized.
    let t = t.split_once('\n').map_or("", |(_, rest)| rest);
    Ok(format!("[… {before} bytes left out …]\n{t}").into())
}

/// Takes out what gives access, and opens the files that come encoded: a secret inside could not be recognized.
fn tidy(mut v: Value) -> Value {
    static ACCESS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[?&]token=[^&\s]*").expect("valid pattern"));
    match &mut v {
        Value::Array(a) => a.iter_mut().for_each(|x| *x = tidy(x.take())),
        Value::Object(o) => {
            o.remove("temp_clone_token");
            if o.get("encoding").and_then(Value::as_str) == Some("base64") {
                if let Some(c) = o.get("content").and_then(Value::as_str) {
                    let plain = STANDARD.decode(c.split_whitespace().collect::<String>()).ok();
                    let plain = plain.and_then(|b| String::from_utf8(b).ok()).filter(|t| !t.contains('\0'));
                    // Null is a file that is not text.
                    (o["encoding"], o["content"]) = ("utf-8".into(), plain.into());
                }
            }
            for (k, x) in o.iter_mut() {
                match x {
                    Value::String(s) if k.ends_with("url") => *s = ACCESS.replace_all(s, "").into_owned(),
                    x => *x = tidy(x.take()),
                }
            }
        }
        _ => {}
    }
    v
}

/// `contents=write,workflows=write; administration=write` in words. A semicolon separates alternatives.
fn permissions(header: &str) -> String {
    let one = |p: &str| {
        let (name, level) = p.split_once('=').unwrap_or((p, ""));
        let mut name = name.trim().replace('_', " ");
        if let Some(first) = name.get_mut(..1) {
            first.make_ascii_uppercase();
        }
        match level.trim() {
            "read" => format!("{name} (read)"),
            "" => name,
            _ => format!("{name} (read and write)"),
        }
    };
    let all = |a: &str| a.split(',').filter(|p| !p.trim().is_empty()).map(one).collect::<Vec<_>>().join(" and ");
    header.split(';').map(all).filter(|a| !a.is_empty()).collect::<Vec<_>>().join(", or ")
}

fn refusal(status: u16, h: &HeaderMap, v: &Value) -> AppError {
    let message = v["message"].as_str().unwrap_or("GitHub did not accept the request");
    let short = |t: String| t.chars().take(800).collect::<String>();
    if status == 401 {
        return fail("GitHub does not accept this token. It may have expired");
    }
    if status == 429 || (status == 403 && header(h, "x-ratelimit-remaining") == Some("0")) {
        let at = header(h, "x-ratelimit-reset").and_then(|t| chrono::DateTime::from_timestamp(t.parse().ok()?, 0));
        let wait = match (header(h, "retry-after"), at) {
            (Some(s), _) => format!(" Try again in {s} seconds"),
            (_, Some(t)) => format!(" Try again at {}", t.with_timezone(&chrono::Local).format("%H:%M")),
            _ => String::new(),
        };
        return fail(format!("Too many requests to GitHub.{wait}"));
    }
    let lacks = |what: String| {
        AppError::new(Code::Permission, short(format!("The token of GitHub needs {what}. GitHub said: {message}")))
    };
    if status == 403 && message.contains("not accessible by personal access token") {
        let asked = header(h, "x-accepted-github-permissions").map(permissions).filter(|p| !p.is_empty());
        return lacks(asked.map_or("another permission".into(), |p| format!("the permission {p}")));
    }
    // A classic token gets "not found" for what its scopes do not reach.
    let scopes = |name: &str| {
        let list = header(h, name)?.split(',').map(str::trim).filter(|s| !s.is_empty());
        Some(list.collect::<Vec<_>>())
    };
    if let (403 | 404, Some(has), Some(asked)) = (status, scopes("x-oauth-scopes"), scopes("x-accepted-oauth-scopes")) {
        if !asked.is_empty() && !asked.iter().any(|a| has.contains(a)) {
            return lacks(format!("the scope {}", asked.join(" or ")));
        }
    }
    let why = v["errors"].as_array().into_iter().flatten().filter_map(|e| {
        let part = |k: &str| e[k].as_str().map(String::from);
        let field = || Some(format!("{}: {}", part("field")?, part("code")?));
        e.as_str().map(String::from).or_else(|| part("message")).or_else(field)
    });
    let parts: Vec<String> = std::iter::once(message.to_string()).chain(why).collect();
    fail(short(format!("{status}. {}", parts.join(". "))))
}

/// An answer as text for the assistant. Files and changes keep their lines, so the secrets inside are
/// recognized, and the addresses and identifiers that say nothing are left out.
pub(crate) fn readable(v: &Value) -> String {
    let mut out = String::new();
    write(v, 0, &mut out);
    out.trim().to_string()
}

fn write(v: &Value, deep: usize, out: &mut String) {
    let pad = "  ".repeat(deep);
    match v {
        Value::Object(o) if deep > 0 && o.contains_key("login") && o.contains_key("avatar_url") => {
            *out += &format!("{}\n", o["login"].as_str().unwrap_or(""));
        }
        Value::Object(o) => {
            *out += "\n";
            for (k, v) in o {
                let noise = k == "url" || k == "node_id" || k == "_links" || (k.ends_with("_url") && k != "html_url");
                if noise || v.is_null() || v.as_array().is_some_and(Vec::is_empty) || v == "" {
                    continue;
                }
                *out += &format!("{pad}{k}: ");
                write(v, deep + 1, out);
            }
        }
        Value::Array(a) => {
            *out += "\n";
            for v in a {
                *out += &format!("{pad}- ");
                write(v, deep + 1, out);
            }
        }
        Value::String(s) if s.contains('\n') => *out += &format!("\n{}\n", s.trim_end()),
        Value::String(s) => *out += &format!("{s}\n"),
        v => *out += &format!("{v}\n"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn headers(all: &[(&'static str, &'static str)]) -> HeaderMap {
        all.iter().map(|(k, v)| (k.parse().unwrap(), v.parse().unwrap())).collect()
    }

    #[test]
    fn a_refusal_names_the_permission_that_github_asks_for() {
        let v = json!({ "message": "Resource not accessible by personal access token" });
        let h = headers(&[("x-accepted-github-permissions", "contents=write,workflows=write; administration=read")]);
        let e = refusal(403, &h, &v);
        assert_eq!(e.code, Code::Permission);
        let asked = "Contents (read and write) and Workflows (read and write), or Administration (read)";
        assert!(e.detail.contains(asked), "{}", e.detail);
        // Without that header nothing is guessed.
        let e = refusal(403, &headers(&[]), &v);
        assert!(e.code == Code::Permission && e.detail.contains("another permission"), "{}", e.detail);

        let missing = json!({ "message": "Not Found" });
        let classic = |has| headers(&[("x-oauth-scopes", has), ("x-accepted-oauth-scopes", "repo")]);
        let e = refusal(404, &classic("public_repo, gist"), &missing);
        assert!(e.code == Code::Permission && e.detail.contains("the scope repo"), "{}", e.detail);
        assert_eq!(refusal(404, &classic("repo, gist"), &missing).detail, "404. Not Found");
        assert_eq!(refusal(403, &headers(&[]), &json!({ "message": "Must have admin rights" })).code, Code::Cloud);
        assert!(refusal(403, &headers(&[("x-ratelimit-remaining", "0")]), &missing).detail.contains("Too many"));
        let v = json!({ "message": "Validation Failed", "errors": [{ "field": "name", "code": "taken" }, "x"] });
        assert_eq!(refusal(422, &headers(&[]), &v).detail, "422. Validation Failed. name: taken. x");
    }

    #[test]
    fn answers_come_without_access_and_with_their_files_open() {
        let v = tidy(json!([
            { "temp_clone_token": "AAA", "download_url": "https://raw.test/a?x=1&token=BBB",
              "encoding": "base64", "content": "REJfUEFTU1dPUkQ9\naHVudGVyMg==\n" },
            { "encoding": "base64", "content": "AAEC" }
        ]));
        let open =
            json!({ "download_url": "https://raw.test/a?x=1", "encoding": "utf-8", "content": "DB_PASSWORD=hunter2" });
        assert_eq!(v[0], open);
        assert_eq!(v[1]["content"], Value::Null);
    }

    #[test]
    fn what_the_assistant_reads_can_be_redacted_line_by_line() {
        let v = json!({ "path": ".env", "url": "https://x", "content": "A=1\nDB_PASSWORD=hunter2\nPORT=80\n",
            "user": { "login": "ana", "avatar_url": "x", "id": 4 }, "files": [{ "patch": "@@\n+TOKEN=abcdef\n-B=2" }] });
        let t = crate::agent::redact(&readable(&v));
        assert!(t.contains("PORT=80") && t.contains("user: ana") && t.contains("-B=2") && !t.contains("https://x"));
        assert!(!t.contains("hunter2") && !t.contains("abcdef"), "{t}");
    }

    #[test]
    fn a_long_text_keeps_its_end_from_a_whole_line() {
        assert_eq!(text(b"alf\nend", 9).unwrap(), "[… 9 bytes left out …]\nend");
        assert_eq!(text("\u{FEFF}all".as_bytes(), 0).unwrap(), "all");
        assert!(text(b"PK\0\0", 0).is_err());
    }
}
