//! What a message says: reading it safely, and writing a new one.
use super::{Account, Draft};
use crate::error::{AppError, Code, Result};
use ammonia::{Builder, UrlRelative};
use base64::{engine::general_purpose::STANDARD, Engine};
use mail_builder::{
    headers::{address::Address, message_id::MessageId},
    MessageBuilder,
};
use mail_parser::{AddressList, Message as Parsed, MessageParser, MessagePart};
use regex::Regex;
use serde::Serialize;
use std::{
    borrow::Cow,
    collections::HashMap,
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, LazyLock,
    },
};

/// Pictures inside a message beyond this size are only offered as attachments.
const MAX_INLINE: usize = 8 * 1024 * 1024;
const MAX_ATTACHED: u64 = 40 * 1024 * 1024;

fn invalid(m: impl Into<String>) -> AppError {
    AppError::new(Code::Invalid, m)
}

#[derive(Debug, Clone, Serialize, PartialEq, Default)]
pub struct Person {
    pub name: String,
    pub address: String,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Attachment {
    pub index: usize,
    pub name: String,
    pub kind: String,
    pub size: usize,
}

#[derive(Debug, Serialize)]
pub struct Message {
    pub subject: String,
    pub from: Vec<Person>,
    pub to: Vec<Person>,
    pub cc: Vec<Person>,
    pub reply_to: Vec<Person>,
    pub date: Option<String>,
    /// Without anything that runs, sends or loads. Empty when the message is only text.
    pub html: String,
    pub text: String,
    /// It has pictures on other computers, which would tell the sender that it was read.
    pub remote: bool,
    pub attachments: Vec<Attachment>,
}

pub(super) fn people(list: Option<AddressList<'_>>) -> Vec<Person> {
    let text = |s: Option<&str>| s.unwrap_or("").trim().to_string();
    list.map(|l| l.mailboxes().map(|m| Person { name: text(m.name()), address: text(m.address()) }).take(500).collect())
        .unwrap_or_default()
}

fn parse(raw: &[u8]) -> Result<Parsed<'_>> {
    MessageParser::new().parse(raw).ok_or_else(|| AppError::new(Code::Corrupt, "The message cannot be read"))
}

fn name_of(p: &MessagePart<'_>, index: usize) -> String {
    let nested = || p.nested().and_then(|m| m.subject().map(|s| format!("{s}.eml")));
    let name = p.attachment_name().map(String::from).or_else(nested).unwrap_or_default();
    let name: String = name.chars().filter(|c| !c.is_control() && !super::is_invisible(*c)).collect();
    if name.trim().is_empty() {
        format!("{}.{}", index + 1, p.content_type().and_then(|c| c.subtype()).unwrap_or("bin").to_lowercase())
    } else {
        name.trim().into()
    }
}

fn kind_of(p: &MessagePart<'_>) -> String {
    p.content_type()
        .map(|c| format!("{}/{}", c.ctype(), c.subtype().unwrap_or("")).to_lowercase())
        .unwrap_or_else(|| "application/octet-stream".into())
}

pub(super) fn read(raw: &[u8], pictures: bool) -> Result<Message> {
    let m = parse(raw)?;
    let mut inside = HashMap::new();
    let mut room = MAX_INLINE;
    for p in m.parts() {
        // SVG is left out: it is a document of its own.
        let kind = kind_of(&p);
        let picture = matches!(kind.as_str(), "image/png" | "image/jpeg" | "image/jpg" | "image/gif" | "image/webp");
        if let (true, Some(id)) = (picture, p.content_id()) {
            let data = p.decoded();
            if data.len() <= room {
                room -= data.len();
                inside.insert(id.to_string(), format!("data:{kind};base64,{}", STANDARD.encode(&data)));
            }
        }
    }
    let inside = Arc::new(inside);
    let html: Vec<Cow<str>> = m.html_body().filter(|p| !p.in_text_body()).filter_map(|p| p.text()).collect();
    let (html, remote) = clean(&html.join("<hr>"), &inside, pictures);
    let attachments = m
        .attachments()
        .enumerate()
        .filter(|(_, p)| !p.content_id().is_some_and(|c| html.contains("data:") && inside.contains_key(c)))
        .map(|(index, p)| {
            let size = p.nested().map_or_else(|| p.decoded_len(), |_| p.raw_body().len());
            Attachment { index, name: name_of(&p, index), kind: kind_of(&p), size }
        })
        .collect();
    let root = m.root();
    Ok(Message {
        subject: root.subject().unwrap_or("").trim().into(),
        from: people(root.from()),
        to: people(root.to()),
        cc: people(root.cc()),
        reply_to: people(root.reply_to()),
        date: root.date().filter(|d| d.is_valid()).map(|d| d.to_rfc3339()),
        text: m.text_bodies().collect::<Vec<_>>().join("\n").replace("\r\n", "\n"),
        html,
        remote,
        attachments,
    })
}

/// Name and content of an attachment.
pub(super) fn attachment(raw: &[u8], index: usize) -> Result<(String, String, Vec<u8>)> {
    let m = parse(raw)?;
    let p = m.attachments().nth(index).ok_or_else(|| AppError::new(Code::NotFound, "Attachment not found"))?;
    let data = if p.nested().is_some() { p.raw_body().to_vec() } else { p.decoded().into_owned() };
    Ok((name_of(&p, index), kind_of(&p), data))
}

/// Styles can also load things. What is left out may change the look, never the content.
static LOADS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)url|image|\\|/\*|expression|import|@|var\(").unwrap());

/// Leaves only text, tables, links and pictures. Returns whether something outside was left out or loaded.
fn clean(html: &str, inside: &Arc<HashMap<String, String>>, pictures: bool) -> (String, bool) {
    if html.trim().is_empty() {
        return (String::new(), false);
    }
    let remote = Arc::new(AtomicBool::new(false));
    let (seen, inside) = (remote.clone(), inside.clone());
    let web = |v: &str| ["http://", "https://"].iter().any(|p| v.trim_start().to_lowercase().starts_with(p));
    let mut b = Builder::default();
    b.add_tags(["font", "center", "big", "tt"])
        .add_generic_attributes(["style", "align", "valign", "bgcolor", "width", "height", "dir"])
        .add_tag_attributes("table", ["border", "cellpadding", "cellspacing"])
        .add_tag_attributes("font", ["color", "size", "face"])
        .add_tag_attributes("td", ["colspan", "rowspan", "nowrap"])
        .url_schemes(["http", "https", "mailto", "cid", "data"].into())
        .url_relative(UrlRelative::Deny)
        .link_rel(Some("noopener noreferrer"))
        .attribute_filter(move |tag, name, value| match (tag, name) {
            ("img", "src") => {
                if let Some(id) = value.trim().strip_prefix("cid:") {
                    let id = id.trim_start_matches('<').trim_end_matches('>');
                    return inside.get(id).map(|d| Cow::Owned(d.clone()));
                }
                if web(value) {
                    seen.store(true, Ordering::Relaxed);
                    return pictures.then_some(value.into());
                }
                let data = value.trim_start().to_lowercase();
                (data.starts_with("data:image/") && !data.starts_with("data:image/svg")).then_some(value.into())
            }
            ("a", "href") => {
                (web(value) || value.trim_start().to_lowercase().starts_with("mailto:")).then_some(value.into())
            }
            (_, "style") => {
                if !LOADS.is_match(value) {
                    return Some(value.into());
                }
                let kept: Vec<&str> = value.split(';').filter(|d| !LOADS.is_match(d)).collect();
                Some(kept.join(";").into())
            }
            (_, "src" | "href" | "cite" | "background" | "longdesc") => None,
            _ => Some(value.into()),
        });
    (b.clean(html).to_string(), remote.load(Ordering::Relaxed))
}

/// An address that can be written in a command and in a header.
pub(super) fn address(text: &str) -> Result<String> {
    static SHAPE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#"^[^\s<>()\[\],;:\\"@]+@[^\s<>()\[\],;:\\"@]+$"#).unwrap());
    let a = text.trim();
    if a.len() > 320 || !SHAPE.is_match(a) || a.contains(char::is_control) {
        return Err(invalid(format!("This address is not valid: {a}")));
    }
    Ok(a.into())
}

/// `Name <address>` or only the address.
fn person(text: &str) -> Result<Person> {
    let text = text.trim();
    match text.strip_suffix('>').and_then(|t| t.rsplit_once('<')) {
        Some((name, a)) => {
            let name: String = name.trim().trim_matches('"').chars().filter(|c| !c.is_control()).collect();
            Ok(Person { name, address: address(a)? })
        }
        None => Ok(Person { name: String::new(), address: address(text)? }),
    }
}

fn line(p: &Person) -> Address<'static> {
    Address::new_address((!p.name.is_empty()).then(|| p.name.clone()), p.address.clone())
}

pub(super) struct Written {
    pub message: Vec<u8>,
    pub recipients: Vec<String>,
}

/// Builds the message. `original` is the one answered, and `forward` whether its attachments go along.
pub(super) fn write(a: &Account, d: &Draft, original: Option<&[u8]>, forward: bool) -> Result<Written> {
    let list = |l: &[String]| l.iter().filter(|x| !x.trim().is_empty()).map(|x| person(x)).collect::<Result<Vec<_>>>();
    let (to, cc, bcc) = (list(&d.to)?, list(&d.cc)?, list(&d.bcc)?);
    let mut recipients: Vec<String> = Vec::new();
    for p in to.iter().chain(&cc).chain(&bcc) {
        if !recipients.iter().any(|r| r.eq_ignore_ascii_case(&p.address)) {
            recipients.push(p.address.clone());
        }
    }
    if recipients.is_empty() {
        return Err(invalid("Write at least one recipient"));
    }
    let from = Person { name: a.name.chars().filter(|c| !c.is_control()).collect(), address: address(&a.address)? };
    let domain = from.address.rsplit('@').next().unwrap_or("localhost").to_string();
    let subject: String = d.subject.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    let mut m = MessageBuilder::new()
        .message_id(format!("{}@{domain}", uuid::Uuid::new_v4()))
        .from(line(&from))
        .subject(subject.trim().to_string())
        .text_body(d.text.replace("\r\n", "\n"));
    if !to.is_empty() {
        m = m.to(Address::new_list(to.iter().map(line).collect()));
    }
    if !cc.is_empty() {
        m = m.cc(Address::new_list(cc.iter().map(line).collect()));
    }
    // Hidden recipients only travel in the envelope.
    if let Some(raw) = original {
        let o = parse(raw)?;
        if let (Some(id), false) = (o.root().message_id(), forward) {
            let mut all: Vec<String> =
                o.root().references().map(|r| r.iter().map(String::from).collect()).unwrap_or_default();
            all.retain(|x| x != id);
            let skip = all.len().saturating_sub(20);
            let mut all = all.split_off(skip);
            all.push(id.to_string());
            m = m.in_reply_to(id.to_string()).references(MessageId { id: all.into_iter().map(Cow::Owned).collect() });
        }
        if forward {
            for i in 0..o.attachments().len() {
                let (name, kind, data) = attachment(raw, i)?;
                m = m.attachment(kind, name, data);
            }
        }
    }
    let mut size = 0;
    for path in &d.attachments {
        let p = Path::new(path);
        let name = p.file_name().ok_or_else(|| invalid(format!("Invalid file: {path}")))?.to_string_lossy();
        let meta = std::fs::metadata(p)?;
        size += meta.len();
        if !meta.is_file() || size > MAX_ATTACHED {
            return Err(invalid("The attachments must be files and add up to 40 MB at most"));
        }
        m = m.attachment("application/octet-stream", name.into_owned(), std::fs::read(p)?);
    }
    Ok(Written { message: m.write_to_vec()?, recipients })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mail::{Endpoint, Security};

    fn account() -> Account {
        let e = Endpoint { host: "mail.test".into(), port: 993, security: Security::Tls };
        Account {
            id: "a".into(),
            name: "Núria".into(),
            address: "nuria@mail.test".into(),
            user: "nuria@mail.test".into(),
            imap: e.clone(),
            smtp: e,
            server_id: None,
            certificate: None,
        }
    }

    #[test]
    fn nothing_active_or_remote_survives() {
        let html = r#"<style>a{}</style><script>x()</script><p onclick="x()" style="color:red;background:url(https://spy.test/a)">Hi</p>
            <img src="https://spy.test/p.gif"><img src="cid:logo"><img src="data:image/svg+xml,<svg/>"><iframe src="https://spy.test"></iframe>
            <form action="https://spy.test"><input name=a></form><a href="javascript:x()">j</a><a href="https://ok.test/">ok</a>
            <base href="https://spy.test"><meta http-equiv="refresh" content="0;url=https://spy.test"><table background="https://spy.test/b"><tr><td>c</td></tr></table>"#;
        let inside = Arc::new(HashMap::from([("logo".to_string(), "data:image/png;base64,AA==".to_string())]));
        let (out, remote) = clean(html, &inside, false);
        assert!(remote);
        for bad in
            ["spy.test", "script", "onclick", "javascript", "svg", "iframe", "<form", "<input", "<meta", "<style"]
        {
            assert!(!out.contains(bad), "{bad}: {out}");
        }
        for good in ["color:red", "data:image/png;base64,AA==", "https://ok.test/", "<td>c</td>"] {
            assert!(out.contains(good), "{good}: {out}");
        }
        assert!(clean(html, &inside, true).0.contains(r#"src="https://spy.test/p.gif""#));
        assert!(!clean(html, &inside, true).0.contains("url("));
    }

    #[test]
    fn an_answer_keeps_the_thread_and_hides_the_hidden_recipients() {
        let original = b"From: Ana <ana@x.test>\r\nMessage-ID: <2@x.test>\r\nReferences: <1@x.test>\r\nSubject: =?utf-8?q?Caf=C3=A9?=\r\n\r\nHola\r\n";
        let d = Draft {
            to: vec!["Ana Pérez <ana@x.test>".into()],
            bcc: vec!["secret@x.test".into(), "ANA@x.test".into()],
            subject: "Re: Café\r\nBcc: evil@x.test".into(),
            text: "¡Hola!\n.\nadiós".into(),
            ..Default::default()
        };
        let w = write(&account(), &d, Some(original), false).unwrap();
        assert_eq!(w.recipients, ["ana@x.test", "secret@x.test"]);
        let text = String::from_utf8(w.message.clone()).unwrap();
        assert!(!text.contains("secret@x.test") && !text.contains("\nBcc:"), "{text}");
        let m = parse(&w.message).unwrap();
        assert_eq!(m.root().in_reply_to().unwrap().first(), Some("2@x.test"));
        assert_eq!(m.root().references().unwrap().iter().collect::<Vec<_>>(), ["1@x.test", "2@x.test"]);
        assert!(m.root().message_id().unwrap().ends_with("@mail.test"));
        let back = read(&w.message, false).unwrap();
        assert_eq!(back.from, [Person { name: "Núria".into(), address: "nuria@mail.test".into() }]);
        assert_eq!(back.to[0].name, "Ana Pérez");
        assert_eq!(back.text.trim_end(), "¡Hola!\n.\nadiós");
        assert!(back.html.is_empty());
        for bad in ["a@b\r\nRCPT TO:<c@d>", "a b@c", "<a@b>", "a@b>", "no"] {
            assert!(address(bad).is_err(), "{bad}");
        }
        assert!(write(&account(), &Draft::default(), None, false).is_err());
    }

    #[test]
    fn attachments_go_and_come_back() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("informe año.bin");
        std::fs::write(&file, [0u8, 1, 255, 10, 13, 46]).unwrap();
        let d = Draft {
            to: vec!["ana@x.test".into()],
            attachments: vec![file.to_string_lossy().into()],
            ..Default::default()
        };
        let sent = write(&account(), &d, None, false).unwrap().message;
        let seen = read(&sent, false).unwrap().attachments;
        assert_eq!((seen.len(), seen[0].name.as_str(), seen[0].size), (1, "informe año.bin", 6));
        assert_eq!(attachment(&sent, 0).unwrap().2, [0u8, 1, 255, 10, 13, 46]);
        let d = Draft { to: vec!["b@x.test".into()], ..Default::default() };
        let again = write(&account(), &d, Some(&sent), true).unwrap().message;
        assert_eq!(attachment(&again, 0).unwrap().2, [0u8, 1, 255, 10, 13, 46]);
    }
}
