//! Mail accounts over IMAP and SMTP.
//!
//! The assistant has no access to this module: messages are text written by strangers, and their
//! content must never be able to give it orders.
pub mod billionmail;
mod content;
mod smtp;
mod wire;

pub use content::{Attachment, Message, Person};

use crate::{
    engine::Engine,
    error::{AppError, Code, Result},
    ssh::Ssh,
};
use async_imap::{
    error::Error as ImapError,
    types::{Flag, NameAttribute},
    Authenticator, Client,
};
use base64::{
    alphabet,
    engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig},
    Engine as _,
};
use chrono::{DateTime, FixedOffset, SecondsFormat};
use futures_util::TryStreamExt;
use mail_parser::MessageParser;
use serde::{Deserialize, Serialize};
use smtp::Smtp;
use std::{
    collections::HashMap,
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use wire::{encrypt, network, open, within, Trust, Wire};

const PAGE: usize = 50;
const MAX_MESSAGE: u32 = 60 * 1024 * 1024;
const SECONDS: u64 = 60;
const SECONDS_MESSAGE: u64 = 300;
/// After this time without use, a connection is tested before relying on it.
const STALE: Duration = Duration::from_secs(20);
/// Refused passwords are not sent again on their own, so tools such as fail2ban never ban this computer.
const REFUSED_FOR: Duration = Duration::from_secs(30 * 60);

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Security {
    Tls,
    Starttls,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Endpoint {
    pub host: String,
    pub port: u16,
    pub security: Security,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Account {
    pub id: String,
    /// Name the recipients see.
    #[serde(default)]
    pub name: String,
    pub address: String,
    pub user: String,
    pub imap: Endpoint,
    pub smtp: Endpoint,
    /// Reach the mail server through the SSH connection of this server.
    #[serde(default)]
    pub server_id: Option<String>,
    /// SHA-256 fingerprint of a certificate the user accepted.
    #[serde(default)]
    pub certificate: Option<String>,
}

impl Account {
    pub fn validate(&self) -> Result<()> {
        content::address(&self.address)?;
        let bad = |e: &Endpoint| e.host.trim().is_empty() || e.port == 0;
        if self.user.trim().is_empty() || bad(&self.imap) || bad(&self.smtp) {
            return Err(AppError::new(Code::Invalid, "The user, the servers and their ports are required"));
        }
        // The certificate is not checked inside the SSH connection, which ends at the server itself.
        let local = |e: &Endpoint| matches!(e.host.as_str(), "127.0.0.1" | "localhost" | "::1");
        if self.server_id.is_some() && !(local(&self.imap) && local(&self.smtp)) {
            return Err(AppError::new(Code::Invalid, "Through a server, the mail must run on that same server"));
        }
        Ok(())
    }

    fn trust(&self) -> Trust {
        match self.server_id {
            Some(_) => Trust::Tunnel,
            None => Trust::Known(self.certificate.clone()),
        }
    }
}

pub fn secret_key(id: &str) -> String {
    format!("mail:{id}")
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Inbox,
    Drafts,
    Sent,
    Archive,
    Junk,
    Trash,
    Other,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Folder {
    /// As the server writes it.
    pub id: String,
    pub name: String,
    pub depth: usize,
    pub role: Role,
    pub total: u32,
    pub unread: u32,
    /// Some folders only hold others.
    pub opens: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Summary {
    pub uid: u32,
    pub subject: String,
    pub from: Vec<Person>,
    pub to: Vec<Person>,
    pub date: Option<String>,
    pub size: u32,
    pub read: bool,
    pub starred: bool,
    pub answered: bool,
    pub attached: bool,
}

#[derive(Debug, Serialize)]
pub struct Page {
    /// Changes when the server numbers its messages again, which makes the old numbers useless.
    pub validity: u32,
    pub total: usize,
    pub messages: Vec<Summary>,
}

/// Where a message is.
#[derive(Debug, Clone, Deserialize)]
pub struct Place {
    pub folder: String,
    pub validity: u32,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Mark {
    Read,
    Starred,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Link {
    Answer,
    Forward,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Draft {
    pub to: Vec<String>,
    pub cc: Vec<String>,
    pub bcc: Vec<String>,
    pub subject: String,
    pub text: String,
    /// Files on this computer.
    pub attachments: Vec<String>,
    pub original: Option<(Link, Place, u32)>,
}

/// The words of the server, without what the library puts around them.
fn said(text: &str) -> String {
    let words = text.split_once("info: Some(\"").and_then(|(_, t)| t.rsplit_once("\")"));
    words.map_or_else(|| text.into(), |(t, _)| t.replace("\\\"", "\"").replace("\\\\", "\\"))
}

/// Whether the server could not check the password, which is not the same as refusing it.
fn later(text: &str) -> bool {
    let t = text.to_uppercase();
    ["[UNAVAILABLE]", "[INUSE]", "[LIMIT]", "TEMPORARY AUTHENTICATION FAILURE"].iter().any(|w| t.contains(w))
}

impl From<ImapError> for AppError {
    fn from(e: ImapError) -> Self {
        match e {
            ImapError::No(t) | ImapError::Bad(t) => AppError::new(Code::Mail, said(&t)),
            ImapError::Validate(_) => AppError::new(Code::Invalid, "There are characters that cannot be used"),
            e => network(e),
        }
    }
}

struct Plain(Vec<u8>);
impl Authenticator for Plain {
    type Response = Vec<u8>;
    fn process(&mut self, _: &[u8]) -> Vec<u8> {
        std::mem::take(&mut self.0)
    }
}

type Imap = async_imap::Session<Wire>;

async fn imap(a: &Account, ssh: Option<&Ssh>, password: &str) -> Result<Imap> {
    let trust = a.trust();
    let mut client = Client::new(open(&a.imap, ssh, &trust).await?);
    within(SECONDS, async { client.read_response().await?.ok_or(ImapError::ConnectionLost) }).await?;
    if a.imap.security == Security::Starttls {
        within(SECONDS, client.run_command_and_check_ok("STARTTLS", None)).await?;
        // Whatever arrived before the encryption is dropped with the client.
        client = Client::new(encrypt(client.into_inner(), &a.imap.host, &trust).await?);
    }
    let r = tokio::time::timeout(Duration::from_secs(SECONDS), async {
        if a.user.is_ascii() && password.is_ascii() {
            client.login(&a.user, password).await
        } else {
            client.authenticate("PLAIN", Plain(format!("\0{}\0{password}", a.user).into_bytes())).await
        }
    })
    .await
    .map_err(|_| network("the server did not answer in time"))?;
    r.map_err(|(e, _)| match e {
        ImapError::No(t) => AppError::new(if later(&t) { Code::Mail } else { Code::Auth }, said(&t)),
        e => e.into(),
    })
}

struct Live {
    imap: Imap,
    used: Instant,
    /// Last message read, because opening it is often followed by saving or answering it.
    last: Option<(String, u32, u32, Arc<Vec<u8>>)>,
}

#[derive(Default)]
struct Slot {
    live: Option<Live>,
    refused: Option<(Instant, AppError)>,
}

pub struct Mail {
    engine: Arc<Engine>,
    slots: Mutex<HashMap<String, Arc<tokio::sync::Mutex<Slot>>>>,
}

fn quoted(text: &str) -> Result<String> {
    if text.contains(|c: char| c.is_control()) {
        return Err(AppError::new(Code::Invalid, "There are characters that cannot be used"));
    }
    Ok(format!("\"{}\"", text.replace('\\', "\\\\").replace('"', "\\\"")))
}

/// What to look for in a folder.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Search {
    /// Text anywhere in the message.
    pub words: String,
    /// Where it comes from, or where it goes when `sent`. The beginning of a domain is enough.
    pub domain: String,
    pub sent: bool,
}

impl Search {
    pub fn words(words: &str) -> Self {
        Self { words: words.into(), ..Self::default() }
    }

    /// The criteria of IMAP, or nothing to look for.
    fn query(&self) -> Result<Option<String>> {
        let mut all = vec![];
        let words = self.words.trim();
        if !words.is_empty() {
            all.push(format!("TEXT {}", quoted(words)?));
        }
        let domain = self.domain.trim().trim_start_matches('@').to_lowercase();
        if !domain.is_empty() {
            let has = |field: &str, more: &str| {
                Ok::<_, AppError>(format!("{field} {}", quoted(&format!("@{domain}{more}"))?))
            };
            // The server looks for a part of the text, and "x.com" is also a part of "x.com.mx".
            let whole = domain.contains('.') && !domain.ends_with('.');
            let field = |f: &str| {
                let found = has(f, "")?;
                Ok::<_, AppError>(if whole { format!("({found} NOT {})", has(f, ".")?) } else { found })
            };
            all.push(if self.sent { format!("OR {} {}", field("TO")?, field("CC")?) } else { field("FROM")? });
        }
        let charset = if all.iter().all(|x| x.is_ascii()) { "" } else { "CHARSET UTF-8 " };
        Ok((!all.is_empty()).then(|| format!("{charset}{}", all.join(" "))))
    }
}

fn set_of(uids: &[u32]) -> Result<String> {
    if uids.is_empty() || uids.contains(&0) {
        return Err(AppError::new(Code::Invalid, "Choose at least one message"));
    }
    Ok(uids.iter().map(u32::to_string).collect::<Vec<_>>().join(","))
}

/// Characters that change how a name looks without being seen.
fn is_invisible(c: char) -> bool {
    matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}')
}

/// Folder names travel in a variant of UTF-7.
fn readable(name: &str) -> String {
    let codec = GeneralPurpose::new(
        &alphabet::IMAP_MUTF7,
        GeneralPurposeConfig::new()
            .with_decode_padding_mode(DecodePaddingMode::Indifferent)
            .with_decode_allow_trailing_bits(true),
    );
    let mut out = String::new();
    let mut rest = name;
    while let Some((before, after)) = rest.split_once('&') {
        out += before;
        let Some((code, next)) = after.split_once('-') else { return name.into() };
        if code.is_empty() {
            out.push('&');
        } else {
            let Ok(bytes) = codec.decode(code) else { return name.into() };
            let units: Vec<u16> = bytes.as_chunks::<2>().0.iter().map(|c| u16::from_be_bytes(*c)).collect();
            out += &String::from_utf16_lossy(&units);
        }
        rest = next;
    }
    out + rest
}

/// What the server says that a folder is for.
fn marked(attributes: &[NameAttribute<'_>]) -> Role {
    attributes
        .iter()
        .find_map(|a| match a {
            NameAttribute::Sent => Some(Role::Sent),
            NameAttribute::Drafts => Some(Role::Drafts),
            NameAttribute::Trash => Some(Role::Trash),
            NameAttribute::Junk => Some(Role::Junk),
            NameAttribute::Archive | NameAttribute::All => Some(Role::Archive),
            _ => None,
        })
        .unwrap_or(Role::Other)
}

fn named(name: &str) -> Role {
    match name.to_lowercase().as_str() {
        "inbox" => Role::Inbox,
        "sent" | "sent items" | "sent messages" | "enviados" | "elementos enviados" => Role::Sent,
        "drafts" | "borradores" => Role::Drafts,
        "trash" | "deleted items" | "deleted messages" | "papelera" => Role::Trash,
        "junk" | "spam" | "junk e-mail" | "correo no deseado" => Role::Junk,
        "archive" | "archivo" => Role::Archive,
        _ => Role::Other,
    }
}

/// Leaves one folder for each role. The marks of the server decide, and the names only fill what is missing.
/// A folder inside another one is somebody's own, whatever its name.
fn settle(folders: &mut [Folder]) {
    let mut taken = vec![];
    for f in folders.iter_mut().filter(|f| f.role != Role::Other) {
        if taken.contains(&f.role) {
            f.role = Role::Other;
        } else {
            taken.push(f.role);
        }
    }
    for f in folders.iter_mut().filter(|f| f.role == Role::Other && f.depth == 0 && f.opens) {
        let role = named(&f.name);
        if role != Role::Other && !taken.contains(&role) {
            taken.push(role);
            f.role = role;
        }
    }
}

async fn list(s: &mut Imap) -> Result<Vec<Folder>> {
    let names: Vec<_> = within(SECONDS, async { s.list(None, Some("*")).await?.try_collect().await }).await?;
    let mut out: Vec<Folder> = names
        .iter()
        .map(|n| {
            let full = readable(n.name());
            let parts: Vec<&str> = match n.delimiter().filter(|d| !d.is_empty()) {
                Some(d) => full.split(d).collect(),
                None => vec![&full],
            };
            // Some servers hang everything from the inbox.
            let parts = if parts.len() > 1 && parts[0].eq_ignore_ascii_case("inbox") { &parts[1..] } else { &parts };
            let name = parts.last().unwrap_or(&"").to_string();
            Folder {
                id: n.name().into(),
                role: marked(n.attributes()),
                name,
                depth: parts.len() - 1,
                total: 0,
                unread: 0,
                opens: !n.attributes().contains(&NameAttribute::NoSelect),
            }
        })
        .collect();
    settle(&mut out);
    Ok(out)
}

async fn find(s: &mut Imap, role: Role) -> Result<Option<String>> {
    Ok(list(s).await?.into_iter().find(|f| f.role == role && f.opens).map(|f| f.id))
}

/// Opens a folder and checks that its messages keep their numbers.
async fn enter(s: &mut Imap, at: &Place, write: bool) -> Result<()> {
    let folder = &at.folder;
    let b = within(SECONDS, async {
        if write {
            s.select(folder).await
        } else {
            s.examine(folder).await
        }
    })
    .await?;
    if b.uid_validity.unwrap_or(0) != at.validity {
        return Err(AppError::new(Code::NotFound, "The folder changed on the server. Refresh it"));
    }
    Ok(())
}

fn at_utc(d: DateTime<FixedOffset>) -> String {
    d.to_utc().to_rfc3339_opts(SecondsFormat::Secs, true)
}

async fn summaries(s: &mut Imap, uids: bool, set: &str) -> Result<Vec<Summary>> {
    const WHAT: &str =
        "(UID FLAGS INTERNALDATE RFC822.SIZE BODY.PEEK[HEADER.FIELDS (FROM TO SUBJECT DATE CONTENT-TYPE)])";
    let got: Vec<_> = within(SECONDS_MESSAGE, async {
        if uids {
            s.uid_fetch(set, WHAT).await?.try_collect::<Vec<_>>().await
        } else {
            s.fetch(set, WHAT).await?.try_collect().await
        }
    })
    .await?;
    let mut out: Vec<Summary> = got
        .iter()
        .filter_map(|f| {
            // Without number or headers it is a notice about another message.
            let (uid, raw) = (f.uid?, f.header()?);
            let m = MessageParser::new().parse_headers(raw);
            let h = m.as_ref().map(|m| m.root());
            let flags: Vec<Flag> = f.flags().collect();
            Some(Summary {
                uid,
                subject: h.and_then(|h| h.subject()).unwrap_or("").trim().into(),
                from: content::people(h.and_then(|h| h.from())),
                to: content::people(h.and_then(|h| h.to())),
                // The time it was written. The one of its arrival changes when a mailbox is moved to another server.
                date: h
                    .and_then(|h| h.date())
                    .filter(|d| d.is_valid())
                    .map(|d| d.to_rfc3339())
                    .or_else(|| f.internal_date().map(at_utc)),
                size: f.size.unwrap_or(0),
                read: flags.contains(&Flag::Seen),
                starred: flags.contains(&Flag::Flagged),
                answered: flags.contains(&Flag::Answered),
                attached: h.is_some_and(|h| h.is_content_type("multipart", "mixed")),
            })
        })
        .collect();
    out.sort_by_key(|m| std::cmp::Reverse(m.uid));
    out.dedup_by_key(|m| m.uid);
    Ok(out)
}

async fn raw(l: &mut Live, at: &Place, uid: u32) -> Result<Arc<Vec<u8>>> {
    if let Some((f, v, u, data)) = &l.last {
        if (f, *v, *u) == (&at.folder, at.validity, uid) {
            return Ok(data.clone());
        }
    }
    enter(&mut l.imap, at, false).await?;
    let set = set_of(&[uid])?;
    let gone = || AppError::new(Code::NotFound, "The message is no longer in this folder");
    let size: Vec<_> =
        within(SECONDS, async { l.imap.uid_fetch(&set, "(UID RFC822.SIZE)").await?.try_collect().await }).await?;
    let size = size.iter().find(|f| f.uid == Some(uid)).and_then(|f| f.size).ok_or_else(gone)?;
    if size > MAX_MESSAGE {
        return Err(AppError::new(Code::Invalid, "The message is too large to open here"));
    }
    let got: Vec<_> =
        within(SECONDS_MESSAGE, async { l.imap.uid_fetch(&set, "(UID BODY.PEEK[])").await?.try_collect().await })
            .await?;
    let data = got.iter().find(|f| f.uid == Some(uid)).and_then(|f| f.body()).ok_or_else(gone)?;
    let data = Arc::new(data.to_vec());
    l.last = Some((at.folder.clone(), at.validity, uid, data.clone()));
    Ok(data)
}

async fn store(s: &mut Imap, set: &str, change: &str) -> Result<()> {
    let _: Vec<_> = within(SECONDS, async { s.uid_store(set, change).await?.try_collect().await }).await?;
    Ok(())
}

async fn relocate(s: &mut Imap, set: &str, to: &str) -> Result<()> {
    let can = within(SECONDS, s.capabilities()).await?;
    if can.has_str("MOVE") {
        return within(SECONDS_MESSAGE, s.uid_mv(set, to)).await;
    }
    if !can.has_str("UIDPLUS") {
        // Without it, emptying would also erase what another program marked.
        return Err(AppError::new(Code::Mail, "The server cannot move messages"));
    }
    within(SECONDS_MESSAGE, s.uid_copy(set, to)).await?;
    erase(s, set).await
}

/// Erases exactly these messages.
async fn erase(s: &mut Imap, set: &str) -> Result<()> {
    let can = within(SECONDS, s.capabilities()).await?;
    if !can.has_str("UIDPLUS") {
        return Err(AppError::new(Code::Mail, "The server cannot erase only these messages"));
    }
    store(s, set, "+FLAGS.SILENT (\\Deleted)").await?;
    let _: Vec<_> = within(SECONDS, async { s.uid_expunge(set).await?.try_collect().await }).await?;
    Ok(())
}

impl Mail {
    pub fn new(engine: Arc<Engine>) -> Self {
        Self { engine, slots: Mutex::default() }
    }

    fn account(&self, id: &str) -> Result<Account> {
        self.engine.config().mail_account(id).cloned()
    }

    async fn ssh(&self, a: &Account) -> Result<Option<Arc<Ssh>>> {
        Ok(match &a.server_id {
            Some(id) => Some(self.engine.ssh(id).await?),
            None => None,
        })
    }

    fn password(&self, id: &str) -> Result<String> {
        let missing = || AppError::new(Code::Auth, "The password of this account is missing");
        self.engine.secrets.get(&secret_key(id))?.ok_or_else(missing)
    }

    /// Signs in to read and to send, with settings that may not be saved yet.
    pub async fn test(&self, a: &Account, password: Option<String>) -> Result<()> {
        a.validate()?;
        let password = match password {
            Some(p) => p,
            // The stored one only goes to the servers it was saved for.
            None if self.account(&a.id).is_ok_and(|s| same_place(&s, a)) => self.password(&a.id)?,
            None => return Err(AppError::new(Code::Auth, "Write the password again for the new server")),
        };
        let ssh = self.ssh(a).await?;
        let mut s = imap(a, ssh.as_deref(), &password).await.map_err(|e| place(e, "IMAP"))?;
        let _ = within(5, s.logout()).await;
        let s = Smtp::login(&a.smtp, ssh.as_deref(), &a.trust(), &a.user, &password).await;
        s.map_err(|e| place(e, "SMTP"))?.quit().await;
        Ok(())
    }

    /// Checks the account and saves it.
    pub async fn save(&self, a: Account, password: Option<String>) -> Result<()> {
        self.test(&a, password.clone()).await?;
        let id = a.id.clone();
        self.engine.save_mail(a, password)?;
        self.forget(&id);
        Ok(())
    }

    pub fn remove(&self, id: &str) -> Result<()> {
        self.forget(id);
        self.engine.remove_mail(id)
    }

    fn forget(&self, id: &str) {
        self.slots.lock().unwrap().remove(id);
    }

    /// Runs one operation at a time on the connection of the account, opening it when needed.
    async fn with<T, F>(&self, id: &str, work: F) -> Result<T>
    where
        F: AsyncFnOnce(&mut Live, &Account) -> Result<T>,
    {
        let a = self.account(id)?;
        let slot = self.slots.lock().unwrap().entry(id.into()).or_default().clone();
        let mut slot = slot.lock().await;
        if let Some((_, e)) = slot.refused.as_ref().filter(|(at, _)| at.elapsed() < REFUSED_FOR) {
            return Err(e.clone());
        }
        // Taken out while it works: a cancelled operation leaves half an answer in the connection.
        let mut live = slot.live.take();
        if let Some(l) = live.as_mut().filter(|l| l.used.elapsed() > STALE) {
            if within(10, l.imap.noop()).await.is_err() {
                live = None;
            }
        }
        let mut live = match live {
            Some(l) => l,
            None => match imap(&a, self.ssh(&a).await?.as_deref(), &self.password(id)?).await {
                Ok(imap) => Live { imap, used: Instant::now(), last: None },
                Err(e) => {
                    if e.code == Code::Auth {
                        slot.refused = Some((Instant::now(), e.clone()));
                    }
                    return Err(e);
                }
            },
        };
        let r = work(&mut live, &a).await;
        if !r.as_ref().is_err_and(|e| e.is_network()) {
            live.used = Instant::now();
            slot.live = Some(live);
        }
        r
    }

    pub async fn folders(&self, id: &str) -> Result<Vec<Folder>> {
        self.with(id, async |l, _| {
            let mut all = list(&mut l.imap).await?;
            for f in all.iter_mut().filter(|f| f.opens) {
                match within(SECONDS, l.imap.status(&f.id, "(MESSAGES UNSEEN)")).await {
                    Ok(b) => (f.total, f.unread) = (b.exists, b.unseen.unwrap_or(0)),
                    Err(e) if e.is_network() => return Err(e),
                    // A folder that cannot be read still shows its name.
                    Err(_) => {}
                }
            }
            let order = |f: &Folder| if f.role == Role::Other { 1 } else { 0 };
            let first = |f: &Folder| f.role as usize;
            all.sort_by(|a, b| {
                (order(a), if order(a) == 0 { first(a) } else { 0 })
                    .cmp(&(order(b), if order(b) == 0 { first(b) } else { 0 }))
            });
            Ok(all)
        })
        .await
    }

    /// Messages from the newest one, skipping the first `skip`.
    pub async fn messages(&self, id: &str, folder: &str, search: &Search, skip: usize) -> Result<Page> {
        let query = search.query()?;
        self.with(id, async |l, _| {
            let b = within(SECONDS, l.imap.examine(folder)).await?;
            let validity = b.uid_validity.unwrap_or(0);
            let Some(query) = &query else {
                let total = b.exists as usize;
                let last = total.saturating_sub(skip);
                let messages = if last == 0 {
                    vec![]
                } else {
                    let first = last.saturating_sub(PAGE - 1).max(1);
                    summaries(&mut l.imap, false, &format!("{first}:{last}")).await?
                };
                return Ok(Page { validity, total, messages });
            };
            let mut found: Vec<u32> = within(SECONDS_MESSAGE, l.imap.uid_search(query)).await?.into_iter().collect();
            found.sort_unstable_by(|a, b| b.cmp(a));
            let part: Vec<u32> = found.iter().skip(skip).take(PAGE).copied().collect();
            let messages = if part.is_empty() { vec![] } else { summaries(&mut l.imap, true, &set_of(&part)?).await? };
            Ok(Page { validity, total: found.len(), messages })
        })
        .await
    }

    /// Opens a message without marking it as read.
    pub async fn message(&self, id: &str, at: &Place, uid: u32, pictures: bool) -> Result<Message> {
        let data = self.with(id, async |l, _| raw(l, at, uid).await).await?;
        tokio::task::spawn_blocking(move || content::read(&data, pictures)).await?
    }

    pub async fn save_attachment(&self, id: &str, at: &Place, uid: u32, index: usize, into: &Path) -> Result<()> {
        let data = self.with(id, async |l, _| raw(l, at, uid).await).await?;
        let (_, _, bytes) = content::attachment(&data, index)?;
        Ok(tokio::fs::write(into, bytes).await?)
    }

    pub async fn mark(&self, id: &str, at: &Place, uids: &[u32], mark: Mark, on: bool) -> Result<()> {
        let set = set_of(uids)?;
        let flag = if mark == Mark::Read { "\\Seen" } else { "\\Flagged" };
        self.with(id, async |l, _| {
            enter(&mut l.imap, at, true).await?;
            store(&mut l.imap, &set, &format!("{}FLAGS.SILENT ({flag})", if on { '+' } else { '-' })).await
        })
        .await
    }

    pub async fn relocate(&self, id: &str, at: &Place, uids: &[u32], to: &str) -> Result<()> {
        let set = set_of(uids)?;
        if to == at.folder {
            return Ok(());
        }
        self.with(id, async |l, _| {
            enter(&mut l.imap, at, true).await?;
            relocate(&mut l.imap, &set, to).await
        })
        .await
    }

    /// Moves to the trash. With `forever` it erases, which is only possible from the trash and the junk folder.
    pub async fn delete(&self, id: &str, at: &Place, uids: &[u32], forever: bool) -> Result<()> {
        let set = set_of(uids)?;
        self.with(id, async |l, _| {
            let folders = list(&mut l.imap).await?;
            let role = folders.iter().find(|f| f.id == at.folder).map(|f| f.role);
            enter(&mut l.imap, at, true).await?;
            if forever {
                if !matches!(role, Some(Role::Trash | Role::Junk)) {
                    return Err(AppError::new(Code::Invalid, "Only messages in the trash can be erased"));
                }
                return erase(&mut l.imap, &set).await;
            }
            match folders.into_iter().find(|f| f.role == Role::Trash && f.opens) {
                Some(t) if t.id != at.folder => relocate(&mut l.imap, &set, &t.id).await,
                Some(_) => Err(AppError::new(Code::Invalid, "These messages are already in the trash")),
                None => Err(AppError::new(Code::NotFound, "This account has no trash folder")),
            }
        })
        .await
    }

    /// Sends a message and keeps a copy with the sent ones. The answer is what failed after sending it.
    pub async fn send(&self, id: &str, d: Draft) -> Result<Option<AppError>> {
        let a = self.account(id)?;
        let original = match &d.original {
            Some((_, at, uid)) => Some(self.with(id, async |l, _| raw(l, at, *uid).await).await?),
            None => None,
        };
        let forward = matches!(d.original, Some((Link::Forward, ..)));
        let (b, e, o) = (a.clone(), d.clone(), original.clone());
        let ready =
            tokio::task::spawn_blocking(move || content::write(&b, &e, o.as_ref().map(|x| x.as_slice()), forward))
                .await??;
        let ssh = self.ssh(&a).await?;
        let s = Smtp::login(&a.smtp, ssh.as_deref(), &a.trust(), &a.user, &self.password(id)?).await?;
        s.send(&a.address, &ready.recipients, &ready.message).await?;
        // From here on the message is gone: a failure must not invite to send it twice.
        let after = self
            .with(id, async |l, a| {
                if let Some((Link::Answer, at, uid)) = &d.original {
                    enter(&mut l.imap, at, true).await?;
                    store(&mut l.imap, &set_of(&[*uid])?, "+FLAGS.SILENT (\\Answered)").await?;
                }
                // Gmail keeps its own copy.
                if a.smtp.host.ends_with("gmail.com") {
                    return Ok(());
                }
                let sent = match find(&mut l.imap, Role::Sent).await? {
                    Some(f) => f,
                    None => {
                        within(SECONDS, l.imap.create("Sent")).await?;
                        "Sent".into()
                    }
                };
                within(SECONDS_MESSAGE, l.imap.append(&sent, Some("(\\Seen)"), None, &ready.message)).await
            })
            .await;
        Ok(after.err())
    }
}

fn same_place(a: &Account, b: &Account) -> bool {
    (&a.imap, &a.smtp, &a.server_id, &a.certificate) == (&b.imap, &b.smtp, &b.server_id, &b.certificate)
}

/// Says which of both servers failed. The detail of a certificate is its fingerprint, so it stays.
fn place(e: AppError, server: &str) -> AppError {
    if e.code == Code::Certificate {
        return e;
    }
    AppError::new(e.code, format!("{server}: {}", e.detail))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folder_names_are_readable() {
        assert_eq!(readable("Enviados &- m&AOE-s"), "Enviados & más");
        assert_eq!(readable("&ZeVnLIqe-/&U,BTFw-"), "日本語/台北");
        assert_eq!(readable("A &broken"), "A &broken");
    }

    #[test]
    fn the_server_decides_which_folder_is_the_trash() {
        let f = |id: &str, depth, role| Folder {
            id: id.into(),
            name: id.rsplit('.').next().unwrap().into(),
            role,
            depth,
            total: 0,
            unread: 0,
            opens: true,
        };
        let roles = |mut l: Vec<Folder>| {
            settle(&mut l);
            l.iter().map(|f| f.role).collect::<Vec<_>>()
        };
        use Role::{Inbox, Other, Sent, Trash};
        assert_eq!(roles(vec![f("Clientes.Trash", 1, Other), f("Trash", 0, Trash)]), [Other, Trash]);
        assert_eq!(roles(vec![f("Papelera", 0, Other), f("Bin", 0, Trash)]), [Other, Trash]);
        assert_eq!(
            roles(vec![f("INBOX", 0, Other), f("Old.Sent", 1, Other), f("Sent", 0, Other), f("Enviados", 0, Other)]),
            [Inbox, Other, Sent, Other]
        );
        assert_eq!(roles(vec![f("Clientes.Papelera", 1, Other)]), [Other]);
    }

    #[test]
    fn a_server_with_problems_is_not_a_wrong_password() {
        let no = |t: &str| format!("code: None, info: Some({t:?})");
        assert!(later(&no("[UNAVAILABLE] Temporary authentication failure.")));
        assert!(!later(&no("[AUTHENTICATIONFAILED] Authentication failed.")));
        assert_eq!(said(&no(r#"No "x" here"#)), r#"No "x" here"#);
        assert_eq!(said("plain"), "plain");
    }

    #[test]
    fn a_search_cannot_become_a_command() {
        assert_eq!(quoted(r#"a" b\"#).unwrap(), r#""a\" b\\""#);
        assert!(quoted("a\r\nA1 LOGOUT").is_err());
        let by = |domain: &str, sent| Search { domain: domain.into(), sent, ..Default::default() }.query();
        assert_eq!(by(" @X.com ", false).unwrap().unwrap(), r#"(FROM "@x.com" NOT FROM "@x.com.")"#);
        assert_eq!(by("nox", false).unwrap().unwrap(), r#"FROM "@nox""#);
        assert_eq!(by("nox", true).unwrap().unwrap(), r#"OR TO "@nox" CC "@nox""#);
        assert!(by("x\r\nA1 LOGOUT", false).is_err() && by(" @ ", true).unwrap().is_none());
        assert!(set_of(&[]).is_err());
    }
}
