//! Changes to the text of an nginx site that touch only what HTTPS needs. Comments, order and odd
//! formatting stay as they were written.
use super::{flow::by_hand, say, Said};

type Result<T> = std::result::Result<T, Said>;

const CHALLENGE: &str = "/.well-known/acme-challenge";
const NOTE: &str = "# To HTTPS, except the check of Let's Encrypt.";

#[derive(Debug)]
struct Token {
    text: String,
    from: usize,
    to: usize,
    mark: bool,
}

#[derive(Debug)]
pub struct Directive {
    name: String,
    args: Vec<Token>,
    from: usize,
    to: usize,
    /// Where the content of a block starts and ends.
    inner: Option<(usize, usize)>,
    children: Vec<Directive>,
}

fn tokens(s: &str) -> Vec<Token> {
    let b = s.as_bytes();
    let (mut out, mut i) = (Vec::new(), 0);
    while i < b.len() {
        let (c, from) = (b[i], i);
        match c {
            _ if c.is_ascii_whitespace() => i += 1,
            b'#' => i += b[i..].iter().position(|c| *c == b'\n').unwrap_or(b.len() - i),
            b';' | b'{' | b'}' => {
                i += 1;
                out.push(Token { text: s[from..i].into(), from, to: i, mark: true });
            }
            b'"' | b'\'' => {
                let mut text = Vec::new();
                i += 1;
                while i < b.len() && b[i] != c {
                    if b[i] == b'\\' && b.get(i + 1).is_some_and(|x| b"\"'\\".contains(x)) {
                        i += 1;
                    }
                    text.push(b[i]);
                    i += 1;
                }
                i = (i + 1).min(b.len());
                out.push(Token { text: String::from_utf8_lossy(&text).into(), from, to: i, mark: false });
            }
            _ => {
                while i < b.len() && !b[i].is_ascii_whitespace() && !b";{}".contains(&b[i]) {
                    if b[i] == b'$' && b.get(i + 1) == Some(&b'{') {
                        i += b[i..].iter().position(|c| *c == b'}').unwrap_or(b.len() - i - 1);
                    } else if b[i] == b'\\' {
                        i += 1;
                    }
                    i += 1;
                }
                i = i.min(b.len());
                while !s.is_char_boundary(i) {
                    i += 1;
                }
                out.push(Token { text: s[from..i].into(), from, to: i, mark: false });
            }
        }
    }
    out
}

/// Nothing when the braces or semicolons do not match, or it has code of another language.
fn parse(s: &str) -> Option<Vec<Directive>> {
    fn block(all: &mut std::iter::Peekable<std::vec::IntoIter<Token>>, deep: bool) -> Option<Vec<Directive>> {
        let mut found = Vec::new();
        while let Some(t) = all.peek() {
            if t.mark {
                return (deep && t.text == "}").then_some(found);
            }
            let start = all.next()?;
            if start.text.ends_with("_by_lua") || start.text.ends_with("_by_lua_block") {
                return None;
            }
            let mut args = Vec::new();
            while let Some(t) = all.next_if(|t| !t.mark) {
                args.push(t);
            }
            let end = all.next().filter(|t| t.text != "}")?;
            let mut d =
                Directive { name: start.text, args, from: start.from, to: end.to, inner: None, children: Vec::new() };
            if end.text == "{" {
                d.children = block(all, true)?;
                let close = all.next()?;
                (d.inner, d.to) = (Some((end.to, close.from)), close.to);
            }
            found.push(d);
        }
        (!deep).then_some(found)
    }
    block(&mut tokens(s).into_iter().peekable(), false)
}

fn readable(s: &str) -> Result<Vec<Directive>> {
    parse(s).ok_or_else(|| say("The file has something that ServerSave cannot read completely, such as an unclosed brace or code in Lua. Change it by hand in nginx.", &[]))
}

/// Every `server`, also the ones inside `http`.
fn servers(all: &[Directive]) -> Vec<&Directive> {
    all.iter()
        .flat_map(|d| match d.name.as_str() {
            "server" if d.inner.is_some() => vec![d],
            "http" => servers(&d.children),
            _ => vec![],
        })
        .collect()
}

struct Listen<'a> {
    d: &'a Directive,
    address: &'a str,
    port: u16,
    tls: bool,
}

impl Directive {
    fn find(&self, name: &str) -> Option<&Directive> {
        self.children.iter().find(|c| c.name == name)
    }
    fn value(&self) -> String {
        self.args.iter().map(|a| a.text.as_str()).collect::<Vec<_>>().join(" ")
    }
    fn names(&self) -> Vec<String> {
        let all = self.children.iter().filter(|c| c.name == "server_name").flat_map(|c| &c.args);
        all.map(|a| a.text.to_lowercase()).collect()
    }
    fn listens(&self) -> Vec<Listen<'_>> {
        let old = self.find("ssl").is_some_and(|d| d.value() == "on");
        let all = self.children.iter().filter(|c| c.name == "listen");
        all.map(|d| {
            let address = d.args.first().map_or("", |a| a.text.as_str());
            let last = address.rsplit(':').next().unwrap_or("");
            let flag = |f: &str| d.args.iter().skip(1).any(|a| a.text == f);
            Listen { d, address, port: last.parse().unwrap_or(80), tls: old || flag("ssl") || flag("quic") }
        })
        .collect()
    }
    fn tls(&self) -> bool {
        self.listens().iter().any(|l| l.tls)
    }
    /// Whether it answers on port 80 without encryption, which is also what happens without `listen`.
    fn plain(&self) -> bool {
        let all = self.listens();
        all.is_empty() || all.iter().any(|l| !l.tls && l.port == 80 && !l.address.starts_with("unix:"))
    }
    fn is_challenge(&self) -> bool {
        self.name == "location" && self.args.iter().any(|a| a.text.contains(CHALLENGE))
    }
    /// Whether it sends visitors to HTTPS, by itself or inside.
    fn sends_to_https(&self) -> bool {
        match self.name.as_str() {
            "return" => self.args.iter().any(|a| a.text.starts_with("https://")),
            "rewrite" => self.args.get(1).is_some_and(|a| a.text.starts_with("https://")),
            "if" | "location" => self.children.iter().any(Directive::sends_to_https),
            _ => false,
        }
    }
    /// Whether it sends visitors to an address that only nginx can work out.
    fn sends_somewhere(&self) -> bool {
        let unknown = |a: &Token| a.text.starts_with('$') && !a.text.starts_with("$scheme://");
        match self.name.as_str() {
            "return" => self.args.iter().any(unknown),
            "rewrite" => self.args.get(1).is_some_and(unknown),
            "if" | "location" => self.children.iter().any(Directive::sends_somewhere),
            _ => false,
        }
    }
    /// Whether it sends visitors to the HTTPS of one of these names. `own` tells that it answers for one of them.
    fn sends_to(&self, names: &[String], own: bool) -> bool {
        let at = |to: &str| {
            let Some(host) = to.strip_prefix("https://") else { return false };
            let host = &host[..host.find(['/', ':', '?']).unwrap_or(host.len())];
            let same = ["$host", "$server_name", "$http_host"].iter().any(|v| {
                host.strip_prefix(v).is_some_and(|r| !r.starts_with(|c: char| c.is_alphanumeric() || c == '_'))
            });
            let named = host.split('$').next().unwrap_or("").to_lowercase();
            own && same || names.contains(&named)
        };
        match self.name.as_str() {
            "return" | "rewrite" => self.args.iter().any(|a| at(&a.text)),
            _ => self.children.iter().any(|c| c.sends_to(names, own)),
        }
    }
    /// Whether what it does is written in another file.
    fn is_elsewhere(&self) -> bool {
        let serves = ["root", "alias", "try_files", "return"];
        self.name == "include"
            || self.name == "location"
                && !self.is_challenge()
                && self.find("include").is_some()
                && !self.children.iter().any(|c| c.name.ends_with("_pass") || serves.contains(&c.name.as_str()))
    }
    /// Whether all that a visitor finds is HTTPS. `None` when it is not clear, or only for some addresses.
    fn only_redirects(&self) -> Option<bool> {
        let quiet = ["return", "deny", "allow", "access_log", "error_log", "log_not_found"];
        let serves = |c: &Directive| {
            c.name == "location"
                && !c.is_challenge()
                && !c.sends_to_https()
                && !c.children.iter().all(|x| quiet.contains(&x.name.as_str()))
        };
        let asks = |name: &String| {
            let host = format!("($host = {name})");
            let mut all = self.children.iter().filter(|c| c.name == "if" && c.sends_to_https());
            all.any(|c| c.value().to_lowercase() == host)
        };
        let every_name = self.find("return").is_some() || self.names().iter().all(asks);
        let whole = |c: &Directive| {
            c.sends_to_https()
                && match c.name.as_str() {
                    "location" => {
                        c.args.first().is_some_and(|a| a.text != "=") && c.args.last().is_some_and(|a| a.text == "/")
                    }
                    "if" => {
                        let when = c.value();
                        ["$scheme", "$server_port", "$https"].iter().any(|v| when.contains(v))
                            || when.contains("$host") && every_name
                    }
                    "rewrite" => c.args[0].text.chars().all(|x| "^$/?(.*)".contains(x)),
                    _ => true,
                }
        };
        if self.children.iter().any(whole) && !self.children.iter().any(serves) {
            return Some(true);
        }
        // A site with pages of its own can include pieces for them.
        let own = self.find("root").is_some() || self.children.iter().any(|c| serves(c) && !c.is_elsewhere());
        let unclear = |c: &Directive| c.sends_to_https() || c.sends_somewhere() || !own && c.is_elsewhere();
        (!self.children.iter().any(unclear)).then_some(false)
    }
    /// Whether it only makes sense with TLS.
    fn needs_tls(&self) -> bool {
        let shared = self.name == "include" && self.value().contains("letsencrypt/options-ssl");
        let sends = self.name == "if"
            && ["$scheme", "$to_https"].iter().any(|v| self.value().contains(v))
            && self.sends_to_https();
        self.name == "ssl" || self.name.starts_with("ssl_") || shared || sends || self.is_ours()
    }
    fn is_ours(&self) -> bool {
        self.name == "set" && self.value().starts_with("$to_https ")
    }
    fn mentions(&self, folder: &str) -> bool {
        self.args.iter().any(|a| a.text.starts_with(folder)) || self.children.iter().any(|c| c.mentions(folder))
    }
}

/// Whether a file uses the certificate of this folder of Let's Encrypt.
pub fn mentions(s: &str, folder: &str) -> bool {
    match parse(s) {
        Some(all) => all.iter().any(|d| d.mentions(folder)),
        None => s.contains(folder),
    }
}

/// Whether a block of the file sends visitors to the HTTPS of one of these names.
pub fn sends_to(s: &str, names: &[String]) -> bool {
    let all = parse(s).unwrap_or_default();
    servers(&all).iter().any(|d| d.sends_to(names, d.names().iter().any(|n| names.contains(n))))
}

/// What a file serves, block by block.
#[derive(Debug, PartialEq)]
pub struct Block {
    pub names: Vec<String>,
    pub tls: bool,
    pub plain: bool,
    pub certificate: String,
}

pub fn blocks(s: &str) -> Vec<Block> {
    let all = parse(s).unwrap_or_default();
    let block = |d: &Directive| Block {
        names: d.names(),
        tls: d.tls(),
        plain: d.plain(),
        certificate: d.find("ssl_certificate").map(Directive::value).unwrap_or_default(),
    };
    servers(&all).into_iter().map(block).collect()
}

/// Changes to a text, by position. They are applied together, so none moves the others.
#[derive(Default)]
struct Edits(Vec<(usize, usize, String)>);

impl Edits {
    fn put(&mut self, from: usize, to: usize, text: String) {
        self.0.push((from, to, text));
    }
    fn apply(mut self, s: &str) -> String {
        self.0.sort_by_key(|e| e.0);
        let mut out = s.to_string();
        for (from, to, text) in self.0.into_iter().rev() {
            out.replace_range(from..to, &text);
        }
        out
    }
    /// New lines below a directive, after the comment that follows it.
    fn below(&mut self, s: &str, d: &Directive, lines: &[String]) {
        let end = s[d.to..].find('\n').map_or(s.len(), |n| d.to + n);
        let rest = s[d.to..end].trim();
        let at = if rest.is_empty() || rest.starts_with('#') { d.to + s[d.to..end].trim_end().len() } else { d.to };
        let (nl, deep) = (newline(s), indent(s, d.from));
        self.put(at, at, lines.iter().map(|l| format!("{nl}{deep}{l}")).collect());
    }
    /// New lines at the end of a block, after an empty one.
    fn at_end(&mut self, s: &str, block: &Directive, lines: &[String]) {
        let (from, to) = block.inner.expect("a block");
        let (nl, outer) = (newline(s), indent(s, block.from));
        let deep = block.children.first().map_or_else(|| format!("{outer}    "), |c| indent(s, c.from));
        let end = from + s[from..to].trim_end().len();
        let text: String = lines.iter().map(|l| format!("{nl}{deep}{l}")).collect();
        self.put(end, to, format!("{nl}{text}{nl}{outer}"));
    }
    /// Takes a directive out, with its line when nothing else is on it but a mark of certbot.
    fn cut(&mut self, s: &str, d: &Directive) {
        let before = s[..d.from].rfind('\n').map_or(0, |n| n + 1);
        let after = s[d.to..].find('\n').map_or(s.len(), |n| d.to + n + 1);
        let rest = s[d.to..after].trim();
        let alone = s[before..d.from].trim().is_empty() && (rest.is_empty() || rest == "# managed by Certbot");
        let (from, to) = if alone { (before, after) } else { (d.from, d.to) };
        self.put(from, to, String::new());
    }
    /// Changes the arguments of a directive.
    fn set(&mut self, d: &Directive, text: &str) {
        match (d.args.first(), d.args.last()) {
            (Some(a), Some(z)) => self.put(a.from, z.to, text.into()),
            _ => self.put(d.from + d.name.len(), d.from + d.name.len(), format!(" {text}")),
        }
    }
}

fn newline(s: &str) -> &'static str {
    if s.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    }
}

/// The indentation of the line, or one step more when the directive shares its line with its block.
fn indent(s: &str, at: usize) -> String {
    let line = &s[s[..at].rfind('\n').map_or(0, |n| n + 1)..at];
    let space: String = line.chars().take_while(|c| *c == ' ' || *c == '\t').collect();
    if space.len() == line.len() {
        space
    } else {
        format!("{space}    ")
    }
}

/// Where a block keeps the files of the check. `Err` when it answers that address in another way.
fn webroot(server: &Directive) -> std::result::Result<Option<String>, ()> {
    let Some(l) = server.children.iter().find(|c| c.is_challenge()) else { return Ok(None) };
    let elsewhere = ["proxy_pass", "return", "rewrite", "deny", "fastcgi_pass", "uwsgi_pass", "grpc_pass"];
    if l.children.iter().any(|c| elsewhere.contains(&c.name.as_str())) {
        return Err(());
    }
    let found = match (l.find("alias"), l.find("root").or_else(|| server.find("root"))) {
        (Some(a), _) => a.value().trim_end_matches('/').strip_suffix(CHALLENGE).map(String::from),
        (None, Some(r)) => Some(r.value().trim_end_matches('/').to_string()),
        _ => None,
    };
    found.filter(|p| p.starts_with('/') && !p.contains('$')).map(Some).ok_or(())
}

#[derive(Debug)]
pub struct Challenge {
    pub text: String,
    /// The folder where each domain is checked.
    pub roots: Vec<(String, String)>,
}

/// Lets Let's Encrypt read the files of its check over port 80.
pub fn challenge(s: &str, domains: &[String], folder: &str) -> Result<Challenge> {
    let all = readable(s)?;
    let all = servers(&all);
    let (mut edits, mut done, mut roots) = (Edits::default(), Vec::new(), Vec::new());
    let lines = [
        format!("location ^~ {CHALLENGE}/ {{"),
        format!("    root {folder};"),
        "    default_type text/plain;".into(),
        "}".into(),
    ];
    for domain in domains {
        let mine: Vec<&Directive> = all.iter().copied().filter(|d| d.names().contains(domain)).collect();
        let secure: Vec<&Directive> = mine.iter().copied().filter(|d| d.tls()).collect();
        let Some(plain) = mine.iter().copied().find(|d| d.plain()) else {
            return Err(say(
                "No block of this file answers {0} on port 80, where Let's Encrypt checks it. Add one in nginx.",
                &[domain],
            ));
        };
        let other = |()| {
            say("The site of {0} already answers the address of the check in another way. Leave there a folder, with root, and try again.", &[domain])
        };
        let known = webroot(plain).map_err(other)?;
        roots.push((domain.clone(), known.unwrap_or_else(|| folder.into())));
        // Let's Encrypt follows a redirect, so the block it leads to needs the folder too.
        let mut follows = plain.children.iter().any(|c| c.name == "if" && c.sends_to_https());
        // A `return` of the whole block decides before any location is looked at.
        if let Some(r) = plain.find("return") {
            if !plain.children.iter().any(|c| c.name == "location" && !c.is_challenge()) {
                if !done.contains(&r.from) {
                    done.push(r.from);
                    let (nl, deep) = (newline(s), indent(s, r.from));
                    edits.put(r.from, r.to, format!("location / {{{nl}{deep}    {}{nl}{deep}}}", &s[r.from..r.to]));
                }
            } else if r.sends_to_https() && !secure.is_empty() {
                follows = true;
            } else {
                return Err(say("The block of {0} on port 80 answers everything with a fixed return, so the check cannot get in. Move that return into a location in nginx.", &[domain]));
            }
        }
        for d in std::iter::once(plain).chain(secure.into_iter().filter(|_| follows)) {
            if webroot(d).map_err(other)?.is_none() && !done.contains(&d.from) {
                done.push(d.from);
                edits.at_end(s, d, &lines);
            }
        }
    }
    Ok(Challenge { text: edits.apply(s), roots })
}

/// Serves the domains over HTTPS with a certificate. Nothing is sent to HTTPS unless `redirect`.
pub fn attach(s: &str, domains: &[String], live: &str, redirect: bool) -> Result<String> {
    let all = readable(s)?;
    let wanted = |d: &Directive| d.names().into_iter().filter(|n| domains.contains(n)).collect::<Vec<_>>();
    let all: Vec<&Directive> = servers(&all).into_iter().filter(|d| !wanted(d).is_empty()).collect();
    let mut edits = Edits::default();
    let mut ready: Vec<String> = Vec::new();
    let pair =
        [("ssl_certificate", format!("{live}/fullchain.pem")), ("ssl_certificate_key", format!("{live}/privkey.pem"))];
    // The address of the check stays out, so a renewal never depends on the certificate.
    let send = [
        NOTE.to_string(),
        "set $to_https $scheme$uri;".into(),
        r#"if ($to_https ~ "^http/(?!\.well-known/acme-challenge/)") {"#.into(),
        "    return 301 https://$host$request_uri;".into(),
        "}".into(),
    ];
    let certificate = |edits: &mut Edits, d: &Directive, first: &Directive, before: Vec<String>, after: &[String]| {
        let mut new = Vec::new();
        for (name, path) in &pair {
            let mut found = d.children.iter().filter(|c| c.name == *name);
            match found.next() {
                Some(c) => edits.set(c, path),
                None => new.push(format!("{name} {path};")),
            }
            found.for_each(|c| edits.cut(s, c));
        }
        match d.find("server_name").filter(|n| n.from != first.from) {
            Some(n) => {
                edits.below(s, first, &before);
                edits.below(s, n, &[&new, after].concat());
            }
            None => edits.below(s, first, &[&before, &new, after].concat()),
        }
    };
    for d in all.iter().filter(|d| d.tls()) {
        let last = d.listens().last().map(|l| l.d).expect("one with TLS");
        // The others would be left with a certificate that does not name them.
        let other = d.find("ssl_certificate").filter(|c| c.value() != pair[0].1);
        if let Some(n) = d.names().into_iter().find(|n| other.is_some() && n != "_" && !domains.contains(n)) {
            return Err(say(
                "The block of {0} already has a certificate that {1} uses too. Include {1} in the new one.",
                &[&domains[0], &n],
            ));
        }
        certificate(&mut edits, d, last, vec![], &[]);
        ready.extend(d.names());
    }
    for d in all.iter().filter(|d| !d.tls() && d.plain()) {
        let send: &[String] = if redirect && !d.children.iter().any(Directive::sends_to_https) { &send } else { &[] };
        let name = d.find("server_name").expect("it has names");
        if wanted(d).iter().all(|n| ready.contains(n)) {
            if !send.is_empty() {
                edits.below(s, name, send);
            }
            continue;
        }
        let listens = d.listens();
        let mut lines = Vec::new();
        let first = match listens.last() {
            Some(l) => l.d,
            None => {
                // Without any `listen` it was port 80, and one for 443 would take that away.
                lines.push("listen 80;".to_string());
                name
            }
        };
        lines.push("listen 443 ssl;".into());
        if listens.iter().any(|l| l.address.starts_with('[')) {
            lines.push("listen [::]:443 ssl;".into());
        }
        certificate(&mut edits, d, first, lines, send);
        ready.extend(d.names());
    }
    match domains.iter().find(|d| !ready.contains(d)) {
        Some(d) => Err(say("No block of this file answers {0}", &[d])),
        None => Ok(edits.apply(s)),
    }
}

/// Takes port 443 out of the blocks that use a certificate, and leaves the site on port 80.
pub fn detach(s: &str, folder: &str) -> Result<String> {
    let all = readable(s)?;
    let all = servers(&all);
    let mut edits = Edits::default();
    let mut gone: Vec<usize> = Vec::new();
    // Applied at the end: the last line of a block can be one of those that go.
    let mut checks: Vec<(Vec<String>, String)> = Vec::new();
    let uses = |d: &&&Directive| d.tls() && d.children.iter().any(|c| c.name.starts_with("ssl_") && c.mentions(folder));
    for d in all.iter().filter(uses) {
        let (names, listens) = (d.names(), d.listens());
        let stays = d.children.iter().any(|c| c.sends_to_https() && !c.needs_tls());
        if listens.iter().any(|l| !l.tls) {
            if stays {
                return Err(by_hand());
            }
            clear(&mut edits, s, d);
            listens.iter().filter(|l| l.tls).for_each(|l| edits.cut(s, l.d));
            continue;
        }
        let near = |x: &&Directive| !x.tls() && x.plain() && x.names().iter().any(|n| names.contains(n));
        let plain: Vec<&Directive> = all.iter().copied().filter(near).collect();
        let redirects: Option<Vec<bool>> = plain.iter().map(|x| x.only_redirects()).collect();
        let redirects = redirects.ok_or_else(by_hand)?;
        if redirects.contains(&false) {
            // Port 80 has the site already.
            edits.cut(s, d);
            continue;
        }
        if stays {
            return Err(by_hand());
        }
        clear(&mut edits, s, d);
        let mut lines: Vec<String> = Vec::new();
        for l in plain.iter().flat_map(|x| x.listens()) {
            let line = s[l.d.from..l.d.to].to_string();
            if !lines.contains(&line) {
                lines.push(line);
            }
        }
        if lines.is_empty() {
            lines.push("listen 80;".into());
            if listens.iter().any(|l| l.address.starts_with('[')) {
                lines.push("listen [::]:80;".into());
            }
        }
        let first = listens[0].d;
        let (nl, deep) = (newline(s), indent(s, first.from));
        edits.put(first.from, first.to, lines.join(&format!("{nl}{deep}")));
        listens[1..].iter().for_each(|l| edits.cut(s, l.d));
        // What only sent to HTTPS would now send nowhere.
        let mut check = webroot(d) == Ok(None);
        for x in plain {
            let rest: Vec<_> = x.names().into_iter().filter(|n| !names.contains(n)).collect();
            if let Some(l) = x.children.iter().find(|c| c.is_challenge()).filter(|_| check) {
                check = false;
                checks.push((names.clone(), s[l.from..l.to].to_string()));
            }
            match x.find("server_name") {
                Some(n) if !rest.is_empty() => edits.set(n, &rest.join(" ")),
                _ if !gone.contains(&x.from) => {
                    gone.push(x.from);
                    edits.cut(s, x);
                }
                _ => {}
            }
        }
    }
    let mut out = edits.apply(s);
    for (names, text) in checks {
        let now = readable(&out)?;
        let mut edits = Edits::default();
        if let Some(d) = servers(&now).into_iter().find(|d| d.names() == names && d.plain()) {
            edits.at_end(&out, d, &[text]);
        }
        out = edits.apply(&out);
    }
    if out == s {
        return Err(say("No block of this file listens on port 443 with that certificate.", &[]));
    }
    if parse(&out).is_none() || mentions(&out, folder) {
        return Err(by_hand());
    }
    Ok(out)
}

/// Takes out everything of a block that only makes sense with TLS.
fn clear(edits: &mut Edits, s: &str, d: &Directive) {
    for c in &d.children {
        if c.needs_tls() {
            edits.cut(s, c);
        }
        if c.is_ours() {
            let start = s[..c.from].rfind('\n').map_or(0, |n| n + 1);
            let above = s[..start].trim_end_matches(['\n', '\r']).rfind('\n').map_or(0, |n| n + 1);
            if s[above..start].trim() == NOTE {
                edits.put(above, start, String::new());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIVE: &str = "/etc/letsencrypt/live/shop.dev";
    const FOLDER: &str = "/etc/letsencrypt/live/shop.dev/";
    fn d(names: &[&str]) -> Vec<String> {
        names.iter().map(|n| n.to_string()).collect()
    }

    /// A site behind Cloudflare in "Flexible": only port 80, with the marks of who wrote it.
    const FLEXIBLE: &str = "# tienda ñ
server {
    listen 80;   # Cloudflare entra por aquí
    listen [::]:80;
    server_name shop.dev www.shop.dev;

    location / {
        proxy_pass http://127.0.0.1:3000; # app
        proxy_set_header Host $host;
    }
}
";

    #[test]
    fn the_check_gets_its_folder_once() {
        let one = challenge(FLEXIBLE, &d(&["shop.dev"]), "/var/www/certbot").unwrap();
        let expected = FLEXIBLE.replace("    }\n}\n", "    }\n\n    location ^~ /.well-known/acme-challenge/ {\n        root /var/www/certbot;\n        default_type text/plain;\n    }\n}\n");
        assert_eq!(one.text, expected);
        assert_eq!(one.roots, [("shop.dev".to_string(), "/var/www/certbot".to_string())]);
        assert_eq!(challenge(&one.text, &d(&["shop.dev", "www.shop.dev"]), "/x").unwrap().text, one.text);
    }

    #[test]
    fn the_folder_that_a_site_already_has_is_used() {
        for (inside, root) in [
            ("root /srv/acme;", "/srv/acme"),
            ("alias /srv/acme/.well-known/acme-challenge/;", "/srv/acme"),
            ("allow all;", "/srv/site"),
        ] {
            let s = format!("server {{ listen 80; server_name a.dev; root /srv/site/; location ~ /.well-known/acme-challenge {{ {inside} }} }}");
            let c = challenge(&s, &d(&["a.dev"]), "/var/www/certbot").unwrap();
            assert_eq!((c.text, c.roots[0].1.as_str()), (s, root));
        }
        for inside in ["proxy_pass http://127.0.0.1:1;", "return 404;", "alias /srv/other/;", "root $x;"] {
            let s = format!("server {{ server_name a.dev; location /.well-known/acme-challenge/ {{ {inside} }} }}");
            assert!(challenge(&s, &d(&["a.dev"]), "/w").is_err(), "{inside}");
        }
    }

    #[test]
    fn a_return_of_the_whole_block_lets_the_check_in() {
        let s = "server {\n\tlisten 80;\n\tserver_name a.dev;\n\treturn 301 https://b.dev$request_uri;\n}\n";
        let c = challenge(s, &d(&["a.dev"]), "/w").unwrap().text;
        assert!(
            c.contains(
                "\tlocation / {\n\t    return 301 https://b.dev$request_uri;\n\t}\n\n\tlocation ^~ /.well-known"
            ),
            "{c}"
        );
        // The other location was dead before, and moving the return would bring it to life.
        let s = "server { listen 80; server_name a.dev; return 404; location /x { root /x; } }";
        assert!(challenge(s, &d(&["a.dev"]), "/w").is_err());
        // As certbot writes it. Both blocks need the folder, because the check follows the redirect.
        let s = "server { if ($host = a.dev) { return 301 https://$host$request_uri; } listen 80; server_name a.dev; return 404; }\nserver { listen 443 ssl; server_name a.dev; }\n";
        let c = challenge(s, &d(&["a.dev"]), "/w").unwrap().text;
        assert_eq!(c.matches("acme-challenge").count(), 2, "{c}");
        assert!(challenge("server { listen 443 ssl; server_name a.dev; }", &d(&["a.dev"]), "/w").is_err());
        assert!(challenge("server { listen 80; server_name a.dev;", &d(&["a.dev"]), "/w").is_err());
    }

    #[test]
    fn https_is_added_below_what_was_there() {
        let s = attach(FLEXIBLE, &d(&["shop.dev", "www.shop.dev"]), LIVE, false).unwrap();
        let certificate =
            format!("    ssl_certificate {LIVE}/fullchain.pem;\n    ssl_certificate_key {LIVE}/privkey.pem;\n");
        let expected = FLEXIBLE
            .replace("    listen [::]:80;\n", "    listen [::]:80;\n    listen 443 ssl;\n    listen [::]:443 ssl;\n")
            .replace("www.shop.dev;\n", &format!("www.shop.dev;\n{certificate}"));
        assert_eq!(s, expected);
        assert!(!s.contains("301"), "with Cloudflare in Flexible a redirect never ends");
        assert_eq!(detach(&s, FOLDER).unwrap(), FLEXIBLE);

        let s = attach(FLEXIBLE, &d(&["shop.dev"]), LIVE, true).unwrap();
        // nginx takes a single variable in an `if`.
        let line =
            "    set $to_https $scheme$uri;\n    if ($to_https ~ \"^http/(?!\\.well-known/acme-challenge/)\") {\n";
        assert!(s.contains(line), "{s}");
        assert_eq!(detach(&s, FOLDER).unwrap(), FLEXIBLE);
    }

    #[test]
    fn only_the_blocks_of_the_domain_change() {
        let s = "server { listen 80 default_server; server_name _; return 444; }\r\nserver {\r\n  server_name \"a.dev\"; listen 127.0.0.1:80; # solo local\r\n  root /a;\r\n}\r\nserver { server_name b.dev; root /b; }\r\n";
        let a = attach(s, &d(&["a.dev"]), LIVE, false).unwrap();
        assert!(a.starts_with("server { listen 80 default_server; server_name _; return 444; }\r\n"));
        assert!(a.contains("listen 127.0.0.1:80; # solo local\r\n") && a.contains("listen 443 ssl;\r\n"), "{a}");
        assert!(a.ends_with("server { server_name b.dev; root /b; }\r\n"));
        assert!(!a.replace("\r\n", "").contains('\n'));
        // It had no `listen`: it must keep answering on port 80.
        let b = attach(s, &d(&["b.dev"]), LIVE, false).unwrap();
        assert!(b.contains("listen 80;\r\n    listen 443 ssl;"), "{b}");
        assert!(parse(&b).is_some());
        assert!(attach(s, &d(&["c.dev"]), LIVE, false).is_err());
    }

    #[test]
    fn a_site_already_on_443_only_changes_its_certificate() {
        let s = "server { listen 80; server_name shop.dev; return 301 https://$host$request_uri; }\nserver {\n  listen 443 ssl http2; # x\n  server_name shop.dev;\n  ssl_certificate /old/a.crt; # viejo\n  ssl_certificate_key \"/old/a\";\n}\n";
        let a = attach(s, &d(&["shop.dev"]), LIVE, true).unwrap();
        let expected = s
            .replace("/old/a.crt", &format!("{LIVE}/fullchain.pem"))
            .replace("\"/old/a\"", &format!("{LIVE}/privkey.pem"));
        assert_eq!(a, expected);
    }

    #[test]
    fn taking_https_away_leaves_the_site_on_port_80() {
        // The content is only in the block of 443, as ServerSave and certbot write it.
        let s = format!(
            "server {{
    listen 80;
    listen [::]:80;
    server_name shop.dev;

    location ^~ /.well-known/acme-challenge/ {{ root /w; }}
    location / {{ return 301 https://$host$request_uri; }}
}}

server {{
    listen 443 ssl; # managed by Certbot
    listen [::]:443 ssl;
    http2 on;
    server_name shop.dev;
    ssl_certificate {LIVE}/fullchain.pem; # managed by Certbot
    ssl_certificate_key {LIVE}/privkey.pem; # managed by Certbot
    include /etc/letsencrypt/options-ssl-nginx.conf; # managed by Certbot
    ssl_dhparam /etc/letsencrypt/ssl-dhparams.pem; # managed by Certbot
    root /srv; # el sitio
}}
"
        );
        let expected = "
server {
    listen 80;
    listen [::]:80; # managed by Certbot
    http2 on;
    server_name shop.dev;
    root /srv; # el sitio

    location ^~ /.well-known/acme-challenge/ { root /w; }
}
";
        assert_eq!(detach(&s, FOLDER).unwrap(), expected);
        // The other names keep their redirect.
        let shared = s.replacen("server_name shop.dev;", "server_name shop.dev b.dev;", 1);
        let out = detach(&shared, FOLDER).unwrap();
        assert!(out.contains("server_name b.dev;") && out.contains("return 301"), "{out}");
        // Port 80 has its own content: only the block of 443 goes.
        let s = format!("server {{ listen 80; server_name shop.dev; root /a; }}\nserver {{ listen 443 ssl; server_name shop.dev; ssl_certificate {LIVE}/fullchain.pem; root /a; }}\n");
        assert_eq!(detach(&s, FOLDER).unwrap(), "server { listen 80; server_name shop.dev; root /a; }\n");
        assert!(detach(FLEXIBLE, FOLDER).is_err());
        assert!(detach(&s, "/etc/letsencrypt/live/other.dev/").is_err());
    }

    #[test]
    fn blocks_say_what_they_serve() {
        let s = format!("http {{ server {{ listen 80; listen 443 ssl; server_name A.dev *.b.dev; ssl_certificate \"{LIVE}/fullchain.pem\"; }} }}\n# {LIVE}/x\n");
        let certificate = format!("{LIVE}/fullchain.pem");
        assert_eq!(blocks(&s), [Block { names: d(&["a.dev", "*.b.dev"]), tls: true, plain: true, certificate }]);
        assert!(mentions(&s, FOLDER) && !mentions(&format!("# {LIVE}/x\n"), FOLDER));
    }

    const TLS: &str = "server {\n  listen 443 ssl;\n  server_name shop.dev;\n  ssl_certificate /etc/letsencrypt/live/shop.dev/fullchain.pem;\n  ssl_certificate_key /etc/letsencrypt/live/shop.dev/privkey.pem;\n  location / { proxy_pass http://127.0.0.1:3000; }\n}\n";
    fn port_80(inside: &str) -> String {
        format!("server {{\n  listen 80;\n  server_name shop.dev;\n  {inside}\n}}\n{TLS}")
    }

    #[test]
    fn a_site_never_stays_sending_to_an_https_that_is_gone() {
        let send = "location / { return 301 https://$host$request_uri; }";
        for more in
            ["include snippets/acme.conf;", "root /var/www/html;", "add_header X-A b;", "location ~ /\\. { deny all; }"]
        {
            let out = detach(&port_80(&format!("{more}\n  {send}")), FOLDER).unwrap();
            assert!(
                !out.contains("https://") && out.contains("proxy_pass") && out.contains("listen 80;"),
                "{more}: {out}"
            );
        }
        // Half of it stays on port 80 and half goes to HTTPS: only a person knows what it should be.
        for mixed in [
            "include snippets/https-redirect.conf;".to_string(),
            "location / { include snippets/https-redirect.conf; }".to_string(),
            "set $s https;\n  return 301 $s://$host$request_uri;".to_string(),
            "root /srv/old;\n  location = / { return 301 https://$host$request_uri; }".to_string(),
            "root /srv/old;\n  if ($http_user_agent ~ Mobile) { return 301 https://$host$request_uri; }".to_string(),
            "root /srv/old;\n  if ($host = www.shop.dev) { return 301 https://shop.dev$request_uri; }".to_string(),
            "root /srv/old;\n  rewrite ^/old https://shop.dev/new;".to_string(),
            format!("location /api {{ proxy_pass http://127.0.0.1:4000; }}\n  {send}"),
            "location / { root /srv; }\n  location /login { return 301 https://$host$request_uri; }".to_string(),
        ] {
            assert!(detach(&port_80(&mixed), FOLDER).is_err(), "{mixed}");
        }
        let send =
            "listen 80;\n  listen 443 ssl;\n  if ($host = shop.dev) { return 301 https://shop.dev$request_uri; }";
        assert!(detach(&TLS.replace("listen 443 ssl;", send), FOLDER).is_err());
        // As certbot writes it.
        let whole = "if ($host = shop.dev) { return 301 https://$host$request_uri; }\n  return 404;";
        for whole in [whole, "if ($scheme = http) { return 301 https://$server_name$request_uri; }"] {
            let out = detach(&port_80(whole), FOLDER).unwrap();
            assert!(!out.contains("https://") && out.contains("proxy_pass"), "{whole}: {out}");
        }
        let names = d(&["shop.dev"]);
        let block = |name: &str, to: &str| format!("server {{ listen 80; server_name {name}; return 301 {to}; }}");
        for (name, to, sends) in [
            ("www.shop.dev", "https://shop.dev$request_uri", true),
            ("shop.dev", "https://$host$request_uri", true),
            ("shop.dev", "https://www.$host$request_uri", false),
            ("other.dev", "https://$host$request_uri", false),
            ("shop.dev", "https://shop.dev.uk/", false),
        ] {
            assert_eq!(sends_to(&block(name, to), &names), sends, "{name} {to}");
        }
        // A site that is complete on port 80 only loses the other block.
        let out = detach(&port_80("include snippets/gzip.conf;\n  location / { root /srv; }"), FOLDER).unwrap();
        assert!(out.contains("root /srv") && !out.contains("443"), "{out}");
        let out = detach(&port_80("location / { root /srv; }"), FOLDER).unwrap();
        assert!(out.contains("root /srv") && !out.contains("443"), "{out}");
    }

    #[test]
    fn a_shared_certificate_is_not_changed_for_one_that_covers_less() {
        let s = TLS.replace("server_name shop.dev;", "server_name shop.dev other.dev;");
        let new = "/etc/letsencrypt/live/new";
        assert!(attach(&s, &d(&["shop.dev"]), new, false).unwrap_err().args.contains(&"other.dev".to_string()));
        assert!(attach(&s, &d(&["shop.dev", "other.dev"]), new, false).is_ok());
        assert!(attach(&s, &d(&["shop.dev"]), LIVE, false).is_ok(), "the same one stays");
    }
}
