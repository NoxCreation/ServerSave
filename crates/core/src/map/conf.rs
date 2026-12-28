//! What each site of nginx answers to and where it sends its visitors. It only reads, and what it cannot
//! follow, such as an address in a variable, stays as unknown instead of being guessed.
use std::collections::HashMap;

#[derive(Debug, Default)]
struct Directive {
    name: String,
    args: Vec<String>,
    block: bool,
    children: Vec<Directive>,
}

enum Token {
    Word(String),
    Mark(char),
}

fn tokens(s: &str) -> Vec<Token> {
    let mut out: Vec<Token> = vec![];
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            c if c.is_whitespace() => {}
            '#' => while chars.next_if(|c| *c != '\n').is_some() {},
            // Code in Lua has braces and quotes of its own.
            '{' if matches!(out.last(), Some(Token::Word(w)) if w.ends_with("_by_lua_block")) => {
                let (mut deep, mut quote) = (1, None);
                for c in chars.by_ref() {
                    match (c, quote) {
                        ('"' | '\'', None) => quote = Some(c),
                        (c, Some(q)) if c == q => quote = None,
                        ('{', None) => deep += 1,
                        ('}', None) => deep -= 1,
                        _ => {}
                    }
                    if deep == 0 {
                        break;
                    }
                }
                out.push(Token::Mark(';'));
            }
            ';' | '{' | '}' => out.push(Token::Mark(c)),
            '"' | '\'' => {
                let mut word = String::new();
                while let Some(x) = chars.next().filter(|x| *x != c) {
                    match (x, chars.peek()) {
                        ('\\', Some('"' | '\'' | '\\')) => word.extend(chars.next()),
                        _ => word.push(x),
                    }
                }
                out.push(Token::Word(word));
            }
            _ => {
                let mut word = String::from(c);
                let ends = |x: &char, word: &str| {
                    x.is_whitespace() || matches!(x, ';' | '}') || *x == '{' && !word.ends_with('$')
                };
                while let Some(x) = chars.next_if(|x| !ends(x, &word)) {
                    word.push(x);
                    if x == '{' {
                        word.extend(std::iter::from_fn(|| chars.next_if(|c| *c != '}')));
                        word.extend(chars.next());
                    } else if x == '\\' {
                        word.extend(chars.next());
                    }
                }
                out.push(Token::Word(word));
            }
        }
    }
    out
}

fn block(all: &mut std::vec::IntoIter<Token>, deep: usize) -> Vec<Directive> {
    let (mut found, mut now) = (vec![], Directive::default());
    while let Some(t) = all.next() {
        match t {
            Token::Word(w) if now.name.is_empty() => now.name = w,
            Token::Word(w) => now.args.push(w),
            Token::Mark('}') if deep > 0 => return found,
            Token::Mark(m) => {
                let mut d = std::mem::take(&mut now);
                // Blocks inside blocks without end are not a configuration.
                if m == '{' && deep < 40 {
                    (d.block, d.children) = (true, block(all, deep + 1));
                }
                if !d.name.is_empty() {
                    found.push(d);
                }
            }
        }
    }
    found
}

fn parse(s: &str) -> Vec<Directive> {
    block(&mut tokens(s).into_iter(), 0)
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Address {
    Port {
        host: String,
        port: u16,
    },
    Socket(String),
    /// Only nginx can work it out while it runs.
    Unknown(String),
}

impl std::fmt::Display for Address {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Address::Port { host, port } if host.contains(':') => write!(f, "[{host}]:{port}"),
            Address::Port { host, port } => write!(f, "{host}:{port}"),
            Address::Socket(s) | Address::Unknown(s) => f.write_str(s),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Site {
    /// Without the empty one and `_`. A site can have none.
    pub names: Vec<String>,
    pub listens: Vec<(u16, bool)>,
    /// Each group shares the visitors: the site works while one of them answers.
    pub groups: Vec<Vec<Address>>,
    pub folders: Vec<String>,
    /// Another address where it sends some visitors.
    pub sends: Option<String>,
    /// Something is written in a file that is not read here.
    pub elsewhere: bool,
    /// Part of `stream`, which passes connections on without looking at them.
    pub stream: bool,
}

pub type Upstreams = HashMap<String, Vec<String>>;

/// The blocks with this name, and whether they are inside `stream`.
fn each<'a>(all: &'a [Directive], find: &str, stream: bool, out: &mut Vec<(&'a Directive, bool)>) {
    for d in all.iter().filter(|d| d.block) {
        match d.name.as_str() {
            name if name == find => out.push((d, stream)),
            "http" | "stream" => each(&d.children, find, stream || d.name == "stream", out),
            _ => {}
        }
    }
}

/// Whether a program inside nginx decides where some visitors go.
pub fn decides(text: &str) -> bool {
    fn any(all: &[Directive]) -> bool {
        let codes = ["content_by_lua", "balancer_by_lua", "js_content"];
        all.iter().any(|d| codes.iter().any(|c| d.name.starts_with(c)) || any(&d.children))
    }
    any(&parse(text))
}

/// The groups of servers of a file. They are shared by all the files of the same nginx.
pub fn upstreams(text: &str) -> Upstreams {
    let all = parse(text);
    let mut found = vec![];
    each(&all, "upstream", false, &mut found);
    let servers = |d: &Directive| {
        let on = d.children.iter().filter(|c| c.name == "server" && !c.args.iter().any(|a| a == "down"));
        on.filter_map(|c| c.args.first().cloned()).collect()
    };
    found.into_iter().filter_map(|(d, _)| Some((d.args.first()?.clone(), servers(d)))).collect()
}

/// `127.0.0.1:3000`, `[::1]:3000`, `unix:/run/x.sock` or a name.
fn address(text: &str, port: Option<u16>) -> Address {
    let unknown = || Address::Unknown(text.into());
    if let Some(path) = text.strip_prefix("unix:") {
        return Address::Socket(path.split(':').next().unwrap_or("").into());
    }
    if text.is_empty() || text.contains('$') {
        return unknown();
    }
    let (host, own) = match text.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') || h.ends_with(']') => (h, Some(p)),
        _ => (text, None),
    };
    let port = match own {
        Some(p) => p.parse().ok(),
        None => port,
    };
    let host = host.trim_matches(['[', ']']).to_lowercase();
    port.filter(|_| !host.is_empty()).map_or_else(unknown, |port| Address::Port { host, port })
}

fn join<T: PartialEq>(to: &mut Vec<T>, from: Vec<T>) {
    for x in from {
        if !to.contains(&x) {
            to.push(x);
        }
    }
}

/// Puts the value of each `set` in its place. A name that starts like another one is not that one.
fn filled(text: &str, vars: &[(String, String)]) -> String {
    let mut out = text.to_string();
    for (name, value) in vars.iter().rev() {
        out = out.replace(&format!("${{{name}}}"), value);
        let mark = format!("${name}");
        let mut from = 0;
        while let Some(at) = out[from..].find(&mark).map(|n| n + from) {
            let end = at + mark.len();
            if out[end..].starts_with(|c: char| c.is_alphanumeric() || c == '_') {
                from = end;
            } else {
                out.replace_range(at..end, value);
                from = at + value.len();
            }
        }
    }
    out
}

impl Site {
    fn pass(&mut self, d: &Directive, vars: &[(String, String)], upstreams: &Upstreams) {
        let to = filled(d.args.first().map(String::as_str).unwrap_or(""), vars);
        let (scheme, rest) = to.split_once("://").unwrap_or(("", &to));
        let port = match (scheme, d.name.as_str()) {
            ("https" | "grpcs", _) => Some(443),
            ("", "fastcgi_pass" | "memcached_pass") => None,
            ("", _) if self.stream => None,
            _ => Some(80),
        };
        let host = if rest.starts_with("unix:") { rest } else { rest.split('/').next().unwrap_or("") };
        let group: Vec<_> = match upstreams.get(host) {
            Some(all) => all.iter().map(|a| address(a, Some(80))).collect(),
            None => vec![address(host, port)],
        };
        if !group.is_empty() {
            join(&mut self.groups, vec![group]);
        }
    }

    fn walk(&mut self, all: &[Directive], vars: &mut Vec<(String, String)>, upstreams: &Upstreams) {
        for d in all.iter().filter(|d| d.name == "set") {
            if let [name, value] = &d.args[..] {
                let value = filled(value, vars);
                vars.push((name.trim_start_matches('$').into(), value));
            }
        }
        for d in all {
            let first = d.args.first().map(String::as_str).unwrap_or("");
            match d.name.as_str() {
                "proxy_pass" | "fastcgi_pass" | "uwsgi_pass" | "scgi_pass" | "grpc_pass" | "memcached_pass" => {
                    self.pass(d, vars, upstreams)
                }
                // The folder of the check of Let's Encrypt is not the content of a site.
                "root" | "alias" if first.starts_with('/') && !first.contains('$') && !first.contains("certbot") => {
                    join(&mut self.folders, vec![first.into()])
                }
                "return" | "rewrite" if self.sends.is_none() => {
                    self.sends = d.args.iter().find(|a| a.contains("://")).cloned()
                }
                "include" => {
                    let usual = ["_params", "mime.types", "letsencrypt/", "ssl", "fastcgi.conf"];
                    self.elsewhere |= !usual.iter().any(|u| first.contains(u));
                }
                "location" | "if" | "limit_except" => {
                    let had = vars.len();
                    self.walk(&d.children, vars, upstreams);
                    vars.truncate(had);
                }
                _ => {}
            }
        }
    }
}

/// The sites of a file. The blocks that share a name, such as the ones for HTTP and HTTPS, are one.
pub fn sites(text: &str, upstreams: &Upstreams) -> Vec<Site> {
    let all = parse(text);
    let (mut found, mut sites) = (vec![], Vec::<Site>::new());
    each(&all, "server", false, &mut found);
    for (d, stream) in found {
        let of = |name: &'static str| d.children.iter().filter(move |c| c.name == name);
        let mut one = Site { stream, ..Default::default() };
        let names = of("server_name").flat_map(|c| &c.args).map(|n| n.to_lowercase());
        join(&mut one.names, names.filter(|n| !n.is_empty() && n != "_").collect());
        let old = of("ssl").any(|c| c.args.first().is_some_and(|a| a == "on"));
        for l in of("listen") {
            let at = l.args.first().map(String::as_str).unwrap_or("");
            let port = at.rsplit(':').next().and_then(|p| p.parse().ok()).unwrap_or(80);
            let tls = old || l.args.iter().skip(1).any(|a| a == "ssl" || a == "quic");
            if !at.starts_with("unix:") {
                join(&mut one.listens, vec![(port, tls)]);
            }
        }
        if of("listen").next().is_none() {
            one.listens.push((80, false));
        }
        one.walk(&d.children, &mut vec![], upstreams);
        let Some(same) = sites.iter_mut().find(|s| s.names.iter().any(|n| one.names.contains(n))) else {
            sites.push(one);
            continue;
        };
        join(&mut same.names, one.names);
        join(&mut same.listens, one.listens);
        join(&mut same.groups, one.groups);
        join(&mut same.folders, one.folders);
        same.sends = same.sends.take().or(one.sends);
        same.elsewhere |= one.elsewhere;
    }
    sites
}

#[cfg(test)]
mod tests {
    use super::*;

    fn port(host: &str, port: u16) -> Address {
        Address::Port { host: host.into(), port }
    }

    #[test]
    fn a_site_gathers_its_blocks_and_every_place_where_it_sends() {
        let text = r#"
upstream app { server 127.0.0.1:3000 weight=2; server 127.0.0.1:3001; server 127.0.0.1:3002 down; }
server { listen 80; listen [::]:80; server_name Shop.dev www.shop.dev; return 301 https://$host$request_uri; }
server {
  listen 443 ssl; server_name shop.dev; root /var/www/shop; # proxy_pass http://nobody:1;
  location / { proxy_pass http://app; }
  location ~ \.php$ { include fastcgi_params; fastcgi_pass unix:/run/php-fpm/www.sock; }
  location ~ "^/x{2}$" { proxy_pass https://api.example.com/v1/; }
  location /old { return 301 "https://a;b{"; }
}
server { server_name other.dev; location / { proxy_pass http://[::1]:8080/a/b; } }"#;
        let all = sites(text, &upstreams(text));
        assert_eq!(all.len(), 2);
        let s = &all[0];
        assert_eq!(
            (s.names.join(" ").as_str(), &s.listens[..]),
            ("shop.dev www.shop.dev", &[(80, false), (443, true)][..])
        );
        let php = Address::Socket("/run/php-fpm/www.sock".into());
        let app = vec![port("127.0.0.1", 3000), port("127.0.0.1", 3001)];
        assert_eq!(s.groups, [app, vec![php], vec![port("api.example.com", 443)]]);
        assert!(s.folders == ["/var/www/shop"] && s.sends.is_some() && !s.elsewhere);
        assert_eq!((&all[1].groups[..], &all[1].listens[..]), (&[vec![port("::1", 8080)]][..], &[(80, false)][..]));
    }

    #[test]
    fn a_variable_is_followed_only_when_the_file_says_its_value() {
        let text = "server { server_name a.dev; set $up web; location / { set $to http://web:3000; proxy_pass $to; }
            location /b { proxy_pass http://$up:81; } location /c { proxy_pass http://$host:9; }
            location /d { proxy_pass $to; } location /e { proxy_pass http://$upper:7; } location /f { proxy_pass http://${up}2:8; } }";
        let s = &sites(text, &Upstreams::new())[0];
        let unknown = |t: &str| vec![Address::Unknown(t.into())];
        let known = |h: &str, p| vec![port(h, p)];
        assert_eq!(
            s.groups,
            [
                known("web", 3000),
                known("web", 81),
                unknown("$host:9"),
                unknown("$to"),
                unknown("$upper:7"),
                known("web2", 8)
            ]
        );
    }

    #[test]
    fn streams_lua_and_broken_files_do_not_confuse_it() {
        let text = r#"stream { upstream mail { server 10.0.0.2:25; } server { listen 2525; proxy_pass mail; } }
http { init_by_lua_block { local s = "}" } server { server_name l.dev; location / { content_by_lua_block { if x { } } }
  location /b { proxy_pass http://127.0.0.1:1; } } }"#;
        let all = sites(text, &upstreams(text));
        assert!(all[0].stream && all[0].groups == [[port("10.0.0.2", 25)]]);
        assert_eq!(all[1].groups, [[port("127.0.0.1", 1)]]);
        assert!(decides(text) && !decides("server { # js_content x;\n location / { proxy_pass http://a; } }"));
        for bad in [
            "server {",
            "server { location / { proxy_pass",
            "}}}",
            "server { server_name \"a",
            ";;{",
            "\\",
            "server { proxy_pass; listen; root; set $a $a; proxy_pass $a; }",
        ] {
            sites(bad, &upstreams(bad));
        }
        sites(&"a{".repeat(20_000), &Upstreams::new());
        assert!(sites("server { server_name x.dev; include snippets/app.conf; }", &Upstreams::new())[0].elsewhere);
    }
}
