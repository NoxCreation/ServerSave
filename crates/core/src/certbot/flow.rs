//! The steps of each operation. A site is only changed through `nginx::change`, which tests it and undoes
//! it, and whatever fails later puts the first version back.
use super::{
    conf,
    read::{self, Installer, Overview},
    Action, Place,
};
use crate::{
    engine::Engine,
    error::{AppError, Code, Result as Plain},
    nginx::{self, Control},
    remote::{self, KEEP},
    ssh::{q, Ssh},
    work::{no_root, plain, say, Fault, Result, Said, State, Teller, NOT_ROOT, START},
};
use std::{net::IpAddr, sync::Arc};

const NO_CURL: u32 = 83;

/// Leaves a file in the folder of the check and asks for it the way Let's Encrypt does. A name that the
/// server resolves by itself would prove nothing, so then the public DNS is asked.
const REACH: &str = r#"
has curl || exit 83
umask 022
label() {
  if has getenforce && [ "$(getenforce)" = Enforcing ]; then
    if has restorecon; then restorecon -R "$1" >/dev/null 2>&1; fi
    case "$(ls -dZ "$1" 2>/dev/null)" in *httpd_*) ;; *)
      if has semanage; then semanage fcontext -a -t httpd_sys_content_t "$1(/.*)?" >/dev/null 2>&1; fi
      chcon -R -t httpd_sys_content_t "$1" >/dev/null 2>&1;;
    esac
  fi
}
own() { if has ip; then ip -o addr show scope global | awk '{ sub("/.*", "", $4); print $4 }'; else hostname -I | tr ' ' '\n'; fi 2>/dev/null; }
say own "$(own)"
fetch() { curl "$@" -sS -L -k --max-redirs 5 -m 20 -D "$w/head" -o "$w/body" -w '%{http_code}' "http://$d/.well-known/acme-challenge/$t" 2> "$w/err"; }
same() { [ "$(head -c 200 "$w/body" 2>/dev/null)" = "$t" ]; }
one() {
  d=$1; f="$2/.well-known/acme-challenge"
  mkdir -p "$f" && printf %s "$t" > "$f/$t" && chmod 644 "$f/$t" || exit 1
  label "$2"
  dns=$(getent ahosts "$d" 2>/dev/null | awk '{ print $1 }' | sort -u); hosts=0; set --
  if awk -v d="$d" '!/^[ \t]*#/ { for (i = 2; i <= NF; i++) if (tolower($i) == d) f = 1 } END { exit !f }' "$etc/hosts" 2>/dev/null; then
    hosts=1; ip=
    if has dig; then ip=$(dig +short A "$d" 2>/dev/null | grep -E '^[0-9.]+$' | head -n 1)
    elif has host; then ip=$(host -t A "$d" 2>/dev/null | sed -n 's/.* has address //p' | head -n 1); fi
    if [ -n "$ip" ]; then hosts=0; dns=$ip; set -- --resolve "$d:80:$ip"; fi
  fi
  rm -f "$w/head" "$w/body"; c=$(fetch "$@"); e=$?
  ok=0; if [ $e = 0 ] && same; then ok=1; fi
  proxy=0; if grep -qi '^server: cloudflare' "$w/head" 2>/dev/null; then proxy=1; fi
  # Let's Encrypt prefers IPv6 when the domain has it.
  six=0; err=$(cat "$w/err")
  if [ $ok = 1 ] && getent ahostsv6 "$d" 2>/dev/null | grep -v '^::ffff:' | grep -q '^[0-9a-fA-F]*:'; then
    rm -f "$w/body"; if [ -n "$(fetch -6)" ] && [ -f "$w/body" ] && ! same; then six=1; fi
  fi
  rm -f "$f/$t"
  printf 'seen %s %s %s %s %s %s %s\n' "$e" "${c:-0}" "$ok" "$proxy" "$hosts" "$six" "$(printf '%s\n%s' "$dns" "" | b64):$(printf %s "$err" | b64)"
}
"#;

/// What a real visit gets, and whether nginx shows the new certificate here.
const VISIT: &str = r#"
serial() { openssl x509 -noout -serial 2>/dev/null; }
shown() { lim 15 openssl s_client -connect "$1:443" -servername "$d" </dev/null 2>/dev/null; }
if [ -n "$f" ] && [ "$(shown 127.0.0.1 | serial)" = "$(serial < "$f")" ]; then echo 'here -'; fi
c=$(curl -sS -o /dev/null -m 20 -w '%{http_code}' "https://$d/" 2> "$w/err"); e=$?
say code "$e"; say status "$c"; say error "$(cat "$w/err")"
say issuer "$(shown "$d" | openssl x509 -noout -issuer 2>/dev/null | sed 's/^issuer=//')"
"#;

/// What changes in the file of a site to serve some domains over HTTPS.
#[derive(Debug)]
pub(super) struct Prepared {
    pub path: String,
    pub before: String,
    /// With the folder of the check.
    pub open: String,
    pub after: String,
    pub roots: Vec<(String, String)>,
    pub ready: Option<String>,
    /// Name of the certificate in certbot.
    pub name: String,
    /// It exists already with fewer domains.
    pub grows: bool,
    pub secure: bool,
}

/// The names that still send from port 80 to the HTTPS of one of them. The old processes of nginx can answer for a moment.
const SENT: &str = r#"
command -v curl >/dev/null 2>&1 || exit 0
i=0
while :; do
  bad=
  for n in "$@"; do
    to=$(curl -sS -o /dev/null -m 5 -w '%{redirect_url}' --resolve "$n:80:127.0.0.1" "http://$n/" 2>/dev/null)
    for m in "$@"; do
      case "$to" in "https://$m"|"https://$m/"*|"https://$m:"*) bad="$bad http://$n/ -> $to";; esac
    done
  done
  i=$((i+1))
  if [ -z "$bad" ] || [ $i -ge 4 ]; then break; fi
  sleep 1
done
echo "$bad"
"#;

pub(super) fn by_hand() -> Said {
    say("The certificate is used in a way that ServerSave cannot take out. Do it by hand in nginx.", &[])
}

fn on_host(o: &Overview) -> Result<()> {
    let d = o.nginx_detail.as_str();
    let what = match o.nginx {
        "host" => return Ok(()),
        "container" => say("nginx runs in a container here ({0}), and this module only changes the one of the server itself. Its certificates are handled in that container.", &[d]),
        "stopped" => say("nginx is stopped. Start it first, because Let's Encrypt checks the domain through it.", &[]),
        "invalid" => say("nginx does not accept its current configuration. Repair it before changing certificates.", &[]),
        "missing" => say("nginx was not found on this server", &[]),
        _ => say("nginx could not be read", &[]),
    };
    let detail = if o.nginx == "container" { String::new() } else { d.to_string() };
    Err(Fault { code: Code::Invalid, what: Some(what), detail })
}

pub(super) fn prepare(
    o: &Overview,
    web: Option<&nginx::Overview>,
    place: &Place,
    domains: &[String],
    redirect: bool,
) -> Result<Prepared> {
    on_host(o)?;
    let files = web.map_or(&[][..], |w| &w.files);
    let answers = |f: &&nginx::File| {
        f.enabled && conf::blocks(&f.text).iter().any(|b| b.names.iter().any(|n| domains.contains(n)))
    };
    let mine: Vec<&nginx::File> = files.iter().filter(answers).collect();
    let f = match mine.as_slice() {
        [] => {
            return Err(
                say("No active site of nginx answers {0}. Create it first in nginx.", &[&domains.join(", ")]).into()
            )
        }
        [f] => *f,
        all => {
            let paths: Vec<_> = all.iter().map(|f| f.path.as_str()).collect();
            return Err(say("These domains are in more than one file: {0}. Ask for one certificate for each file, or join the blocks of each domain in one.", &[&paths.join(", ")]).into());
        }
    };
    let covers = |c: &&read::Certificate| domains.iter().all(|d| c.domains.contains(d));
    // One about to expire is asked for again under the same name.
    let ready = o.certificates.iter().filter(covers).find(|c| !c.trial && c.days.is_some_and(|d| d > 30));
    let known = o.certificates.iter().find(|c| c.name == domains[0]);
    let mut grows = false;
    if let (None, Some(c)) = (ready, known) {
        if c.trial {
            return Err(say("{0} has a certificate of the trial service. Delete it first.", &[&c.name]).into());
        }
        if let Some(lost) = c.domains.iter().find(|d| !domains.contains(d)) {
            return Err(say(
                "The certificate {0} also covers {1}, which would be left out. Include it too.",
                &[&c.name, lost],
            )
            .into());
        }
        grows = c.domains.len() < domains.len();
    }
    let name = ready.map_or(&domains[0], |c| &c.name).clone();
    let open = conf::challenge(&f.text, domains, &place.webroot)?;
    let after = conf::attach(&open.text, domains, &format!("{}/{name}", place.live()), redirect)?;
    Ok(Prepared {
        path: f.path.clone(),
        before: f.text.clone(),
        secure: conf::blocks(&f.text).iter().any(|b| b.tls && b.names.iter().any(|n| domains.contains(n))),
        ready: ready.map(|c| c.name.clone()),
        open: open.text,
        roots: open.roots,
        after,
        name,
        grows,
    })
}

/// How the address of the check answered.
#[derive(Debug, Default)]
struct Seen {
    exit: u32,
    status: u32,
    matched: bool,
    proxy: bool,
    dns: Vec<String>,
    /// Public addresses of this server.
    own: Vec<String>,
}

/// Why the domain does not arrive here, in words that say what to change.
fn why_not(domain: &str, s: &Seen) -> Option<Said> {
    let here = s.own.join(", ");
    let status = s.status.to_string();
    if s.matched {
        return None;
    }
    Some(match (s.exit, s.status) {
        (6, _) => say("{0} has no DNS record. Create it pointing to this server ({1}).", &[domain, &here]),
        _ if s.dns.is_empty() => say("{0} has no DNS record. Create it pointing to this server ({1}).", &[domain, &here]),
        (0, 525 | 526) if s.proxy => say("Cloudflare sends {0} to HTTPS, and this server has no valid certificate for it yet. Turn off \"Always use HTTPS\" there until the certificate is issued.", &[domain]),
        (0, 520..=524) if s.proxy => say("Cloudflare answers for {0} but cannot get into this server (error {1}). Check that its DNS record has the address {2} and that port 80 is open.", &[domain, &status, &here]),
        (0, _) if s.proxy => say("Cloudflare answers for {0}, but the file of the check did not arrive (answer {1}). Its DNS record may lead to another server, or a rule there blocks it. This server is {2}.", &[domain, &status, &here]),
        _ if !s.own.is_empty() && !s.dns.iter().any(|a| s.own.contains(a)) => {
            say("{0} points to {1}, and this server is {2}. Change its DNS record.", &[domain, &s.dns.join(", "), &here])
        }
        (7 | 28 | 52 | 56, _) => say("Port 80 does not answer for {0}. Check the firewall of this server and the one of your provider.", &[domain]),
        (0, _) => say("{0} arrives at this server, but another site answers (answer {1}). Look in nginx for another block with that name.", &[domain, &status]),
        _ => say("{0} could not be opened over HTTP", &[domain]),
    })
}

fn is_public(a: &str) -> bool {
    match a.parse() {
        Ok(IpAddr::V4(a)) => {
            !(a.is_private()
                || a.is_loopback()
                || a.is_link_local()
                || a.octets()[0] == 100 && a.octets()[1] & 0xc0 == 64)
        }
        Ok(IpAddr::V6(a)) => {
            !(a.is_loopback() || (a.segments()[0] & 0xfe00) == 0xfc00 || (a.segments()[0] & 0xffc0) == 0xfe80)
        }
        Err(_) => false,
    }
}

/// What certbot meant. Its own words go below.
pub(super) fn explained(out: &str) -> Fault {
    let has = |all: &[&str]| all.iter().any(|w| out.contains(w));
    let (code, what) = if has(&["Another instance of Certbot"]) {
        (
            Code::Busy,
            say(
                "Certbot is already working on this server, perhaps in its automatic renewal. Wait for it to end.",
                &[],
            ),
        )
    } else if has(&["rateLimited", "too many certificates", "too many failed authorizations", "Rate limit"]) {
        (Code::Remote, say("Let's Encrypt does not give more certificates for this domain for now. Do not try again until the time it says.", &[]))
    } else if has(&["CAA record"]) {
        (
            Code::Remote,
            say("The DNS of the domain has a CAA record that does not let Let's Encrypt issue certificates.", &[]),
        )
    } else if has(&["NXDOMAIN", "no valid A records", "No valid IP addresses"]) {
        (
            Code::Remote,
            say("Let's Encrypt does not find the DNS record of the domain. A new one can take some minutes.", &[]),
        )
    } else if has(&["Timeout during connect", "Connection refused", "Connection reset"]) {
        (Code::Remote, say("Let's Encrypt could not get in through port 80. Check the firewall of this server and the one of your provider.", &[]))
    } else if has(&["unauthorized", "Invalid response from"]) {
        (
            Code::Remote,
            say(
                "Let's Encrypt opened the domain and did not get the file of the check. Something else answers there.",
                &[],
            ),
        )
    } else if has(&["invalidContact", "Unable to register", "valid e-mail", "invalidEmail"]) {
        (Code::Invalid, say("Let's Encrypt did not accept the mail address", &[]))
    } else {
        (Code::Remote, say("Certbot could not finish", &[]))
    };
    let lines: Vec<&str> = out.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    let told: Vec<&str> = lines
        .iter()
        .copied()
        .filter(|l| ["Domain:", "Type:", "Detail:", "Hint:"].iter().any(|p| l.starts_with(p)))
        .collect();
    let detail = if told.is_empty() { lines[lines.len().saturating_sub(12)..].join("\n") } else { told.join("\n") };
    Fault { code, what: Some(what), detail }
}

/// Configuration of other programs that names a certificate.
pub(super) async fn others(ssh: &Ssh, place: &Place, name: &str) -> Plain<Vec<String>> {
    let script = format!(
        r#"cd {} 2>/dev/null || exit 0
grep -rIlF --exclude-dir=letsencrypt --exclude-dir=nginx --exclude-dir=pki --exclude-dir=selinux -- {} . 2>/dev/null | head -n 20 | sed 's/^\.//'; exit 0"#,
        q(&place.etc),
        q(&format!("/live/{name}/"))
    );
    let out = ssh.exec(&script).await?.ok()?.text();
    Ok(out.lines().map(|l| format!("{}{l}", place.etc)).collect())
}

/// The file of a site while an operation changes it.
struct Edited {
    path: String,
    first: String,
    now: String,
    /// The connection was lost while it was being written.
    unsure: bool,
}

pub(super) struct Flow {
    engine: Arc<Engine>,
    server: String,
    place: Place,
    tell: Teller<Action>,
}
impl std::ops::Deref for Flow {
    type Target = Teller<Action>;
    fn deref(&self) -> &Self::Target {
        &self.tell
    }
}

impl Flow {
    pub fn new(engine: Arc<Engine>, server: String, place: Place, tell: Teller<Action>) -> Self {
        Self { engine, server, place, tell }
    }

    async fn ssh(&self) -> Result<Arc<Ssh>> {
        Ok(self.engine.ssh(&self.server).await?)
    }

    fn checked(&self, code: u32, stderr: &str) -> Result<()> {
        match code {
            0 => Ok(()),
            NOT_ROOT => Err(no_root()),
            NO_CURL => {
                Err(say("curl is not installed on the server, and it is needed to check the domain", &[]).into())
            }
            _ => Err(AppError::new(Code::Remote, stderr.trim().to_string()).into()),
        }
    }

    async fn script(&self, script: &str) -> Result<String> {
        let out = self.ssh().await?.exec(&format!("{START}{script}")).await?;
        self.checked(out.code, &out.stderr)?;
        Ok(out.text())
    }

    async fn certbot(&self, arguments: &[String]) -> Result<String> {
        let line: Vec<String> = arguments.iter().map(|a| q(a)).collect();
        self.log(&format!("$ certbot {}\n", arguments.join(" ")));
        // After a renewal nginx has to load the new certificate, or it goes on showing the old one.
        let (code, out) = self
            .long(&*self.ssh().await?, &format!(
                r#"hook='nginx -s reload'; if [ -d {}/systemd/system ] && systemctl cat nginx.service >/dev/null 2>&1; then hook='systemctl reload nginx'; fi
lim 900 certbot {}"#,
                q(&self.place.run),
                line.join(" ").replace("'$hook'", "\"$hook\"")
            ))
            .await?;
        match code {
            0 => Ok(out),
            127 => Err(say("Certbot is not installed on this server", &[]).into()),
            124 | 137 => Err(say("Certbot did not end in 15 minutes and was stopped", &[]).into()),
            _ => Err(explained(&out)),
        }
    }

    async fn look(&self) -> Result<(Overview, Option<nginx::Overview>)> {
        self.step(say("Reading the certificates and the configuration of nginx", &[]), async {
            let (o, web) = read::read(&*self.ssh().await?, &self.place).await?;
            if !o.root {
                return Err(no_root());
            }
            if o.version.is_none() {
                return Err(say("Certbot is not installed on this server", &[]).into());
            }
            Ok((o, web))
        })
        .await
    }

    async fn put(&self, what: Said, e: &mut Edited, text: &str) -> Result<()> {
        if e.now == text {
            return Ok(());
        }
        self.begin(what);
        let seal = remote::seal(e.now.as_bytes());
        let change = nginx::Change::Save { path: e.path.clone(), text: text.into(), seal };
        let r = nginx::change(&*self.ssh().await?, None, &change).await;
        self.end(if r.as_ref().is_ok_and(|c| c.reloaded) { State::Done } else { State::Failed });
        e.unsure = r.as_ref().is_err_and(|x| x.is_network());
        let done = r.map_err(|x| match x.code {
            Code::Invalid => Fault {
                code: x.code,
                what: Some(say("nginx did not accept the change, so {0} is as it was", &[&e.path])),
                detail: x.detail,
            },
            _ => x.into(),
        })?;
        e.now = text.into();
        if let Some(kept) = &done.kept {
            self.log(&format!("{}: {kept}\n", e.path));
        }
        if !(done.valid && done.reloaded) {
            return Err(Fault {
                code: Code::Remote,
                what: Some(say("nginx did not load the change of {0}", &[&e.path])),
                detail: done.test,
            });
        }
        Ok(())
    }

    /// Leaves the file as it was before the operation.
    async fn back(&self, e: &mut Edited) {
        let first = e.first.clone();
        if e.unsure {
            let web = match self.ssh().await {
                Ok(ssh) => nginx::overview(&ssh, None).await.ok(),
                Err(_) => None,
            };
            if let Some(f) = web.and_then(|w| w.files.into_iter().find(|f| f.path == e.path)) {
                e.now = f.text;
            }
        }
        if let Err(f) = self.put(say("Putting {0} back as it was", &[&e.path]), e, &first).await {
            self.log(&format!("{}\n", AppError::from(f).detail));
            self.note(say(
                "{0} could not be put back. Its previous version is on the server, in /var/backups/serversave.",
                &[&e.path],
            ));
        }
    }

    async fn reach(&self, roots: &[(String, String)]) -> Result<()> {
        let token = uuid::Uuid::new_v4().simple().to_string();
        let mut script = format!("etc={}; t={token}\n{REACH}", q(&self.place.etc));
        for (domain, root) in roots {
            script += &format!("one {} {}\n", q(domain), q(&remote::checked(root)?));
        }
        let out = self.script(&script).await?;
        let mut own: Vec<String> = Vec::new();
        let mut asked = roots.iter();
        for line in out.lines() {
            let part: Vec<&str> = line.split(' ').collect();
            match part.as_slice() {
                ["own", v] => {
                    own = plain(v).split_whitespace().filter(|a| is_public(a)).map(String::from).collect();
                    let host = self.engine.config().server(&self.server)?.host.clone();
                    if is_public(&host) && !own.contains(&host) {
                        own.insert(0, host);
                    }
                }
                ["seen", exit, status, matched, proxy, hosts, six, rest] => {
                    let Some((domain, _)) = asked.next() else { break };
                    let (dns, error) = rest.split_once(':').unwrap_or((rest, ""));
                    let seen = Seen {
                        exit: exit.parse().unwrap_or(1),
                        status: status.parse().unwrap_or(0),
                        matched: *matched == "1",
                        proxy: *proxy == "1",
                        dns: plain(dns).split_whitespace().map(String::from).collect(),
                        own: own.clone(),
                    };
                    if let Some(what) = why_not(domain, &seen) {
                        return Err(Fault {
                            code: Code::Invalid,
                            what: Some(what),
                            detail: plain(error).trim().into(),
                        });
                    }
                    if *six == "1" {
                        return Err(say("{0} also has an IPv6 address (AAAA) that leads somewhere else, and Let's Encrypt tries it first. Correct that record or delete it.", &[domain]).into());
                    }
                    if *hosts == "1" {
                        self.log(&format!("{domain}: /etc/hosts\n"));
                    }
                }
                _ => {}
            }
        }
        if asked.next().is_some() {
            return Err(say("The domain could not be checked", &[]).into());
        }
        Ok(())
    }

    /// Opens the domain over HTTPS like a visitor. A problem here is told, because the site itself is well.
    async fn visit(&self, domain: &str, name: &str) -> Result<()> {
        self.begin(say("Opening https://{0} as a visitor would", &[domain]));
        let file = format!("{}/{name}/fullchain.pem", self.place.live());
        let out = self.script(&format!("d={}; f={}\n{VISIT}", q(domain), q(&file))).await;
        let Ok(out) = out else {
            self.end(State::Notice);
            return Ok(());
        };
        let value = |k: &str| {
            let v = out.lines().find_map(|l| l.strip_prefix(k)?.strip_prefix(' '));
            v.map(plain).unwrap_or_default()
        };
        let (here, code, status) = (out.lines().any(|l| l == "here -"), value("code"), value("status"));
        let issuer = read::issuer(&value("issuer"));
        let ours = issuer.contains("Let's Encrypt");
        self.end(if here && code == "0" { State::Done } else { State::Notice });
        if !here {
            self.note(say(
                "nginx still shows another certificate for {0} on port 443. Look for another block with that name.",
                &[domain],
            ));
        }
        self.note(match code.as_str() {
            "0" if ours => say("{0} answers {1} over HTTPS, with a certificate of {2}", &[domain, &status, &issuer]),
            "0" => say("{0} answers {1} over HTTPS, and visitors see the certificate of {2}: they arrive through a proxy such as Cloudflare. It uses the new one when its SSL mode is Full (strict).", &[domain, &status, &issuer]),
            "7" | "28" => say("Nobody answers on port 443 of {0} from outside. Open it in the firewall of this server and in the one of your provider.", &[domain]),
            _ => say("https://{0} does not open well yet: {1}", &[domain, value("error").trim()]),
        });
        Ok(())
    }

    pub async fn run(&self, action: Action) -> Result<Said> {
        match action {
            Action::Install => self.install().await,
            Action::Issue { domains, email, redirect, trial } => self.issue(&domains, &email, redirect, trial).await,
            Action::Renew { name, force } => self.renew(&name, force).await,
            Action::Trial { name } => self.rehearse(name.as_deref()).await,
            Action::Detach { name, path } => {
                let (o, web) = self.look().await?;
                let (_, edited) = self.detach(&o, web, &name, path.as_deref()).await?;
                let paths: Vec<_> = edited.iter().map(|e| e.path.as_str()).collect();
                Ok(say("Port 443 was taken out of {0}. The certificate is still on the server.", &[&paths.join(", ")]))
            }
            Action::Remove { name, detach } => self.remove(&name, detach).await,
        }
    }

    async fn issue(&self, domains: &[String], email: &str, redirect: bool, trial: bool) -> Result<Said> {
        let (o, web) = self.look().await?;
        let p = prepare(&o, web.as_ref(), &self.place, domains, redirect)?;
        if p.before != p.after {
            self.backup(&self.engine, &self.server).await;
        }
        let mut e = Edited { path: p.path.clone(), first: p.before.clone(), now: p.before.clone(), unsure: false };
        let r = self.obtain(&p, &mut e, domains, email, redirect, trial).await;
        if r.is_err() && (e.unsure || e.now != e.first) {
            self.back(&mut e).await;
        }
        let name = r?;
        for d in domains.iter().take(3) {
            self.visit(d, &name).await?;
        }
        Ok(say("{0} is served over HTTPS with the certificate {1}", &[&domains.join(", "), &name]))
    }

    #[allow(clippy::too_many_arguments)]
    async fn obtain(
        &self,
        p: &Prepared,
        e: &mut Edited,
        domains: &[String],
        email: &str,
        redirect: bool,
        trial: bool,
    ) -> Result<String> {
        let folder = say("Letting Let's Encrypt check the domain in {0}", &[&p.path]);
        self.put(folder, e, &p.open).await?;
        let mut name = p.name.clone();
        if p.ready.is_some() {
            self.note(say("The certificate {0} already covers these domains, so no other one is asked for", &[&name]));
        } else {
            let all = domains.join(", ");
            self.step(say("Checking that {0} arrives at this server", &[&all]), self.reach(&p.roots)).await?;
            let mut line: Vec<String> = ["certonly", "--webroot", "--non-interactive", "--agree-tos", "--cert-name"]
                .iter()
                .map(|a| a.to_string())
                .chain([name.clone()])
                .collect();
            match email {
                "" => line.push("--register-unsafely-without-email".into()),
                m => line.extend(["--email".into(), m.into()]),
            }
            if p.grows {
                line.push("--expand".into());
            }
            for (domain, root) in &p.roots {
                line.extend(["-w".into(), root.clone(), "-d".into(), domain.clone()]);
            }
            if trial {
                let what = say("Rehearsing with the trial service of Let's Encrypt", &[]);
                self.step(what, self.certbot(&[&line[..], &["--dry-run".to_string()]].concat())).await?;
            }
            line.extend(["--keep-until-expiring".into(), "--deploy-hook".into(), "$hook".into()]);
            let what = say("Asking Let's Encrypt for the certificate of {0}", &[&all]);
            let out = self.step(what, self.certbot(&line)).await?;
            // Certbot adds a number when the folder of that name was taken.
            let saved = out.split("/live/").nth(1).and_then(|x| x.split_once("/fullchain.pem")).map(|x| x.0);
            if let Some(n) = saved.filter(|n| super::named(n).is_ok()) {
                name = n.to_string();
            }
        }
        let live = format!("{}/{name}", self.place.live());
        let after = conf::attach(&e.now, domains, &live, redirect)?;
        self.put(say("Serving {0} on port 443", &[&domains.join(", ")]), e, &after).await?;
        Ok(name)
    }

    fn find<'a>(&self, o: &'a Overview, name: &str) -> Result<&'a read::Certificate> {
        let found = o.certificates.iter().find(|c| c.name == name);
        found.ok_or_else(|| Fault {
            code: Code::NotFound,
            what: Some(say("There is no certificate called {0} on this server", &[name])),
            detail: String::new(),
        })
    }

    async fn renew(&self, name: &str, force: bool) -> Result<Said> {
        let (o, _) = self.look().await?;
        let before = self.find(&o, name)?.until;
        let mut line: Vec<String> =
            ["renew", "--non-interactive", "--no-random-sleep-on-renew", "--cert-name", name].map(String::from).into();
        if force {
            line.push("--force-renewal".into());
        }
        self.step(say("Asking Let's Encrypt to renew {0}", &[name]), self.certbot(&line)).await?;
        let (o, _) = self.look().await?;
        let c = self.find(&o, name)?;
        let until = c.until.map(|u| u.format("%Y-%m-%d").to_string()).unwrap_or_default();
        if c.until == before {
            return Ok(say(
                "{0} is not due for renewal yet, so nothing changed. It is valid until {1}.",
                &[name, &until],
            ));
        }
        if o.nginx == "host" && !c.files.is_empty() {
            let load = async { Ok(nginx::control(&*self.ssh().await?, None, Control::Reload).await?) };
            self.step(say("Loading the new certificate in nginx", &[]), load).await?;
            if let Some(d) = c.domains.iter().find(|d| super::is_domain(d)) {
                self.visit(d, name).await?;
            }
        }
        Ok(say("{0} was renewed. It is valid until {1}.", &[name, &until]))
    }

    async fn rehearse(&self, name: Option<&str>) -> Result<Said> {
        let (o, _) = self.look().await?;
        let mut line: Vec<String> =
            ["renew", "--dry-run", "--non-interactive", "--no-random-sleep-on-renew"].map(String::from).into();
        if let Some(n) = name {
            self.find(&o, n)?;
            line.extend(["--cert-name".into(), n.into()]);
        } else if o.certificates.is_empty() {
            return Err(say("There are no certificates to rehearse", &[]).into());
        }
        let what = say("Rehearsing the renewal, without changing anything", &[]);
        self.step(what, self.certbot(&line)).await?;
        Ok(say("The renewal will work: the rehearsal ended well", &[]))
    }

    /// The previous version goes where the user keeps the ones that were retired.
    async fn retire(&self, path: &str) -> Result<String> {
        let script = format!(
            r#"{KEEP}p={}; r={}; umask 077
t="$r/$(basename "$p").$(date +%Y%m%d-%H%M%S)"; i=1
if mkdir -p "$r" 2>/dev/null; then while [ -e "$t" ]; do i=$((i+1)); t="${{t%-n*}}-n$i"; done; fi
if cp -p "$p" "$t" 2>/dev/null; then say kept "$t"; else keep "$p" && say kept "$kept"; fi"#,
            q(path),
            q(&self.place.removed)
        );
        let out = self.script(&script).await?;
        Ok(out.trim().strip_prefix("kept ").map(plain).unwrap_or_default())
    }

    async fn detach(
        &self,
        o: &Overview,
        web: Option<nginx::Overview>,
        name: &str,
        only: Option<&str>,
    ) -> Result<(String, Vec<Edited>)> {
        self.find(o, name)?;
        on_host(o)?;
        let folder = format!("{}/{name}/", self.place.live());
        let files = web.map(|w| w.files).unwrap_or_default();
        let uses = |f: &&nginx::File| f.enabled && conf::mentions(&f.text, &folder) && only.is_none_or(|p| p == f.path);
        let mut plans = Vec::new();
        let known = |p: &&String| !files.iter().any(|f| f.enabled && f.path == **p);
        if let Some(piece) = self.find(o, name)?.files.iter().find(known).filter(|_| only.is_none()) {
            return Err(Fault { detail: piece.clone(), ..by_hand().into() });
        }
        // Every file has to be possible before the first one changes.
        for f in files.iter().filter(uses) {
            let e = Edited { path: f.path.clone(), first: f.text.clone(), now: f.text.clone(), unsure: false };
            plans.push((e, conf::detach(&f.text, &folder).map_err(|s| Fault { detail: f.path.clone(), ..s.into() })?));
        }
        if plans.is_empty() {
            return Err(say("No active site of nginx uses the certificate {0}", &[name]).into());
        }
        // nginx answers with only one of the blocks of a name, and that one could send to the HTTPS that goes.
        for (e, _) in &plans {
            let mut names = conf::blocks(&e.first);
            names.retain(|b| b.tls && b.certificate.starts_with(&folder));
            let same = |b: &conf::Block| b.plain && names.iter().any(|x| x.names.iter().any(|n| b.names.contains(n)));
            let mut others = files.iter().filter(|f| f.enabled && f.path != e.path);
            if let Some(f) = others.find(|f| conf::blocks(&f.text).iter().any(same)) {
                return Err(Fault { detail: f.path.clone(), ..by_hand().into() });
            }
        }
        // The names that are left without HTTPS, and whoever would still send visitors there.
        let after = files.iter().filter(|f| f.enabled).map(|f| {
            let changed = plans.iter().find(|(e, _)| e.path == f.path);
            (f.path.clone(), changed.map_or(&f.text, |(_, text)| text).clone())
        });
        let after: Vec<(String, String)> = after.collect();
        let secure = |text: &str| -> Vec<String> {
            conf::blocks(text).into_iter().filter(|b| b.tls).flat_map(|b| b.names).collect()
        };
        let still: Vec<String> = after.iter().flat_map(|(_, text)| secure(text)).collect();
        let mut lost: Vec<String> = plans.iter().flat_map(|(e, _)| secure(&e.first)).collect();
        lost.extend(self.find(o, name)?.domains.iter().cloned());
        lost.retain(|n| !still.contains(n));
        lost.sort();
        lost.dedup();
        if let Some((path, _)) = after.iter().find(|(_, text)| conf::sends_to(text, &lost)) {
            return Err(Fault { detail: path.clone(), ..by_hand().into() });
        }
        self.backup(&self.engine, &self.server).await;
        let mut done: Vec<Edited> = Vec::new();
        for (mut e, text) in plans {
            let r = async {
                let keep = self.retire(&e.path);
                let kept = self.step(say("Keeping the current version of {0}", &[&e.path]), keep).await?;
                self.note(say("It is in {0}", &[&kept]));
                self.put(say("Taking port 443 out of {0}", &[&e.path]), &mut e, &text).await
            }
            .await;
            done.push(e);
            if let Err(f) = r {
                for e in done.iter_mut().filter(|e| e.unsure || e.now != e.first) {
                    self.back(e).await;
                }
                return Err(f);
            }
        }
        // Whatever the files say, a site that still sends to HTTPS would be left without a page.
        let asked: Vec<String> = lost.iter().filter(|d| super::is_domain(d)).take(20).map(|d| q(d)).collect();
        let sent = match asked.is_empty() {
            true => String::new(),
            false => self.script(&format!("set -- {}\n{SENT}", asked.join(" "))).await.unwrap_or_default(),
        };
        if !sent.trim().is_empty() {
            for e in done.iter_mut() {
                self.back(e).await;
            }
            return Err(Fault { detail: sent.trim().to_string(), ..by_hand().into() });
        }
        // What is left has to answer on port 80.
        let names = done.iter().flat_map(|e| conf::blocks(&e.now)).filter(|b| b.plain).flat_map(|b| b.names);
        let covered = &self.find(o, name)?.domains;
        let probes: Vec<_> = names
            .filter(|n| covered.contains(n) && super::is_domain(n))
            .take(3)
            .map(|name| nginx::Probe { name, port: 80, tls: false })
            .collect();
        if let Ok(answers) = nginx::probe(&*self.ssh().await?, None, &probes).await {
            for (p, a) in probes.iter().zip(answers) {
                self.note(match a.status {
                    0 => say("{0} does not answer on port 80: {1}", &[&p.name, &a.error]),
                    s => say("{0} answers {1} on port 80", &[&p.name, &s.to_string()]),
                });
            }
        }
        Ok((folder, done))
    }

    async fn remove(&self, name: &str, detach: bool) -> Result<Said> {
        let (o, web) = self.look().await?;
        let c = self.find(&o, name)?.clone();
        // Without its configuration nobody knows whether nginx uses it.
        if ["failed", "invalid", "container"].contains(&o.nginx) {
            on_host(&o)?;
        }
        // Ways to name it that do not say which certificate it is, or that go around the folder of certbot.
        let live = self.place.live();
        let hidden = [format!("{live}/$"), format!("{}/archive/{name}/", live.trim_end_matches("/live"))];
        let files = web.iter().flat_map(|w| &w.files).filter(|f| f.enabled);
        if let Some(f) = files.into_iter().find(|f| hidden.iter().any(|h| conf::mentions(&f.text, h))) {
            return Err(Fault { detail: f.path.clone(), ..by_hand().into() });
        }
        let mut edited = Vec::new();
        if !c.files.is_empty() {
            if !detach {
                return Err(say(
                    "nginx still uses this certificate in {0}. Take port 443 out of that site first.",
                    &[&c.files.join(", ")],
                )
                .into());
            }
            edited = self.detach(&o, web, name, None).await?.1;
        }
        let line = |all: &[&str]| all.iter().map(|a| a.to_string()).collect::<Vec<_>>();
        let revoke = line(&["revoke", "--non-interactive", "--cert-name", name, "--delete-after-revoke"]);
        let delete = line(&["delete", "--non-interactive", "--cert-name", name]);
        let what = say("Revoking and deleting {0} with certbot", &[name]);
        // One that expired, or that was revoked before, can only be deleted.
        let r = if c.days.is_some_and(|d| d < 0) {
            self.step(
                say("Deleting {0} with certbot. It had expired, so there is nothing to revoke.", &[name]),
                self.certbot(&delete),
            )
            .await
        } else {
            match self.step(what, self.certbot(&revoke)).await {
                Err(f)
                    if ["alreadyRevoked", "already revoked", "certificate expired"]
                        .iter()
                        .any(|w| f.detail.contains(w)) =>
                {
                    self.step(say("It was already revoked. Deleting {0} with certbot.", &[name]), self.certbot(&delete))
                        .await
                }
                r => r,
            }
        };
        let r = match r {
            Ok(_) => {
                let (o, _) = self.look().await?;
                if o.certificates.iter().any(|c| c.name == name) {
                    Err(say("Certbot ended without an error, but {0} is still on the server", &[name]).into())
                } else {
                    Ok(())
                }
            }
            Err(f) => Err(f),
        };
        if let Err(f) = r {
            for e in &mut edited {
                self.back(e).await;
            }
            return Err(f);
        }
        Ok(say("The certificate {0} was revoked and deleted", &[name]))
    }

    async fn install(&self) -> Result<Said> {
        let o = self
            .step(say("Looking at the system", &[]), async {
                let o = read::overview(&*self.ssh().await?, &self.place).await?;
                if !o.root {
                    return Err(no_root());
                }
                Ok(o)
            })
            .await?;
        if o.version.is_some() {
            return Err(say("Certbot is already installed on this server", &[]).into());
        }
        let Some(how) = o.installer else {
            return Err(say(
                "ServerSave does not know how to install certbot on {0}. Its own page explains it: certbot.eff.org",
                &[&o.system],
            )
            .into());
        };
        let (steps, timer) = recipe(how);
        self.log(&format!("{steps}\n"));
        self.step(say("Installing certbot. It can take some minutes.", &[]), async {
            let r = self.long(&*self.ssh().await?, &format!("set -e\n{steps}")).await?;
            if r.0 != 0 {
                return Err(Fault {
                    code: Code::Remote,
                    what: Some(say("The system could not install certbot", &[])),
                    detail: tail(&r.1),
                });
            }
            Ok(r)
        })
        .await?;
        let on = async {
            let (code, out) = self.long(&*self.ssh().await?, &format!("systemctl enable --now {timer}")).await?;
            if code == 0 {
                Ok(())
            } else {
                Err(Fault {
                    code: Code::Remote,
                    what: Some(say("Certbot was installed, but its automatic renewal could not be turned on", &[])),
                    detail: tail(&out),
                })
            }
        };
        self.step(say("Turning on the automatic renewal ({0})", &[timer]), on).await?;
        let o = read::overview(&*self.ssh().await?, &self.place).await?;
        match o.version {
            Some(v) => Ok(say("Certbot {0} is installed, and it renews by itself", &[&v])),
            None => Err(say("The installation ended without an error, but certbot does not run", &[]).into()),
        }
    }
}

/// The lines that install certbot, and the timer that comes with it.
fn recipe(how: Installer) -> (String, &'static str) {
    match how {
        Installer::Dnf => ("dnf install -y epel-release\ndnf install -y certbot".into(), "certbot-renew.timer"),
        Installer::Rhel => (
            "dnf install -y https://dl.fedoraproject.org/pub/epel/epel-release-latest-9.noarch.rpm\ndnf install -y certbot".into(),
            "certbot-renew.timer",
        ),
        Installer::Apt => (
            "export DEBIAN_FRONTEND=noninteractive\napt-get -o DPkg::Lock::Timeout=120 update\napt-get -o DPkg::Lock::Timeout=120 install -y certbot".into(),
            "certbot.timer",
        ),
    }
}

fn tail(out: &str) -> String {
    let lines: Vec<&str> = out.lines().map(str::trim_end).filter(|l| !l.is_empty()).collect();
    lines[lines.len().saturating_sub(15)..].join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seen(exit: u32, status: u32, proxy: bool, dns: &str) -> Seen {
        let list = |s: &str| s.split_whitespace().map(String::from).collect();
        Seen { exit, status, matched: false, proxy, dns: list(dns), own: list("203.0.113.9") }
    }

    #[test]
    fn a_domain_that_does_not_arrive_says_what_to_change() {
        for (s, expected) in [
            (seen(6, 0, false, ""), "has no DNS record"),
            (seen(0, 200, false, "198.51.100.1"), "points to 198.51.100.1, and this server is 203.0.113.9"),
            (seen(28, 0, false, "203.0.113.9"), "Port 80 does not answer"),
            (seen(7, 0, false, "203.0.113.9"), "Port 80 does not answer"),
            (seen(0, 404, false, "203.0.113.9"), "another site answers (answer 404)"),
            (seen(0, 522, true, "104.16.0.1"), "cannot get into this server (error 522)"),
            (seen(0, 526, true, "104.16.0.1"), "Always use HTTPS"),
            (seen(0, 403, true, "104.16.0.1"), "did not arrive (answer 403)"),
        ] {
            let said = why_not("a.dev", &s).unwrap().to_string();
            assert!(said.contains(expected), "{said}");
        }
        // Behind the proxy of Cloudflare the address is another one, and that is right.
        assert!(why_not("a.dev", &Seen { matched: true, ..seen(0, 200, true, "104.16.0.1") }).is_none());
        for (a, public) in [
            ("10.0.0.1", false),
            ("100.64.1.1", false),
            ("fe80::1", false),
            ("vps.dev", false),
            ("8.8.8.8", true),
            ("2a01::1", true),
        ] {
            assert_eq!(is_public(a), public, "{a}");
        }
    }

    #[test]
    fn the_words_of_certbot_are_explained() {
        for (out, code, expected) in [
            ("Another instance of Certbot is already running.", Code::Busy, "already working"),
            ("urn:ietf:params:acme:error:rateLimited :: too many certificates (5) already issued", Code::Remote, "Do not try again"),
            ("  Type:   connection\n  Detail: 203.0.113.9: Fetching http://a.dev: Timeout during connect (likely firewall problem)", Code::Remote, "port 80"),
            ("  Type:   dns\n  Detail: DNS problem: NXDOMAIN looking up A", Code::Remote, "does not find the DNS"),
            ("boom", Code::Remote, "could not finish"),
        ] {
            let f = explained(out);
            assert_eq!(f.code, code);
            assert!(f.what.unwrap().to_string().contains(expected), "{out}");
            assert!(!f.detail.is_empty());
        }
    }

    #[test]
    fn each_system_installs_from_its_own_repositories() {
        let (alma, timer) = recipe(Installer::Dnf);
        assert!(alma.starts_with("dnf install -y epel-release\n") && timer == "certbot-renew.timer");
        assert!(!alma.contains("http"));
        assert_eq!(recipe(Installer::Apt).1, "certbot.timer");
    }
}
