//! fail2ban. ServerSave writes one file of its own with the jail of SSH, and bans with the firewall in use,
//! so that the bans are among its rules.
use super::{fields, invalid, script, sshd::PUT, Place, ME};
use crate::{
    certbot::Installer,
    error::{AppError, Code, Result},
    firewall::six,
    remote::{seal, KEEP},
    ssh::{q, Ssh},
};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::{net::IpAddr, sync::LazyLock};

/// The last one that fail2ban reads.
const FILE: &str = "fail2ban/jail.d/zz-serversave.local";
/// These never have to be banned, whatever the user writes.
const HERE: [&str; 2] = ["127.0.0.1/8", "::1"];

const READ: &str = r#"
say system "$(cat "$etc/os-release" 2>/dev/null)"; say me "$(me)"
if [ "$(firewall-cmd --state 2>/dev/null)" = running ]; then say wall firewalld
elif ufw status 2>/dev/null | grep -q '^Status: active'; then say wall ufw
elif has nft; then say wall nftables; else say wall iptables; fi
has fail2ban-client || exit 0
say version "$(lim 10 fail2ban-client --version 2>/dev/null | head -n 1)"
f="$etc/fail2ban/jail.d/zz-serversave.local"; if [ -f "$f" ]; then echo "own $(head -c 20000 "$f" | b64)"; fi
for a in firewallcmd-rich-rules ufw nftables-multiport iptables-multiport; do if [ -f "$etc/fail2ban/action.d/$a.conf" ]; then say can "$a"; fi; done
if [ ! -s "$logs/secure" ] && [ ! -s "$logs/auth.log" ]; then say journal 1; fi
s=$(lim 15 fail2ban-client status 2>/dev/null) || exit 0
say running 1
for j in $(printf '%s\n' "$s" | sed -n 's/.*Jail list:[[:space:]]*//p' | tr -d ',' | cut -c1-2000); do
  case "$j" in -*|*[!A-Za-z0-9._-]*) continue ;; esac
  n=$((${n:-0}+1)); if [ $n -gt 20 ]; then break; fi
  printf 'jail %s %s\n' "$(printf %s "$j" | b64)" "$(lim 15 fail2ban-client status "$j" 2>/dev/null | head -c 200000 | b64)"
  if [ "$j" = sshd ]; then
    for k in maxretry findtime bantime ignoreip actions; do printf 'sshd %s %s\n' "$(printf %s $k | b64)" "$(lim 15 fail2ban-client get sshd $k 2>/dev/null | b64)"; done
  fi
done
exit 0"#;

/// What the user decides about the jail of SSH. Times are in seconds.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Jail {
    pub on: bool,
    pub maxretry: u32,
    pub findtime: i64,
    /// Negative means for ever.
    pub bantime: i64,
    /// Addresses, networks and names that are never banned.
    pub ignore: Vec<String>,
}
impl Default for Jail {
    fn default() -> Self {
        Self { on: true, maxretry: 5, findtime: 600, bantime: 3600, ignore: HERE.map(String::from).to_vec() }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct JailState {
    pub name: String,
    pub failed: u64,
    pub now: u64,
    pub total: u64,
    pub banned: Vec<String>,
}

#[derive(Debug, Default, Serialize)]
pub struct Bans {
    pub system: String,
    pub installer: Option<Installer>,
    pub version: Option<String>,
    pub running: bool,
    pub jails: Vec<JailState>,
    /// The jail of SSH as it is now, or as our file leaves it when fail2ban is stopped.
    pub jail: Jail,
    /// ServerSave already wrote its file.
    pub own: bool,
    /// How the jail of SSH bans now.
    pub action: String,
    /// It bans outside the firewall in use, so its bans do not show there.
    pub apart: bool,
    pub wall: String,
    pub me: String,
    #[serde(skip)]
    pub text: Option<String>,
    /// What our file says, whether fail2ban runs now or not.
    #[serde(skip)]
    pub wanted: bool,
    #[serde(skip)]
    can: Vec<String>,
    #[serde(skip)]
    journal: bool,
}

impl Jail {
    pub(super) fn check(&self) -> Result<()> {
        static NAME: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$")
                .expect("valid pattern")
        });
        if !(1..=1000).contains(&self.maxretry) {
            return Err(invalid("The number of attempts must be between 1 and 1000"));
        }
        let year = 366 * 86_400;
        if !(1..=year).contains(&self.findtime) || self.bantime != -1 && !(1..=year * 10).contains(&self.bantime) {
            return Err(invalid("The times must be at least one second"));
        }
        if self.ignore.len() > 200 {
            return Err(invalid("Too many addresses"));
        }
        for a in &self.ignore {
            let number = a.chars().all(|c| c.is_ascii_digit() || "./".contains(c)) || a.contains(':');
            if number || a.len() > 253 || !NAME.is_match(a) {
                six(a)?;
            }
        }
        Ok(())
    }
}

/// The action of each firewall, for some ports and for all of them.
fn actions(wall: &str) -> (&'static str, &'static str) {
    match wall {
        "firewalld" => ("firewallcmd-rich-rules", "firewallcmd-rich-rules"),
        "ufw" => ("ufw", "ufw"),
        "nftables" => ("nftables-multiport", "nftables-allports"),
        _ => ("iptables-multiport", "iptables-allports"),
    }
}

/// Our whole file.
fn render(b: &Bans, jail: &Jail, ports: &[u16]) -> Result<String> {
    let (some, every) = actions(&b.wall);
    if !b.can.iter().any(|c| c == some) {
        return Err(AppError::new(
            Code::NotFound,
            format!("fail2ban cannot use {} on this server: its action {some} is missing. In AlmaLinux and similar it is in the package fail2ban-firewalld", b.wall),
        ));
    }
    let mut ignore: Vec<&str> = HERE.to_vec();
    ignore.extend(jail.ignore.iter().map(String::as_str).filter(|a| !HERE.contains(a) && *a != "127.0.0.0/8"));
    let ports: Vec<String> = ports.iter().map(u16::to_string).collect();
    let journal = if b.journal { "backend = systemd\n" } else { "" };
    Ok(format!(
        "# Made by ServerSave. It writes this file again each time its screen changes something.\n[sshd]\nenabled = {}\nport = {}\n{journal}banaction = {some}\nbanaction_allports = {every}\nmaxretry = {}\nfindtime = {}\nbantime = {}\nignoreip = {}\n",
        jail.on, ports.join(","), jail.maxretry, jail.findtime, jail.bantime, ignore.join(" ")
    ))
}

/// `|- Currently banned: 1`
fn state(name: String, text: &str) -> JailState {
    let get = |k: &str| text.lines().find_map(|l| l.split_once(k)).map(|(_, v)| v.trim()).unwrap_or("");
    JailState {
        name,
        failed: get("Total failed:").parse().unwrap_or(0),
        now: get("Currently banned:").parse().unwrap_or(0),
        total: get("Total banned:").parse().unwrap_or(0),
        banned: get("Banned IP list:")
            .split_whitespace()
            .filter(|a| a.parse::<IpAddr>().is_ok())
            .map(String::from)
            .collect(),
    }
}

fn installer(os: &str) -> (String, Option<Installer>) {
    let field = |k: &str| {
        let line = os.lines().find_map(|l| l.strip_prefix(k)?.strip_prefix('='));
        line.unwrap_or("").trim().trim_matches(['"', '\''])
    };
    let major = field("VERSION_ID").split('.').next().unwrap_or("");
    let how = match (field("ID"), major) {
        ("almalinux" | "rocky" | "centos", "8" | "9" | "10") => Some(Installer::Dnf),
        // The address of EPEL names the version.
        ("rhel", "9") => Some(Installer::Rhel),
        ("debian" | "ubuntu", _) => Some(Installer::Apt),
        _ => None,
    };
    (field("PRETTY_NAME").into(), how)
}

fn parse(out: &str) -> Bans {
    let mut b = Bans::default();
    let mut live = false;
    for (key, v) in fields(out) {
        let one = v.first().cloned().unwrap_or_default();
        match (key, &v[..]) {
            ("system", _) => (b.system, b.installer) = installer(&one),
            ("me", _) => b.me = one.trim().into(),
            ("wall", _) => b.wall = one,
            ("version", _) => b.version = Some(one.trim().trim_start_matches("Fail2Ban v").into()),
            ("own", _) => (b.own, b.text) = (true, Some(one)),
            ("can", _) => b.can.push(one),
            ("journal", _) => b.journal = true,
            ("running", _) => b.running = true,
            ("jail", [name, text]) => {
                live |= name == "sshd";
                b.jails.push(state(name.clone(), text));
            }
            ("sshd", [k, text]) => {
                let number = text.trim().parse::<i64>().ok();
                match (k.as_str(), number) {
                    ("maxretry", Some(n)) => b.jail.maxretry = n.max(1) as u32,
                    ("findtime", Some(n)) => b.jail.findtime = n,
                    ("bantime", Some(n)) => b.jail.bantime = n,
                    ("ignoreip", _) => {
                        let all = text.lines().filter_map(|l| l.trim().strip_prefix(['|', '`'])?.strip_prefix("- "));
                        b.jail.ignore = all.map(|a| a.trim().to_string()).collect();
                    }
                    ("actions", _) => b.action = text.lines().last().unwrap_or("").trim().into(),
                    _ => {}
                }
            }
            _ => {}
        }
    }
    b.jail.on = live;
    b.apart = live && !b.action.split(", ").any(|a| a == actions(&b.wall).0 || a == actions(&b.wall).1);
    if let (false, Some(t)) = (live, &b.text) {
        // With the jail off, what counts is what was chosen last.
        let get = |k: &str| t.lines().find_map(|l| l.strip_prefix(k)?.strip_prefix(" = ")).map(str::trim);
        let number = |k: &str| get(k).and_then(|v| v.parse::<i64>().ok());
        b.jail.maxretry = number("maxretry").map_or(b.jail.maxretry, |n| n.max(1) as u32);
        b.jail.findtime = number("findtime").unwrap_or(b.jail.findtime);
        b.jail.bantime = number("bantime").unwrap_or(b.jail.bantime);
        if let Some(all) = get("ignoreip") {
            b.jail.ignore = all.split_whitespace().map(String::from).collect();
        }
    }
    b.wanted = b.text.as_ref().is_some_and(|t| t.lines().any(|l| l.trim() == "enabled = true"));
    if !b.running {
        b.jail.on = b.wanted;
    }
    b
}

pub(super) async fn read(ssh: &Ssh, place: &Place) -> Result<Bans> {
    Ok(parse(&script(ssh, place, &format!("{ME}{READ}")).await?.ok()?.text()))
}

/// Writes our file, tests it and loads it. If fail2ban does not take it, the previous one comes back. Without
/// `start`, one that is stopped stays so. Says whether it was loaded.
pub(super) async fn save(
    ssh: &Ssh,
    place: &Place,
    now: &Bans,
    jail: &Jail,
    ports: &[u16],
    start: bool,
) -> Result<bool> {
    let text = render(now, jail, ports)?;
    let there = |yes: bool| if yes { "" } else { "! " };
    let body = format!(
        r#"{KEEP}{PUT}f="$etc/{FILE}"
{same}
if [ -e "$f" ]; then keep "$f" || exit 1; cp -a "$f" "$w/old"; fi
back() {{ if [ -e "$w/old" ]; then cp -a "$w/old" "$f"; else rm -f "$f"; fi; }}
put "$f" {text} 644 || exit 1
if ! lim 60 fail2ban-client -t > "$w/out" 2>&1; then back; tail -n 8 "$w/out" >&2; exit 81; fi
load() {{ if lim 10 fail2ban-client ping >/dev/null 2>&1; then lim 60 fail2ban-client reload; else {enable}lim 60 systemctl restart fail2ban; fi; }}
{stopped}load > "$w/out" 2>&1 < /dev/null; i=0
until lim 10 fail2ban-client ping >/dev/null 2>&1 && {not}lim 10 fail2ban-client status sshd >/dev/null 2>&1; do
  i=$((i+1)); if [ $i -ge 15 ]; then back; load >/dev/null 2>&1 < /dev/null; tail -n 8 "$w/out" >&2; echo "fail2ban did not take the change" >&2; exit 81; fi
  sleep 1
done
exit 0"#,
        text = q(&text),
        same = match &now.text {
            Some(t) => format!("[ \"$(seal \"$f\")\" = {} ] || exit 75", seal(t.as_bytes())),
            None => "[ ! -e \"$f\" ] || exit 75".into(),
        },
        not = there(jail.on),
        enable = if start { "systemctl enable fail2ban; " } else { "" },
        stopped = if start {
            ""
        } else {
            "if ! lim 10 fail2ban-client ping >/dev/null 2>&1 && ! systemctl is-active --quiet fail2ban; then exit 84; fi\n"
        },
    );
    let out = script(ssh, place, &body).await?;
    match out.code {
        75 => Err(AppError::new(Code::Busy, "The configuration of fail2ban changed on the server after you opened it")),
        81 => Err(invalid(out.stderr.trim())),
        84 => Ok(false),
        _ => out.ok().map(|_| true),
    }
}

/// Whether an address is the one of this connection. While that one is not known, nobody should be banned.
fn is_me(address: IpAddr, me: &str) -> Result<bool> {
    let plain = |a: IpAddr| match a {
        IpAddr::V6(v) => v.to_ipv4_mapped().map_or(a, IpAddr::V4),
        a => a,
    };
    let me = me.trim().split('%').next().unwrap_or("").parse::<IpAddr>();
    let me = me.map_err(|_| {
        invalid("ServerSave could not see which address it comes from, so it bans none: it could be yours")
    })?;
    Ok(plain(me) == plain(address))
}

pub(super) async fn ban(ssh: &Ssh, place: &Place, jail: &str, address: &str, on: bool) -> Result<()> {
    if jail.is_empty() || jail.starts_with('-') || !jail.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
    {
        return Err(invalid(format!("Invalid name: {jail}")));
    }
    let ip: IpAddr = address.trim().parse().map_err(|_| invalid(format!("Invalid address: {address}")))?;
    if on {
        if ip.is_loopback() || ip.is_unspecified() {
            return Err(invalid("That address is the server itself"));
        }
        let me = script(ssh, place, &format!("{ME}me")).await?.ok()?.text();
        if is_me(ip, &me)? {
            return Err(invalid("ServerSave comes from that address, so banning it would leave you out"));
        }
    }
    let verb = if on { "banip" } else { "unbanip" };
    let run = format!("lim 30 fail2ban-client set {} {verb} {}", q(jail), q(&ip.to_string()));
    script(ssh, place, &run).await?.ok().map(drop)
}

/// The lines that install it.
pub(super) fn recipe(how: Installer) -> String {
    match how {
        Installer::Dnf => "dnf install -y epel-release\ndnf install -y fail2ban".into(),
        Installer::Rhel => "dnf install -y https://dl.fedoraproject.org/pub/epel/epel-release-latest-9.noarch.rpm\ndnf install -y fail2ban".into(),
        Installer::Apt => "export DEBIAN_FRONTEND=noninteractive\napt-get -o DPkg::Lock::Timeout=120 update\napt-get -o DPkg::Lock::Timeout=120 install -y fail2ban python3-systemd".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{prelude::BASE64_STANDARD, Engine as _};

    fn row(k: &str, v: &[&str]) -> String {
        v.iter().fold(k.to_string(), |a, x| a + " " + &BASE64_STANDARD.encode(x)) + "\n"
    }
    const STATUS: &str = "Status for the jail: sshd\n|- Filter\n|  |- Currently failed: 1\n|  |- Total failed:     57\n|  `- File list:        /var/log/secure\n`- Actions\n   |- Currently banned: 2\n   |- Total banned:     9\n   `- Banned IP list:   192.0.2.66 2001:db8::9 $(reboot)\n";

    fn alma() -> String {
        row("system", &["ID=\"almalinux\"\nVERSION_ID=\"9.9\"\nPRETTY_NAME=\"AlmaLinux 9.9\"\n"])
            + &row("me", &["203.0.113.5"])
            + &row("wall", &["firewalld"])
            + &row("version", &["Fail2Ban v1.0.2"])
            + &row("can", &["firewallcmd-rich-rules"])
            + &row("running", &["1"])
            + &row("jail", &["sshd", STATUS])
            + &row("sshd", &["maxretry", "4\n"])
            + &row("sshd", &["bantime", "-1\n"])
            + &row(
                "sshd",
                &["ignoreip", "These IP addresses/networks are ignored:\n|- 127.0.0.0/8\n`- 203.0.113.0/24\n"],
            )
            + &row("sshd", &["actions", "The jail sshd has the following actions:\niptables-multiport\n"])
    }

    #[test]
    fn the_jail_of_ssh_is_read_as_it_is() {
        let b = parse(&alma());
        assert_eq!((b.version.as_deref(), b.installer), (Some("1.0.2"), Some(Installer::Dnf)));
        let j = &b.jails[0];
        assert_eq!((j.failed, j.now, j.total), (57, 2, 9));
        assert_eq!(j.banned, ["192.0.2.66", "2001:db8::9"]);
        assert_eq!((b.jail.on, b.jail.maxretry, b.jail.bantime, b.jail.findtime), (true, 4, -1, 600));
        assert_eq!(b.jail.ignore, ["127.0.0.0/8", "203.0.113.0/24"]);
        // iptables under firewalld: nobody would see the bans.
        assert!(b.apart);
        assert!(
            !parse(&alma().replace(&BASE64_STANDARD.encode("firewalld"), &BASE64_STANDARD.encode("iptables"))).apart
        );
        let none = parse(&row("wall", &["ufw"]));
        assert!(none.version.is_none() && !none.running && !none.jail.on && !none.apart);
    }

    #[test]
    fn our_file_bans_with_the_firewall_in_use_and_on_the_port_of_now() {
        let b = parse(&alma());
        let t = render(&b, &Jail { ignore: vec!["203.0.113.5".into(), "::1".into()], ..Default::default() }, &[2222])
            .unwrap();
        assert!(t.contains("\nport = 2222\n") && t.contains("\nbanaction = firewallcmd-rich-rules\n"), "{t}");
        assert!(
            t.contains("\nignoreip = 127.0.0.1/8 ::1 203.0.113.5\n")
                && !t.contains("backend")
                && !t.contains("iptables")
        );
        // What was written is read back when the jail is off.
        let off = Jail { on: false, maxretry: 7, bantime: -1, findtime: 60, ignore: vec!["a.example.org".into()] };
        let t = render(&b, &off, &[22, 2222]).unwrap();
        assert!(t.contains("enabled = false\nport = 22,2222\n"));
        let again = parse(&(row("wall", &["firewalld"]) + &row("own", &[&t]))).jail;
        assert_eq!(again, Jail { ignore: vec!["127.0.0.1/8".into(), "::1".into(), "a.example.org".into()], ..off });
        // Stopped is not off.
        let on = t.replace("enabled = false", "enabled = true");
        let b = parse(&(row("wall", &["firewalld"]) + &row("own", &[&on])));
        assert!(b.jail.on && b.wanted && !b.running);
        let b = parse(&(row("running", &["1"]) + &row("own", &[&on])));
        assert!(!b.jail.on && b.wanted);
        // Without its action it would fall back to another firewall.
        let mut none = parse(&alma());
        none.can.clear();
        assert_eq!(render(&none, &Jail::default(), &[22]).unwrap_err().code, Code::NotFound);
    }

    #[test]
    fn only_addresses_get_into_the_file() {
        let with = |a: &str| Jail { ignore: vec![a.into()], ..Default::default() }.check();
        for good in ["203.0.113.5", "203.0.113.0/24", "2001:db8::/32", "home.example.org"] {
            assert!(with(good).is_ok(), "{good}");
        }
        for bad in ["", "1.2.3", "1.2.3.4/40", "a b.c", "x\nbantime = 1", "-x.org", "%(a)s", "localhost", "a.org;b.org"]
        {
            assert!(with(bad).is_err(), "{bad}");
        }
        assert!(Jail { maxretry: 0, ..Default::default() }.check().is_err());
        assert!(Jail { bantime: 0, ..Default::default() }.check().is_err());
        assert!(Jail { bantime: -1, ..Default::default() }.check().is_ok());
    }

    #[test]
    fn our_own_address_is_known_in_both_forms() {
        let ip = |s: &str| s.parse().unwrap();
        let me = |a: &str, b: &str| is_me(ip(a), b).unwrap();
        assert!(me("203.0.113.5", "203.0.113.5\n") && me("::ffff:203.0.113.5", "203.0.113.5"));
        assert!(me("2001:db8:0::9", "2001:db8::9") && !me("203.0.113.6", "203.0.113.5"));
        assert!(me("fe80::1", "fe80::1%eth0"));
        // Unknown is not "somebody else".
        for unknown in ["", "UNKNOWN", "$(reboot)"] {
            assert_eq!(is_me(ip("203.0.113.5"), unknown).unwrap_err().code, Code::Invalid);
        }
    }
}
