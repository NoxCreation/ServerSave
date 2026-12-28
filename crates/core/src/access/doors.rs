//! The port of SSH in the firewall. Every rule is written by the module of the firewall. Here is only which
//! ones: the new port is open for the same people as the old one, with the same place among the rules.
use crate::{
    error::Result,
    firewall::{planned, words, Change, Form, Group, Kind, Overview, Plan, Rule, Tool, Written},
    ssh::q,
};
use regex::Regex;
use std::sync::LazyLock;

#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) enum Task {
    /// Lets into the second port whoever enters the first.
    Open {
        from: u16,
        to: u16,
    },
    Close(u16),
}

/// Leaves word, beside the copy of the first step, that a rule was added and so there is something to save.
const OPENED: &str = ": > \"$old/opened\"\n";
/// Whether it was, for the second step.
pub(super) const WAS_OPENED: &str = r#"[ -e "$d/old/opened" ]"#;

#[derive(Default)]
pub(super) struct Doors {
    pub plan: Plan,
    /// Firewalls that decide, even if nothing had to change.
    pub kinds: Vec<Kind>,
    pub changes: usize,
    /// Rules that also cover the port that closes. They are for more than SSH, so they stay.
    pub left: Vec<String>,
}

fn covers(ports: &str, port: u16) -> bool {
    ports.split(',').any(|p| {
        let p = p.trim();
        let (a, b) = p.split_once(['-', ':']).unwrap_or((p, p));
        a.parse::<u16>().ok().zip(b.parse::<u16>().ok()).is_some_and(|(a, b)| (a..=b).contains(&port))
    })
}

/// How a rule lets into a port: whether it is only for that port, and the same rule for another one.
fn lets(kind: Kind, r: &Rule, from: u16, to: u16) -> Option<(bool, Written)> {
    static IPT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(--dports?) (\S+)").expect("valid pattern"));
    static NFT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\btcp dport (\{[^}]*\}|\S+)").expect("valid pattern"));
    static NOTE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#" comment "[^"]*""#).expect("valid pattern"));
    static RICH: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#" (?:port port="([^"]*)" protocol="tcp"|service name="ssh")"#).expect("valid pattern")
    });
    let ssh = from == 22;
    let text = |t: String| Written::Text { text: t };
    if !matches!(r.form.action.as_str(), "allow" | "limit") {
        return None;
    }
    match kind {
        Kind::Ufw => {
            let f = &r.form;
            let named = ssh && f.port.eq_ignore_ascii_case("openssh");
            if f.direction != "in" || !matches!(f.proto.as_str(), "" | "tcp") || !(named || covers(&f.port, from)) {
                return None;
            }
            let new = Form { port: to.to_string(), proto: "tcp".into(), ..f.clone() };
            Some((named || f.port == from.to_string(), Written::Form { form: new }))
        }
        Kind::Firewalld => {
            if ssh && r.text == "service ssh" {
                return Some((true, text(format!("port {to}/tcp"))));
            }
            if let Some(p) = r.text.strip_prefix("port ").and_then(|p| p.strip_suffix("/tcp")) {
                return covers(p, from).then(|| (p == from.to_string(), text(format!("port {to}/tcp"))));
            }
            let found = RICH.captures(&r.text)?;
            let port = found.get(1).map(|p| p.as_str());
            if !port.map_or(ssh, |p| covers(p, from)) {
                return None;
            }
            let new = RICH.replace(&r.text, format!(r#" port port="{to}" protocol="tcp""#));
            Some((port.is_none_or(|p| p == from.to_string()), text(new.into_owned())))
        }
        Kind::Iptables => {
            let found = IPT.captures(&r.text)?;
            if r.form.proto != "tcp" || r.text.contains("! --dport") || !covers(&found[2], from) {
                return None;
            }
            let new = IPT.replace(&r.text, format!("$1 {to}"));
            Some((found[2] == from.to_string(), text(new.into_owned())))
        }
        Kind::Nftables => {
            let found = NFT.captures(&r.text)?;
            let ports = found[1].trim_matches(['{', '}', ' ']);
            let named = ssh && ports == "ssh";
            if !named && !covers(ports, from) {
                return None;
            }
            let plain = NOTE.replace_all(&r.text, "");
            let new = NFT.replace(&plain, format!("tcp dport {to}"));
            Some((named || ports == from.to_string(), text(format!("{new} comment \"serversave-ssh-{to}\""))))
        }
    }
}

/// The lists that decide who enters the server itself.
fn lists(t: &Tool) -> Vec<&Group> {
    let mine = |g: &&Group| match t.kind {
        Kind::Ufw => true,
        Kind::Firewalld => g.used,
        _ => g.hook == "input" && g.editable,
    };
    t.groups.iter().filter(mine).collect()
}

fn add(g: &Group, at: Option<usize>, rule: Written) -> Change {
    Change::Add { group: g.id.clone(), seal: g.seal.clone(), at, rule }
}

/// Nobody named the port, so the general rule or a wider one lets in. The new port gets a rule of its own only
/// where something else could stop it.
fn plain(t: &Tool, to: u16) -> Vec<Change> {
    let text = match t.kind {
        Kind::Ufw => {
            let form = Form {
                action: "allow".into(),
                direction: "in".into(),
                proto: "tcp".into(),
                port: to.to_string(),
                ..Default::default()
            };
            return lists(t).iter().map(|g| add(g, None, Written::Form { form: form.clone() })).collect();
        }
        Kind::Firewalld => {
            let rule = Written::Text { text: format!("port {to}/tcp") };
            return lists(t).first().map(|g| add(g, None, rule)).into_iter().collect();
        }
        Kind::Iptables => format!("-p tcp --dport {to} -j ACCEPT"),
        Kind::Nftables => format!("tcp dport {to} accept comment \"serversave-ssh-{to}\""),
    };
    let closed = |g: &&&Group| {
        g.policies.iter().any(|p| !p.value.eq_ignore_ascii_case("accept"))
            || g.rules.iter().any(|r| matches!(r.form.action.as_str(), "deny" | "reject"))
    };
    lists(t).iter().filter(closed).map(|g| add(g, Some(0), Written::Text { text: text.clone() })).collect()
}

/// iptables and nftables go back by loading again what there was, which is right for some seconds. Here the
/// user has minutes, and Docker and others write meanwhile, so only the new rule is taken away.
fn only_ours(kind: Kind, now: &Overview, c: &Change) -> Result<Option<String>> {
    let Change::Add { group, rule: Written::Text { text }, .. } = c else { return Ok(None) };
    let tool = now.tools.iter().find(|t| t.kind == kind);
    let Some(g) = tool.and_then(|t| t.groups.iter().find(|g| &g.id == group)) else { return Ok(None) };
    Ok(match kind {
        Kind::Iptables => {
            let program = if g.family == "ip6" { "ip6tables" } else { "iptables" };
            let rule: String = words(text)?.iter().map(|w| format!(" {}", q(w))).collect();
            let of = format!("{} {}{rule}", q(&g.table), q(&g.name));
            let one = |verb: &str| format!("{program} -t {}", of.replacen(' ', &format!(" {verb} "), 1));
            Some(format!("if {}; then {}; fi", one("-C"), one("-D")))
        }
        Kind::Nftables => {
            let chain: String = [&g.family, &g.table, &g.name].iter().map(|w| format!(" {}", q(w))).collect();
            let note = text.rsplit("comment \"").next().unwrap_or("").trim_end_matches('"');
            Some(format!(
                r#"nft -a list chain{chain} > "$old/now" || exit 1
sed -n 's/.*comment "{note}" # handle \([0-9][0-9]*\)$/\1/p' "$old/now" > "$old/ours"
while read -r h; do nft delete rule{chain} handle "$h" || exit 1; done < "$old/ours""#
            ))
        }
        _ => None,
    })
}

fn together(parts: Vec<Plan>) -> Plan {
    let mut all = Plan::default();
    let mut undo = vec![];
    for (i, p) in parts.into_iter().enumerate() {
        let i = format!("\"$old/w{i}\"");
        all.backup += &format!("mkdir {i} && ( old={i}\n{}\n) || exit 1\n", p.backup);
        // All of them before the first change, which would make the next ones look out of date.
        all.check += &format!("{}\n", p.check);
        all.run.extend(p.run);
        let one = format!("( old={i}; bad=0\n{}\n) || bad=1", p.undo);
        undo.push(if p.saved {
            one
        } else {
            // Rules that only run are gone after a restart, and those of now are others.
            format!("if [ \"$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)\" = \"$(cat \"$d/boot_id\")\" ]; then\n{one}\nfi")
        });
    }
    undo.reverse();
    all.undo = undo.join("\n");
    all.saved = true;
    all
}

pub(super) fn doors(now: &Overview, port: u16, task: Task) -> Result<Doors> {
    let mut out = Doors::default();
    // ufw and firewalld write the rules that are below them.
    let above = now.tools.iter().find(|t| t.in_charge && matches!(t.kind, Kind::Ufw | Kind::Firewalld));
    let tools: Vec<&Tool> = match above {
        Some(t) => vec![t],
        None => now.tools.iter().filter(|t| t.in_charge).collect(),
    };
    let mut parts = vec![];
    for t in tools {
        out.kinds.push(t.kind);
        let mut changes = vec![];
        let mut named = false;
        for g in lists(t) {
            let (from, to) = match task {
                Task::Open { from, to } => (from, to),
                Task::Close(p) => (p, p),
            };
            // From the last one, so the places of the others are still good.
            for (i, r) in g.rules.iter().enumerate().rev() {
                let Some((only, copy)) = lets(t.kind, r, from, to) else { continue };
                named = true;
                match task {
                    Task::Open { .. } => {
                        let there = |r: &Rule| lets(t.kind, r, to, to).is_some_and(|(_, c)| wrote(&c) == wrote(&copy));
                        if !g.rules.iter().any(there) {
                            changes.push(add(g, g.ordered.then_some(i), copy));
                        }
                    }
                    Task::Close(_) if only => {
                        changes.push(Change::Remove { group: g.id.clone(), seal: g.seal.clone(), index: i });
                    }
                    Task::Close(_) => out.left.push(r.text.clone()),
                }
            }
        }
        if let (false, Task::Open { to, .. }) = (named, task) {
            changes = plain(t, to);
        }
        for c in &changes {
            let mut p = planned(now, port, t.kind, c)?;
            if let Some(undo) = only_ours(t.kind, now, c)? {
                p.undo = undo;
            }
            parts.push(p);
        }
    }
    out.changes = parts.len();
    out.plan = together(parts);
    if let (Task::Open { .. }, 1..) = (task, out.changes) {
        out.plan.backup += OPENED;
    }
    Ok(out)
}

fn wrote(w: &Written) -> String {
    match w {
        Written::Text { text } => text.clone(),
        Written::Form { form } => format!("{:?}", Form { comment: String::new(), ..form.clone() }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(text: &str, action: &str, proto: &str, port: &str) -> Rule {
        let form = Form {
            action: action.into(),
            direction: "in".into(),
            proto: proto.into(),
            port: port.into(),
            ..Default::default()
        };
        Rule { text: text.into(), form, ..Default::default() }
    }
    fn group(id: &str, hook: &str, ordered: bool, rules: Vec<Rule>) -> Group {
        let name = id.rsplit([' ', ':']).next().unwrap().to_string();
        Group {
            id: id.into(),
            name,
            table: "filter".into(),
            family: "ip".into(),
            hook: hook.into(),
            ordered,
            editable: true,
            used: true,
            seal: "s".into(),
            rules,
            ..Default::default()
        }
    }
    fn server(kind: Kind, groups: Vec<Group>) -> Overview {
        let tool = Tool {
            kind,
            active: true,
            in_charge: true,
            switch: false,
            logging: String::new(),
            groups,
            raw: String::new(),
            tables: vec![],
        };
        Overview { tools: vec![tool], published: vec![], listening: vec![], ssh_port: 22 }
    }
    fn run(o: &Overview, task: Task) -> (Vec<String>, Vec<String>) {
        let d = doors(o, 22, task).unwrap();
        (d.plan.run, d.left)
    }
    const OPEN: Task = Task::Open { from: 22, to: 2222 };

    #[test]
    fn firewalld_opens_for_the_same_people() {
        let rich = r#"rule family="ipv4" source address="203.0.113.0/24" port port="22" protocol="tcp" accept"#;
        let ban = r#"rule family="ipv4" source address="198.51.100.9" port port="22" protocol="tcp" reject"#;
        let mut away = group("work", "", false, vec![rule("service ssh", "allow", "", "ssh")]);
        away.used = false;
        let zone = group(
            "public",
            "",
            false,
            vec![
                rule("service ssh", "allow", "", "ssh"),
                rule("port 443/tcp", "allow", "tcp", "443"),
                rule(rich, "allow", "tcp", "22"),
                rule(ban, "reject", "tcp", "22"),
            ],
        );
        let o = server(Kind::Firewalld, vec![zone, away]);
        let (r, _) = run(&o, OPEN);
        let all = r.join("\n");
        assert_eq!(r.len(), 4, "{all}");
        assert!(all.contains("--permanent '--zone=public' '--add-port=2222/tcp'"), "{all}");
        assert!(all.contains(r#"203.0.113.0/24" port port="2222" protocol="tcp" accept"#), "{all}");
        assert!(!all.contains("remove") && !all.contains("198.51.100.9") && !all.contains("work"));
        let (r, left) = run(&o, Task::Close(22));
        let all = r.join("\n");
        assert!(all.contains("--remove-service=ssh") && all.contains("--remove-rich-rule"), "{all}");
        assert!(!all.contains("443") && !all.contains("reject") && !all.contains("work") && left.is_empty());
    }

    #[test]
    fn iptables_keeps_its_conditions_and_its_place() {
        let first = "-m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT";
        let ssh = "-s 10.0.0.0/8 -p tcp -m tcp --dport 22 -j ACCEPT";
        let rules = vec![
            rule(first, "allow", "", ""),
            rule(ssh, "allow", "tcp", "22"),
            rule("-p tcp -m multiport --dports 22,80 -j ACCEPT", "allow", "tcp", "22,80"),
            rule("-j DROP", "deny", "", ""),
        ];
        let o = server(Kind::Iptables, vec![group("ip:filter:INPUT", "input", true, rules)]);
        let (r, _) = run(&o, OPEN);
        assert_eq!(r.len(), 2);
        assert!(r[0].contains("'-I' 'INPUT' '3'") && r[0].contains("'--dports' '2222'"), "{r:?}");
        assert!(r[1].contains("'-I' 'INPUT' '2'") && r[1].contains("'-s' '10.0.0.0/8'"), "{r:?}");
        let undo = doors(&o, 22, OPEN).unwrap().plan.undo;
        assert!(undo.contains("iptables -t 'filter' -D 'INPUT' '-s' '10.0.0.0/8'") && !undo.contains("restore"));
        // The one for the web too stays, and it is said.
        let (r, left) = run(&o, Task::Close(22));
        assert!(r.len() == 1 && r[0].contains("'-D' 'INPUT' '2'") && left.len() == 1, "{r:?} {left:?}");
    }

    #[test]
    fn a_closed_chain_that_names_no_port_gets_a_rule_on_top() {
        let mut g = group("ip:filter:INPUT", "input", true, vec![rule("-s 10.0.0.1 -j ACCEPT", "allow", "", "")]);
        assert!(run(&server(Kind::Iptables, vec![g.clone()]), OPEN).0.is_empty());
        g.policies = vec![crate::firewall::Policy { id: "policy".into(), value: "DROP".into(), options: vec![] }];
        let (r, _) = run(&server(Kind::Iptables, vec![g]), OPEN);
        assert!(r.len() == 1 && r[0].contains("'-I' 'INPUT' '1' '-p' 'tcp' '--dport' '2222'"), "{r:?}");
    }

    #[test]
    fn nftables_takes_away_only_its_own_rule() {
        let r =
            rule("tcp dport { 22, 443 } counter packets 1 bytes 60 accept comment \"web\"", "allow", "tcp", "22,443");
        let mut g = group("inet filter input", "input", true, vec![r]);
        g.family = "inet".into();
        let o = server(Kind::Nftables, vec![g]);
        let d = doors(&o, 22, OPEN).unwrap();
        assert!(d.plan.run[0].contains("tcp dport 2222 counter packets 1 bytes 60 accept comment"), "{:?}", d.plan.run);
        assert!(!d.plan.run[0].contains("\"web\""));
        assert!(
            d.plan.undo.contains("nft delete rule 'inet' 'filter' 'input' handle") && !d.plan.undo.contains("nft -f")
        );
        assert_eq!(run(&o, Task::Close(22)).1.len(), 1);
    }

    #[test]
    fn what_does_not_let_in_is_left_alone() {
        for (kind, r) in [
            (Kind::Ufw, rule("deny in 22", "deny", "tcp", "22")),
            (Kind::Ufw, rule("allow 22/udp", "allow", "udp", "22")),
            (Kind::Firewalld, rule("port 222/tcp", "allow", "tcp", "222")),
            (Kind::Firewalld, rule("port 22/udp", "allow", "udp", "22")),
            (Kind::Iptables, rule("-p tcp ! --dport 22 -j ACCEPT", "allow", "tcp", "")),
            (Kind::Iptables, rule("-p udp --dport 22 -j ACCEPT", "allow", "udp", "22")),
            (Kind::Nftables, rule("tcp dport != 22 accept", "allow", "tcp", "")),
            (Kind::Nftables, rule("udp dport 22 accept", "allow", "udp", "22")),
            (Kind::Nftables, rule("tcp dport @doors accept", "allow", "tcp", "")),
        ] {
            assert!(lets(kind, &r, 22, 2222).is_none(), "{}", r.text);
        }
        for r in [rule("limit", "limit", "tcp", "22"), rule("allow", "allow", "", "OpenSSH")] {
            let (only, w) = lets(Kind::Ufw, &r, 22, 2222).unwrap();
            let Written::Form { form } = w else { panic!() };
            assert!(only && form.port == "2222" && form.proto == "tcp" && form.action == r.form.action);
        }
        assert!(lets(Kind::Ufw, &rule("", "allow", "", "OpenSSH"), 2200, 2222).is_none());
    }

    #[test]
    fn a_firewall_that_is_off_has_nothing_to_open() {
        let mut o = server(Kind::Ufw, vec![group("rules", "", true, vec![rule("allow 22", "allow", "", "22")])]);
        o.tools[0].in_charge = false;
        let d = doors(&o, 22, OPEN).unwrap();
        assert!(d.kinds.is_empty() && d.plan.run.is_empty() && d.changes == 0);
    }
}
