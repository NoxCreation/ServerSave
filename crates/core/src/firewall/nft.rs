//! nftables, read from `nft -a list ruleset`. A rule keeps its handle, which does not depend on its position.
use super::*;

/// The tables where iptables-nft, firewalld and others write. They are shown by the program that owns them.
/// `apart` are those that iptables cannot show, because someone wrote them for nft.
fn foreign(family: &str, name: &str, body: &str, apart: &[String]) -> bool {
    let compat = matches!(family, "ip" | "ip6")
        && !apart.contains(&format!("{family} {name}"))
        && matches!(name, "filter" | "nat" | "mangle" | "raw" | "security")
        && ["INPUT", "OUTPUT", "FORWARD", "PREROUTING", "POSTROUTING", "DOCKER"]
            .iter()
            .any(|c| body.contains(&format!("\tchain {c} {{")));
    compat || matches!(name, "firewalld" | "f2b-table" | "docker-bridges")
}

fn rule(text: &str, handle: &str) -> Rule {
    let mut f = Form::default();
    let mut extra: Vec<String> = vec![];
    // `{ 80, 443 }` is one value.
    let mut all: Vec<String> = vec![];
    let mut deep = false;
    for w in words(text).unwrap_or_default() {
        match (deep, w.as_str()) {
            (false, "{") => {
                deep = true;
                all.push(String::new());
            }
            (true, "}") => deep = false,
            (true, w) => all.last_mut().unwrap().push_str(w),
            (false, _) => all.push(w),
        }
    }
    let at = |i: usize| all.get(i).map(String::as_str).unwrap_or("");
    let mut i = 0;
    while i < all.len() {
        let (a, b, c) = (at(i), at(i + 1), at(i + 2));
        i += match (a, b) {
            _ if b == "!=" || c == "!=" => {
                extra.push(a.into());
                1
            }
            ("iifname" | "iif", _) => {
                f.interface = b.into();
                2
            }
            ("oifname" | "oif", _) => {
                f.interface_out = b.into();
                2
            }
            ("ip" | "ip6", "saddr") => {
                f.family = a.into();
                f.source = c.into();
                3
            }
            ("ip" | "ip6", "daddr") => {
                f.family = a.into();
                f.destination = c.into();
                3
            }
            ("tcp" | "udp" | "th", "dport" | "sport") => {
                if a != "th" {
                    f.proto = a.into();
                }
                *(if b == "dport" { &mut f.port } else { &mut f.source_port }) = c.into();
                3
            }
            ("meta", "l4proto") => {
                f.proto = if c == "tcp,udp" { String::new() } else { c.into() };
                3
            }
            ("meta", "nfproto" | "protocol") if matches!(c, "ipv4" | "ip") => {
                f.family = "ip".into();
                3
            }
            ("meta", "nfproto" | "protocol") if matches!(c, "ipv6" | "ip6") => {
                f.family = "ip6".into();
                3
            }
            ("ip", "protocol") | ("ip6", "nexthdr") => {
                f.family = a.into();
                f.proto = c.into();
                3
            }
            ("counter", "packets") => 5,
            ("counter", _) => 1,
            ("comment", _) => {
                f.comment = b.into();
                2
            }
            ("accept" | "drop" | "reject", _) if f.action.is_empty() => {
                f.action = match a {
                    "accept" => "allow",
                    "drop" => "deny",
                    a => a,
                }
                .into();
                1
            }
            ("jump" | "goto", _) => {
                f.action = b.into();
                2
            }
            _ => {
                extra.push(a.into());
                1
            }
        };
    }
    let family = f.family.clone();
    Rule { text: text.into(), form: f, extra: extra.join(" "), handle: handle.into(), family, ..Default::default() }
}

/// Tables with their text, as `family name` and lines.
fn tables(text: &str, apart: &[String]) -> Vec<(String, String, String)> {
    let (mut all, mut open): (Vec<(String, String, String)>, bool) = (vec![], false);
    for l in text.lines() {
        if let Some(t) = l.strip_prefix("table ").filter(|_| !open) {
            let p: Vec<&str> = t.split_whitespace().collect();
            if p.len() >= 3 {
                all.push((p[0].into(), p[1].into(), String::new()));
                open = true;
            }
        } else if l == "}" {
            open = false;
        } else if let (true, Some(t)) = (open, all.last_mut()) {
            t.2 += l;
            t.2.push('\n');
        }
    }
    all.retain(|(f, n, b)| !foreign(f, n, b, apart));
    all
}

fn groups(tables: Vec<(String, String, String)>) -> Vec<Group> {
    let mut all: Vec<Group> = vec![];
    for (family, table, body) in tables {
        let mut inside = false;
        for l in body.lines() {
            let line = l.trim();
            if let Some(name) = l.strip_prefix("\tchain ").and_then(|c| c.split_whitespace().next()) {
                inside = true;
                all.push(Group {
                    id: format!("{family} {table} {name}"),
                    name: name.into(),
                    table: table.clone(),
                    family: family.clone(),
                    ordered: true,
                    editable: true,
                    used: true,
                    ..Default::default()
                });
            } else if l == "\t}" {
                inside = false;
            } else if let (true, Some(g)) = (inside, all.last_mut()) {
                if let Some(base) = line.strip_prefix("type ").filter(|b| b.contains(" hook ")) {
                    let after = |k: &str| {
                        base.split(k).nth(1).and_then(|r| r.split([' ', ';']).next()).unwrap_or("").to_string()
                    };
                    g.hook = after(" hook ");
                    let value = after("policy ");
                    let value = if value.is_empty() { "accept".into() } else { value };
                    g.policies =
                        vec![Policy { id: "policy".into(), value, options: vec!["accept".into(), "drop".into()] }];
                } else if let Some((text, handle)) = line.rsplit_once(" # handle ") {
                    g.rules.push(rule(text, handle));
                }
            }
        }
    }
    all
}

pub(super) fn read(said: &HashMap<&str, String>) -> Option<Tool> {
    let text = said.get("nft")?;
    let mut apart = vec![];
    for (family, save) in [("ip", "iptables"), ("ip6", "ip6tables")] {
        let save = said.get(save).map(String::as_str).unwrap_or("");
        let cannot = ["filter", "nat", "mangle", "raw", "security"].into_iter().filter(|t| iptables::apart(save, t));
        apart.extend(cannot.map(|t| format!("{family} {t}")));
    }
    let tables = tables(text, &apart);
    let names = tables.iter().map(|(f, t, _)| format!("{f} {t}")).collect();
    let groups = groups(tables);
    let in_charge = groups.iter().any(|g| {
        matches!(g.hook.as_str(), "input" | "forward" | "output" | "ingress" | "prerouting")
            && (!g.rules.is_empty() || g.policies.iter().any(|p| p.value != "accept"))
    });
    Some(Tool {
        kind: Kind::Nftables,
        active: in_charge,
        in_charge,
        switch: false,
        logging: String::new(),
        groups,
        raw: text.clone(),
        tables: names,
    })
}

/// One statement. A `;` outside quotes would start another one.
fn single(text: &str) -> Result<&str> {
    let text = text.trim();
    let mut quote = false;
    for c in text.chars() {
        match c {
            '"' => quote = !quote,
            '\n' | '\r' | '\0' => return Err(invalid("A rule is written on one line")),
            ';' | '#' if !quote => return Err(invalid("Write only one rule")),
            _ => {}
        }
    }
    if quote || text.is_empty() {
        return Err(invalid("Unfinished rule"));
    }
    Ok(text)
}

/// `counted` keeps the counter that the rule had, which the form does not show.
fn written(g: &Group, rule: &Written, counted: bool) -> Result<String> {
    let f = match rule {
        Written::Text { text } => return Ok(single(text)?.to_string()),
        Written::Form { form } => form.tidy()?,
    };
    let mut w: Vec<String> = vec![];
    let out = matches!(g.hook.as_str(), "output" | "postrouting");
    for (name, i) in [
        (if out { "oifname" } else { "iifname" }, &f.interface),
        (if out { "iifname" } else { "oifname" }, &f.interface_out),
    ] {
        if !i.is_empty() {
            w.push(format!("{name} \"{i}\""));
        }
    }
    let only = family(&f)?;
    let ip = if only == Some(true) { "ip6" } else { "ip" };
    if let (Some(six), true, true) = (only, f.source.is_empty(), f.destination.is_empty()) {
        match g.family.as_str() {
            "ip" | "ip6" => {}
            "inet" => w.push(format!("meta nfproto {}", if six { "ipv6" } else { "ipv4" })),
            _ => w.push(format!("meta protocol {ip}")),
        }
    }
    for (name, a) in [("saddr", &f.source), ("daddr", &f.destination)] {
        if !a.is_empty() {
            w.push(format!("{ip} {name} {a}"));
        }
    }
    let (to, from) = (ports(&f.port)?, ports(&f.source_port)?);
    if to.is_empty() && from.is_empty() {
        if !f.proto.is_empty() {
            w.push(format!("meta l4proto {}", f.proto));
        }
    } else {
        let proto = if f.proto.is_empty() {
            w.push("meta l4proto { tcp, udp }".into());
            "th"
        } else {
            &f.proto
        };
        for (name, p) in [("dport", to), ("sport", from)] {
            match p.len() {
                0 => {}
                1 => w.push(format!("{proto} {name} {}", joined(&p, '-', ""))),
                _ => w.push(format!("{proto} {name} {{ {} }}", joined(&p, '-', ", "))),
            }
        }
    }
    if counted {
        w.push("counter".into());
    }
    w.push(
        match f.action.as_str() {
            "allow" => "accept",
            "deny" => "drop",
            "reject" => "reject",
            a => return Err(invalid(format!("Invalid action: {a}"))),
        }
        .into(),
    );
    if !f.comment.is_empty() {
        w.push(format!("comment \"{}\"", f.comment));
    }
    Ok(w.join(" "))
}

pub(super) fn plan(group: Option<&Group>, change: &Change) -> Result<Plan> {
    let g = group.ok_or_else(|| invalid("nftables has no switch. Its policies decide what happens by default"))?;
    let handle = |i: usize| g.rules[i].handle.as_str();
    let put = |at: Option<&str>, text: &str| match at {
        Some(h) => format!("insert rule {} position {h} {text}", g.id),
        None => format!("add rule {} {text}", g.id),
    };
    let delete = |i: usize| format!("delete rule {} handle {}", g.id, handle(i));
    let run = match change {
        Change::Add { at, rule, .. } => put(place_of(*at, g.rules.len()).map(handle), &written(g, rule, false)?),
        Change::Replace { index, rule, .. } => {
            let counted = words(&g.rules[*index].text)?.iter().any(|w| w == "counter");
            format!("replace rule {} handle {} {}", g.id, handle(*index), written(g, rule, counted)?)
        }
        Change::Remove { index, .. } => delete(*index),
        Change::Move { index, to, .. } => {
            let left: Vec<usize> = (0..g.rules.len()).filter(|i| i != index).collect();
            let next = left.get(*to).map(|i| handle(*i));
            // Both at once, so there is no moment without the rule.
            format!("{}\n{}", put(next, &g.rules[*index].text), delete(*index))
        }
        Change::Policy { value, .. } => format!("chain {} {{ policy {value}; }}", g.id),
        _ => return Err(invalid("nftables does not have that")),
    };
    let table = q(&format!("{} {}", g.family, g.table));
    Ok(Plan {
        backup: format!("nft list table {} {} > \"$old/nft\"", q(&g.family), q(&g.table)),
        run: vec![format!("printf '%s\\n' {} | nft -f -", q(&run))],
        // Declared first, so that deleting it never fails.
        undo: format!(
            "{{ printf 'table %s {{}}\\ndelete table %s\\n' {table} {table}; cat \"$old/nft\"; }} | nft -f -"
        ),
        ..Default::default()
    })
}

/// Each table is replaced by itself, so loading the file again does not take away the rules of Docker.
pub(super) fn persist(tool: Option<&Tool>) -> Result<String> {
    let names = tool.map(|t| t.tables.as_slice()).unwrap_or_default();
    if names.is_empty() {
        return Err(invalid("nftables has no rules to save"));
    }
    let list: String = names
        .iter()
        .filter_map(|n| n.split_once(' '))
        .map(|(f, t)| format!("one {} {} || exit 1\n", q(f), q(t)))
        .collect();
    Ok(format!(
        r##"p="$etc/nftables.conf"; if [ -d "$etc/sysconfig" ] && [ ! -f "$p" ]; then p="$etc/sysconfig/nftables.conf"; fi
new=$(mktemp) || exit 1; trap 'rm -f "$new"' EXIT
one() {{ printf 'table %s %s {{}}\ndelete table %s %s\n' "$1" "$2" "$1" "$2"; nft -s list table "$1" "$2" || return 1; echo; }}
( printf '#!/usr/sbin/nft -f\n# Written by ServerSave\n'
{list}# What the file already had stays, also when another program shows it.
nft list tables | while read -r _ f t; do
  if printf '%s\n' {names} | grep -qxF "$f $t"; then continue; fi
  if [ "$f" = ip ]; then family='(ip[[:space:]]+)?'; else family="$f[[:space:]]+"; fi
  if grep -rEqs "^[[:space:]]*(add[[:space:]]+)?table[[:space:]]+$family$t([[:space:]{{;]|\$)" "$p" "$etc/nftables" "$etc/nftables.d"; then one "$f" "$t" || exit 1; fi
done) > "$new" || exit 1
nft -c -f "$new" >&2 || exit "${{refused:-81}}"
if [ -f "$p" ]; then keep "$p" || exit 1; fi
cat "$new" > "$p" || exit 1
if [ -d /run/systemd/system ]; then systemctl enable nftables >/dev/null 2>&1 || {{ echo "Saved in $p, but the nftables service could not be enabled" >&2; exit 81; }}; fi
echo "$p""##,
        names = names.iter().map(|n| q(n)).collect::<Vec<_>>().join(" "),
    ))
}
