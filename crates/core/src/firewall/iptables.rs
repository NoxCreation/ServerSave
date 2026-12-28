//! iptables and ip6tables, read as `iptables-save` writes them.
use super::*;

/// Chains that Docker, fail2ban, ufw and similar programs fill by themselves. DOCKER-USER is for people.
fn automatic(chain: &str) -> bool {
    let own =
        ["DOCKER", "f2b-", "fail2ban", "ufw", "KUBE-", "CNI-", "CALI", "cali", "LIBVIRT", "NETAVARK", "ts-", "FLANNEL"];
    chain != "DOCKER-USER" && own.iter().any(|p| chain.starts_with(p))
}

fn way(chain: &str) -> &'static str {
    match chain {
        "INPUT" => "input",
        "OUTPUT" => "output",
        "FORWARD" => "forward",
        "PREROUTING" => "prerouting",
        "POSTROUTING" => "postrouting",
        _ => "",
    }
}

fn rule(text: &str, six: bool) -> Rule {
    let mut f = Form::default();
    let mut extra: Vec<String> = vec![];
    let all = words(text).unwrap_or_default();
    let (mut i, mut not) = (0, false);
    while i < all.len() {
        let next = all.get(i + 1).cloned().unwrap_or_default();
        let into = match (all[i].as_str(), next.as_str()) {
            ("-m", "tcp" | "udp" | "comment" | "multiport") => {
                i += 2;
                continue;
            }
            ("--reject-with", "icmp-port-unreachable" | "icmp6-port-unreachable") => {
                i += 2;
                continue;
            }
            ("-p", _) => &mut f.proto,
            ("-s", _) => &mut f.source,
            ("-d", _) => &mut f.destination,
            ("--dport" | "--dports", _) => &mut f.port,
            ("--sport" | "--sports", _) => &mut f.source_port,
            ("-i", _) => &mut f.interface,
            ("-o", _) => &mut f.interface_out,
            ("--comment", _) => &mut f.comment,
            ("-j" | "-g", _) => &mut f.action,
            _ => {
                not = all[i] == "!";
                extra.push(all[i].clone());
                i += 1;
                continue;
            }
        };
        // `! -s 10.0.0.0/8` is not what the form would show.
        *into = if std::mem::take(&mut not) { format!("!{next}") } else { next };
        i += 2;
    }
    let host = if six { "/128" } else { "/32" };
    for a in [&mut f.source, &mut f.destination] {
        *a = a.trim_end_matches(host).to_string();
    }
    for p in [&mut f.port, &mut f.source_port] {
        *p = p.replace(':', "-");
    }
    f.action = match f.action.as_str() {
        "ACCEPT" => "allow".into(),
        "DROP" => "deny".into(),
        "REJECT" => "reject".into(),
        a => a.into(),
    };
    Rule { text: text.into(), form: f, extra: extra.join(" "), ..Default::default() }
}

fn groups(save: &str, family: &str) -> Vec<Group> {
    let (mut all, mut table): (Vec<Group>, _) = (vec![], "");
    for l in save.lines() {
        if let Some(t) = l.strip_prefix('*') {
            table = t.trim();
        } else if let Some(c) = l.strip_prefix(':') {
            let mut p = c.split_whitespace();
            let (name, value) = (p.next().unwrap_or(""), p.next().unwrap_or("-"));
            all.push(Group {
                id: format!("{family}:{table}:{name}"),
                name: name.into(),
                table: table.into(),
                family: family.into(),
                hook: way(name).into(),
                policies: if value == "-" {
                    vec![]
                } else {
                    vec![Policy {
                        id: "policy".into(),
                        value: value.into(),
                        options: vec!["ACCEPT".into(), "DROP".into()],
                    }]
                },
                ordered: true,
                editable: !automatic(name),
                used: true,
                ..Default::default()
            });
        } else if let Some((name, text)) = l.strip_prefix("-A ").map(|r| r.split_once(' ').unwrap_or((r, ""))) {
            if let Some(g) = all.iter_mut().find(|g| g.table == table && g.name == name) {
                g.rules.push(rule(text, family == "ip6"));
            }
        }
    }
    all
}

/// Whether iptables says that a table was written with nft and it cannot show it.
pub(super) fn apart(save: &str, table: &str) -> bool {
    save.contains(&format!("`{table}' is incompatible"))
}

pub(super) fn read(said: &HashMap<&str, String>) -> Option<Tool> {
    let four = said.get("iptables")?;
    let six = said.get("ip6tables").map(String::as_str).unwrap_or("");
    let mut all = groups(four, "ip");
    all.extend(groups(six, "ip6"));
    let own = |g: &Group| {
        g.table == "filter"
            && matches!(g.name.as_str(), "INPUT" | "OUTPUT" | "DOCKER-USER")
            && (g.policies.iter().any(|p| p.value != "ACCEPT")
                || g.rules.iter().any(|r| !automatic(&r.form.action) && r.form.action != "RETURN"))
    };
    let in_charge = all.iter().any(own);
    // The tables that nobody uses are only in the complete text.
    let busy: Vec<_> = all
        .iter()
        .filter(|g| !g.rules.is_empty() || g.table == "filter")
        .map(|g| (g.family.clone(), g.table.clone()))
        .collect();
    all.retain(|g| busy.contains(&(g.family.clone(), g.table.clone())));
    for (family, save) in [("ip", four.as_str()), ("ip6", six)] {
        // Without rules yet the table is not there, and the first one can still be added.
        let known = family == "ip" || said.contains_key("ip6tables");
        let none = !all.iter().any(|g| g.family == family && g.table == "filter");
        if known && none && !apart(save, "filter") {
            all.extend(groups("*filter\n:INPUT ACCEPT\n:FORWARD ACCEPT\n:OUTPUT ACCEPT\n", family));
        }
    }
    Some(Tool {
        kind: Kind::Iptables,
        active: in_charge,
        in_charge,
        switch: false,
        logging: String::new(),
        groups: all,
        raw: format!("# iptables-save\n{four}\n# ip6tables-save\n{six}"),
        tables: vec![],
    })
}

fn written(g: &Group, rule: &Written) -> Result<Vec<Vec<String>>> {
    let form = match rule {
        Written::Text { text } => {
            let w = words(text)?;
            // The conditions about IPsec have an option called like the short form of one of these.
            let ipsec = w.windows(2).any(|p| matches!(p[0].as_str(), "-m" | "--match") && p[1] == "policy");
            // iptables also takes short options together, and long ones cut anywhere.
            let command = |w: &String| match w.strip_prefix("--") {
                Some("pol") if ipsec => false,
                Some(l) => {
                    let l = l.split('=').next().unwrap_or("");
                    let own = [
                        "table",
                        "append",
                        "delete",
                        "delete-chain",
                        "insert",
                        "replace",
                        "flush",
                        "policy",
                        "new",
                        "new-chain",
                        "rename-chain",
                        "zero",
                        "check",
                        "list",
                        "list-rules",
                        "modprobe",
                        "wait",
                    ];
                    l.is_empty() || own.iter().any(|o| o.starts_with(l) || l.starts_with(o))
                }
                None => w
                    .strip_prefix('-')
                    .and_then(|s| s.chars().next())
                    .is_some_and(|c| "ADIRLSFZNXPEtCVhwWvnxMc46".contains(c) || c == 'f' && w.len() > 2),
            };
            if w.is_empty() || w.iter().any(command) {
                return Err(invalid("Write only the conditions and the action, such as: -p tcp --dport 80 -j ACCEPT"));
            }
            return Ok(vec![w]);
        }
        Written::Form { form } => form.tidy()?,
    };
    let six = g.family == "ip6";
    if family(&form)?.is_some_and(|f| f != six) {
        return Err(invalid("This list is of the other version of IP than the address"));
    }
    let action = match form.action.as_str() {
        "allow" => "ACCEPT",
        "deny" => "DROP",
        "reject" => "REJECT",
        a => return Err(invalid(format!("Invalid action: {a}"))),
    };
    let one = |f: &Form| -> Result<Vec<String>> {
        let mut w: Vec<String> = vec![];
        let mut put = |k: &str, v: &str| {
            if !v.is_empty() {
                w.extend([k.to_string(), v.to_string()]);
            }
        };
        let out = matches!(g.hook.as_str(), "output" | "postrouting");
        put(if out { "-o" } else { "-i" }, &f.interface);
        put(if out { "-i" } else { "-o" }, &f.interface_out);
        put("-p", &f.proto);
        put("-s", &f.source);
        put("-d", &f.destination);
        for (key, p) in [("port", ports(&f.port)?), ("source", ports(&f.source_port)?)] {
            let flag = if key == "port" { "--dport" } else { "--sport" };
            if p.len() > 1 {
                put("-m", "multiport");
                put(&format!("{flag}s"), &joined(&p, ':', ","));
            } else {
                put(flag, &joined(&p, ':', ","));
            }
        }
        if !f.comment.is_empty() {
            put("-m", "comment");
            put("--comment", &f.comment);
        }
        put("-j", action);
        Ok(w)
    };
    form.by_proto().iter().map(one).collect()
}

pub(super) fn plan(group: Option<&Group>, change: &Change) -> Result<Plan> {
    let g = group.ok_or_else(|| invalid("iptables has no switch. Its policies decide what happens by default"))?;
    let tool = if g.family == "ip6" { "ip6tables" } else { "iptables" };
    let command = |verb: &[&str], rest: &[String]| {
        let all = [tool, "-t", &g.table].into_iter().chain(verb.iter().copied()).chain(rest.iter().map(String::as_str));
        all.map(q).collect::<Vec<_>>().join(" ")
    };
    let insert = |at: Option<usize>, len: usize, new: &[Vec<String>]| -> Vec<String> {
        let at = place_of(at, len);
        let one = |(i, w): (usize, &Vec<String>)| match at {
            Some(at) => command(&["-I", &g.name, &(at + i + 1).to_string()], w),
            None => command(&["-A", &g.name], w),
        };
        new.iter().enumerate().map(one).collect()
    };
    let delete = |i: usize| command(&["-D", &g.name, &(i + 1).to_string()], &[]);
    let len = g.rules.len();
    let run = match change {
        Change::Add { at, rule, .. } => insert(*at, len, &written(g, rule)?),
        // The new one is in place before the old one goes.
        Change::Replace { index, rule, .. } => {
            let new = written(g, rule)?;
            let mut run = insert(Some(*index), len, &new);
            run.push(delete(index + new.len()));
            run
        }
        Change::Remove { index, .. } => vec![delete(*index)],
        Change::Move { index, to, .. } => {
            let mut run = vec![delete(*index)];
            run.extend(insert(Some(*to), len - 1, &[words(&g.rules[*index].text)?]));
            run
        }
        Change::Policy { value, .. } => vec![command(&["-P", &g.name, value], &[])],
        _ => return Err(invalid("iptables does not have that")),
    };
    // A position is only good for the rules that were seen: fail2ban and others add theirs at any time.
    let seen: Vec<String> = g.rules.iter().map(|r| format!("-A {} {}", g.name, r.text).trim_end().into()).collect();
    let check = format!(
        "[ \"$({tool}-save -t {} | grep -E -e {} | sed 's/ *$//')\" = {} ] || stop 86",
        q(&g.table),
        q(&format!("^-A {}( |$)", g.name)),
        q(&seen.join("\n"))
    );
    // Only the table that changes, so what Docker and fail2ban do in the others meanwhile is not lost.
    Ok(Plan {
        backup: format!("{tool}-save -t {} > \"$old/{tool}\"", q(&g.table)),
        check,
        run,
        undo: format!("{tool}-restore < \"$old/{tool}\""),
        saved: false,
    })
}

pub(super) const PERSIST: &str = r#"
if has netfilter-persistent; then
  for f in "$etc/iptables/rules.v4" "$etc/iptables/rules.v6"; do if [ -f "$f" ]; then keep "$f" || exit 1; fi; done
  netfilter-persistent save >&2 || exit 1; echo netfilter-persistent; exit 0; fi
for r in "$etc/iptables/rules.v4 $etc/iptables/rules.v6" "$etc/sysconfig/iptables $etc/sysconfig/ip6tables" "$etc/iptables/iptables.rules $etc/iptables/ip6tables.rules" "$etc/iptables/rules-save $etc/iptables/rules6-save"; do
  a=${r% *}; e=${r#* }
  if [ -f "$a" ]; then
    keep "$a" && iptables-save > "$a" || exit 1
    if [ -f "$e" ]; then keep "$e" && ip6tables-save > "$e" || exit 1; fi
    echo "$a"; exit 0
  fi
done
echo "This server has nothing that loads the rules when it starts. In Debian and Ubuntu, install iptables-persistent" >&2; exit 81"#;
