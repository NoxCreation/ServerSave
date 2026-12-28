//! ufw. Its rules are read from the lines that it leaves for itself in user.rules, which have every field.
use super::*;

const TUPLE: &str = "### tuple ### ";
const ANY: [&str; 2] = ["0.0.0.0/0", "::/0"];

/// `### tuple ### ACTION PROTO DPORT DST SPORT SRC [DAPP SAPP] DIRECTION[_IF[!out_IF]] [comment=HEX]`
fn tuple(line: &str, v6: bool) -> Option<Rule> {
    let line = line.strip_prefix(TUPLE)?;
    let (line, comment) = line.split_once(" comment=").unwrap_or((line, ""));
    let p: Vec<&str> = line.split_whitespace().collect();
    if !matches!(p.len(), 6..=9) {
        return None;
    }
    let (route, action) = match p[0].split_once(':') {
        Some((_, a)) => (true, a),
        None => (false, p[0]),
    };
    let (action, log) = action.split_once('_').unwrap_or((action, ""));
    let any = |s: &str| if s == "any" || ANY.contains(&s) { String::new() } else { s.to_string() };
    let app = |i: usize| match p.get(i) {
        Some(a) if p.len() >= 8 && *a != "-" => Some(a.replace("%20", " ")),
        _ => None,
    };
    let way = if p.len() % 2 == 1 { p[p.len() - 1] } else { "in" };
    let mut f = Form {
        action: action.into(),
        direction: if route { "route" } else { way.split('_').next()? }.into(),
        proto: any(p[1]),
        port: any(p[2]).replace(':', "-"),
        destination: any(p[3]),
        source_port: any(p[4]).replace(':', "-"),
        source: any(p[5]),
        comment: hex(comment),
        ..Default::default()
    };
    for one in way.split('!') {
        match one.split_once('_') {
            Some(("in", i)) => f.interface = i.into(),
            // Without a route there is only one, and the direction says which.
            Some(("out", i)) if route => f.interface_out = i.into(),
            Some(("out", i)) => f.interface = i.into(),
            _ => {}
        }
    }
    if app(6).is_some() || app(7).is_some() {
        f.proto = String::new();
        f.port = app(6).unwrap_or_default();
        f.source_port = app(7).unwrap_or_default();
    }
    let family = if v6 { "ip6" } else { "ip" };
    Some(Rule { text: String::new(), form: f, extra: log.into(), family: family.into(), ..Default::default() })
}

fn hex(s: &str) -> String {
    let s = s.trim();
    let bytes = (0..s.len() / 2).filter_map(|i| u8::from_str_radix(s.get(i * 2..i * 2 + 2)?, 16).ok()).collect();
    String::from_utf8(bytes).unwrap_or_default()
}

/// The words that make ufw write the same rule again.
fn spec(f: &Form, log: &str) -> Vec<String> {
    let mut w: Vec<String> = vec![];
    let mut put = |s: &[&str]| w.extend(s.iter().map(|s| s.to_string()));
    if f.direction == "route" {
        put(&["route"]);
    }
    put(&[&f.action]);
    match (f.direction.as_str(), f.interface.as_str(), f.interface_out.as_str()) {
        ("route", i, o) => {
            if !i.is_empty() {
                put(&["in", "on", i]);
            }
            if !o.is_empty() {
                put(&["out", "on", o]);
            }
        }
        (way, "", _) => put(&[if way == "out" { "out" } else { "in" }]),
        (way, i, _) => put(&[if way == "out" { "out" } else { "in" }, "on", i]),
    }
    if !log.is_empty() {
        put(&[log]);
    }
    if !f.proto.is_empty() {
        put(&["proto", &f.proto]);
    }
    // An address of one family is what makes a rule that is only for it, and one written in the form decides.
    let addresses = [&f.source, &f.destination];
    let any = match f.family.as_str() {
        "" => "any",
        _ if addresses.iter().any(|a| a.contains(':')) => ANY[1],
        _ if addresses.iter().any(|a| a.contains('.')) => ANY[0],
        "ip" => ANY[0],
        "ip6" => ANY[1],
        _ => "any",
    };
    for (word, address, port) in [("from", &f.source, &f.source_port), ("to", &f.destination, &f.port)] {
        put(&[word, if address.is_empty() { any } else { address }]);
        if port.starts_with(|c: char| c.is_ascii_digit()) {
            put(&["port", &port.replace('-', ":")]);
        } else if !port.is_empty() {
            put(&["app", port]);
        }
    }
    if !f.comment.is_empty() {
        put(&["comment", &f.comment]);
    }
    w
}

/// Written so that `words` reads the same again.
fn line(words: &[String]) -> String {
    let plain = |w: &String| !w.is_empty() && w.chars().all(|c| c.is_alphanumeric() || "./:,-_+@".contains(c));
    let one =
        |w: &String| if plain(w) { w.clone() } else { format!("\"{}\"", w.replace('\\', "\\\\").replace('"', "\\\"")) };
    words.iter().map(one).collect::<Vec<_>>().join(" ")
}

fn setting(text: &str, name: &str) -> String {
    let found = text.lines().filter_map(|l| l.trim().strip_prefix(name)?.strip_prefix('=')).next_back();
    found.unwrap_or("").trim().trim_matches(['"', '\'']).to_string()
}

pub(super) fn read(said: &HashMap<&str, String>) -> Option<Tool> {
    let status = said.get("ufw")?;
    let get = |k: &str| said.get(k).map(String::as_str).unwrap_or("");
    let active = status.lines().any(|l| l.trim() == "Status: active");
    let defaults = get("default/ufw");
    let both = setting(defaults, "IPV6") != "no";
    let mut rules: Vec<Rule> = vec![];
    for (i, mut r) in get("ufw/user.rules").lines().filter_map(|l| tuple(l, false)).enumerate() {
        r.text = line(&spec(&r.form, &r.extra));
        match rules.iter_mut().find(|x| x.text == r.text) {
            Some(x) => x.v4.push(i),
            None => rules.push(Rule { v4: vec![i], ..r }),
        }
    }
    // The two halves of a rule are one only while both lists keep the same order. ufw can leave them in
    // different places, and then each one must be seen where it is.
    let (mut next, mut waiting) = (0, vec![]);
    for (i, mut r) in get("ufw/user6.rules").lines().filter_map(|l| tuple(l, true)).enumerate() {
        let same = |x: &Rule| x.form == r.form && x.extra == r.extra;
        if let Some(x) = rules.iter_mut().chain(&mut waiting).find(|x| !x.v6.is_empty() && same(x)) {
            x.v6.push(i);
            continue;
        }
        if let Some(at) = rules.iter().skip(next).position(same).map(|n| n + next) {
            rules[at].family = String::new();
            rules[at].v6.push(i);
            next = at + 1 + waiting.len();
            rules.splice(at..at, waiting.drain(..));
        } else {
            r.v6.push(i);
            waiting.push(r);
        }
    }
    rules.append(&mut waiting);
    for r in &mut rules {
        // Without IPv6 there is nothing to tell apart.
        r.form.family = if both { r.family.clone() } else { String::new() };
        r.text = line(&spec(&r.form, &r.extra));
    }
    let policy = |id: &str, name: &str| Policy {
        id: id.into(),
        value: match setting(defaults, name).as_str() {
            "ACCEPT" => "allow",
            "REJECT" => "reject",
            _ => "deny",
        }
        .into(),
        options: ["allow", "deny", "reject"].map(String::from).to_vec(),
    };
    let group = Group {
        id: "rules".into(),
        policies: vec![
            policy("incoming", "DEFAULT_INPUT_POLICY"),
            policy("outgoing", "DEFAULT_OUTPUT_POLICY"),
            policy("routed", "DEFAULT_FORWARD_POLICY"),
        ],
        rules,
        ordered: true,
        editable: true,
        used: true,
        ..Default::default()
    };
    Some(Tool {
        kind: Kind::Ufw,
        active,
        in_charge: active,
        switch: true,
        logging: setting(get("ufw/ufw.conf"), "LOGLEVEL"),
        groups: vec![group],
        raw: format!(
            "{status}\n# /etc/default/ufw\n{defaults}\n# /etc/ufw/user.rules\n{}\n# /etc/ufw/user6.rules\n{}",
            get("ufw/user.rules"),
            get("ufw/user6.rules")
        ),
        tables: vec![],
    })
}

fn written(rule: &Written) -> Result<Vec<Vec<String>>> {
    let all = match rule {
        Written::Text { text } => vec![words(text)?],
        Written::Form { form } => {
            let f = form.tidy()?;
            if !matches!(f.direction.as_str(), "in" | "out" | "route") {
                return Err(invalid("Choose whether it is for incoming or outgoing traffic"));
            }
            // A name instead of a number is an application profile of ufw.
            let mut several = false;
            for p in [&f.port, &f.source_port] {
                if p.starts_with(|c: char| c.is_ascii_digit()) {
                    several |= ports(p)?.len() > 1 || p.contains(['-', ':']);
                } else if !p.chars().all(|c| c.is_alphanumeric() || " ._-".contains(c)) {
                    return Err(invalid(format!("Invalid port: {p}")));
                }
            }
            let all = if several { f.by_proto() } else { vec![f] };
            all.iter().map(|f| spec(f, "")).collect()
        }
    };
    for w in &all {
        let first = w.iter().find(|w| *w != "route").map(String::as_str).unwrap_or("");
        // Anything else, such as `reset`, is not a rule.
        if !matches!(first, "allow" | "deny" | "reject" | "limit") || w.iter().any(|w| w.starts_with("--")) {
            return Err(invalid("A rule starts with allow, deny, reject or limit"));
        }
    }
    Ok(all)
}

/// ufw says that all went well even when it skipped the rule, for example because the kernel cannot limit.
const DONE: &str = r#" && grep -qvE '^(WARN|Skipping|Could not|$)' "$d/out""#;

fn command(verb: &[&str], rule: &[String]) -> String {
    let (route, rest) = match rule.split_first() {
        Some((r, rest)) if r == "route" => (Some("route"), rest),
        _ => (None, rule),
    };
    let all = ["ufw"].into_iter().chain(route).chain(verb.iter().copied()).chain(rest.iter().map(String::as_str));
    all.map(q).collect::<Vec<_>>().join(" ") + DONE
}

/// Whether a written rule is only for IPv6 or only for IPv4, and the places where it says `any`.
fn sides(rule: &[String]) -> (Option<bool>, Vec<usize>) {
    let end = rule.iter().position(|w| w == "comment").unwrap_or(rule.len());
    let mut all = (0..end).filter(|i| *i > 0 && matches!(rule[i - 1].as_str(), "from" | "to")).peekable();
    let only = all.clone().find_map(|i| six(&rule[i]).ok());
    (only, all.by_ref().filter(|i| rule[*i] == "any").collect())
}

/// Puts new rules at a position. ufw counts the IPv4 rules first and then the IPv6 ones, and by itself it
/// sends the IPv6 half of a rule to the end of its list, so each half is placed on its own.
fn insert(rules: &[&Rule], at: Option<usize>, new: &[Vec<String>], both: bool) -> Result<Vec<String>> {
    let Some(at) = place_of(at, rules.len()) else { return Ok(new.iter().map(|w| command(&[], w)).collect()) };
    let (mut four, mut sixes) = (vec![], vec![]);
    for w in new {
        match sides(w) {
            (Some(true), _) => sixes.push(w.clone()),
            (None, any) if both => {
                if any.is_empty() {
                    return Err(invalid(
                        "To choose its place write the rule complete, such as: allow proto tcp from any to any port 80",
                    ));
                }
                for (list, address) in [(&mut four, ANY[0]), (&mut sixes, ANY[1])] {
                    let mut half = w.clone();
                    any.iter().for_each(|i| half[*i] = address.into());
                    list.push(half);
                }
            }
            _ => four.push(w.clone()),
        }
    }
    let fours: usize = rules.iter().map(|r| r.v4.len()).sum();
    let mut run = vec![];
    // The IPv6 ones first: they do not change the numbers of the others.
    for (list, before, count) in [(sixes, fours, (|r| r.v6.len()) as fn(&Rule) -> usize), (four, 0, |r| r.v4.len())] {
        if rules[at..].iter().any(|r| count(r) > 0) {
            let n = before + 1 + rules[..at].iter().map(|r| count(r)).sum::<usize>();
            // Each one goes in front of the previous one.
            run.extend(list.iter().rev().map(|w| command(&["insert", &n.to_string()], w)));
        } else {
            run.extend(list.iter().map(|w| command(&[], w)));
        }
    }
    Ok(run)
}

pub(super) fn plan(tool: &Tool, group: Option<&Group>, change: &Change, ssh_port: u16) -> Result<Plan> {
    let rules: Vec<&Rule> = group.map(|g| g.rules.iter().collect()).unwrap_or_default();
    let without = |i: usize| rules.iter().enumerate().filter(|(n, _)| *n != i).map(|(_, r)| *r).collect::<Vec<_>>();
    let delete = |i: usize| -> Result<String> { Ok(command(&["delete"], &words(&rules[i].text)?)) };
    let both = setting(&tool.raw, "IPV6") != "no";
    let run = match change {
        Change::Add { at, rule, .. } => insert(&rules, *at, &written(rule)?, both)?,
        Change::Replace { index, rule, .. } => {
            let mut run = vec![delete(*index)?];
            run.extend(insert(&without(*index), Some(*index), &written(rule)?, both)?);
            run
        }
        Change::Remove { index, .. } => vec![delete(*index)?],
        Change::Move { index, to, .. } => {
            let (left, one) = (without(*index), rules[*index]);
            // Changing places with a rule of the other version of IP changes nothing.
            let meets = |r: &&Rule| !r.v4.is_empty() && !one.v4.is_empty() || !r.v6.is_empty() && !one.v6.is_empty();
            let mut to = (*to).min(left.len());
            let crossed = |to: usize| left[to.min(*index)..to.max(*index)].iter().any(meets);
            while !crossed(to) && to != 0 && to != left.len() {
                if to < *index {
                    to -= 1;
                } else {
                    to += 1;
                }
            }
            if !crossed(to) {
                return Err(invalid("The other rules are for the other version of IP, so the order does not matter"));
            }
            let mut run = vec![delete(*index)?];
            run.extend(insert(&left, Some(to), &[words(&one.text)?], both)?);
            run
        }
        Change::Policy { id, value, .. } => vec![format!("ufw default {} {}", q(value), q(id))],
        Change::Logging { level } => {
            if !["off", "low", "medium", "high", "full"].contains(&level.as_str()) {
                return Err(invalid(format!("Invalid level: {level}")));
            }
            vec![format!("ufw logging {level}")]
        }
        Change::Power { on: false } => vec!["ufw --force disable".into()],
        Change::Power { on: true } => {
            let open = |r: &Rule| {
                let f = &r.form;
                let port = f.port.is_empty()
                    || ports(&f.port).is_ok_and(|p| p.iter().any(|(a, b)| (*a..=*b).contains(&ssh_port)));
                matches!(f.action.as_str(), "allow" | "limit")
                    && f.direction == "in"
                    && f.source.is_empty()
                    && f.interface.is_empty()
                    && f.destination.is_empty()
                    && f.source_port.is_empty()
                    && matches!(f.proto.as_str(), "" | "tcp")
                    && port
            };
            let mut run = vec![];
            if !tool.groups.iter().flat_map(|g| &g.rules).any(open) {
                run.push(format!("ufw allow {ssh_port}/tcp comment SSH"));
            }
            run.push("ufw --force enable".into());
            run
        }
    };
    let copy = r#"cp -p "$old"/ufw/*.rules "$old/ufw/ufw.conf" "$etc/ufw/" && cp -p "$old/default" "$etc/default/ufw""#;
    let undo = if tool.active {
        format!("{copy} || exit 1\nufw reload || {{ ufw --force disable; {copy} && ufw --force enable; }}")
    } else {
        format!("ufw --force disable && {copy} || exit 1\n{LIVE_BACK}\n[ $bad = 0 ]")
    };
    let mut check = String::new();
    if group.is_some() {
        // Positions are only good for the rules that were seen.
        let seen: Vec<&str> = tool.raw.lines().filter(|l| l.starts_with(TUPLE)).collect();
        check = format!(
            r#"[ "$(cat "$etc/ufw/user.rules" "$etc/ufw/user6.rules" 2>/dev/null | grep '^{TUPLE}')" = {} ] || stop 86"#,
            q(&seen.join("\n"))
        );
    }
    let backup = format!(
        r#"cp -a "$etc/ufw" "$old/ufw" && cp -p "$etc/default/ufw" "$old/default" || exit 1; {}"#,
        if tool.active { "" } else { LIVE }
    );
    Ok(Plan { backup, check, run, undo, saved: true })
}
