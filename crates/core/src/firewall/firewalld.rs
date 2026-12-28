//! firewalld. Every change goes to what is running and to what is saved, which are separate there.
use super::*;

const LISTS: [(&str, &str); 6] = [
    ("services", "service"),
    ("ports", "port"),
    ("protocols", "protocol"),
    ("source-ports", "source-port"),
    ("forward-ports", "forward-port"),
    ("icmp-blocks", "icmp-block"),
];

fn port(text: &str) -> (String, String) {
    let (p, proto) = text.split_once('/').unwrap_or((text, ""));
    (p.into(), proto.into())
}

/// `rule family="ipv4" source address="10.0.0.0/8" port port="80" protocol="tcp" accept`
fn rich(text: &str) -> Rule {
    let mut f = Form::default();
    let (mut extra, mut at, mut family): (Vec<String>, String, &str) = (vec![], String::new(), "");
    for w in words(text).unwrap_or_default() {
        match (at.as_str(), w.split_once('=')) {
            (_, Some(("family", v))) => family = if v == "ipv6" { "ip6" } else { "ip" },
            ("source", Some(("address", v))) => f.source = v.into(),
            ("destination", Some(("address", v))) => f.destination = v.into(),
            ("port", Some(("port", v))) => f.port = v.into(),
            ("port", Some(("protocol", v))) => f.proto = v.into(),
            ("source-port", Some(("port", v))) => f.source_port = v.into(),
            ("source-port", Some(("protocol", v))) => f.proto = v.into(),
            ("protocol", Some(("value", v))) => f.proto = v.into(),
            (_, Some(_)) => extra.push(w),
            (_, None) => match w.as_str() {
                "rule" => {}
                "accept" => f.action = "allow".into(),
                "drop" => f.action = "deny".into(),
                "reject" => f.action = "reject".into(),
                "source" | "destination" | "port" | "source-port" | "protocol" => at = w,
                _ => {
                    at = String::new();
                    extra.push(w);
                }
            },
        }
    }
    f.family = family.into();
    Rule { text: text.into(), form: f, extra: extra.join(" "), family: family.into(), ..Default::default() }
}

fn zones(text: &str, default: &str) -> Vec<Group> {
    let mut all: Vec<Group> = vec![];
    let mut in_rich = false;
    for l in text.lines().filter(|l| !l.trim().is_empty()) {
        if !l.starts_with([' ', '\t']) {
            in_rich = false;
            let name = l.split_whitespace().next().unwrap_or("");
            all.push(Group {
                id: name.into(),
                name: name.into(),
                used: l.contains("active") || name == default,
                editable: true,
                ..Default::default()
            });
            continue;
        }
        let Some(g) = all.last_mut() else { continue };
        let line = l.trim();
        if in_rich && line.starts_with("rule ") {
            g.rules.push(rich(line));
            continue;
        }
        let Some((key, value)) = line.split_once(':') else { continue };
        let value = value.trim();
        in_rich = key == "rich rules";
        match key {
            "target" => {
                g.policies.push(Policy {
                    id: "target".into(),
                    value: value.into(),
                    options: ["default", "ACCEPT", "%%REJECT%%", "DROP"].map(String::from).to_vec(),
                });
            }
            "interfaces" if !value.is_empty() => g.hook = value.into(),
            "sources" if !value.is_empty() => g.table = value.into(),
            _ => {}
        }
        if let Some((_, one)) = LISTS.iter().find(|(k, _)| *k == key) {
            for v in value.split_whitespace() {
                let mut f = Form { action: "allow".into(), ..Default::default() };
                let mut extra = String::new();
                match *one {
                    "port" => (f.port, f.proto) = port(v),
                    "source-port" => (f.source_port, f.proto) = port(v),
                    "protocol" => f.proto = v.into(),
                    "service" => f.port = v.into(),
                    _ => {
                        f.action = one.to_string();
                        extra = v.into();
                    }
                }
                g.rules.push(Rule { text: format!("{one} {v}"), form: f, extra, ..Default::default() });
            }
        }
    }
    all.sort_by_key(|g| !g.used);
    all
}

pub(super) fn read(said: &HashMap<&str, String>) -> Option<Tool> {
    let active = said.get("firewalld")?.trim() == "running";
    let get = |k: &str| said.get(k).map(String::as_str).unwrap_or("");
    Some(Tool {
        kind: Kind::Firewalld,
        active,
        in_charge: active,
        switch: true,
        logging: String::new(),
        groups: zones(get("zones"), get("zone").trim()),
        raw: get("zones").into(),
        tables: vec![],
    })
}

/// The option of firewall-cmd without `--add-` or `--remove-`.
fn option(text: &str) -> Result<String> {
    let text = text.trim();
    if text.starts_with("rule ") {
        words(text)?;
        return Ok(format!("rich-rule={text}"));
    }
    match text.split_once(' ') {
        Some((k, v)) if LISTS.iter().any(|(_, one)| *one == k) && !v.contains(char::is_whitespace) && !v.is_empty() => {
            Ok(format!("{k}={v}"))
        }
        _ => Err(invalid("Write for example: port 80/tcp, service http, or a rich rule that starts with rule")),
    }
}

fn written(rule: &Written) -> Result<Vec<String>> {
    let form = match rule {
        Written::Text { text } => return Ok(vec![option(text)?]),
        Written::Form { form } => form.tidy()?,
    };
    if !form.interface.is_empty() || !form.interface_out.is_empty() || !form.comment.is_empty() {
        return Err(invalid(
            "firewalld does not have notes or interfaces in its rules. The zone decides the interface",
        ));
    }
    // A name instead of a number is a service, which already knows its ports.
    let service = !form.port.is_empty() && !form.port.starts_with(|c: char| c.is_ascii_digit());
    if service && !form.port.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c)) {
        return Err(invalid(format!("Invalid port: {}", form.port)));
    }
    let only = family(&form)?;
    let plain = form.action == "allow" && only.is_none() && form.source_port.is_empty();
    let action = match form.action.as_str() {
        "allow" => "accept",
        "deny" => "drop",
        "reject" => "reject",
        a => return Err(invalid(format!("Invalid action: {a}"))),
    };
    let mut start = String::from("rule");
    if let Some(six) = only {
        start += if six { " family=\"ipv6\"" } else { " family=\"ipv4\"" };
    }
    for (k, a) in [("source", &form.source), ("destination", &form.destination)] {
        if !a.is_empty() {
            start += &format!(" {k} address=\"{a}\"");
        }
    }
    if service {
        return option(&if plain {
            format!("service {}", form.port)
        } else {
            format!("{start} service name=\"{}\" {action}", form.port)
        })
        .map(|o| vec![o]);
    }
    let (to, from) = (ports(&form.port)?, ports(&form.source_port)?);
    if !to.is_empty() && !from.is_empty() {
        return Err(invalid("firewalld does not accept both ports in one rule"));
    }
    let mut all = vec![];
    for f in form.by_proto() {
        for p in to.iter().chain(&from) {
            let p = joined(&[*p], '-', "");
            all.push(if plain && from.is_empty() {
                format!("port {p}/{}", f.proto)
            } else {
                let k = if from.is_empty() { "port" } else { "source-port" };
                format!("{start} {k} port=\"{p}\" protocol=\"{}\" {action}", f.proto)
            });
        }
        if to.is_empty() && from.is_empty() {
            all.push(match (plain, f.proto.as_str()) {
                (true, "") => return Err(invalid("Choose a port, a protocol or an address")),
                (true, p) => format!("protocol {p}"),
                (false, "") => format!("{start} {action}"),
                (false, p) => format!("{start} protocol value=\"{p}\" {action}"),
            });
        }
    }
    all.iter().map(|t| option(t)).collect()
}

/// Loading everything again drops what is only running, which may be what lets someone in. The addresses that
/// fail2ban blocks are never saved: while it answers they do not count, and `BLOCK_AGAIN` puts them back. Without
/// it nobody would, so a rule like those belongs to someone else.
pub(super) const ALIKE: &str = r#"bans=; if fail2ban-client ping >/dev/null 2>&1; then bans="/^[[:space:]]*rule family=.* source address=.* port port=.* reject type=[\"']*icmp6*-port-unreachable[\"']*\$/d"; fi
zones() { firewall-cmd "$@" --list-all-zones 2>/dev/null | sed -e 's/ *([^()]*active[^()]*)$//' -e '/^ *interfaces:/d' -e "$bans" -e '/^[[:space:]]*$/d' | sort; }
[ "$(zones)" = "$(zones --permanent)" ] || { echo "Some rules of firewalld are running but not saved, and this change would lose them. Save them first with: firewall-cmd --runtime-to-permanent" >&2; stop 81; }"#;

/// fail2ban blocks again, from its own list, whoever was blocked. Without it the change is still good. It also
/// runs in the way back, which has none of the helpers of the other scripts.
const BLOCK_AGAIN: &str =
    "{ ! command -v systemctl >/dev/null 2>&1 || systemctl try-restart fail2ban >/dev/null 2>&1 || true; }";

pub(super) fn plan(tool: &Tool, group: Option<&Group>, change: &Change, ssh_port: u16) -> Result<Plan> {
    if !tool.active && !matches!(change, Change::Power { .. }) {
        return Err(invalid("firewalld is off. Turn it on to see and change its rules"));
    }
    let copy = r#"for f in "$etc"/firewalld/*/*.xml; do if [ -f "$f" ] && [ ! -f "$old${f#"$etc"}" ]; then rm -f "$f"; fi; done; cp -a "$old/firewalld/." "$etc/firewalld/""#;
    let files = r#"cp -a "$etc/firewalld" "$old/firewalld""#;
    let zone = q(&format!("--zone={}", group.map(|g| g.id.as_str()).unwrap_or("")));
    let (gone, new) = match change {
        Change::Add { rule, .. } => (vec![], written(rule)?),
        Change::Replace { index, rule, .. } => (vec![option(&group.unwrap().rules[*index].text)?], written(rule)?),
        Change::Remove { index, .. } => (vec![option(&group.unwrap().rules[*index].text)?], vec![]),
        Change::Policy { value, .. } => {
            let old = group.and_then(|g| g.policies.first()).map(|p| p.value.as_str()).unwrap_or("default");
            // The target exists only in what is saved, so everything is loaded again.
            let set = |v: &str| format!("firewall-cmd --permanent {zone} --set-target={}", q(v));
            return Ok(Plan {
                backup: files.into(),
                check: ALIKE.into(),
                run: vec![set(value), "firewall-cmd --reload".into(), BLOCK_AGAIN.into()],
                undo: format!("{} && firewall-cmd --reload && {BLOCK_AGAIN}", set(old)),
                saved: true,
            });
        }
        Change::Power { on: true } => {
            return Ok(Plan {
                backup: format!(
                    "{files} || exit 1; systemctl is-enabled firewalld > \"$old/enabled\" 2>/dev/null; {LIVE}"
                ),
                run: vec![
                    format!("firewall-offline-cmd --add-port={ssh_port}/tcp"),
                    "systemctl enable --now firewalld".into(),
                ],
                undo: format!(
                    "systemctl stop firewalld || exit 1\n\
                     if [ \"$(cat \"$old/enabled\")\" != enabled ]; then systemctl disable firewalld || bad=1; fi\n\
                     {{ {copy}; }} || bad=1\n{LIVE_BACK}\n[ $bad = 0 ]"
                ),
                saved: true,
                ..Default::default()
            })
        }
        Change::Power { on: false } => {
            return Ok(Plan {
                backup: format!(
                    "{files} || exit 1; systemctl is-enabled firewalld > \"$old/enabled\" 2>/dev/null; true"
                ),
                check: ALIKE.into(),
                run: vec!["systemctl disable --now firewalld".into()],
                undo: format!(
                    "if [ \"$(cat \"$old/enabled\")\" = enabled ]; then systemctl enable firewalld || bad=1; fi\n\
                     systemctl start firewalld && {BLOCK_AGAIN} && [ $bad = 0 ]"
                ),
                saved: true,
            })
        }
        Change::Move { .. } | Change::Logging { .. } => return Err(invalid("firewalld does not have that")),
    };
    let command = |scope: &str, verb: &str, option: &str| {
        format!("firewall-cmd {scope}{zone} {}", q(&format!("--{verb}-{option}")))
    };
    // First what is saved: if it is refused there, nothing that runs changed.
    let scopes = ["--permanent ", ""];
    let mut run = vec![];
    for (verb, all) in [("remove", &gone), ("add", &new)] {
        for o in all {
            run.extend(scopes.map(|s| command(s, verb, o)));
        }
    }
    // Each rule goes back to how it was, there or not, without loading everything again.
    let (mut backup, mut add, mut remove) = (format!("{files} || exit 1\n"), String::new(), String::new());
    for (n, o) in gone.iter().chain(&new).enumerate() {
        for (k, scope) in scopes.iter().enumerate() {
            let had = format!("\"$old/had-{n}-{k}\"");
            backup += &format!("if {}; then : > {had}; fi\n", command(scope, "query", o));
            add += &format!("if [ -e {had} ]; then {} || bad=1; fi\n", command(scope, "add", o));
            remove += &format!("if [ ! -e {had} ]; then {} || bad=1; fi\n", command(scope, "remove", o));
        }
    }
    Ok(Plan { backup, run, undo: format!("{add}{remove}[ $bad = 0 ]"), saved: true, ..Default::default() })
}
