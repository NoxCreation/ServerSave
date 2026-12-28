use super::*;

fn said(all: &[(&'static str, &str)]) -> HashMap<&'static str, String> {
    all.iter().map(|(k, v)| (*k, v.to_string())).collect()
}
fn form(action: &str, proto: &str, port: &str, source: &str) -> Form {
    Form {
        action: action.into(),
        direction: "in".into(),
        proto: proto.into(),
        port: port.into(),
        source: source.into(),
        ..Default::default()
    }
}
fn add(at: Option<usize>, form: Form) -> Change {
    Change::Add { group: String::new(), seal: String::new(), at, rule: Written::Form { form } }
}
fn text(t: &str) -> Change {
    Change::Add { group: String::new(), seal: String::new(), at: None, rule: Written::Text { text: t.into() } }
}
fn moved(index: usize, to: usize) -> Change {
    Change::Move { group: String::new(), seal: String::new(), index, to }
}

const RULES: &str = "\
### tuple ### allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 in comment=6d79207373
### tuple ### deny any any 0.0.0.0/0 any 1.2.3.4 in
### tuple ### allow tcp 80,443 0.0.0.0/0 any 0.0.0.0/0 Nginx%20Full - in
### tuple ### route:allow_log tcp 8000:8100 10.0.0.2 any 0.0.0.0/0 in_eth0!out_docker0
";
const RULES6: &str = "\
### tuple ### allow tcp 22 ::/0 any ::/0 in comment=6d79207373
### tuple ### allow tcp 80,443 ::/0 any ::/0 Nginx%20Full - in
### tuple ### reject udp 53 ::/0 any ::/0 out_eth0
";

#[test]
fn ufw_keeps_every_field_and_counts_as_ufw_does() {
    let t = ufw::read(&said(&[
        ("ufw", "Status: active\n"),
        ("ufw/user.rules", RULES),
        ("ufw/user6.rules", RULES6),
        ("default/ufw", "IPV6=yes\nDEFAULT_INPUT_POLICY=\"DROP\"\nDEFAULT_OUTPUT_POLICY=\"ACCEPT\"\nDEFAULT_FORWARD_POLICY=\"REJECT\"\n"),
        ("ufw/ufw.conf", "ENABLED=yes\nLOGLEVEL=low\n"),
    ]))
    .unwrap();
    let g = &t.groups[0];
    assert!(t.active && t.logging == "low");
    assert_eq!(g.policies.iter().map(|p| p.value.as_str()).collect::<Vec<_>>(), ["deny", "allow", "reject"]);
    assert_eq!(
        g.rules.iter().map(|r| r.text.as_str()).collect::<Vec<_>>(),
        [
            "allow in proto tcp from any to any port 22 comment \"my ss\"",
            "deny in from 1.2.3.4 to 0.0.0.0/0",
            "allow in from any to any app \"Nginx Full\"",
            "route allow in on eth0 out on docker0 log proto tcp from 0.0.0.0/0 to 10.0.0.2 port 8000:8100",
            "reject out on eth0 proto udp from ::/0 to ::/0 port 53",
        ]
    );
    assert_eq!(g.rules.iter().map(|r| r.family.as_str()).collect::<Vec<_>>(), ["", "ip", "", "ip", "ip6"]);
    assert_eq!(g.rules[3].form.port, "8000-8100");
    let run = |c: &Change| {
        let line = |l: &String| l.split(" && ").next().unwrap().replace('\'', "");
        ufw::plan(&t, Some(g), c, 22).map(|p| p.run.iter().map(line).collect::<Vec<_>>().join("\n"))
    };
    assert_eq!(
        run(&add(None, form("allow", "tcp", "3000", ""))).unwrap(),
        "ufw allow in proto tcp from any to any port 3000"
    );
    assert_eq!(
        run(&add(Some(1), form("allow", "", "53", "10.0.0.0/8"))).unwrap(),
        "ufw insert 2 allow in from 10.0.0.0/8 to any port 53"
    );
    // Four IPv4 rules come before the IPv6 ones.
    assert_eq!(
        run(&add(Some(2), form("deny", "", "", "2001:db8::1"))).unwrap(),
        "ufw insert 6 deny in from 2001:db8::1 to any"
    );
    assert_eq!(
        run(&moved(3, 0)).unwrap(),
        "ufw route delete allow in on eth0 out on docker0 log proto tcp from 0.0.0.0/0 to 10.0.0.2 port 8000:8100\n\
         ufw route insert 1 allow in on eth0 out on docker0 log proto tcp from 0.0.0.0/0 to 10.0.0.2 port 8000:8100"
    );
    // ufw needs one protocol for several ports.
    assert_eq!(run(&add(None, form("deny", "", "1-9", ""))).unwrap().lines().count(), 2);
    for bad in ["reset", "--force reset", "allow 22 --force", "", "allow \"22"] {
        assert!(run(&text(bad)).is_err(), "{bad}");
    }
    // Nobody is locked out by turning it on.
    let on = |port| ufw::plan(&t, None, &Change::Power { on: true }, port).unwrap().run;
    assert_eq!(on(22), ["ufw --force enable"]);
    assert_eq!(on(2222), ["ufw allow 2222/tcp comment SSH", "ufw --force enable"]);
}

const SAVE: &str = "\
*nat
:PREROUTING ACCEPT [1:2]
:DOCKER - [0:0]
-A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER
COMMIT
*filter
:INPUT DROP [5:10]
:DOCKER-USER - [0:0]
:f2b-sshd - [0:0]
-A INPUT -p tcp -m tcp --dport 22 -m comment --comment \"a \\\"b\\\" c\" -j ACCEPT
-A INPUT -s 10.0.0.5/32 ! -i eth0 -p tcp -m multiport --dports 80,8000:8100 -j DROP
-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
COMMIT
";

#[test]
fn iptables_shows_what_a_rule_does_and_hides_nothing() {
    let t = iptables::read(&said(&[("iptables", SAVE)])).unwrap();
    let find = |n: &str| t.groups.iter().find(|g| g.name == n).unwrap();
    assert!(t.in_charge && find("DOCKER-USER").editable && !find("DOCKER").editable && !find("f2b-sshd").editable);
    let g = find("INPUT");
    assert_eq!(g.policies[0].value, "DROP");
    let [a, b, c] = &g.rules[..] else { panic!() };
    assert_eq!((a.form.port.as_str(), a.form.comment.as_str(), a.extra.as_str()), ("22", "a \"b\" c", ""));
    assert_eq!(
        (b.form.source.as_str(), b.form.interface.as_str(), b.form.port.as_str(), b.extra.as_str()),
        ("10.0.0.5", "!eth0", "80,8000-8100", "!")
    );
    assert_eq!((c.form.action.as_str(), c.extra.as_str()), ("allow", "-m conntrack --ctstate RELATED,ESTABLISHED"));
    let run = |c: &Change| iptables::plan(Some(g), c).map(|p| p.run);
    let both = run(&add(Some(1), form("allow", "", "53,80", ""))).unwrap();
    assert_eq!(
        both[0],
        "'iptables' '-t' 'filter' '-I' 'INPUT' '2' '-p' 'tcp' '-m' 'multiport' '--dports' '53,80' '-j' 'ACCEPT'"
    );
    assert!(both[1].contains("'3' '-p' 'udp'"), "{both:?}");
    let swap = run(&moved(0, 1)).unwrap();
    assert!(
        swap[0].ends_with("'-D' 'INPUT' '1'") && swap[1].contains("'2'") && swap[1].contains("'a \"b\" c'"),
        "{swap:?}"
    );
    assert!(run(&add(None, form("allow", "", "", "::1"))).is_err());
    for bad in ["-F", "-t nat -j ACCEPT", "--flush", "-A INPUT -j ACCEPT", "-tnat -j DROP", "", "-j ACCEPT\n-F"] {
        assert!(run(&text(bad)).is_err(), "{bad}");
    }
    assert!(run(&text("-p tcp -m conntrack --ctstate NEW --dport 80 -j ACCEPT")).is_ok());
}

const NFT: &str = "\
table ip filter { # handle 1
	chain INPUT { # handle 1
		type filter hook input priority filter; policy accept;
		tcp dport 22 counter packets 0 bytes 0 accept # handle 2
	}
}
table inet filter { # handle 2
	set bad { # handle 9
		type ipv4_addr
	}

	chain input { # handle 1
		type filter hook input priority filter; policy drop;
		ct state established,related accept # handle 4
		iifname \"eth0\" ip saddr 10.0.0.0/8 tcp dport { 80, 443 } counter packets 7 bytes 9 accept comment \"web x\" # handle 5
		ip saddr != 1.2.3.4 drop # handle 6
	}
}
";

#[test]
fn nftables_uses_handles_and_leaves_other_tables_alone() {
    let t = nft::read(&said(&[("nft", NFT)])).unwrap();
    assert!(t.in_charge && t.groups.len() == 1);
    let g = &t.groups[0];
    assert_eq!((g.id.as_str(), g.hook.as_str(), g.policies[0].value.as_str()), ("inet filter input", "input", "drop"));
    let f = &g.rules[1].form;
    assert_eq!(
        (f.port.as_str(), f.interface.as_str(), f.comment.as_str(), g.rules[1].extra.as_str()),
        ("80,443", "eth0", "web x", "")
    );
    assert!(!g.rules[2].extra.is_empty() && g.rules[0].extra == "ct state established,related");
    let run = |c: &Change| nft::plan(Some(g), c).map(|p| p.run.join(""));
    let new = run(&add(Some(1), form("allow", "", "53", "::1"))).unwrap();
    assert!(
        new.contains(
            "insert rule inet filter input position 5 ip6 saddr ::1 meta l4proto { tcp, udp } th dport 53 accept"
        ),
        "{new}"
    );
    let last = run(&moved(1, 2)).unwrap();
    assert!(
        last.contains("add rule inet filter input iifname") && last.contains("delete rule inet filter input handle 5"),
        "{last}"
    );
    for bad in ["accept; flush ruleset", "accept\nflush ruleset", "accept comment \"x", "", "accept # x"] {
        assert!(run(&text(bad)).is_err(), "{bad}");
    }
    assert!(run(&text("tcp dport 80 accept comment \"a;b\"")).is_ok());
    let save = nft::persist(Some(&t)).unwrap();
    assert!(save.contains("'inet' 'filter'") && !save.contains("'ip' 'filter'"), "{save}");
}

const ZONES: &str = "\
block
  target: %%REJECT%%
  services:
public (active)
  target: default
  interfaces: eth0
  sources:
  services: ssh http
  ports: 8080/tcp 9000-9100/udp
  forward-ports:
	port=80:proto=tcp:toport=8080:toaddr=
  rich rules:
	rule family=\"ipv4\" source address=\"10.0.0.0/8\" port port=\"5432\" protocol=\"tcp\" accept
	rule service name=\"ftp\" log prefix=\"x y\" drop
";

#[test]
fn firewalld_changes_what_runs_and_what_is_saved() {
    let t = firewalld::read(&said(&[("firewalld", "running\n"), ("zone", "public\n"), ("zones", ZONES)])).unwrap();
    let g = &t.groups[0];
    assert!(t.active && g.name == "public" && g.used && !t.groups[1].used && !g.ordered);
    assert_eq!(
        g.rules.iter().map(|r| r.form.port.as_str()).collect::<Vec<_>>(),
        ["ssh", "http", "8080", "9000-9100", "5432", ""]
    );
    assert_eq!(g.rules[4].extra, "");
    assert!(!g.rules[5].extra.is_empty());
    let run = |c: &Change| firewalld::plan(&t, Some(g), c, 22).map(|p| p.run);
    let new = run(&add(None, form("allow", "tcp", "81", ""))).unwrap();
    assert_eq!(
        new,
        [
            "firewall-cmd --permanent '--zone=public' '--add-port=81/tcp'",
            "firewall-cmd '--zone=public' '--add-port=81/tcp'"
        ]
    );
    let rich = run(&add(None, form("deny", "", "", "10.0.0.9"))).unwrap();
    assert!(rich[0].contains(r#"--add-rich-rule=rule family="ipv4" source address="10.0.0.9" drop"#), "{rich:?}");
    let gone = run(&Change::Remove { group: String::new(), seal: String::new(), index: 4 }).unwrap();
    assert!(gone[1].contains("--remove-rich-rule=rule family="), "{gone:?}");
    for bad in ["--panic-on", "port", "port 80/tcp --x", "zone x"] {
        assert!(run(&text(bad)).is_err(), "{bad}");
    }
}

#[test]
fn reads_ports_of_docker_and_programs() {
    let docker = "web|0.0.0.0:80->80/tcp, [::]:80->80/tcp, 127.0.0.1:5432->5432/tcp, 9000/tcp\nx|\n";
    assert_eq!(published(docker), [Published { container: "web".into(), port: "80".into(), proto: "tcp".into() }]);
    let ss = "tcp   LISTEN 0      511    0.0.0.0:80  0.0.0.0:*    users:((\"nginx\",pid=1,fd=6))\ntcp LISTEN 0 1 [::]:80 [::]:* users:((\"nginx\",pid=1,fd=7))\nudp UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:*\n";
    let l = listening(ss);
    assert_eq!(l.len(), 2);
    assert_eq!((l[0].address.as_str(), l[0].port), ("127.0.0.53", 53));
    assert_eq!((l[1].address.as_str(), l[1].program.as_str()), ("", "nginx"));
}

#[test]
fn refuses_what_is_not_a_rule() {
    for (p, s) in [("0", ""), ("70000", ""), ("9-1", ""), ("80;x", ""), ("", "1.2.3"), ("", "1.2.3.4/33"), ("", "$(x)")]
    {
        let f = form("allow", "tcp", p, s);
        assert!(f.tidy().is_err() || ports(&f.port).is_err(), "{p} {s}");
    }
    let f = Form { destination: "::1".into(), ..form("allow", "", "", "1.2.3.4") };
    assert!(f.tidy().is_err());
    assert!(form("allow", "icmp", "80", "").tidy().is_err());
    assert_eq!(words(r#"a "b \"c" '' d'e'"#).unwrap(), ["a", "b \"c", "", "de"]);
}

#[test]
fn a_rule_for_one_version_of_ip_is_never_opened_for_both() {
    let edit = |g: &Group, index: usize| {
        let form = Form { comment: String::new(), ..g.rules[index].form.clone() };
        Change::Replace { group: String::new(), seal: String::new(), index, rule: Written::Form { form } }
    };
    let zones = "public (active)\n  target: default\n  rich rules:\n\trule family=\"ipv4\" port port=\"5432\" protocol=\"tcp\" accept\n";
    let t = firewalld::read(&said(&[("firewalld", "running"), ("zone", "public"), ("zones", zones)])).unwrap();
    let run = firewalld::plan(&t, Some(&t.groups[0]), &edit(&t.groups[0], 0), 22).unwrap().run;
    assert!(run[2].contains(r#"--add-rich-rule=rule family="ipv4" port port="5432""#), "{run:?}");
    let nft = "table inet a {\n\tchain input {\n\t\ttype filter hook input priority 0; policy accept;\n\t\tip6 nexthdr tcp accept # handle 3\n\t}\n}\n";
    let t = nft::read(&said(&[("nft", nft)])).unwrap();
    let run = nft::plan(Some(&t.groups[0]), &edit(&t.groups[0], 0)).unwrap().run;
    assert!(run[0].contains("meta nfproto ipv6 meta l4proto tcp accept"), "{run:?}");
}

#[test]
fn ufw_shows_both_lists_in_their_own_order() {
    // The IPv6 half of the first rule is the last one of its list.
    let rule = |port: &str, any: &str| format!("### tuple ### allow tcp {port} {any} any {any} in\n");
    let four: String = ["1", "2", "3"].map(|p| rule(p, "0.0.0.0/0")).concat();
    let sixes: String = ["2", "3", "1"].map(|p| rule(p, "::/0")).concat();
    let t = ufw::read(&said(&[
        ("ufw", "Status: active"),
        ("ufw/user.rules", &four),
        ("ufw/user6.rules", &sixes),
        ("default/ufw", "IPV6=yes"),
    ]))
    .unwrap();
    let g = &t.groups[0];
    let seen: Vec<_> = g.rules.iter().map(|r| (r.form.port.as_str(), r.family.as_str())).collect();
    assert_eq!(seen, [("1", "ip"), ("2", ""), ("3", ""), ("1", "ip6")]);
    let run = |c: &Change| ufw::plan(&t, Some(g), c, 22).map(|p| p.run.join("\n"));
    let new = run(&add(Some(1), form("deny", "tcp", "9", ""))).unwrap();
    assert!(new.contains("'insert' '4' 'deny'") && new.contains("'insert' '2' 'deny'"), "{new}");
    // It does not cross any rule of its own version.
    let only = ufw::read(&said(&[
        ("ufw", "Status: active"),
        ("ufw/user.rules", &rule("1", "0.0.0.0/0")),
        ("ufw/user6.rules", &rule("2", "::/0")),
    ]))
    .unwrap();
    assert!(ufw::plan(&only, Some(&only.groups[0]), &moved(0, 1), 22).is_err());
    let short = Change::Add {
        group: String::new(),
        seal: String::new(),
        at: Some(0),
        rule: Written::Text { text: "allow 80".into() },
    };
    assert!(run(&short).is_err());
}

#[test]
fn iptables_refuses_commands_cut_short_and_offers_the_filter() {
    let t =
        iptables::read(&said(&[("iptables", "*nat\n:PREROUTING ACCEPT\n-A PREROUTING -j RETURN\nCOMMIT\n")])).unwrap();
    let g = t.groups.iter().find(|g| g.table == "filter" && g.name == "INPUT").unwrap();
    for bad in
        ["--tabl nat -j ACCEPT", "--t=nat -j ACCEPT", "-vt nat -j ACCEPT", "--modprobe=/x -j ACCEPT", "-tnat -j DROP"]
            .into_iter()
            .chain(["--pol DROP", "-m policy --policy DROP"])
    {
        assert!(iptables::plan(Some(g), &text(bad)).is_err(), "{bad}");
    }
    for good in
        ["-p tcp --dport 80 -j ACCEPT", "--protocol tcp -m limit --limit 3/min -j LOG --log-prefix x", "-f -j DROP"]
            .into_iter()
            .chain(["-m policy --dir in --pol ipsec -j ACCEPT"])
    {
        assert!(iptables::plan(Some(g), &text(good)).is_ok(), "{good}");
    }
    let apart =
        "# Table `filter' is incompatible, use 'nft' tool.\n*nat\n:PREROUTING ACCEPT\n-A PREROUTING -j RETURN\n";
    let t = iptables::read(&said(&[("iptables", apart)])).unwrap();
    assert!(t.groups.iter().all(|g| g.table == "nat"));
}

/// An address that fail2ban blocks is running and not saved. Any other rule in that state still stops the change.
#[test]
fn blocked_addresses_do_not_stop_a_change() {
    let ban = r#"rule family="ipv4" source address="203.0.113.7" port port="22" protocol="tcp" reject type="icmp-port-unreachable""#;
    let own = r#"rule family="ipv4" source address="203.0.113.7" port port="22" protocol="tcp" accept"#;
    let bash = if cfg!(windows) { "C:/Program Files/Git/usr/bin/bash.exe" } else { "bash" };
    let refused = |fail2ban: bool, extra: &str| {
        let fake = r#"stop() { exit "$1"; }
firewall-cmd() { echo 'public (active)'; echo '  interfaces: eth0'; echo '  rich rules: '; [ "$1" = --permanent ] || printf '\t%s\n' "$extra"; }
"#;
        let out = std::process::Command::new(bash)
            .args([
                "-c",
                &format!("PATH=/usr/bin:$PATH\nfail2ban-client() {{ {fail2ban}; }}\n{fake}{}", firewalld::ALIKE),
            ])
            .env("extra", extra)
            .output()
            .unwrap();
        out.status.code() == Some(81)
    };
    assert!(!refused(true, ban));
    assert!(!refused(true, &ban.replace("ipv4", "ipv6").replace("icmp", "icmp6")));
    assert!(refused(true, own));
    assert!(refused(true, "rule family=\"ipv4\" source address=\"203.0.113.7\" reject"));
    // Nobody would put it back, so someone else wrote it.
    assert!(refused(false, ban) && !refused(false, ""));
}

/// Saved as one part of a longer change, what was saved comes back with it. Rules that nft refuses stop it.
#[test]
fn what_is_saved_in_a_change_goes_back_with_it() {
    let tools = vec![nft::read(&said(&[("nft", NFT)])).unwrap()];
    let now = Overview { tools, published: vec![], listening: vec![], ssh_port: 22 };
    assert!(saving(&now, Kind::Ufw, "true", 22).unwrap().is_none());
    let run = |when: &str, nft: &str, before: bool, port: u16| {
        let p = saving(&now, Kind::Nftables, when, port).unwrap().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("nftables.conf");
        if before {
            std::fs::write(&file, "# mine\n").unwrap();
        }
        let script = format!(
            "PATH=/usr/bin:$PATH\nhas() {{ command -v \"$1\" >/dev/null; }}\nkeep() {{ :; }}\nsystemctl() {{ return 1; }}\n\
             nft() {{ case \"$*\" in -c*) {nft} ;; '-s list table'*) echo LIVE ;; esac; }}\n\
             etc=.; old=./old; bad=0; mkdir old\n( :\n{}\n) || exit 9\n{{ {}; }} >/dev/null || echo refused\n\
             cat nftables.conf 2>/dev/null\necho ---\n{}\ncat nftables.conf 2>/dev/null; echo \"bad $bad\"",
            p.backup, p.run[0], p.undo
        );
        let bash = if cfg!(windows) { "C:/Program Files/Git/usr/bin/bash.exe" } else { "bash" };
        let out = std::process::Command::new(bash).args(["-c", &script]).current_dir(dir.path()).output().unwrap();
        String::from_utf8(out.stdout).unwrap()
    };
    let done = run("true", "true", true, 65000);
    assert!(done.contains("LIVE") && !done.contains("refused") && done.ends_with("---\n# mine\nbad 0\n"), "{done}");
    let new = run("true", "true", false, 65000);
    assert!(new.contains("LIVE") && new.ends_with("---\nbad 0\n"), "{new}");
    assert_eq!(run("true", "false", true, 65000), "refused\n# mine\n---\n# mine\nbad 0\n");
    assert_eq!(run("false", "true", true, 65000), "# mine\n---\n# mine\nbad 0\n");
    // Allowed now, but not after a restart.
    let port = run("false", "true", true, 22);
    assert!(port.contains("LIVE") && port.ends_with("---\n# mine\nbad 0\n"), "{port}");
}
