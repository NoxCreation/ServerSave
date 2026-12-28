//! Changes to a firewall over a real OpenSSH server, and above all what happens when they cut the access.
mod common;
use common::*;
use serversave_core::{
    error::{AppError, Code, Result},
    firewall::{change, overview, persist, Change, Form, Group, Kind, Overview, Place, Written},
    secrets::MemorySecrets,
    ssh::{probe as host_key, Ssh},
};
use std::{fs, time::Duration};

async fn open(sshd: &Sshd) -> Ssh {
    let print = host_key("127.0.0.1", sshd.port).await.unwrap();
    Ssh::connect(&sshd.server(Some(print), vec![]), &MemorySecrets::default()).await.unwrap()
}
async fn again(sshd: &Sshd) -> Result<Ssh> {
    Ok(open(sshd).await)
}
async fn locked() -> Result<Ssh> {
    Err(AppError::new(Code::Network, "Connection timed out"))
}
fn group<'a>(o: &'a Overview, kind: Kind, id: &str) -> &'a Group {
    o.tools.iter().find(|t| t.kind == kind).unwrap().groups.iter().find(|g| g.id == id).unwrap()
}
fn text(t: &str) -> Written {
    Written::Text { text: t.into() }
}
fn form(action: &str, proto: &str, port: &str, source: &str) -> Written {
    let s = String::from;
    let form = Form {
        action: s(action),
        direction: s("in"),
        proto: s(proto),
        port: s(port),
        source: s(source),
        ..Default::default()
    };
    Written::Form { form }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_change_that_cuts_the_access_is_undone() {
    let sshd = Sshd::start();
    let bin = sshd.dir.path().join("bin");
    for tool in ["iptables", "iptables-save", "iptables-restore"] {
        fs::write(bin.join(tool), include_str!("fake-iptables.sh")).unwrap();
    }
    let ssh = open(&sshd).await;
    let place = Place { seconds: 8, ..Default::default() };
    let rules = || fs::read_to_string(sshd.dir.path().join("fw")).unwrap();
    // Only root can read a firewall.
    fs::write(bin.join("id"), "#!/bin/sh\necho 1000\n").unwrap();
    assert_eq!(overview(&ssh, 22, &place).await.err().unwrap().code, Code::Forbidden);
    fs::write(bin.join("id"), "#!/bin/sh\necho 0\n").unwrap();

    let input = "ip:filter:INPUT";
    let add = |o: &Overview, t: &str| Change::Add {
        group: input.into(),
        seal: group(o, Kind::Iptables, input).seal.clone(),
        at: None,
        rule: text(t),
    };
    let o = overview(&ssh, 22, &place).await.unwrap();
    let kept = change(&ssh, || again(&sshd), 22, Kind::Iptables, &add(&o, "-p tcp --dport 22 -j ACCEPT"), &place)
        .await
        .unwrap();
    assert!(kept.contains("-firewall"), "{kept}");
    assert_eq!(rules(), "-p tcp --dport 22 -j ACCEPT\n");
    // What the person was looking at is no longer what there is.
    let old = change(&ssh, || again(&sshd), 22, Kind::Iptables, &add(&o, "-j DROP"), &place).await;
    assert_eq!(old.err().unwrap().code, Code::Busy);

    // The server cannot be reached again: back at once.
    let o = overview(&ssh, 22, &place).await.unwrap();
    let cut = change(&ssh, locked, 22, Kind::Iptables, &add(&o, "-j DROP"), &place).await.err().unwrap();
    assert!(cut.code == Code::Undone && cut.detail.contains("timed out"), "{cut:?}");
    assert_eq!(rules(), "-p tcp --dport 22 -j ACCEPT\n");

    // The firewall refuses the second of two commands: the first one goes back too.
    let two = Change::Replace {
        group: input.into(),
        seal: group(&o, Kind::Iptables, input).seal.clone(),
        index: 0,
        rule: text("-p tcp --dport 9999 -j DROP"),
    };
    let e = change(&ssh, || again(&sshd), 22, Kind::Iptables, &two, &place).await.err().unwrap();
    assert!(e.code == Code::Invalid && e.detail.contains("refused"), "{e:?}");
    assert_eq!(rules(), "-p tcp --dport 22 -j ACCEPT\n");

    // ServerSave disappears in the middle: the server does it alone, and accepts nothing else meanwhile.
    let policy = Change::Policy {
        group: input.into(),
        seal: group(&o, Kind::Iptables, input).seal.clone(),
        id: "policy".into(),
        value: "DROP".into(),
    };
    let never = || async {
        tokio::time::sleep(Duration::from_secs(600)).await;
        locked().await
    };
    fs::write(bin.join("sleep"), "#!/bin/sh\nexec /usr/bin/sleep $(($1*3))\n").unwrap();
    let gone = tokio::time::timeout(Duration::from_secs(5), change(&ssh, never, 22, Kind::Iptables, &policy, &place));
    let long = Place { seconds: 60, ..place.clone() };
    let _ = gone.await;
    let policy_now = || fs::read_to_string(sshd.dir.path().join("fwpolicy")).unwrap();
    if policy_now().trim() == "DROP" {
        let o = overview(&ssh, 22, &place).await.unwrap();
        let busy = change(&ssh, || again(&sshd), 22, Kind::Iptables, &add(&o, "-j DROP"), &long).await;
        assert_eq!(busy.err().unwrap().code, Code::Busy);
    }
    // The clock of the server says that the time is over, but its watcher is slow and still counting.
    tokio::time::sleep(Duration::from_secs(5)).await;
    if policy_now().trim() == "DROP" {
        let o = overview(&ssh, 22, &place).await.unwrap();
        let busy = change(&ssh, || again(&sshd), 22, Kind::Iptables, &add(&o, "-j DROP"), &long).await;
        assert_eq!(busy.err().unwrap().code, Code::Busy);
    }
    let undone = || {
        let all = fs::read_dir(sshd.dir.path().join(".serversave-firewall")).into_iter().flatten().flatten();
        all.map(|e| e.path()).any(|d| d.join("undone").exists())
    };
    for _ in 0..80 {
        if undone() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    assert_eq!(policy_now().trim(), "ACCEPT");
    let o = overview(&ssh, 22, &place).await.unwrap();
    change(&ssh, || again(&sshd), 22, Kind::Iptables, &add(&o, "-j DROP"), &place).await.unwrap();
    assert_eq!(rules().lines().count(), 2);
    fs::remove_file(bin.join("sleep")).unwrap();

    // Another program adds a rule on top at the last moment: the position now belongs to another rule.
    let o = overview(&ssh, 22, &place).await.unwrap();
    let remove = |o: &Overview, index| Change::Remove {
        group: input.into(),
        seal: group(o, Kind::Iptables, input).seal.clone(),
        index,
    };
    let late = sshd.dir.path().join("late");
    fs::write(&late, "-s 198.51.100.9 -j DROP\n").unwrap();
    let e = change(&ssh, || again(&sshd), 22, Kind::Iptables, &remove(&o, 1), &place).await.err().unwrap();
    assert_eq!(e.code, Code::Busy);
    assert_eq!(rules(), "-s 198.51.100.9 -j DROP\n-p tcp --dport 22 -j ACCEPT\n-j DROP\n");

    // The way back fails: it must be said, and not taken for done.
    let o = overview(&ssh, 22, &place).await.unwrap();
    fs::write(sshd.dir.path().join("broken"), "").unwrap();
    let e = change(&ssh, locked, 22, Kind::Iptables, &remove(&o, 0), &place).await.err().unwrap();
    assert!(e.code == Code::Remote && e.detail.contains("could not be put back"), "{e:?}");
}

/// The `real_` tests need `FIREWALL_LINUX`, a program that runs `sh -c SCRIPT` as root in a Linux that can
/// be thrown away, with ufw, iptables and nft. It takes the place of the shell of the test server. They
/// share that Linux, so they run with `--test-threads 1`.
async fn real() -> (Sshd, Ssh, Place) {
    let shell = std::env::var("FIREWALL_LINUX").unwrap();
    let sshd = Sshd::start();
    fs::copy(shell, sshd.dir.path().join("bin/sh")).unwrap();
    let ssh = open(&sshd).await;
    (sshd, ssh, Place { seconds: 60, ..Default::default() })
}
fn list(o: &Overview, kind: Kind, id: &str) -> Vec<String> {
    group(o, kind, id).rules.iter().map(|r| r.text.clone()).collect()
}
macro_rules! tools {
    ($ssh:ident, $sshd:ident, $place:ident, $see:ident, $act:ident, $seal:ident) => {
        let $see = || async { overview(&$ssh, 22, &$place).await.unwrap() };
        macro_rules! $act {
            ($kind:expr, $change:expr) => {
                change(&$ssh, || again(&$sshd), 22, $kind, &$change, &$place).await.unwrap()
            };
        }
        macro_rules! $seal {
            ($kind:expr, $id:expr) => {
                group(&$see().await, $kind, $id).seal.clone()
            };
        }
    };
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a disposable Linux"]
async fn real_ufw() {
    let (sshd, ssh, place) = real().await;
    tools!(ssh, sshd, place, see, act, seal);
    let (kind, id) = (Kind::Ufw, "rules");
    ssh.exec("ufw --force disable; rm /etc/ufw/user*.rules; cp /usr/share/ufw/iptables/user*.rules /etc/ufw/; nft flush ruleset").await.unwrap();
    act!(kind, Change::Power { on: true });
    let o = see().await;
    assert!(
        o.tools[0].active && list(&o, kind, id) == ["allow in proto tcp from any to any port 22 comment SSH"],
        "{o:?}"
    );
    for (at, rule) in [
        (None, form("allow", "tcp", "80,443", "")),
        (None, form("deny", "", "", "10.1.0.0/16")),
        (None, form("allow", "", "53", "2001:db8::/32")),
        (Some(1), form("allow", "tcp", "8000-8100", "")),
        (Some(0), text("route allow in on eth0 out on eth1 to 10.0.0.2 port 5432 proto tcp comment \"my db\"")),
        (Some(4), form("reject", "udp", "99", "")),
    ] {
        act!(kind, Change::Add { group: id.into(), seal: seal!(kind, id), at, rule });
    }
    let now = list(&see().await, kind, id);
    let want = [
        "route allow in on eth0 out on eth1 proto tcp from any to 10.0.0.2 port 5432 comment \"my db\"",
        "allow in proto tcp from any to any port 22 comment SSH",
        "allow in proto tcp from any to any port 8000:8100",
        "allow in proto tcp from any to any port 80,443",
        "reject in proto udp from any to any port 99",
        "deny in from 10.1.0.0/16 to any",
        "allow in from 2001:db8::/32 to any port 53",
    ];
    assert_eq!(plain(&now), want);
    // Not every kernel can limit. ufw then answers that all is well, and the rule it replaces must not be lost.
    let limit =
        Change::Replace { group: id.into(), seal: seal!(kind, id), index: 1, rule: form("limit", "tcp", "22", "") };
    let e = change(&ssh, || again(&sshd), 22, kind, &limit, &place).await;
    if let Err(e) = e {
        assert!(e.detail.contains("Skipping"), "{e:?}");
        assert_eq!(plain(&list(&see().await, kind, id)), want);
    }
    act!(kind, Change::Move { group: id.into(), seal: seal!(kind, id), index: 5, to: 0 });
    act!(kind, Change::Remove { group: id.into(), seal: seal!(kind, id), index: 3 });
    act!(
        kind,
        Change::Replace { group: id.into(), seal: seal!(kind, id), index: 3, rule: form("allow", "tcp", "81", "") }
    );
    act!(kind, Change::Policy { group: id.into(), seal: seal!(kind, id), id: "outgoing".into(), value: "deny".into() });
    act!(kind, Change::Logging { level: "medium".into() });
    let o = see().await;
    let now = plain(&list(&o, kind, id));
    assert_eq!(now, [want[5], want[0], want[1], "allow in proto tcp from any to any port 81", want[4], want[6]]);
    let g = group(&o, kind, id);
    assert!(g.policies[1].value == "deny" && o.tools[0].logging == "medium");
    // Everything is still written the same way after a change that is undone, also turning it off.
    for c in [Change::Remove { group: id.into(), seal: g.seal.clone(), index: 2 }, Change::Power { on: false }] {
        let e = change(&ssh, locked, 22, kind, &c, &place).await.err().unwrap();
        assert_eq!(e.code, Code::Undone);
        let o = see().await;
        assert!(o.tools[0].active);
        assert_eq!(plain(&list(&o, kind, id)), now);
        let real = ssh.exec("iptables-save").await.unwrap().text();
        assert!(real.contains("-A ufw-user-input -p tcp -m tcp --dport 22 -j ACCEPT"), "{real}");
    }
    let below = group(&see().await, Kind::Iptables, "ip:filter:INPUT").editable;
    assert!(!below, "ufw writes over it");
    act!(kind, Change::Power { on: false });
    assert!(!see().await.tools[0].active);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a disposable Linux"]
async fn real_iptables() {
    let (sshd, ssh, place) = real().await;
    tools!(ssh, sshd, place, see, act, seal);
    let (kind, id) = (Kind::Iptables, "ip:filter:INPUT");
    ssh.exec(
        "iptables -F; iptables -X; iptables -P INPUT ACCEPT; iptables -P FORWARD ACCEPT; iptables -P OUTPUT ACCEPT",
    )
    .await
    .unwrap();
    for (at, rule) in [
        (None, form("allow", "tcp", "22", "")),
        (None, form("deny", "", "53,1000-1010", "10.0.0.0/8")),
        (Some(0), text("-m conntrack --ctstate RELATED,ESTABLISHED -m comment --comment \"a 'b' c\" -j ACCEPT")),
    ] {
        act!(kind, Change::Add { group: id.into(), seal: seal!(kind, id), at, rule });
    }
    act!(kind, Change::Move { group: id.into(), seal: seal!(kind, id), index: 0, to: 3 });
    act!(
        kind,
        Change::Replace { group: id.into(), seal: seal!(kind, id), index: 1, rule: form("reject", "tcp", "53", "") }
    );
    act!(kind, Change::Policy { group: id.into(), seal: seal!(kind, id), id: "policy".into(), value: "DROP".into() });
    let o = see().await;
    let now = list(&o, kind, id);
    assert_eq!(now.len(), 4);
    assert!(
        now[0].contains("--dport 22 ")
            && now[1].contains("-j REJECT")
            && now[2].contains("udp")
            && now[3].contains(r"a \'b\' c"),
        "{now:?}"
    );
    let c = Change::Remove { group: id.into(), seal: seal!(kind, id), index: 0 };
    assert!(change(&ssh, locked, 22, kind, &c, &place).await.is_err());
    let o = see().await;
    assert_eq!(list(&o, kind, id), now);
    assert_eq!(group(&o, kind, id).policies[0].value, "DROP");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a disposable Linux"]
async fn real_nftables() {
    let (sshd, ssh, place) = real().await;
    tools!(ssh, sshd, place, see, act, seal);
    let (kind, id) = (Kind::Nftables, "inet web input");
    ssh.exec("nft flush ruleset; iptables -A INPUT -j ACCEPT").await.unwrap().ok().unwrap();
    ssh.exec("nft add table inet web; nft 'add chain inet web input { type filter hook input priority 0; policy accept; }'; nft 'add set inet web bad { type ipv4_addr; elements = { 1.2.3.4 }; }'").await.unwrap().ok().unwrap();
    for (at, rule) in [
        (None, form("allow", "tcp", "22", "")),
        (None, form("allow", "", "53,80-90", "::1")),
        (Some(1), text("ip saddr @bad counter drop comment \"x; y\"")),
    ] {
        act!(kind, Change::Add { group: id.into(), seal: seal!(kind, id), at, rule });
    }
    act!(kind, Change::Move { group: id.into(), seal: seal!(kind, id), index: 0, to: 2 });
    act!(
        kind,
        Change::Replace { group: id.into(), seal: seal!(kind, id), index: 1, rule: form("deny", "", "", "10.0.0.0/8") }
    );
    act!(kind, Change::Policy { group: id.into(), seal: seal!(kind, id), id: "policy".into(), value: "drop".into() });
    let o = see().await;
    let now = list(&o, kind, id);
    assert!(
        now[0].starts_with("ip saddr @bad") && now[1] == "ip saddr 10.0.0.0/8 drop" && now[2] == "tcp dport 22 accept",
        "{now:?}"
    );
    let c = Change::Remove { group: id.into(), seal: seal!(kind, id), index: 2 };
    assert!(change(&ssh, locked, 22, kind, &c, &place).await.is_err());
    assert_eq!(list(&see().await, kind, id), now);
    assert_eq!(group(&see().await, kind, id).policies[0].value, "drop");
    // Loading the saved file twice leaves the same, and does not touch iptables.
    let path = persist(&ssh, 22, kind, &place).await.unwrap();
    let again = ssh.exec(&format!("nft -f {path} && nft -f {path}")).await.unwrap();
    again.ok().unwrap();
    let o = see().await;
    assert_eq!(list(&o, kind, id), now);
    assert_eq!(list(&o, Kind::Iptables, "ip:filter:INPUT"), ["-j ACCEPT"]);
}

/// Edits a rule as the screen does: with its form and one field changed.
fn edited(o: &Overview, kind: Kind, id: &str, index: usize, edit: impl Fn(&mut Form)) -> Change {
    let g = group(o, kind, id);
    let mut form = g.rules[index].form.clone();
    edit(&mut form);
    Change::Replace { group: id.into(), seal: g.seal.clone(), index, rule: Written::Form { form } }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a disposable Linux"]
async fn real_ufw_for_both_versions_of_ip() {
    let (sshd, ssh, place) = real().await;
    tools!(ssh, sshd, place, see, act, seal);
    let (kind, id) = (Kind::Ufw, "rules");
    let run = |c: &'static str| async { ssh.exec(c).await.unwrap().text() };
    run("ufw --force disable; rm /etc/ufw/user*.rules; cp /usr/share/ufw/iptables/user*.rules /etc/ufw/; nft flush ruleset").await;
    // Turning ufw on and back leaves the rules of iptables that were working.
    run("for t in iptables ip6tables; do $t -A INPUT -p tcp --dport 22 -j ACCEPT; $t -P INPUT DROP; $t -P FORWARD DROP; done").await;
    let live = "iptables -S; ip6tables -S";
    let before = run(live).await;
    let e = change(&ssh, locked, 22, kind, &Change::Power { on: true }, &place).await.err().unwrap();
    assert_eq!(e.code, Code::Undone);
    assert_eq!(run(live).await, before);
    assert!(before.contains("-P FORWARD DROP") && !see().await.tools[0].active);

    act!(kind, Change::Power { on: true });
    // A new note does not open an IPv4 rule for IPv6.
    let four = text("allow in proto tcp from 0.0.0.0/0 to any port 5432");
    act!(kind, Change::Add { group: id.into(), seal: seal!(kind, id), at: None, rule: four });
    act!(kind, edited(&see().await, kind, id, 1, |f| f.comment = "db".into()));
    assert!(run("iptables -S").await.contains("dport 5432"));
    assert!(!run("ip6tables -S").await.contains("5432"));
    // An address of the other version written in the form moves the rule there.
    act!(kind, edited(&see().await, kind, id, 1, |f| f.source = "2001:db8:5::1".into()));
    assert!(!run("iptables -S").await.contains("5432"));
    assert!(run("ip6tables -S").await.contains("-s 2001:db8:5::1/128 -p tcp -m tcp --dport 5432"));
    act!(kind, edited(&see().await, kind, id, 1, |f| f.source = "0.0.0.0/0".into()));
    assert!(!run("ip6tables -S").await.contains("5432"));

    // The first rule is the first one in both lists.
    for (at, rule) in [
        (None, text("allow in proto tcp from any to any port 8000:9000")),
        (Some(0), text("deny in from 203.0.113.7 to any")),
        (Some(0), form("deny", "tcp", "8080", "")),
        (Some(1), form("deny", "", "53,99", "")),
    ] {
        act!(kind, Change::Add { group: id.into(), seal: seal!(kind, id), at, rule });
    }
    let first = "ip6tables -S ufw6-user-input | sed -n 's/.*dport\\(s\\)* \\([^ ]*\\).*/\\2/p' | tr '\\n' ' '";
    assert_eq!(run(first).await.trim(), "8080 53,99 53,99 22 8000:9000");
    let now = plain(&list(&see().await, kind, id));
    assert_eq!(now.len(), 7, "{now:?}");
    assert!(now[0].contains("8080") && now[3].contains("203.0.113.7"), "{now:?}");
    // Each move leaves the list as it was asked, or says why not.
    let six = text("deny in from 2001:db8::/32 to any");
    act!(kind, Change::Add { group: id.into(), seal: seal!(kind, id), at: None, rule: six });
    for (index, to) in [(0, 1), (4, 0), (7, 6), (3, 7)] {
        let mut want = plain(&list(&see().await, kind, id));
        let one = want.remove(index);
        want.insert(to, one);
        act!(kind, Change::Move { group: id.into(), seal: seal!(kind, id), index, to });
        assert_eq!(plain(&list(&see().await, kind, id)), want, "{index} to {to}");
    }

    // The server restarts before anyone confirms, and what ufw had saved is taken back when it starts.
    let before = plain(&list(&see().await, kind, id));
    run("mkdir -p /run/systemd/system").await;
    let never = || async {
        tokio::time::sleep(Duration::from_secs(600)).await;
        locked().await
    };
    let c = Change::Add { group: id.into(), seal: seal!(kind, id), at: None, rule: form("deny", "tcp", "4444", "") };
    let slow = Place { seconds: 600, ..place.clone() };
    let _ = tokio::time::timeout(Duration::from_secs(15), change(&ssh, never, 22, kind, &c, &slow)).await;
    assert!(run("cat /etc/ufw/user.rules").await.contains("4444"));
    let unit = "u=/etc/systemd/system/serversave-firewall.service; ls /etc/systemd/system/multi-user.target.wants/serversave-firewall.service && systemd-analyze verify $u 2>&1 | grep serversave-firewall; sed -n 's/^ExecStart=//p' $u";
    let start = run(unit).await;
    assert_eq!(start.lines().count(), 2, "{start}");
    let boot = "d=$(ls -d $HOME/.serversave-firewall/*/); kill $(cat $d/ready); echo other > $d/boot_id; eval \"$(sed -n 's/^ExecStart=//p' /etc/systemd/system/serversave-firewall.service)\"; ls $HOME/.serversave-firewall /etc/systemd/system/serversave-firewall.service 2>/dev/null; rmdir /run/systemd/system";
    assert_eq!(run(boot).await, "");
    assert_eq!(plain(&list(&see().await, kind, id)), before);
    assert!(!run("iptables -S").await.contains("4444"));
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a disposable Linux"]
async fn real_nftables_keeps_what_the_form_does_not_show() {
    let (sshd, ssh, place) = real().await;
    tools!(ssh, sshd, place, see, act, _seal);
    let (kind, id) = (Kind::Nftables, "inet web input");
    let file = "nft flush ruleset; cat > /etc/nftables.conf <<'X'\ntable inet web {\n chain input {\n  type filter hook input priority 0; policy accept;\n  ip protocol tcp accept\n  tcp dport 22 counter accept\n }\n}\ntable ip nat {\n chain POSTROUTING {\n  type nat hook postrouting priority 100;\n  ip saddr 10.8.0.0/24 masquerade\n }\n}\nX\nnft -f /etc/nftables.conf";
    ssh.exec(file).await.unwrap().ok().unwrap();
    for i in [0, 1] {
        act!(kind, edited(&see().await, kind, id, i, |f| f.comment = "x".into()));
    }
    let now = list(&see().await, kind, id);
    assert!(now[0].contains("nfproto ipv4") && now[0].contains("tcp accept"), "{now:?}");
    assert!(now[1].starts_with("tcp dport 22 counter"), "{now:?}");
    persist(&ssh, 22, kind, &place).await.unwrap();
    let saved =
        ssh.exec("cat /etc/nftables.conf; nft flush ruleset; nft -f /etc/nftables.conf && nft list ruleset").await;
    assert_eq!(saved.unwrap().text().matches("masquerade").count(), 2);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a disposable Linux with firewalld running"]
async fn real_firewalld() {
    let (sshd, ssh, place) = real().await;
    tools!(ssh, sshd, place, see, act, seal);
    let kind = Kind::Firewalld;
    let run = |c: &'static str| async { ssh.exec(c).await.unwrap().text() };
    let zone = see().await.tools.iter().find(|t| t.kind == kind).unwrap().groups[0].id.clone();
    let id = zone.as_str();
    // This port is open only until the next restart. No undo may close it.
    run("firewall-cmd --add-port=2222/tcp").await;
    let before = list(&see().await, kind, id);
    assert!(before.contains(&"port 2222/tcp".to_string()), "{before:?}");
    let add = |seal, rule| Change::Add { group: id.into(), seal, at: None, rule };
    let c = add(seal!(kind, id), form("deny", "", "", "10.0.0.9"));
    assert_eq!(change(&ssh, locked, 22, kind, &c, &place).await.err().unwrap().code, Code::Undone);
    assert_eq!(list(&see().await, kind, id), before);
    let c = Change::Policy { group: id.into(), seal: seal!(kind, id), id: "target".into(), value: "DROP".into() };
    let e = change(&ssh, || again(&sshd), 22, kind, &c, &place).await.err().unwrap();
    assert!(e.detail.contains("not saved"), "{e:?}");
    assert_eq!(list(&see().await, kind, id), before);

    // A rule for IPv4 stays for IPv4, running and saved.
    act!(kind, add(seal!(kind, id), text(r#"rule family="ipv4" port port="5432" protocol="tcp" accept"#)));
    let o = see().await;
    let at = group(&o, kind, id).rules.iter().position(|r| r.form.port == "5432").unwrap();
    act!(kind, edited(&o, kind, id, at, |f| f.port = "5433".into()));
    for scope in ["firewall-cmd --list-all", "firewall-cmd --permanent --list-all"] {
        let all = run(scope).await;
        assert!(all.contains(r#"rule family="ipv4" port port="5433""#) && !all.contains("5432"), "{all}");
    }
    let o = see().await;
    let at = group(&o, kind, id).rules.iter().position(|r| r.form.port == "5433").unwrap();
    let c = Change::Remove { group: id.into(), seal: seal!(kind, id), index: at };
    assert!(change(&ssh, locked, 22, kind, &c, &place).await.is_err());
    assert!(run("firewall-cmd --permanent --list-all").await.contains("5433"));
    act!(kind, c);

    run("firewall-cmd --runtime-to-permanent").await;
    let c = |value: &str, seal| Change::Policy { group: id.into(), seal, id: "target".into(), value: value.into() };
    let drop = c("DROP", seal!(kind, id));
    assert_eq!(change(&ssh, locked, 22, kind, &drop, &place).await.err().unwrap().code, Code::Undone);
    assert_eq!(group(&see().await, kind, id).policies[0].value, "default");
    act!(kind, drop);
    assert_eq!(group(&see().await, kind, id).policies[0].value, "DROP");
    assert_eq!(list(&see().await, kind, id), before);
}

/// ufw decides how it writes an address for both families.
fn plain(all: &[String]) -> Vec<String> {
    all.iter().map(|t| t.replace("0.0.0.0/0", "any").replace("::/0", "any")).collect()
}
