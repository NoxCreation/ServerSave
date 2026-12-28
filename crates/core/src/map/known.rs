//! What is normal on a server: the programs and ports that need no site, the databases, and who is let in.
use super::seen::within;
use crate::firewall::{Form, Group, Kind};
use std::net::IpAddr;

/// By the first word of the image or the program, and how it is called.
const DATABASES: [(&str, &str); 26] = [
    ("postgres", "PostgreSQL"),
    ("postgresql", "PostgreSQL"),
    ("postgis", "PostgreSQL"),
    ("pgvector", "PostgreSQL"),
    ("timescaledb", "PostgreSQL"),
    ("postmaster", "PostgreSQL"),
    ("mysql", "MySQL"),
    ("mysqld", "MySQL"),
    ("percona", "MySQL"),
    ("mariadb", "MariaDB"),
    ("mariadbd", "MariaDB"),
    ("mongo", "MongoDB"),
    ("mongod", "MongoDB"),
    ("mongodb", "MongoDB"),
    ("redis", "Redis"),
    ("valkey", "Valkey"),
    ("keydb", "KeyDB"),
    ("dragonfly", "Dragonfly"),
    ("memcached", "Memcached"),
    ("elasticsearch", "Elasticsearch"),
    ("opensearch", "OpenSearch"),
    ("clickhouse", "ClickHouse"),
    ("influxdb", "InfluxDB"),
    ("influxd", "InfluxDB"),
    ("cassandra", "Cassandra"),
    ("couchdb", "CouchDB"),
];
/// Programs that only work with a database, such as `mongo-express` or `postgres_exporter`.
const AROUND: [&str; 12] = [
    "exporter",
    "express",
    "commander",
    "admin",
    "backup",
    "ui",
    "web",
    "insight",
    "dashboards",
    "client",
    "proxy",
    "operator",
];

/// Listen by themselves, without any site.
const SERVICES: &str = "sshd dropbear nginx openresty httpd apache2 caddy traefik haproxy envoy litespeed systemd \
    systemd-resolve systemd-network systemd-timesyn init master smtpd postscreen dovecot exim exim4 sendmail opendkim opendmarc \
    rspamd clamd spamd saslauthd named dnsmasq unbound pdns_server coredns chronyd ntpd rpcbind rpc.statd rpc.mountd cupsd \
    snmpd avahi-daemon containerd dockerd docker-proxy kubelet kube-proxy k3s podman conmon fail2ban-server crowdsec \
    tailscaled wireguard openvpn node_exporter zabbix_agentd zabbix_agent2 netdata telegraf promtail beszel-agent \
    cockpit-ws cockpit-tls monarx-agent qemu-ga vsftpd proftpd pure-ftpd php-fpm";
const PORTS: [u16; 17] = [21, 22, 25, 53, 80, 110, 111, 123, 143, 443, 465, 587, 853, 993, 995, 2525, 4190];

fn database(words: &str) -> Option<&'static str> {
    let mut all = words.split(['-', '_', '.', ' ']);
    let first = all.next()?;
    let name = DATABASES.iter().find(|(w, _)| *w == first)?.1;
    (!all.any(|w| AROUND.contains(&w))).then_some(name)
}

/// `ghcr.io/x/postgres-ha:16@sha256:…`
pub fn database_image(image: &str) -> Option<&'static str> {
    let image = image.split('@').next()?.to_lowercase();
    database(image.rsplit('/').next()?.split(':').next()?)
}

pub fn database_program(program: &str) -> Option<&'static str> {
    database(&program.to_lowercase())
}

pub fn is_service(program: &str) -> bool {
    // The kernel keeps only the first 15 letters.
    SERVICES.split_whitespace().any(|s| s == program || program.len() == 15 && s.starts_with(program))
}

pub fn is_service_port(port: u16) -> bool {
    PORTS.contains(&port)
}

pub fn is_public(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(a) => {
            let shared = a.octets()[0] == 100 && a.octets()[1] & 0xc0 == 64;
            !(a.is_private() || a.is_loopback() || a.is_link_local() || a.is_unspecified() || shared)
        }
        IpAddr::V6(a) => {
            let first = a.segments()[0];
            !(a.is_loopback() || a.is_unspecified() || first & 0xfe00 == 0xfc00 || first & 0xffc0 == 0xfe80)
        }
    }
}

/// The addresses of Cloudflare, from cloudflare.com/ips. A domain behind it never shows its server.
const CLOUDFLARE: &str = "173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 141.101.64.0/18 108.162.192.0/18 \
    190.93.240.0/20 188.114.96.0/20 197.234.240.0/22 198.41.128.0/17 162.158.0.0/15 104.16.0.0/13 104.24.0.0/14 172.64.0.0/13 \
    131.0.72.0/22 2400:cb00::/32 2606:4700::/32 2803:f800::/32 2405:b500::/32 2405:8100::/32 2a06:98c0::/29 2c0f:f248::/32";

pub fn is_cloudflare(ip: IpAddr) -> bool {
    let mut all = CLOUDFLARE.split_whitespace().filter_map(|n| n.split_once('/'));
    all.any(|(net, bits)| within(ip, net.parse().expect("an address"), bits.parse().expect("a number")))
}

fn covers(ports: &str, port: u16) -> bool {
    let named = [
        ("ssh", 22),
        ("http", 80),
        ("https", 443),
        ("postgresql", 5432),
        ("mysql", 3306),
        ("redis", 6379),
        ("mongodb", 27017),
        ("cockpit", 9090),
    ];
    ports.is_empty()
        || named.contains(&(ports, port))
        || ports.split(',').any(|p| {
            let (a, b) = p.split_once('-').unwrap_or((p, p));
            a.parse::<u16>().is_ok_and(|a| a <= port) && b.parse::<u16>().is_ok_and(|b| port <= b)
        })
}

/// Whether anybody can arrive at a TCP port. Nothing when the rules are not simple enough to be sure.
pub fn lets_in(wall: &[(Kind, &[Group])], port: u16) -> Option<bool> {
    let anyone = |f: &Form| {
        f.source.is_empty()
            && f.source_port.is_empty()
            && f.destination.is_empty()
            && matches!(f.proto.as_str(), "" | "tcp")
            && f.family != "ip6"
    };
    let policy = |g: &Group| g.policies.first().map(|p| p.value.to_lowercase()).unwrap_or_default();
    // Every tool that filters has to let it in.
    let mut answer = Some(true);
    for (kind, groups) in wall {
        let one = match kind {
            Kind::Firewalld => {
                let outer = |g: &&Group| {
                    let names = || g.hook.split_whitespace();
                    let docker =
                        names().next().is_some() && names().all(|i| i.starts_with("docker") || i.starts_with("br-"));
                    g.used && !docker && (g.table.is_empty() || !g.hook.is_empty())
                };
                Some(groups.iter().filter(outer).any(|g| {
                    let opens =
                        |f: &Form| f.action == "allow" && !f.port.is_empty() && anyone(f) && covers(&f.port, port);
                    policy(g) == "accept" || g.rules.iter().any(|r| r.extra.is_empty() && opens(&r.form))
                }))
            }
            _ => {
                let into = |g: &&Group| *kind == Kind::Ufw || g.hook == "input";
                let mut group = groups.iter().filter(into).filter(|g| g.family != "ip6");
                match (group.next(), group.next()) {
                    (Some(g), None) => ordered(g, port, &anyone).or_else(|| match policy(g).as_str() {
                        "allow" | "accept" => Some(Some(true)),
                        "deny" | "reject" | "drop" => Some(Some(false)),
                        _ => None,
                    })?,
                    (None, _) => Some(true),
                    _ => None,
                }
            }
        };
        answer = match (answer, one) {
            (Some(false), _) | (_, Some(false)) => Some(false),
            (Some(true), Some(true)) => Some(true),
            _ => None,
        };
    }
    answer
}

/// The first rule that decides. `Some(None)` when one that could decide is not understood.
fn ordered(g: &Group, port: u16, anyone: &dyn Fn(&Form) -> bool) -> Option<Option<bool>> {
    for r in &g.rules {
        let f = &r.form;
        let old = ["ESTABLISHED", "established", "INVALID", "invalid"].iter().any(|w| r.extra.contains(w));
        let other = !matches!(f.direction.as_str(), "" | "in") || f.interface == "lo" || r.family == "ip6" || old;
        let mine = matches!(f.proto.as_str(), "" | "tcp" | "any") && covers(&f.port, port);
        let named = !f.port.is_empty() && !f.port.starts_with(|c: char| c.is_ascii_digit()) && !covers(&f.port, port);
        if other || !(mine || named) || !f.source.is_empty() {
            continue;
        }
        let opens = matches!(f.action.as_str(), "allow" | "limit");
        if named || !r.extra.is_empty() && r.extra != "log" || !f.interface.is_empty() || !anyone(f) {
            return Some(None);
        }
        if opens || matches!(f.action.as_str(), "deny" | "reject") {
            return Some(Some(opens));
        }
        return Some(None);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::firewall::{Policy, Rule};

    #[test]
    fn databases_are_told_from_what_surrounds_them() {
        for (image, name) in [
            ("postgres:16", "PostgreSQL"),
            ("ghcr.io/x/postgis:16-3.4", "PostgreSQL"),
            ("bitnami/mariadb@sha256:ab", "MariaDB"),
            ("redis/redis-stack-server", "Redis"),
            ("mysql", "MySQL"),
        ] {
            assert_eq!(database_image(image), Some(name), "{image}");
        }
        for image in [
            "mongo-express",
            "prometheuscommunity/postgres-exporter",
            "phpmyadmin",
            "shop/api:postgres",
            "",
            "redis-commander",
        ] {
            assert_eq!(database_image(image), None, "{image}");
        }
        assert_eq!((database_program("mysqld"), database_program("node")), (Some("MySQL"), None));
        assert!(
            is_service("systemd-resolve") && is_service("fail2ban-server") && !is_service("node") && !is_service("")
        );
    }

    #[test]
    fn cloudflare_and_private_addresses_are_recognised() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert!(
            is_cloudflare(ip("104.21.3.4")) && is_cloudflare(ip("2606:4700::1")) && !is_cloudflare(ip("203.0.113.9"))
        );
        assert!(is_public(ip("203.0.113.9")) && is_public(ip("2a02::1")));
        for a in ["10.0.0.1", "127.0.0.1", "100.64.0.1", "fe80::1", "fd00::1", "::ffff:192.168.1.1", "0.0.0.0"] {
            assert!(!is_public(ip(a)), "{a}");
        }
    }

    fn wall(kind: Kind, value: &str, rules: &[(&str, &str, &str, &str)]) -> (Kind, Vec<Group>) {
        let rule = |(action, port, source, extra): &(&str, &str, &str, &str)| {
            let mut r = Rule::default();
            (r.form.action, r.form.port, r.form.source) = (action.to_string(), port.to_string(), source.to_string());
            r.extra = extra.to_string();
            r
        };
        let group = Group {
            hook: if kind == Kind::Ufw { "".into() } else { "input".into() },
            used: true,
            policies: vec![Policy { id: "p".into(), value: value.into(), options: vec![] }],
            rules: rules.iter().map(rule).collect(),
            ..Default::default()
        };
        (kind, vec![group])
    }

    #[test]
    fn the_firewall_says_who_enters_or_that_it_is_not_known() {
        let lets_in = |w: &(Kind, Vec<Group>), port| super::lets_in(&[(w.0, &w.1[..])], port);
        let ufw = wall(
            Kind::Ufw,
            "deny",
            &[("deny", "9000", "", ""), ("allow", "3000,8000-9000", "", ""), ("allow", "5432", "10.0.0.0/8", "")],
        );
        assert_eq!(
            [3000, 8500, 9000, 5432, 1].map(|p| lets_in(&ufw, p)),
            [Some(true), Some(true), Some(false), Some(false), Some(false)]
        );
        let app = wall(Kind::Ufw, "deny", &[("allow", "My App", "", "")]);
        assert_eq!(lets_in(&app, 3000), None);
        let zone = wall(
            Kind::Firewalld,
            "default",
            &[("allow", "http", "", ""), ("allow", "3000-3005", "", ""), ("allow", "5432", "10.0.0.1", "")],
        );
        assert_eq!(
            [80, 3001, 5432, 443].map(|p| lets_in(&zone, p)),
            [Some(true), Some(true), Some(false), Some(false)]
        );
        let raw = wall(
            Kind::Iptables,
            "ACCEPT",
            &[("allow", "", "", "-m conntrack --ctstate RELATED,ESTABLISHED"), ("deny", "25", "", "")],
        );
        assert_eq!([25, 3000].map(|p| lets_in(&raw, p)), [Some(false), Some(true)]);
        let odd = wall(Kind::Iptables, "DROP", &[("allow", "", "", "-m set --match-set x src")]);
        assert_eq!(lets_in(&odd, 3000), None);
        assert_eq!(super::lets_in(&[], 3000), Some(true));
        // Two of them: both have to let it in.
        let both = [(ufw.0, &ufw.1[..]), (zone.0, &zone.1[..])];
        assert_eq!([3000, 8500].map(|p| super::lets_in(&both, p)), [Some(true), Some(false)]);
    }
}
