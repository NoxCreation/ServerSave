//! Finds BillionMail on a server and the mailboxes it has.
//!
//! The stored passwords are never read: the user types the one of each mailbox.
use crate::{
    docker,
    error::{AppError, Code, Result},
    ssh::Ssh,
};
use serde::Serialize;
use serde_json::Value;

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Mailbox {
    pub address: String,
    pub name: String,
    pub active: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct BillionMail {
    /// Folder of the installation, with the mailboxes in `vmail-data`.
    pub folder: String,
    pub running: bool,
    /// Ports on the server itself.
    pub imap_port: Option<u16>,
    pub smtp_port: Option<u16>,
    pub postgres: Option<String>,
    pub mailboxes: Vec<Mailbox>,
    /// Why the mailboxes could not be listed.
    pub problem: Option<String>,
}

const SERVICE: &str = "com.docker.compose.service";
const FOLDER: &str = "com.docker.compose.project.working_dir";

/// The installation, from the description of every container.
fn recognise(all: &[Value]) -> Option<BillionMail> {
    let label = |c: &Value, k: &str| c["Config"]["Labels"][k].as_str().unwrap_or("").to_string();
    let service = |name: &str| all.iter().find(|c| label(c, SERVICE) == name);
    let dovecot = service("dovecot-billionmail")?;
    let running = |c: &Value| c["State"]["Running"].as_bool().unwrap_or(false);
    let port = |c: Option<&Value>, inside: &str| {
        c?["HostConfig"]["PortBindings"][inside][0]["HostPort"].as_str()?.parse::<u16>().ok()
    };
    // The place of the mailboxes is more certain than the label, which can come from another computer.
    let mounted = dovecot["Mounts"].as_array().into_iter().flatten().find(|m| m["Destination"] == "/var/vmail");
    let folder = mounted
        .and_then(|m| m["Source"].as_str()?.strip_suffix("/vmail-data").map(String::from))
        .unwrap_or_else(|| label(dovecot, FOLDER));
    if !folder.starts_with('/') {
        return None;
    }
    let postgres = service("pgsql-billionmail");
    Some(BillionMail {
        folder,
        running: running(dovecot),
        imap_port: port(Some(dovecot), "993/tcp"),
        smtp_port: port(service("postfix-billionmail"), "465/tcp"),
        postgres: postgres
            .filter(|c| running(c))
            .and_then(|c| c["Name"].as_str().map(|n| n.trim_start_matches('/').to_string())),
        mailboxes: vec![],
        problem: None,
    })
}

fn parse(text: &str) -> Vec<Mailbox> {
    text.lines()
        .filter_map(|l| {
            let mut f = l.split('\t');
            let (address, active, name) = (f.next()?, f.next()?, f.next().unwrap_or(""));
            address.contains('@').then(|| Mailbox { address: address.into(), name: name.into(), active: active == "1" })
        })
        .collect()
}

pub async fn find(ssh: &Ssh) -> Result<Option<BillionMail>> {
    let Some(mut found) = recognise(&docker::inspect_all(ssh).await?) else { return Ok(None) };
    let Some(postgres) = &found.postgres else {
        found.problem = Some("The database of BillionMail is not running".into());
        return Ok(Some(found));
    };
    let query = r"SELECT username, active, translate(coalesce(full_name, ''), E'\t\r\n', '   ') FROM mailbox ORDER BY domain, username";
    let script = format!(
        r#"docker exec {} sh -c 'exec psql -X -q -A -t -F "$(printf "\t")" -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "$1"' sh {}"#,
        docker::checked(postgres)?,
        crate::ssh::q(query)
    );
    match ssh.exec(&script).await?.ok() {
        Ok(o) => found.mailboxes = parse(&o.text()),
        Err(e) if e.code == Code::Network => return Err(e),
        Err(AppError { detail, .. }) => found.problem = Some(detail),
    }
    Ok(Some(found))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn the_installation_is_recognised() {
        let c = |service: &str, bindings: Value| {
            json!({ "Name": format!("/billionmail-{service}-1"), "State": { "Running": true },
                "Config": { "Labels": { SERVICE: service, FOLDER: "/elsewhere" } }, "HostConfig": { "PortBindings": bindings },
                "Mounts": [{ "Source": "/opt/BillionMail/vmail-data", "Destination": "/var/vmail" }] })
        };
        let all = [
            c("web", json!({})),
            c("dovecot-billionmail", json!({ "993/tcp": [{ "HostIp": "", "HostPort": "9993" }] })),
            c("postfix-billionmail", json!({ "465/tcp": [{ "HostPort": "465" }] })),
            c("pgsql-billionmail", Value::Null),
        ];
        let b = recognise(&all).unwrap();
        assert_eq!((b.folder.as_str(), b.imap_port, b.smtp_port), ("/opt/BillionMail", Some(9993), Some(465)));
        assert_eq!(b.postgres.as_deref(), Some("billionmail-pgsql-billionmail-1"));
        assert_eq!(recognise(&all[..1]), None);
        let l = parse("ana@x.test\t1\tAna Pérez\nold@x.test\t0\t\n\n");
        assert_eq!((l.len(), l[0].name.as_str(), l[0].active, l[1].active), (2, "Ana Pérez", true, false));
    }
}
