//! Real servers for the integration tests, started on loopback ports and removed at the end.
#![allow(dead_code)]
use serversave_core::config::{Database, Server, Source, SshAuth, TlsMode};
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
};

/// Spaces, quotes and shell syntax: the password must survive every layer unchanged.
pub const PASSWORD: &str = r#"s'e "c$(r)et \\x"#;

pub fn bin(name: &str) -> PathBuf {
    let dir = std::env::var("PG_BIN").unwrap_or(r"C:\Program Files\PostgreSQL\15\bin".into());
    Path::new(&dir).join(name)
}

pub struct Cluster {
    pub dir: tempfile::TempDir,
    pub port: u16,
}

impl Cluster {
    pub fn start() -> Self {
        let dir = tempfile::Builder::new().prefix("serversave-").tempdir().unwrap();
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let pw = dir.path().join("pw");
        std::fs::write(&pw, PASSWORD).unwrap();
        let data = dir.path().join("data");
        let ok = Command::new(bin("initdb"))
            .args(["-U", "app", "-A", "scram-sha-256", "-E", "UTF8", "--no-sync", "--locale=C"])
            .arg(format!("--pwfile={}", pw.display()))
            .arg("-D")
            .arg(&data)
            .stdout(Stdio::null())
            .status()
            .unwrap()
            .success();
        assert!(ok, "initdb failed");
        let ok = Command::new(bin("pg_ctl"))
            .args(["-w", "-o", &format!("-p {port} -c listen_addresses=127.0.0.1 -c fsync=off -c autovacuum=off")])
            .arg("-l")
            .arg(dir.path().join("log"))
            .arg("-D")
            .arg(&data)
            .arg("start")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap()
            .success();
        assert!(ok, "pg_ctl failed");
        Self { dir, port }
    }
    pub fn db(&self, name: &str) -> Database {
        Database {
            id: "x".into(),
            name: name.into(),
            server_id: None,
            container: None,
            host: "127.0.0.1".into(),
            port: self.port,
            dbname: name.into(),
            user: "app".into(),
            tls: TlsMode::Prefer,
            interval_min: None,
            enabled: true,
        }
    }
    pub fn psql(&self, db: &str, args: &[&str]) -> String {
        let o = Command::new(bin("psql"))
            .env("PGPASSWORD", PASSWORD)
            .env("PGCLIENTENCODING", "UTF8")
            .args([
                "-h",
                "127.0.0.1",
                "-p",
                &self.port.to_string(),
                "-U",
                "app",
                "-d",
                db,
                "-v",
                "ON_ERROR_STOP=1",
                "-qAtX",
            ])
            .args(args)
            .output()
            .unwrap();
        assert!(o.status.success(), "psql: {}", String::from_utf8_lossy(&o.stderr));
        String::from_utf8(o.stdout).unwrap().trim().replace('\r', "")
    }
    /// Runs SQL and publishes its statistics at once, as happens within seconds on a live server.
    pub fn sql(&self, db: &str, sql: &str) -> String {
        self.psql(db, &["-c", sql, "-c", "SELECT pg_stat_force_next_flush()"])
    }
}

impl Drop for Cluster {
    fn drop(&mut self) {
        let _ = Command::new(bin("pg_ctl"))
            .args(["-m", "immediate", "-w", "-D"])
            .arg(self.dir.path().join("data"))
            .arg("stop")
            .stdout(Stdio::null())
            .status();
    }
}

pub struct Sshd {
    pub dir: tempfile::TempDir,
    child: Child,
    pub port: u16,
}

pub fn root() -> PathBuf {
    std::env::var("SSHD_ROOT").unwrap_or(r"C:\Program Files\Git".into()).into()
}

pub fn unix(p: &Path) -> String {
    let s = p.to_string_lossy().replace('\\', "/");
    format!("/{}{}", s[..1].to_lowercase(), &s[2..])
}

impl Sshd {
    pub fn start() -> Self {
        let dir = tempfile::Builder::new().prefix("serversave-").tempdir().unwrap();
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        for key in ["host", "client"] {
            let ok = Command::new(root().join("usr/bin/ssh-keygen.exe"))
                .args(["-q", "-t", "ed25519", "-N", "", "-f"])
                .arg(dir.path().join(key))
                .status()
                .unwrap()
                .success();
            assert!(ok);
        }
        fs::copy(dir.path().join("client.pub"), dir.path().join("authorized")).unwrap();
        let d = unix(dir.path());
        // Short form, because SetEnv values cannot contain spaces.
        let pg = unix(&bin("")).replace("Program Files", "PROGRA~1");
        let pg = pg.trim_end_matches('/');
        let tools = dir.path().join("bin");
        fs::create_dir(&tools).unwrap();
        fs::write(tools.join("docker"), include_str!("../fake-docker.sh")).unwrap();
        fs::write(tools.join("nginx"), include_str!("../fake-nginx.sh")).unwrap();
        fs::write(dir.path().join("config"), format!(
            "Port {port}\nListenAddress 127.0.0.1\nHostKey {d}/host\nAuthorizedKeysFile {d}/authorized {d}/.ssh/authorized_keys\nStrictModes no\n\
             PidFile none\nPasswordAuthentication no\nSubsystem sftp /usr/lib/ssh/sftp-server.exe\nSetEnv PATH={d}/bin:/usr/bin:/bin:/mingw64/bin FAKE={d} HOME={d} PG_BIN={pg} MSYS=winsymlinks:sys\n")).unwrap();
        let log = fs::File::create(dir.path().join("log")).unwrap();
        let child = Command::new(root().join("usr/bin/sshd.exe"))
            .args(["-D", "-e", "-f", &format!("{d}/config")])
            .stdin(Stdio::null())
            .stderr(log)
            .spawn()
            .unwrap();
        for _ in 0..100 {
            if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        Self { dir, child, port }
    }
    pub fn server(&self, host_key: Option<String>, sources: Vec<Source>) -> Server {
        Server {
            id: "s".into(),
            name: "vps".into(),
            host: "127.0.0.1".into(),
            port: self.port,
            user: std::env::var("USERNAME").unwrap(),
            auth: SshAuth::Key { path: self.dir.path().join("client").display().to_string() },
            host_key,
            use_sudo: false,
            sources,
            interval_min: None,
            enabled: true,
        }
    }
}

impl Drop for Sshd {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
