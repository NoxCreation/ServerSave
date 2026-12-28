use crate::{
    config::{Server, SshAuth},
    error::{AppError, Code, Result},
    secrets::SecretStore,
};
use bytes::Bytes;
use russh::{
    client::{self, KeyboardInteractiveAuthResponse},
    keys::{load_secret_key, HashAlg, PrivateKey, PrivateKeyWithHashAlg, PublicKey, PublicKeyOrCertificate},
    Channel, ChannelMsg, ChannelStream,
};
use std::{
    collections::HashMap,
    future::Future,
    io::Read,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{net::TcpListener, sync::mpsc, task::JoinHandle, time::timeout};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);

/// Quotes a value as one POSIX shell word.
pub fn q(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

/// Text without colours, cursor movements or other terminal codes.
pub fn plain(raw: &[u8]) -> String {
    let text = String::from_utf8_lossy(raw);
    let mut out = String::new();
    let mut it = text.chars().peekable();
    while let Some(c) = it.next() {
        match c {
            '\x1b' => match it.next() {
                Some('[') => while it.next().is_some_and(|c| !('@'..='~').contains(&c)) {},
                Some(']') => {
                    while let Some(c) = it.next() {
                        if c == '\x07' || c == '\x1b' && it.next_if_eq(&'\\').is_some() {
                            break;
                        }
                    }
                }
                Some('(' | ')') => drop(it.next()),
                _ => {}
            },
            '\x08' => drop(out.pop()),
            '\n' | '\t' => out.push(c),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

pub fn secret_key(server_id: &str) -> String {
    format!("ssh:{server_id}")
}

/// What a server shows of itself: the fingerprint of its key, and the key as `known_hosts` writes it.
struct Identity {
    print: String,
    key: String,
}

struct Client {
    expected: Option<String>,
    seen: Arc<Mutex<Option<Identity>>>,
}

impl client::Handler for Client {
    type Error = russh::Error;

    async fn check_server_key(&mut self, key: &PublicKeyOrCertificate) -> Result<bool, russh::Error> {
        let data = match key {
            PublicKeyOrCertificate::PublicKey { key, .. } => key.key_data(),
            PublicKeyOrCertificate::Certificate(c) => c.public_key(),
        };
        let print = data.fingerprint(HashAlg::Sha256).to_string();
        let key = PublicKey::from(data.clone()).to_openssh().unwrap_or_default();
        let ok = self.expected.as_ref() == Some(&print);
        *self.seen.lock().unwrap() = Some(Identity { print, key });
        Ok(ok)
    }
}

pub struct Output {
    pub code: u32,
    pub stdout: Vec<u8>,
    pub stderr: String,
}

impl Output {
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }
    pub fn ok(self) -> Result<Self> {
        if self.code == 0 {
            return Ok(self);
        }
        let err = self.stderr.trim();
        let detail =
            if err.is_empty() { format!("The command ended with code {}", self.code) } else { err.to_string() };
        Err(AppError::new(Code::Remote, detail))
    }
}

pub struct Ssh {
    handle: client::Handle<Client>,
    sudo: bool,
}

async fn within<T, E: Into<AppError>>(f: impl Future<Output = Result<T, E>>) -> Result<T> {
    match timeout(CONNECT_TIMEOUT, f).await {
        Ok(r) => r.map_err(Into::into),
        Err(_) => Err(AppError::new(Code::Network, "SSH: the server did not answer in time")),
    }
}

async fn open(host: &str, port: u16, expected: Option<String>) -> (Result<client::Handle<Client>>, Option<Identity>) {
    let seen = Arc::new(Mutex::new(None));
    let mut config = client::Config::default();
    config.keepalive_interval = Some(Duration::from_secs(15));
    config.keepalive_max = 3;
    config.nodelay = true;
    let config = Arc::new(config);
    let handler = Client { expected, seen: seen.clone() };
    let r = within(client::connect(config, (host, port), handler)).await;
    let seen = seen.lock().unwrap().take();
    (r, seen)
}

/// Returns the host key fingerprint without sending any credential.
pub async fn probe(host: &str, port: u16) -> Result<String> {
    let (r, seen) = open(host, port, None).await;
    match (seen, r) {
        (Some(s), _) => Ok(s.print),
        (None, Err(e)) => Err(e),
        (None, Ok(_)) => Err(AppError::new(Code::Network, "SSH: no host key received")),
    }
}

impl Ssh {
    pub async fn connect(server: &Server, secrets: &dyn SecretStore) -> Result<Self> {
        let (mut handle, _) = Self::reach(server).await?;
        let secret = secrets.get(&secret_key(&server.id))?;
        within(authenticate(&mut handle, server, secret)).await?;
        Ok(Self { handle, sudo: server.use_sudo })
    }

    /// Enters with a key that is only in memory. Also returns the key of the server.
    pub async fn connect_with(server: &Server, key: PrivateKey) -> Result<(Self, String)> {
        let (handle, host) = Self::reach(server).await?;
        let mut ssh = Self { handle, sudo: false };
        let key = PrivateKeyWithHashAlg::new(Arc::new(key), None);
        if !within(ssh.handle.authenticate_publickey(server.user.clone(), key)).await?.success() {
            return Err(AppError::new(Code::Auth, "The server does not accept the new key"));
        }
        Ok((ssh, host))
    }

    /// Opens the connection only with the server that the user confirmed.
    async fn reach(server: &Server) -> Result<(client::Handle<Client>, String)> {
        let Some(expected) = server.host_key.clone() else {
            return Err(AppError::new(Code::HostKeyUnknown, "Confirm the server fingerprint first"));
        };
        let (r, seen) = open(&server.host, server.port, Some(expected.clone())).await;
        match (r, seen) {
            (Err(_), Some(s)) if s.print != expected => {
                Err(AppError::new(Code::HostKeyChanged, format!("Expected {expected}, received {}", s.print)))
            }
            (r, s) => Ok((r?, s.map(|s| s.key).unwrap_or_default())),
        }
    }

    pub fn is_closed(&self) -> bool {
        self.handle.is_closed()
    }

    /// Wraps a script so it behaves the same whatever the login shell is.
    fn wrap(&self, script: &str) -> String {
        format!("{}sh -c {}", if self.sudo { "sudo -n " } else { "" }, q(script))
    }

    async fn session(&self) -> Result<Channel<client::Msg>> {
        within(self.handle.channel_open_session()).await
    }

    /// A conversation with the SFTP server, which works as root when the server uses sudo.
    pub async fn sftp(&self) -> Result<ChannelStream<client::Msg>> {
        let ch = self.session().await?;
        if self.sudo {
            let known = "/usr/lib/openssh/sftp-server /usr/libexec/openssh/sftp-server /usr/lib/ssh/sftp-server /usr/libexec/sftp-server";
            let script = format!(r#"for p in {known}; do [ -x "$p" ] && exec "$p"; done; exit 127"#);
            ch.exec(true, self.wrap(&script)).await?;
        } else {
            ch.request_subsystem(true, "sftp").await?;
        }
        Ok(ch.into_stream())
    }

    pub async fn exec(&self, script: &str) -> Result<Output> {
        self.exec_input(script, Bytes::new()).await
    }

    pub async fn exec_input(&self, script: &str, stdin: impl Into<Bytes>) -> Result<Output> {
        let mut stdout = Vec::new();
        let (code, stderr) = self
            .exec_stream(script, stdin.into(), |b| {
                stdout.extend_from_slice(&b);
                std::future::ready(Ok(()))
            })
            .await?;
        Ok(Output { code, stdout, stderr })
    }

    /// Runs a script and hands each piece of its output to `sink` as it arrives.
    pub async fn exec_stream<F, Fut>(&self, script: &str, stdin: Bytes, mut sink: F) -> Result<(u32, String)>
    where
        F: FnMut(Bytes) -> Fut,
        Fut: Future<Output = Result<()>>,
    {
        let ch = self.session().await?;
        ch.exec(true, format!("LC_ALL=C; export LC_ALL; {}", self.wrap(script))).await?;
        let (mut rx, tx) = ch.split();
        let feed = async {
            // The command may end without reading its input; its exit code tells the story.
            if !stdin.is_empty() {
                let _ = tx.data_bytes(stdin).await;
            }
            let _ = tx.eof().await;
            std::future::pending::<()>().await
        };
        let read = async {
            let (mut code, mut stderr) = (None, Vec::new());
            while let Some(msg) = rx.wait().await {
                match msg {
                    ChannelMsg::Data { data } => sink(data).await?,
                    ChannelMsg::ExtendedData { data, .. } if stderr.len() < 64 * 1024 => {
                        stderr.extend_from_slice(&data)
                    }
                    ChannelMsg::ExitStatus { exit_status } => code = Some(exit_status),
                    ChannelMsg::ExitSignal { .. } => code = code.or(Some(255)),
                    _ => {}
                }
            }
            match code {
                Some(c) => Ok((c, String::from_utf8_lossy(&stderr).into_owned())),
                None => Err(AppError::new(Code::Network, "SSH: the connection was lost")),
            }
        };
        let r = tokio::select! { r = read => r, _ = feed => unreachable!() };
        let _ = tx.close().await;
        r
    }

    pub async fn tunnel(&self, host: &str, port: u16) -> Result<ChannelStream<client::Msg>> {
        let ch =
            within(self.handle.channel_open_direct_tcpip(host, port.into(), "127.0.0.1", 0)).await.map_err(|e| {
                AppError::new(Code::Network, format!("The server could not reach {host}:{port} ({})", e.detail))
            })?;
        Ok(ch.into_stream())
    }

    /// Listens on a loopback port while the guard lives, for programs that need a TCP address.
    pub async fn forward(self: &Arc<Self>, host: String, port: u16) -> Result<Forward> {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
        let local = listener.local_addr()?.port();
        let ssh = self.clone();
        let task = tokio::spawn(async move {
            let mut links = tokio::task::JoinSet::new();
            while let Ok((mut tcp, _)) = listener.accept().await {
                let (ssh, host) = (ssh.clone(), host.clone());
                links.spawn(async move {
                    if let Ok(mut remote) = ssh.tunnel(&host, port).await {
                        let _ = tokio::io::copy_bidirectional(&mut tcp, &mut remote).await;
                    }
                });
            }
        });
        Ok(Forward { port: local, task })
    }

    /// Starts an interactive session: a login shell, or `command` when given.
    pub async fn terminal(&self, command: Option<&str>, cols: u32, rows: u32) -> Result<Channel<client::Msg>> {
        let ch = self.session().await?;
        ch.request_pty(true, "xterm-256color", cols, rows, 0, 0, &[]).await?;
        match command {
            Some(c) => ch.exec(true, self.wrap(c)).await?,
            None => ch.request_shell(true).await?,
        }
        Ok(ch)
    }

    /// The login shell that `terminal` starts, in `folder`. It is that of the user even when the server uses sudo,
    /// and it starts anyway if that user cannot enter there, after saying why.
    pub async fn shell_in(&self, folder: &str, cols: u32, rows: u32) -> Result<Channel<client::Msg>> {
        if !folder.starts_with('/') || folder.contains('\0') {
            return Err(AppError::new(Code::Invalid, "The folder must be a full path"));
        }
        let ch = self.session().await?;
        ch.request_pty(true, "xterm-256color", cols, rows, 0, 0, &[]).await?;
        let script = format!(r#"cd -- {}; exec "${{SHELL:-/bin/sh}}" -l"#, q(folder));
        ch.exec(true, format!("exec sh -c {}", q(&script))).await?;
        Ok(ch)
    }
}

pub struct Forward {
    pub port: u16,
    task: JoinHandle<()>,
}
impl Drop for Forward {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn authenticate(h: &mut client::Handle<Client>, server: &Server, secret: Option<String>) -> Result<()> {
    let user = server.user.clone();
    let ok = match &server.auth {
        SshAuth::Key { path } => {
            let key = load_secret_key(path, secret.as_deref().filter(|s| !s.is_empty()))
                .map_err(|e| AppError::new(Code::Auth, format!("Private key {path}: {e}")))?;
            let hash = h.best_supported_rsa_hash().await?.flatten();
            h.authenticate_publickey(user, PrivateKeyWithHashAlg::new(Arc::new(key), hash)).await?.success()
        }
        SshAuth::Password => {
            let pass = secret.ok_or_else(|| AppError::new(Code::Auth, "The SSH password is missing"))?;
            h.authenticate_password(&user, &pass).await?.success() || keyboard_interactive(h, &user, &pass).await?
        }
    };
    if ok {
        Ok(())
    } else {
        Err(AppError::new(Code::Auth, format!("The server rejected the credentials of {}", server.user)))
    }
}

/// Some servers only offer the password through keyboard-interactive prompts.
async fn keyboard_interactive(h: &mut client::Handle<Client>, user: &str, pass: &str) -> Result<bool> {
    let mut r = h.authenticate_keyboard_interactive_start(user, None::<String>).await?;
    for _ in 0..4 {
        match r {
            KeyboardInteractiveAuthResponse::Success => return Ok(true),
            KeyboardInteractiveAuthResponse::Failure { .. } => return Ok(false),
            KeyboardInteractiveAuthResponse::InfoRequest { ref prompts, .. } => {
                let answers = prompts.iter().map(|_| pass.to_string()).collect();
                r = h.authenticate_keyboard_interactive_respond(answers).await?;
            }
        }
    }
    Ok(false)
}

/// Refused credentials are not sent again for a while, so automatic copies never get this computer
/// banned by tools such as fail2ban.
const REFUSED_FOR: Duration = Duration::from_secs(30 * 60);

#[derive(Default)]
struct Link {
    ssh: Option<Arc<Ssh>>,
    refused: Option<(std::time::Instant, AppError)>,
}

type Slot = Arc<tokio::sync::Mutex<Link>>;

/// One shared connection per server, reopened when it drops.
#[derive(Default)]
pub struct SshPool(Mutex<HashMap<String, Slot>>);

impl SshPool {
    pub async fn get(&self, server: &Server, secrets: &dyn SecretStore) -> Result<Arc<Ssh>> {
        let slot = self.0.lock().unwrap().entry(server.id.clone()).or_default().clone();
        let mut slot = slot.lock().await;
        if let Some(s) = slot.ssh.as_ref().filter(|s| !s.is_closed()) {
            return Ok(s.clone());
        }
        if let Some((_, e)) = slot.refused.as_ref().filter(|(at, _)| at.elapsed() < REFUSED_FOR) {
            return Err(e.clone());
        }
        match Ssh::connect(server, secrets).await {
            Ok(s) => {
                let s = Arc::new(s);
                *slot = Link { ssh: Some(s.clone()), refused: None };
                Ok(s)
            }
            Err(e) => {
                if e.code == Code::Auth {
                    slot.refused = Some((std::time::Instant::now(), e.clone()));
                }
                Err(e)
            }
        }
    }
    /// Allows another attempt with credentials that were refused.
    pub fn forgive(&self, id: &str) {
        let slot = self.0.lock().unwrap().get(id).cloned();
        let Some(slot) = slot else { return };
        // Busy means that an attempt is already on its way.
        if let Ok(mut s) = slot.try_lock() {
            s.refused = None;
        };
    }
    /// Forgets the connection, so the next use applies the new settings.
    pub fn drop_server(&self, id: &str) {
        self.0.lock().unwrap().remove(id);
    }
}

/// Lets blocking code read a stream produced by async code. Dropping the sender without
/// sending `Ok(empty)` means the stream was cut, which must not look like a normal end.
pub struct PipeReader {
    rx: mpsc::Receiver<Bytes>,
    cur: Bytes,
    ended: bool,
}

pub fn pipe() -> (mpsc::Sender<Bytes>, PipeReader) {
    let (tx, rx) = mpsc::channel(32);
    (tx, PipeReader { rx, cur: Bytes::new(), ended: false })
}

impl Read for PipeReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.cur.is_empty() && !self.ended {
            match self.rx.blocking_recv() {
                Some(b) if b.is_empty() => self.ended = true,
                Some(b) => self.cur = b,
                None => return Err(std::io::Error::new(std::io::ErrorKind::ConnectionAborted, "Transfer interrupted")),
            }
        }
        let n = buf.len().min(self.cur.len());
        buf[..n].copy_from_slice(&self.cur.split_to(n));
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn terminal_codes_are_removed() {
        let raw = b"\x1b]0;root@vps\x07\x1b[01;32mroot\x1b[0m:~# lss\x08 \x1b[K-la\r\n\x1b(Btotal";
        assert_eq!(super::plain(raw), "root:~# ls -la\ntotal");
    }

    #[test]
    fn quoting_neutralises_shell_syntax() {
        assert_eq!(super::q("a'b; $(rm)"), r"'a'\''b; $(rm)'");
    }
}
