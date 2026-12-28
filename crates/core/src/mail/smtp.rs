//! The few commands needed to hand a message to the server of the account.
use super::{
    wire::{self, encrypt, network, within, Trust, Wire},
    Endpoint, Security,
};
use crate::{
    error::{AppError, Code, Result},
    ssh::Ssh,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

const SECONDS: u64 = 60;
/// Accepting a message can take long while the server looks for viruses and spam.
const SECONDS_DATA: u64 = 600;

pub(super) struct Smtp {
    io: BufReader<Wire>,
    offers: Vec<String>,
}

fn refused(text: &str) -> AppError {
    AppError::new(Code::Mail, text.trim())
}

impl Smtp {
    async fn reply(&mut self) -> Result<(u16, String)> {
        let mut text = String::new();
        loop {
            let mut line = Vec::new();
            // A line has a limit, so a broken server cannot fill the memory.
            let n = (&mut self.io).take(8192).read_until(b'\n', &mut line).await.map_err(network)?;
            if n == 0 {
                return Err(network("the connection was lost"));
            }
            let line = String::from_utf8_lossy(&line).trim_end().to_string();
            let code = line.get(..3).and_then(|c| c.parse().ok());
            let Some(code) = code else { return Err(refused(&format!("Unexpected answer: {line}"))) };
            text += line.get(4..).unwrap_or("");
            if line.as_bytes().get(3) != Some(&b'-') {
                return Ok((code, text));
            }
            if text.len() > 64 * 1024 {
                return Err(refused("The answer of the server is too long"));
            }
            text.push('\n');
        }
    }

    /// Sends a line and returns the answer when its code starts as expected.
    async fn say(&mut self, line: &str, expected: u16) -> Result<String> {
        if line.contains(['\r', '\n']) {
            return Err(AppError::new(Code::Invalid, "Invalid line break"));
        }
        let (code, text) = within(SECONDS, async {
            self.io.write_all(format!("{line}\r\n").as_bytes()).await.map_err(network)?;
            self.io.flush().await.map_err(network)?;
            self.reply().await
        })
        .await?;
        if code / 100 == expected / 100 {
            Ok(text)
        } else {
            Err(refused(&format!("{text} ({code})")))
        }
    }

    async fn hello(&mut self) -> Result<()> {
        // A neutral name: the one of this computer is nobody's business.
        let text = self.say("EHLO [127.0.0.1]", 250).await?;
        self.offers = text.lines().skip(1).map(str::to_uppercase).collect();
        Ok(())
    }

    fn offers(&self, name: &str) -> bool {
        self.offers.iter().any(|o| o.split_whitespace().next() == Some(name))
    }

    pub async fn login(e: &Endpoint, ssh: Option<&Ssh>, trust: &Trust, user: &str, password: &str) -> Result<Self> {
        let mut s = Self { io: BufReader::new(wire::open(e, ssh, trust).await?), offers: vec![] };
        let (code, text) = within(SECONDS, s.reply()).await?;
        if code != 220 {
            return Err(refused(&text));
        }
        s.hello().await?;
        if e.security == Security::Starttls {
            // Without encryption the password must not leave.
            s.say("STARTTLS", 220).await?;
            // Whatever arrived before the encryption is dropped with the buffer.
            s = Self { io: BufReader::new(encrypt(s.io.into_inner(), &e.host, trust).await?), offers: vec![] };
            s.hello().await?;
        }
        let methods = s.offers.iter().find(|o| o.starts_with("AUTH")).cloned().unwrap_or_default();
        let done = if methods.contains("PLAIN") {
            s.say(&format!("AUTH PLAIN {}", STANDARD.encode(format!("\0{user}\0{password}"))), 235).await
        } else if methods.contains("LOGIN") {
            s.say("AUTH LOGIN", 334).await?;
            s.say(&STANDARD.encode(user), 334).await?;
            s.say(&STANDARD.encode(password), 235).await
        } else {
            return Err(refused("The server does not offer a known way to sign in for sending"));
        };
        // The answers that begin with 4 are problems of the server, not of the password.
        let wrong = |e: &AppError| e.code == Code::Mail && !e.detail.rsplit('(').next().unwrap_or("").starts_with('4');
        done.map_err(|e| if wrong(&e) { AppError::new(Code::Auth, e.detail) } else { e })?;
        Ok(s)
    }

    /// Hands over the message. All the recipients are accepted, or nothing is sent.
    pub async fn send(mut self, from: &str, to: &[String], message: &[u8]) -> Result<()> {
        let foreign = !from.is_ascii() || to.iter().any(|t| !t.is_ascii());
        if foreign && !self.offers("SMTPUTF8") {
            return Err(refused("The server does not accept addresses with these letters"));
        }
        let extra = if foreign { " SMTPUTF8" } else { "" };
        let body = if self.offers("8BITMIME") { " BODY=8BITMIME" } else { "" };
        self.say(&format!("MAIL FROM:<{from}>{body}{extra}"), 250).await?;
        for t in to {
            self.say(&format!("RCPT TO:<{t}>"), 250)
                .await
                .map_err(|e| AppError::new(e.code, format!("{t}: {}", e.detail)))?;
        }
        self.say("DATA", 354).await?;
        within(SECONDS_DATA, async {
            self.io.write_all(&stuffed(message)).await.map_err(network)?;
            self.io.flush().await.map_err(network)
        })
        .await?;
        // It is whole on its way from here on, so sending it again could make a second one.
        let (code, text) = within(SECONDS_DATA, self.reply()).await.map_err(|e| {
            if e.is_network() {
                AppError::new(Code::Unsure, e.detail)
            } else {
                e
            }
        })?;
        if code / 100 != 2 {
            return Err(refused(&format!("{text} ({code})")));
        }
        let _ = self.say("QUIT", 221).await;
        Ok(())
    }

    pub async fn quit(mut self) {
        let _ = self.say("QUIT", 221).await;
    }
}

/// The message with CRLF line ends, its leading dots doubled, and the final mark.
fn stuffed(message: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(message.len() + 64);
    let text = message.strip_suffix(b"\n").unwrap_or(message);
    for line in text.split(|b| *b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.starts_with(b".") {
            out.push(b'.');
        }
        // A lonely CR could be read as a line end by another server and smuggle a second message.
        out.extend(line.iter().filter(|b| **b != b'\r'));
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b".\r\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_lost_answer_does_not_say_that_nothing_was_sent() {
        let (here, there) = tokio::io::duplex(4096);
        let server = tokio::spawn(async move {
            let mut io = BufReader::new(there);
            let mut line = String::new();
            for answer in ["250 ok\r\n", "250 ok\r\n", "354 go\r\n"] {
                io.read_line(&mut line).await.unwrap();
                io.write_all(answer.as_bytes()).await.unwrap();
            }
            while !line.ends_with("\r\n.\r\n") {
                assert!(io.read_line(&mut line).await.unwrap() > 0);
            }
        });
        let s = Smtp { io: BufReader::new(Wire::over(here)), offers: vec![] };
        let e = s.send("a@x.test", &["b@x.test".into()], b"Subject: x\n\nhi\n").await.unwrap_err();
        assert_eq!(e.code, Code::Unsure, "{e:?}");
        server.await.unwrap();
    }

    #[test]
    fn a_message_cannot_end_itself() {
        let sent = super::stuffed(b"a\n.\nMAIL FROM:<x>\r\n..b\rc\n");
        assert_eq!(sent, b"a\r\n..\r\nMAIL FROM:<x>\r\n...bc\r\n.\r\n");
    }
}
