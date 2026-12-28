//! Encrypted connections to mail servers, direct or through the SSH connection of a server.
use super::{Endpoint, Security};
use crate::{
    error::{AppError, Code, Result},
    ssh::Ssh,
};
use rustls::{
    client::{
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        WebPkiServerVerifier,
    },
    crypto::ring,
    pki_types::{CertificateDer, ServerName, UnixTime},
    ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme,
};
use sha2::{Digest, Sha256};
use std::{
    fmt,
    future::Future,
    io,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
    time::timeout,
};

const CONNECT: Duration = Duration::from_secs(20);

pub(super) fn network(detail: impl fmt::Display) -> AppError {
    AppError::new(Code::Network, format!("Mail: {detail}"))
}

/// Ends an operation that a silent server would leave waiting forever.
pub(super) async fn within<T, E: Into<AppError>>(
    seconds: u64,
    f: impl Future<Output = std::result::Result<T, E>>,
) -> Result<T> {
    match timeout(Duration::from_secs(seconds), f).await {
        Ok(r) => r.map_err(Into::into),
        Err(_) => Err(network("the server did not answer in time")),
    }
}

trait Duplex: AsyncRead + AsyncWrite + Send {}
impl<T: AsyncRead + AsyncWrite + Send> Duplex for T {}

/// Any connection, with or without encryption.
pub(super) struct Wire(Pin<Box<dyn Duplex>>);

#[cfg(test)]
impl Wire {
    pub fn over(stream: impl AsyncRead + AsyncWrite + Send + 'static) -> Self {
        Self(Box::pin(stream))
    }
}
impl fmt::Debug for Wire {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Wire")
    }
}
impl AsyncRead for Wire {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        self.0.as_mut().poll_read(cx, buf)
    }
}
impl AsyncWrite for Wire {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        self.0.as_mut().poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.as_mut().poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.as_mut().poll_shutdown(cx)
    }
}

/// Which certificates are good enough.
#[derive(Debug, Clone)]
pub(super) enum Trust {
    /// The connection already travels inside SSH, whose server was identified.
    Tunnel,
    /// Those of a known authority, or the one the user accepted, by its fingerprint.
    Known(Option<String>),
}

#[derive(Debug)]
struct Verifier {
    inner: Arc<WebPkiServerVerifier>,
    trust: Trust,
    /// Certificate that was refused.
    refused: Arc<Mutex<Option<String>>>,
}

pub(super) fn fingerprint(certificate: &[u8]) -> String {
    Sha256::digest(certificate).iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":")
}

impl ServerCertVerifier for Verifier {
    fn verify_server_cert(
        &self,
        cert: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        let accepted = match &self.trust {
            Trust::Tunnel => return Ok(ServerCertVerified::assertion()),
            Trust::Known(f) => f,
        };
        let print = fingerprint(cert);
        if accepted.as_ref() == Some(&print) {
            return Ok(ServerCertVerified::assertion());
        }
        self.inner.verify_server_cert(cert, chain, name, ocsp, now).inspect_err(|_| {
            *self.refused.lock().unwrap() = Some(print);
        })
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(m, c, d)
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(m, c, d)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Encrypts a connection. A certificate nobody vouches for ends with its fingerprint as the detail.
pub(super) async fn encrypt(plain: Wire, host: &str, trust: &Trust) -> Result<Wire> {
    let fail = |e: String| network(format!("TLS: {e}"));
    #[allow(deprecated)] // ring builds without NASM or CMake, unlike aws-lc-rs
    let provider = Arc::new(ring::default_provider());
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let inner = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .map_err(|e| fail(e.to_string()))?;
    let refused = Arc::new(Mutex::new(None));
    let verifier = Verifier { inner, trust: trust.clone(), refused: refused.clone() };
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| fail(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    let name = ServerName::try_from(host.to_string()).map_err(|e| AppError::new(Code::Invalid, e.to_string()))?;
    match timeout(CONNECT, tokio_rustls::TlsConnector::from(Arc::new(config)).connect(name, plain)).await {
        Ok(Ok(s)) => Ok(Wire(Box::pin(s))),
        Ok(Err(e)) => Err(match refused.lock().unwrap().take() {
            Some(print) => AppError::new(Code::Certificate, print),
            None => fail(e.to_string()),
        }),
        Err(_) => Err(network("the server did not answer in time")),
    }
}

/// Opens the connection, encrypted from the start when the endpoint asks for it.
pub(super) async fn open(e: &Endpoint, ssh: Option<&Ssh>, trust: &Trust) -> Result<Wire> {
    let plain = match ssh {
        Some(s) => Wire(Box::pin(s.tunnel(&e.host, e.port).await?)),
        None => {
            let tcp = within(CONNECT.as_secs(), async {
                TcpStream::connect((e.host.as_str(), e.port)).await.map_err(|x| network(format!("{}: {x}", e.host)))
            })
            .await?;
            let _ = tcp.set_nodelay(true);
            Wire(Box::pin(tcp))
        }
    };
    match e.security {
        Security::Tls => encrypt(plain, &e.host, trust).await,
        Security::Starttls => Ok(plain),
    }
}
