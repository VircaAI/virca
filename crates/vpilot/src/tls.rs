// SPDX-License-Identifier: AGPL-3.0-only
//! TLS of the pilot API.
//!
//! - **Server (VPILOT):** a self-signed certificate made on first start in `keys/pilot-grpc.crt` +
//!   `keys/pilot-grpc.key` (not vserv's `grpc.*`, which may share the folder). VSERV trusts it by its SHA-256 fingerprint (`pilot.tls.fingerprint`), so no CA
//!   or DNS name is needed, as for the VGENT port.
//! - **Client (VSERV):** [`channel`] connects with the fingerprint pinned; a different certificate
//!   is refused until the pinned value is cleared.

use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::server::TlsStream;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::server::{Connected, TcpConnectInfo};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// ring, as for the VGENT port (aws-lc-rs needs a C/cmake build the cross builds do not have).
#[allow(deprecated)]
fn ring_provider() -> CryptoProvider {
    rustls::crypto::ring::default_provider()
}

pub struct Cert {
    pub cert_pem: String,
    pub key_pem: String,
    /// Lowercase hex SHA-256 of the DER certificate: what VSERV pins.
    pub fingerprint: String,
}

/// The pilot API certificate in `keys_dir`, made when missing.
pub fn load_or_create(keys_dir: &Path) -> anyhow::Result<Cert> {
    std::fs::create_dir_all(keys_dir)?;
    let (c, k) = (keys_dir.join("pilot-grpc.crt"), keys_dir.join("pilot-grpc.key"));
    if !c.exists() || !k.exists() {
        let key = rcgen::KeyPair::generate()?;
        let mut params = rcgen::CertificateParams::new(vec!["vpilot".to_string()])?;
        params.distinguished_name = rcgen::DistinguishedName::new();
        params.distinguished_name.push(rcgen::DnType::CommonName, "VIRCA vpilot");
        params.not_after = rcgen::date_time_ymd(2099, 12, 31);
        let cert = params.self_signed(&key)?;
        write_private(&k, key.serialize_pem().as_bytes())?;
        std::fs::write(&c, cert.pem())?;
    }
    let cert_pem = std::fs::read_to_string(&c)?;
    let key_pem = std::fs::read_to_string(&k)?;
    let der = CertificateDer::from_pem_slice(cert_pem.as_bytes())?;
    let fingerprint = hex::encode(Sha256::digest(der.as_ref()));
    Ok(Cert { cert_pem, key_pem, fingerprint })
}

/// A certificate and key the operator gave (`tls.cert` / `tls.key` in vpilot.conf), for VSERVs that
/// check it against a CA (`pilot.tls.ca`) instead of pinning the fingerprint.
pub fn load_files(cert: &Path, key: &Path) -> anyhow::Result<Cert> {
    let cert_pem = std::fs::read_to_string(cert).map_err(|e| anyhow::anyhow!("tls.cert {}: {e}", cert.display()))?;
    let key_pem = std::fs::read_to_string(key).map_err(|e| anyhow::anyhow!("tls.key {}: {e}", key.display()))?;
    let der = CertificateDer::from_pem_slice(cert_pem.as_bytes())?;
    PrivateKeyDer::from_pem_slice(key_pem.as_bytes())?;
    let fingerprint = hex::encode(Sha256::digest(der.as_ref()));
    Ok(Cert { cert_pem, key_pem, fingerprint })
}

fn write_private(path: &Path, data: &[u8]) -> io::Result<()> {
    use std::io::Write;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(path)?.write_all(data)
}

// ---- server -------------------------------------------------------------------------------

pub struct Conn {
    io: Box<TlsStream<TcpStream>>,
    local: Option<SocketAddr>,
    remote: Option<SocketAddr>,
}

impl Connected for Conn {
    type ConnectInfo = TcpConnectInfo;
    fn connect_info(&self) -> TcpConnectInfo {
        TcpConnectInfo { local_addr: self.local, remote_addr: self.remote }
    }
}

impl AsyncRead for Conn {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.get_mut().io.as_mut()).poll_read(cx, buf)
    }
}

impl AsyncWrite for Conn {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(self.get_mut().io.as_mut()).poll_write(cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.get_mut().io.as_mut()).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.get_mut().io.as_mut()).poll_shutdown(cx)
    }
}

/// TLS connections accepted on `listener` (plaintext is refused: the secret travels in each call).
pub fn incoming(listener: TcpListener, cert: &Cert) -> anyhow::Result<ReceiverStream<io::Result<Conn>>> {
    let certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(cert.cert_pem.as_bytes()).collect::<Result<_, _>>()?;
    let key = PrivateKeyDer::from_pem_slice(cert.key_pem.as_bytes())?;
    let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::new(ring_provider()))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    // h2 for the pilot API, http/1.1 for the console VSERV forwards.
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let (tx, rx) = tokio::sync::mpsc::channel(64);
    tokio::spawn(async move {
        loop {
            let (tcp, remote) = match listener.accept().await {
                Ok(x) => x,
                Err(e) => {
                    tracing::warn!(target: "pilot", error = %e, "accept failed");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            let (acceptor, tx) = (acceptor.clone(), tx.clone());
            tokio::spawn(async move {
                let local = tcp.local_addr().ok();
                let _ = tcp.set_nodelay(true);
                match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await {
                    Ok(Ok(io)) => {
                        let _ = tx.send(Ok(Conn { io: Box::new(io), local, remote: Some(remote) })).await;
                    }
                    Ok(Err(e)) => tracing::debug!(target: "pilot", peer = %remote, error = %e, "TLS handshake failed"),
                    Err(_) => tracing::debug!(target: "pilot", peer = %remote, "TLS handshake timed out"),
                }
            });
        }
    });
    Ok(ReceiverStream::new(rx))
}

// ---- client -------------------------------------------------------------------------------

/// Fingerprint of the certificate VPILOT presented on the last handshake.
pub type Seen = Arc<Mutex<Option<String>>>;

#[derive(Debug)]
struct PinVerifier {
    expected: Option<String>,
    seen: Seen,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for PinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let fp = hex::encode(Sha256::digest(end_entity.as_ref()));
        *self.seen.lock().unwrap() = Some(fp.clone());
        match &self.expected {
            Some(want) if !want.eq_ignore_ascii_case(&fp) => Err(rustls::Error::General(format!(
                "VPILOT TLS certificate {fp} is not the pinned one (clear pilot.tls.fingerprint in vserv.conf to trust a reinstalled VPILOT)"
            ))),
            _ => Ok(ServerCertVerified::assertion()),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

/// How VSERV trusts a VPILOT's certificate.
#[derive(Clone, Default)]
pub enum Trust {
    /// By SHA-256 fingerprint (`pilot.tls.fingerprint`); None accepts the first one and reports it.
    #[default]
    Pin,
    /// By a CA (`pilot.tls.ca`): the certificate must chain to it and name the address's host.
    Ca(Arc<rustls::RootCertStore>),
}

impl Trust {
    /// Whether `other` accepts the same certificates.
    pub(crate) fn same(&self, other: &Trust) -> bool {
        match (self, other) {
            (Trust::Pin, Trust::Pin) => true,
            (Trust::Ca(a), Trust::Ca(b)) => a.roots == b.roots,
            _ => false,
        }
    }
}

/// Reads a PEM CA file for [`Trust::Ca`].
pub fn load_ca(path: &Path) -> anyhow::Result<Trust> {
    let pem = std::fs::read(path).map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))?;
    let mut roots = rustls::RootCertStore::empty();
    for c in CertificateDer::pem_slice_iter(&pem) {
        roots.add(c?)?;
    }
    anyhow::ensure!(!roots.is_empty(), "{} holds no certificate", path.display());
    Ok(Trust::Ca(Arc::new(roots)))
}

/// `host:port` without an `https://` prefix (pilot.addrs may carry one).
pub fn bare_addr(addr: &str) -> &str {
    addr.trim().trim_start_matches("https://").trim_end_matches('/')
}

fn client_config(
    addr: &str,
    trust: &Trust,
    expected: Option<String>,
    seen: Seen,
    alpn: &[u8],
) -> anyhow::Result<(rustls::ClientConfig, ServerName<'static>)> {
    let provider = Arc::new(ring_provider());
    let builder =
        rustls::ClientConfig::builder_with_provider(provider.clone()).with_safe_default_protocol_versions()?;
    let (mut cfg, name) = match trust {
        Trust::Pin => (
            builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(PinVerifier { expected, seen, provider }))
                .with_no_client_auth(),
            ServerName::try_from("vpilot").expect("static name").to_owned(),
        ),
        Trust::Ca(roots) => {
            let host = bare_addr(addr).rsplit_once(':').map(|(h, _)| h).unwrap_or(addr);
            let host = host.trim_start_matches('[').trim_end_matches(']').to_string();
            (
                builder.with_root_certificates(roots.clone()).with_no_client_auth(),
                ServerName::try_from(host).map_err(|e| anyhow::anyhow!("{addr}: {e}"))?,
            )
        }
    };
    cfg.alpn_protocols = vec![alpn.to_vec()];
    Ok((cfg, name))
}

/// How long TCP connect plus the TLS handshake may take.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// A gRPC channel to VPILOT at `addr` over TLS with `expected` pinned (None: accept and report the
/// fingerprint in `seen`, for the first connection), or checked against a CA.
pub async fn channel(
    addr: &str,
    trust: &Trust,
    expected: Option<String>,
    seen: Seen,
) -> anyhow::Result<tonic::transport::Channel> {
    let (cfg, name) = client_config(addr, trust, expected, seen, b"h2")?;
    let tls = tokio_rustls::TlsConnector::from(Arc::new(cfg));
    let target = bare_addr(addr).to_string();
    let connector = tower::service_fn(move |_uri: tonic::transport::Uri| {
        let (tls, target, name) = (tls.clone(), target.clone(), name.clone());
        async move {
            // The limit is the connector's own so that running out of it is a connect error: the
            // caller then knows no request was sent ([`crate::client`]).
            tokio::time::timeout(CONNECT_TIMEOUT, async {
                let tcp = TcpStream::connect(&target).await?;
                tcp.set_nodelay(true)?;
                let stream = tls.connect(name, tcp).await?;
                Ok::<_, io::Error>(hyper_util::rt::TokioIo::new(stream))
            })
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "connect timed out"))?
        }
    });
    let endpoint = tonic::transport::Endpoint::from_shared(format!("https://{}", bare_addr(addr)))?
        .http2_keep_alive_interval(Duration::from_secs(15))
        .keep_alive_timeout(Duration::from_secs(10))
        .keep_alive_while_idle(true);
    Ok(endpoint.connect_with_connector(connector).await?)
}

/// An HTTP/1.1 client for the console on VPILOT at `addr`, with the same certificate check as the
/// pilot API (the fingerprint must already be pinned in [`Trust::Pin`]), and the base URL to use.
/// The URL always names `vpilot` (or the CA host) as host and is resolved to `addr`, so the
/// certificate check sees the name it expects.
pub fn http_client(addr: &str, trust: &Trust, expected: Option<String>) -> anyhow::Result<(reqwest::Client, String)> {
    if matches!(trust, Trust::Pin) {
        anyhow::ensure!(expected.is_some(), "{addr}: the VPILOT certificate is not pinned yet");
    }
    let (cfg, name) = client_config(addr, trust, expected, Seen::default(), b"http/1.1")?;
    let target: SocketAddr = std::net::ToSocketAddrs::to_socket_addrs(bare_addr(addr))?
        .next()
        .ok_or_else(|| anyhow::anyhow!("{addr}: no address"))?;
    let host = match &name {
        ServerName::DnsName(d) => d.as_ref().to_string(),
        ServerName::IpAddress(_) => bare_addr(addr).rsplit_once(':').map(|(h, _)| h.to_string()).unwrap_or_default(),
        _ => "vpilot".into(),
    };
    let mut b = reqwest::Client::builder()
        .use_preconfigured_tls(cfg)
        .http1_only()
        .connect_timeout(Duration::from_secs(5))
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy();
    if matches!(name, ServerName::DnsName(_)) {
        b = b.resolve(&host, target);
    }
    Ok((b.build()?, format!("https://{host}:{}", target.port())))
}
