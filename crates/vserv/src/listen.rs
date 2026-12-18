// SPDX-License-Identifier: AGPL-3.0-only

//! The VGENT port: TLS and plaintext gRPC on the same port. Each VGENT chooses with `server.tls`
//! (default true); a VGENT set to TLS never falls back to plaintext, so accepting both does not
//! weaken it.
//!
//! Each accepted connection is told apart by its first byte: a TLS ClientHello starts with 0x16, an
//! HTTP/2 connection preface with `P` ("PRI * HTTP/2.0"). TLS is handshaken here with rustls; a
//! plaintext connection is passed through and logged, so it is visible which hosts use it.

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::server::TlsStream;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::server::{Connected, TcpConnectInfo};

/// How long a new connection may take to send its first byte and finish the TLS handshake.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

pub struct Conn {
    io: Io,
    local: Option<SocketAddr>,
    remote: Option<SocketAddr>,
}

enum Io {
    Tls(Box<TlsStream<TcpStream>>),
    Plain(TcpStream),
}

impl Connected for Conn {
    type ConnectInfo = TcpConnectInfo;
    fn connect_info(&self) -> TcpConnectInfo {
        TcpConnectInfo { local_addr: self.local, remote_addr: self.remote }
    }
}

impl AsyncRead for Conn {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        match &mut self.get_mut().io {
            Io::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
            Io::Plain(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Conn {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        match &mut self.get_mut().io {
            Io::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
            Io::Plain(s) => Pin::new(s).poll_write(cx, buf),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.get_mut().io {
            Io::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
            Io::Plain(s) => Pin::new(s).poll_flush(cx),
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.get_mut().io {
            Io::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
            Io::Plain(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

/// ring, as on the VGENT side (rustls deprecates it only for lacking post-quantum key exchange;
/// aws-lc-rs needs a C/cmake build the cross builds do not have).
#[allow(deprecated)]
fn ring_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

pub fn tls_config(cert_pem: &str, key_pem: &str) -> anyhow::Result<rustls::ServerConfig> {
    let certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(cert_pem.as_bytes()).collect::<Result<_, _>>()?;
    anyhow::ensure!(!certs.is_empty(), "no certificate in the VGENT TLS certificate file");
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes())?;
    let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::new(ring_provider()))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    Ok(cfg)
}

/// Accepts connections on `listener` and yields ready ones (TLS handshaken, or plaintext).
pub fn incoming(
    listener: TcpListener,
    tls: rustls::ServerConfig,
    tcp_keepalive: Option<Duration>,
) -> ReceiverStream<io::Result<Conn>> {
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
    let (tx, rx) = tokio::sync::mpsc::channel(64);
    tokio::spawn(async move {
        loop {
            let (tcp, remote) = match listener.accept().await {
                Ok(x) => x,
                Err(e) => {
                    tracing::warn!(target: "conn", error = %e, "accept failed");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            let (acceptor, tx) = (acceptor.clone(), tx.clone());
            // Handshakes run on their own task so one slow peer does not hold up the others.
            tokio::spawn(async move {
                let local = tcp.local_addr().ok();
                let _ = tcp.set_nodelay(true);
                if let Some(idle) = tcp_keepalive {
                    let _ =
                        socket2::SockRef::from(&tcp).set_tcp_keepalive(&socket2::TcpKeepalive::new().with_time(idle));
                }
                let io = match tokio::time::timeout(HANDSHAKE_TIMEOUT, open(tcp, &acceptor)).await {
                    Ok(Ok(io)) => io,
                    Ok(Err(e)) => {
                        tracing::debug!(target: "conn", peer = %remote, error = %e, "VGENT handshake failed");
                        return;
                    }
                    Err(_) => {
                        tracing::debug!(target: "conn", peer = %remote, "VGENT handshake timed out");
                        return;
                    }
                };
                if matches!(io, Io::Plain(_)) {
                    tracing::info!(target: "conn", peer = %remote, "plaintext VGENT connection (server.tls=false on that host)");
                }
                let _ = tx.send(Ok(Conn { io, local, remote: Some(remote) })).await;
            });
        }
    });
    ReceiverStream::new(rx)
}

/// TLS when the first byte is a TLS handshake record, plaintext otherwise.
async fn open(tcp: TcpStream, acceptor: &tokio_rustls::TlsAcceptor) -> io::Result<Io> {
    let mut first = [0u8; 1];
    if tcp.peek(&mut first).await? == 0 {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "closed before sending anything"));
    }
    if first[0] == 0x16 {
        return Ok(Io::Tls(Box::new(acceptor.accept(tcp).await?)));
    }
    Ok(Io::Plain(tcp))
}
