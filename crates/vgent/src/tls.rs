// SPDX-License-Identifier: AGPL-3.0-only

//! TLS to vserv's VGENT port with a pinned certificate.
//!
//! vserv's certificate is usually self-signed, so it is trusted by its SHA-256 fingerprint instead
//! of a CA: the first successful connection stores it as `server.tls.fingerprint` in vgent.conf
//! (an operator may also set it beforehand from vserv's startup banner), and every later
//! connection must present the same certificate. A different one is refused until the value is
//! cleared, the same rule as the pinned signing key.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use sha2::{Digest, Sha256};

/// Fingerprint of the certificate vserv presented on the last handshake.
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
                "vserv TLS certificate {fp} is not the pinned one (clear server.tls.fingerprint in vgent.conf to trust a reinstalled server)"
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

/// ring, the provider tonic's server TLS uses too. rustls marks it deprecated because it lacks
/// post-quantum key exchange; aws-lc-rs has it but needs a C/cmake build that the zig (Linux) and
/// MinGW (Windows) cross builds do not have.
#[allow(deprecated)]
fn ring_provider() -> CryptoProvider {
    rustls::crypto::ring::default_provider()
}

/// Opens a gRPC channel to `addr` (`host:port`) over TCP + TLS (ALPN h2). `expected` is the
/// pinned fingerprint, if any; `seen` receives the one vserv presented. `endpoint` carries the
/// HTTP/2 settings (keepalive pings, connect timeout); TCP keepalive is set on the socket here.
pub async fn channel(
    addr: &str,
    endpoint: tonic::transport::Endpoint,
    expected: Option<String>,
    seen: Seen,
    tcp_keepalive: Option<Duration>,
) -> anyhow::Result<tonic::transport::Channel> {
    let provider = Arc::new(ring_provider());
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinVerifier { expected, seen, provider }))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    let tls = tokio_rustls::TlsConnector::from(Arc::new(cfg));
    let target = addr.to_string();
    let connector = tower::service_fn(move |_uri: tonic::transport::Uri| {
        let (tls, target) = (tls.clone(), target.clone());
        async move {
            let tcp = tokio::net::TcpStream::connect(&target).await?;
            tcp.set_nodelay(true)?;
            if let Some(idle) = tcp_keepalive {
                socket2::SockRef::from(&tcp).set_tcp_keepalive(&socket2::TcpKeepalive::new().with_time(idle))?;
            }
            // The name is not checked (the certificate is pinned), but TLS needs one for SNI.
            let name = ServerName::try_from("vserv").expect("static name").to_owned();
            let stream = tls.connect(name, tcp).await?;
            Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(stream))
        }
    });
    Ok(endpoint.connect_with_connector(connector).await?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn verifier(expected: Option<&str>) -> (PinVerifier, Seen) {
        let seen: Seen = Default::default();
        let v = PinVerifier {
            expected: expected.map(str::to_string),
            seen: seen.clone(),
            provider: Arc::new(ring_provider()),
        };
        (v, seen)
    }

    #[test]
    fn pins_by_fingerprint() {
        let der = CertificateDer::from(vec![1u8, 2, 3]);
        let fp = hex::encode(Sha256::digest([1u8, 2, 3]));
        let name = ServerName::try_from("vserv").unwrap();
        let now = UnixTime::now();
        // Nothing pinned yet: accepted, and the fingerprint is reported for pinning.
        let (v, seen) = verifier(None);
        assert!(v.verify_server_cert(&der, &[], &name, &[], now).is_ok());
        assert_eq!(seen.lock().unwrap().as_deref(), Some(fp.as_str()));
        // Same certificate (case does not matter): accepted.
        let (v, _) = verifier(Some(&fp.to_uppercase()));
        assert!(v.verify_server_cert(&der, &[], &name, &[], now).is_ok());
        // Another certificate: refused.
        let (v, _) = verifier(Some(&"0".repeat(64)));
        assert!(v.verify_server_cert(&der, &[], &name, &[], now).is_err());
    }
}
