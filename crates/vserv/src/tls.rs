// SPDX-License-Identifier: AGPL-3.0-only

//! TLS certificate for the VGENT port (gRPC, 7800).
//!
//! On first start vserv makes a self-signed certificate in `keys/grpc.crt` + `keys/grpc.key`.
//! VGENT pins its SHA-256 fingerprint on first contact (`server.tls.fingerprint` in vgent.conf),
//! so no CA or DNS name is needed. `vgent.tls.cert` / `vgent.tls.key` in vserv.conf point at
//! another certificate (for example one from the company CA); VGENT pins that one the same way.

use std::path::Path;

use sha2::{Digest, Sha256};

pub struct GrpcCert {
    pub cert_pem: String,
    pub key_pem: String,
    /// Lowercase hex SHA-256 of the DER certificate: what VGENT pins.
    pub fingerprint: String,
}

pub fn load_or_create(home: &Path, keys_dir: &Path, conf: &virca_conf::Conf) -> anyhow::Result<GrpcCert> {
    let (cert_path, key_path) = match (conf.get("vgent.tls.cert"), conf.get("vgent.tls.key")) {
        (Some(c), Some(k)) if !c.trim().is_empty() && !k.trim().is_empty() => {
            (home.join(c.trim()), home.join(k.trim()))
        }
        (Some(c), _) if !c.trim().is_empty() => anyhow::bail!("vgent.tls.cert is set but vgent.tls.key is not"),
        (_, Some(k)) if !k.trim().is_empty() => anyhow::bail!("vgent.tls.key is set but vgent.tls.cert is not"),
        _ => {
            let dir = keys_dir.to_path_buf();
            std::fs::create_dir_all(&dir)?;
            let (c, k) = (dir.join("grpc.crt"), dir.join("grpc.key"));
            if !c.exists() || !k.exists() {
                let key = rcgen::KeyPair::generate()?;
                let mut params = rcgen::CertificateParams::new(vec!["vserv".to_string()])?;
                params.distinguished_name = rcgen::DistinguishedName::new();
                params.distinguished_name.push(rcgen::DnType::CommonName, "VIRCA vserv");
                // Pinned by fingerprint, so a long life only spares a re-pin; replace it any time.
                params.not_after = rcgen::date_time_ymd(2099, 12, 31);
                let cert = params.self_signed(&key)?;
                crate::auth::write_private(&k, key.serialize_pem().as_bytes())?;
                std::fs::write(&c, cert.pem())?;
                tracing::info!(target: "boot", cert = %c.display(), "created the VGENT port TLS certificate");
            }
            (c, k)
        }
    };
    let cert_pem = std::fs::read_to_string(&cert_path).map_err(|e| anyhow::anyhow!("{}: {e}", cert_path.display()))?;
    let key_pem = std::fs::read_to_string(&key_path).map_err(|e| anyhow::anyhow!("{}: {e}", key_path.display()))?;
    let fingerprint = fingerprint_pem(&cert_pem)?;
    Ok(GrpcCert { cert_pem, key_pem, fingerprint })
}

/// Fingerprint of the first certificate in a PEM file (the leaf).
fn fingerprint_pem(pem: &str) -> anyhow::Result<String> {
    let b64: String = pem
        .lines()
        .skip_while(|l| !l.starts_with("-----BEGIN CERTIFICATE-----"))
        .skip(1)
        .take_while(|l| !l.starts_with("-----END CERTIFICATE-----"))
        .collect();
    anyhow::ensure!(!b64.is_empty(), "no certificate in the PEM file");
    let der = base64_decode(&b64).ok_or_else(|| anyhow::anyhow!("bad base64 in the certificate"))?;
    Ok(hex::encode(Sha256::digest(&der)))
}

fn base64_decode(s: &str) -> Option<Vec<u8>> {
    let val = |c: u8| -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        } as u32)
    };
    let bytes: Vec<u8> = s.bytes().filter(|c| !c.is_ascii_whitespace() && *c != b'=').collect();
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    for chunk in bytes.chunks(4) {
        let mut n = 0u32;
        for (i, c) in chunk.iter().enumerate() {
            n |= val(*c)? << (18 - 6 * i);
        }
        out.push((n >> 16) as u8);
        if chunk.len() > 2 {
            out.push((n >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(n as u8);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_once_and_fingerprint_matches_der() {
        let home = std::env::temp_dir().join(format!("vserv-tls-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&home).unwrap();
        let conf = virca_conf::Conf::default();
        let a = load_or_create(&home, &home.join("keys"), &conf).unwrap();
        let b = load_or_create(&home, &home.join("keys"), &conf).unwrap();
        assert_eq!(a.fingerprint, b.fingerprint, "the certificate is kept across starts");
        assert_eq!(a.fingerprint.len(), 64);
        let made = rcgen::generate_simple_self_signed(vec!["x".into()]).unwrap();
        assert_eq!(fingerprint_pem(&made.cert.pem()).unwrap(), hex::encode(Sha256::digest(made.cert.der())));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(home.join("keys/grpc.key")).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "grpc.key must be 0600");
        }
        // Setting only one of cert/key must fail rather than silently falling back.
        let mut only_cert = virca_conf::Conf::default();
        only_cert.set("vgent.tls.cert", "custom.crt");
        assert!(load_or_create(&home, &home.join("keys"), &only_cert).is_err());
        let mut only_key = virca_conf::Conf::default();
        only_key.set("vgent.tls.key", "custom.key");
        assert!(load_or_create(&home, &home.join("keys"), &only_key).is_err());
        let _ = std::fs::remove_dir_all(&home);
    }
}
