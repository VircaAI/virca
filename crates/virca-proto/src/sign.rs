// SPDX-License-Identifier: AGPL-3.0-only

//! Digests and ed25519 signatures for lib manifests and run requests.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::msg::{ExecStart, LibFile};

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// Order-independent digest of a file list: sha256 over sorted `path\tsha256\n` lines.
pub fn manifest_digest(files: &[LibFile]) -> String {
    let mut lines: Vec<String> = files.iter().map(|f| format!("{}\t{}\n", f.path, f.sha256)).collect();
    lines.sort();
    sha256_hex(lines.concat().as_bytes())
}

/// What the server signs for a run: everything vgent acts on except the signature itself.
pub fn exec_digest(e: &ExecStart) -> String {
    let params: String = e.params.iter().map(|(k, v)| format!("{}:{k}={}:{v}\n", k.len(), v.len())).collect();
    let lim = e.limits;
    let limits = format!(
        "{},{},{},{},{}",
        lim.max_line_bytes, lim.lines_per_hour, lim.bytes_per_hour, lim.reports_per_hour, lim.report_bytes_per_hour
    );
    let text = format!(
        "{}\n{}\n{}\n{}\n{}\n{}\n{}",
        e.br_exid,
        e.book,
        sha256_hex(e.source.as_bytes()),
        sha256_hex(params.as_bytes()),
        manifest_digest(&e.expect),
        e.timeout_sec,
        limits
    );
    sha256_hex(text.as_bytes())
}

/// What an [`crate::msg::IdReset`] signature covers.
pub fn id_reset_digest(old_id: &str, nonce: &str) -> String {
    sha256_hex(format!("id.reset\n{old_id}\n{nonce}").as_bytes())
}

pub fn sign(key: &SigningKey, digest: &str) -> String {
    hex::encode(key.sign(digest.as_bytes()).to_bytes())
}

pub fn public_hex(key: &SigningKey) -> String {
    hex::encode(key.verifying_key().to_bytes())
}

pub fn verify(public_hex: &str, digest: &str, signature_hex: &str) -> bool {
    let Ok(pk) = hex::decode(public_hex) else { return false };
    let Ok(pk) = <[u8; 32]>::try_from(pk.as_slice()) else { return false };
    let Ok(vk) = VerifyingKey::from_bytes(&pk) else { return false };
    let Ok(sig) = hex::decode(signature_hex) else { return false };
    let Ok(sig) = <[u8; 64]>::try_from(sig.as_slice()) else { return false };
    vk.verify(digest.as_bytes(), &Signature::from_bytes(&sig)).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// VGENT and VSERV are upgraded separately, so a dependency update must not change these bytes.
    /// Made with ed25519-dalek 2.2.0.
    #[test]
    fn keys_and_signatures_keep_their_bytes() {
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let public = "ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c";
        let signature = "c53286227905c3a56579ce4acd337862ce7ddb4746a6c439d111d8e1726d9b8f\
                         1849fdb4319afac645876d86a666f9f584b0ef08c1c24090f7a8f3d9f7665e01";
        assert_eq!(public_hex(&key), public);
        assert_eq!(sign(&key, "virca"), signature);
        assert!(verify(public, "virca", signature));
    }

    #[test]
    fn manifest_digest_ignores_order_and_signature_roundtrips() {
        let a = LibFile { path: "a.yaml".into(), sha256: "1".into() };
        let b = LibFile { path: "b.yaml".into(), sha256: "2".into() };
        assert_eq!(manifest_digest(&[a.clone(), b.clone()]), manifest_digest(&[b, a]));
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let d = sha256_hex(b"x");
        let s = sign(&key, &d);
        assert!(verify(&public_hex(&key), &d, &s));
        assert!(!verify(&public_hex(&key), &sha256_hex(b"y"), &s));
    }

    #[test]
    fn exec_digest_changes_on_any_signed_field_and_id_reset_signs() {
        let mut params = std::collections::BTreeMap::new();
        params.insert("k".into(), "v".into());
        let base = ExecStart {
            br_exid: "ex-1".into(),
            book: "check".into(),
            source: "ACTION \"a\" { STEP \"s\" { ok(\"x\"); } }".into(),
            params,
            expect: vec![LibFile { path: "f.yaml".into(), sha256: "abc".into() }],
            timeout_sec: 30,
            limits: crate::limits::LogLimits::default(),
            signature: String::new(),
        };
        let d0 = exec_digest(&base);
        let mut t = base.clone();
        t.br_exid = "ex-2".into();
        assert_ne!(exec_digest(&t), d0);
        let mut t = base.clone();
        t.book = "other".into();
        assert_ne!(exec_digest(&t), d0);
        let mut t = base.clone();
        t.source.push(' ');
        assert_ne!(exec_digest(&t), d0);
        let mut t = base.clone();
        t.params.insert("k".into(), "v2".into());
        assert_ne!(exec_digest(&t), d0);
        let mut t = base.clone();
        t.expect[0].sha256 = "def".into();
        assert_ne!(exec_digest(&t), d0);
        let mut t = base.clone();
        t.timeout_sec = 31;
        assert_ne!(exec_digest(&t), d0);
        let mut t = base.clone();
        t.limits.lines_per_hour += 1;
        assert_ne!(exec_digest(&t), d0);

        let key = SigningKey::from_bytes(&[9u8; 32]);
        let rd = id_reset_digest("vid-old", "nonce-1");
        let sig = sign(&key, &rd);
        assert!(verify(&public_hex(&key), &rd, &sig));
        assert!(!verify(&public_hex(&key), &id_reset_digest("vid-old", "nonce-2"), &sig));
        assert!(!verify(&public_hex(&key), &id_reset_digest("vid-other", "nonce-1"), &sig));
    }
}
