// SPDX-License-Identifier: AGPL-3.0-only

//! Encryption at rest for secrets vserv keeps in sqlite (for now: the LLM API key).
//!
//! The data key is `keys/data.key` (32 random bytes, mode 0600), created on first start and kept
//! apart from the login keys. Values are sealed with ChaCha20-Poly1305 and stored as
//! `v1:<hex nonce><hex ciphertext>`, so a copy of the database alone does not reveal them.

use std::path::Path;
use std::sync::OnceLock;

use chacha20poly1305::aead::{Aead, AeadCore, KeyInit, OsRng};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};

static CIPHER: OnceLock<ChaCha20Poly1305> = OnceLock::new();

/// Loads or creates `<keys.dir>/data.key`. Call once at start.
pub fn init(dir: &Path) -> anyhow::Result<()> {
    std::fs::create_dir_all(dir)?;
    let path = dir.join("pilot-data.key");
    if !path.exists() {
        write_private(&path, &ChaCha20Poly1305::generate_key(&mut OsRng))?;
    }
    let raw = std::fs::read(&path)?;
    anyhow::ensure!(raw.len() == 32, "{} must be 32 bytes", path.display());
    let _ = CIPHER.set(ChaCha20Poly1305::new(Key::from_slice(&raw)));
    Ok(())
}

#[cfg(unix)]
fn write_private(path: &Path, data: &[u8]) -> anyhow::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?;
    f.write_all(data)?;
    Ok(())
}

#[cfg(not(unix))]
fn write_private(path: &Path, data: &[u8]) -> anyhow::Result<()> {
    std::fs::write(path, data)?;
    Ok(())
}

fn cipher() -> anyhow::Result<&'static ChaCha20Poly1305> {
    CIPHER.get().ok_or_else(|| anyhow::anyhow!("secrets are not initialised"))
}

pub fn seal(plain: &str) -> anyhow::Result<String> {
    let nonce = ChaCha20Poly1305::generate_nonce(&mut OsRng);
    let ct = cipher()?.encrypt(&nonce, plain.as_bytes()).map_err(|_| anyhow::anyhow!("encryption failed"))?;
    Ok(format!("v1:{}{}", hex::encode(nonce), hex::encode(ct)))
}

pub fn open(sealed: &str) -> anyhow::Result<String> {
    let body = sealed.strip_prefix("v1:").ok_or_else(|| anyhow::anyhow!("unknown secret format"))?;
    let raw = hex::decode(body)?;
    anyhow::ensure!(raw.len() > 12, "secret is too short");
    let (nonce, ct) = raw.split_at(12);
    let plain = cipher()?
        .decrypt(Nonce::from_slice(nonce), ct)
        .map_err(|_| anyhow::anyhow!("cannot decrypt (keys/pilot-data.key changed?)"))?;
    Ok(String::from_utf8(plain)?)
}

pub fn init_for_test() {
    // A fresh random key per process: tests seal and open within one run.
    let _ = CIPHER.set(ChaCha20Poly1305::new(&ChaCha20Poly1305::generate_key(&mut OsRng)));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_and_open_round_trip_and_hide_the_value() {
        init_for_test();
        let s = seal("sk-ant-example-1234").unwrap();
        assert!(s.starts_with("v1:") && !s.contains("example"));
        assert_ne!(s, seal("sk-ant-example-1234").unwrap(), "fresh nonce each time");
        assert_eq!(open(&s).unwrap(), "sk-ant-example-1234");
        let mut bad = s.clone();
        bad.pop();
        bad.push(if s.ends_with('0') { '1' } else { '0' });
        assert!(open(&bad).is_err(), "tampering is detected");
    }
}
