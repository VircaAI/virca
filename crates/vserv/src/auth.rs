// SPDX-License-Identifier: AGPL-3.0-only

//! Password hashing, keys and tokens.
//!
//! Login passwords are stored as one-way argon2id hashes (per-user salt) mixed with a
//! per-install pepper. The pepper is generated on first run into `keys/pepper`; it is
//! never compiled into the binary, so neither a database dump nor a decompiled binary
//! is enough to recover or test passwords offline.

use std::fs;
use std::io::Write;
use std::path::Path;

use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};

pub const RESERVED: [&str; 1] = ["system"];

const COMMON: &[&str] = &[
    "password",
    "12345678",
    "123456789",
    "1234567890",
    "qwerty123",
    "11111111",
    "password1",
    "iloveyou",
    "admin123",
    "welcome1",
    "abc12345",
    "qwertyui",
    "00000000",
    "letmein1",
    "changeme",
    "virca123",
];

pub struct Keys {
    pepper: Vec<u8>,
    dummy: std::sync::OnceLock<String>,
    /// Signs lib manifests and run requests; vgent pins the public half on first contact.
    pub sign: ed25519_dalek::SigningKey,
}

impl Keys {
    /// Loads `<keys.dir>/pepper`, creating it (32 random bytes, mode 0600) on first run.
    pub fn load_or_create(dir: &Path) -> anyhow::Result<Self> {
        fs::create_dir_all(dir)?;
        let path = dir.join("pepper");
        if !path.exists() {
            let mut b = [0u8; 32];
            OsRng.fill_bytes(&mut b);
            write_private(&path, &b)?;
        }
        let pepper = fs::read(&path)?;
        anyhow::ensure!(pepper.len() >= 16, "{} is too short", path.display());
        let sign_path = dir.join("sign.key");
        if !sign_path.exists() {
            let mut b = [0u8; 32];
            OsRng.fill_bytes(&mut b);
            write_private(&sign_path, &b)?;
        }
        let raw = fs::read(&sign_path)?;
        let seed: [u8; 32] =
            raw.as_slice().try_into().map_err(|_| anyhow::anyhow!("{} must be 32 bytes", sign_path.display()))?;
        Ok(Self { pepper, dummy: Default::default(), sign: ed25519_dalek::SigningKey::from_bytes(&seed) })
    }

    #[cfg(test)]
    pub fn for_test() -> Self {
        Self {
            pepper: vec![7u8; 32],
            dummy: Default::default(),
            sign: ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]),
        }
    }

    fn argon(&self) -> Argon2<'_> {
        let params = Params::new(64 * 1024, 3, 1, None).expect("valid argon2 params");
        Argon2::new_with_secret(&self.pepper, Algorithm::Argon2id, Version::V0x13, params).expect("valid secret")
    }

    pub fn hash_password(&self, password: &str) -> anyhow::Result<String> {
        let salt = SaltString::generate(&mut OsRng);
        Ok(self.argon().hash_password(password.as_bytes(), &salt).map_err(|e| anyhow::anyhow!("{e}"))?.to_string())
    }

    /// Runs a full verification against a throwaway hash so unknown usernames take as long as known ones.
    pub fn burn_time(&self, password: &str) {
        let h = self.dummy.get_or_init(|| self.hash_password("not-a-real-password").unwrap_or_default());
        let _ = self.verify_password(password, h);
    }

    pub fn verify_password(&self, password: &str, phc: &str) -> bool {
        PasswordHash::new(phc).map(|h| self.argon().verify_password(password.as_bytes(), &h).is_ok()).unwrap_or(false)
    }
}

#[cfg(unix)]
pub(crate) fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?;
    f.write_all(data)
}

#[cfg(not(unix))]
pub(crate) fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let mut f = fs::OpenOptions::new().write(true).create_new(true).open(path)?;
    f.write_all(data)
}

/// Random token for sessions, CSRF and setup codes (hex, 32 bytes of entropy by default).
pub fn token(bytes: usize) -> String {
    let mut b = vec![0u8; bytes];
    OsRng.fill_bytes(&mut b);
    hex::encode(b)
}

/// Session tokens are high-entropy, so a plain SHA-256 is enough for storage.
pub fn token_hash(t: &str) -> String {
    hex::encode(Sha256::digest(t.as_bytes()))
}

pub struct PasswordPolicy {
    pub min_length: usize,
    pub reject_common: bool,
}

impl PasswordPolicy {
    pub fn check(&self, password: &str) -> Result<(), String> {
        if password.chars().count() < self.min_length {
            return Err(format!("password must be at least {} characters", self.min_length));
        }
        if self.reject_common && COMMON.contains(&password.to_ascii_lowercase().as_str()) {
            return Err("this password is too common".into());
        }
        Ok(())
    }
}

pub fn check_username(name: &str) -> Result<(), String> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && name.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
        && !name.starts_with("mcp:");
    if !ok {
        return Err("username: 1-64 characters of letters, digits, '.', '_' or '-'".into());
    }
    if RESERVED.contains(&name) {
        return Err(format!("`{name}` is reserved"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_is_one_way_and_peppered() {
        let k = Keys::for_test();
        let h = k.hash_password("s3cret-pass").unwrap();
        assert!(h.starts_with("$argon2id$v=19$m=65536,t=3,p=1$"));
        assert!(!h.contains("s3cret-pass"));
        assert!(k.verify_password("s3cret-pass", &h));
        assert!(!k.verify_password("wrong", &h));
        let other = Keys {
            pepper: vec![9u8; 32],
            dummy: Default::default(),
            sign: ed25519_dalek::SigningKey::from_bytes(&[1u8; 32]),
        };
        assert!(!other.verify_password("s3cret-pass", &h), "a different pepper must not verify");
        assert_ne!(h, k.hash_password("s3cret-pass").unwrap(), "salt differs per hash");
    }

    #[test]
    fn policy_allows_common_by_default() {
        let lax = PasswordPolicy { min_length: 8, reject_common: false };
        assert!(lax.check("password").is_ok());
        assert!(lax.check("short").is_err());
        let strict = PasswordPolicy { min_length: 8, reject_common: true };
        assert!(strict.check("Password").is_err());
    }

    #[test]
    fn usernames() {
        assert!(check_username("admin").is_ok());
        assert!(check_username("system").is_err());
        assert!(check_username("mcp:bot").is_err());
        assert!(check_username("a b").is_err());
    }
}
