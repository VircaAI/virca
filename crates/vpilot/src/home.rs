// SPDX-License-Identifier: AGPL-3.0-only
//! VPILOT's home: `conf/vpilot.conf` (written with defaults and a fresh `pilot.secret` on first start),
//! `keys/pilot-*` (the key that encrypts stored API keys, the pilot API certificate), `pilot-data/pilot.db`
//! (its own SQLite folder, never VSERV's `data/`),
//! `logs/vpilot.*`. The vserv package carries vpilot, so this home is usually VSERV's: every file
//! name is VPILOT's own and never one of vserv's.

use std::io::Write;
use std::path::{Path, PathBuf};

use rand::RngCore;
use virca_conf::Conf;

pub const DEFAULT_PORT: u16 = 7802;

const CONF_TEMPLATE: &str = r#"# ==================================================
# VPILOT settings (vpilot.conf)
# VPILOT runs VIRCA's AI work. VSERV sends it AI work over the pilot API (gRPC, below);
# VPILOT acts only through VSERV's MCP endpoint with the token VSERV issued for that work.
# Edit, then restart: bin/virca.sh restart
# ==================================================

# Address the pilot API listens on. Loopback by default: VSERV on the same host.
# To serve a VSERV on another host, use an interface address and keep the port closed to others.
listen=127.0.0.1:7802

# VSERV's MCP endpoint (its Web UI address + /mcp). A VSERV on another host needs an https://
# address (a proxy in front of VSERV): VPILOT sends pilot.secret there and does not start with
# http:// for another host. For a certificate signed by a private CA, name the CA file (PEM) in
# vserv.tls.ca.
vserv.mcp.url=http://127.0.0.1:7801/mcp
vserv.tls.ca=

# The port above always speaks TLS: the pilot API (gRPC) and the VPILOT console VSERV forwards at
# /pilot/. Empty: a self-signed certificate is made in keys/pilot-grpc.* on first start and VSERV pins
# its fingerprint. To use your own certificate (VSERV then checks it with pilot.tls.ca), set both.
tls.cert=
tls.key=

# Shared secret VSERV sends with every pilot API call. Generated on first start. A VSERV in the same
# home reads it from here; a VSERV elsewhere needs the same value as pilot.secret in its vserv.conf.
pilot.secret=__SECRET__

# Most AI runs handled at once; one more is answered busy and VSERV tries another VPILOT.
run.max.concurrent=8
# Most requests on the wire to model providers at once. Single model calls (ai_ask, approvals) take
# one of these but no run slot. Default: run.max.concurrent, at least 4.
# llm.max.concurrent=8

# Folders, relative to this VPILOT's home (~/ and absolute paths work). pilot-data holds VPILOT's
# SQLite database (pilot.db), apart from VSERV's data/ in the same home: back it up with keys/.
data.dir=./pilot-data
keys.dir=./keys
log.dir=./logs
log.level=INFO
# Days of vpilot.log.<date> files kept (0 keeps all).
log.keep.days=14
"#;

/// The config at `path`, written with defaults and a new secret when it does not exist yet.
pub fn load_or_init(path: &Path) -> anyhow::Result<Conf> {
    if !path.exists() {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let mut secret = [0u8; 24];
        rand::thread_rng().fill_bytes(&mut secret);
        let text = CONF_TEMPLATE.replace("__SECRET__", &hex::encode(secret));
        let mut f = private_file(path)?;
        f.write_all(text.as_bytes())?;
    }
    Ok(Conf::load(path)?)
}

/// A folder setting resolved against the home.
pub fn dir(conf: &Conf, home: &Path, key: &str, default: &str) -> PathBuf {
    let v = conf.get_or(key, default);
    if let Some(rest) = v.strip_prefix("~/") {
        if let Some(h) = std::env::var_os("HOME") {
            return PathBuf::from(h).join(rest);
        }
    }
    let p = PathBuf::from(v);
    if p.is_absolute() {
        p
    } else {
        home.join(p)
    }
}

/// The 32-byte key that encrypts stored API keys (`keys/pilot-data.key`), made on first start.
pub fn data_key(keys_dir: &Path) -> anyhow::Result<[u8; 32]> {
    std::fs::create_dir_all(keys_dir)?;
    let path = keys_dir.join("pilot-data.key");
    if !path.exists() {
        let mut k = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut k);
        private_file(&path)?.write_all(&k)?;
    }
    let raw = std::fs::read(&path)?;
    raw.as_slice().try_into().map_err(|_| anyhow::anyhow!("{} must hold 32 bytes", path.display()))
}

fn private_file(path: &Path) -> std::io::Result<std::fs::File> {
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_start_writes_a_private_conf_with_a_secret_and_a_data_key() {
        let d = std::env::temp_dir().join(format!("vpilot-home-{}", uuid::Uuid::new_v4()));
        let conf = load_or_init(&d.join("conf/vpilot.conf")).unwrap();
        let secret = conf.get_or("pilot.secret", "").to_string();
        assert_eq!(secret.len(), 48);
        assert_eq!(conf.get_or("listen", ""), "127.0.0.1:7802");
        // A second start keeps the secret.
        assert_eq!(load_or_init(&d.join("conf/vpilot.conf")).unwrap().get_or("pilot.secret", ""), secret);
        let k1 = data_key(&d.join("keys")).unwrap();
        assert_eq!(k1, data_key(&d.join("keys")).unwrap());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(d.join("keys/pilot-data.key")).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        assert_eq!(dir(&conf, &d, "data.dir", "./pilot-data"), d.join("./pilot-data"));
        std::fs::remove_dir_all(d).ok();
    }
}
