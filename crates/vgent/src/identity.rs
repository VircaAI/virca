// SPDX-License-Identifier: AGPL-3.0-only

//! Host identity: collected once into vgent.conf on first run, re-detected on every start.

use std::path::Path;

use anyhow::{bail, Context};
use virca_conf::Conf;

pub struct OsInfo {
    pub hostname: String,
    pub os_type: String,
    pub os_name: String,
    pub os_version: String,
    pub os_arch: String,
}

pub fn detect() -> OsInfo {
    let os_type = std::env::consts::OS.to_string();
    let os_arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    }
    .to_string();
    let (os_name, os_version) = os_release().unwrap_or_else(|| {
        (sysinfo::System::name().unwrap_or_default().to_lowercase(), sysinfo::System::os_version().unwrap_or_default())
    });
    OsInfo { hostname: sysinfo::System::host_name().unwrap_or_default(), os_type, os_name, os_version, os_arch }
}

/// Linux /etc/os-release ID and VERSION_ID (e.g. ubuntu / 24.04).
fn os_release() -> Option<(String, String)> {
    let text = std::fs::read_to_string("/etc/os-release").ok()?;
    let field = |k: &str| text.lines().find_map(|l| l.strip_prefix(k).map(|v| v.trim_matches('"').to_string()));
    Some((field("ID=")?, field("VERSION_ID=").unwrap_or_default()))
}

pub fn load_or_init(path: &Path, server: Option<&str>) -> anyhow::Result<Conf> {
    let mut conf = Conf::load_or_empty(path).with_context(|| format!("reading {}", path.display()))?;
    let before = conf.to_text();
    let os = detect();

    if conf.get("virca.id").is_none_or(str::is_empty) {
        conf.set("virca.id", &uuid::Uuid::new_v4().to_string());
    }
    // The program version; config.version is the server's config number, a different thing.
    conf.set("vgent.version", crate::VERSION);
    if let Some(s) = server {
        conf.set("server.address", s);
    }
    if conf.get("server.address").is_none_or(str::is_empty) {
        bail!("vserv address is not set: run `vgent -s <ip:port>` once, or set server.address in {}", path.display());
    }
    for (k, v) in [
        ("hostname", &os.hostname),
        ("os.type", &os.os_type),
        ("os.name", &os.os_name),
        ("os.version", &os.os_version),
        ("os.arch", &os.os_arch),
        ("action.group", &os.os_type),
    ] {
        if conf.get(k).is_none() {
            conf.set(k, v);
        }
    }
    if conf.get("tag").is_none() {
        conf.set("tag", "");
    }
    // Connection timing, written so operators can see and tune it (seconds; 0 = off for the
    // keepalive checks). Smaller keepalive values notice a dropped link sooner.
    for (k, v) in [
        ("heartbeat.interval", "5"),
        // false = plaintext gRPC (private networks, tests); vserv accepts both on the same port.
        ("server.tls", "true"),
        ("server.retry.interval", "5"),
        ("server.keepalive.interval", "15"),
        ("server.keepalive.timeout", "10"),
        ("server.tcp.keepalive", "30"),
        // Days of vgent.log files and run logs kept (0 = all), and the most run logs kept (0 = no limit).
        ("log.keep.days", "14"),
        ("log.runs.max", "200"),
    ] {
        if conf.get(k).is_none() {
            conf.set(k, v);
        }
    }
    if conf.to_text() != before {
        conf.save(path).with_context(|| format!("writing {}", path.display()))?;
    }
    Ok(conf)
}

/// Machine id when this user can read it: /etc/machine-id (Linux), IOPlatformUUID (macOS),
/// MachineGuid (Windows). `machine.id` in vgent.conf overrides it. Empty when unreadable; nothing
/// here needs root.
pub fn machine_id(conf: &Conf) -> String {
    if let Some(v) = conf.get("machine.id").filter(|v| !v.trim().is_empty()) {
        return v.trim().to_string();
    }
    #[cfg(target_os = "linux")]
    for p in ["/etc/machine-id", "/var/lib/dbus/machine-id"] {
        if let Ok(v) = std::fs::read_to_string(p) {
            if !v.trim().is_empty() {
                return v.trim().to_string();
            }
        }
    }
    #[cfg(target_os = "macos")]
    if let Ok(out) =
        std::process::Command::new("/usr/sbin/ioreg").args(["-rd1", "-c", "IOPlatformExpertDevice"]).output()
    {
        let text = String::from_utf8_lossy(&out.stdout);
        if let Some(v) = text.lines().find(|l| l.contains("IOPlatformUUID")).and_then(|l| l.split('"').nth(3)) {
            return v.to_string();
        }
    }
    #[cfg(target_os = "windows")]
    if let Ok(out) = std::process::Command::new("reg")
        .args(["query", r"HKLM\SOFTWARE\Microsoft\Cryptography", "/v", "MachineGuid"])
        .output()
    {
        let text = String::from_utf8_lossy(&out.stdout);
        if let Some(v) = text.split_whitespace().last().filter(|v| v.len() > 8) {
            return v.to_string();
        }
    }
    String::new()
}

/// Hardware MAC addresses (not loopback, not locally administered like docker, VPN or randomised
/// addresses), sorted. Readable by any user.
fn hardware_macs() -> Vec<String> {
    let nets = sysinfo::Networks::new_with_refreshed_list();
    let mut v: Vec<String> = nets
        .values()
        .map(|d| d.mac_address())
        .filter(|m| !m.is_unspecified() && m.0[0] & 0x02 == 0 && m.0[0] & 0x01 == 0)
        .map(|m| m.to_string())
        .collect();
    v.sort();
    v.dedup();
    v
}

fn short(s: &str) -> String {
    if s.is_empty() {
        "-".into()
    } else {
        virca_proto::sign::sha256_hex(s.as_bytes())[..32].to_string()
    }
}

/// `m:<machine>;h:<home>;n:<network>` - each part hashed, "-" when unknown. `h` is the vgent home
/// directory and OS user, so a copied directory differs; `m` and `n` tell machines apart. Only
/// hashes leave the host.
pub fn fingerprint(conf: &Conf, home: &Path) -> String {
    let home = std::fs::canonicalize(home).unwrap_or_else(|_| home.to_path_buf());
    #[cfg(unix)]
    let user = unsafe { libc::getuid() }.to_string();
    #[cfg(not(unix))]
    let user = std::env::var("USERNAME").unwrap_or_default();
    format!(
        "m:{};h:{};n:{}",
        short(&machine_id(conf)),
        short(&format!("{}\n{user}", home.display())),
        short(&hardware_macs().join(","))
    )
}

/// A fresh virca.id after vserv said this one belongs to another host.
pub fn reset_id(conf: &mut Conf, path: &Path) -> anyhow::Result<String> {
    let id = uuid::Uuid::new_v4().to_string();
    conf.set("virca.id", &id);
    conf.set("config.version", "0");
    conf.save(path).with_context(|| format!("writing {}", path.display()))?;
    Ok(id)
}

/// Holds an exclusive lock on `<home>/vgent.lock` for the life of the process, so two vgent never
/// run from one home (they would share one virca.id).
pub fn lock_home(home: &Path) -> anyhow::Result<std::fs::File> {
    let f = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(home.join("vgent.lock"))?;
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            anyhow::bail!("another vgent is already running from {}", home.display());
        }
    }
    #[cfg(not(unix))]
    if f.try_lock().is_err() {
        anyhow::bail!("another vgent is already running from {}", home.display());
    }
    Ok(f)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lock_home_prevents_double_start_and_releases_on_drop() {
        let dir = std::env::temp_dir().join(format!("vgent-lock-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let guard = lock_home(&dir).expect("first lock succeeds");
        assert!(lock_home(&dir).is_err(), "second concurrent lock must fail");
        drop(guard);
        // The lock lives on the open file, and a process another test starts at this moment holds
        // a copy of that file until its exec closes it. Wait for that copy to go instead of
        // asking once.
        let until = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let _reacquired = loop {
            match lock_home(&dir) {
                Ok(f) => break f,
                Err(e) if std::time::Instant::now() >= until => panic!("lock is not released after drop: {e}"),
                Err(_) => std::thread::sleep(std::time::Duration::from_millis(10)),
            }
        };
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fingerprint_hashes_parts_and_reset_id_clears_config_version() {
        let dir = std::env::temp_dir().join(format!("vgent-fp-secret-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut conf = Conf::default();
        conf.set("virca.id", "old-id");
        conf.set("config.version", "7");
        let fp = fingerprint(&conf, &dir);
        assert!(fp.starts_with("m:") && fp.contains(";h:") && fp.contains(";n:"));
        assert!(!fp.contains("vgent-fp-secret"), "raw home path must never appear in fingerprint");

        let path = dir.join("vgent.conf");
        let new_id = reset_id(&mut conf, &path).unwrap();
        assert_ne!(new_id, "old-id");
        assert_eq!(conf.get_or("virca.id", ""), new_id);
        assert_eq!(conf.get_or("config.version", ""), "0");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
