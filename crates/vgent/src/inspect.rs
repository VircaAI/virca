// SPDX-License-Identifier: AGPL-3.0-only

//! Read-only inspections vserv can ask for. Everything is read with the
//! vgent user's own rights (no root): sysinfo for processes, usage, filesystems and NICs; package
//! databases are read as files (dpkg, apk, Homebrew Cellar), with `rpm -qa` as the only command.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use sysinfo::{Disks, Networks, ProcessRefreshKind, ProcessesToUpdate, System, Users};
use virca_proto::msg::{InspectRequest, InspectResponse};

const DEFAULT_LIMIT: usize = 500;
const MAX_LIMIT: usize = 5000;

/// One decimal place, computed in f64 so the JSON number is exact (f32 13.9 would print 13.8999996).
fn round1(v: f32) -> f64 {
    (f64::from(v) * 10.0).round() / 10.0
}

pub fn run(req: &InspectRequest) -> InspectResponse {
    let started = Instant::now();
    let limit = req
        .args
        .get("limit")
        .and_then(Value::as_u64)
        .map(|n| (n as usize).clamp(1, MAX_LIMIT))
        .unwrap_or(DEFAULT_LIMIT);
    let r = match req.kind.as_str() {
        "process.list" => Ok(process_list(limit, req.args.get("mask").and_then(Value::as_bool).unwrap_or(true))),
        "usage" => Ok((usage(), false)),
        "filesystem" => Ok((filesystem(), false)),
        "nic" => Ok((nic(), false)),
        "package.list" => package_list(limit),
        other => Err(format!("unknown inspection {other}")),
    };
    let took_ms = started.elapsed().as_millis() as i64;
    match r {
        Ok((data, truncated)) => {
            InspectResponse { kind: req.kind.clone(), ok: true, error: String::new(), data, truncated, took_ms }
        }
        Err(e) => InspectResponse {
            kind: req.kind.clone(),
            ok: false,
            error: e,
            data: Value::Null,
            truncated: false,
            took_ms,
        },
    }
}

/// Hides values that look like secrets in a command line: `--password=x`, `--token x`,
/// `PASSWORD=x`, and URLs with user:pass@.
pub fn mask_cmd(args: &[String]) -> String {
    const SECRET: &[&str] = &["pass", "pwd", "secret", "token", "key", "credential", "auth"];
    let secretish = |s: &str| {
        let l = s.to_ascii_lowercase();
        SECRET.iter().any(|w| l.contains(w))
    };
    let mut out = Vec::with_capacity(args.len());
    let mut hide_next = false;
    for a in args {
        if hide_next {
            hide_next = false;
            if !a.starts_with('-') {
                out.push("***".to_string());
                continue;
            }
        }
        if let Some((k, _)) = a.split_once('=') {
            if secretish(k) && !k.contains(char::is_whitespace) {
                out.push(format!("{k}=***"));
                continue;
            }
        }
        if let Some(scheme) = a.find("://") {
            let auth_start = scheme + 3;
            let auth_end = a[auth_start..].find(['/', '?', '#']).map(|p| auth_start + p).unwrap_or(a.len());
            if let Some(rel_at) = a[auth_start..auth_end].rfind('@') {
                let at = auth_start + rel_at;
                if a[auth_start..at].contains(':') {
                    out.push(format!("{}://***@{}", &a[..scheme], &a[at + 1..]));
                    continue;
                }
            }
        }
        if a.starts_with('-') && !a.contains('=') && secretish(a) {
            hide_next = true;
        }
        out.push(mask_inline(a, &secretish));
    }
    out.join(" ")
}

/// Hides `key: value` / `key=value` pairs with a secret-looking key anywhere inside one argument,
/// as in inline scripts and JSON: `{'password':'x'}`, `"token": "x"`, `auth=x;`.
fn mask_inline(a: &str, secretish: &dyn Fn(&str) -> bool) -> String {
    let c: Vec<char> = a.chars().collect();
    let mut out = String::with_capacity(a.len());
    let mut i = 0;
    while i < c.len() {
        if !(c[i].is_ascii_alphanumeric() || c[i] == '_') {
            out.push(c[i]);
            i += 1;
            continue;
        }
        let start = i;
        while i < c.len() && (c[i].is_ascii_alphanumeric() || c[i] == '_' || c[i] == '-') {
            i += 1;
        }
        let word: String = c[start..i].iter().collect();
        out.push_str(&word);
        if !secretish(&word) {
            continue;
        }
        let mut j = i;
        if j < c.len() && (c[j] == '\'' || c[j] == '"') {
            j += 1;
        }
        while j < c.len() && c[j] == ' ' {
            j += 1;
        }
        if j >= c.len() || (c[j] != ':' && c[j] != '=') {
            continue;
        }
        j += 1;
        while j < c.len() && c[j] == ' ' {
            j += 1;
        }
        let head: String = c[i..j].iter().collect();
        if j < c.len() && (c[j] == '\'' || c[j] == '"') {
            let q = c[j];
            let mut k = j + 1;
            let mut end = None;
            while k < c.len() {
                if c[k] == '\\' {
                    k += 2;
                    continue;
                }
                if c[k] == q {
                    end = Some(k);
                    break;
                }
                k += 1;
            }
            let Some(end) = end else { continue };
            out.push_str(&head);
            out.push(q);
            out.push_str("***");
            out.push(q);
            i = end + 1;
        } else {
            let end = c[j..].iter().position(|&x| " ,;}&|)".contains(x)).map(|p| j + p).unwrap_or(c.len());
            if end == j {
                continue;
            }
            out.push_str(&head);
            out.push_str("***");
            i = end;
        }
    }
    out
}

/// On Linux sysinfo lists every thread of a process as a process of its own (same command line, the
/// whole process's memory). Process lists show processes, as `ps` does: kernel threads stay, a
/// process's own threads do not.
pub(crate) fn is_thread(p: &sysinfo::Process) -> bool {
    matches!(p.thread_kind(), Some(sysinfo::ThreadKind::Userland))
}

fn process_list(limit: usize, mask: bool) -> (Value, bool) {
    let mut sys = System::new();
    let kind = ProcessRefreshKind::everything().without_environ();
    sys.refresh_processes_specifics(ProcessesToUpdate::All, true, kind);
    if !cfg!(target_os = "macos") {
        std::thread::sleep(Duration::from_millis(300));
        sys.refresh_processes_specifics(ProcessesToUpdate::All, true, kind);
    }
    let users = Users::new_with_refreshed_list();
    let ps_cpu = macos_ps_cpu();
    let mut rows: Vec<(f32, Value)> = sys
        .processes()
        .values()
        .filter(|p| !is_thread(p))
        .map(|p| {
            let cmd: Vec<String> = p.cmd().iter().map(|s| s.to_string_lossy().into_owned()).collect();
            let cmd = if mask { mask_cmd(&cmd) } else { cmd.join(" ") };
            let user =
                p.user_id().and_then(|u| users.get_user_by_id(u)).map(|u| u.name().to_string()).unwrap_or_default();
            let cpu = ps_cpu.get(&p.pid().as_u32()).copied().unwrap_or(p.cpu_usage());
            (
                cpu,
                json!({
                    "pid": p.pid().as_u32(), "ppid": p.parent().map(|x| x.as_u32()),
                    "user": user, "name": p.name().to_string_lossy(), "cmd": cmd,
                    "cpu_pct": round1(cpu), "rss_kb": p.memory() / 1024,
                    "started": p.start_time(),
                }),
            )
        })
        .collect();
    rows.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
    let truncated = rows.len() > limit;
    (Value::Array(rows.into_iter().take(limit).map(|r| r.1).collect()), truncated)
}

/// Per-process CPU % from `ps` on macOS, where sysinfo 0.32 reports 0 for every process.
/// Empty elsewhere (Linux reads /proc through sysinfo correctly).
fn macos_ps_cpu() -> std::collections::HashMap<u32, f32> {
    let mut out = std::collections::HashMap::new();
    if cfg!(target_os = "macos") {
        if let Ok(o) = std::process::Command::new("/bin/ps").args(["-axo", "pid=,%cpu="]).output() {
            for line in String::from_utf8_lossy(&o.stdout).lines() {
                let mut it = line.split_whitespace();
                if let (Some(pid), Some(cpu)) =
                    (it.next().and_then(|x| x.parse().ok()), it.next().and_then(|x| x.parse().ok()))
                {
                    out.insert(pid, cpu);
                }
            }
        }
    }
    out
}

fn usage() -> Value {
    let mut sys = System::new();
    sys.refresh_cpu_usage();
    let mut nets = Networks::new_with_refreshed_list();
    let t0 = Instant::now();
    std::thread::sleep(Duration::from_millis(1000));
    sys.refresh_cpu_usage();
    sys.refresh_memory();
    nets.refresh();
    let secs = t0.elapsed().as_secs_f64().max(0.001);
    let la = System::load_average();
    let mut rx = 0u64;
    let mut tx = 0u64;
    let ifaces: Vec<Value> = nets
        .iter()
        .filter(|(_, d)| d.received() + d.transmitted() > 0)
        .map(|(n, d)| {
            rx += d.received();
            tx += d.transmitted();
            json!({"name": n, "rx_bytes_per_sec": (d.received() as f64 / secs).round(), "tx_bytes_per_sec": (d.transmitted() as f64 / secs).round()})
        })
        .collect();
    json!({
        "cpu_pct": round1(sys.global_cpu_usage()),
        "cores": sys.cpus().len(),
        "load_avg": {"1m": la.one, "5m": la.five, "15m": la.fifteen},
        "memory": {"total_kb": sys.total_memory() / 1024, "used_kb": sys.used_memory() / 1024},
        "swap": {"total_kb": sys.total_swap() / 1024, "used_kb": sys.used_swap() / 1024},
        "network": {"rx_bytes_per_sec": (rx as f64 / secs).round(), "tx_bytes_per_sec": (tx as f64 / secs).round(), "interfaces": ifaces},
        "sample_sec": (secs * 100.0).round() / 100.0,
    })
}

fn filesystem() -> Value {
    let disks = Disks::new_with_refreshed_list();
    Value::Array(
        disks
            .list()
            .iter()
            .map(|d| {
                let total = d.total_space();
                let free = d.available_space();
                let used_pct = if total > 0 {
                    ((total - free.min(total)) as f64 * 1000.0 / total as f64).round() / 10.0
                } else {
                    0.0
                };
                json!({
                    "mount_point": d.mount_point().to_string_lossy(), "device": d.name().to_string_lossy(),
                    "fs_type": d.file_system().to_string_lossy(), "total_kb": total / 1024, "free_kb": free / 1024,
                    "used_pct": used_pct, "read_only": d.is_read_only(), "removable": d.is_removable(),
                })
            })
            .collect(),
    )
}

fn nic() -> Value {
    let nets = Networks::new_with_refreshed_list();
    let mut rows: Vec<Value> = nets
        .iter()
        .map(|(n, d)| {
            let mac = d.mac_address();
            json!({
                "name": n,
                "mac": if mac.is_unspecified() { String::new() } else { mac.to_string() },
                "ips": d.ip_networks().iter().map(|ip| format!("{}/{}", ip.addr, ip.prefix)).collect::<Vec<_>>(),
                "rx_bytes_total": d.total_received(), "tx_bytes_total": d.total_transmitted(),
                "rx_errors_total": d.total_errors_on_received(), "tx_errors_total": d.total_errors_on_transmitted(),
            })
        })
        .collect();
    rows.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
    Value::Array(rows)
}

fn add_pkg(pkgs: &mut BTreeMap<(String, String), String>, source: &str, name: &str, version: &str) {
    if !name.is_empty() {
        pkgs.insert((source.to_string(), name.to_string()), version.to_string());
    }
}

fn package_list(limit: usize) -> Result<(Value, bool), String> {
    let mut pkgs: BTreeMap<(String, String), String> = BTreeMap::new();
    if let Ok(text) = std::fs::read_to_string("/var/lib/dpkg/status") {
        for block in text.split("\n\n") {
            let field = |k: &str| block.lines().find_map(|l| l.strip_prefix(k)).map(str::trim).unwrap_or("");
            if field("Status:").ends_with("installed") {
                add_pkg(&mut pkgs, "dpkg", field("Package:"), field("Version:"));
            }
        }
    }
    if let Ok(text) = std::fs::read_to_string("/lib/apk/db/installed") {
        for block in text.split("\n\n") {
            let field = |k: &str| block.lines().find_map(|l| l.strip_prefix(k)).unwrap_or("");
            add_pkg(&mut pkgs, "apk", field("P:"), field("V:"));
        }
    }
    if pkgs.is_empty() && std::path::Path::new("/var/lib/rpm").exists() {
        if let Ok(out) =
            std::process::Command::new("rpm").args(["-qa", "--qf", "%{NAME}\\t%{VERSION}-%{RELEASE}\\n"]).output()
        {
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                if let Some((n, v)) = line.split_once('\t') {
                    add_pkg(&mut pkgs, "rpm", n, v);
                }
            }
        }
    }
    for cellar in ["/opt/homebrew/Cellar", "/usr/local/Cellar", "/home/linuxbrew/.linuxbrew/Cellar"] {
        if let Ok(rd) = std::fs::read_dir(cellar) {
            for e in rd.flatten() {
                if !e.file_type().is_ok_and(|t| t.is_dir()) {
                    continue;
                }
                let name = e.file_name().to_string_lossy().into_owned();
                if name.starts_with('.') {
                    continue;
                }
                let mut versions: Vec<String> = std::fs::read_dir(e.path())
                    .map(|v| {
                        v.flatten()
                            .filter(|x| x.file_type().is_ok_and(|t| t.is_dir()))
                            .map(|x| x.file_name().to_string_lossy().into_owned())
                            .filter(|s| !s.starts_with('.'))
                            .collect()
                    })
                    .unwrap_or_default();
                if versions.is_empty() {
                    continue;
                }
                versions.sort();
                add_pkg(&mut pkgs, "brew", &name, &versions.join(","));
            }
        }
    }
    if pkgs.is_empty() {
        return Err("no supported package database found (dpkg, rpm, apk, Homebrew)".into());
    }
    let truncated = pkgs.len() > limit;
    let rows = pkgs
        .into_iter()
        .take(limit)
        .map(|((source, name), version)| json!({"source": source, "name": name, "version": version}));
    Ok((Value::Array(rows.collect()), truncated))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpu_values_have_one_clean_decimal() {
        assert_eq!(round1(13.9).to_string(), "13.9");
        assert_eq!(round1(0.04).to_string(), "0");
    }

    #[test]
    fn masks_secrets_in_command_lines() {
        let a = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(mask_cmd(&a(&["mysql", "-uroot", "--password=hunter2", "db"])), "mysql -uroot --password=*** db");
        assert_eq!(mask_cmd(&a(&["app", "--api-token", "abc", "-v"])), "app --api-token *** -v");
        assert_eq!(mask_cmd(&a(&["app", "--enable-auth", "--token", "secret123"])), "app --enable-auth --token ***");
        assert_eq!(mask_cmd(&a(&["curl", "https://u:p@ss@example.com/x"])), "curl https://***@example.com/x");
        assert_eq!(mask_cmd(&a(&["curl", "https://u:pw@example.com/x"])), "curl https://***@example.com/x");
        assert_eq!(mask_cmd(&a(&["env", "DB_PASSWORD=x", "run"])), "env DB_PASSWORD=*** run");
        assert_eq!(mask_cmd(&a(&["sleep", "10"])), "sleep 10");
        let py = mask_cmd(&a(&["python3", "-c", "x.call('POST', {'username':'admin','password':'testpass123'}); y"]));
        assert!(!py.contains("testpass123") && py.contains("'password':'***'"), "{py}");
        let js = mask_cmd(&a(&["node", "-e", r#"login({"user": "a", "token": "abc def", "n": 1})"#]));
        assert!(!js.contains("abc def") && js.contains(r#""token": "***""#) && js.contains(r#""user": "a""#), "{js}");
        assert_eq!(mask_cmd(&a(&["sh", "-c", "run auth=xyz; ok"])), "sh -c run auth=***; ok");
    }

    #[test]
    fn local_inspections_return_data() {
        for kind in ["filesystem", "nic", "usage"] {
            let r = run(&InspectRequest { kind: kind.into(), args: Value::Null });
            assert!(r.ok, "{kind}: {}", r.error);
        }
        let r = run(&InspectRequest { kind: "process.list".into(), args: json!({"limit": 5}) });
        assert!(r.ok && r.data.as_array().is_some_and(|a| a.len() <= 5));
        if cfg!(target_os = "macos") {
            assert!(!macos_ps_cpu().is_empty(), "ps gives per-process cpu on macOS");
        }
        assert!(!run(&InspectRequest { kind: "nope".into(), args: Value::Null }).ok);
    }
}
