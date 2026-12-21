// SPDX-License-Identifier: AGPL-3.0-only

//! `inspect(section, opts)` for ActionBooks: read-only host sections with one result shape,
//! `{section, status, ms, count, total, truncated, error, data}`. A section that fails reports its
//! status instead of failing the STEP, so an inspection book keeps collecting.
//!
//! Sections: system, processes, ports, containers, mounts, accounts, network_conf, process (one
//! pid). The older vserv inspection kinds (usage, filesystem, nic, process.list, package.list) are
//! accepted too. Everything runs with vgent's own rights; nothing here changes the host.

use std::collections::{BTreeMap, HashMap};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use serde_json::{json, Map, Value};
use sysinfo::{Disks, Networks, Pid, ProcessRefreshKind, ProcessesToUpdate, System, Users};

use crate::inspect::{is_thread, mask_cmd};

const DEFAULT_TIMEOUT_SEC: u64 = 10;
const MAX_TIMEOUT_SEC: u64 = 60;
const PROCESS_LIMIT: usize = 500;
const PORT_LIMIT: usize = 1000;
const LIST_MAX: usize = 5000;
/// Per command run by a section (lsof, docker, dscl ...), inside the section's own timeout.
const CMD_TIMEOUT: Duration = Duration::from_secs(8);
/// Files read by network_conf / accounts are small; cap what one read keeps.
const FILE_MAX_BYTES: u64 = 256 * 1024;

pub const SECTIONS: &[&str] =
    &["system", "processes", "ports", "containers", "mounts", "accounts", "network_conf", "process"];
const LEGACY: &[&str] = &["usage", "filesystem", "nic", "process.list", "package.list"];

/// What one section produced.
enum Out {
    /// A struct section (system, network_conf, process).
    One(Value),
    /// A list section: the kept items, the total before the limit.
    List(Vec<Value>, usize),
    Unsupported(String),
}

struct Opts {
    timeout: Duration,
    limit: Option<usize>,
    filter: String,
    parts: Vec<String>,
    pid: Option<u32>,
    mask: bool,
}

fn opts_of(v: &Value) -> Opts {
    let secs = v.get("timeout").and_then(Value::as_f64).map(|t| t.max(1.0) as u64).unwrap_or(DEFAULT_TIMEOUT_SEC);
    Opts {
        timeout: Duration::from_secs(secs.min(MAX_TIMEOUT_SEC)),
        limit: v.get("limit").and_then(Value::as_f64).filter(|n| *n >= 1.0).map(|n| (n as usize).min(LIST_MAX)),
        filter: v.get("filter").and_then(Value::as_str).unwrap_or("").to_lowercase(),
        parts: v
            .get("parts")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect())
            .unwrap_or_default(),
        pid: v
            .get("pid")
            .and_then(|p| p.as_f64().or_else(|| p.as_str().and_then(|s| s.trim().parse().ok())))
            .map(|p| p as u32),
        mask: v.get("mask").and_then(Value::as_bool).unwrap_or(true),
    }
}

/// Runs one section and always returns the result struct (never an error).
pub fn section(name: &str, opts: &Value) -> Value {
    let started = Instant::now();
    let name = name.trim().to_string();
    let envelope = |status: &str, data: Value, count: usize, total: usize, truncated: bool, error: &str| {
        json!({
            "section": name, "status": status, "ms": started.elapsed().as_millis() as u64,
            "count": count, "total": total, "truncated": truncated, "error": error, "data": data,
        })
    };
    if LEGACY.contains(&name.as_str()) {
        let r = crate::inspect::run(&virca_proto::msg::InspectRequest { kind: name.clone(), args: opts.clone() });
        if !r.ok {
            return envelope("error", Value::Null, 0, 0, false, &r.error);
        }
        let n = r.data.as_array().map(Vec::len).unwrap_or(1);
        return envelope("ok", r.data, n, n, r.truncated, "");
    }
    if !SECTIONS.contains(&name.as_str()) {
        return envelope(
            "unknown",
            Value::Null,
            0,
            0,
            false,
            &format!("unknown section {name}; one of {}", SECTIONS.join(", ")),
        );
    }
    let o = opts_of(opts);
    let timeout = o.timeout;
    let (tx, rx) = mpsc::channel();
    let sec = name.clone();
    // A section that hangs (a stuck NFS mount, a slow command) is abandoned at the timeout.
    std::thread::spawn(move || {
        let _ = tx.send(run_section(&sec, &o));
    });
    match rx.recv_timeout(timeout) {
        Err(_) => envelope("timeout", Value::Null, 0, 0, false, &format!("no answer in {}s", timeout.as_secs())),
        Ok(Err(e)) => envelope("error", Value::Null, 0, 0, false, &e),
        Ok(Ok(Out::Unsupported(why))) => envelope("unsupported", Value::Null, 0, 0, false, &why),
        Ok(Ok(Out::One(v))) => envelope("ok", v, 1, 1, false, ""),
        Ok(Ok(Out::List(items, total))) => {
            let n = items.len();
            // An empty list is null, so report() skips it.
            let data = if n == 0 { Value::Null } else { Value::Array(items) };
            envelope("ok", data, n, total, total > n, "")
        }
    }
}

fn run_section(name: &str, o: &Opts) -> Result<Out, String> {
    match name {
        "system" => Ok(Out::One(system(&o.parts))),
        "processes" => Ok(processes(o)),
        "ports" => ports(o),
        "containers" => containers(o),
        "mounts" => Ok(mounts()),
        "accounts" => accounts(),
        "network_conf" => Ok(Out::One(network_conf())),
        "process" => process_detail(o),
        _ => Err(format!("unknown section {name}")),
    }
}

// ---- helpers --------------------------------------------------------------------------------

/// Runs a read-only command with a timeout; stdout on success.
fn cmd(prog: &str, args: &[&str]) -> Result<String, String> {
    let mut child = Command::new(prog)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("{prog}: {e}"))?;
    let out = child.stdout.take();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut s = String::new();
        if let Some(mut o) = out {
            use std::io::Read;
            let _ = o.by_ref().take(4 * 1024 * 1024).read_to_string(&mut s);
        }
        let _ = tx.send(s);
    });
    let text = match rx.recv_timeout(CMD_TIMEOUT) {
        Ok(t) => t,
        Err(_) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("{prog} did not answer in {}s", CMD_TIMEOUT.as_secs()));
        }
    };
    let status = child.wait().map_err(|e| e.to_string())?;
    if !status.success() {
        return Err(format!("{prog} exited with {}", status.code().unwrap_or(-1)));
    }
    Ok(text)
}

fn exists(prog: &str) -> bool {
    std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).any(|d| d.join(prog).is_file() || d.join(format!("{prog}.exe")).is_file()))
        .unwrap_or(false)
}

fn read_small(path: &str) -> Option<String> {
    use std::io::Read;
    let f = std::fs::File::open(path).ok()?;
    let mut s = String::new();
    f.take(FILE_MAX_BYTES).read_to_string(&mut s).ok()?;
    Some(s)
}

fn matches(filter: &str, hay: &[&str]) -> bool {
    filter.is_empty() || hay.iter().any(|h| h.to_lowercase().contains(filter))
}

fn pct(part: u64, total: u64) -> f64 {
    if total == 0 {
        0.0
    } else {
        (part as f64 * 1000.0 / total as f64).round() / 10.0
    }
}

// ---- system ---------------------------------------------------------------------------------

fn system(parts: &[String]) -> Value {
    let want = |p: &str| parts.is_empty() || parts.iter().any(|x| x == p);
    let mut sys = System::new();
    let mut out = Map::new();
    if want("host") {
        out.insert(
            "host".into(),
            json!({
                "hostname": System::host_name().unwrap_or_default(),
                "uptime_sec": System::uptime(), "boot_time": System::boot_time(),
            }),
        );
    }
    if want("os") {
        out.insert(
            "os".into(),
            json!({
                "name": System::name().unwrap_or_default(), "version": System::os_version().unwrap_or_default(),
                "long_version": System::long_os_version().unwrap_or_default(),
                "kernel": System::kernel_version().unwrap_or_default(), "arch": std::env::consts::ARCH,
            }),
        );
    }
    if want("cpu") {
        sys.refresh_cpu_all();
        std::thread::sleep(sysinfo::MINIMUM_CPU_UPDATE_INTERVAL.max(Duration::from_millis(200)));
        sys.refresh_cpu_all();
        let la = System::load_average();
        let model = sys.cpus().first().map(|c| c.brand().trim().to_string()).unwrap_or_default();
        out.insert(
            "cpu".into(),
            json!({
                "model": model, "cores": sys.cpus().len(),
                "physical_cores": sys.physical_core_count(),
                "usage_pct": (f64::from(sys.global_cpu_usage()) * 10.0).round() / 10.0,
                "load_avg": {"1m": la.one, "5m": la.five, "15m": la.fifteen},
            }),
        );
    }
    if want("memory") {
        sys.refresh_memory();
        out.insert(
            "memory".into(),
            json!({
                "total_mb": sys.total_memory() / 1_048_576, "used_mb": sys.used_memory() / 1_048_576,
                "available_mb": sys.available_memory() / 1_048_576,
                "used_pct": pct(sys.used_memory(), sys.total_memory()),
                "swap_total_mb": sys.total_swap() / 1_048_576, "swap_used_mb": sys.used_swap() / 1_048_576,
            }),
        );
    }
    if want("disks") {
        let rows: Vec<Value> = Disks::new_with_refreshed_list()
            .list()
            .iter()
            .map(|d| {
                let total = d.total_space();
                let used = total.saturating_sub(d.available_space());
                json!({"mount_point": d.mount_point().to_string_lossy(), "fs_type": d.file_system().to_string_lossy(),
                       "total_mb": total / 1_048_576, "used_pct": pct(used, total)})
            })
            .collect();
        out.insert("disks".into(), Value::Array(rows));
    }
    if want("network") {
        let nets = Networks::new_with_refreshed_list();
        let mut rows: Vec<Value> = nets
            .iter()
            .filter(|(_, d)| !d.ip_networks().is_empty())
            .map(|(n, d)| json!({"name": n, "ips": d.ip_networks().iter().map(|ip| format!("{}/{}", ip.addr, ip.prefix)).collect::<Vec<_>>()}))
            .collect();
        rows.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
        out.insert("network".into(), Value::Array(rows));
    }
    if want("limits") {
        out.insert("limits".into(), limits());
    }
    if want("time") {
        out.insert("time".into(), json!({"now_ms": now_ms(), "timezone": timezone()}));
    }
    Value::Object(out)
}

fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

fn timezone() -> String {
    if let Ok(tz) = std::env::var("TZ") {
        return tz;
    }
    std::fs::read_link("/etc/localtime")
        .ok()
        .and_then(|p| {
            let s = p.to_string_lossy().into_owned();
            s.split("zoneinfo/").nth(1).map(str::to_string)
        })
        .or_else(|| read_small("/etc/timezone").map(|s| s.trim().to_string()))
        .unwrap_or_default()
}

#[cfg(unix)]
#[allow(clippy::unnecessary_cast)] // rlim_t is not u64 on every unix
fn limits() -> Value {
    let get = |res| {
        let mut l = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        // SAFETY: getrlimit only writes into the struct we pass.
        if unsafe { libc::getrlimit(res, &mut l) } == 0 {
            let show = |v: libc::rlim_t| if v == libc::RLIM_INFINITY { json!("unlimited") } else { json!(v as u64) };
            json!({"soft": show(l.rlim_cur), "hard": show(l.rlim_max)})
        } else {
            Value::Null
        }
    };
    json!({"open_files": get(libc::RLIMIT_NOFILE), "processes": get(libc::RLIMIT_NPROC)})
}

#[cfg(not(unix))]
fn limits() -> Value {
    Value::Null
}

// ---- processes ------------------------------------------------------------------------------

fn load_processes() -> (System, Users) {
    let mut sys = System::new();
    let kind = ProcessRefreshKind::everything().without_environ();
    sys.refresh_processes_specifics(ProcessesToUpdate::All, true, kind);
    (sys, Users::new_with_refreshed_list())
}

fn proc_row(p: &sysinfo::Process, users: &Users, total_mem: u64, mask: bool) -> Value {
    let args: Vec<String> = p.cmd().iter().map(|s| s.to_string_lossy().into_owned()).collect();
    let user = p.user_id().and_then(|u| users.get_user_by_id(u)).map(|u| u.name().to_string()).unwrap_or_default();
    json!({
        "pid": p.pid().as_u32(), "ppid": p.parent().map(|x| x.as_u32()), "user": user,
        "cmd": p.name().to_string_lossy(), "args": if mask { mask_cmd(&args) } else { args.join(" ") },
        "stime": p.start_time(), "state": p.status().to_string(), "cpu_time_ms": p.run_time() * 1000,
        "mem_pct": pct(p.memory(), total_mem), "rss_kb": p.memory() / 1024,
        "threads": p.tasks().map(|t| t.len()),
        "fds": fd_count(p.pid().as_u32()),
    })
}

/// Open file descriptors, Linux only (counting /proc/<pid>/fd needs no command).
fn fd_count(pid: u32) -> Option<usize> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    std::fs::read_dir(format!("/proc/{pid}/fd")).ok().map(|d| d.take(1_000_000).count())
}

fn processes(o: &Opts) -> Out {
    let (mut sys, users) = load_processes();
    sys.refresh_memory();
    let total_mem = sys.total_memory();
    let mut picked: Vec<&sysinfo::Process> = sys
        .processes()
        .values()
        .filter(|p| !is_thread(p))
        .filter(|p| {
            let args: Vec<String> = p.cmd().iter().map(|s| s.to_string_lossy().into_owned()).collect();
            matches(&o.filter, &[&p.name().to_string_lossy(), &args.join(" ")])
        })
        .collect();
    let total = picked.len();
    let limit = o.limit.unwrap_or(PROCESS_LIMIT);
    // Keep the largest by memory, then show them in PID order.
    picked.sort_by_key(|p| std::cmp::Reverse(p.memory()));
    picked.truncate(limit);
    picked.sort_by_key(|p| p.pid().as_u32());
    Out::List(picked.into_iter().map(|p| proc_row(p, &users, total_mem, o.mask)).collect(), total)
}

// ---- ports ----------------------------------------------------------------------------------

fn ports(o: &Opts) -> Result<Out, String> {
    let mut rows = if cfg!(target_os = "linux") {
        linux_ports()
    } else if cfg!(target_os = "macos") {
        lsof_ports()?
    } else if cfg!(windows) {
        netstat_ports()?
    } else {
        return Ok(Out::Unsupported(format!("ports on {}", std::env::consts::OS)));
    };
    // Fill in process names from one process table.
    let (sys, _) = load_processes();
    for r in rows.iter_mut() {
        if r["process"].as_str().unwrap_or("").is_empty() {
            if let Some(pid) = r["pid"].as_u64() {
                if let Some(p) = sys.process(Pid::from_u32(pid as u32)) {
                    r["process"] = json!(p.name().to_string_lossy());
                }
            }
        }
    }
    rows.retain(|r| matches(&o.filter, &[r["process"].as_str().unwrap_or("")]));
    rows.sort_by(|a, b| {
        (a["proto"].as_str(), a["local_port"].as_u64()).cmp(&(b["proto"].as_str(), b["local_port"].as_u64()))
    });
    rows.dedup();
    let total = rows.len();
    rows.truncate(o.limit.unwrap_or(PORT_LIMIT));
    Ok(Out::List(rows, total))
}

/// Listening sockets from /proc/net, with the owning pid found through /proc/<pid>/fd links.
fn linux_ports() -> Vec<Value> {
    let mut by_inode: BTreeMap<u64, (String, String, u64)> = BTreeMap::new();
    for (file, proto, v6) in [
        ("/proc/net/tcp", "tcp", false),
        ("/proc/net/tcp6", "tcp", true),
        ("/proc/net/udp", "udp", false),
        ("/proc/net/udp6", "udp", true),
    ] {
        let Ok(text) = std::fs::read_to_string(file) else { continue };
        for line in text.lines().skip(1) {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() < 10 {
                continue;
            }
            // tcp: 0A = LISTEN; udp: 07 = unconnected (bound).
            let listening = if proto == "tcp" { f[3] == "0A" } else { f[3] == "07" };
            if !listening {
                continue;
            }
            let Some((addr_hex, port_hex)) = f[1].split_once(':') else { continue };
            let port = u64::from_str_radix(port_hex, 16).unwrap_or(0);
            let inode: u64 = f[9].parse().unwrap_or(0);
            by_inode.insert(inode, (proto.to_string(), proc_addr(addr_hex, v6), port));
        }
    }
    let mut owner: HashMap<u64, u32> = HashMap::new();
    if let Ok(dir) = std::fs::read_dir("/proc") {
        for e in dir.flatten().take(100_000) {
            let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else { continue };
            let Ok(fds) = std::fs::read_dir(format!("/proc/{pid}/fd")) else { continue };
            for fd in fds.flatten().take(100_000) {
                if let Ok(t) = std::fs::read_link(fd.path()) {
                    let t = t.to_string_lossy();
                    if let Some(n) =
                        t.strip_prefix("socket:[").and_then(|x| x.strip_suffix(']')).and_then(|x| x.parse().ok())
                    {
                        if by_inode.contains_key(&n) {
                            owner.insert(n, pid);
                        }
                    }
                }
            }
        }
    }
    by_inode
        .into_iter()
        .map(|(inode, (proto, addr, port))| {
            json!({"proto": proto, "local_addr": addr, "local_port": port, "pid": owner.get(&inode), "process": ""})
        })
        .collect()
}

/// Address from /proc/net hex (little-endian words).
fn proc_addr(hex: &str, v6: bool) -> String {
    let bytes: Vec<u8> =
        (0..hex.len() / 2).filter_map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()).collect();
    if !v6 && bytes.len() == 4 {
        return std::net::Ipv4Addr::new(bytes[3], bytes[2], bytes[1], bytes[0]).to_string();
    }
    if v6 && bytes.len() == 16 {
        let mut b = [0u8; 16];
        for w in 0..4 {
            for i in 0..4 {
                b[w * 4 + i] = bytes[w * 4 + 3 - i];
            }
        }
        return std::net::Ipv6Addr::from(b).to_string();
    }
    hex.to_string()
}

/// `lsof -F` output: one field per line (p=pid, c=command, P=protocol, n=name).
fn lsof_ports() -> Result<Vec<Value>, String> {
    let text = cmd("lsof", &["-nP", "-iTCP", "-sTCP:LISTEN", "-iUDP", "-F", "pcPn"])
        .or_else(|_| cmd("/usr/sbin/lsof", &["-nP", "-iTCP", "-sTCP:LISTEN", "-iUDP", "-F", "pcPn"]))?;
    let mut out = Vec::new();
    let (mut pid, mut command, mut proto) = (0u64, String::new(), String::new());
    for line in text.lines() {
        let (k, v) = line.split_at(line.len().min(1));
        match k {
            "p" => pid = v.parse().unwrap_or(0),
            "c" => command = v.to_string(),
            "P" => proto = v.to_lowercase(),
            "n" => {
                // UDP lists connected sockets as a->b; keep only bound ones.
                if v.contains("->") {
                    continue;
                }
                if let Some((addr, port)) = v.rsplit_once(':') {
                    if let Ok(port) = port.parse::<u64>() {
                        out.push(json!({"proto": proto, "local_addr": addr.trim_matches(['[', ']']), "local_port": port, "pid": pid, "process": command}));
                    }
                }
            }
            _ => {}
        }
    }
    Ok(out)
}

fn netstat_ports() -> Result<Vec<Value>, String> {
    let text = cmd("netstat", &["-ano"])?;
    let mut out = Vec::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        let (proto, local, pid) = match f.as_slice() {
            [p, l, _, state, pid] if p.eq_ignore_ascii_case("tcp") && *state == "LISTENING" => ("tcp", *l, *pid),
            [p, l, _, pid] if p.eq_ignore_ascii_case("udp") => ("udp", *l, *pid),
            _ => continue,
        };
        if let Some((addr, port)) = local.rsplit_once(':') {
            if let Ok(port) = port.parse::<u64>() {
                out.push(json!({"proto": proto, "local_addr": addr.trim_matches(['[', ']']), "local_port": port, "pid": pid.parse::<u64>().ok(), "process": ""}));
            }
        }
    }
    Ok(out)
}

// ---- containers -----------------------------------------------------------------------------

fn containers(o: &Opts) -> Result<Out, String> {
    let Some(tool) = ["docker", "podman"].into_iter().find(|t| exists(t)) else {
        return Ok(Out::Unsupported("no docker or podman command on this host".into()));
    };
    let text = cmd(tool, &["ps", "-a", "--no-trunc", "--format", "{{json .}}"])?;
    let mut rows: Vec<Value> = text
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .map(|c| {
            let s = |k: &str| c.get(k).map(|v| if let Some(x) = v.as_str() { x.to_string() } else { v.to_string() }).unwrap_or_default();
            json!({
                "name": s("Names"), "image": s("Image"), "status": s("Status"), "state": s("State"),
                "ports": s("Ports"), "labels": s("Labels"), "id": s("ID").chars().take(12).collect::<String>(), "runtime": tool,
            })
        })
        .filter(|r| matches(&o.filter, &[r["name"].as_str().unwrap_or(""), r["image"].as_str().unwrap_or("")]))
        .collect();
    let total = rows.len();
    rows.truncate(o.limit.unwrap_or(LIST_MAX));
    Ok(Out::List(rows, total))
}

// ---- mounts ---------------------------------------------------------------------------------

const NETWORK_FS: &[&str] =
    &["nfs", "nfs4", "cifs", "smbfs", "smb3", "afpfs", "webdav", "fuse.sshfs", "glusterfs", "ceph", "9p"];

fn mounts() -> Out {
    let disks = Disks::new_with_refreshed_list();
    let mut rows: Vec<Value> = Vec::new();
    let mut mounted: Vec<String> = Vec::new();
    for d in disks.list() {
        let mp = d.mount_point().to_string_lossy().into_owned();
        let fs = d.file_system().to_string_lossy().into_owned();
        let total = d.total_space();
        let used = total.saturating_sub(d.available_space());
        let (inodes, inodes_used_pct) = inode_usage(&mp, &fs);
        rows.push(json!({
            "mount_point": mp, "device": d.name().to_string_lossy(), "fs_type": fs,
            "total_mb": total / 1_048_576, "used_mb": used / 1_048_576, "used_pct": pct(used, total),
            "inodes": inodes, "inodes_used_pct": inodes_used_pct,
            "read_only": d.is_read_only(), "network": NETWORK_FS.iter().any(|n| fs.eq_ignore_ascii_case(n)),
            "removable": d.is_removable(),
        }));
        mounted.push(mp);
    }
    // fstab entries that are not mounted now (Linux).
    if let Some(fstab) = read_small("/etc/fstab") {
        for line in fstab.lines() {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() < 3 || f[0].starts_with('#') || f[1] == "none" || f[1] == "swap" || f[2] == "swap" {
                continue;
            }
            if !mounted.iter().any(|m| m == f[1]) && !f.get(3).is_some_and(|o| o.contains("noauto")) {
                rows.push(json!({"mount_point": f[1], "device": f[0], "fs_type": f[2], "not_mounted": true}));
            }
        }
    }
    let n = rows.len();
    Out::List(rows, n)
}

/// Inode count and used % for one mount; skipped for network filesystems (statvfs can hang there).
#[cfg(unix)]
fn inode_usage(mount: &str, fs: &str) -> (Option<u64>, Option<f64>) {
    if NETWORK_FS.iter().any(|n| fs.eq_ignore_ascii_case(n)) {
        return (None, None);
    }
    let Ok(c) = std::ffi::CString::new(mount) else { return (None, None) };
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: statvfs writes into the zeroed struct; the path is a valid C string.
    if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 || st.f_files == 0 {
        return (None, None);
    }
    let total = st.f_files as u64;
    let free = st.f_ffree as u64;
    (Some(total), Some(pct(total.saturating_sub(free), total)))
}

#[cfg(not(unix))]
fn inode_usage(_: &str, _: &str) -> (Option<u64>, Option<f64>) {
    (None, None)
}

// ---- accounts -------------------------------------------------------------------------------

const NO_LOGIN: &[&str] = &["/usr/sbin/nologin", "/sbin/nologin", "/bin/false", "/usr/bin/false", "/bin/sync"];

fn accounts() -> Result<Out, String> {
    if cfg!(target_os = "linux") {
        Ok(Out::One(linux_accounts()))
    } else if cfg!(target_os = "macos") {
        macos_accounts().map(Out::One)
    } else {
        Ok(Out::Unsupported(format!("accounts on {}", std::env::consts::OS)))
    }
}

/// Users with a login shell, uid 0 users and admin group members from /etc/passwd and /etc/group.
/// /etc/shadow is never read.
fn linux_accounts() -> Value {
    let passwd = read_small("/etc/passwd").unwrap_or_default();
    let mut login = Vec::new();
    let mut uid0 = Vec::new();
    for line in passwd.lines() {
        let f: Vec<&str> = line.split(':').collect();
        if f.len() < 7 {
            continue;
        }
        if f[2] == "0" {
            uid0.push(f[0].to_string());
        }
        if !NO_LOGIN.contains(&f[6]) && !f[6].is_empty() {
            login.push(json!({"user": f[0], "uid": f[2].parse::<u64>().ok(), "home": f[5], "shell": f[6]}));
        }
    }
    let group = read_small("/etc/group").unwrap_or_default();
    let mut admins = Map::new();
    for line in group.lines() {
        let f: Vec<&str> = line.split(':').collect();
        if f.len() >= 4 && ["sudo", "wheel", "admin"].contains(&f[0]) {
            let members: Vec<&str> = f[3].split(',').filter(|m| !m.is_empty()).collect();
            admins.insert(f[0].into(), json!(members));
        }
    }
    json!({"login_users": login, "uid0": uid0, "admin_groups": admins})
}

fn macos_accounts() -> Result<Value, String> {
    let ids = cmd("dscl", &[".", "-list", "/Users", "UniqueID"])?;
    let shells = cmd("dscl", &[".", "-list", "/Users", "UserShell"]).unwrap_or_default();
    let shell_of: HashMap<&str, &str> =
        shells.lines().filter_map(|l| l.split_once(char::is_whitespace)).map(|(u, s)| (u, s.trim())).collect();
    let mut login = Vec::new();
    let mut uid0 = Vec::new();
    for line in ids.lines() {
        let Some((user, uid)) = line.split_once(char::is_whitespace) else { continue };
        let uid: i64 = uid.trim().parse().unwrap_or(-1);
        if uid == 0 {
            uid0.push(user.to_string());
        }
        let shell = shell_of.get(user).copied().unwrap_or("");
        if user.starts_with('_') || NO_LOGIN.contains(&shell) || shell.is_empty() {
            continue;
        }
        login.push(json!({"user": user, "uid": uid, "shell": shell}));
    }
    let admin = cmd("dscl", &[".", "-read", "/Groups/admin", "GroupMembership"]).unwrap_or_default();
    let members: Vec<&str> = admin.split_whitespace().skip(1).collect();
    Ok(json!({"login_users": login, "uid0": uid0, "admin_groups": {"admin": members}}))
}

// ---- network_conf ---------------------------------------------------------------------------

fn network_conf() -> Value {
    let hosts: Vec<String> =
        read_small(if cfg!(windows) { r"C:\Windows\System32\drivers\etc\hosts" } else { "/etc/hosts" })
            .unwrap_or_default()
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(str::to_string)
            .collect();
    let resolv = read_small("/etc/resolv.conf").unwrap_or_default();
    let nameservers: Vec<&str> =
        resolv.lines().filter_map(|l| l.trim().strip_prefix("nameserver")).map(str::trim).collect();
    let search: Vec<&str> = resolv
        .lines()
        .filter_map(|l| l.trim().strip_prefix("search").or_else(|| l.trim().strip_prefix("domain")))
        .flat_map(str::split_whitespace)
        .collect();
    let nets = Networks::new_with_refreshed_list();
    let mut ifaces: Vec<Value> = nets
        .iter()
        .map(|(n, d)| {
            let mac = d.mac_address();
            json!({"name": n, "mac": if mac.is_unspecified() { String::new() } else { mac.to_string() },
                   "ips": d.ip_networks().iter().map(|ip| format!("{}/{}", ip.addr, ip.prefix)).collect::<Vec<_>>()})
        })
        .collect();
    ifaces.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
    json!({"hosts": hosts, "nameservers": nameservers, "search": search, "default_route": default_route(), "interfaces": ifaces})
}

fn default_route() -> Value {
    if cfg!(target_os = "linux") {
        let text = read_small("/proc/net/route").unwrap_or_default();
        for line in text.lines().skip(1) {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() > 2 && f[1] == "00000000" {
                return json!({"interface": f[0], "gateway": proc_addr(f[2], false)});
            }
        }
        Value::Null
    } else if cfg!(target_os = "macos") {
        let text = cmd("route", &["-n", "get", "default"])
            .or_else(|_| cmd("/sbin/route", &["-n", "get", "default"]))
            .unwrap_or_default();
        let get = |k: &str| {
            text.lines().find_map(|l| l.trim().strip_prefix(k).map(|v| v.trim().to_string())).unwrap_or_default()
        };
        if text.is_empty() {
            Value::Null
        } else {
            json!({"interface": get("interface:"), "gateway": get("gateway:")})
        }
    } else {
        Value::Null
    }
}

// ---- process (one pid) ----------------------------------------------------------------------

fn process_detail(o: &Opts) -> Result<Out, String> {
    let pid = o.pid.ok_or("process needs {pid: <number>}")?;
    let mut sys = System::new();
    sys.refresh_memory();
    let kind = ProcessRefreshKind::everything().without_environ();
    sys.refresh_processes_specifics(ProcessesToUpdate::All, true, kind);
    let users = Users::new_with_refreshed_list();
    let Some(p) = sys.process(Pid::from_u32(pid)) else {
        return Err(format!("no process {pid}"));
    };
    let mut row = proc_row(p, &users, sys.total_memory(), o.mask);
    let io = p.disk_usage();
    let children: Vec<u32> = sys
        .processes()
        .values()
        .filter(|c| c.parent() == Some(p.pid()) && !is_thread(c))
        .map(|c| c.pid().as_u32())
        .take(1000)
        .collect();
    let obj = row.as_object_mut().expect("row is an object");
    obj.insert("exe".into(), json!(p.exe().map(|e| e.to_string_lossy().into_owned())));
    obj.insert("cwd".into(), json!(p.cwd().map(|e| e.to_string_lossy().into_owned())));
    obj.insert("virtual_kb".into(), json!(p.virtual_memory() / 1024));
    obj.insert(
        "io".into(),
        json!({"read_bytes_total": io.total_read_bytes, "written_bytes_total": io.total_written_bytes}),
    );
    obj.insert("children".into(), json!(children));
    obj.insert("open_files".into(), json!(open_files(pid)));
    obj.insert(
        "listening".into(),
        json!(ports(&Opts {
            timeout: o.timeout,
            limit: None,
            filter: String::new(),
            parts: vec![],
            pid: None,
            mask: true
        })
        .ok()
        .and_then(|r| if let Out::List(rows, _) = r {
            Some(rows.into_iter().filter(|x| x["pid"].as_u64() == Some(pid as u64)).collect::<Vec<_>>())
        } else {
            None
        })
        .unwrap_or_default()),
    );
    obj.insert("container".into(), json!(container_of(pid)));
    let args = obj.get("args").and_then(Value::as_str).unwrap_or("").to_string();
    if p.name().to_string_lossy().contains("java") {
        obj.insert("java".into(), java_info(&args));
    }
    Ok(Out::One(row))
}

/// Up to 200 open file paths (Linux: /proc/<pid>/fd; elsewhere not collected).
fn open_files(pid: u32) -> Option<Vec<String>> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    let dir = std::fs::read_dir(format!("/proc/{pid}/fd")).ok()?;
    Some(
        dir.flatten()
            .filter_map(|e| std::fs::read_link(e.path()).ok())
            .map(|t| t.to_string_lossy().into_owned())
            .filter(|t| t.starts_with('/'))
            .take(200)
            .collect(),
    )
}

/// The container id from the cgroup path (Linux, docker/containerd/kubepods).
fn container_of(pid: u32) -> Option<String> {
    let text = read_small(&format!("/proc/{pid}/cgroup"))?;
    text.lines().find_map(|l| {
        let path = l.rsplit(':').next()?;
        path.split('/').rev().find_map(|seg| {
            let id = seg.trim_start_matches("docker-").trim_start_matches("cri-containerd-").trim_end_matches(".scope");
            (id.len() == 64 && id.chars().all(|c| c.is_ascii_hexdigit())).then(|| id[..12].to_string())
        })
    })
}

/// Main class or jar and heap options from a java command line.
fn java_info(args: &str) -> Value {
    let parts: Vec<&str> = args.split_whitespace().collect();
    let jar = parts.windows(2).find(|w| w[0] == "-jar").map(|w| w[1]);
    let heap: Vec<&str> =
        parts.iter().copied().filter(|a| a.starts_with("-Xm") || a.starts_with("-XX:MaxRAM")).collect();
    let main = if jar.is_none() {
        let mut skip = false;
        parts.iter().skip(1).copied().find(|a| {
            if skip {
                skip = false;
                return false;
            }
            if matches!(*a, "-cp" | "-classpath" | "--class-path" | "-p" | "--module-path") {
                skip = true;
                return false;
            }
            !a.starts_with('-')
        })
    } else {
        None
    };
    json!({"jar": jar, "main": main, "heap": heap})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_section_reports_status_instead_of_failing() {
        let r = section("nope", &json!({}));
        assert_eq!(r["status"], "unknown");
        assert!(r["error"].as_str().unwrap().contains("unknown section"));
        assert_eq!(r["data"], Value::Null);
    }

    #[test]
    fn every_section_returns_the_envelope() {
        for s in SECTIONS {
            let opts = if *s == "process" { json!({"pid": std::process::id()}) } else { json!({"limit": 5}) };
            let r = section(s, &opts);
            for k in ["section", "status", "ms", "count", "total", "truncated", "error", "data"] {
                assert!(r.get(k).is_some(), "{s} misses {k}: {r}");
            }
            assert!(["ok", "unsupported", "timeout", "error"].contains(&r["status"].as_str().unwrap()), "{s}: {r}");
        }
    }

    #[test]
    fn system_parts_limit_the_blocks() {
        let r = section("system", &json!({"parts": ["host", "os"]}));
        assert_eq!(r["status"], "ok");
        let keys: Vec<&String> = r["data"].as_object().unwrap().keys().collect();
        assert_eq!(keys, vec!["host", "os"]);
    }

    #[test]
    fn processes_respect_limit_and_filter() {
        let r = section("processes", &json!({"limit": 3}));
        assert_eq!(r["status"], "ok");
        assert!(r["count"].as_u64().unwrap() <= 3);
        assert!(r["total"].as_u64().unwrap() >= r["count"].as_u64().unwrap());
        let none = section("processes", &json!({"filter": "no-such-process-name-xyz"}));
        assert_eq!(none["data"], Value::Null);
        assert_eq!(none["count"], 0);
    }

    /// A process's threads are not listed as processes of their own (Linux lists them under /proc).
    #[cfg(target_os = "linux")]
    #[test]
    fn processes_leave_out_threads() {
        let (tx, rx) = mpsc::channel::<()>();
        let t = std::thread::spawn(move || {
            let _ = rx.recv();
        });
        let me = std::process::id();
        let r = section("processes", &json!({"limit": LIST_MAX}));
        let tids: Vec<u64> = std::fs::read_dir("/proc/self/task")
            .unwrap()
            .flatten()
            .filter_map(|e| e.file_name().to_string_lossy().parse().ok())
            .filter(|t| *t != u64::from(me))
            .collect();
        assert!(!tids.is_empty(), "the test thread is not under /proc/self/task");
        let rows = r["data"].as_array().cloned().unwrap_or_default();
        assert!(rows.iter().any(|p| p["pid"] == me), "this process is missing");
        let listed: Vec<&Value> =
            rows.iter().filter(|p| p["pid"].as_u64().is_some_and(|x| tids.contains(&x))).collect();
        drop(tx);
        let _ = t.join();
        assert!(listed.is_empty(), "threads listed as processes: {listed:?}");
    }

    #[test]
    fn process_needs_a_pid_and_reports_missing_ones() {
        assert_eq!(section("process", &json!({}))["status"], "error");
        let me = section("process", &json!({"pid": std::process::id()}));
        assert_eq!(me["status"], "ok", "{me}");
        assert_eq!(me["data"]["pid"], std::process::id());
    }

    #[test]
    fn proc_addr_decodes_ipv4_and_ipv6() {
        assert_eq!(proc_addr("0100007F", false), "127.0.0.1");
        assert_eq!(proc_addr("00000000000000000000000001000000", true), "::1");
    }

    #[test]
    fn java_info_finds_jar_or_main_class() {
        assert_eq!(java_info("java -Xmx2g -jar app.jar --port 1")["jar"], "app.jar");
        let m = java_info("java -cp lib/* com.example.Main arg");
        assert_eq!(m["main"], "com.example.Main");
        assert_eq!(m["heap"], json!([]));
    }

    #[test]
    fn legacy_kinds_use_the_same_envelope() {
        let r = section("nic", &json!({}));
        assert_eq!(r["status"], "ok");
        assert!(r.get("count").is_some());
    }
}
