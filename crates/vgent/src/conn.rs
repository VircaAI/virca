// SPDX-License-Identifier: AGPL-3.0-only

//! The single gRPC stream to vserv: hello, heartbeats, and server pushes. Reconnects every
//! `server.retry.interval` seconds and notices a silently dropped link with HTTP/2 pings.
//!
//! Runs do not depend on the stream: they keep going while it is down and their events wait in
//! the outbox. On each accepted stream vgent sends `exec.list`, vserv answers `exec.resume`, and
//! only then the outbox is drained (missed events first, then queued ones, then `exec.done`).

use std::path::PathBuf;
use std::time::Duration;

use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::codec::CompressionEncoding;
use virca_conf::Conf;
use virca_proto::{kind, msg, pb, pb::vserv_client::VservClient};

use std::sync::{Arc, Mutex};

use crate::cpu::{self, CpuSampler};
use crate::identity;
use crate::inspect;
use crate::lib_sync::Lib;
use crate::run::{self, Runs};

struct Shared {
    lib: Arc<Mutex<Lib>>,
    lib_dir: PathBuf,
    runs: Runs,
    os: identity::OsInfo,
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                match sigterm.as_mut() {
                    Some(s) => { s.recv().await; }
                    None => std::future::pending::<()>().await,
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

pub async fn run(mut conf: Conf, conf_path: PathBuf, fingerprint: String) -> anyhow::Result<()> {
    let started_ms = virca_proto::now_ms();
    let lib_dir = conf_path.parent().map(|p| p.join("lib")).unwrap_or_else(|| PathBuf::from("lib"));
    std::fs::create_dir_all(&lib_dir)?;
    let shared = Shared {
        lib: Arc::new(Mutex::new(Lib::new(lib_dir.clone()))),
        lib_dir,
        runs: Runs::default(),
        os: identity::detect(),
    };
    let mut fails = FailLog::default();
    loop {
        let retry = Duration::from_secs(conf.get_u64("server.retry.interval", 5)?.max(1));
        let sess_res = tokio::select! {
            r = session(&mut conf, &conf_path, started_ms, &fingerprint, &shared, &mut fails) => r,
            _ = shutdown_signal() => {
                tracing::info!(target: "boot", "stopping");
                shared.runs.cancel_all();
                return Ok(());
            }
        };
        match sess_res {
            Ok(()) => tracing::warn!(target: "conn", "stream closed by vserv"),
            Err(e) => {
                if fails.should_log(std::time::Instant::now()) {
                    tracing::warn!(target: "conn", error = %error_chain(&e), failures = fails.count, retry_in = ?retry, "cannot connect to vserv");
                }
            }
        }
        tokio::select! {
            _ = tokio::time::sleep(retry) => {}
            _ = shutdown_signal() => {
                tracing::info!(target: "boot", "stopping");
                shared.runs.cancel_all();
                return Ok(());
            }
        }
    }
}

/// The error with its causes ("transport error: ... : vserv TLS certificate ... is not the pinned
/// one"), so a refused certificate or a closed port is visible in one log line.
fn error_chain(e: &anyhow::Error) -> String {
    let mut out = e.to_string();
    let mut src = e.source();
    while let Some(s) = src {
        let t = s.to_string();
        if !out.contains(&t) {
            out.push_str(": ");
            out.push_str(&t);
        }
        src = s.source();
    }
    out
}

/// Keepalive settings from vgent.conf (seconds; 0 turns that check off).
struct Keepalive {
    ping: Option<Duration>,
    ping_timeout: Duration,
    tcp: Option<Duration>,
}

impl Keepalive {
    fn from_conf(conf: &Conf) -> anyhow::Result<Self> {
        let secs = |k: &str, d: u64| -> anyhow::Result<Option<Duration>> {
            Ok(Some(conf.get_u64(k, d)?).filter(|v| *v > 0).map(Duration::from_secs))
        };
        Ok(Keepalive {
            ping: secs("server.keepalive.interval", 15)?,
            ping_timeout: secs("server.keepalive.timeout", 10)?.unwrap_or(Duration::from_secs(10)),
            tcp: secs("server.tcp.keepalive", 30)?,
        })
    }
}

/// Failures logged one by one after a disconnect; later ones at most once per FAIL_LOG_EVERY.
const FAIL_LOG_FIRST: u32 = 5;
const FAIL_LOG_EVERY: Duration = Duration::from_secs(60);

/// Keeps a long outage from filling the log: the first failures are logged each time, then one
/// line a minute. Reset when a connection succeeds.
#[derive(Default)]
struct FailLog {
    count: u32,
    last: Option<std::time::Instant>,
}

impl FailLog {
    fn should_log(&mut self, now: std::time::Instant) -> bool {
        self.count += 1;
        let due = self.count <= FAIL_LOG_FIRST || self.last.is_none_or(|t| now.duration_since(t) >= FAIL_LOG_EVERY);
        if due {
            self.last = Some(now);
        }
        due
    }

    fn reset(&mut self) {
        if self.count > 0 {
            tracing::info!(target: "conn", failures = self.count, "vserv reachable again");
        }
        *self = FailLog::default();
    }
}

fn hello(conf: &Conf, os: &identity::OsInfo, started_ms: i64, interval: u64, fingerprint: &str) -> msg::Hello {
    // Identity values in vgent.conf win; detection fills in what the file leaves empty. This lets an
    // operator correct a hostname, and lets several vgent run on one machine as different hosts.
    let pick = |key: &str, detected: &str| match conf.get(key) {
        Some(v) if !v.trim().is_empty() => v.trim().to_string(),
        _ => detected.to_string(),
    };
    msg::Hello {
        virca_id: conf.get_or("virca.id", "").into(),
        version: crate::VERSION.into(),
        hostname: pick("hostname", &os.hostname),
        os_type: pick("os.type", &os.os_type),
        os_name: pick("os.name", &os.os_name),
        os_version: pick("os.version", &os.os_version),
        os_arch: pick("os.arch", &os.os_arch),
        action_group: conf.get_or("action.group", "").into(),
        tags: conf.get_list("tag"),
        fingerprint: fingerprint.into(),
        cores: cpu::cores(),
        heartbeat_interval_sec: interval,
        started_ms,
        run_user: run_user(),
    }
}

/// The OS user this process runs as (effective uid on Unix, USERNAME on Windows).
fn run_user() -> String {
    #[cfg(unix)]
    {
        // SAFETY: getpwuid returns a pointer to static storage or null; read once at hello time.
        unsafe {
            let pw = libc::getpwuid(libc::geteuid());
            if !pw.is_null() && !(*pw).pw_name.is_null() {
                return std::ffi::CStr::from_ptr((*pw).pw_name).to_string_lossy().into_owned();
            }
            format!("uid {}", libc::geteuid())
        }
    }
    #[cfg(not(unix))]
    {
        std::env::var("USERNAME").unwrap_or_default()
    }
}

/// A page of this vgent's own log files for `log.request`.
fn read_own_log(req: &msg::LogRequest) -> msg::LogResponse {
    let Some((dir, stem)) = virca_log::files() else {
        return msg::LogResponse {
            ok: false,
            error: "file logging is off on this host (log.file=false)".into(),
            page: serde_json::Value::Null,
        };
    };
    let q = virca_log::reader::LogQuery {
        q: req.q.clone(),
        level: req.level.clone(),
        limit: req.limit,
        cursor: req.cursor.clone(),
    };
    match virca_log::reader::read(&dir, &stem, &q) {
        Ok(p) => msg::LogResponse { ok: true, error: String::new(), page: serde_json::to_value(p).unwrap_or_default() },
        Err(e) => msg::LogResponse { ok: false, error: e.to_string(), page: serde_json::Value::Null },
    }
}

fn new_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

async fn session(
    conf: &mut Conf,
    conf_path: &PathBuf,
    started_ms: i64,
    fingerprint: &str,
    sh: &Shared,
    fails: &mut FailLog,
) -> anyhow::Result<()> {
    let addr = conf.get_or("server.address", "").to_string();
    // host:port; a scheme some guides add (http://, https://) is ignored: the link is always TLS.
    let hostport = addr.split_once("://").map_or(addr.as_str(), |(_, rest)| rest).trim_end_matches('/').to_string();
    let ka = Keepalive::from_conf(conf)?;
    // The URI only names the authority for HTTP/2; tls::channel makes the real TLS connection.
    let mut ep =
        tonic::transport::Endpoint::from_shared(format!("http://{hostport}"))?.connect_timeout(Duration::from_secs(10));
    // HTTP/2 pings detect a link that died without a FIN or RST (NAT or firewall timeout, a cable
    // pulled): heartbeats alone are only written, never answered, so the stream would wait on the
    // OS TCP timers for many minutes before reconnecting.
    if let Some(every) = ka.ping {
        ep = ep.http2_keep_alive_interval(every).keep_alive_timeout(ka.ping_timeout).keep_alive_while_idle(true);
    }
    let use_tls = conf.get_bool("server.tls", true)?;
    let pinned = conf.get("server.tls.fingerprint").map(str::trim).filter(|v| !v.is_empty()).map(str::to_string);
    let seen: crate::tls::Seen = Default::default();
    let channel = if use_tls {
        crate::tls::channel(&hostport, ep, pinned.clone(), seen.clone(), ka.tcp).await?
    } else {
        // Plaintext gRPC (server.tls=false): readable on the way; for private networks or tests.
        ep.tcp_keepalive(ka.tcp).connect().await?
    };
    if use_tls && pinned.is_none() {
        if let Some(fp) = seen.lock().unwrap().clone() {
            conf.set("server.tls.fingerprint", &fp);
            conf.save(conf_path)?;
            tracing::info!(target: "conn", fingerprint = %fp, "pinned the vserv TLS certificate");
        }
    }
    let mut client = VservClient::new(channel)
        .send_compressed(CompressionEncoding::Zstd)
        .accept_compressed(CompressionEncoding::Zstd);

    let interval = conf.get_u64("heartbeat.interval", 5)?.max(1);
    let (tx, rx) = mpsc::channel::<pb::Envelope>(256);
    tx.send(virca_proto::envelope(
        kind::HELLO,
        new_id(),
        String::new(),
        &hello(conf, &sh.os, started_ms, interval, fingerprint),
    )?)
    .await?;

    let mut inbound = client.session(ReceiverStream::new(rx)).await?.into_inner();
    fails.reset();
    tracing::info!(target: "conn", %addr, tls = use_tls, "connected to vserv");

    let virca_id = conf.get_or("virca.id", "").to_string();
    let hb_tx = tx.clone();
    // The server may change the interval while connected (config.set).
    let hb_secs = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(interval));
    let hb_now = hb_secs.clone();
    // Resource sampling lives only in this per-connection task: nothing is collected while
    // disconnected, and the sampler starts fresh here, so the first heartbeat after a reconnect
    // carries a new sample taken one interval later, never values from before the outage.
    let heartbeat = tokio::spawn(async move {
        let mut sampler = CpuSampler::new();
        let mut last_cores = cpu::cores();
        loop {
            let secs = hb_now.load(std::sync::atomic::Ordering::Relaxed).max(1);
            tokio::time::sleep(Duration::from_secs(secs)).await;
            let s = sampler.sample();
            let cores = cpu::cores();
            let body = msg::Heartbeat {
                virca_id: virca_id.clone(),
                started_ms,
                system_cpu_per_sec: s.system_cpu_per_sec,
                self_cpu_per_sec: s.self_cpu_per_sec,
                cores: (cores != last_cores).then_some(cores),
            };
            last_cores = cores;
            let Ok(env) = virca_proto::envelope(kind::HEARTBEAT, new_id(), String::new(), &body) else { continue };
            if hb_tx.send(env).await.is_err() {
                break;
            }
            tracing::debug!(target: "heartbeat", system = s.system_cpu_per_sec, own = s.self_cpu_per_sec, "sent");
        }
    });

    // Run traffic waits in the outbox until vserv answers the run list (exec.resume) on this stream.
    let outbox = sh.runs.outbox.clone();
    let pump_tx = tx.clone();
    let pump = tokio::spawn(async move { outbox.pump(pump_tx).await });

    // Key used to verify manifests and runs on this stream; empty = refuse both.
    let mut server_key = String::new();
    let result = async {
        while let Some(env) = inbound.message().await? {
            match env.kind.as_str() {
                kind::HELLO_ACK => {
                    let ack: msg::HelloAck = virca_proto::decode(&env)?;
                    tracing::info!(target: "conn", state = %ack.state, message = %ack.message, "registration");
                    server_key = pin_server_key(conf, conf_path, &ack.sign_key)?;
                    if ack.accepted {
                        // First thing on an accepted stream: the runs vgent still has. vserv answers
                        // with exec.resume before anything queued is sent.
                        let list = sh.runs.outbox.list();
                        tracing::info!(target: "exec", runs = list.runs.len(), "sent run list");
                        tx.send(virca_proto::envelope(kind::EXEC_LIST, new_id(), String::new(), &list)?).await?;
                    }
                }
                kind::LIB_SYNC => {
                    let m: msg::LibSync = virca_proto::decode(&env)?;
                    let need = sh.lib.lock().unwrap().on_sync(m, &server_key);
                    match need {
                        Ok(need) if need.paths.is_empty() => {
                            let r = sh.lib.lock().unwrap().apply(None);
                            tx.send(virca_proto::envelope(kind::LIB_SYNCED, new_id(), env.id.clone(), &r)?).await?;
                        }
                        Ok(need) => {
                            tracing::info!(target: "lib", files = need.paths.len(), "fetching function files");
                            tx.send(virca_proto::envelope(kind::LIB_NEED, new_id(), env.id.clone(), &need)?).await?;
                        }
                        Err(e) => {
                            tracing::warn!(target: "lib", error = %e, "manifest refused");
                            let digest = sh.lib.lock().unwrap().digest();
                            let r = msg::LibSynced { digest, ok: false, error: e };
                            tx.send(virca_proto::envelope(kind::LIB_SYNCED, new_id(), env.id.clone(), &r)?).await?;
                        }
                    }
                }
                kind::LIB_FILES => {
                    let files: msg::LibFiles = virca_proto::decode(&env)?;
                    let r = {
                        let mut lib = sh.lib.lock().unwrap();
                        if !lib.is_current(&files) {
                            tracing::info!(target: "lib", "dropped files for a superseded manifest");
                            continue;
                        }
                        lib.apply(Some(files))
                    };
                    if r.ok {
                        tracing::info!(target: "lib", digest = %r.digest, "lib synced");
                    } else {
                        tracing::warn!(target: "lib", error = %r.error, "lib sync failed");
                    }
                    tx.send(virca_proto::envelope(kind::LIB_SYNCED, new_id(), env.id.clone(), &r)?).await?;
                }
                kind::EXEC_START => {
                    let req: msg::ExecStart = virca_proto::decode(&env)?;
                    run::start(&sh.runs, &sh.lib, &server_key, req, sh.lib_dir.clone()).await;
                }
                kind::EXEC_RESUME => {
                    let r: msg::ExecResume = virca_proto::decode(&env)?;
                    for id in sh.runs.outbox.resume(&r, tx.clone()) {
                        if sh.runs.cancel(&id) {
                            tracing::warn!(target: "exec", br_exid = %id, "vserv has closed this run; cancelling it");
                        }
                    }
                    tracing::info!(target: "exec", runs = r.runs.len(), closed = r.closed.len(), "run traffic resumed");
                }
                kind::EXEC_DONE_ACK => {
                    let a: msg::ExecDoneAck = virca_proto::decode(&env)?;
                    sh.runs.outbox.ack(&a.br_exid);
                }
                kind::EXEC_CANCEL => {
                    let c: msg::ExecCancel = virca_proto::decode(&env)?;
                    if sh.runs.cancel(&c.br_exid) {
                        tracing::info!(target: "exec", br_exid = %c.br_exid, "cancel requested");
                    }
                }
                kind::AI_RESPONSE => {
                    let r: msg::AiResponse = virca_proto::decode(&env)?;
                    if !sh.runs.ai_answer(&env.correlation_id, r) {
                        tracing::debug!(target: "exec", "ai answer for a run that no longer waits");
                    }
                }
                kind::INSPECT_REQUEST => {
                    // Only for an accepted host whose server key is pinned (same bar as runs).
                    if server_key.is_empty() {
                        continue;
                    }
                    let req: msg::InspectRequest = virca_proto::decode(&env)?;
                    let tx = tx.clone();
                    let corr = env.id.clone();
                    tokio::spawn(async move {
                        let kind_name = req.kind.clone();
                        let r = tokio::task::spawn_blocking(move || inspect::run(&req)).await.unwrap_or_else(|e| {
                            msg::InspectResponse { kind: kind_name, ok: false, error: e.to_string(), data: serde_json::Value::Null, truncated: false, took_ms: 0 }
                        });
                        tracing::info!(target: "inspect", kind = %r.kind, ok = r.ok, took_ms = r.took_ms, "inspection answered");
                        if let Ok(env) = virca_proto::envelope(kind::INSPECT_RESPONSE, new_id(), corr, &r) {
                            let _ = tx.send(env).await;
                        }
                    });
                }
                kind::LOG_REQUEST => {
                    // Same bar as inspections: only an accepted host whose server key is pinned.
                    if server_key.is_empty() {
                        continue;
                    }
                    let req: msg::LogRequest = virca_proto::decode(&env)?;
                    let tx = tx.clone();
                    let corr = env.id.clone();
                    tokio::spawn(async move {
                        let r = tokio::task::spawn_blocking(move || read_own_log(&req))
                            .await
                            .unwrap_or_else(|e| msg::LogResponse { ok: false, error: e.to_string(), page: serde_json::Value::Null });
                        if let Ok(env) = virca_proto::envelope(kind::LOG_RESPONSE, new_id(), corr, &r) {
                            let _ = tx.send(env).await;
                        }
                    });
                }
                kind::ID_RESET => {
                    let r: msg::IdReset = virca_proto::decode(&env)?;
                    let mine = conf.get_or("virca.id", "").to_string();
                    let digest = virca_proto::sign::id_reset_digest(&r.old_id, &r.nonce);
                    if r.old_id != mine || server_key.is_empty() || !virca_proto::sign::verify(&server_key, &digest, &r.signature) {
                        tracing::warn!(target: "conn", "ignored an id reset that is not signed for this id");
                        continue;
                    }
                    sh.runs.cancel_all();
                    let removed = sh.lib.lock().unwrap().clear();
                    let new_id = identity::reset_id(conf, conf_path)?;
                    tracing::warn!(target: "conn", old = %mine, new = %new_id, reason = %r.reason, removed, "vserv says this virca.id belongs to another host; made a new one");
                    return Ok(());
                }
                kind::CONFIG_SET => {
                    let set: msg::ConfigSet = virca_proto::decode(&env)?;
                    if conf.get_or("action.group", "") != set.action_group {
                        sh.runs.cancel_all();
                        let removed = sh.lib.lock().unwrap().clear();
                        tracing::info!(target: "conn", from = conf.get_or("action.group", ""), to = %set.action_group, removed, "action group changed; function files deleted");
                    }
                    conf.set("action.group", &set.action_group);
                    conf.set("tag", &set.tags.join(","));
                    if set.heartbeat_interval_sec > 0 {
                        conf.set("heartbeat.interval", &set.heartbeat_interval_sec.to_string());
                        hb_secs.store(set.heartbeat_interval_sec, std::sync::atomic::Ordering::Relaxed);
                    }
                    conf.set("config.version", &set.version.to_string());
                    conf.save(conf_path)?;
                    tracing::info!(target: "conn", version = set.version, group = %set.action_group, heartbeat = set.heartbeat_interval_sec, "applied server config");
                    tx.send(virca_proto::envelope(kind::CONFIG_APPLIED, new_id(), env.id.clone(), &msg::ConfigApplied { version: set.version })?)
                        .await?;
                }
                other => tracing::debug!(target: "conn", kind = other, "ignored message"),
            }
        }
        Ok::<(), anyhow::Error>(())
    }
    .await;
    heartbeat.abort();
    pump.abort();
    sh.runs.outbox.offline();
    result
}

/// Pins the server signing key on first contact (stored as `server.sign.key`). A different key later
/// is refused: lib sync and runs stay disabled until an operator clears the pinned value.
fn pin_server_key(conf: &mut Conf, conf_path: &PathBuf, offered: &str) -> anyhow::Result<String> {
    if offered.is_empty() {
        return Ok(String::new());
    }
    let pinned = conf.get_or("server.sign.key", "").to_string();
    if pinned.is_empty() {
        conf.set("server.sign.key", offered);
        conf.save(conf_path)?;
        tracing::info!(target: "conn", "pinned the vserv signing key");
        return Ok(offered.to_string());
    }
    if pinned != offered {
        tracing::error!(
            target: "conn",
            "vserv signing key differs from the pinned one; lib sync and runs are refused (clear server.sign.key to trust the new server)"
        );
        return Ok(String::new());
    }
    Ok(pinned)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[test]
    fn fail_log_first_five_then_once_a_minute() {
        let mut f = FailLog::default();
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        // Attempts every 5 s: the first five are logged.
        for i in 0..5 {
            assert!(f.should_log(at(i * 5)), "attempt {i}");
        }
        // Then nothing until a minute after the last logged line (t=20 s).
        for i in 5..16 {
            assert!(!f.should_log(at(i * 5)), "attempt {i}");
        }
        assert!(f.should_log(at(80)));
        assert!(!f.should_log(at(85)));
        assert!(f.should_log(at(140)));
        // A successful connection starts over.
        f.reset();
        assert!(f.should_log(at(145)));
        assert_eq!(f.count, 1);
    }

    #[test]
    fn pin_server_key_pins_first_and_refuses_mismatch() {
        let dir = std::env::temp_dir().join(format!("vgent-pin-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("vgent.conf");
        let mut conf = Conf::default();
        assert_eq!(pin_server_key(&mut conf, &path, "key-a").unwrap(), "key-a");
        assert_eq!(conf.get_or("server.sign.key", ""), "key-a");
        assert_eq!(pin_server_key(&mut conf, &path, "key-a").unwrap(), "key-a");
        assert_eq!(pin_server_key(&mut conf, &path, "key-b").unwrap(), "");
        assert_eq!(conf.get_or("server.sign.key", ""), "key-a", "pinned key must not be overwritten");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
