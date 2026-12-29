// SPDX-License-Identifier: AGPL-3.0-only

mod action_logs;
mod admin;
mod admin_db_schema;
mod ai;
mod ai_approver;
mod ai_policy;
mod api;
mod api_ops;
mod approval;
mod approvers;
mod ask;
mod auth;
mod breakdown;
mod chat;
mod chat_cards;
mod chat_client;
mod chat_ingest;
mod chat_socket;
mod chat_types;
mod content;
mod cron;
mod dbadmin;
mod deactivate;
mod defaults;
mod deploy;
mod exec;
mod flow;
mod flow_durable;
mod flow_reviews;
mod groups;
mod grpc;
mod guard;
mod ids;
mod incidents;
mod inspect;
mod library;
mod limits;
mod listen;
mod llm;
mod mcp;
mod notify;
mod overview;
mod page_assist;
mod page_query;
mod pages;
mod perms;
mod pilot_host;
mod proposals;
mod reference;
mod registry;
mod repo;
mod requests;
mod retention;
mod review;
mod routing;
mod run_token;
mod runlog;
mod schedules;
mod secrets;
mod server_log;
mod setup;
mod setup_cli;
mod smtp;
mod starter;
mod store;
mod templates;
#[cfg(test)]
mod test_llm;
mod tls;
#[cfg(test)]
mod ts_bindings;
mod user_delete;
mod vpilot_affinity;
mod vpilots;
mod watch;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use clap::{Parser, Subcommand};
use tonic::codec::CompressionEncoding;
use virca_proto::pb::vserv_server::VservServer;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
/// `vserv <version> (<os>/<arch>)`, set by build.rs.
const VERSION_LINE: &str = env!("VSERV_VERSION_LINE");

#[derive(Parser)]
#[command(name = "vserv", version, about = "VSERV")]
struct Cli {
    /// Config file. Default: $VSERV_HOME/conf/vserv.conf (created with defaults if missing)
    #[arg(short = 'c', long = "config")]
    config: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the server (default).
    Run,
    /// Print the version.
    Version,
    /// Set up this VSERV: addresses and ports, folders, how it runs, the first admin.
    Setup(setup_cli::SetupArgs),
    /// Manage Web UI accounts from the server shell.
    Admin {
        #[command(subcommand)]
        cmd: admin::AdminCmd,
    },
}

pub struct Settings {
    pub auto_register: bool,
    pub heartbeat_timeout_sec: u64,
    pub max_connections: usize,
    /// The config file this server was started with (shown in setup guidance).
    pub conf_path: std::path::PathBuf,
    /// `run.host.offline.grace.hours`: an open book run whose host stays offline this long fails
    /// with `host_offline`.
    pub run_offline_grace_ms: i64,
    /// The port VGENTs connect to (server.port), so guidance names the real one.
    pub vgent_port: u16,
    /// Where vserv.log.<date> files are written (log.dir), for the Server Log page.
    pub log_dir: std::path::PathBuf,
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    if matches!(cli.cmd, Some(Cmd::Version)) {
        println!("{}", virca_proto::about::notice(VERSION_LINE));
        println!("web-ui: {}", if api::WEB_EMBEDDED { "embedded" } else { "placeholder" });
        if api::WEB_EMBEDDED {
            println!("web-ui-stamp: {}", api::WEB_STAMP);
        }
        return Ok(());
    }
    let home = virca_proto::about::default_home("VSERV_HOME");
    std::fs::create_dir_all(&home)?;
    let conf_path = cli.config.unwrap_or_else(|| home.join("conf").join("vserv.conf"));
    if !conf_path.exists() {
        if let Some(dir) = conf_path.parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::write(&conf_path, defaults::VSERV_CONF)?;
    }
    if let Some(Cmd::Setup(a)) = cli.cmd {
        return setup_cli::run(a, &home, &conf_path);
    }
    let conf = virca_conf::Conf::load(&conf_path)?;
    let state = Arc::new(build_state(&conf, &home, &conf_path)?);

    if let Some(Cmd::Admin { cmd }) = cli.cmd {
        return admin::run(cmd, &state);
    }

    let grpc_addr: SocketAddr =
        format!("{}:{}", conf.get_or("server.host", "0.0.0.0"), conf.get_or("server.port", "7800")).parse()?;
    let http_enabled = conf.get_bool("http.enabled", true)?;
    // Keepalive toward VGENTs (seconds; 0 = off), so a silently dead link is closed and the host
    // shows offline instead of the stream hanging on OS TCP timers.
    let secs = |k: &str, d: u64| -> anyhow::Result<Option<std::time::Duration>> {
        Ok(Some(conf.get_u64(k, d)?).filter(|v| *v > 0).map(std::time::Duration::from_secs))
    };
    let ka_ping = secs("vgent.keepalive.interval", 15)?;
    let ka_timeout = secs("vgent.keepalive.timeout", 10)?.unwrap_or(std::time::Duration::from_secs(10));
    let ka_tcp = secs("vgent.tcp.keepalive", 30)?;
    let http_addr: SocketAddr =
        format!("{}:{}", conf.get_or("http.host", "127.0.0.1"), conf.get_or("http.port", "7801")).parse()?;
    // The VGENT port is always TLS; VGENT pins this certificate's fingerprint on first contact.
    let grpc_cert = tls::load_or_create(&home, &conf_dir(&conf, &home, "keys.dir", "./keys"), &conf)?;
    // TLS and plaintext VGENTs share the port; each VGENT chooses with server.tls.
    let grpc_tls = listen::tls_config(&grpc_cert.cert_pem, &grpc_cert.key_pem)?;
    virca_proto::about::print_banner(
        "VSERV",
        "VSERV (vserv)",
        VERSION,
        &[
            format!("Web UI       {}", if http_enabled { format!("http://{http_addr}") } else { "off".into() }),
            format!("VGENT        {grpc_addr} (TLS; plaintext for VGENTs with server.tls=false)"),
            format!("TLS sha256   {}", grpc_cert.fingerprint),
            format!("Home         {}", home.display()),
        ],
    );
    let _log = virca_log::init(&conf, &home, "vserv")?;
    tracing::info!(target: "boot", version = VERSION, conf = %conf_path.display(), "vserv starting");
    tracing::info!(target: "boot", fingerprint = %grpc_cert.fingerprint, "VGENT port TLS certificate (VGENT pins it as server.tls.fingerprint)");
    // Flow runs execute inside vserv and end with it (unless @durable); book runs keep going on their hosts and
    // wait for the host's run list (exec::reconcile), or the sweep.
    let abandoned = state.store.abandon_open_flow_runs(virca_proto::now_ms())?;
    if abandoned > 0 {
        tracing::warn!(target: "boot", count = abandoned, "marked flow runs left open by the previous process as failed");
    }
    // Approvals the previous process was still starting are settled from the runs on record: the
    // non-durable flows just ended above count as ended, book runs and durable flows go on below.
    // Nothing is started again.
    let unsettled = approval::recover_starting(&state)?;
    if unsettled > 0 {
        tracing::warn!(target: "boot", count = unsettled, "settled approvals left starting by the previous process");
    }
    let waiting = exec::restore_open_runs(&state, virca_proto::now_ms());
    if waiting > 0 {
        tracing::info!(target: "boot", count = waiting, "book runs still open; waiting for their hosts to reconnect");
    }
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    // Flow runs get their own thread pool, sized to flow.max.concurrent; over it a run is refused at once.
    let max_flows = conf.get_u64("flow.max.concurrent", flow::DEFAULT_MAX_FLOWS as u64)? as usize;
    if !(1..=flow::MAX_FLOWS_CEILING).contains(&max_flows) {
        anyhow::bail!("flow.max.concurrent must be 1..={} (got {max_flows})", flow::MAX_FLOWS_CEILING);
    }
    flow::init_pool(max_flows)?;
    let max_pages = conf.get_u64("page.max.concurrent", pages::DEFAULT_MAX_PAGES as u64)? as usize;
    if !(1..=pages::MAX_PAGES_CEILING).contains(&max_pages) {
        anyhow::bail!("page.max.concurrent must be 1..={} (got {max_pages})", pages::MAX_PAGES_CEILING);
    }
    let per_user = conf.get_u64("page.max.per_user", pages::DEFAULT_MAX_PAGES_PER_USER as u64)? as usize;
    if !(1..=max_pages).contains(&per_user) {
        anyhow::bail!("page.max.per_user must be 1..=page.max.concurrent ({max_pages}) (got {per_user})");
    }
    pages::init_pool(max_pages, per_user)?;
    let abandoned_pages = pages::abandon_open(&state);
    if abandoned_pages > 0 {
        tracing::warn!(target: "boot", count = abandoned_pages, "marked page runs left open by the previous process as failed");
    }
    match pages::install_library(&state) {
        Ok(n) if n > 0 => tracing::info!(target: "boot", count = n, "saved library ActionPage templates"),
        Ok(_) => {}
        Err(e) => tracing::warn!(target: "boot", "library ActionPage templates not saved: {e}"),
    }
    // AI cleanup runs before durable flows resume: stale budget reservations are expired here, so a
    // resumed flow's fresh AI reservation must not be swept by it.
    // Durable flow runs (@durable) replay their journal and go on where they stopped; they need the runtime.
    let resumed = {
        let _rt = rt.enter();
        flow::resume_open(&state)
    };
    if resumed > 0 {
        tracing::info!(target: "boot", count = resumed, "resumed durable flow runs");
    }
    ask::abandon_open_runs(&state);
    incidents::init(&conf_dir(&conf, &home, "data.dir", "./data"), &conf)?;
    if state.store.user_count()? == 0 {
        let code = auth::token(16);
        *state.setup_code.lock().unwrap() = Some(code.clone());
        // The code itself only goes to stdout (the console, vserv.out or the journal), never into
        // vserv.log, which admins can read in the Web UI.
        tracing::warn!(target: "auth", "no accounts yet: open the Web UI to create the first admin with the setup code shown on the console");
        println!("No accounts yet. Setup code for the first admin: {code}");
    }

    rt.block_on(async move {
        let purge = state.clone();
        tokio::spawn(async move {
            let mut t = tokio::time::interval(std::time::Duration::from_secs(300));
            loop {
                t.tick().await;
                let now = virca_proto::now_ms();
                let _ = purge.store.purge_sessions(now - purge.auth.session_idle_ms, now - purge.auth.session_max_ms);
                crate::chat::purge_seen_events(&purge, now - 24 * 3_600_000);
            }
        });
        // VPILOTs: the table (seeded once from this home's conf/vpilot.conf) makes the pool.
        crate::vpilots::seed_local(&state, &home);
        crate::vpilots::reload(&state);
        match crate::pilot_host::pool(&state) {
            Ok(p) => tracing::info!(target: "boot", runners = ?p.addrs(), "AI work goes to the enabled VPILOTs"),
            Err(_) => tracing::info!(target: "boot", "no VPILOT is enabled: AI features are unavailable (Settings -> VPILOT instances)"),
        }
        crate::ai::profiles::spawn_refresh(state.clone());
        crate::vpilot_affinity::spawn(state.clone());
        crate::schedules::spawn(state.clone());
        crate::chat::spawn(state.clone());
        crate::chat_socket::spawn(state.clone());
        crate::ask::spawn(state.clone());
        crate::incidents::spawn(state.clone());
        crate::ai_approver::spawn(state.clone());
        crate::approvers::spawn_step_timeouts(state.clone());
        crate::notify::spawn(state.clone());
        crate::retention::spawn(state.clone());
        crate::runlog::spawn(state.clone());
        let run_sweep = state.clone();
        tokio::spawn(async move {
            let mut t = tokio::time::interval(std::time::Duration::from_secs(60));
            loop {
                t.tick().await;
                exec::sweep(&run_sweep, virca_proto::now_ms()).await;
            }
        });
        let sweep = state.clone();
        tokio::spawn(async move {
            let mut t = tokio::time::interval(std::time::Duration::from_secs(60));
            loop {
                t.tick().await;
                match sweep.auto_remove() {
                    Ok(0) => {}
                    Ok(n) => {
                        tracing::info!(target: "hosts", removed = n, "removed hosts silent past host.auto_remove.hours")
                    }
                    Err(e) => tracing::warn!(target: "hosts", error = %e, "auto remove failed"),
                }
            }
        });
        let svc = VservServer::new(grpc::Service::new(state.clone()))
            .accept_compressed(CompressionEncoding::Zstd)
            .send_compressed(CompressionEncoding::Zstd);
        let conf_shown = conf_path.display();
        let grpc_listener = tokio::net::TcpListener::bind(grpc_addr).await.map_err(|e| {
            anyhow::anyhow!("cannot listen on {grpc_addr} for VGENTs: {e} (server.host / server.port in {conf_shown})")
        })?;
        let grpc_incoming = listen::incoming(grpc_listener, grpc_tls, ka_tcp);
        let grpc = tonic::transport::Server::builder()
            .http2_keepalive_interval(ka_ping)
            .http2_keepalive_timeout(ka_ping.map(|_| ka_timeout))
            .add_service(svc)
            .serve_with_incoming_shutdown(grpc_incoming, shutdown());
        tracing::info!(target: "boot", %grpc_addr, "gRPC listening");
        if http_enabled {
            let listener = tokio::net::TcpListener::bind(http_addr).await.map_err(|e| {
                anyhow::anyhow!(
                    "cannot listen on {http_addr} for the Web UI: {e} (http.host / http.port in {conf_shown})"
                )
            })?;
            tracing::info!(target: "boot", %http_addr, "HTTP listening");
            let app = api::router(state.clone()).into_make_service_with_connect_info::<SocketAddr>();
            let http = axum::serve(listener, app).with_graceful_shutdown(shutdown());
            tokio::try_join!(async { grpc.await.map_err(anyhow::Error::from) }, async {
                http.await.map_err(anyhow::Error::from)
            })?;
        } else {
            grpc.await?;
        }
        tracing::info!(target: "boot", "stopped");
        Ok(())
    })
}

/// A directory from the config: `~/` is the user's home, a relative path is under VSERV_HOME, an
/// absolute path is used as is.
pub fn conf_dir(conf: &virca_conf::Conf, home: &std::path::Path, key: &str, default: &str) -> std::path::PathBuf {
    let v = conf.get_or(key, default);
    let v = v.trim();
    under_home(home, if v.is_empty() { default } else { v })
}

/// `p` resolved like a config path: `~/` is the user's home, relative is under `home`.
pub fn under_home(home: &std::path::Path, p: &str) -> std::path::PathBuf {
    match (p.strip_prefix("~/"), std::env::var_os("HOME")) {
        (Some(rest), Some(h)) => std::path::PathBuf::from(h).join(rest),
        _ => home.join(p),
    }
}

/// A path setting resolved against VSERV_HOME (for settings read outside `main`).
pub fn home_path(p: &str) -> std::path::PathBuf {
    under_home(&virca_proto::about::default_home("VSERV_HOME"), p)
}

fn build_state(
    conf: &virca_conf::Conf,
    home: &std::path::Path,
    conf_path: &std::path::Path,
) -> anyhow::Result<registry::State> {
    let data_dir = conf_dir(conf, home, "data.dir", "./data");
    std::fs::create_dir_all(&data_dir)?;
    let store = store::Store::open(&store::db_path(&data_dir)?)?;
    groups::backfill(&store)?;
    let settings = Settings {
        auto_register: conf.get_bool("vgent.auto.register", true)?,
        heartbeat_timeout_sec: conf.get_u64("vgent.heartbeat.timeout", 90)?,
        max_connections: conf.get_u64("vgent.max.connections", 10000)? as usize,
        conf_path: conf_path.to_path_buf(),
        run_offline_grace_ms: conf.get_u64("run.host.offline.grace.hours", 24)?.max(1) as i64 * 3_600_000,
        vgent_port: conf.get_or("server.port", "7800").trim().parse().unwrap_or(7800),
        log_dir: conf_dir(conf, home, "log.dir", "logs"),
    };
    let minutes = |k: &str, d: u64| -> anyhow::Result<i64> { Ok(conf.get_u64(k, d)? as i64 * 60_000) };
    let auth = registry::AuthSettings {
        session_idle_ms: minutes("auth.session.idle.minutes", 30)?,
        session_max_ms: conf.get_u64("auth.session.max.hours", 12)? as i64 * 3_600_000,
        lockout_attempts: conf.get_u64("auth.lockout.attempts", 5)?.max(1) as i64,
        lockout_ms: minutes("auth.lockout.minutes", 15)?,
        policy: auth::PasswordPolicy {
            min_length: conf.get_u64("auth.password.min.length", 8)?.max(1) as usize,
            reject_common: conf.get_bool("auth.password.common.reject", false)?,
        },
        secure_cookie: secure_cookie(conf)?,
        signed_out_path: signed_out_path(conf)?,
    };
    let keys_dir = conf_dir(conf, home, "keys.dir", "./keys");
    let keys = auth::Keys::load_or_create(&keys_dir)?;
    secrets::init(&keys_dir)?;
    std::fs::create_dir_all(ids::flow_runs_dir(&data_dir))?;
    Ok(registry::State::with_data_dir(store, settings, keys, auth, data_dir))
}

/// `http.secure_cookie`: mark the login cookie Secure (set it behind an HTTPS proxy).
fn secure_cookie(conf: &virca_conf::Conf) -> anyhow::Result<bool> {
    Ok(conf.get_bool("http.secure_cookie", false)?)
}

/// `auth.signed_out_path`: where the Web UI goes after sign-out; None shows its own sign-in form.
/// Only a path on this site, so the setting cannot become an open redirect. Browsers read `\` as `/`
/// and drop tabs and newlines, so `/\host` and `/<tab>/host` would leave the site like `//host`.
fn signed_out_path(conf: &virca_conf::Conf) -> anyhow::Result<Option<String>> {
    let v = conf.get_or("auth.signed_out_path", "");
    if v.is_empty() {
        return Ok(None);
    }
    anyhow::ensure!(
        v.starts_with('/')
            && !v.starts_with("//")
            && !v.contains(|c: char| c == '\\' || c.is_control() || c.is_whitespace())
            && v.chars().count() <= 200,
        "key `auth.signed_out_path`: {v:?} is not a path on this site (one leading `/`, no backslash, \
         whitespace or control character, at most 200 characters)"
    );
    Ok(Some(v.to_string()))
}

async fn shutdown() {
    let _ = tokio::signal::ctrl_c().await;
}

#[cfg(test)]
mod tests {
    use super::{secure_cookie, signed_out_path};

    #[test]
    fn version_line_names_this_build() {
        assert_eq!(super::VERSION_LINE, format!("vserv {} ({})", super::VERSION, virca_proto::about::platform()));
    }

    fn cookie(text: &str) -> bool {
        secure_cookie(&virca_conf::Conf::parse(text, "test").unwrap()).unwrap()
    }

    #[test]
    fn secure_cookie_follows_http_secure_cookie() {
        assert!(!cookie(""));
        assert!(cookie("http.secure_cookie=true\n"));
        assert!(!cookie("http.secure_cookie=false\n"));
        assert!(!cookie("tls.enabled=true\n"), "no other key decides");
        assert!(secure_cookie(&virca_conf::Conf::parse("http.secure_cookie=maybe\n", "test").unwrap()).is_err());
    }

    #[test]
    fn signed_out_path_accepts_only_a_path_on_this_site() {
        let read = |v: &str| {
            let mut conf = virca_conf::Conf::default();
            conf.set("auth.signed_out_path", v);
            signed_out_path(&conf)
        };
        assert_eq!(signed_out_path(&virca_conf::Conf::default()).unwrap(), None);
        assert_eq!(read("").unwrap(), None);
        let longest = format!("/{}", "a".repeat(199));
        for ok in ["/", "/start", "/portal/entry", "/start?from=console", &longest] {
            assert_eq!(read(ok).unwrap().as_deref(), Some(ok));
        }
        let too_long = format!("{longest}a");
        for bad in [
            "start",
            "//evil.example",
            "https://evil.example",
            "/\\evil",
            "/a\\b",
            "/a b",
            "/\t/evil.example",
            "/a\nb",
            "/a\u{7f}b",
            &too_long,
        ] {
            let e = read(bad).expect_err(bad).to_string();
            assert!(e.contains("auth.signed_out_path"), "names the key: {e}");
        }
    }
}
