// SPDX-License-Identifier: AGPL-3.0-only

use std::path::PathBuf;

use clap::{Parser, Subcommand};
use vpilot::home;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
/// `vpilot <version> (<os>/<arch>)`, set by build.rs.
const VERSION_LINE: &str = env!("VPILOT_VERSION_LINE");

#[derive(Parser)]
#[command(name = "vpilot", version, about = "VPILOT - runs VIRCA's AI work")]
struct Cli {
    /// Config file. Default: $VPILOT_HOME/conf/vpilot.conf
    #[arg(short = 'c', long = "config")]
    config: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Serve the pilot API (default).
    Run,
    /// Print the version.
    Version,
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    if matches!(cli.cmd, Some(Cmd::Version)) {
        println!("{}", virca_proto::about::notice(VERSION_LINE));
        println!("console-web: {}", if vpilot::console::WEB_EMBEDDED { "embedded" } else { "missing" });
        return Ok(());
    }
    let home = virca_proto::about::default_home("VPILOT_HOME");
    let conf_path = cli.config.unwrap_or_else(|| home.join("conf").join("vpilot.conf"));
    let conf = home::load_or_init(&conf_path)?;
    let listen = conf.get_or("listen", "127.0.0.1:7802").to_string();
    virca_proto::about::print_banner(
        "VPILOT",
        "VPILOT (vpilot)",
        VERSION,
        &[
            format!("Pilot API    {listen} (gRPC + console /pilot/ through VSERV)"),
            format!("VSERV MCP    {}", conf.get_or("vserv.mcp.url", "")),
            format!("Home         {}", home.display()),
        ],
    );
    let _log = virca_log::init(&conf, &home, "vpilot")?;
    tracing::info!(target: "boot", version = VERSION, conf = %conf_path.display(), "vpilot starting");
    let keys = home::dir(&conf, &home, "keys.dir", "./keys");
    vpilot::secrets::init(&keys)?;
    let cert = match (conf.get_or("tls.cert", "").trim(), conf.get_or("tls.key", "").trim()) {
        ("", "") => vpilot::tls::load_or_create(&keys)?,
        (c, k) if !c.is_empty() && !k.is_empty() => {
            vpilot::tls::load_files(&home::dir(&conf, &home, "tls.cert", ""), &home::dir(&conf, &home, "tls.key", ""))?
        }
        _ => anyhow::bail!("set both tls.cert and tls.key in {} (or neither)", conf_path.display()),
    };
    let data_dir = home::dir(&conf, &home, "data.dir", "./pilot-data");
    let store = vpilot::store::Store::open(&data_dir)?;
    let secret = conf.get_or("pilot.secret", "").trim().to_string();
    anyhow::ensure!(secret.len() >= 16, "pilot.secret in {} must be at least 16 characters", conf_path.display());
    let max = conf.get_u64("run.max.concurrent", 8)?.clamp(1, 512) as u32;
    let state = std::sync::Arc::new(vpilot::state::State::new(store, data_dir));
    let app = std::sync::Arc::new(vpilot::app::App::new(state.clone(), max));
    // Requests on the wire to a model provider; the default is set with the run slots (`App::new`).
    let max_llm = conf.get_u64("llm.max.concurrent", 0)?.min(512) as u32;
    if max_llm > 0 {
        state.llm_slots.set_capacity(max_llm);
    }
    app.set_log_files(virca_log::files());
    app.set_meta(vpilot::app::NodeMeta {
        listen: listen.clone(),
        mcp_url: conf.get_or("vserv.mcp.url", "http://127.0.0.1:7801/mcp").trim().to_string(),
        cert_pem: cert.cert_pem.clone(),
        cert_fingerprint: cert.fingerprint.clone(),
    });
    let mcp_url = conf.get_or("vserv.mcp.url", "http://127.0.0.1:7801/mcp").trim().to_string();
    let mcp_ca = conf.get_or("vserv.tls.ca", "").trim().to_string();
    let mcp_ca = (!mcp_ca.is_empty()).then(|| home::dir(&conf, &home, "vserv.tls.ca", ""));
    app.set_mcp(std::sync::Arc::new(vpilot::mcp_http::HttpMcp::with_ca(&mcp_url, mcp_ca.as_deref())?));
    // The daily budget is kept by VSERV, for all its VPILOTs together.
    let ledger = vpilot::ledger_http::HttpLedger::new(&mcp_url, &secret, mcp_ca.as_deref())?;
    state.set_ledger(std::sync::Arc::new(ledger));
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    rt.block_on(async move {
        // Joins VSERV's budget ledger (no paid call until then), joins again when it asks, and
        // delivers what it has not taken yet. VSERV may start after VPILOT.
        let budget = state.clone();
        tokio::spawn(async move { vpilot::ai::budget::keep_ledger(&budget).await });
        vpilot::threads::abandon_open_runs(&state)?;
        let housekeeping = state.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(60));
            loop {
                tick.tick().await;
                vpilot::ai::expire_stale_reservations(&housekeeping, virca_proto::now_ms());
                vpilot::runs::purge_checkpoints(&housekeeping, virca_proto::now_ms());
                vpilot::ai::trace_store::purge_expired_traces(&housekeeping);
            }
        });
        let listener = tokio::net::TcpListener::bind(&listen).await?;
        tracing::info!(target: "boot", %listen, fingerprint = %cert.fingerprint, "pilot API ready (VSERV pins this certificate)");
        let console = vpilot::console::router(app.clone(), &secret);
        vpilot::server::serve(
            listener,
            &cert,
            &secret,
            std::sync::Arc::new(vpilot::app::Pilot(app)),
            console,
            wait_for_stop(),
        )
        .await?;
        tracing::info!(target: "boot", "vpilot stopped");
        anyhow::Ok(())
    })
}

async fn wait_for_stop() {
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).expect("SIGTERM");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    let _ = tokio::signal::ctrl_c().await;
}
