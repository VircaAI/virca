// SPDX-License-Identifier: AGPL-3.0-only

use std::path::PathBuf;

use clap::{Parser, Subcommand};
use vpilot::home;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
/// `vpilot <version> (<os>/<arch>)`, set by build.rs.
const VERSION_LINE: &str = env!("VPILOT_VERSION_LINE");

#[derive(Parser)]
#[command(name = "vpilot", version, about = "VPILOT - VIRCA's AI runner")]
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
            format!("Pilot API    {listen}"),
            format!("VSERV MCP    {}", conf.get_or("vserv.mcp.url", "")),
            format!("Home         {}", home.display()),
        ],
    );
    let _log = virca_log::init(&conf, &home, "vpilot")?;
    tracing::info!(target: "boot", version = VERSION, conf = %conf_path.display(), "vpilot starting");
    let _key = home::data_key(&home::dir(&conf, &home, "keys.dir", "./keys"))?;
    let _store = vpilot::store::Store::open(&home::dir(&conf, &home, "data.dir", "./data"))?;
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    rt.block_on(async move {
        tracing::info!(target: "boot", %listen, "vpilot ready");
        wait_for_stop().await;
        tracing::info!(target: "boot", "vpilot stopping");
    });
    Ok(())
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
