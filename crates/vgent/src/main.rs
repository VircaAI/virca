// SPDX-License-Identifier: AGPL-3.0-only

mod book_inspect;
mod conn;
mod cpu;
mod identity;
mod inspect;
mod lib_sync;
mod outbox;
mod run;
mod tls;

use std::path::PathBuf;

use clap::{Parser, Subcommand};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
/// `vgent <version> (<os>/<arch>)`, set by build.rs.
const VERSION_LINE: &str = env!("VGENT_VERSION_LINE");

#[derive(Parser)]
#[command(name = "vgent", version, about = "VGENT - runs approved functions on this host")]
struct Cli {
    /// vserv address (ip:port). Saved to vgent.conf on first run.
    #[arg(short = 's', long = "server")]
    server: Option<String>,
    /// Config file. Default: $VGENT_HOME/vgent.conf
    #[arg(short = 'c', long = "config")]
    config: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Connect to vserv and run (default).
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
    let home = virca_proto::about::default_home("VGENT_HOME");
    let conf_path = cli.config.unwrap_or_else(|| home.join("vgent.conf"));
    let base = conf_path
        .parent()
        .map(|p| if p.as_os_str().is_empty() { std::path::Path::new(".") } else { p })
        .unwrap_or(&home)
        .to_path_buf();
    let _lock = identity::lock_home(&base)?;
    let conf = identity::load_or_init(&conf_path, cli.server.as_deref())?;
    virca_proto::about::print_banner(
        "VGENT",
        "VGENT (vgent)",
        VERSION,
        &[
            format!("Server       {}", conf.get_or("server.address", "")),
            format!("Host         {}", conf.get_or("hostname", "")),
            format!("Home         {}", base.display()),
        ],
    );
    let _log = virca_log::init(&conf, &base, "vgent")?;
    run::set_run_log_retention(virca_log::keep_days(&conf)?, conf.get_u64("log.runs.max", 200)? as usize);
    // Also pruned before each run; doing it here keeps a host that runs nothing tidy.
    run::prune_run_logs(&base.join("logs").join("runs"));
    tracing::info!(target: "boot", version = VERSION, conf = %conf_path.display(), "vgent starting");

    let max_runs = conf.get_u64("run.max.concurrent", run::DEFAULT_MAX_CONCURRENT as u64)? as usize;
    if !(1..=run::MAX_CONCURRENT_CEILING).contains(&max_runs) {
        anyhow::bail!("run.max.concurrent must be 1 to {}, got {max_runs}", run::MAX_CONCURRENT_CEILING);
    }
    run::set_max_concurrent(max_runs);
    // Book runs hold one thread each on their own pool (run.max.concurrent threads), so inspections
    // and file work on the main pool keep answering while every run slot is taken.
    run::init_pool(max_runs)?;
    let rt =
        tokio::runtime::Builder::new_multi_thread().worker_threads(2).max_blocking_threads(32).enable_all().build()?;
    let fingerprint = identity::fingerprint(&conf, &base);
    rt.block_on(conn::run(conf, conf_path, fingerprint))
}

#[cfg(test)]
mod tests {
    #[test]
    fn version_line_names_this_build() {
        assert_eq!(super::VERSION_LINE, format!("vgent {} ({})", super::VERSION, virca_proto::about::platform()));
    }
}
