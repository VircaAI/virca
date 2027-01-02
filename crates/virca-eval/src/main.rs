// SPDX-License-Identifier: AGPL-3.0-only

//! `virca-eval` CLI entry point for running Tier 1 (replay) / Tier 2 (live) scenario evaluations
//! and diffing baseline JSON reports.

use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{anyhow, Result};
use clap::{Args, Parser, Subcommand, ValueEnum};
use virca_ai::Provider;
use virca_eval::{load_scenarios_from_dir, run_suite, BaselineDiff, EvalReport, EvalRunConfig, EvalTier};

#[derive(Debug, Parser)]
#[command(name = "virca-eval", about = "2-tier (replay + live) scenario evaluation harness for VIRCA AI")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

// Parsed once per process: the size difference between the variants does not matter.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Subcommand)]
enum Commands {
    /// Execute YAML evaluation scenarios and grade all assertions.
    Run(RunArgs),
    /// Compare a baseline EvalReport JSON against a candidate EvalReport JSON.
    Diff(DiffArgs),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum TierArg {
    Replay,
    Live,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum OutputFormat {
    Table,
    Json,
}

#[derive(Debug, Args)]
struct RunArgs {
    #[arg(long, default_value = "evals/scenarios")]
    scenarios: PathBuf,
    #[arg(long, default_value = "library/prompts")]
    prompts: PathBuf,
    #[arg(long, value_enum, default_value_t = TierArg::Replay)]
    tier: TierArg,
    #[arg(long, env = "VIRCA_EVAL_PROVIDER", default_value = "anthropic")]
    provider: String,
    #[arg(long, env = "VIRCA_EVAL_MODEL")]
    model: Option<String>,
    #[arg(long, env = "VIRCA_EVAL_BASE_URL")]
    base_url: Option<String>,
    #[arg(long)]
    api_key_env: Option<String>,
    /// Optional `.env` path (supports 1Password Developer Environment mounted FIFOs; read in-process once, never logged).
    #[arg(long)]
    env_file: Option<PathBuf>,
    #[arg(long)]
    filter: Option<String>,
    /// Replay mode: incident replay bundles (a `.json.zst` file or a directory of them) instead of
    /// the YAML scenarios; each agent run in a bundle becomes one scenario.
    #[arg(long)]
    bundle: Option<PathBuf>,
    /// Replay mode: a candidate task overlay to add to the prompt (the harness under test).
    #[arg(long)]
    task_addendum_file: Option<PathBuf>,
    #[arg(long)]
    save_baseline: Option<PathBuf>,
    #[arg(long)]
    baseline: Option<PathBuf>,
    #[arg(long, value_enum, default_value_t = OutputFormat::Table)]
    format: OutputFormat,
}

#[derive(Debug, Args)]
struct DiffArgs {
    baseline_json: PathBuf,
    candidate_json: PathBuf,
    #[arg(long, value_enum, default_value_t = OutputFormat::Table)]
    format: OutputFormat,
}

fn default_eval_model(provider: Provider) -> &'static str {
    match provider {
        Provider::Anthropic => "claude-sonnet-5-5",
        other => other.default_model(),
    }
}

fn default_api_key_env(provider: Provider) -> &'static str {
    match provider {
        Provider::Anthropic => "ANTHROPIC_API_KEY",
        Provider::OpenAi => "OPENAI_API_KEY",
        Provider::Gemini => "GEMINI_API_KEY",
    }
}

fn parse_dotenv_var(contents: &str, key: &str) -> Option<String> {
    for raw_line in contents.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").map(str::trim).unwrap_or(line);
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        if k.trim() != key {
            continue;
        }
        let val = v.trim();
        let unquoted = if (val.starts_with('"') && val.ends_with('"') && val.len() >= 2)
            || (val.starts_with('\'') && val.ends_with('\'') && val.len() >= 2)
        {
            &val[1..val.len() - 1]
        } else {
            val
        };
        if !unquoted.is_empty() {
            return Some(unquoted.to_string());
        }
    }
    None
}

fn load_live_api_key(env_name: &str, explicit_env_file: Option<&PathBuf>) -> Result<String> {
    if let Ok(val) = std::env::var(env_name) {
        if !val.trim().is_empty() {
            return Ok(val);
        }
    }
    let candidate = explicit_env_file.cloned().or_else(|| {
        let p = PathBuf::from(".env");
        p.exists().then_some(p)
    });
    if let Some(path) = candidate {
        let raw =
            std::fs::read_to_string(&path).map_err(|e| anyhow!("failed to read env file {}: {e}", path.display()))?;
        if let Some(val) = parse_dotenv_var(&raw, env_name) {
            return Ok(val);
        }
        return Err(anyhow!("live tier requires `{env_name}` (not found in process env or {})", path.display()));
    }
    Err(anyhow!("live tier requires `{env_name}` in environment or a mounted `.env` file (--env-file)"))
}

async fn handle_run(args: RunArgs) -> Result<bool> {
    let provider = Provider::parse(&args.provider)
        .ok_or_else(|| anyhow!("unsupported provider `{}` (expected anthropic, openai, or gemini)", args.provider))?;
    let model = args.model.unwrap_or_else(|| default_eval_model(provider).to_string());
    let base_url = args.base_url.unwrap_or_else(|| provider.default_base_url().to_string());
    let tier = match args.tier {
        TierArg::Replay => EvalTier::Replay,
        TierArg::Live => EvalTier::Live,
    };

    let api_key = match tier {
        EvalTier::Replay => String::new(),
        EvalTier::Live => {
            let env_name = args.api_key_env.as_deref().unwrap_or_else(|| default_api_key_env(provider));
            load_live_api_key(env_name, args.env_file.as_ref())?
        }
    };

    let scenarios = match &args.bundle {
        Some(path) => {
            let addendum = match &args.task_addendum_file {
                Some(f) => Some(std::fs::read_to_string(f).map_err(|e| anyhow!("read {}: {e}", f.display()))?),
                None => None,
            };
            let mut all = Vec::new();
            for b in virca_eval::replay::load_bundles(path)? {
                all.extend(virca_eval::replay::scenarios_from_bundle(&b, addendum.as_deref())?);
            }
            all.retain(|s| args.filter.as_deref().is_none_or(|f| s.id.contains(f)));
            if all.is_empty() {
                return Err(anyhow!("no replayable agent runs in {}", path.display()));
            }
            all
        }
        None => {
            let scenarios = load_scenarios_from_dir(&args.scenarios, args.filter.as_deref())?;
            if scenarios.is_empty() {
                return Err(anyhow!("no matching scenarios found in {}", args.scenarios.display()));
            }
            scenarios
        }
    };

    let cfg = EvalRunConfig { tier, provider, model, base_url, api_key, timeout_secs: 90 };
    let report = run_suite(&scenarios, &args.prompts, &cfg).await?;

    if let Some(ref out_path) = args.save_baseline {
        report.save_json(out_path)?;
    }

    let diff = if let Some(ref baseline_path) = args.baseline {
        let baseline = EvalReport::load_json(baseline_path)?;
        Some(BaselineDiff::compare(&baseline, &report))
    } else {
        None
    };

    match args.format {
        OutputFormat::Table => {
            print!("{}", report.render_markdown_table());
            if let Some(ref d) = diff {
                println!();
                print!("{}", d.render_diff_text());
            }
        }
        OutputFormat::Json => {
            if let Some(ref d) = diff {
                let payload = serde_json::json!({
                    "report": report,
                    "diff": d,
                });
                println!("{}", serde_json::to_string_pretty(&payload)?);
            } else {
                println!("{}", serde_json::to_string_pretty(&report)?);
            }
        }
    }

    let has_regression = diff.as_ref().is_some_and(BaselineDiff::has_regressions);
    Ok(report.failed == 0 && !has_regression)
}

fn handle_diff(args: DiffArgs) -> Result<bool> {
    let baseline = EvalReport::load_json(&args.baseline_json)?;
    let candidate = EvalReport::load_json(&args.candidate_json)?;
    let diff = BaselineDiff::compare(&baseline, &candidate);

    match args.format {
        OutputFormat::Table => print!("{}", diff.render_diff_text()),
        OutputFormat::Json => println!("{}", serde_json::to_string_pretty(&diff)?),
    }

    Ok(!diff.has_regressions())
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        Commands::Run(args) => handle_run(args).await,
        Commands::Diff(args) => handle_diff(args),
    };

    match result {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(err) => {
            eprintln!("virca-eval error: {err:#}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::parse_dotenv_var;

    #[test]
    fn parses_dotenv_formats_and_ignores_comments() {
        let raw = "# comment\nFOO=bar\nexport ANTHROPIC_API_KEY=\"val-123\"\nOTHER='quoted'\n";
        assert_eq!(parse_dotenv_var(raw, "ANTHROPIC_API_KEY").as_deref(), Some("val-123"));
        assert_eq!(parse_dotenv_var(raw, "OTHER").as_deref(), Some("quoted"));
        assert_eq!(parse_dotenv_var(raw, "MISSING"), None);
    }
}
