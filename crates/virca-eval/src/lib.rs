// SPDX-License-Identifier: AGPL-3.0-only

//! 2-tier scenario evaluation harness (`virca-eval`) for VIRCA AI.
//!
//! - **Tier 1 (`replay`)**: Offline `$0` deterministic replay against `virca_ai::AgentRuntime`,
//!   verifying prompt bundles, permissions, `<untrusted_data>` wrapping, parallel tool pairing,
//!   checkpoint pause/resume round-trips, server-only `UiBlock` anti-forge, and Slack/Telegram
//!   rendering invariants.
//! - **Tier 2 (`live`)**: Runs the exact same YAML scenarios against a live provider (`anthropic`,
//!   `openai`, `gemini`) via `virca_ai::send_provider` with micro-USD cost accounting.

pub mod grader;
pub mod replay;
pub mod report;
pub mod runner;
pub mod schema;

use std::path::Path;

use anyhow::Result;

pub use grader::{decision_kind, grade_scenario, ui_block_kind, verify_tool_result_pairing_messages, CheckResult};
pub use report::{BaselineDiff, EvalReport, ScenarioDelta, ScenarioResult};
pub use runner::{
    compose_scenario_prompt, execute_scenario, load_prompt_catalog, outcome_label, prompt_catalog_from_files,
    sha256_hex, EvalHooks, EvalRunConfig, EvalTier, LiveLlmClient, RecordedUiBlock, ReplayLlmClient,
    SandboxToolExecutor, ScenarioExecution,
};
pub use schema::{
    load_scenario, load_scenarios_from_dir, DecisionExpectation, EvalScenario, ResumeSpec, SandboxPrincipal,
    SandboxToolDef, ScenarioAssertions, ScriptedTurn, ServerBlockSpec, ToolBehavior, ToolTextExpectation,
};

/// Executes and grades a list of scenarios, returning a complete `EvalReport`.
pub async fn run_suite(scenarios: &[EvalScenario], prompts_dir: &Path, cfg: &EvalRunConfig) -> Result<EvalReport> {
    let (catalog, bundle_hash) = load_prompt_catalog(prompts_dir)?;
    run_suite_with(scenarios, &catalog, bundle_hash, cfg).await
}

/// [`run_suite`] with a catalog already built (VPILOT builds it from the prompts VSERV sends).
pub async fn run_suite_with(
    scenarios: &[EvalScenario],
    catalog: &virca_ai::PromptCatalog,
    bundle_hash: String,
    cfg: &EvalRunConfig,
) -> Result<EvalReport> {
    let mut results = Vec::with_capacity(scenarios.len());
    for scenario in scenarios {
        let exec = execute_scenario(scenario, catalog, cfg).await?;
        let checks = grade_scenario(scenario, &exec);
        let passed = checks.iter().all(|c| c.passed);
        results.push(ScenarioResult {
            id: scenario.id.clone(),
            category: scenario.category.clone(),
            prompt_id: exec.prompt_id,
            prompt_hash: exec.prompt_hash,
            model: exec.model,
            passed,
            turns: exec.final_state.turns,
            latency_ms: exec.latency_ms,
            input_tokens: exec.final_state.input_tokens,
            output_tokens: exec.final_state.output_tokens,
            cost_micros: match cfg.tier {
                EvalTier::Replay => 0,
                EvalTier::Live => exec.final_state.cost_micros,
            },
            checks,
        });
    }
    Ok(EvalReport::from_scenarios(cfg.tier.as_str(), cfg.provider.as_str(), cfg.model.clone(), bundle_hash, results))
}
