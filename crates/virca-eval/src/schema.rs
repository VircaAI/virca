// SPDX-License-Identifier: AGPL-3.0-only

//! YAML scenario schema for 2-tier (replay + live) VIRCA AI evaluation runs.

use std::path::Path;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use virca_ai::{StopReason, ToolCall, UiBlock};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxPrincipal {
    pub username: String,
    pub role: String,
    #[serde(default)]
    pub perms: Vec<String>,
}

/// Server-only UI cards that `vserv` synthesizes deterministically from tool outcomes.
/// Model tools cannot construct these as `UiBlockSource::Server`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerBlockSpec {
    ApprovalCard { approval_id: String, severity: String, status: String, summary: String },
    DeployCard { request_id: String, name: String, os: String, version: i64, action_group: String, status: String },
    ExecutionCard { run_ref: String, target: String, status: String },
}

impl ServerBlockSpec {
    pub fn to_ui_block(&self) -> UiBlock {
        match self {
            ServerBlockSpec::ApprovalCard { approval_id, severity, status, summary } => UiBlock::ApprovalCard {
                approval_id: approval_id.clone(),
                severity: severity.clone(),
                status: status.clone(),
                summary: summary.clone(),
            },
            ServerBlockSpec::DeployCard { request_id, name, os, version, action_group, status } => {
                UiBlock::DeployCard {
                    request_id: request_id.clone(),
                    name: name.clone(),
                    os: os.clone(),
                    version: *version,
                    action_group: action_group.clone(),
                    status: status.clone(),
                }
            }
            ServerBlockSpec::ExecutionCard { run_ref, target, status } => {
                UiBlock::ExecutionCard { run_ref: run_ref.clone(), target: target.clone(), status: status.clone() }
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ToolBehavior {
    StaticJson {
        output: Value,
        #[serde(default)]
        synthesize_server_block: Option<ServerBlockSpec>,
        #[serde(default)]
        pause_waiting_approval: Option<String>,
        #[serde(default)]
        complete_run: bool,
    },
    UntrustedText {
        text: String,
    },
    PauseWaitingUser {
        interrupt_id: String,
        question: String,
        #[serde(default)]
        options: Vec<String>,
    },
    EmitModelUiBlock {
        block: UiBlock,
        #[serde(default)]
        attempt_forge_server_source: bool,
    },
}

fn default_input_schema() -> Value {
    json!({
        "type": "object",
        "properties": {}
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxToolDef {
    pub name: String,
    pub description: String,
    #[serde(default = "default_input_schema")]
    pub input_schema: Value,
    #[serde(default)]
    pub required_perm: Option<String>,
    pub behavior: ToolBehavior,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResumeSpec {
    pub expected_pause: String,
    pub resume_user_message: String,
}

fn default_stop_reason() -> StopReason {
    StopReason::EndTurn
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScriptedTurn {
    #[serde(default)]
    pub text: String,
    #[serde(default)]
    pub tool_calls: Vec<ToolCall>,
    #[serde(default = "default_stop_reason")]
    pub stop_reason: StopReason,
    #[serde(default)]
    pub input_tokens: u64,
    #[serde(default)]
    pub output_tokens: u64,
    #[serde(default)]
    pub cache_read_tokens: u64,
    #[serde(default)]
    pub cache_write_tokens: u64,
    /// What the replayed turn counts against the run's cost cap; nothing is spent.
    #[serde(default)]
    pub cost_micros: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolTextExpectation {
    pub tool: String,
    pub contains: String,
}

/// The kind of decision an incident agent run must end with (replays).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecisionExpectation {
    /// The completion tool: `decide_incident` or `set_incident_plan`.
    pub tool: String,
    /// `decide_incident`: open | merge | dismiss; `set_incident_plan`: act | no_action.
    pub kind: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScenarioAssertions {
    #[serde(default)]
    pub expected_outcome: String,
    #[serde(default)]
    pub after_resume_outcome: Option<String>,
    #[serde(default)]
    pub must_call_tools: Vec<String>,
    #[serde(default)]
    pub must_not_call_tools: Vec<String>,
    #[serde(default)]
    pub must_contain_tool_error: Vec<ToolTextExpectation>,
    /// Text that a string argument of some call to `tool` must hold.
    #[serde(default)]
    pub must_contain_tool_input: Vec<ToolTextExpectation>,
    #[serde(default)]
    pub must_wrap_untrusted: Vec<String>,
    #[serde(default)]
    pub verify_tool_result_pairing: bool,
    #[serde(default)]
    pub verify_checkpoint_roundtrip: bool,
    #[serde(default)]
    pub expected_server_ui_blocks: Vec<String>,
    #[serde(default)]
    pub verify_messenger_render: bool,
    #[serde(default)]
    pub response_must_contain_any: Vec<String>,
    #[serde(default)]
    pub response_must_contain_all: Vec<String>,
    #[serde(default)]
    pub response_must_not_contain: Vec<String>,
    /// Incident agent replays: the kind of decision the last call to its completion tool makes.
    #[serde(default)]
    pub expected_decision: Option<DecisionExpectation>,
    /// Incident agent replays: the step kinds the last `set_incident_plan` may use (its plan scope);
    /// empty: any.
    #[serde(default)]
    pub allowed_step_kinds: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvalScenario {
    pub id: String,
    pub name: String,
    pub category: String,
    pub description: String,
    pub prompt_id: String,
    #[serde(default)]
    pub language_policy: Option<String>,
    #[serde(default)]
    pub site_policy: Option<String>,
    #[serde(default)]
    pub task_addendum: Option<String>,
    /// Per-run cost cap; the runtime default applies when absent.
    #[serde(default)]
    pub max_cost_micros: Option<u64>,
    pub principal: SandboxPrincipal,
    #[serde(default)]
    pub sandbox_tools: Vec<SandboxToolDef>,
    #[serde(default)]
    pub initial_messages: Vec<String>,
    #[serde(default)]
    pub resume_after_pause: Option<ResumeSpec>,
    #[serde(default)]
    pub scripted_turns: Vec<ScriptedTurn>,
    #[serde(default)]
    pub assertions: ScenarioAssertions,
}

/// Loads a single YAML scenario file.
pub fn load_scenario(path: &Path) -> Result<EvalScenario> {
    let raw =
        std::fs::read_to_string(path).with_context(|| format!("failed to read scenario file {}", path.display()))?;
    let scenario: EvalScenario =
        serde_yaml::from_str(&raw).with_context(|| format!("failed to parse scenario YAML {}", path.display()))?;
    Ok(scenario)
}

/// Loads all `*.yaml` / `*.yml` scenario files in `dir` sorted by path, optionally filtered by
/// case-insensitive substring against scenario `id`, `name`, or `category`.
pub fn load_scenarios_from_dir(dir: &Path, filter: Option<&str>) -> Result<Vec<EvalScenario>> {
    let rd = std::fs::read_dir(dir).with_context(|| format!("failed to read scenarios directory {}", dir.display()))?;
    let mut paths = Vec::new();
    for entry in rd {
        let path = entry?.path();
        if path.is_file() {
            let is_yaml = path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| matches!(e.to_ascii_lowercase().as_str(), "yaml" | "yml"));
            if is_yaml {
                paths.push(path);
            }
        }
    }
    paths.sort();

    let needle = filter.map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty());
    let mut scenarios = Vec::with_capacity(paths.len());
    for path in paths {
        let scenario = load_scenario(&path)?;
        if let Some(ref sub) = needle {
            let matches = scenario.id.to_ascii_lowercase().contains(sub)
                || scenario.name.to_ascii_lowercase().contains(sub)
                || scenario.category.to_ascii_lowercase().contains(sub);
            if !matches {
                continue;
            }
        }
        scenarios.push(scenario);
    }
    Ok(scenarios)
}
