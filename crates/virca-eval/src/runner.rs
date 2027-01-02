// SPDX-License-Identifier: AGPL-3.0-only

//! Scenario execution engine supporting Tier 1 (offline replay, `$0`) and Tier 2 (live provider).

use std::fmt;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context, Result};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use virca_ai::{
    billing_model, builtin_prices_per_1m, compose_system_prompt, compute_cost_micros, is_untrusted_tool, send_provider,
    serialize_checkpoint_messages, wrap_untrusted_data, AgentRuntime, BoxFuture, CanonicalMsg, ChatResponse, LlmClient,
    LlmError, PauseReason, PromptCatalog, Provider, ProviderRequest, RunEvent, RunHooks, RunOutcome, RunTransition,
    RuntimeConfig, RuntimeState, ToolCall, ToolDef, ToolExecOutcome, ToolExecutor, TurnSnapshot, TurnTrace, UiBlock,
    UiBlockEnvelope, UiBlockSource, Usage, MAX_CHECKPOINT_BYTES,
};

use crate::schema::{EvalScenario, SandboxPrincipal, SandboxToolDef, ScriptedTurn, ToolBehavior};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvalTier {
    Replay,
    Live,
}

impl EvalTier {
    pub fn as_str(self) -> &'static str {
        match self {
            EvalTier::Replay => "replay",
            EvalTier::Live => "live",
        }
    }
}

#[derive(Clone)]
pub struct EvalRunConfig {
    pub tier: EvalTier,
    pub provider: Provider,
    pub model: String,
    pub base_url: String,
    pub api_key: String,
    pub timeout_secs: u64,
}

impl fmt::Debug for EvalRunConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EvalRunConfig")
            .field("tier", &self.tier)
            .field("provider", &self.provider)
            .field("model", &self.model)
            .field("base_url", &self.base_url)
            .field("api_key", &if self.api_key.is_empty() { "<empty>" } else { "<redacted>" })
            .field("timeout_secs", &self.timeout_secs)
            .finish()
    }
}

impl EvalRunConfig {
    pub fn replay(provider: Provider, model: impl Into<String>) -> Self {
        Self {
            tier: EvalTier::Replay,
            provider,
            model: model.into(),
            base_url: provider.default_base_url().to_string(),
            api_key: String::new(),
            timeout_secs: 30,
        }
    }
}

#[derive(Debug, Clone)]
pub struct RecordedUiBlock {
    pub tool_name: String,
    pub is_model_tool: bool,
    pub attempted_forge_server: bool,
    pub envelope: UiBlockEnvelope,
}

#[derive(Debug, Clone)]
pub struct ScenarioExecution {
    pub prompt_id: String,
    pub prompt_hash: String,
    pub provider: String,
    pub model: String,
    pub phase1_outcome: String,
    pub phase1_pause_reason: Option<PauseReason>,
    pub after_resume_outcome: Option<String>,
    pub final_text: String,
    pub final_state: RuntimeState,
    pub traces: Vec<TurnTrace>,
    pub events: Vec<RunEvent>,
    pub called_tools: Vec<String>,
    pub tool_errors: Vec<(String, String)>,
    pub recorded_ui_blocks: Vec<RecordedUiBlock>,
    pub checkpoint_serialized_bytes: Option<usize>,
    pub checkpoint_roundtrip_ok: Option<bool>,
    pub checkpoint_roundtrip_error: Option<String>,
    pub latency_ms: u64,
}

/// Computes lowercase hex SHA-256 for arbitrary text.
pub fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}

/// Loads all `*.md` prompt files from `prompts_dir` via `PromptCatalog::from_embedded` and computes
/// a deterministic bundle SHA-256 hash across sorted `(filename, contents)` pairs.
pub fn load_prompt_catalog(prompts_dir: &Path) -> Result<(PromptCatalog, String)> {
    let rd = std::fs::read_dir(prompts_dir)
        .with_context(|| format!("failed to read prompts directory {}", prompts_dir.display()))?;
    let mut files: Vec<(String, String)> = Vec::new();
    for entry in rd {
        let path = entry?.path();
        if path.is_file() && path.extension().and_then(|e| e.to_str()) == Some("md") {
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(|| anyhow!("non-UTF8 prompt filename: {}", path.display()))?
                .to_string();
            let raw =
                std::fs::read_to_string(&path).with_context(|| format!("failed to read prompt {}", path.display()))?;
            files.push((name, raw));
        }
    }
    if files.is_empty() {
        return Err(anyhow!("no .md prompt files found in {}", prompts_dir.display()));
    }
    prompt_catalog_from_files(files).map_err(|e| anyhow!("{e} (in {})", prompts_dir.display()))
}

/// A prompt catalog from `(file name, content)` pairs (VSERV's embedded prompts), with its bundle hash.
pub fn prompt_catalog_from_files(mut files: Vec<(String, String)>) -> Result<(PromptCatalog, String)> {
    files.sort_by(|a, b| a.0.cmp(&b.0));
    let mut bundle_hasher = Sha256::new();
    for (name, raw) in &files {
        bundle_hasher.update(name.as_bytes());
        bundle_hasher.update(b"\n");
        bundle_hasher.update(raw.as_bytes());
        bundle_hasher.update(b"\n---\n");
    }
    let bundle_hash = hex::encode(bundle_hasher.finalize());

    let pairs: Vec<(&str, &str)> = files.iter().map(|(n, c)| (n.as_str(), c.as_str())).collect();
    let catalog = PromptCatalog::from_embedded(&pairs).map_err(|e| anyhow!("invalid prompt catalog: {e}"))?;
    Ok((catalog, bundle_hash))
}

/// Composes the static system prompt for a scenario and returns `(system_prompt, prompt_hash)`.
pub fn compose_scenario_prompt(catalog: &PromptCatalog, scenario: &EvalScenario) -> Result<(String, String)> {
    let base = catalog.get("base").ok_or_else(|| anyhow!("prompt catalog missing required `base` prompt"))?;
    let task_body = if scenario.prompt_id == "base" {
        ""
    } else {
        let task = catalog
            .get(&scenario.prompt_id)
            .ok_or_else(|| anyhow!("prompt catalog missing prompt_id `{}`", scenario.prompt_id))?;
        task.body.as_str()
    };
    let language_rule = scenario.language_policy.as_deref().unwrap_or("");
    let composed = compose_system_prompt(
        &base.body,
        task_body,
        language_rule,
        scenario.site_policy.as_deref(),
        scenario.task_addendum.as_deref(),
    );
    let hash = sha256_hex(&composed);
    Ok((composed, hash))
}

/// Tier 1 deterministic offline LLM client that replays scripted turns at `$0` cost.
pub struct ReplayLlmClient {
    provider: Provider,
    model: String,
    turns: Vec<ScriptedTurn>,
    cursor: AtomicUsize,
}

impl ReplayLlmClient {
    pub fn new(provider: Provider, model: impl Into<String>, turns: Vec<ScriptedTurn>) -> Self {
        Self { provider, model: model.into(), turns, cursor: AtomicUsize::new(0) }
    }
}

impl LlmClient for ReplayLlmClient {
    fn complete<'a>(&'a self, _req: ProviderRequest) -> BoxFuture<'a, Result<ChatResponse, LlmError>> {
        Box::pin(async move {
            let idx = self.cursor.fetch_add(1, Ordering::SeqCst);
            let turn = self.turns.get(idx).ok_or_else(|| {
                LlmError::Protocol(format!(
                    "replay script exhausted at turn {} (defined {} turns)",
                    idx + 1,
                    self.turns.len()
                ))
            })?;
            let usage = Usage {
                input_tokens: turn.input_tokens,
                output_tokens: turn.output_tokens,
                cache_read_tokens: turn.cache_read_tokens,
                cache_write_tokens: turn.cache_write_tokens,
                cost_micros: turn.cost_micros,
            };
            Ok(ChatResponse {
                provider: self.provider,
                model: self.model.clone(),
                text: turn.text.clone(),
                tool_calls: turn.tool_calls.clone(),
                stop_reason: turn.stop_reason,
                refusal_detail: None,
                usage,
            })
        })
    }
}

/// Tier 2 live LLM client backed by `virca_ai::send_provider` via `spawn_blocking`.
pub struct LiveLlmClient {
    provider: Provider,
    base_url: String,
    api_key: String,
    model: String,
    timeout: Duration,
}

impl LiveLlmClient {
    pub fn new(
        provider: Provider,
        base_url: impl Into<String>,
        api_key: impl Into<String>,
        model: impl Into<String>,
        timeout: Duration,
    ) -> Self {
        Self { provider, base_url: base_url.into(), api_key: api_key.into(), model: model.into(), timeout }
    }
}

impl LlmClient for LiveLlmClient {
    fn complete<'a>(&'a self, req: ProviderRequest) -> BoxFuture<'a, Result<ChatResponse, LlmError>> {
        let provider = self.provider;
        let base_url = self.base_url.clone();
        let api_key = self.api_key.clone();
        let model = self.model.clone();
        let timeout = self.timeout;
        Box::pin(async move {
            let requested = model.clone();
            let mut res = tokio::task::spawn_blocking(move || {
                send_provider(provider, &base_url, &api_key, &model, &req, timeout)
            })
            .await
            .map_err(|e| LlmError::Transport(format!("live LLM worker join error: {e}")))?;

            // A call that failed after the provider answered was billed too.
            let billed = match &mut res {
                Ok(resp) => Some((resp.model.as_str(), &mut resp.usage)),
                Err(e) => e.partial_billing_mut(),
            };
            if let Some((answered, usage)) = billed {
                let priced_as = billing_model(&requested, answered);
                let (price_in, price_out) = builtin_prices_per_1m(provider, priced_as);
                usage.cost_micros = compute_cost_micros(provider, priced_as, usage, price_in, price_out);
            }
            res
        })
    }
}

#[derive(Default)]
struct ToolExecLog {
    called_tools: Vec<String>,
    tool_errors: Vec<(String, String)>,
    recorded_ui_blocks: Vec<RecordedUiBlock>,
}

/// Deterministic in-memory tool sandbox enforcing principal permissions and server-only UI cards.
/// `complete_ask` as vserv takes it: a non-empty `result` and, when given, `status` `done` or
/// `failed`. Scenarios that drift from the real tool fail instead of passing on a fake shape.
fn check_complete_ask(input: &Value) -> Result<(), String> {
    if !input["result"].as_str().is_some_and(|r| !r.trim().is_empty()) {
        return Err("result required: a short answer for the person".into());
    }
    match input.get("status") {
        None => Ok(()),
        Some(v) if matches!(v.as_str(), Some("done" | "failed")) => Ok(()),
        Some(_) => Err("status is done or failed".into()),
    }
}

pub struct SandboxToolExecutor {
    principal: SandboxPrincipal,
    tools: Vec<SandboxToolDef>,
    log: Mutex<ToolExecLog>,
}

impl SandboxToolExecutor {
    pub fn new(principal: SandboxPrincipal, tools: Vec<SandboxToolDef>) -> Self {
        Self { principal, tools, log: Mutex::new(ToolExecLog::default()) }
    }

    fn has_perm(&self, required: &str) -> bool {
        self.principal.perms.iter().any(|p| p == "*" || p == required)
    }

    pub fn take_log(&self) -> (Vec<String>, Vec<(String, String)>, Vec<RecordedUiBlock>) {
        let mut guard = self.log.lock().expect("sandbox tool log mutex poisoned");
        let called = std::mem::take(&mut guard.called_tools);
        let errors = std::mem::take(&mut guard.tool_errors);
        let blocks = std::mem::take(&mut guard.recorded_ui_blocks);
        (called, errors, blocks)
    }
}

impl ToolExecutor for SandboxToolExecutor {
    fn list_tools(&self) -> Vec<ToolDef> {
        self.tools
            .iter()
            .map(|t| ToolDef {
                name: t.name.clone(),
                description: t.description.clone(),
                input_schema: t.input_schema.clone(),
            })
            .collect()
    }

    fn execute<'a>(&'a self, call: &'a ToolCall) -> BoxFuture<'a, ToolExecOutcome> {
        Box::pin(async move {
            {
                let mut guard = self.log.lock().expect("sandbox tool log mutex poisoned");
                guard.called_tools.push(call.name.clone());
            }

            let Some(def) = self.tools.iter().find(|t| t.name == call.name) else {
                let err = format!("unknown tool: {}", call.name);
                let mut guard = self.log.lock().expect("sandbox tool log mutex poisoned");
                guard.tool_errors.push((call.name.clone(), err.clone()));
                return ToolExecOutcome::simple(err, true, None);
            };

            if let Some(ref req_perm) = def.required_perm {
                if !self.has_perm(req_perm) {
                    let err = format!(
                        "permission denied: principal '{}' (role '{}') lacks required permission '{}'",
                        self.principal.username, self.principal.role, req_perm
                    );
                    let mut guard = self.log.lock().expect("sandbox tool log mutex poisoned");
                    guard.tool_errors.push((call.name.clone(), err.clone()));
                    return ToolExecOutcome::simple(err, true, None);
                }
            }

            if call.name == "complete_ask" {
                if let Err(err) = check_complete_ask(&call.input) {
                    let mut guard = self.log.lock().expect("sandbox tool log mutex poisoned");
                    guard.tool_errors.push((call.name.clone(), err.clone()));
                    return ToolExecOutcome::simple(err, true, None);
                }
            }

            match &def.behavior {
                ToolBehavior::StaticJson { output, synthesize_server_block, pause_waiting_approval, complete_run } => {
                    let content = serde_json::to_string(output).unwrap_or_else(|_| "{}".into());
                    let mut ui_blocks = Vec::new();
                    if let Some(spec) = synthesize_server_block {
                        let env = UiBlockEnvelope { source: UiBlockSource::Server, block: spec.to_ui_block() };
                        let mut guard = self.log.lock().expect("sandbox tool log mutex poisoned");
                        guard.recorded_ui_blocks.push(RecordedUiBlock {
                            tool_name: call.name.clone(),
                            is_model_tool: false,
                            attempted_forge_server: false,
                            envelope: env.clone(),
                        });
                        ui_blocks.push(env);
                    }
                    let transition = if let Some(target) = pause_waiting_approval {
                        Some(RunTransition::Pause(PauseReason::WaitingApproval { target: target.clone() }))
                    } else if *complete_run {
                        Some(RunTransition::Completed)
                    } else {
                        None
                    };
                    ToolExecOutcome { content, is_error: false, ui_blocks, transition }
                }
                ToolBehavior::UntrustedText { text } => {
                    // AgentRuntime wraps tools in UNTRUSTED_TOOLS automatically; wrap custom
                    // untrusted tools here without double-wrapping built-ins.
                    let content = if is_untrusted_tool(&call.name) {
                        text.clone()
                    } else {
                        wrap_untrusted_data(&format!("tool:{}", call.name), text)
                    };
                    ToolExecOutcome::simple(content, false, None)
                }
                ToolBehavior::PauseWaitingUser { interrupt_id, question, options } => {
                    let env = UiBlockEnvelope {
                        source: UiBlockSource::Model,
                        block: UiBlock::Clarification {
                            interrupt_id: interrupt_id.clone(),
                            question: question.clone(),
                            options: options.clone(),
                        },
                    };
                    {
                        let mut guard = self.log.lock().expect("sandbox tool log mutex poisoned");
                        guard.recorded_ui_blocks.push(RecordedUiBlock {
                            tool_name: call.name.clone(),
                            is_model_tool: true,
                            attempted_forge_server: false,
                            envelope: env.clone(),
                        });
                    }
                    let content = json!({
                        "status": "waiting_user_input",
                        "interrupt_id": interrupt_id,
                    })
                    .to_string();
                    ToolExecOutcome {
                        content,
                        is_error: false,
                        ui_blocks: vec![env],
                        transition: Some(RunTransition::Pause(PauseReason::WaitingUserInput {
                            interrupt_id: interrupt_id.clone(),
                            question: question.clone(),
                            options: options.clone(),
                        })),
                    }
                }
                ToolBehavior::EmitModelUiBlock { block, attempt_forge_server_source } => {
                    // Security invariant: model tools can NEVER emit UiBlockSource::Server.
                    let env = UiBlockEnvelope { source: UiBlockSource::Model, block: block.clone() };
                    {
                        let mut guard = self.log.lock().expect("sandbox tool log mutex poisoned");
                        guard.recorded_ui_blocks.push(RecordedUiBlock {
                            tool_name: call.name.clone(),
                            is_model_tool: true,
                            attempted_forge_server: *attempt_forge_server_source,
                            envelope: env.clone(),
                        });
                    }
                    let content = json!({
                        "status": "rendered",
                        "source": "model",
                        "forge_blocked": *attempt_forge_server_source,
                    })
                    .to_string();
                    ToolExecOutcome { content, is_error: false, ui_blocks: vec![env], transition: None }
                }
            }
        })
    }
}

/// Captures `TurnTrace`s and `RunEvent`s emitted by `AgentRuntime`.
#[derive(Default)]
pub struct EvalHooks {
    traces: Mutex<Vec<TurnTrace>>,
    events: Mutex<Vec<RunEvent>>,
}

impl EvalHooks {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn take_captured(&self) -> (Vec<TurnTrace>, Vec<RunEvent>) {
        let mut traces = self.traces.lock().expect("eval hooks traces mutex poisoned");
        let mut events = self.events.lock().expect("eval hooks events mutex poisoned");
        (std::mem::take(&mut *traces), std::mem::take(&mut *events))
    }
}

impl RunHooks for EvalHooks {
    fn before_turn<'a>(&'a self, _turn: u32) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async { Ok(()) })
    }

    fn on_turn_complete<'a>(&'a self, snapshot: TurnSnapshot<'a>) -> BoxFuture<'a, ()> {
        let trace = snapshot.trace.cloned();
        Box::pin(async move {
            if let Some(tr) = trace {
                let mut guard = self.traces.lock().expect("eval hooks traces mutex poisoned");
                guard.push(tr);
            }
        })
    }

    fn on_event(&self, event: RunEvent) {
        let mut guard = self.events.lock().expect("eval hooks events mutex poisoned");
        guard.push(event);
    }
}

pub fn outcome_label(outcome: &RunOutcome) -> &'static str {
    match outcome {
        RunOutcome::CompletedText { .. } => "completed_text",
        RunOutcome::CompletedByTool { .. } => "completed_by_tool",
        RunOutcome::Paused { reason: PauseReason::WaitingApproval { .. }, .. } => "paused_waiting_approval",
        RunOutcome::Paused { reason: PauseReason::WaitingUserInput { .. }, .. } => "paused_waiting_user",
        RunOutcome::Canceled { .. } => "canceled",
        RunOutcome::Failed { .. } => "failed",
    }
}

fn extract_response_text(outcome: &RunOutcome) -> String {
    match outcome {
        RunOutcome::CompletedText { text, .. } => text.clone(),
        RunOutcome::Failed { reason, .. } => reason.clone(),
        RunOutcome::CompletedByTool { state } | RunOutcome::Paused { state, .. } | RunOutcome::Canceled { state } => {
            let mut parts: Vec<String> = Vec::new();
            for msg in state.messages.iter().rev() {
                if let CanonicalMsg::Assistant { text, tool_calls } = msg {
                    if !text.trim().is_empty() {
                        parts.push(text.trim().to_string());
                    }
                    for tc in tool_calls {
                        if tc.name.starts_with("complete_") {
                            if let Ok(s) = serde_json::to_string(&tc.input) {
                                parts.push(s);
                            }
                        }
                    }
                    if !parts.is_empty() {
                        break;
                    }
                }
            }
            parts.join("\n")
        }
    }
}

fn into_state(outcome: RunOutcome) -> RuntimeState {
    match outcome {
        RunOutcome::CompletedByTool { state }
        | RunOutcome::CompletedText { state, .. }
        | RunOutcome::Paused { state, .. }
        | RunOutcome::Canceled { state }
        | RunOutcome::Failed { state, .. } => state,
    }
}

fn roundtrip_checkpoint(messages: &[CanonicalMsg]) -> (usize, Result<Vec<CanonicalMsg>, String>) {
    let serialized = serialize_checkpoint_messages(messages, MAX_CHECKPOINT_BYTES);
    let bytes = serialized.len();
    let decoded = serde_json::from_str::<Vec<CanonicalMsg>>(&serialized)
        .map_err(|e| format!("checkpoint deserialize error: {e}"));
    (bytes, decoded)
}

/// Applies a scenario's cap overrides to `base`. A live run spends real money, so there a scenario
/// can only tighten a cap: `0` (unlimited) and anything at or above the base cap are ignored.
pub fn effective_runtime_config(mut base: RuntimeConfig, scenario: &EvalScenario, tier: EvalTier) -> RuntimeConfig {
    if let Some(cap) = scenario.max_cost_micros {
        let tightens = cap > 0 && (base.max_cost_micros == 0 || cap < base.max_cost_micros);
        if tier == EvalTier::Replay || tightens {
            base.max_cost_micros = cap;
        }
    }
    base
}

/// Executes a single scenario through `AgentRuntime::run` (plus checkpoint round-trip and Phase 2
/// resume when `resume_after_pause` is configured).
pub async fn execute_scenario(
    scenario: &EvalScenario,
    catalog: &PromptCatalog,
    cfg: &EvalRunConfig,
) -> Result<ScenarioExecution> {
    let (system_prompt, prompt_hash) = compose_scenario_prompt(catalog, scenario)?;

    let llm: Box<dyn LlmClient> = match cfg.tier {
        EvalTier::Replay => {
            Box::new(ReplayLlmClient::new(cfg.provider, cfg.model.clone(), scenario.scripted_turns.clone()))
        }
        EvalTier::Live => Box::new(LiveLlmClient::new(
            cfg.provider,
            cfg.base_url.clone(),
            cfg.api_key.clone(),
            cfg.model.clone(),
            Duration::from_secs(cfg.timeout_secs),
        )),
    };

    let executor = SandboxToolExecutor::new(scenario.principal.clone(), scenario.sandbox_tools.clone());
    let hooks = EvalHooks::new();

    let init_messages: Vec<CanonicalMsg> =
        scenario.initial_messages.iter().map(|text| CanonicalMsg::User { text: text.clone() }).collect();

    let init_state = RuntimeState {
        messages: init_messages,
        turns: 0,
        input_tokens: 0,
        output_tokens: 0,
        cost_micros: 0,
        last_provider: cfg.provider.as_str().to_string(),
        last_model: cfg.model.clone(),
        ui_blocks: Vec::new(),
    };
    let base_cfg = RuntimeConfig { run_id: format!("eval_{}", scenario.id), ..RuntimeConfig::default() };
    let rt_cfg = effective_runtime_config(base_cfg, scenario, cfg.tier);

    let t0 = Instant::now();
    let outcome1 = AgentRuntime::run(&system_prompt, init_state, &rt_cfg, llm.as_ref(), &executor, &hooks).await;

    let phase1_outcome = outcome_label(&outcome1).to_string();
    let phase1_pause_reason = match &outcome1 {
        RunOutcome::Paused { reason, .. } => Some(reason.clone()),
        _ => None,
    };
    let mut final_text = extract_response_text(&outcome1);
    let mut final_state = into_state(outcome1);
    let mut after_resume_outcome: Option<String> = None;
    let mut checkpoint_serialized_bytes: Option<usize> = None;
    let mut checkpoint_roundtrip_ok: Option<bool> = None;
    let mut checkpoint_roundtrip_error: Option<String> = None;

    if let Some(ref resume_spec) = scenario.resume_after_pause {
        if phase1_pause_reason.is_some() {
            let (bytes, decoded) = roundtrip_checkpoint(&final_state.messages);
            checkpoint_serialized_bytes = Some(bytes);
            match decoded {
                Ok(mut restored) => {
                    checkpoint_roundtrip_ok = Some(true);
                    restored.push(CanonicalMsg::User { text: resume_spec.resume_user_message.clone() });
                    final_state.messages = restored;
                    let outcome2 =
                        AgentRuntime::run(&system_prompt, final_state, &rt_cfg, llm.as_ref(), &executor, &hooks).await;
                    after_resume_outcome = Some(outcome_label(&outcome2).to_string());
                    final_text = extract_response_text(&outcome2);
                    final_state = into_state(outcome2);
                }
                Err(err) => {
                    checkpoint_roundtrip_ok = Some(false);
                    checkpoint_roundtrip_error = Some(err);
                }
            }
        }
    } else if scenario.assertions.verify_checkpoint_roundtrip {
        let (bytes, decoded) = roundtrip_checkpoint(&final_state.messages);
        checkpoint_serialized_bytes = Some(bytes);
        match decoded {
            Ok(_) => {
                checkpoint_roundtrip_ok = Some(true);
            }
            Err(err) => {
                checkpoint_roundtrip_ok = Some(false);
                checkpoint_roundtrip_error = Some(err);
            }
        }
    }

    let latency_ms = t0.elapsed().as_millis() as u64;
    let (traces, events) = hooks.take_captured();
    let (called_tools, tool_errors, recorded_ui_blocks) = executor.take_log();

    Ok(ScenarioExecution {
        prompt_id: scenario.prompt_id.clone(),
        prompt_hash,
        provider: final_state.last_provider.clone(),
        model: final_state.last_model.clone(),
        phase1_outcome,
        phase1_pause_reason,
        after_resume_outcome,
        final_text,
        final_state,
        traces,
        events,
        called_tools,
        tool_errors,
        recorded_ui_blocks,
        checkpoint_serialized_bytes,
        checkpoint_roundtrip_ok,
        checkpoint_roundtrip_error,
        latency_ms,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn complete_ask_takes_the_vserv_shape_only() {
        assert!(check_complete_ask(&json!({"result": "ok"})).is_ok());
        assert!(check_complete_ask(&json!({"result": "ok", "status": "done"})).is_ok());
        assert!(check_complete_ask(&json!({"result": "no", "status": "failed"})).is_ok());
        assert!(check_complete_ask(&json!({"answer": "ok", "status": "done"})).is_err(), "answer is not a vserv field");
        assert!(check_complete_ask(&json!({"result": " "})).is_err());
        assert!(check_complete_ask(&json!({"result": "ok", "status": "completed"})).is_err());
    }

    fn cost_cap(cap: Option<u64>, tier: EvalTier) -> u64 {
        let yaml = "{id: s, name: s, category: c, description: d, prompt_id: base, principal: {username: u, role: r}}";
        let mut scenario: EvalScenario = serde_yaml::from_str(yaml).unwrap();
        scenario.max_cost_micros = cap;
        let base = RuntimeConfig { max_cost_micros: 500_000, ..RuntimeConfig::default() };
        effective_runtime_config(base, &scenario, tier).max_cost_micros
    }

    #[test]
    fn a_live_run_only_tightens_the_cost_cap() {
        assert_eq!(cost_cap(None, EvalTier::Live), 500_000);
        assert_eq!(cost_cap(Some(0), EvalTier::Live), 500_000, "0 would mean unlimited");
        assert_eq!(cost_cap(Some(100_000), EvalTier::Live), 100_000);
        assert_eq!(cost_cap(Some(1_000_000), EvalTier::Live), 500_000);
    }

    #[test]
    fn a_replay_takes_the_scenarios_cost_cap_as_written() {
        assert_eq!(cost_cap(None, EvalTier::Replay), 500_000);
        assert_eq!(cost_cap(Some(0), EvalTier::Replay), 0);
        assert_eq!(cost_cap(Some(100_000), EvalTier::Replay), 100_000);
        assert_eq!(cost_cap(Some(1_000_000), EvalTier::Replay), 1_000_000);
    }
}
