// SPDX-License-Identifier: AGPL-3.0-only

//! Shared `AgentRuntime` loop with a narrow 2-trait boundary (`ToolExecutor` + `RunHooks`) plus
//! an `LlmClient` abstraction. Used by Ask, Incidents, Scheduled AI, and Interactive Threads alike.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::compact::{compact_old_tool_results, truncate_tool_output, MAX_CHECKPOINT_BYTES};
use crate::pricing::micros_to_usd;
use crate::prompt::{is_untrusted_tool, wrap_untrusted_data};
use crate::types::{
    CanonicalMsg, ChatResponse, LlmError, ProviderRequest, StopReason, ToolCall, ToolDef, ToolResult, Usage,
};
use crate::ui::{PauseReason, RunEvent, UiBlock, UiBlockEnvelope};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunTransition {
    /// Pause execution and wait on an external target or user input (`WaitingApproval` / `WaitingUserInput`).
    Pause(PauseReason),
    /// The task lifecycle tool (e.g. `complete_ask`, `complete_incident`) finalized the run.
    Completed,
}

#[derive(Debug, Clone)]
pub struct ToolExecOutcome {
    pub content: String,
    pub is_error: bool,
    pub ui_blocks: Vec<UiBlockEnvelope>,
    pub transition: Option<RunTransition>,
}

impl ToolExecOutcome {
    pub fn simple(content: String, is_error: bool, transition: Option<RunTransition>) -> Self {
        Self { content, is_error, ui_blocks: Vec::new(), transition }
    }
}

/// Executes tool calls on behalf of `AgentRuntime`.
pub trait ToolExecutor: Send + Sync {
    fn list_tools(&self) -> Vec<ToolDef>;
    fn execute<'a>(&'a self, call: &'a ToolCall) -> BoxFuture<'a, ToolExecOutcome>;
}

/// Per-tool span telemetry emitted inside a `TurnTrace` (aligned with OTel `gen_ai.tool.*`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolSpanRecord {
    pub call_id: String,
    pub tool_name: String,
    pub input: Value,
    pub output: String,
    pub duration_ms: u64,
    pub is_error: bool,
    pub output_bytes: usize,
    pub truncated: bool,
    pub linked_ref: String,
}

/// Per-turn telemetry emitted via `TurnSnapshot::trace` (aligned with OTel `gen_ai.*`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TurnTrace {
    pub turn_no: u32,
    pub provider: String,
    pub model: String,
    pub stop_reason: String,
    pub latency_ms: u64,
    pub ttft_ms: u64,
    pub tool_ms: u64,
    pub usage: Usage,
    pub assistant_text: String,
    pub tool_calls: Vec<ToolCall>,
    pub spans: Vec<ToolSpanRecord>,
    pub error: String,
}

/// Snapshot passed to `RunHooks::on_turn_complete` after each completed turn.
#[derive(Debug, Clone)]
pub struct TurnSnapshot<'a> {
    pub provider: &'a str,
    pub model: &'a str,
    pub turns: u32,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cost_micros: u64,
    pub messages: &'a [CanonicalMsg],
    pub trace: Option<&'a TurnTrace>,
}

/// Lifecycle hooks for per-turn authorization/cancellation checks, streaming events, and checkpoints.
pub trait RunHooks: Send + Sync {
    /// Called before each turn (re-checks active user/perms, cancellation). Returning `Err(reason)`
    /// stops the loop immediately with `RunOutcome::Failed { rejected: true, .. }`.
    fn before_turn<'a>(&'a self, turn: u32) -> BoxFuture<'a, Result<(), String>>;

    /// Called after each turn (and before pausing/failing) so the host can persist checkpoints.
    fn on_turn_complete<'a>(&'a self, snapshot: TurnSnapshot<'a>) -> BoxFuture<'a, ()>;

    /// Optional live event sink (SSE hub / Slack streamer).
    fn on_event(&self, _event: RunEvent) {}

    /// Optional cooperative cancellation check.
    fn is_canceled(&self) -> bool {
        false
    }
}

/// LLM completion client (implemented by `vserv`'s budget-enforced `ai::chat` / `ai::chat_stream`).
pub trait LlmClient: Send + Sync {
    fn complete<'a>(&'a self, req: ProviderRequest) -> BoxFuture<'a, Result<ChatResponse, LlmError>>;

    /// Streaming completion variant. Defaults to calling `complete()` and emitting text once.
    fn complete_stream<'a>(
        &'a self,
        req: ProviderRequest,
        on_delta: Arc<dyn Fn(&str) + Send + Sync>,
    ) -> BoxFuture<'a, Result<ChatResponse, LlmError>> {
        Box::pin(async move {
            let resp = self.complete(req).await?;
            if !resp.text.is_empty() {
                on_delta(&resp.text);
            }
            Ok(resp)
        })
    }
}

#[derive(Debug, Clone)]
pub struct RuntimeConfig {
    pub run_id: String,
    pub max_turns: u32,
    pub max_tokens: u64,
    pub max_cost_micros: u64,
    pub max_tool_output_bytes: usize,
    pub max_checkpoint_bytes: usize,
    pub max_response_tokens: u64,
    pub summary_prompt: String,
    pub skip_transition_msg: String,
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            run_id: String::new(),
            max_turns: 20,
            max_tokens: 150_000,
            max_cost_micros: 500_000,
            max_tool_output_bytes: 8192,
            max_checkpoint_bytes: MAX_CHECKPOINT_BYTES,
            max_response_tokens: 4096,
            summary_prompt: "Turn limit reached. Summarize what you investigated, what you found, and what remains so the requester gets a clear answer.".into(),
            skip_transition_msg: "skipped: ask transitioned".into(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct RuntimeState {
    pub messages: Vec<CanonicalMsg>,
    pub turns: u32,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cost_micros: u64,
    pub last_provider: String,
    pub last_model: String,
    pub ui_blocks: Vec<UiBlockEnvelope>,
}

impl RuntimeState {
    pub fn total_usage(&self) -> Usage {
        Usage {
            input_tokens: self.input_tokens,
            output_tokens: self.output_tokens,
            cache_read_tokens: 0,
            cache_write_tokens: 0,
            cost_micros: self.cost_micros,
        }
    }
}

fn grouped(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

fn limit_reason(state: &RuntimeState, cfg: &RuntimeConfig) -> Option<String> {
    // Four decimals would print a positive amount under $0.0001 as zero, which means unlimited.
    let usd = |micros: u64| {
        let decimals = if micros > 0 && micros < 100 { 6 } else { 4 };
        format!("${:.decimals$}", micros_to_usd(micros))
    };
    let used = state.input_tokens.saturating_add(state.output_tokens);
    let tokens = (cfg.max_tokens > 0 && used >= cfg.max_tokens)
        .then(|| format!("{} / {} tokens", grouped(used), grouped(cfg.max_tokens)));
    let cost = (cfg.max_cost_micros > 0 && state.cost_micros >= cfg.max_cost_micros)
        .then(|| format!("est. {} / {}", usd(state.cost_micros), usd(cfg.max_cost_micros)));
    let (cause, amounts) = match (tokens, cost) {
        (Some(tokens), Some(cost)) => ("token and cost", format!("{tokens}; {cost}")),
        (Some(tokens), None) => ("token", tokens),
        (None, Some(cost)) => ("cost", cost),
        (None, None) => return None,
    };
    let model = if state.last_model.is_empty() { String::new() } else { format!(" on {}", state.last_model) };
    Some(format!("{cause} limit reached ({amounts}{model})"))
}

#[derive(Debug, Clone)]
pub enum RunOutcome {
    CompletedByTool { state: RuntimeState },
    CompletedText { text: String, state: RuntimeState },
    Paused { reason: PauseReason, state: RuntimeState },
    Canceled { state: RuntimeState },
    Failed { reason: String, rejected: bool, state: RuntimeState },
}

pub struct AgentRuntime;

impl AgentRuntime {
    pub async fn run(
        system: &str,
        mut state: RuntimeState,
        cfg: &RuntimeConfig,
        llm: &dyn LlmClient,
        executor: &dyn ToolExecutor,
        hooks: &dyn RunHooks,
    ) -> RunOutcome {
        loop {
            if hooks.is_canceled() {
                hooks.on_event(RunEvent::RunDone {
                    run_id: cfg.run_id.clone(),
                    status: "canceled".into(),
                    usage: state.total_usage(),
                });
                return RunOutcome::Canceled { state };
            }

            if let Err(reason) = hooks.before_turn(state.turns).await {
                hooks.on_event(RunEvent::RunError { run_id: cfg.run_id.clone(), message: reason.clone() });
                return RunOutcome::Failed { reason, rejected: true, state };
            }

            let tools = executor.list_tools();

            if let Some(reason) = limit_reason(&state, cfg) {
                let trace = TurnTrace {
                    turn_no: state.turns.saturating_add(1),
                    provider: state.last_provider.clone(),
                    model: state.last_model.clone(),
                    stop_reason: "limit_exceeded".into(),
                    latency_ms: 0,
                    ttft_ms: 0,
                    tool_ms: 0,
                    usage: Usage::default(),
                    assistant_text: String::new(),
                    tool_calls: Vec::new(),
                    spans: Vec::new(),
                    error: reason.clone(),
                };
                Self::notify_turn(hooks, &state, Some(&trace)).await;
                hooks.on_event(RunEvent::RunError { run_id: cfg.run_id.clone(), message: reason.clone() });
                return RunOutcome::Failed { reason, rejected: false, state };
            }

            if state.turns >= cfg.max_turns {
                let mut summary_msgs = state.messages.clone();
                summary_msgs.push(CanonicalMsg::User { text: cfg.summary_prompt.clone() });
                let summary_req = ProviderRequest {
                    system: system.to_string(),
                    messages: summary_msgs,
                    tools: Vec::new(),
                    max_tokens: cfg.max_response_tokens,
                    json_schema: None,
                };
                let t0 = Instant::now();
                let (summary, trace) = match llm.complete(summary_req).await {
                    Ok(resp) => {
                        let lat = t0.elapsed().as_millis() as u64;
                        state.last_provider = resp.provider.as_str().to_string();
                        state.last_model = resp.model.clone();
                        state.input_tokens = state.input_tokens.saturating_add(resp.usage.input_tokens);
                        state.output_tokens = state.output_tokens.saturating_add(resp.usage.output_tokens);
                        state.cost_micros = state.cost_micros.saturating_add(resp.usage.cost_micros);
                        let t = resp.text.trim();
                        let summary_text = if t.is_empty() {
                            "turn limit reached without completing".to_string()
                        } else {
                            t.to_string()
                        };
                        let tr = TurnTrace {
                            turn_no: state.turns.saturating_add(1),
                            provider: state.last_provider.clone(),
                            model: state.last_model.clone(),
                            stop_reason: resp.stop_reason.as_str().into(),
                            latency_ms: lat,
                            ttft_ms: lat,
                            tool_ms: 0,
                            usage: resp.usage,
                            assistant_text: resp.text,
                            tool_calls: Vec::new(),
                            spans: Vec::new(),
                            error: "max_turns reached".into(),
                        };
                        (summary_text, tr)
                    }
                    Err(e) => {
                        let lat = t0.elapsed().as_millis() as u64;
                        let tr = TurnTrace {
                            turn_no: state.turns.saturating_add(1),
                            provider: state.last_provider.clone(),
                            model: state.last_model.clone(),
                            stop_reason: "error".into(),
                            latency_ms: lat,
                            ttft_ms: lat,
                            tool_ms: 0,
                            usage: Usage::default(),
                            assistant_text: String::new(),
                            tool_calls: Vec::new(),
                            spans: Vec::new(),
                            error: format!("turn limit summary error: {e}"),
                        };
                        ("turn limit reached without completing".to_string(), tr)
                    }
                };
                Self::notify_turn(hooks, &state, Some(&trace)).await;
                hooks.on_event(RunEvent::RunError { run_id: cfg.run_id.clone(), message: summary.clone() });
                return RunOutcome::Failed { reason: summary, rejected: false, state };
            }

            if serde_json::to_string(&state.messages).map(|x| x.len()).unwrap_or(0)
                > (cfg.max_checkpoint_bytes * 60) / 100
            {
                compact_old_tool_results(&mut state.messages, 3, 256);
            }

            let turn_no = state.turns.saturating_add(1);
            let req = ProviderRequest {
                system: system.to_string(),
                messages: state.messages.clone(),
                tools,
                max_tokens: cfg.max_response_tokens,
                json_schema: None,
            };

            let run_id_for_delta = cfg.run_id.clone();
            let llm_t0 = Instant::now();
            let first_token_ms = Arc::new(AtomicU64::new(u64::MAX));
            let resp = {
                let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
                let ft_ref = first_token_ms.clone();
                let on_delta: Arc<dyn Fn(&str) + Send + Sync> = Arc::new(move |chunk: &str| {
                    if !chunk.is_empty() {
                        let _ = ft_ref.compare_exchange(
                            u64::MAX,
                            llm_t0.elapsed().as_millis() as u64,
                            Ordering::Relaxed,
                            Ordering::Relaxed,
                        );
                        let _ = tx.send(chunk.to_string());
                    }
                });
                let fut = llm.complete_stream(req, on_delta);
                tokio::pin!(fut);
                let result = loop {
                    tokio::select! {
                        biased;
                        maybe_delta = rx.recv() => {
                            if let Some(delta) = maybe_delta {
                                hooks.on_event(RunEvent::TextDelta {
                                    run_id: run_id_for_delta.clone(),
                                    turn: turn_no,
                                    delta,
                                });
                            }
                        }
                        res = &mut fut => {
                            while let Ok(delta) = rx.try_recv() {
                                hooks.on_event(RunEvent::TextDelta {
                                    run_id: run_id_for_delta.clone(),
                                    turn: turn_no,
                                    delta,
                                });
                            }
                            break res;
                        }
                    }
                };
                let latency_ms = llm_t0.elapsed().as_millis() as u64;
                let ttft_raw = first_token_ms.load(Ordering::Relaxed);
                let ttft_ms = if ttft_raw == u64::MAX { latency_ms } else { ttft_raw };
                let mut result = result;
                // A call that failed after the provider answered still used tokens: count them.
                let billed = result.as_mut().err().and_then(LlmError::partial_usage_mut).map(|u| u.clone());
                if let Some(u) = &billed {
                    state.input_tokens = state.input_tokens.saturating_add(u.input_tokens);
                    state.output_tokens = state.output_tokens.saturating_add(u.output_tokens);
                    state.cost_micros = state.cost_micros.saturating_add(u.cost_micros);
                }
                let billed = billed.unwrap_or_default();
                match result {
                    Ok(r) => (r, latency_ms, ttft_ms),
                    Err(LlmError::Canceled | LlmError::CanceledPartial { .. }) => {
                        let trace = TurnTrace {
                            turn_no,
                            provider: state.last_provider.clone(),
                            model: state.last_model.clone(),
                            stop_reason: "canceled".into(),
                            latency_ms,
                            ttft_ms,
                            tool_ms: 0,
                            usage: billed,
                            assistant_text: String::new(),
                            tool_calls: Vec::new(),
                            spans: Vec::new(),
                            error: "run canceled".into(),
                        };
                        Self::notify_turn(hooks, &state, Some(&trace)).await;
                        hooks.on_event(RunEvent::RunDone {
                            run_id: cfg.run_id.clone(),
                            status: "canceled".into(),
                            usage: state.total_usage(),
                        });
                        return RunOutcome::Canceled { state };
                    }
                    Err(LlmError::BudgetExceeded(msg)) => {
                        let trace = TurnTrace {
                            turn_no,
                            provider: state.last_provider.clone(),
                            model: state.last_model.clone(),
                            stop_reason: "budget_exceeded".into(),
                            latency_ms,
                            ttft_ms,
                            tool_ms: 0,
                            usage: Usage::default(),
                            assistant_text: String::new(),
                            tool_calls: Vec::new(),
                            spans: Vec::new(),
                            error: msg.clone(),
                        };
                        Self::notify_turn(hooks, &state, Some(&trace)).await;
                        hooks.on_event(RunEvent::RunError { run_id: cfg.run_id.clone(), message: msg.clone() });
                        return RunOutcome::Failed { reason: msg, rejected: false, state };
                    }
                    Err(e) => {
                        let reason = format!("LLM error: {e}");
                        let trace = TurnTrace {
                            turn_no,
                            provider: state.last_provider.clone(),
                            model: state.last_model.clone(),
                            stop_reason: "error".into(),
                            latency_ms,
                            ttft_ms,
                            tool_ms: 0,
                            usage: billed,
                            assistant_text: String::new(),
                            tool_calls: Vec::new(),
                            spans: Vec::new(),
                            error: reason.clone(),
                        };
                        Self::notify_turn(hooks, &state, Some(&trace)).await;
                        hooks.on_event(RunEvent::RunError { run_id: cfg.run_id.clone(), message: reason.clone() });
                        return RunOutcome::Failed { reason, rejected: false, state };
                    }
                }
            };
            let (resp, latency_ms, ttft_ms) = resp;

            state.last_provider = resp.provider.as_str().to_string();
            state.last_model = resp.model.clone();
            state.turns = turn_no;
            state.input_tokens = state.input_tokens.saturating_add(resp.usage.input_tokens);
            state.output_tokens = state.output_tokens.saturating_add(resp.usage.output_tokens);
            state.cost_micros = state.cost_micros.saturating_add(resp.usage.cost_micros);

            if resp.stop_reason == StopReason::Refusal {
                let cat = resp.refusal_detail.as_deref().unwrap_or("unspecified");
                let reason = LlmError::Refusal(cat.to_string()).to_string();
                let trace = TurnTrace {
                    turn_no,
                    provider: state.last_provider.clone(),
                    model: state.last_model.clone(),
                    stop_reason: resp.stop_reason.as_str().into(),
                    latency_ms,
                    ttft_ms,
                    tool_ms: 0,
                    usage: resp.usage.clone(),
                    assistant_text: resp.text.clone(),
                    tool_calls: Vec::new(),
                    spans: Vec::new(),
                    error: reason.clone(),
                };
                Self::notify_turn(hooks, &state, Some(&trace)).await;
                hooks.on_event(RunEvent::RunError { run_id: cfg.run_id.clone(), message: reason.clone() });
                return RunOutcome::Failed { reason, rejected: false, state };
            }

            if resp.stop_reason == StopReason::MaxTokens && !resp.tool_calls.is_empty() {
                // The arguments may be cut short: never run a tool call from a truncated answer.
                let reason = "the answer hit max_tokens inside a tool call; the tool call was not run".to_string();
                let trace = TurnTrace {
                    turn_no,
                    provider: state.last_provider.clone(),
                    model: state.last_model.clone(),
                    stop_reason: resp.stop_reason.as_str().into(),
                    latency_ms,
                    ttft_ms,
                    tool_ms: 0,
                    usage: resp.usage.clone(),
                    assistant_text: resp.text.clone(),
                    tool_calls: resp.tool_calls.clone(),
                    spans: Vec::new(),
                    error: reason.clone(),
                };
                Self::notify_turn(hooks, &state, Some(&trace)).await;
                hooks.on_event(RunEvent::RunError { run_id: cfg.run_id.clone(), message: reason.clone() });
                return RunOutcome::Failed { reason, rejected: false, state };
            }

            if resp.tool_calls.is_empty() {
                state.messages.push(CanonicalMsg::Assistant { text: resp.text.clone(), tool_calls: Vec::new() });
                let trimmed = resp.text.trim();
                let err_msg =
                    if trimmed.is_empty() { "model ended without an answer".to_string() } else { String::new() };
                let trace = TurnTrace {
                    turn_no,
                    provider: state.last_provider.clone(),
                    model: state.last_model.clone(),
                    stop_reason: resp.stop_reason.as_str().into(),
                    latency_ms,
                    ttft_ms,
                    tool_ms: 0,
                    usage: resp.usage.clone(),
                    assistant_text: resp.text.clone(),
                    tool_calls: Vec::new(),
                    spans: Vec::new(),
                    error: err_msg.clone(),
                };
                Self::notify_turn(hooks, &state, Some(&trace)).await;
                if !trimmed.is_empty() {
                    hooks.on_event(RunEvent::RunDone {
                        run_id: cfg.run_id.clone(),
                        status: "completed".into(),
                        usage: state.total_usage(),
                    });
                    return RunOutcome::CompletedText { text: trimmed.to_string(), state };
                }
                hooks.on_event(RunEvent::RunError { run_id: cfg.run_id.clone(), message: err_msg.clone() });
                return RunOutcome::Failed { reason: err_msg, rejected: false, state };
            }

            state
                .messages
                .push(CanonicalMsg::Assistant { text: resp.text.clone(), tool_calls: resp.tool_calls.clone() });

            let mut transition: Option<RunTransition> = None;
            let mut results = Vec::with_capacity(resp.tool_calls.len());
            let mut spans = Vec::with_capacity(resp.tool_calls.len());
            let mut total_tool_ms = 0u64;
            for tc in &resp.tool_calls {
                if transition.is_some() {
                    results.push(ToolResult {
                        call_id: tc.id.clone(),
                        tool_name: tc.name.clone(),
                        content: cfg.skip_transition_msg.clone(),
                        is_error: true,
                    });
                    spans.push(ToolSpanRecord {
                        call_id: tc.id.clone(),
                        tool_name: tc.name.clone(),
                        input: tc.input.clone(),
                        output: cfg.skip_transition_msg.clone(),
                        duration_ms: 0,
                        is_error: true,
                        output_bytes: cfg.skip_transition_msg.len(),
                        truncated: false,
                        linked_ref: String::new(),
                    });
                    continue;
                }
                hooks.on_event(RunEvent::ToolStart {
                    run_id: cfg.run_id.clone(),
                    turn: turn_no,
                    call_id: tc.id.clone(),
                    name: tc.name.clone(),
                });
                let t0 = Instant::now();
                let outcome = executor.execute(tc).await;
                let duration_ms = t0.elapsed().as_millis() as u64;
                total_tool_ms = total_tool_ms.saturating_add(duration_ms);
                hooks.on_event(RunEvent::ToolDone {
                    run_id: cfg.run_id.clone(),
                    turn: turn_no,
                    call_id: tc.id.clone(),
                    name: tc.name.clone(),
                    is_error: outcome.is_error,
                    duration_ms,
                });
                let linked_ref = extract_linked_ref(&outcome.ui_blocks, &outcome.content, &outcome.transition);
                for env in outcome.ui_blocks {
                    state.ui_blocks.push(env.clone());
                    hooks.on_event(RunEvent::UiBlock { run_id: cfg.run_id.clone(), turn: turn_no, envelope: env });
                }
                let raw_bytes = outcome.content.len();
                let truncated = raw_bytes > cfg.max_tool_output_bytes;
                let mut content = truncate_tool_output(&outcome.content, cfg.max_tool_output_bytes);
                if !outcome.is_error && is_untrusted_tool(&tc.name) {
                    content = wrap_untrusted_data(&format!("tool:{}", tc.name), &content);
                }
                spans.push(ToolSpanRecord {
                    call_id: tc.id.clone(),
                    tool_name: tc.name.clone(),
                    input: tc.input.clone(),
                    output: content.clone(),
                    duration_ms,
                    is_error: outcome.is_error,
                    output_bytes: raw_bytes,
                    truncated,
                    linked_ref,
                });
                results.push(ToolResult {
                    call_id: tc.id.clone(),
                    tool_name: tc.name.clone(),
                    content,
                    is_error: outcome.is_error,
                });
                if let Some(tr) = outcome.transition {
                    transition = Some(tr);
                }
            }

            state.messages.push(CanonicalMsg::ToolResults { results });

            let trace = TurnTrace {
                turn_no,
                provider: state.last_provider.clone(),
                model: state.last_model.clone(),
                stop_reason: resp.stop_reason.as_str().into(),
                latency_ms,
                ttft_ms,
                tool_ms: total_tool_ms,
                usage: resp.usage.clone(),
                assistant_text: resp.text.clone(),
                tool_calls: resp.tool_calls.clone(),
                spans,
                error: String::new(),
            };

            match transition {
                Some(RunTransition::Pause(reason)) => {
                    Self::notify_turn(hooks, &state, Some(&trace)).await;
                    hooks.on_event(RunEvent::RunPaused { run_id: cfg.run_id.clone(), reason: reason.clone() });
                    return RunOutcome::Paused { reason, state };
                }
                Some(RunTransition::Completed) => {
                    Self::notify_turn(hooks, &state, Some(&trace)).await;
                    hooks.on_event(RunEvent::RunDone {
                        run_id: cfg.run_id.clone(),
                        status: "completed".into(),
                        usage: state.total_usage(),
                    });
                    return RunOutcome::CompletedByTool { state };
                }
                None => {
                    Self::notify_turn(hooks, &state, Some(&trace)).await;
                }
            }
        }
    }

    async fn notify_turn(hooks: &dyn RunHooks, state: &RuntimeState, trace: Option<&TurnTrace>) {
        hooks
            .on_turn_complete(TurnSnapshot {
                provider: &state.last_provider,
                model: &state.last_model,
                turns: state.turns,
                input_tokens: state.input_tokens,
                output_tokens: state.output_tokens,
                cost_micros: state.cost_micros,
                messages: &state.messages,
                trace,
            })
            .await;
    }
}

/// One run an `execute` tool result names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunEntry<'a> {
    /// `flow` or `book`.
    pub kind: &'static str,
    /// `fw_exid` or `br_exid`; empty for a host refused before a run was made.
    pub id: &'a str,
    /// The host of one run of a group, when the answer names it.
    pub host: Option<&'a str>,
    /// False when the run was refused before it started (`sent: false`).
    pub sent: bool,
    /// The run's status as answered (`sent`, `rejected`, `failed`, or the waited execution's).
    pub status: Option<&'a str>,
    /// Why a refused run did not start (`err_code`, e.g. `host_offline`).
    pub code: Option<&'a str>,
}

/// Every run an `execute` tool result names, in order: `fw_exid` for an ActionFlow; otherwise
/// `br_exid` from the top level (one host), `start`/`execution` (one host, waited), and each entry
/// of `runs` (a group, one per host). A host refused before a run was made (`sent: false`, empty
/// `br_exid`) is listed too, with an empty id. Empty when nothing was run (approval needed, error).
pub fn run_entries(v: &Value) -> Vec<RunEntry<'_>> {
    fn s<'v>(x: &'v Value, p: &str) -> Option<&'v str> {
        x.pointer(p).and_then(Value::as_str).filter(|s| !s.is_empty())
    }
    fn unsent(x: &Value) -> bool {
        x.get("sent") == Some(&Value::Bool(false))
    }
    /// A book run in `x` (a start result): its id, or "" when it was refused before it had one.
    fn book<'v>(x: &'v Value, id: Option<&'v str>, status: Option<&'v str>) -> Option<RunEntry<'v>> {
        let refused = unsent(x) && x.get("br_exid").is_some_and(Value::is_string);
        let id = id.or(refused.then_some(""))?;
        let host = s(x, "/hostname").or_else(|| s(x, "/host")).or_else(|| s(x, "/host_id"));
        Some(RunEntry { kind: "book", id, host, sent: !unsent(x), status, code: s(x, "/err_code") })
    }
    fn push<'v>(out: &mut Vec<RunEntry<'v>>, e: Option<RunEntry<'v>>) {
        if let Some(e) = e {
            if e.id.is_empty() || !out.iter().any(|o| o.id == e.id) {
                out.push(e);
            }
        }
    }
    if let Some(f) = s(v, "/fw_exid") {
        return vec![RunEntry { kind: "flow", id: f, host: None, sent: true, status: s(v, "/status"), code: None }];
    }
    let mut out: Vec<RunEntry<'_>> = Vec::new();
    push(&mut out, book(v, s(v, "/br_exid"), s(v, "/status")));
    let start = v.get("start").unwrap_or(&Value::Null);
    let waited = s(v, "/start/br_exid").or_else(|| s(v, "/execution/br_exid"));
    push(&mut out, book(start, waited, s(v, "/execution/status").or_else(|| s(v, "/start/status"))));
    for r in v.get("runs").and_then(Value::as_array).into_iter().flatten() {
        push(&mut out, book(r, s(r, "/br_exid"), s(r, "/status")));
    }
    out
}

/// The first run an `execute` tool result started: `("flow", fw_exid)` or `("book", br_exid)`.
/// A run refused before it started (`sent: false`) is skipped, so a group whose first host failed
/// still yields the host that started. `None` when nothing started.
pub fn started_run(v: &Value) -> Option<(&'static str, &str)> {
    run_entries(v).into_iter().find(|e| e.sent && !e.id.is_empty()).map(|e| (e.kind, e.id))
}

/// Trace link for a run: `flow:<fw_exid>` or `exec:<br_exid>`.
fn run_link(kind: &str, id: &str) -> String {
    if kind == "flow" {
        format!("flow:{id}")
    } else {
        format!("exec:{id}")
    }
}

fn extract_linked_ref(ui_blocks: &[UiBlockEnvelope], content: &str, transition: &Option<RunTransition>) -> String {
    let parsed = serde_json::from_str::<Value>(content).ok();
    for env in ui_blocks {
        match &env.block {
            UiBlock::ApprovalCard { approval_id, .. } if !approval_id.is_empty() => {
                return format!("approval:{approval_id}");
            }
            UiBlock::DeployCard { request_id, .. } if !request_id.is_empty() => {
                return format!("deploy:{request_id}");
            }
            UiBlock::ExecutionCard { run_ref, .. } if !run_ref.is_empty() => {
                let entry = parsed
                    .as_ref()
                    .and_then(|v| run_entries(v).into_iter().find(|e| e.id == run_ref).map(|e| (e.kind, e.sent)));
                match entry {
                    // A card for a host that never started links nothing: look at the next card.
                    Some((_, false)) => continue,
                    Some((kind, true)) => return run_link(kind, run_ref),
                    None => return run_link("book", run_ref),
                }
            }
            UiBlock::Clarification { interrupt_id, .. } if !interrupt_id.is_empty() => {
                return format!("interrupt:{interrupt_id}");
            }
            _ => {}
        }
    }
    if let Some(RunTransition::Pause(PauseReason::WaitingApproval { target })) = transition {
        if !target.is_empty() {
            return target.clone();
        }
    }
    if let Some(v) = &parsed {
        if let Some(ap) = v.get("approval_id").and_then(Value::as_str).filter(|s| !s.is_empty()) {
            return format!("approval:{ap}");
        }
        if let Some((kind, id)) = started_run(v) {
            return run_link(kind, id);
        }
    }
    String::new()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::UiBlockSource;
    use serde_json::json;

    fn card(run_ref: &str, status: &str) -> UiBlockEnvelope {
        UiBlockEnvelope {
            source: UiBlockSource::Server,
            block: UiBlock::ExecutionCard { run_ref: run_ref.into(), target: "web".into(), status: status.into() },
        }
    }

    #[test]
    fn a_group_run_yields_every_host_and_links_the_first_that_started() {
        let group = json!({"group": "web", "runs": [
            {"br_exid": "b1", "hostname": "web-1", "sent": false, "status": "rejected"},
            {"br_exid": "b2", "hostname": "web-2", "sent": true, "status": "sent"},
        ]});
        let entries = run_entries(&group);
        assert_eq!(entries.len(), 2);
        assert_eq!(
            (entries[0].id, entries[0].host, entries[0].sent, entries[0].status),
            ("b1", Some("web-1"), false, Some("rejected"))
        );
        assert_eq!((entries[1].id, entries[1].host, entries[1].sent), ("b2", Some("web-2"), true));
        assert_eq!(started_run(&group), Some(("book", "b2")), "a refused first host is skipped");
        let content = group.to_string();
        // Cards in result order: the refused host's card links nothing, the started one does.
        let cards = [card("b1", "rejected"), card("b2", "sent")];
        assert_eq!(extract_linked_ref(&cards, &content, &None), "exec:b2");
        assert_eq!(extract_linked_ref(&[], &content, &None), "exec:b2");

        let none_started = json!({"runs": [{"br_exid": "b1", "sent": false, "status": "failed"}]});
        assert_eq!(started_run(&none_started), None);
        assert_eq!(extract_linked_ref(&[card("b1", "failed")], &none_started.to_string(), &None), "");

        assert_eq!(started_run(&json!({"fw_exid": "f1"})), Some(("flow", "f1")));
        assert_eq!(
            extract_linked_ref(&[card("f1", "running")], &json!({"fw_exid": "f1"}).to_string(), &None),
            "flow:f1"
        );
        // A refused host has no run id (`br_exid: ""`): it is listed, never started, never linked.
        let refused = json!({"group": "web", "runs": [
            {"br_exid": "", "hostname": "web-1", "sent": false, "status": "rejected", "err_code": "host_offline"},
            {"br_exid": "", "hostname": "web-3", "sent": false, "status": "rejected"},
            {"br_exid": "b2", "hostname": "web-2", "sent": true, "status": "sent"},
        ]});
        let entries = run_entries(&refused);
        assert_eq!(entries.len(), 3, "both refused hosts are kept (no dedup on an empty id)");
        assert_eq!(
            (entries[0].id, entries[0].host, entries[0].sent, entries[0].code),
            ("", Some("web-1"), false, Some("host_offline"))
        );
        assert_eq!(started_run(&refused), Some(("book", "b2")));
        let cards = [card("", "rejected"), card("", "rejected"), card("b2", "sent")];
        assert_eq!(extract_linked_ref(&cards, &refused.to_string(), &None), "exec:b2");
        let one = json!({"br_exid": "", "hostname": "db-1", "sent": false, "status": "rejected"});
        assert_eq!(run_entries(&one).len(), 1);
        assert_eq!(started_run(&one), None);
        assert_eq!(extract_linked_ref(&[card("", "rejected")], &one.to_string(), &None), "");

        let waited =
            json!({"start": {"br_exid": "c", "sent": true}, "execution": {"br_exid": "c", "status": "completed"}});
        assert_eq!(run_entries(&waited).len(), 1, "start and execution name one run");
        assert_eq!(run_entries(&waited)[0].status, Some("completed"));
    }

    struct OneAnswer(ChatResponse);
    impl LlmClient for OneAnswer {
        fn complete<'a>(&'a self, _req: ProviderRequest) -> BoxFuture<'a, Result<ChatResponse, LlmError>> {
            Box::pin(async move { Ok(self.0.clone()) })
        }
    }

    struct CountingTools(std::sync::atomic::AtomicUsize);
    impl ToolExecutor for CountingTools {
        fn list_tools(&self) -> Vec<ToolDef> {
            Vec::new()
        }
        fn execute<'a>(&'a self, _call: &'a ToolCall) -> BoxFuture<'a, ToolExecOutcome> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { ToolExecOutcome::simple("ran".into(), false, None) })
        }
    }

    struct NoHooks;
    impl RunHooks for NoHooks {
        fn before_turn<'a>(&'a self, _turn: u32) -> BoxFuture<'a, Result<(), String>> {
            Box::pin(async { Ok(()) })
        }
        fn on_turn_complete<'a>(&'a self, _snapshot: TurnSnapshot<'a>) -> BoxFuture<'a, ()> {
            Box::pin(async {})
        }
    }

    #[tokio::test]
    async fn a_tool_call_cut_by_max_tokens_is_never_run() {
        let resp = ChatResponse {
            provider: crate::types::Provider::Anthropic,
            model: "m".into(),
            text: String::new(),
            tool_calls: vec![ToolCall {
                id: "t1".into(),
                name: "restart_service".into(),
                input: json!({}),
                provider_meta: None,
            }],
            stop_reason: StopReason::MaxTokens,
            refusal_detail: None,
            usage: Usage { input_tokens: 5, output_tokens: 64, ..Default::default() },
        };
        let tools = CountingTools(std::sync::atomic::AtomicUsize::new(0));
        let state = RuntimeState {
            messages: vec![CanonicalMsg::User { text: "go".into() }],
            turns: 0,
            input_tokens: 0,
            output_tokens: 0,
            cost_micros: 0,
            last_provider: String::new(),
            last_model: String::new(),
            ui_blocks: Vec::new(),
        };
        let out = AgentRuntime::run("sys", state, &RuntimeConfig::default(), &OneAnswer(resp), &tools, &NoHooks).await;
        assert_eq!(tools.0.load(Ordering::SeqCst), 0, "no tool ran");
        match out {
            RunOutcome::Failed { reason, state, .. } => {
                assert!(reason.contains("max_tokens"), "{reason}");
                assert_eq!(state.output_tokens, 64, "the truncated turn is still counted");
                assert_eq!(state.messages.len(), 1, "no unpaired tool call enters the history");
            }
            other => panic!("{other:?}"),
        }
    }

    struct NeverCalled(std::sync::atomic::AtomicUsize);
    impl LlmClient for NeverCalled {
        fn complete<'a>(&'a self, _req: ProviderRequest) -> BoxFuture<'a, Result<ChatResponse, LlmError>> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Err(LlmError::Protocol("no call expected".into())) })
        }
    }

    #[derive(Default)]
    struct TraceHooks(std::sync::Mutex<Vec<TurnTrace>>);
    impl RunHooks for TraceHooks {
        fn before_turn<'a>(&'a self, _turn: u32) -> BoxFuture<'a, Result<(), String>> {
            Box::pin(async { Ok(()) })
        }
        fn on_turn_complete<'a>(&'a self, snapshot: TurnSnapshot<'a>) -> BoxFuture<'a, ()> {
            self.0.lock().unwrap().extend(snapshot.trace.cloned());
            Box::pin(async {})
        }
    }

    async fn stopped_by_limit(tokens: u64, cost_micros: u64, model: &str) -> String {
        stopped_by_cost_cap(500_000, tokens, cost_micros, model).await
    }

    async fn stopped_by_cost_cap(max_cost_micros: u64, tokens: u64, cost_micros: u64, model: &str) -> String {
        let state = RuntimeState {
            messages: vec![CanonicalMsg::User { text: "go".into() }],
            turns: 3,
            input_tokens: tokens.saturating_sub(400),
            output_tokens: tokens.min(400),
            cost_micros,
            last_provider: "anthropic".into(),
            last_model: model.into(),
            ui_blocks: Vec::new(),
        };
        let llm = NeverCalled(std::sync::atomic::AtomicUsize::new(0));
        let tools = CountingTools(std::sync::atomic::AtomicUsize::new(0));
        let hooks = TraceHooks::default();
        let cfg = RuntimeConfig { max_tokens: 150_000, max_cost_micros, ..RuntimeConfig::default() };
        let out = AgentRuntime::run("sys", state, &cfg, &llm, &tools, &hooks).await;
        assert_eq!(llm.0.load(Ordering::SeqCst), 0, "a limit stops the run without another paid call");
        let RunOutcome::Failed { reason, rejected: false, .. } = out else { panic!("{out:?}") };
        let traces = hooks.0.lock().unwrap();
        assert_eq!(traces.len(), 1);
        assert_eq!((traces[0].stop_reason.as_str(), &traces[0].error), ("limit_exceeded", &reason));
        reason
    }

    #[tokio::test]
    async fn a_limit_stop_says_which_limit_was_reached() {
        assert_eq!(
            stopped_by_limit(152_400, 100_000, "claude-opus-5-5").await,
            "token limit reached (152,400 / 150,000 tokens on claude-opus-5-5)"
        );
        assert_eq!(
            stopped_by_limit(1_000, 644_100, "claude-opus-5-5").await,
            "cost limit reached (est. $0.6441 / $0.5000 on claude-opus-5-5)"
        );
        assert_eq!(
            stopped_by_limit(152_400, 644_100, "claude-opus-5-5").await,
            "token and cost limit reached (152,400 / 150,000 tokens; est. $0.6441 / $0.5000 on claude-opus-5-5)"
        );
        assert_eq!(stopped_by_limit(1_000, 644_100, "").await, "cost limit reached (est. $0.6441 / $0.5000)");
    }

    #[tokio::test]
    async fn a_tiny_cost_limit_never_reads_as_zero() {
        assert_eq!(stopped_by_cost_cap(1, 1_000, 2, "").await, "cost limit reached (est. $0.000002 / $0.000001)");
        assert_eq!(stopped_by_cost_cap(99, 1_000, 100, "").await, "cost limit reached (est. $0.0001 / $0.000099)");
    }
}
