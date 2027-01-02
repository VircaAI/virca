// SPDX-License-Identifier: AGPL-3.0-only
//! AI runs VPILOT drives for VSERV (`run.ask`: an ask request or AI schedule; `run.incident`: the
//! AI handling of an incident).
//!
//! - **In:** the run VSERV claimed (ask id, run id, the run token, limits, the request text) over the
//!   pilot API. Everything else VPILOT reads over MCP with the token: the task's system prompt, the
//!   context card, every tool.
//! - **State:** the conversation checkpoint is VPILOT's (`run_checkpoint` in pilot.db), saved after
//!   every turn, read back when VSERV hands the request over again after a wait. It belongs to one
//!   generation of the conversation (`checkpoint_gen`): VSERV starts the next one when a request
//!   starts over (reopened after a cancel, reject, done or wait timeout), and any VPILOT then
//!   ignores what it kept of an earlier one.
//! - **Out:** the outcome (done, waiting on an approval or deploy request, failed) and a usage
//!   summary; VSERV records it on the request. Each model call is traced here and reported to VSERV's
//!   audit log over MCP (`report_ai_call`).

use std::sync::Arc;

use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::json;
use virca_ai::{
    BoxFuture, CanonicalMsg, ChatResponse, LlmClient, LlmError, PauseReason, ProviderRequest, RunHooks, RunOutcome,
    RuntimeConfig, RuntimeState, TurnSnapshot,
};
use virca_proto::now_ms;

use crate::ai::trace_store::{record_turn, turn_made_a_call, TraceRunMeta};
use crate::ai::{chat, ChatRequest};
use crate::executor::ToolSetup;
use crate::mcp::McpClient;
use crate::state::State;

pub const CHECKPOINT_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS run_checkpoint (
  key           TEXT PRIMARY KEY,          -- ask:<id>, inc:<incident name and key>
  provider      TEXT NOT NULL,
  model         TEXT NOT NULL,
  turns         INTEGER NOT NULL,
  input_tokens  INTEGER NOT NULL,
  output_tokens INTEGER NOT NULL,
  cost_micros   INTEGER NOT NULL,
  messages_json TEXT NOT NULL,
  updated_ms    INTEGER NOT NULL,
  gen           INTEGER NOT NULL DEFAULT 0,  -- the conversation's generation (ask.checkpoint_gen)
  run_id        INTEGER NOT NULL DEFAULT 0   -- the ask_run that saved it (0: incident)
);
";

const MAX_CHECKPOINT_BYTES: usize = 512 * 1024;
/// A conversation resumed after this long has its older tool results shortened.
const RESUME_COMPACT_AFTER_MS: i64 = 5 * 60_000;

/// `run.ask`: one run of an ask request or AI schedule.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RunAskReq {
    pub ask_id: i64,
    pub run_id: i64,
    /// The run token VSERV issued for this run (its policy decides the tools).
    pub token: String,
    /// The request as the model first sees it (untrusted data), without the context card.
    pub request_text: String,
    /// Task prompt VSERV chose (`work_ask`, `schedule_work`) and route (`ask_ticket`, ...).
    pub prompt_id: String,
    pub task_route: String,
    /// `ask` or `schedule` (usage and traces are filed under it).
    pub consumer: String,
    pub requester: String,
    /// Audit actor of the run, as VSERV names it (`kim (ask #12, ai agent)`).
    pub actor: String,
    pub trace_run_id: String,
    pub max_turns: u32,
    pub max_tokens: u64,
    pub max_cost_micros: u64,
    pub max_tool_output_bytes: usize,
    /// What happened while the request waited ("approved ...", "reopened ..."), told to the model.
    pub resume: Option<String>,
    /// The generation of the request's conversation: a checkpoint of another one is not resumed.
    #[serde(default)]
    pub checkpoint_gen: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum Outcome {
    /// `complete_ask` finished it.
    Completed,
    /// The model stopped with text and no completion tool.
    CompletedText(String),
    /// `wait_ask` was accepted: VSERV commits the wait on `target` (`approval:..`, `deploy:..`).
    Paused(String),
    Canceled,
    Failed {
        reason: String,
        rejected: bool,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunResp {
    pub outcome: Outcome,
    pub provider: String,
    pub model: String,
    pub turns: u32,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cost_micros: u64,
    /// `report_ai_call` arguments VSERV did not take (the call that finished the run ended its
    /// token first): VSERV records them itself.
    #[serde(default)]
    pub unreported: Vec<serde_json::Value>,
}

struct Checkpoint {
    provider: String,
    model: String,
    turns: u32,
    input_tokens: u64,
    output_tokens: u64,
    cost_micros: u64,
    messages: Vec<CanonicalMsg>,
    updated_ms: i64,
    gen: i64,
}

fn load_checkpoint(s: &State, key: &str) -> Option<Checkpoint> {
    let db = s.store.db.lock().unwrap();
    db.query_row(
        "SELECT provider, model, turns, input_tokens, output_tokens, cost_micros, messages_json, updated_ms, gen
         FROM run_checkpoint WHERE key=?1",
        [key],
        |r| {
            let msgs: String = r.get(6)?;
            Ok(Checkpoint {
                provider: r.get(0)?,
                model: r.get(1)?,
                turns: r.get::<_, i64>(2)? as u32,
                input_tokens: r.get::<_, i64>(3)? as u64,
                output_tokens: r.get::<_, i64>(4)? as u64,
                cost_micros: r.get::<_, i64>(5)? as u64,
                messages: serde_json::from_str(&msgs).unwrap_or_default(),
                updated_ms: r.get(7)?,
                gen: r.get(8)?,
            })
        },
    )
    .optional()
    .ok()
    .flatten()
}

/// Which run a conversation is from: the request's generation, then the run within it. A later one
/// wins, so a run that answers late neither writes over nor drops what a newer run kept.
#[derive(Debug, Clone, Copy)]
struct Saver {
    gen: i64,
    run_id: i64,
}

/// Saves the conversation, unless a newer run or generation already saved its own.
fn save_checkpoint(s: &State, key: &str, by: Saver, snap: &TurnSnapshot<'_>) {
    let json = virca_ai::serialize_checkpoint_messages(snap.messages, MAX_CHECKPOINT_BYTES);
    let r = s.store.db.lock().unwrap().execute(
        "INSERT INTO run_checkpoint
           (key, provider, model, turns, input_tokens, output_tokens, cost_micros, messages_json, updated_ms, gen, run_id)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)
         ON CONFLICT(key) DO UPDATE SET provider=?2, model=?3, turns=?4, input_tokens=?5, output_tokens=?6,
           cost_micros=?7, messages_json=?8, updated_ms=?9, gen=?10, run_id=?11
           WHERE gen<?10 OR (gen=?10 AND run_id<=?11)",
        params![
            key,
            snap.provider,
            snap.model,
            snap.turns as i64,
            snap.input_tokens as i64,
            snap.output_tokens as i64,
            snap.cost_micros as i64,
            json,
            now_ms(),
            by.gen,
            by.run_id
        ],
    );
    if let Err(e) = r {
        tracing::warn!(target: "runs", %key, error = %e, "could not save the checkpoint");
    }
}

/// Drops the conversation (the request is done), unless a newer run or generation saved it.
fn drop_checkpoint(s: &State, key: &str, by: Saver) {
    let _ = s.store.db.lock().unwrap().execute(
        "DELETE FROM run_checkpoint WHERE key=?1 AND (gen<?2 OR (gen=?2 AND run_id<=?3))",
        params![key, by.gen, by.run_id],
    );
}

/// Whether the `complete_ask` that ended a run finished the request as failed: it keeps its
/// conversation, so a reopen goes on from there.
fn completed_as_failed(messages: &[CanonicalMsg]) -> bool {
    let Some(at) = messages.iter().rposition(|m| matches!(m, CanonicalMsg::Assistant { .. })) else { return false };
    let CanonicalMsg::Assistant { tool_calls, .. } = &messages[at] else { return false };
    let taken = |id: &str| {
        messages[at..].iter().any(|m| {
            matches!(m, CanonicalMsg::ToolResults { results } if results.iter().any(|r| r.call_id == id && !r.is_error))
        })
    };
    tool_calls.iter().any(|c| {
        c.name == "complete_ask" && c.input["status"].as_str().is_some_and(|s| s.trim() == "failed") && taken(&c.id)
    })
}

/// Checkpoints not touched for this long are purged (the request ended or was abandoned).
pub const CHECKPOINT_RETENTION_MS: i64 = 7 * 86_400_000;

pub fn purge_checkpoints(s: &State, now: i64) {
    let _ = s
        .store
        .db
        .lock()
        .unwrap()
        .execute("DELETE FROM run_checkpoint WHERE updated_ms < ?1", [now - CHECKPOINT_RETENTION_MS]);
}

/// The conversation messages a test or a read wants to see.
pub fn checkpoint_messages(s: &State, key: &str) -> Option<(u32, String, Vec<CanonicalMsg>)> {
    load_checkpoint(s, key).map(|c| (c.turns, c.provider, c.messages))
}

/// Model calls of a run: VPILOT's own model client, filed under the run's consumer and request.
pub struct PilotLlm {
    pub state: Arc<State>,
    pub consumer: String,
    pub ref_id: String,
    pub requester: String,
    pub task: Option<String>,
    /// A profile the caller picked (Web AI chat); wins over the task route.
    pub profile: Option<String>,
    /// Set for runs that stream their answer and can be canceled (Web AI chat).
    pub cancel: Option<tokio::sync::watch::Receiver<bool>>,
}

impl PilotLlm {
    fn request(&self, req: ProviderRequest) -> ChatRequest {
        ChatRequest {
            system: req.system,
            messages: req.messages,
            tools: req.tools,
            max_tokens: req.max_tokens,
            json_schema: req.json_schema,
            consumer: self.consumer.clone(),
            ref_id: self.ref_id.clone(),
            requester: self.requester.clone(),
            task: self.task.clone(),
            profile: self.profile.clone(),
            tier: None,
        }
    }
}

impl LlmClient for PilotLlm {
    fn complete<'a>(&'a self, req: ProviderRequest) -> BoxFuture<'a, Result<ChatResponse, LlmError>> {
        Box::pin(async move {
            let st = self.state.clone();
            let chat_req = self.request(req);
            tokio::task::spawn_blocking(move || chat(&st, &chat_req))
                .await
                .map_err(|e| LlmError::Protocol(format!("LLM task failed: {e}")))?
        })
    }

    fn complete_stream<'a>(
        &'a self,
        req: ProviderRequest,
        on_delta: Arc<dyn Fn(&str) + Send + Sync>,
    ) -> BoxFuture<'a, Result<ChatResponse, LlmError>> {
        Box::pin(async move {
            let Some(rx) = &self.cancel else {
                let resp = self.complete(req).await?;
                if !resp.text.is_empty() {
                    on_delta(&resp.text);
                }
                return Ok(resp);
            };
            let mut cancel = rx.clone();
            let chat_req = self.request(req);
            crate::ai::chat_stream(&self.state, &chat_req, &mut cancel, on_delta.as_ref()).await
        })
    }
}

struct TurnHooks {
    state: Arc<State>,
    mcp: McpClient,
    key: String,
    /// Who saves the conversation.
    saver: Saver,
    actor: String,
    meta: TraceRunMeta,
    unreported: std::sync::Mutex<Vec<serde_json::Value>>,
}

impl RunHooks for TurnHooks {
    fn before_turn<'a>(&'a self, turn: u32) -> BoxFuture<'a, Result<(), String>> {
        self.state.live.turn(&self.meta.run_id, turn);
        // A run whose token VSERV no longer accepts (request canceled, requester demoted) stops
        // before it spends another model call.
        Box::pin(async move { self.mcp.ping().await.map_err(|e| e.to_string()) })
    }

    fn on_event(&self, event: virca_ai::RunEvent) {
        live_event(&self.state, &self.meta.run_id, &event);
    }

    fn on_turn_complete<'a>(&'a self, snap: TurnSnapshot<'a>) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            self.state.live.progress(&self.meta.run_id, snap.model, snap.input_tokens, snap.output_tokens);
            save_checkpoint(&self.state, &self.key, self.saver, &snap);
            record_turn(&self.state, &self.meta, &self.actor, &snap);
            if let Some(tr) = snap.trace.filter(|tr| turn_made_a_call(tr)) {
                let args = json!({
                    "run_id": self.meta.run_id, "consumer": self.meta.consumer, "provider": tr.provider,
                    "model": tr.model, "input_tokens": tr.usage.input_tokens, "output_tokens": tr.usage.output_tokens,
                    "cost_micros": tr.usage.cost_micros, "error": tr.error,
                });
                match self.mcp.call_tool("report_ai_call", &args).await {
                    Ok(r) if !r.is_error => {}
                    _ => self.unreported.lock().unwrap().push(args),
                }
            }
        })
    }
}

/// Tool calls shown on the console's Runs screen.
pub(crate) fn live_event(state: &State, run_id: &str, event: &virca_ai::RunEvent) {
    match event {
        virca_ai::RunEvent::ToolStart { name, .. } => state.live.tool(run_id, Some(name)),
        virca_ai::RunEvent::ToolDone { .. } => state.live.tool(run_id, None),
        _ => {}
    }
}

/// Runs an ask request or AI schedule to its next stop.
pub async fn run_ask(state: Arc<State>, mcp: McpClient, r: RunAskReq) -> RunResp {
    let live = state.clone();
    let _live = live.live.start(&r.trace_run_id, &r.requester, "");
    let key = format!("ask:{}", r.ask_id);
    let failed = |reason: String, rejected: bool| RunResp {
        outcome: Outcome::Failed { reason, rejected },
        provider: String::new(),
        model: String::new(),
        turns: 0,
        input_tokens: 0,
        output_tokens: 0,
        cost_micros: 0,
        unreported: Vec::new(),
    };
    let begin = match crate::run::start(&mcp, &r.prompt_id).await {
        Ok(b) => b,
        Err(e) => return failed(e.to_string(), matches!(e, crate::mcp::McpError::Unauthorized(_))),
    };
    let first = || CanonicalMsg::User { text: format!("{}\n\n{}", begin.card, r.request_text) };
    let init = match load_checkpoint(&state, &key).filter(|c| c.gen == r.checkpoint_gen) {
        None => RuntimeState {
            messages: vec![first()],
            turns: 0,
            input_tokens: 0,
            output_tokens: 0,
            cost_micros: 0,
            last_provider: String::new(),
            last_model: String::new(),
            ui_blocks: Vec::new(),
        },
        Some(ck) => {
            let mut msgs = ck.messages;
            if msgs.is_empty() {
                msgs.push(first());
            }
            if now_ms().saturating_sub(ck.updated_ms) > RESUME_COMPACT_AFTER_MS {
                virca_ai::compact_old_tool_results(&mut msgs, 3, 256);
            }
            if let Some(outcome) = &r.resume {
                let text = format!("Resumed: {outcome}. Continue and finish with complete_ask.");
                if !matches!(msgs.last(), Some(CanonicalMsg::User { text: t }) if *t == text) {
                    msgs.push(CanonicalMsg::User { text });
                }
            }
            RuntimeState {
                messages: msgs,
                turns: ck.turns,
                input_tokens: ck.input_tokens,
                output_tokens: ck.output_tokens,
                cost_micros: ck.cost_micros,
                last_provider: ck.provider,
                last_model: ck.model,
                ui_blocks: Vec::new(),
            }
        }
    };
    let cfg = RuntimeConfig {
        run_id: r.trace_run_id.clone(),
        max_turns: r.max_turns,
        max_tokens: r.max_tokens,
        max_cost_micros: r.max_cost_micros,
        max_tool_output_bytes: r.max_tool_output_bytes,
        max_checkpoint_bytes: MAX_CHECKPOINT_BYTES,
        ..RuntimeConfig::default()
    };
    let llm = PilotLlm {
        state: state.clone(),
        consumer: r.consumer.clone(),
        ref_id: key.clone(),
        requester: r.requester.clone(),
        task: Some(r.task_route.clone()),
        profile: None,
        cancel: None,
    };
    let hooks = TurnHooks {
        state: state.clone(),
        mcp: mcp.clone(),
        key: key.clone(),
        saver: Saver { gen: r.checkpoint_gen, run_id: r.run_id },
        actor: r.actor.clone(),
        meta: TraceRunMeta {
            run_id: r.trace_run_id.clone(),
            consumer: r.consumer.clone(),
            owner: r.requester.clone(),
            prompt_id: begin.prompt.prompt_id.clone(),
            prompt_hash: begin.prompt.prompt_sha256.clone(),
        },
        unreported: Default::default(),
    };
    let setup = ToolSetup {
        completion_tools: vec!["complete_ask".into()],
        wait_tool: Some("wait_ask".into()),
        ..Default::default()
    };
    let out = crate::run::run(mcp, &begin.prompt.text, init, &cfg, setup, &llm, &hooks).await;
    let (outcome, st) = match out {
        RunOutcome::Paused { reason, state } => {
            let target = match reason {
                PauseReason::WaitingApproval { target } => target,
                PauseReason::WaitingUserInput { interrupt_id, .. } => format!("interrupt:{interrupt_id}"),
            };
            (Outcome::Paused(target), state)
        }
        RunOutcome::CompletedByTool { state } => (Outcome::Completed, state),
        RunOutcome::CompletedText { text, state } => (Outcome::CompletedText(text), state),
        RunOutcome::Canceled { state } => (Outcome::Canceled, state),
        RunOutcome::Failed { reason, rejected, state } => (Outcome::Failed { reason, rejected }, state),
    };
    // A request done needs no conversation any more. A failed or canceled one keeps it: it may be
    // handed over or reopened and go on from there, and old ones are purged.
    let done = match &outcome {
        Outcome::CompletedText(_) => true,
        Outcome::Completed => !completed_as_failed(&st.messages),
        _ => false,
    };
    if done {
        drop_checkpoint(&state, &key, hooks.saver);
    }
    RunResp {
        outcome,
        provider: st.last_provider,
        model: st.last_model,
        turns: st.turns,
        input_tokens: st.input_tokens,
        output_tokens: st.output_tokens,
        cost_micros: st.cost_micros,
        unreported: hooks.unreported.into_inner().unwrap_or_default(),
    }
}

/// `run.incident`: one AI handling of an incident.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RunIncidentReq {
    /// The task prompt VSERV chose for this run (`prompts/get` with exactly this name).
    pub prompt_id: String,
    pub action_id: i64,
    pub incident_id: i64,
    pub token: String,
    /// The incident's name and key: handlings of the same key within `incident.agent.session_hours` continue
    /// one conversation.
    pub group_key: String,
    /// Continue that conversation (else start a new one).
    pub continuing: bool,
    /// What the model is told this time (start or continue prompt, the incident as untrusted data),
    /// without the context card.
    pub user_text: String,
    /// The principal the handling acts as (the rule's Run-as token or the incident processor), filed as requester.
    pub who: String,
    pub actor: String,
    pub trace_run_id: String,
    pub max_turns: u32,
    pub max_tokens: u64,
    pub max_cost_micros: u64,
    pub max_tool_output_bytes: usize,
    /// The model route (empty: `incident_respond`).
    #[serde(default)]
    pub task: String,
    /// The tool that ends the run (empty: `complete_incident`).
    #[serde(default)]
    pub completion_tool: String,
    /// What its traces and usage are filed under (empty: `incident:<incident_id>`).
    #[serde(default)]
    pub ref_id: String,
}

/// Runs an incident's AI handling until it completes or stops.
pub async fn run_incident(state: Arc<State>, mcp: McpClient, r: RunIncidentReq) -> RunResp {
    let live = state.clone();
    let _live = live.live.start(&r.trace_run_id, &r.who, "");
    let key = format!("inc:{}", r.group_key);
    let begin = match crate::run::start(&mcp, &r.prompt_id).await {
        Ok(b) => b,
        Err(e) => {
            return RunResp {
                outcome: Outcome::Failed {
                    reason: e.to_string(),
                    rejected: matches!(e, crate::mcp::McpError::Unauthorized(_)),
                },
                provider: String::new(),
                model: String::new(),
                turns: 0,
                input_tokens: 0,
                output_tokens: 0,
                cost_micros: 0,
                unreported: Vec::new(),
            }
        }
    };
    let mut messages = if r.continuing {
        let mut prev = load_checkpoint(&state, &key).map(|c| c.messages).unwrap_or_default();
        if !prev.is_empty() {
            virca_ai::compact_old_tool_results(&mut prev, 3, 256);
        }
        prev
    } else {
        Vec::new()
    };
    messages.push(CanonicalMsg::User { text: format!("{}\n\n{}", begin.card, r.user_text) });
    let init = RuntimeState {
        messages,
        turns: 0,
        input_tokens: 0,
        output_tokens: 0,
        cost_micros: 0,
        last_provider: String::new(),
        last_model: String::new(),
        ui_blocks: Vec::new(),
    };
    let cfg = RuntimeConfig {
        run_id: r.trace_run_id.clone(),
        max_turns: r.max_turns,
        max_tokens: r.max_tokens,
        max_cost_micros: r.max_cost_micros,
        max_tool_output_bytes: r.max_tool_output_bytes,
        skip_transition_msg: "skipped: incident transitioned".into(),
        ..RuntimeConfig::default()
    };
    let llm = PilotLlm {
        state: state.clone(),
        consumer: "incident".into(),
        ref_id: if r.ref_id.is_empty() { format!("incident:{}", r.incident_id) } else { r.ref_id.clone() },
        requester: r.who.clone(),
        task: Some(if r.task.is_empty() { "incident_respond".into() } else { r.task.clone() }),
        profile: None,
        cancel: None,
    };
    let hooks = TurnHooks {
        state: state.clone(),
        mcp: mcp.clone(),
        key: key.clone(),
        saver: Saver { gen: 0, run_id: 0 },
        actor: r.actor.clone(),
        meta: TraceRunMeta {
            run_id: r.trace_run_id.clone(),
            consumer: "incident".into(),
            owner: r.who.clone(),
            prompt_id: begin.prompt.prompt_id.clone(),
            prompt_hash: begin.prompt.prompt_sha256.clone(),
        },
        unreported: Default::default(),
    };
    let completion =
        if r.completion_tool.is_empty() { "complete_incident".to_string() } else { r.completion_tool.clone() };
    let setup = ToolSetup { completion_tools: vec![completion], ..Default::default() };
    let out = crate::run::run(mcp, &begin.prompt.text, init, &cfg, setup, &llm, &hooks).await;
    // The conversation stays for the next handling of this name and key (TurnHooks saved it each turn).
    let (outcome, st) = match out {
        RunOutcome::Paused { reason, state } => (Outcome::Paused(format!("{reason:?}")), state),
        RunOutcome::CompletedByTool { state } => (Outcome::Completed, state),
        RunOutcome::CompletedText { text, state } => (Outcome::CompletedText(text), state),
        RunOutcome::Canceled { state } => (Outcome::Canceled, state),
        RunOutcome::Failed { reason, rejected, state } => (Outcome::Failed { reason, rejected }, state),
    };
    RunResp {
        outcome,
        provider: st.last_provider,
        model: st.last_model,
        turns: st.turns,
        input_tokens: st.input_tokens,
        output_tokens: st.output_tokens,
        cost_micros: st.cost_micros,
        unreported: hooks.unreported.into_inner().unwrap_or_default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// An MCP transport that records the prompt names asked for and refuses everything.
    struct Recorder(Arc<Mutex<Vec<String>>>);

    impl crate::mcp::McpTransport for Recorder {
        fn send<'a>(
            &'a self,
            _token: &'a str,
            request: serde_json::Value,
        ) -> virca_ai::BoxFuture<'a, Result<serde_json::Value, crate::mcp::McpError>> {
            Box::pin(async move {
                if request["method"] == "prompts/get" {
                    self.0.lock().unwrap().push(request["params"]["name"].as_str().unwrap_or("").to_string());
                }
                Err(crate::mcp::McpError::Transport("recorder".into()))
            })
        }
    }

    #[test]
    fn a_checkpoint_is_resumed_only_by_its_generation_and_a_late_run_cannot_replace_a_newer_one() {
        let s = State::for_test();
        let said = |s: &State| {
            let c = load_checkpoint(s, "ask:1").unwrap();
            (c.gen, serde_json::to_string(&c.messages).unwrap())
        };
        let save = |gen: i64, run_id: i64, text: &str| {
            let messages = [CanonicalMsg::User { text: text.into() }];
            let snap = TurnSnapshot {
                provider: "openai",
                model: "m",
                turns: 1,
                input_tokens: 1,
                output_tokens: 1,
                cost_micros: 0,
                messages: &messages,
                trace: None,
            };
            save_checkpoint(&s, "ask:1", Saver { gen, run_id }, &snap);
        };
        let drop = |gen: i64, run_id: i64| drop_checkpoint(&s, "ask:1", Saver { gen, run_id });
        save(0, 1, "before the cancel");
        // The reopened request (generation 1) resumes nothing of generation 0, on whichever VPILOT.
        assert!(load_checkpoint(&s, "ask:1").filter(|c| c.gen == 1).is_none());
        save(1, 3, "after the reopen");
        save(0, 9, "the canceled run answering late");
        drop(0, 9);
        let (gen, messages) = said(&s);
        assert!(gen == 1 && messages.contains("after the reopen"), "{gen} {messages}");
        // Within a generation too: the run whose claim timed out answers after the one that followed.
        save(1, 2, "the expired run answering late");
        drop(1, 2);
        let (_, messages) = said(&s);
        assert!(messages.contains("after the reopen"), "{messages}");
        drop(1, 3);
        assert!(load_checkpoint(&s, "ask:1").is_none());
    }

    #[tokio::test]
    async fn the_prompt_vserv_names_is_the_prompt_asked_for() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let mcp = McpClient::new(Arc::new(Recorder(seen.clone())), "t");
        let state = Arc::new(State::for_test());
        let r = RunIncidentReq {
            prompt_id: "custom_incident".into(),
            trace_run_id: "inc_1_1".into(),
            ..Default::default()
        };
        let _ = run_incident(state.clone(), mcp.clone(), r).await;
        let a = RunAskReq { prompt_id: "schedule_work".into(), trace_run_id: "sched_1_1".into(), ..Default::default() };
        let _ = run_ask(state, mcp, a).await;
        assert_eq!(*seen.lock().unwrap(), vec!["custom_incident".to_string(), "schedule_work".to_string()]);
    }
}

/// A live replay eval of a proposed harness change (from VSERV's evolution gate).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunEvalReq {
    /// Incident replay bundles (VSERV's export format).
    pub bundles: Vec<serde_json::Value>,
    /// The proposed text, added to each scenario's task prompt.
    pub task_addendum: String,
    /// VSERV's prompt files `(name, content)`, so the eval composes the prompts VSERV runs.
    pub prompts: Vec<(String, String)>,
    /// The model route the eval runs on (the task the proposal changes).
    pub task: String,
    /// At most this many scenarios.
    pub max_scenarios: usize,
    /// What the eval may spend at most (reserved from the eval share of the daily budget).
    pub reserve_micros: u64,
    /// `<scope>@v<version>`, for the usage rows.
    pub ref_id: String,
}

/// Runs a live replay eval on the task's route within the eval budget share; answers with the
/// virca-eval report (or `error`).
pub async fn run_eval(state: Arc<State>, r: RunEvalReq) -> serde_json::Value {
    let task = if r.task.is_empty() { "incident_respond" } else { r.task.as_str() };
    if let Err(why) = crate::ai::profiles::ai_gate(&state, task) {
        return json!({"error": why});
    }
    let profile = match crate::ai::profiles::resolve_profile(&state, Some(task)) {
        Ok(p) => p,
        Err(e) => return json!({"error": e.to_string()}),
    };
    let mut scenarios = Vec::new();
    for b in &r.bundles {
        match virca_eval::replay::scenarios_from_bundle(b, Some(r.task_addendum.as_str())) {
            Ok(v) => scenarios.extend(v),
            Err(e) => return json!({"error": format!("a replay bundle does not read: {e}")}),
        }
    }
    scenarios.truncate(r.max_scenarios.max(1));
    if scenarios.is_empty() {
        return json!({"error": "no replayable run in the bundles (no trace fixture with a reference)"});
    }
    let (catalog, bundle_hash) = match virca_eval::prompt_catalog_from_files(r.prompts.clone()) {
        Ok(x) => x,
        Err(e) => return json!({"error": e.to_string()}),
    };
    let reserved = match crate::ai::budget::reserve_budget(
        &state,
        profile.provider,
        &profile.model,
        crate::ai::budget::EVAL_CONSUMER,
        &r.ref_id,
        "vserv",
        0,
        crate::ai::budget::eval_reserve(&state, r.reserve_micros),
    ) {
        Ok(id) => id,
        Err(e) => return json!({"error": e.to_string()}),
    };
    let cfg = virca_eval::EvalRunConfig {
        tier: virca_eval::EvalTier::Live,
        provider: profile.provider,
        model: profile.model.clone(),
        base_url: profile.base_url.clone(),
        api_key: profile.api_key.clone(),
        timeout_secs: 90,
    };
    match virca_eval::run_suite_with(&scenarios, &catalog, bundle_hash, &cfg).await {
        Ok(report) => {
            let usage = virca_ai::Usage {
                input_tokens: report.total_input_tokens,
                output_tokens: report.total_output_tokens,
                cache_read_tokens: 0,
                cache_write_tokens: 0,
                cost_micros: report.total_cost_micros,
            };
            crate::ai::budget::settle_budget(&state, reserved, &usage);
            json!({"report": report})
        }
        Err(e) => {
            crate::ai::budget::release_budget(&state, reserved);
            json!({"error": format!("the eval failed: {e}")})
        }
    }
}
