// SPDX-License-Identifier: AGPL-3.0-only

//! Web AI chat (`Thread -> Run -> Turn`), kept and run by VPILOT: `ai_thread`, `ai_message` and
//! `ai_run` in pilot.db, streaming runs with `ask_user` interrupt reply and approval resume, and
//! cooperative cancellation.
//!
//! VSERV authenticates the person and starts every run: it sends the run id and the run token it
//! issued for that run (new message, interrupt reply, approval resume). The run reads its prompt and
//! context card and calls tools over MCP with that token, like any other VPILOT run.

use std::sync::Arc;

use rusqlite::{params, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use virca_ai::{
    BoxFuture, CanonicalMsg, PauseReason, RunEvent, RunHooks, RunOutcome, RuntimeConfig, RuntimeState, TurnSnapshot,
    UiBlockEnvelope,
};
use virca_proto::now_ms;

use crate::api::{err, ApiResult, StatusCode};
use crate::caller::Principal;
use crate::mcp::McpClient;
use crate::state::State;
use crate::stream;

pub const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS ai_thread (
  id           TEXT PRIMARY KEY,
  kind         TEXT NOT NULL DEFAULT 'interactive',  -- interactive | ask_ticket | incident | schedule
  owner        TEXT NOT NULL,
  title        TEXT NOT NULL DEFAULT '',
  external_ref TEXT NOT NULL DEFAULT '',             -- slack:<ch>:<ts> | telegram:<chat>:<msg> | ask:<id>
  status       TEXT NOT NULL DEFAULT 'active',       -- active | closed
  created_ms   INTEGER NOT NULL,
  updated_ms   INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS ai_thread_owner ON ai_thread(owner, updated_ms DESC);

CREATE TABLE IF NOT EXISTS ai_message (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  thread_id   TEXT NOT NULL REFERENCES ai_thread(id) ON DELETE CASCADE,
  seq         INTEGER NOT NULL,
  run_id      TEXT NOT NULL DEFAULT '',
  role        TEXT NOT NULL,                         -- user | assistant | system
  text        TEXT NOT NULL DEFAULT '',
  blocks_json TEXT NOT NULL DEFAULT '[]',
  created_ms  INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS ai_message_thread ON ai_message(thread_id, seq);

CREATE TABLE IF NOT EXISTS ai_run (
  id            TEXT PRIMARY KEY,
  thread_id     TEXT NOT NULL REFERENCES ai_thread(id) ON DELETE CASCADE,
  trigger       TEXT NOT NULL DEFAULT 'user',        -- user | interrupt_reply | approval_resume
  status        TEXT NOT NULL DEFAULT 'queued',      -- queued | running | waiting_approval | waiting_user | completed | failed | canceled
  waiting_ref   TEXT NOT NULL DEFAULT '',            -- approval:<id> | deploy:<id> | interrupt:<id>
  waiting_json  TEXT NOT NULL DEFAULT 'null',
  profile       TEXT NOT NULL DEFAULT 'default',
  requested_profile TEXT NOT NULL DEFAULT '',        -- profile the user picked; resumes keep it
  prompt_id     TEXT NOT NULL DEFAULT 'work_ask',
  prompt_hash   TEXT NOT NULL DEFAULT '',
  messages_json TEXT NOT NULL DEFAULT '[]',
  turns         INTEGER NOT NULL DEFAULT 0,
  input_tokens  INTEGER NOT NULL DEFAULT 0,
  output_tokens INTEGER NOT NULL DEFAULT 0,
  cost_micros   INTEGER NOT NULL DEFAULT 0,
  error         TEXT NOT NULL DEFAULT '',
  started_ms    INTEGER NOT NULL,
  ended_ms      INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS ai_run_thread ON ai_run(thread_id, started_ms DESC);
";

#[derive(Debug, Clone, Serialize)]
pub struct AiThread {
    pub id: String,
    pub kind: String,
    pub owner: String,
    pub title: String,
    pub external_ref: String,
    pub status: String,
    pub created_ms: i64,
    pub updated_ms: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct AiMessage {
    pub id: i64,
    pub thread_id: String,
    pub seq: i64,
    pub run_id: String,
    pub role: String,
    pub text: String,
    pub blocks: Vec<UiBlockEnvelope>,
    pub created_ms: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct AiRun {
    pub id: String,
    pub thread_id: String,
    pub trigger: String,
    pub status: String,
    pub waiting_ref: String,
    pub waiting: Value,
    pub profile: String,
    pub prompt_id: String,
    pub prompt_hash: String,
    pub turns: u32,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cost_micros: u64,
    pub error: String,
    pub started_ms: i64,
    pub ended_ms: i64,
}

#[derive(Default, Deserialize)]
pub struct CreateThreadReq {
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub external_ref: String,
    #[serde(default)]
    pub host: Option<String>,
}

#[derive(Deserialize)]
pub struct PostMessageReq {
    pub text: String,
    #[serde(default)]
    pub profile: Option<String>,
}

#[derive(Deserialize)]
pub struct InterruptReplyReq {
    pub interrupt_id: String,
    pub answer: String,
}

fn load_thread(s: &State, id: &str) -> ApiResult<AiThread> {
    let db = s.store.db.lock().unwrap();
    db.query_row(
        "SELECT id, kind, owner, title, external_ref, status, created_ms, updated_ms FROM ai_thread WHERE id=?1",
        [id],
        |r| {
            Ok(AiThread {
                id: r.get(0)?,
                kind: r.get(1)?,
                owner: r.get(2)?,
                title: r.get(3)?,
                external_ref: r.get(4)?,
                status: r.get(5)?,
                created_ms: r.get(6)?,
                updated_ms: r.get(7)?,
            })
        },
    )
    .optional()
    .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
    .ok_or_else(|| err(StatusCode::NOT_FOUND, "no such ai thread"))
}

/// Reading a thread: its owner, or an admin with `settings.manage`.
fn ensure_thread_access(p: &Principal, t: &AiThread) -> ApiResult<()> {
    if t.owner == p.who() || p.has("settings.manage") {
        Ok(())
    } else {
        Err(err(StatusCode::FORBIDDEN, "thread belongs to another user"))
    }
}

/// Running a thread (new message, interrupt answer): its owner only. A run acts with the owner's
/// roles, so anyone else, `settings.manage` included, would be acting as the owner.
fn ensure_thread_owner(p: &Principal, t: &AiThread) -> ApiResult<()> {
    if t.owner == p.who() {
        Ok(())
    } else {
        Err(err(StatusCode::FORBIDDEN, "only the thread's owner can run it"))
    }
}

pub fn create_thread(s: &State, p: &Principal, req: &CreateThreadReq) -> ApiResult<Value> {
    p.need("view")?;
    let id = format!("thr_{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
    let now = now_ms();
    let title = req.title.trim().chars().take(120).collect::<String>();
    let ext = req.external_ref.trim().to_string();
    let owner = p.who();
    {
        let db = s.store.db.lock().unwrap();
        db.execute(
            "INSERT INTO ai_thread (id, kind, owner, title, external_ref, status, created_ms, updated_ms)
             VALUES (?1, 'interactive', ?2, ?3, ?4, 'active', ?5, ?5)",
            params![id, owner, title, ext, now],
        )
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    }
    let thread = load_thread(s, &id)?;
    Ok(json!({ "thread": thread, "host_focus": req.host }))
}

pub fn list_threads(s: &State, p: &Principal) -> ApiResult<Value> {
    p.need("view")?;
    let db = s.store.db.lock().unwrap();
    let mut stmt = db
        .prepare(
            "SELECT id, kind, owner, title, external_ref, status, created_ms, updated_ms
             FROM ai_thread WHERE owner=?1 ORDER BY updated_ms DESC LIMIT 50",
        )
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let threads: Vec<AiThread> = stmt
        .query_map([p.who()], |r| {
            Ok(AiThread {
                id: r.get(0)?,
                kind: r.get(1)?,
                owner: r.get(2)?,
                title: r.get(3)?,
                external_ref: r.get(4)?,
                status: r.get(5)?,
                created_ms: r.get(6)?,
                updated_ms: r.get(7)?,
            })
        })
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .flatten()
        .collect();
    Ok(json!({ "threads": threads }))
}

fn load_messages(s: &State, thread_id: &str) -> ApiResult<Vec<AiMessage>> {
    let db = s.store.db.lock().unwrap();
    let mut stmt = db
        .prepare(
            "SELECT id, thread_id, seq, run_id, role, text, blocks_json, created_ms
             FROM ai_message WHERE thread_id=?1 ORDER BY seq ASC",
        )
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let msgs: Vec<AiMessage> = stmt
        .query_map([thread_id], |r| {
            let bjson: String = r.get(6)?;
            Ok(AiMessage {
                id: r.get(0)?,
                thread_id: r.get(1)?,
                seq: r.get(2)?,
                run_id: r.get(3)?,
                role: r.get(4)?,
                text: r.get(5)?,
                blocks: serde_json::from_str(&bjson).unwrap_or_default(),
                created_ms: r.get(7)?,
            })
        })
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .flatten()
        .collect();
    Ok(msgs)
}

pub fn load_run(s: &State, run_id: &str) -> ApiResult<(AiRun, String)> {
    let db = s.store.db.lock().unwrap();
    db.query_row(
        "SELECT id, thread_id, trigger, status, waiting_ref, waiting_json, profile, prompt_id, prompt_hash,
                turns, input_tokens, output_tokens, cost_micros, error, started_ms, ended_ms, messages_json
         FROM ai_run WHERE id=?1",
        [run_id],
        |r| {
            let wjson: String = r.get(5)?;
            Ok((
                AiRun {
                    id: r.get(0)?,
                    thread_id: r.get(1)?,
                    trigger: r.get(2)?,
                    status: r.get(3)?,
                    waiting_ref: r.get(4)?,
                    waiting: serde_json::from_str(&wjson).unwrap_or(Value::Null),
                    profile: r.get(6)?,
                    prompt_id: r.get(7)?,
                    prompt_hash: r.get(8)?,
                    turns: r.get::<_, i64>(9)?.max(0) as u32,
                    input_tokens: r.get::<_, i64>(10)?.max(0) as u64,
                    output_tokens: r.get::<_, i64>(11)?.max(0) as u64,
                    cost_micros: r.get::<_, i64>(12)?.max(0) as u64,
                    error: r.get(13)?,
                    started_ms: r.get(14)?,
                    ended_ms: r.get(15)?,
                },
                r.get::<_, String>(16)?,
            ))
        },
    )
    .optional()
    .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
    .ok_or_else(|| err(StatusCode::NOT_FOUND, "no such ai run"))
}

/// SQL: the ids of thread `?1`'s runs, newest first.
const LATEST_RUN_ID: &str = "SELECT id FROM ai_run WHERE thread_id=?1 ORDER BY started_ms DESC, rowid DESC";

fn latest_run(s: &State, thread_id: &str) -> Option<(AiRun, String)> {
    let id: String = {
        let db = s.store.db.lock().unwrap();
        db.query_row(&format!("{LATEST_RUN_ID} LIMIT 1"), [thread_id], |r| r.get(0)).optional().ok().flatten()?
    };
    load_run(s, &id).ok()
}

pub fn get_thread(s: &State, p: &Principal, thread_id: &str) -> ApiResult<Value> {
    p.need("view")?;
    let thread = load_thread(s, thread_id)?;
    ensure_thread_access(p, &thread)?;
    let messages = load_messages(s, thread_id)?;
    let last_run = latest_run(s, thread_id).map(|(r, _)| r);
    Ok(json!({
        "thread": thread,
        "messages": messages,
        "latest_run": last_run,
    }))
}

/// Appends a message on `db` (callers hold the store lock).
fn append_message(
    db: &rusqlite::Connection,
    thread_id: &str,
    run_id: &str,
    role: &str,
    text: &str,
    blocks: &[UiBlockEnvelope],
) -> ApiResult<i64> {
    let now = now_ms();
    let bjson = serde_json::to_string(blocks).unwrap_or_else(|_| "[]".into());
    let next_seq: i64 = db
        .query_row("SELECT COALESCE(MAX(seq), 0) + 1 FROM ai_message WHERE thread_id=?1", [thread_id], |r| r.get(0))
        .unwrap_or(1);
    db.execute(
        "INSERT INTO ai_message (thread_id, seq, run_id, role, text, blocks_json, created_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![thread_id, next_seq, run_id, role, text, bjson, now],
    )
    .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let id = db.last_insert_rowid();
    let _ = db.execute("UPDATE ai_thread SET updated_ms=?2 WHERE id=?1", params![thread_id, now]);
    Ok(id)
}

/// Who starts a run, as VSERV hands it over: the run id and token it issued, the audit actor.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct RunStart {
    pub run_id: String,
    pub token: String,
    pub actor: String,
    /// The task prompt VSERV chose for this run (`prompts/get` with exactly this name).
    pub prompt_id: String,
}

struct ThreadRunHooks {
    state: Arc<State>,
    run_id: String,
    mcp: McpClient,
    actor: String,
    trace_meta: crate::ai::trace_store::TraceRunMeta,
}

/// Whether a run was canceled (stored, or signaled on the hub).
fn run_canceled(s: &State, run_id: &str) -> rusqlite::Result<bool> {
    if stream::hub().is_canceled(run_id) {
        return Ok(true);
    }
    let stored: Option<String> = s
        .store
        .db
        .lock()
        .unwrap()
        .query_row("SELECT status FROM ai_run WHERE id=?1", [run_id], |r| r.get(0))
        .optional()?;
    Ok(stored.is_some_and(|st| st == "canceled"))
}

impl RunHooks for ThreadRunHooks {
    fn before_turn<'a>(&'a self, turn: u32) -> BoxFuture<'a, Result<(), String>> {
        self.state.live.turn(&self.run_id, turn);
        Box::pin(async move {
            match run_canceled(&self.state, &self.run_id) {
                Ok(false) => {}
                Ok(true) => return Err("run canceled".into()),
                Err(e) => return Err(format!("could not read the run's status: {e}")),
            }
            // VSERV still accepts the token: the owner can act and nobody canceled it there.
            self.mcp.ping().await.map_err(|e| e.to_string())
        })
    }

    fn on_turn_complete<'a>(&'a self, snap: TurnSnapshot<'a>) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            self.state.live.progress(&self.run_id, snap.model, snap.input_tokens, snap.output_tokens);
            crate::ai::trace_store::record_turn(&self.state, &self.trace_meta, &self.actor, &snap);
            if let Some(tr) = snap.trace.filter(|tr| crate::ai::trace_store::turn_made_a_call(tr)) {
                let args = json!({
                    "run_id": self.run_id, "consumer": "interactive", "provider": tr.provider, "model": tr.model,
                    "input_tokens": tr.usage.input_tokens, "output_tokens": tr.usage.output_tokens,
                    "cost_micros": tr.usage.cost_micros, "error": tr.error,
                });
                let _ = self.mcp.call_tool("report_ai_call", &args).await;
            }
            let mjson = virca_ai::serialize_checkpoint_messages(snap.messages, virca_ai::MAX_CHECKPOINT_BYTES);
            let db = self.state.store.db.lock().unwrap();
            let _ = db.execute(
                "UPDATE ai_run SET turns=?2, input_tokens=?3, output_tokens=?4, cost_micros=?5, messages_json=?6 WHERE id=?1",
                params![
                    self.run_id,
                    snap.turns as i64,
                    snap.input_tokens as i64,
                    snap.output_tokens as i64,
                    snap.cost_micros as i64,
                    mjson,
                ],
            );
        })
    }

    fn on_event(&self, event: RunEvent) {
        crate::runs::live_event(&self.state, &self.run_id, &event);
        stream::hub().publish(&self.run_id, event);
    }

    fn is_canceled(&self) -> bool {
        stream::hub().is_canceled(&self.run_id)
    }
}

/// The task route interactive threads run under (`ai.route.ask_interactive`).
const TASK: &str = "ask_interactive";

/// The terminal (or paused) event a stored run status stands for; none while it is queued or running.
fn terminal_event(run: &AiRun) -> Option<RunEvent> {
    match run.status.as_str() {
        "completed" | "canceled" => Some(RunEvent::RunDone {
            run_id: run.id.clone(),
            status: run.status.clone(),
            usage: virca_ai::Usage {
                input_tokens: run.input_tokens,
                output_tokens: run.output_tokens,
                cache_read_tokens: 0,
                cache_write_tokens: 0,
                cost_micros: run.cost_micros,
            },
        }),
        "failed" => Some(RunEvent::RunError { run_id: run.id.clone(), message: run.error.clone() }),
        "waiting_user" | "waiting_approval" => serde_json::from_value::<PauseReason>(run.waiting.clone())
            .ok()
            .map(|reason| RunEvent::RunPaused { run_id: run.id.clone(), reason }),
        _ => None,
    }
}

/// Puts a stopped run's terminal event on the hub, unless its loop already did: whoever watches the
/// run (the browser, VSERV ending its token) learns it stopped. `reason` when the store cannot say.
fn announce_end(s: &State, run_id: &str, reason: &str) {
    let event = load_run(s, run_id).ok().and_then(|(run, _)| terminal_event(&run));
    let event = event.unwrap_or_else(|| RunEvent::RunError { run_id: run_id.to_string(), message: reason.to_string() });
    stream::hub().publish_terminal_once(run_id, event);
}

/// Ends a run that failed outside its loop. A canceled one stays canceled.
fn fail_run(s: &State, run_id: &str, reason: &str) {
    let stored = s.store.db.lock().unwrap().execute(
        "UPDATE ai_run SET status='failed', error=?2, ended_ms=?3 WHERE id=?1 AND status<>'canceled'",
        params![run_id, reason, now_ms()],
    );
    if let Err(e) = stored {
        tracing::error!(target: "ai", run_id, error = %e, "could not record a failed run");
    }
    announce_end(s, run_id, reason);
}

/// Starts a queued run: `messages` is the conversation so far plus the new user message; with
/// `card_first` the first message gets the context card in front (a new conversation).
#[allow(clippy::too_many_arguments)]
fn spawn_thread_run(
    s: Arc<State>,
    mcp: Arc<dyn crate::mcp::McpTransport>,
    thread_id: String,
    owner: String,
    start: RunStart,
    mut messages: Vec<CanonicalMsg>,
    profile: Option<String>,
    card_first: bool,
) {
    let run_id = start.run_id.clone();
    let cancel_rx = stream::hub().register_run(&run_id);
    let requested = profile.clone().unwrap_or_default();
    let resolved = match crate::ai::profiles::resolve_profile_override(&s, Some(TASK), profile.as_deref(), None) {
        Ok(r) => (r.name, r.provider.as_str().to_string(), r.model),
        // A profile the user picked never silently falls back to another provider.
        Err(e) if profile.is_some() => {
            let reason = format!("ai profile '{requested}' is not available: {e}");
            let mjson = virca_ai::serialize_checkpoint_messages(&messages, virca_ai::MAX_CHECKPOINT_BYTES);
            let _ = s.store.db.lock().unwrap().execute(
                "UPDATE ai_run SET status='failed', requested_profile=?2, error=?3, messages_json=?4, ended_ms=?5 \
                 WHERE id=?1 AND status<>'canceled'",
                params![run_id, requested, reason, mjson, now_ms()],
            );
            announce_end(&s, &run_id, &reason);
            return;
        }
        Err(_) => ("default".into(), crate::ai::provider(&s).as_str().to_string(), crate::ai::model(&s)),
    };
    let _ = s.store.db.lock().unwrap().execute(
        "UPDATE ai_run SET status=CASE status WHEN 'queued' THEN 'running' ELSE status END, profile=?2, \
         requested_profile=?3 WHERE id=?1",
        params![run_id, resolved.0, requested],
    );
    stream::hub().publish(
        &run_id,
        RunEvent::RunStatus {
            run_id: run_id.clone(),
            status: "running".into(),
            profile: resolved.0.clone(),
            model: resolved.2.clone(),
        },
    );

    let live = crate::live::Live::start_owned(&s, &run_id, &owner, &resolved.2);
    tokio::spawn(async move {
        let _live = live;
        let client = McpClient::new(mcp, start.token.clone());
        let begin = match crate::run::start(&client, &start.prompt_id).await {
            Ok(b) => b,
            Err(e) => return fail_run(&s, &run_id, &e.to_string()),
        };
        let _ = s.store.db.lock().unwrap().execute(
            "UPDATE ai_run SET prompt_id=?2, prompt_hash=?3 WHERE id=?1",
            params![run_id, begin.prompt.prompt_id, begin.prompt.prompt_sha256],
        );
        if card_first {
            if let Some(CanonicalMsg::User { text }) = messages.first_mut() {
                *text = format!("{}\n\n{text}", begin.card);
            }
        }
        let cfg = RuntimeConfig {
            run_id: run_id.clone(),
            max_turns: crate::ai::ask_max_turns(&s),
            max_tokens: crate::ai::ask_max_tokens(&s),
            max_cost_micros: crate::ai::ask_max_cost_micros(&s),
            max_tool_output_bytes: crate::ai::max_tool_output_bytes(&s),
            ..RuntimeConfig::default()
        };
        let init_state = RuntimeState {
            messages,
            turns: 0,
            input_tokens: 0,
            output_tokens: 0,
            cost_micros: 0,
            last_provider: resolved.1.clone(),
            last_model: resolved.2.clone(),
            ui_blocks: Vec::new(),
        };
        let llm = crate::runs::PilotLlm {
            state: s.clone(),
            consumer: "ask".into(),
            ref_id: format!("thread:{thread_id}"),
            requester: owner.clone(),
            task: Some(TASK.into()),
            profile,
            cancel: Some(cancel_rx),
        };
        let hooks = ThreadRunHooks {
            state: s.clone(),
            run_id: run_id.clone(),
            mcp: client.clone(),
            actor: start.actor.clone(),
            trace_meta: crate::ai::trace_store::TraceRunMeta {
                run_id: run_id.clone(),
                consumer: "interactive".into(),
                owner: owner.clone(),
                prompt_id: begin.prompt.prompt_id.clone(),
                prompt_hash: begin.prompt.prompt_sha256.clone(),
            },
        };
        let setup = crate::executor::ToolSetup { interactive_tools: true, ..Default::default() };
        let outcome = crate::run::run(client, &begin.prompt.text, init_state, &cfg, setup, &llm, &hooks).await;
        finish_run(&s, &thread_id, &run_id, outcome);
    });
}

/// Records how a run's loop ended and tells the watchers it stopped.
fn finish_run(s: &State, thread_id: &str, run_id: &str, outcome: RunOutcome) {
    match record_run(s, thread_id, run_id, outcome) {
        Ok(()) => announce_end(s, run_id, "the run ended without a recorded result"),
        Err(e) => fail_run(s, run_id, &format!("could not record the run: {e}")),
    }
}

/// Records status, usage, conversation and the assistant's message, all in one transaction. A cancel
/// stored meanwhile wins over what the loop came to: the run stays canceled (so it never waits or
/// resumes) and shows no answer, with its usage and conversation kept.
fn record_run(s: &State, thread_id: &str, run_id: &str, outcome: RunOutcome) -> Result<(), String> {
    let (mut status, mut waiting_ref, mut waiting, mut error) =
        ("completed", String::new(), "null".to_string(), String::new());
    let (mut answer, state) = match outcome {
        RunOutcome::CompletedText { text, state } => (Some(text), state),
        RunOutcome::CompletedByTool { state } => (Some(String::new()), state),
        RunOutcome::Paused { reason, state } => {
            (status, waiting_ref) = match &reason {
                PauseReason::WaitingApproval { target } => ("waiting_approval", target.clone()),
                PauseReason::WaitingUserInput { interrupt_id, .. } => {
                    ("waiting_user", format!("interrupt:{interrupt_id}"))
                }
            };
            waiting = serde_json::to_string(&reason).unwrap_or_else(|_| "null".into());
            ((!state.ui_blocks.is_empty()).then(String::new), state)
        }
        RunOutcome::Canceled { state } => {
            status = "canceled";
            (None, state)
        }
        RunOutcome::Failed { reason, state, .. } => {
            (status, error) = ("failed", reason);
            (None, state)
        }
    };
    let messages = virca_ai::serialize_checkpoint_messages(&state.messages, virca_ai::MAX_CHECKPOINT_BYTES);
    // One transaction from the check to the write: a cancel lands before both or after both.
    let mut db = s.store.db.lock().unwrap();
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate).map_err(|e| e.to_string())?;
    let stored: Option<String> = tx
        .query_row("SELECT status FROM ai_run WHERE id=?1", [run_id], |r| r.get(0))
        .optional()
        .map_err(|e| e.to_string())?;
    if stored.is_some_and(|st| st == "canceled") {
        (status, waiting_ref, waiting, error, answer) = ("canceled", String::new(), "null".into(), String::new(), None);
    }
    if let Some(text) = answer {
        append_message(&tx, thread_id, run_id, "assistant", &text, &state.ui_blocks).map_err(|e| e.1)?;
    }
    tx.execute(
        "UPDATE ai_run SET status=?2, waiting_ref=?3, waiting_json=?4, error=?5, turns=?6, input_tokens=?7, \
         output_tokens=?8, cost_micros=?9, messages_json=?10, ended_ms=?11 WHERE id=?1",
        params![
            run_id,
            status,
            waiting_ref,
            waiting,
            error,
            state.turns as i64,
            state.input_tokens as i64,
            state.output_tokens as i64,
            state.cost_micros as i64,
            messages,
            now_ms(),
        ],
    )
    .map_err(|e| e.to_string())?;
    tx.commit().map_err(|e| e.to_string())
}

/// Queues run `run_id` in `thread_id` with the user's `text`. One run at a time: 409 while any other
/// run of the thread is queued, running, or waits for an answer or an approval, which a new run would
/// branch off. `close` names the waiting run this one continues, with what it waited on.
fn queue_run(
    s: &State,
    thread_id: &str,
    run_id: &str,
    trigger: &str,
    text: &str,
    close: Option<(&str, &str)>,
) -> ApiResult<i64> {
    let now = now_ms();
    let db = s.store.db.lock().unwrap();
    db.execute_batch("BEGIN IMMEDIATE").map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let tx: ApiResult<i64> = (|| {
        let active: Option<String> = db
            .query_row(
                "SELECT status FROM ai_run WHERE thread_id=?1 AND id<>?2 \
                 AND status IN ('queued', 'running', 'waiting_user', 'waiting_approval') \
                 ORDER BY status IN ('queued', 'running') DESC LIMIT 1",
                params![thread_id, close.map_or("", |c| c.0)],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        if let Some(status) = active {
            let why = match status.as_str() {
                "waiting_user" => "the thread's run waits for your answer: reply to it or cancel it",
                "waiting_approval" => "the thread's run waits for an approval: cancel it to send a new message",
                _ => "thread already has a running AI run",
            };
            return Err(err(StatusCode::CONFLICT, why));
        }
        if let Some((prev, expected_ref)) = close {
            let n = db
                .execute(
                    "UPDATE ai_run SET status='completed' WHERE id=?1 AND status IN ('waiting_user', 'waiting_approval') AND waiting_ref=?2",
                    params![prev, expected_ref],
                )
                .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            if n == 0 {
                return Err(err(StatusCode::CONFLICT, "the run is no longer waiting on that"));
            }
        }
        let mut mid = 0;
        if !text.is_empty() {
            let next_seq: i64 = db
                .query_row("SELECT COALESCE(MAX(seq), 0) + 1 FROM ai_message WHERE thread_id=?1", [thread_id], |r| {
                    r.get(0)
                })
                .unwrap_or(1);
            db.execute(
                "INSERT INTO ai_message (thread_id, seq, run_id, role, text, blocks_json, created_ms)
                 VALUES (?1, ?2, ?3, 'user', ?4, '[]', ?5)",
                params![thread_id, next_seq, run_id, text, now],
            )
            .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            mid = db.last_insert_rowid();
        }
        let _ = db.execute("UPDATE ai_thread SET updated_ms=?2 WHERE id=?1", params![thread_id, now]);
        db.execute(
            "INSERT INTO ai_run (id, thread_id, trigger, status, started_ms) VALUES (?1, ?2, ?3, 'queued', ?4)",
            params![run_id, thread_id, trigger, now],
        )
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        Ok(mid)
    })();
    match tx {
        Ok(mid) => {
            if let Err(e) = db.execute_batch("COMMIT") {
                let _ = db.execute_batch("ROLLBACK");
                return Err(err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()));
            }
            Ok(mid)
        }
        Err(e) => {
            let _ = db.execute_batch("ROLLBACK");
            Err(e)
        }
    }
}

fn safe_run_id(run_id: &str) -> ApiResult<()> {
    if run_id.starts_with("run_") && run_id.len() <= 40 && run_id.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        Ok(())
    } else {
        Err(err(StatusCode::BAD_REQUEST, "bad run id"))
    }
}

/// A new user message: queues and starts a run (the run id and token come from VSERV).
pub fn post_message(
    s: &Arc<State>,
    mcp: Arc<dyn crate::mcp::McpTransport>,
    p: &Principal,
    thread_id: &str,
    req: &PostMessageReq,
    start: RunStart,
) -> ApiResult<Value> {
    p.need("view")?;
    safe_run_id(&start.run_id)?;
    let thread = load_thread(s, thread_id)?;
    ensure_thread_owner(p, &thread)?;
    let text = req.text.trim();
    if text.is_empty() {
        return Err(err(StatusCode::BAD_REQUEST, "text is required"));
    }
    if text.len() > 8000 {
        return Err(err(StatusCode::BAD_REQUEST, "text exceeds 8000 bytes"));
    }
    let mut canonical: Vec<CanonicalMsg> = latest_run(s, thread_id)
        .and_then(|(_, mjson)| serde_json::from_str::<Vec<CanonicalMsg>>(&mjson).ok())
        .unwrap_or_default();
    let card_first = canonical.is_empty();
    canonical.push(CanonicalMsg::User { text: virca_ai::wrap_untrusted_data("user_message", text) });
    let msg_id = queue_run(s, thread_id, &start.run_id, "user", text, None)?;
    let profile = req.profile.as_deref().map(str::trim).filter(|x| !x.is_empty()).map(str::to_string);
    let run_id = start.run_id.clone();
    spawn_thread_run(s.clone(), mcp, thread_id.to_string(), thread.owner, start, canonical, profile, card_first);
    Ok(json!({"run_id": run_id, "message_id": msg_id, "status": "running"}))
}

/// The owner's answer to an `ask_user` interrupt: closes the waiting run and starts a new one.
pub fn reply_interrupt(
    s: &Arc<State>,
    mcp: Arc<dyn crate::mcp::McpTransport>,
    p: &Principal,
    thread_id: &str,
    req: &InterruptReplyReq,
    start: RunStart,
) -> ApiResult<Value> {
    p.need("view")?;
    safe_run_id(&start.run_id)?;
    let thread = load_thread(s, thread_id)?;
    ensure_thread_owner(p, &thread)?;
    let answer = req.answer.trim();
    if answer.is_empty() {
        return Err(err(StatusCode::BAD_REQUEST, "answer is required"));
    }
    let (prev_run, prev_msgs_json) =
        latest_run(s, thread_id).ok_or_else(|| err(StatusCode::CONFLICT, "no active run waiting for user input"))?;
    let expected_ref = format!("interrupt:{}", req.interrupt_id.trim());
    if prev_run.status != "waiting_user" || prev_run.waiting_ref != expected_ref {
        return Err(err(StatusCode::CONFLICT, "run is not waiting on that interrupt_id"));
    }
    let mut canonical: Vec<CanonicalMsg> = serde_json::from_str(&prev_msgs_json).unwrap_or_default();
    canonical.push(CanonicalMsg::User {
        text: format!(
            "User replied to ask_user ({}):\n{}",
            req.interrupt_id.trim(),
            virca_ai::wrap_untrusted_data("user_interrupt_reply", answer)
        ),
    });
    let msg_id =
        queue_run(s, thread_id, &start.run_id, "interrupt_reply", answer, Some((&prev_run.id, &expected_ref)))?;
    let profile = requested_profile(s, &prev_run.id);
    let run_id = start.run_id.clone();
    spawn_thread_run(s.clone(), mcp, thread_id.to_string(), thread.owner, start, canonical, profile, false);
    Ok(json!({"run_id": run_id, "message_id": msg_id, "status": "running"}))
}

/// The profile the user picked for a run (carried by every resume of it), if any.
fn requested_profile(s: &State, run_id: &str) -> Option<String> {
    let db = s.store.db.lock().unwrap();
    db.query_row("SELECT requested_profile FROM ai_run WHERE id=?1", [run_id], |r| r.get::<_, String>(0))
        .ok()
        .filter(|p| !p.is_empty())
}

/// Cancels a run left waiting although its thread went on to a newer run (an earlier VPILOT let a
/// message pass it), so it cannot resume beside the newer one. Idempotent; runs when pilot.db opens.
pub fn supersede_orphaned_waits(db: &rusqlite::Connection) -> rusqlite::Result<usize> {
    db.execute(
        "UPDATE ai_run SET status='canceled', waiting_ref='', waiting_json='null', error='superseded by a newer run',
             ended_ms=CASE WHEN ended_ms=0 THEN started_ms ELSE ended_ms END
         WHERE status IN ('waiting_user', 'waiting_approval')
           AND EXISTS (SELECT 1 FROM ai_run n WHERE n.thread_id=ai_run.thread_id
                       AND (n.started_ms > ai_run.started_ms
                            OR (n.started_ms = ai_run.started_ms AND n.rowid > ai_run.rowid)))",
        [],
    )
}

/// Marks runs a previous VPILOT left `queued`/`running` as failed (on start). Idempotent.
pub fn abandon_open_runs(s: &State) -> usize {
    let now = now_ms();
    let db = s.store.db.lock().unwrap();
    db.execute(
        "UPDATE ai_run
         SET status='failed',
             error=CASE WHEN error='' THEN 'interrupted by a VPILOT restart' ELSE error END,
             ended_ms=CASE WHEN ended_ms=0 THEN ?1 ELSE ended_ms END
         WHERE status IN ('queued', 'running')",
        [now],
    )
    .unwrap_or(0)
}

/// A run waiting on an approval or deploy request: VSERV, which keeps those, decides when it resumes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WaitingRun {
    pub run_id: String,
    pub thread_id: String,
    pub owner: String,
    pub waiting_ref: String,
    /// When it started waiting.
    pub since_ms: i64,
}

pub fn waiting_runs(s: &State) -> Vec<WaitingRun> {
    let db = s.store.db.lock().unwrap();
    let Ok(mut st) = db.prepare(
        "SELECT r.id, r.thread_id, t.owner, r.waiting_ref, r.started_ms, r.ended_ms
         FROM ai_run r JOIN ai_thread t ON t.id = r.thread_id
         WHERE r.status='waiting_approval' ORDER BY r.started_ms ASC LIMIT 200",
    ) else {
        return Vec::new();
    };
    st.query_map([], |r| {
        let (started, ended): (i64, i64) = (r.get(4)?, r.get(5)?);
        Ok(WaitingRun {
            run_id: r.get(0)?,
            thread_id: r.get(1)?,
            owner: r.get(2)?,
            waiting_ref: r.get(3)?,
            since_ms: if ended > 0 { ended } else { started },
        })
    })
    .map(|it| it.flatten().collect())
    .unwrap_or_default()
}

/// A run's stored status; empty when there is no such run or it cannot be read.
pub fn run_status(s: &State, run_id: &str) -> String {
    load_run(s, run_id).map_or_else(|_| String::new(), |(run, _)| run.status)
}

/// Ends a waiting run (timed out, or its owner can no longer act).
pub fn fail_waiting(s: &State, run_id: &str, reason: &str) {
    let _ = s.store.db.lock().unwrap().execute(
        "UPDATE ai_run SET status='failed', error=?2, ended_ms=?3 WHERE id=?1 AND status='waiting_approval'",
        params![run_id, reason, now_ms()],
    );
}

/// Resumes a run whose approval or deploy request was decided (`outcome` says how).
pub fn resume_waiting(
    s: &Arc<State>,
    mcp: Arc<dyn crate::mcp::McpTransport>,
    prev_run_id: &str,
    outcome: &str,
    start: RunStart,
) -> ApiResult<Value> {
    safe_run_id(&start.run_id)?;
    let (prev, prev_msgs_json) = load_run(s, prev_run_id)?;
    let thread = load_thread(s, &prev.thread_id)?;
    queue_run(s, &prev.thread_id, &start.run_id, "approval_resume", "", Some((&prev.id, &prev.waiting_ref)))?;
    let mut canonical: Vec<CanonicalMsg> = serde_json::from_str(&prev_msgs_json).unwrap_or_default();
    canonical.push(CanonicalMsg::User {
        text: format!(
            "Resumed after {}: {outcome}. Continue and report the final result to the user.",
            prev.waiting_ref
        ),
    });
    let profile = requested_profile(s, &prev.id);
    let run_id = start.run_id.clone();
    spawn_thread_run(s.clone(), mcp, prev.thread_id.clone(), thread.owner, start, canonical, profile, false);
    Ok(json!({"run_id": run_id, "status": "running"}))
}

pub fn cancel_run(s: &State, p: &Principal, run_id: &str) -> ApiResult<Value> {
    p.need("view")?;
    let (run, _) = load_run(s, run_id)?;
    let thread = load_thread(s, &run.thread_id)?;
    ensure_thread_access(p, &thread)?;
    // Stored first, whatever the hub says: it also tracks paused runs, and a signal alone would
    // leave one waiting and resumable.
    s.store
        .db
        .lock()
        .unwrap()
        .execute(
            "UPDATE ai_run SET status='canceled', ended_ms=?2, waiting_ref='', waiting_json='null' \
             WHERE id=?1 AND status IN ('queued', 'running', 'waiting_user', 'waiting_approval')",
            params![run_id, now_ms()],
        )
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    stream::hub().cancel(run_id);
    Ok(json!({ "run_id": run_id, "status": "canceled" }))
}

/// A run's events after `last_event_id`, for VSERV's SSE stream.
pub fn run_events(
    s: &State,
    p: &Principal,
    run_id: &str,
    last_event_id: u64,
) -> ApiResult<tokio::sync::mpsc::UnboundedReceiver<virca_ai::SequencedRunEvent>> {
    p.need("view")?;
    let (run, _) = load_run(s, run_id)?;
    let thread = load_thread(s, &run.thread_id)?;
    ensure_thread_access(p, &thread)?;
    let fallback = terminal_event(&run);
    Ok(stream::events_for_run(run_id.to_string(), last_event_id, fallback))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_waiting_run_blocks_new_messages_until_it_is_canceled_or_answered() {
        let s = State::for_test();
        let kim = Principal::for_test(&s, "kim", "operator", false);
        let t = create_thread(&s, &kim, &serde_json::from_value(json!({})).unwrap()).unwrap();
        let tid = t["thread"]["id"].as_str().unwrap().to_string();
        let insert = |id: &str, status: &str, started_ms: i64| {
            let db = s.store.db.lock().unwrap();
            db.execute(
                "INSERT INTO ai_run (id, thread_id, trigger, status, started_ms, waiting_ref)
                 VALUES (?1, ?2, 'message', ?3, ?4, 'approval:a1')",
                params![id, tid, status, started_ms],
            )
            .unwrap();
        };
        let status_of = |id: &str| load_run(&s, id).unwrap().0.status;
        for (n, status) in ["queued", "running", "waiting_user", "waiting_approval"].into_iter().enumerate() {
            let (id, next) = (format!("run_{n}"), format!("run_{n}_next"));
            insert(&id, status, now_ms() + 1_000 * (n as i64 + 1));
            let e = queue_run(&s, &tid, &next, "message", "hi", None).unwrap_err();
            assert_eq!(e.0, StatusCode::CONFLICT, "{status}: {}", e.1);
            // A waiting run is also tracked by the hub until it drops out of its memory.
            stream::hub().register_run(&id);
            cancel_run(&s, &kim, &id).unwrap();
            assert_eq!(status_of(&id), "canceled", "{status}");
            queue_run(&s, &tid, &next, "message", "hi", None).unwrap();
            s.store.db.lock().unwrap().execute("UPDATE ai_run SET status='completed' WHERE id=?1", [&next]).unwrap();
        }
        // Any waiting run blocks, not only the newest one.
        insert("run_old", "waiting_user", 0);
        let e = queue_run(&s, &tid, "run_after", "message", "hi", None).unwrap_err();
        assert_eq!(e.0, StatusCode::CONFLICT, "{}", e.1);
    }

    #[test]
    fn a_stale_waiting_run_is_superseded_and_never_resumes_beside_a_newer_one() {
        let s = State::for_test();
        let kim = Principal::for_test(&s, "kim", "operator", false);
        let t = create_thread(&s, &kim, &serde_json::from_value(json!({})).unwrap()).unwrap();
        let tid = t["thread"]["id"].as_str().unwrap().to_string();
        for (id, status, waiting_ref, started) in
            [("run_old", "waiting_approval", "approval:a1", 1), ("run_new", "waiting_user", "interrupt:q", 2)]
        {
            let db = s.store.db.lock().unwrap();
            db.execute(
                "INSERT INTO ai_run (id, thread_id, status, waiting_ref, started_ms) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![id, tid, status, waiting_ref, started],
            )
            .unwrap();
        }
        // The older run cannot continue while the newer one waits.
        let e = queue_run(&s, &tid, "run_resume", "approval_resume", "", Some(("run_old", "approval:a1"))).unwrap_err();
        assert_eq!(e.0, StatusCode::CONFLICT, "{}", e.1);

        assert_eq!(supersede_orphaned_waits(&s.store.db.lock().unwrap()).unwrap(), 1);
        assert!(waiting_runs(&s).is_empty());
        let old = load_run(&s, "run_old").unwrap().0;
        assert_eq!((old.status.as_str(), old.waiting_ref.as_str()), ("canceled", ""));
        assert_eq!(load_run(&s, "run_new").unwrap().0.status, "waiting_user", "the newest one keeps waiting");
        assert_eq!(supersede_orphaned_waits(&s.store.db.lock().unwrap()).unwrap(), 0, "once");
    }

    #[tokio::test]
    async fn a_run_canceled_while_it_waited_is_reported_canceled_to_a_reconnect() {
        let s = State::for_test();
        let kim = Principal::for_test(&s, "kim", "operator", false);
        let t = create_thread(&s, &kim, &serde_json::from_value(json!({})).unwrap()).unwrap();
        let tid = t["thread"]["id"].as_str().unwrap().to_string();
        let waiting = serde_json::to_string(&PauseReason::WaitingApproval { target: "approval:a1".into() }).unwrap();
        s.store
            .db
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO ai_run (id, thread_id, status, waiting_ref, waiting_json, started_ms)
                 VALUES ('run_paused_then_canceled', ?1, 'waiting_approval', 'approval:a1', ?2, 1)",
                params![tid, waiting],
            )
            .unwrap();
        stream::hub().register_run("run_paused_then_canceled");
        announce_end(&s, "run_paused_then_canceled", "unused");
        cancel_run(&s, &kim, "run_paused_then_canceled").unwrap();
        let run = load_run(&s, "run_paused_then_canceled").unwrap().0;
        assert_eq!((run.waiting_ref.as_str(), run.waiting), ("", Value::Null));

        // From the start, and from after the pause the client already saw.
        for (last_id, seq) in [(0, 2), (1, 2)] {
            let mut events = run_events(&s, &kim, "run_paused_then_canceled", last_id).unwrap();
            let ev = events.recv().await.unwrap();
            assert!(matches!(&ev.data, RunEvent::RunDone { status, .. } if status == "canceled"), "{:?}", ev.data);
            assert_eq!(ev.seq, seq);
            assert!(events.recv().await.is_none());
        }
    }

    #[tokio::test]
    async fn a_run_whose_answer_cannot_be_stored_is_failed_and_reported_not_completed() {
        let s = State::for_test();
        let kim = Principal::for_test(&s, "kim", "operator", false);
        let t = create_thread(&s, &kim, &serde_json::from_value(json!({})).unwrap()).unwrap();
        let tid = t["thread"]["id"].as_str().unwrap().to_string();
        {
            let db = s.store.db.lock().unwrap();
            db.execute(
                "INSERT INTO ai_run (id, thread_id, status, started_ms) VALUES ('run_unstorable', ?1, 'running', 1)",
                [&tid],
            )
            .unwrap();
            db.execute_batch("DROP TABLE ai_message").unwrap();
        }
        stream::hub().register_run("run_unstorable");
        let state = RuntimeState {
            messages: Vec::new(),
            turns: 1,
            input_tokens: 0,
            output_tokens: 0,
            cost_micros: 0,
            last_provider: String::new(),
            last_model: String::new(),
            ui_blocks: Vec::new(),
        };
        finish_run(&s, &tid, "run_unstorable", RunOutcome::CompletedText { text: "done".into(), state });
        let run = load_run(&s, "run_unstorable").unwrap().0;
        assert_eq!(run.status, "failed", "no completed run without its answer: {}", run.error);
        let mut events = run_events_of("run_unstorable");
        assert!(matches!(events.recv().await.unwrap().data, RunEvent::RunError { .. }));
    }

    fn run_events_of(run_id: &str) -> tokio::sync::mpsc::UnboundedReceiver<virca_ai::SequencedRunEvent> {
        stream::events_for_run(run_id.to_string(), 0, None)
    }
}
