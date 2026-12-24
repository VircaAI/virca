// SPDX-License-Identifier: AGPL-3.0-only

//! Multi-turn interactive conversation state machine (`Thread -> Run -> Turn`):
//! `ai_thread`, `ai_message`, and `ai_run` SQLite storage, streaming execution via `AgentRuntime`,
//! `WaitingUserInput` (`ask_user`) interrupt reply & resume, and cooperative cancellation (`L4`).

use std::sync::{Arc, RwLock};

use axum::http::StatusCode;
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use virca_ai::{
    AgentRuntime, BoxFuture, CanonicalMsg, PauseReason, RunEvent, RunHooks, RunOutcome, RuntimeConfig, RuntimeState,
    TurnSnapshot, UiBlockEnvelope,
};
use virca_proto::now_ms;

use crate::ai::bridge::{VservLlmClient, VservToolExecutor};
use crate::ai::context::{build_turn0_context_card, ContextFocus};
use crate::ai::stream;
use crate::api::{err, ApiResult};
use crate::api_ops::Principal;
use crate::registry::State;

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

fn latest_run(s: &State, thread_id: &str) -> Option<(AiRun, String)> {
    let id: String = {
        let db = s.store.db.lock().unwrap();
        db.query_row("SELECT id FROM ai_run WHERE thread_id=?1 ORDER BY started_ms DESC LIMIT 1", [thread_id], |r| {
            r.get(0)
        })
        .optional()
        .ok()
        .flatten()?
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

fn append_message(
    s: &State,
    thread_id: &str,
    run_id: &str,
    role: &str,
    text: &str,
    blocks: &[UiBlockEnvelope],
) -> ApiResult<i64> {
    let now = now_ms();
    let bjson = serde_json::to_string(blocks).unwrap_or_else(|_| "[]".into());
    let db = s.store.db.lock().unwrap();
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

struct ThreadRunHooks {
    state: Arc<State>,
    run_id: String,
    /// The run token this run acts with (deleted when the run ends).
    token: String,
    principal: Arc<RwLock<Principal>>,
    trace_meta: crate::ai::trace_store::TraceRunMeta,
}

/// Whether a thread run may still act, checked before every model turn and every tool call: not
/// canceled, and its owner can still act. Returns the owner's principal as it stands now.
pub(crate) fn thread_run_principal(s: &State, run_id: &str, owner: &str) -> Result<Principal, String> {
    let stored_canceled = {
        let db = s.store.db.lock().unwrap();
        db.query_row("SELECT status FROM ai_run WHERE id=?1", [run_id], |r| r.get::<_, String>(0))
            .optional()
            .ok()
            .flatten()
            .is_some_and(|st| st == "canceled")
    };
    if stored_canceled || stream::hub().is_canceled(run_id) {
        return Err("run canceled".into());
    }
    let now = now_ms();
    let u = s
        .store
        .user(owner)
        .ok()
        .flatten()
        .filter(|u| u.can_act(now))
        .ok_or_else(|| format!("{owner} is not an active VIRCA user"))?;
    let perms = s.store.perms_of(&u.role);
    Ok(Principal::user(u.username, u.role, perms).for_model())
}

impl RunHooks for ThreadRunHooks {
    fn before_turn<'a>(&'a self, _turn: u32) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            *self.principal.write().unwrap() = crate::run_token::principal(&self.state, &self.token)?;
            Ok(())
        })
    }

    fn on_turn_complete<'a>(&'a self, snap: TurnSnapshot<'a>) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let actor = self.principal.read().unwrap().mcp_audit_actor();
            crate::ai::trace_store::record_turn(&self.state, &self.trace_meta, &actor, &snap);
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
        stream::hub().publish(&self.run_id, event);
    }

    fn is_canceled(&self) -> bool {
        stream::hub().is_canceled(&self.run_id)
    }
}

/// The task route interactive threads run under (`ai.route.ask_interactive`).
const TASK: &str = "ask_interactive";

fn spawn_thread_run(
    s: Arc<State>,
    thread_id: String,
    run_id: String,
    owner: String,
    initial_p: Principal,
    messages: Vec<CanonicalMsg>,
    profile: Option<String>,
) {
    let cancel_rx = stream::hub().register_run(&run_id);
    let rendered = crate::ai::prompt_store::compose_for_task(&s, "work_interactive");
    let requested = profile.clone().unwrap_or_default();
    // (profile name, provider, model) the run starts on.
    let resolved = match crate::ai::profiles::resolve_profile_override(&s, Some(TASK), profile.as_deref(), None) {
        Ok(r) => (r.name, r.provider.as_str().to_string(), r.model),
        // A profile the user picked never silently falls back to another provider.
        Err(e) if profile.is_some() => {
            let reason = format!("ai profile '{requested}' is not available: {e}");
            let mjson = virca_ai::serialize_checkpoint_messages(&messages, virca_ai::MAX_CHECKPOINT_BYTES);
            {
                let db = s.store.db.lock().unwrap();
                let _ = db.execute(
                    "UPDATE ai_run SET status='failed', requested_profile=?2, error=?3, messages_json=?4, ended_ms=?5 WHERE id=?1",
                    params![run_id, requested, reason, mjson, now_ms()],
                );
            }
            stream::hub().publish(&run_id, RunEvent::RunError { run_id: run_id.clone(), message: reason });
            return;
        }
        Err(_) => ("default".into(), crate::ai::provider(&s).as_str().to_string(), crate::ai::model(&s)),
    };

    {
        let db = s.store.db.lock().unwrap();
        let _ = db.execute(
            "UPDATE ai_run SET status='running', profile=?2, requested_profile=?3, prompt_id=?4, prompt_hash=?5 WHERE id=?1",
            params![run_id, resolved.0, requested, rendered.prompt_id, rendered.prompt_sha256],
        );
    }
    stream::hub().publish(
        &run_id,
        RunEvent::RunStatus {
            run_id: run_id.clone(),
            status: "running".into(),
            profile: resolved.0.clone(),
            model: resolved.2.clone(),
        },
    );

    tokio::spawn(async move {
        let shared_p = Arc::new(RwLock::new(initial_p.for_model()));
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
        let llm = VservLlmClient {
            state: s.clone(),
            consumer: "ask".into(),
            ref_id: format!("thread:{thread_id}"),
            requester: owner.clone(),
            task: Some(TASK.into()),
            profile,
            cancel: Some(cancel_rx),
        };
        let held = match crate::run_token::Held::issue(
            &s,
            crate::run_token::RunRef::Thread { run_id: &run_id, owner: &owner },
            crate::mcp::TaskToolPolicy::Full,
        ) {
            Ok(h) => h,
            Err(e) => {
                let _ = s.store.db.lock().unwrap().execute(
                    "UPDATE ai_run SET status='failed', error=?2, ended_ms=?3 WHERE id=?1",
                    params![run_id, format!("could not issue a run token: {e:#}"), now_ms()],
                );
                return;
            }
        };
        let executor = VservToolExecutor {
            state: s.clone(),
            principal: shared_p.clone(),
            policy: crate::mcp::TaskToolPolicy::Full,
            completion_tools: &[],
            interactive_tools: true,
            interceptor: None,
            guard: Some({
                let (s, token) = (s.clone(), held.token.clone());
                Arc::new(move || crate::run_token::principal(&s, &token))
            }),
        };
        let hooks = ThreadRunHooks {
            state: s.clone(),
            run_id: run_id.clone(),
            token: held.token.clone(),
            principal: shared_p,
            trace_meta: crate::ai::trace_store::TraceRunMeta {
                run_id: run_id.clone(),
                consumer: "interactive".into(),
                owner: owner.clone(),
                prompt_id: rendered.prompt_id.clone(),
                prompt_hash: rendered.prompt_sha256.clone(),
            },
        };

        let outcome = AgentRuntime::run(&rendered.system, init_state, &cfg, &llm, &executor, &hooks).await;
        let now = now_ms();
        match outcome {
            RunOutcome::CompletedText { text, state } => {
                let _ = append_message(&s, &thread_id, &run_id, "assistant", &text, &state.ui_blocks);
                let mjson = virca_ai::serialize_checkpoint_messages(&state.messages, virca_ai::MAX_CHECKPOINT_BYTES);
                let db = s.store.db.lock().unwrap();
                let _ = db.execute(
                    "UPDATE ai_run SET status='completed', turns=?2, input_tokens=?3, output_tokens=?4, cost_micros=?5, messages_json=?6, ended_ms=?7 WHERE id=?1",
                    params![run_id, state.turns as i64, state.input_tokens as i64, state.output_tokens as i64, state.cost_micros as i64, mjson, now],
                );
            }
            RunOutcome::CompletedByTool { state } => {
                let _ = append_message(&s, &thread_id, &run_id, "assistant", "", &state.ui_blocks);
                let mjson = virca_ai::serialize_checkpoint_messages(&state.messages, virca_ai::MAX_CHECKPOINT_BYTES);
                let db = s.store.db.lock().unwrap();
                let _ = db.execute(
                    "UPDATE ai_run SET status='completed', turns=?2, input_tokens=?3, output_tokens=?4, cost_micros=?5, messages_json=?6, ended_ms=?7 WHERE id=?1",
                    params![run_id, state.turns as i64, state.input_tokens as i64, state.output_tokens as i64, state.cost_micros as i64, mjson, now],
                );
            }
            RunOutcome::Paused { reason, state } => {
                let (status, waiting_ref) = match &reason {
                    PauseReason::WaitingApproval { target } => ("waiting_approval", target.clone()),
                    PauseReason::WaitingUserInput { interrupt_id, .. } => {
                        ("waiting_user", format!("interrupt:{interrupt_id}"))
                    }
                };
                if !state.ui_blocks.is_empty() {
                    let _ = append_message(&s, &thread_id, &run_id, "assistant", "", &state.ui_blocks);
                }
                let mjson = virca_ai::serialize_checkpoint_messages(&state.messages, virca_ai::MAX_CHECKPOINT_BYTES);
                let wjson = serde_json::to_string(&reason).unwrap_or_else(|_| "null".into());
                let db = s.store.db.lock().unwrap();
                let _ = db.execute(
                    "UPDATE ai_run SET status=?2, waiting_ref=?3, waiting_json=?4, turns=?5, input_tokens=?6, output_tokens=?7, cost_micros=?8, messages_json=?9, ended_ms=?10 WHERE id=?1",
                    params![run_id, status, waiting_ref, wjson, state.turns as i64, state.input_tokens as i64, state.output_tokens as i64, state.cost_micros as i64, mjson, now],
                );
            }
            RunOutcome::Canceled { state } => {
                let mjson = virca_ai::serialize_checkpoint_messages(&state.messages, virca_ai::MAX_CHECKPOINT_BYTES);
                let db = s.store.db.lock().unwrap();
                let _ = db.execute(
                    "UPDATE ai_run SET status='canceled', turns=?2, input_tokens=?3, output_tokens=?4, cost_micros=?5, messages_json=?6, ended_ms=?7 WHERE id=?1",
                    params![run_id, state.turns as i64, state.input_tokens as i64, state.output_tokens as i64, state.cost_micros as i64, mjson, now],
                );
            }
            RunOutcome::Failed { reason, state, .. } => {
                let mjson = virca_ai::serialize_checkpoint_messages(&state.messages, virca_ai::MAX_CHECKPOINT_BYTES);
                let db = s.store.db.lock().unwrap();
                let _ = db.execute(
                    "UPDATE ai_run SET status='failed', error=?2, turns=?3, input_tokens=?4, output_tokens=?5, cost_micros=?6, messages_json=?7, ended_ms=?8 WHERE id=?1",
                    params![run_id, reason, state.turns as i64, state.input_tokens as i64, state.output_tokens as i64, state.cost_micros as i64, mjson, now],
                );
            }
        }
    });
}

pub fn post_message(s: Arc<State>, p: &Principal, thread_id: &str, req: &PostMessageReq) -> ApiResult<Value> {
    p.need("view")?;
    let thread = load_thread(&s, thread_id)?;
    ensure_thread_owner(p, &thread)?;
    if !crate::ai::profiles::ai_enabled(&s) {
        return Err(err(StatusCode::SERVICE_UNAVAILABLE, crate::ai::profiles::AI_DISABLED));
    }
    let text = req.text.trim();
    if text.is_empty() {
        return Err(err(StatusCode::BAD_REQUEST, "text is required"));
    }
    if text.len() > 8000 {
        return Err(err(StatusCode::BAD_REQUEST, "text exceeds 8000 bytes"));
    }

    // Reconstruct canonical history from latest run (if any) before claiming single-flight.
    let mut canonical: Vec<CanonicalMsg> = latest_run(&s, thread_id)
        .and_then(|(_, mjson)| serde_json::from_str::<Vec<CanonicalMsg>>(&mjson).ok())
        .unwrap_or_default();
    if canonical.is_empty() {
        let card = build_turn0_context_card(&s, p, ContextFocus::Ask { source: "interactive" });
        canonical.push(CanonicalMsg::User {
            text: format!("{card}\n\n{}", virca_ai::wrap_untrusted_data("user_message", text)),
        });
    } else {
        canonical.push(CanonicalMsg::User { text: virca_ai::wrap_untrusted_data("user_message", text) });
    }

    let run_id = format!("run_{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
    let now = now_ms();
    // Atomic Single-Flight per thread: reject with 409 CONFLICT if another run is already queued/running,
    // without inserting a stray user message.
    let msg_id = {
        let db = s.store.db.lock().unwrap();
        db.execute_batch("BEGIN IMMEDIATE").map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        let tx_res: ApiResult<i64> = (|| {
            let active: Option<String> = db
                .query_row(
                    "SELECT id FROM ai_run WHERE thread_id=?1 AND status IN ('queued', 'running') LIMIT 1",
                    [thread_id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            if active.is_some() {
                return Err(err(StatusCode::CONFLICT, "thread already has a running AI run"));
            }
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
            let mid = db.last_insert_rowid();
            let _ = db.execute("UPDATE ai_thread SET updated_ms=?2 WHERE id=?1", params![thread_id, now]);
            db.execute(
                "INSERT INTO ai_run (id, thread_id, trigger, status, started_ms) VALUES (?1, ?2, 'user', 'queued', ?3)",
                params![run_id, thread_id, now],
            )
            .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            Ok(mid)
        })();
        match tx_res {
            Ok(mid) => {
                if let Err(e) = db.execute_batch("COMMIT") {
                    let _ = db.execute_batch("ROLLBACK");
                    return Err(err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()));
                }
                mid
            }
            Err(e) => {
                let _ = db.execute_batch("ROLLBACK");
                return Err(e);
            }
        }
    };

    let profile = req.profile.as_deref().map(str::trim).filter(|x| !x.is_empty()).map(str::to_string);
    spawn_thread_run(s, thread_id.to_string(), run_id.clone(), thread.owner, p.clone(), canonical, profile);

    Ok(json!({
        "run_id": run_id,
        "message_id": msg_id,
        "status": "running",
    }))
}

pub fn reply_interrupt(s: Arc<State>, p: &Principal, thread_id: &str, req: &InterruptReplyReq) -> ApiResult<Value> {
    p.need("view")?;
    let thread = load_thread(&s, thread_id)?;
    ensure_thread_owner(p, &thread)?;
    if !crate::ai::profiles::ai_enabled(&s) {
        return Err(err(StatusCode::SERVICE_UNAVAILABLE, crate::ai::profiles::AI_DISABLED));
    }
    let answer = req.answer.trim();
    if answer.is_empty() {
        return Err(err(StatusCode::BAD_REQUEST, "answer is required"));
    }

    let (prev_run, prev_msgs_json) =
        latest_run(&s, thread_id).ok_or_else(|| err(StatusCode::CONFLICT, "no active run waiting for user input"))?;
    let expected_ref = format!("interrupt:{}", req.interrupt_id.trim());
    if prev_run.status != "waiting_user" || prev_run.waiting_ref != expected_ref {
        return Err(err(StatusCode::CONFLICT, "run is not waiting on that interrupt_id"));
    }

    let mut canonical: Vec<CanonicalMsg> = serde_json::from_str(&prev_msgs_json).unwrap_or_default();
    // Inject user's answer cleanly as a User follow-up (the ask_user ToolResult was already paired in canonical).
    canonical.push(CanonicalMsg::User {
        text: format!(
            "User replied to ask_user ({}):\n{}",
            req.interrupt_id.trim(),
            virca_ai::wrap_untrusted_data("user_interrupt_reply", answer)
        ),
    });

    let run_id = format!("run_{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
    let now = now_ms();
    let msg_id = {
        let db = s.store.db.lock().unwrap();
        db.execute_batch("BEGIN IMMEDIATE").map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        let tx_res: ApiResult<i64> = (|| {
            let active: Option<String> = db
                .query_row(
                    "SELECT id FROM ai_run WHERE thread_id=?1 AND status IN ('queued', 'running') LIMIT 1",
                    [thread_id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            if active.is_some() {
                return Err(err(StatusCode::CONFLICT, "thread already has a running AI run"));
            }
            let updated = db
                .execute(
                    "UPDATE ai_run SET status='completed' WHERE id=?1 AND status='waiting_user' AND waiting_ref=?2",
                    params![prev_run.id, expected_ref],
                )
                .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            if updated == 0 {
                return Err(err(StatusCode::CONFLICT, "run is no longer waiting on that interrupt_id"));
            }
            let next_seq: i64 = db
                .query_row("SELECT COALESCE(MAX(seq), 0) + 1 FROM ai_message WHERE thread_id=?1", [thread_id], |r| {
                    r.get(0)
                })
                .unwrap_or(1);
            db.execute(
                "INSERT INTO ai_message (thread_id, seq, run_id, role, text, blocks_json, created_ms)
                 VALUES (?1, ?2, ?3, 'user', ?4, '[]', ?5)",
                params![thread_id, next_seq, run_id, answer, now],
            )
            .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            let mid = db.last_insert_rowid();
            let _ = db.execute("UPDATE ai_thread SET updated_ms=?2 WHERE id=?1", params![thread_id, now]);
            db.execute(
                "INSERT INTO ai_run (id, thread_id, trigger, status, started_ms) VALUES (?1, ?2, 'interrupt_reply', 'queued', ?3)",
                params![run_id, thread_id, now],
            )
            .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            Ok(mid)
        })();
        match tx_res {
            Ok(mid) => {
                if let Err(e) = db.execute_batch("COMMIT") {
                    let _ = db.execute_batch("ROLLBACK");
                    return Err(err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()));
                }
                mid
            }
            Err(e) => {
                let _ = db.execute_batch("ROLLBACK");
                return Err(e);
            }
        }
    };

    let profile = requested_profile(&s, &prev_run.id);
    spawn_thread_run(s, thread_id.to_string(), run_id.clone(), thread.owner, p.clone(), canonical, profile);

    Ok(json!({
        "run_id": run_id,
        "message_id": msg_id,
        "status": "running",
    }))
}

/// The profile the user picked for a run (carried by every resume of it), if any.
fn requested_profile(s: &State, run_id: &str) -> Option<String> {
    let db = s.store.db.lock().unwrap();
    db.query_row("SELECT requested_profile FROM ai_run WHERE id=?1", [run_id], |r| r.get::<_, String>(0))
        .ok()
        .filter(|p| !p.is_empty())
}

/// Marks orphaned in-flight `ai_run` rows (`queued`/`running`) from a previous `vserv` process
/// as `failed` on startup. Idempotent.
pub fn abandon_open_runs(s: &State) -> usize {
    let now = now_ms();
    let db = s.store.db.lock().unwrap();
    db.execute(
        "UPDATE ai_run
         SET status='failed',
             error=CASE WHEN error='' THEN 'interrupted by server restart' ELSE error END,
             ended_ms=CASE WHEN ended_ms=0 THEN ?1 ELSE ended_ms END
         WHERE status IN ('queued', 'running')",
        [now],
    )
    .unwrap_or(0)
}

/// Sweeps `ai_run` rows paused in `waiting_approval` and automatically resumes them when their
/// approval or deploy target has completed (or fails them on timeout / inactive owner). Idempotent.
pub fn sweep_waiting_runs(s: Arc<State>) -> usize {
    let now = now_ms();
    let wait_timeout_hours = crate::ai::ask_wait_timeout_hours(&s);
    type Waiting = (String, String, String, String, i64, i64, String);
    let waiting: Vec<Waiting> = {
        let db = s.store.db.lock().unwrap();
        let mut stmt = match db.prepare(
            "SELECT id, thread_id, waiting_ref, messages_json, started_ms, ended_ms, requested_profile
             FROM ai_run WHERE status='waiting_approval' ORDER BY started_ms ASC LIMIT 200",
        ) {
            Ok(st) => st,
            Err(_) => return 0,
        };
        stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)))
            .ok()
            .map(|it| it.flatten().collect())
            .unwrap_or_default()
    };

    let mut resumed = 0usize;
    for (prev_run_id, thread_id, waiting_ref, prev_msgs_json, started_ms, ended_ms, requested) in waiting {
        let Some(outcome) = crate::ask::wait_outcome(&s, &waiting_ref) else {
            let wait_since = if ended_ms > 0 { ended_ms } else { started_ms };
            if wait_timeout_hours > 0
                && now.saturating_sub(wait_since) > (wait_timeout_hours as i64).saturating_mul(3_600_000)
            {
                let db = s.store.db.lock().unwrap();
                let _ = db.execute(
                    "UPDATE ai_run SET status='failed', error=?2, ended_ms=?3 WHERE id=?1 AND status='waiting_approval'",
                    params![prev_run_id, format!("timed out waiting for {waiting_ref}"), now],
                );
            }
            continue;
        };

        let Ok(thread) = load_thread(&s, &thread_id) else {
            continue;
        };
        let active_user = s.store.user(&thread.owner).ok().flatten().filter(|u| u.can_act(now));
        let Some(u) = active_user else {
            let db = s.store.db.lock().unwrap();
            let _ = db.execute(
                "UPDATE ai_run SET status='failed', error=?2, ended_ms=?3 WHERE id=?1 AND status='waiting_approval'",
                params![prev_run_id, format!("{} is not an active VIRCA user", thread.owner), now],
            );
            continue;
        };

        let new_run_id = format!("run_{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
        let claimed = {
            let db = s.store.db.lock().unwrap();
            if db.execute_batch("BEGIN IMMEDIATE").is_err() {
                continue;
            }
            let res: rusqlite::Result<bool> = (|| {
                let active: Option<String> = db
                    .query_row(
                        "SELECT id FROM ai_run WHERE thread_id=?1 AND status IN ('queued', 'running') LIMIT 1",
                        [&thread_id],
                        |r| r.get(0),
                    )
                    .optional()?;
                if active.is_some() {
                    return Ok(false);
                }
                let updated = db.execute(
                    "UPDATE ai_run SET status='completed' WHERE id=?1 AND status='waiting_approval'",
                    [&prev_run_id],
                )?;
                if updated == 0 {
                    return Ok(false);
                }
                db.execute(
                    "INSERT INTO ai_run (id, thread_id, trigger, status, started_ms)
                     VALUES (?1, ?2, 'approval_resume', 'queued', ?3)",
                    params![new_run_id, thread_id, now],
                )?;
                Ok(true)
            })();
            match res {
                Ok(true) if db.execute_batch("COMMIT").is_ok() => true,
                _ => {
                    let _ = db.execute_batch("ROLLBACK");
                    false
                }
            }
        };
        if !claimed {
            continue;
        }

        let mut canonical: Vec<CanonicalMsg> = serde_json::from_str(&prev_msgs_json).unwrap_or_default();
        canonical.push(CanonicalMsg::User {
            text: format!("Resumed after {waiting_ref}: {outcome}. Continue and report the final result to the user."),
        });
        let perms = s.store.perms_of(&u.role);
        let principal = Principal::user(u.username, u.role, perms);
        spawn_thread_run(
            s.clone(),
            thread_id,
            new_run_id,
            thread.owner,
            principal,
            canonical,
            Some(requested).filter(|p| !p.is_empty()),
        );
        resumed += 1;
    }
    resumed
}

pub fn cancel_run(s: &State, p: &Principal, run_id: &str) -> ApiResult<Value> {
    p.need("view")?;
    let (run, _) = load_run(s, run_id)?;
    let thread = load_thread(s, &run.thread_id)?;
    ensure_thread_access(p, &thread)?;
    let signaled = stream::hub().cancel(run_id);
    if !signaled && matches!(run.status.as_str(), "queued" | "running" | "waiting_user" | "waiting_approval") {
        let db = s.store.db.lock().unwrap();
        let _ = db.execute("UPDATE ai_run SET status='canceled', ended_ms=?2 WHERE id=?1", params![run_id, now_ms()]);
    }
    Ok(json!({ "run_id": run_id, "status": "canceled" }))
}

pub fn stream_run(
    s: &State,
    p: &Principal,
    run_id: &str,
    last_event_id: u64,
) -> ApiResult<
    axum::response::sse::Sse<
        tokio_stream::wrappers::UnboundedReceiverStream<Result<axum::response::sse::Event, std::convert::Infallible>>,
    >,
> {
    p.need("view")?;
    let (run, _) = load_run(s, run_id)?;
    let thread = load_thread(s, &run.thread_id)?;
    ensure_thread_access(p, &thread)?;
    let fallback = match run.status.as_str() {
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
    };
    Ok(stream::sse_for_run(run_id.to_string(), last_event_id, fallback))
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::time::Duration;

    use super::*;

    fn read_req(c: &mut std::net::TcpStream) -> String {
        let mut buf = vec![0u8; 65536];
        let mut req = String::new();
        loop {
            let n = c.read(&mut buf).unwrap();
            if n == 0 {
                break;
            }
            req.push_str(&String::from_utf8_lossy(&buf[..n]));
            if let Some(i) = req.find("\r\n\r\n") {
                let len: usize = req
                    .lines()
                    .find_map(|l| {
                        l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse().unwrap())
                    })
                    .unwrap_or(0);
                if req.len() >= i + 4 + len {
                    break;
                }
            }
        }
        req
    }

    /// A mock SSE server that sends `head` on the first connection, then holds it open until the
    /// test says `done`. Returns the base URL, a `sent` signal, the `done` sender and the handle.
    #[allow(clippy::type_complexity)]
    fn held_sse(
        head: &'static str,
    ) -> (String, std::sync::mpsc::Receiver<()>, std::sync::mpsc::Sender<()>, std::thread::JoinHandle<()>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let (sent_tx, sent_rx) = std::sync::mpsc::channel();
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        let h = std::thread::spawn(move || {
            let (mut c, _) = listener.accept().unwrap();
            let _ = read_req(&mut c);
            let _ = c.write_all(head.as_bytes());
            let _ = c.flush();
            let _ = sent_tx.send(());
            let _ = done_rx.recv();
        });
        (base, sent_rx, done_tx, h)
    }

    async fn wait_sent(sent: std::sync::mpsc::Receiver<()>) {
        tokio::task::spawn_blocking(move || sent.recv_timeout(Duration::from_secs(10)))
            .await
            .unwrap()
            .expect("the run reached the mock LLM");
    }

    #[tokio::test]
    async fn a_posted_profile_picks_the_model_and_the_interactive_prompt() {
        crate::secrets::init_for_test();
        let s = Arc::new(State::for_test());
        s.store.create_user("alice", "h", "admin", 0).unwrap();
        let alice = Principal::for_test(&s, "alice", "admin", false);
        let head = "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\n\r\n";
        let (base, sent, done, srv) = held_sse(head);
        let admin = Principal::for_test(&s, "alice", "admin", false);
        let b = crate::ai::profiles::ProfileUpsert {
            provider: "openai".into(),
            model: "gpt-5-mini".into(),
            base_url: base,
            // Not the tier ask_interactive routes to: only the posted name can pick it.
            tier: Some("fast".into()),
            ..Default::default()
        };
        crate::ai::profiles::upsert_profile(&s, &admin, "local", &b).unwrap();

        let created = create_thread(&s, &alice, &CreateThreadReq::default()).unwrap();
        let tid = created["thread"]["id"].as_str().unwrap().to_string();
        let req = PostMessageReq { text: "hi".into(), profile: Some("local".into()) };
        let run_id = post_message(s.clone(), &alice, &tid, &req).unwrap()["run_id"].as_str().unwrap().to_string();
        wait_sent(sent).await;
        let (run, _) = load_run(&s, &run_id).unwrap();
        assert_eq!((run.profile.as_str(), run.prompt_id.as_str()), ("local", "work_interactive"));
        cancel_run(&s, &alice, &run_id).unwrap();
        done.send(()).unwrap();
        srv.join().unwrap();
    }

    /// A waiting_approval run on a fresh thread, paused on a deploy request that is now deployed.
    fn seed_deployed_wait(s: &State, alice: &Principal, dr_id: &str, requested_profile: &str) -> String {
        let now = now_ms();
        let dr = crate::requests::DeployRequest {
            id: dr_id.into(),
            name: "sys".into(),
            os: "linux".into(),
            version: 1,
            base_version: 0,
            action_group: "default".into(),
            purpose: "test".into(),
            severity: "normal".into(),
            requester: "alice".into(),
            assignees: vec!["admin".into()],
            assign_reason: "test".into(),
            function_request: String::new(),
            bundle: String::new(),
            file_sha256: String::new(),
            status: "pending".into(),
            created_ms: now,
            decided_by: String::new(),
            decided_ms: 0,
            note: String::new(),
        };
        s.store.put_deploy_request(&dr).unwrap();
        let tid =
            create_thread(s, alice, &CreateThreadReq::default()).unwrap()["thread"]["id"].as_str().unwrap().to_string();
        let msgs = serde_json::to_string(&vec![CanonicalMsg::User { text: "Deploy sys v1".into() }]).unwrap();
        s.store
            .db
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO ai_run (id, thread_id, trigger, status, waiting_ref, messages_json, requested_profile, started_ms, ended_ms)
                 VALUES (?1, ?2, 'user', 'waiting_approval', ?3, ?4, ?5, ?6, ?6)",
                params![format!("run_wait_{dr_id}"), tid, format!("deploy:{dr_id}"), msgs, requested_profile, now - 60_000],
            )
            .unwrap();
        assert!(s.store.decide_deploy_request(dr_id, "deployed", "admin", "ok", now).unwrap());
        tid
    }

    async fn settled_run(s: &State, tid: &str, not: &str) -> AiRun {
        for _ in 0..100 {
            if let Some((r, _)) = latest_run(s, tid) {
                if r.id != not && matches!(r.status.as_str(), "completed" | "failed" | "waiting_user") {
                    return r;
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("no settled run on {tid}");
    }

    #[tokio::test]
    async fn a_picked_profile_survives_interrupt_and_approval_resumes() {
        crate::secrets::init_for_test();
        let s = Arc::new(State::for_test());
        s.store.create_user("alice", "h", "admin", 0).unwrap();
        let alice = Principal::for_test(&s, "alice", "admin", false);
        // The shared default provider has no key: a resume that fell back to it would fail.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let srv = std::thread::spawn(move || {
            let ask = "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"tc\",\"function\":{\"name\":\"ask_user\",\"arguments\":\"{\\\"question\\\":\\\"Go?\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\ndata: [DONE]\n\n";
            let done =
                "data: {\"choices\":[{\"delta\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n";
            for sse in [ask, done, done] {
                let (mut c, _) = listener.accept().unwrap();
                let _ = read_req(&mut c);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ncontent-length: {}\r\n\r\n{sse}",
                    sse.len()
                );
                c.write_all(resp.as_bytes()).unwrap();
            }
        });
        let b = crate::ai::profiles::ProfileUpsert {
            provider: "openai".into(),
            model: "llama3".into(),
            base_url: base,
            tier: Some("fast".into()),
            ..Default::default()
        };
        crate::ai::profiles::upsert_profile(&s, &alice, "local", &b).unwrap();

        // A reply to ask_user resumes on the profile the user picked.
        let tid = create_thread(&s, &alice, &CreateThreadReq::default()).unwrap()["thread"]["id"]
            .as_str()
            .unwrap()
            .to_string();
        let req = PostMessageReq { text: "hi".into(), profile: Some("local".into()) };
        let run1 = post_message(s.clone(), &alice, &tid, &req).unwrap()["run_id"].as_str().unwrap().to_string();
        let r1 = settled_run(&s, &tid, "").await;
        assert_eq!((r1.id.as_str(), r1.status.as_str()), (run1.as_str(), "waiting_user"), "{}", r1.error);
        let interrupt_id = r1.waiting_ref.strip_prefix("interrupt:").unwrap().to_string();
        let reply = InterruptReplyReq { interrupt_id, answer: "Yes".into() };
        reply_interrupt(s.clone(), &alice, &tid, &reply).unwrap();
        let r2 = settled_run(&s, &tid, &run1).await;
        assert_eq!((r2.status.as_str(), r2.profile.as_str()), ("completed", "local"), "{}", r2.error);
        assert_eq!(requested_profile(&s, &r2.id).as_deref(), Some("local"));

        // So does an approval resume; a picked profile that is gone fails the resume instead of
        // routing to another provider.
        let kept = seed_deployed_wait(&s, &alice, "dr_keep", "local");
        let gone = seed_deployed_wait(&s, &alice, "dr_gone", "deleted");
        assert_eq!(sweep_waiting_runs(s.clone()), 2);
        let r3 = settled_run(&s, &kept, "run_wait_dr_keep").await;
        assert_eq!((r3.status.as_str(), r3.profile.as_str()), ("completed", "local"), "{}", r3.error);
        let r4 = settled_run(&s, &gone, "run_wait_dr_gone").await;
        assert_eq!(r4.status, "failed");
        assert!(r4.error.contains("ai profile 'deleted' is not available"), "{}", r4.error);
        srv.join().unwrap();
    }

    #[tokio::test]
    async fn sse_streaming_deltas_ask_user_interrupt_resume_and_dual_messenger_rendering() {
        crate::secrets::init_for_test();
        let s = Arc::new(State::for_test());
        s.store.create_user("alice", "h", "admin", 0).unwrap();
        let alice = Principal::for_test(&s, "alice", "admin", false);

        // Mock OpenAI SSE server:
        // Req 1: calls emit_table + ask_user (pauses with waiting_user)
        // Req 2 (after interrupt-reply): streams text deltas "Hello " + "from SSE!"
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let srv = std::thread::spawn(move || {
            // Request 1: SSE tool calls (emit_table + ask_user)
            let (mut c1, _) = listener.accept().unwrap();
            let _ = read_req(&mut c1);
            let sse1 = concat!(
                "data: {\"model\":\"gpt-4o\",\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"tc_tbl\",\"type\":\"function\",\"function\":{\"name\":\"emit_table\",\"arguments\":\"{\\\"title\\\":\\\"Disk\\\",\\\"columns\\\":[\\\"Host\\\",\\\"Use\\\"],\\\"rows\\\":[[\\\"web-1\\\",\\\"88%\\\"]]}\"}}]},\"finish_reason\":null}]}\n\n",
                "data: {\"model\":\"gpt-4o\",\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":1,\"id\":\"tc_ask\",\"type\":\"function\",\"function\":{\"name\":\"ask_user\",\"arguments\":\"{\\\"question\\\":\\\"Proceed with cleanup?\\\",\\\"options\\\":[\\\"Yes\\\",\\\"No\\\"]}\"}}]},\"finish_reason\":\"tool_calls\"}],\"usage\":{\"prompt_tokens\":80,\"completion_tokens\":25}}\n\n",
                "data: [DONE]\n\n"
            );
            let resp1 = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ncontent-length: {}\r\n\r\n{sse1}",
                sse1.len()
            );
            c1.write_all(resp1.as_bytes()).unwrap();

            // Request 2: SSE text deltas
            let (mut c2, _) = listener.accept().unwrap();
            let _ = read_req(&mut c2);
            let sse2 = concat!(
                "data: {\"model\":\"gpt-4o\",\"choices\":[{\"delta\":{\"content\":\"Hello \"},\"finish_reason\":null}]}\n\n",
                "data: {\"model\":\"gpt-4o\",\"choices\":[{\"delta\":{\"content\":\"from SSE!\"},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":110,\"completion_tokens\":10}}\n\n",
                "data: [DONE]\n\n"
            );
            let resp2 = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ncontent-length: {}\r\n\r\n{sse2}",
                sse2.len()
            );
            c2.write_all(resp2.as_bytes()).unwrap();
        });

        s.store.set_setting("llm.provider", "openai", "alice", 1).unwrap();
        s.store.set_setting("llm.base_url", &base, "alice", 1).unwrap();

        let created = create_thread(
            &s,
            &alice,
            &CreateThreadReq { title: "Disk check".into(), external_ref: "slack:C1:1.0".into(), host: None },
        )
        .unwrap();
        let tid = created["thread"]["id"].as_str().unwrap().to_string();

        let posted =
            post_message(s.clone(), &alice, &tid, &PostMessageReq { text: "Check disk".into(), profile: None })
                .unwrap();
        let run1_id = posted["run_id"].as_str().unwrap().to_string();

        // Wait for run1 to reach waiting_user
        let mut interrupt_id = String::new();
        for _ in 0..50 {
            let (r, _) = load_run(&s, &run1_id).unwrap();
            if r.status == "waiting_user" {
                interrupt_id = r.waiting_ref.strip_prefix("interrupt:").unwrap().to_string();
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(!interrupt_id.is_empty(), "run1 should pause in waiting_user");

        // Verify UiBlocks (Table + Clarification) were persisted and render cleanly in both Slack & Telegram.
        let tview = get_thread(&s, &alice, &tid).unwrap();
        let msgs = tview["messages"].as_array().unwrap();
        let assistant_blocks: Vec<UiBlockEnvelope> = serde_json::from_value(msgs[1]["blocks"].clone()).unwrap();
        assert_eq!(assistant_blocks.len(), 2);

        let slack_pro = virca_ai::render::slack::render_slack_messages(
            "Disk check",
            &assistant_blocks,
            &[],
            virca_ai::render::slack::SlackCapabilities { native_ai_blocks: true },
            None,
        );
        assert!(slack_pro[0].blocks.iter().any(|b| b["type"] == "table"));
        assert!(slack_pro[0].blocks.iter().any(|b| b["type"] == "actions"));

        let tg = virca_ai::render::telegram::render_telegram_messages("Disk check", &assistant_blocks, &[], None);
        assert!(tg[0].text_html.contains("<pre>"));
        assert_eq!(tg[0].inline_keyboard.len(), 2);
        assert!(tg[0].inline_keyboard[0][0].callback_data.len() <= 64);

        // Reply to ask_user interrupt -> run2 streams deltas & completes.
        let resumed =
            reply_interrupt(s.clone(), &alice, &tid, &InterruptReplyReq { interrupt_id, answer: "Yes".into() })
                .unwrap();
        let run2_id = resumed["run_id"].as_str().unwrap().to_string();

        for _ in 0..50 {
            let (r, _) = load_run(&s, &run2_id).unwrap();
            if r.status == "completed" {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let (r2, _) = load_run(&s, &run2_id).unwrap();
        assert_eq!(r2.status, "completed");

        // Verify Last-Event-ID replay buffer captured both streamed TextDeltas and RunDone.
        let (replay, _, done) = stream::hub().subscribe(&run2_id, 0).expect("run2 in hub");
        assert!(done);
        let deltas: String = replay
            .iter()
            .filter_map(|e| match &e.data {
                RunEvent::TextDelta { delta, .. } => Some(delta.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(deltas, "Hello from SSE!");
        let (partial, _, _) = stream::hub().subscribe(&run2_id, 2).expect("partial replay");
        assert!(partial.iter().all(|e| e.seq > 2));

        srv.join().unwrap();
    }

    #[tokio::test]
    async fn mid_stream_cancellation_stops_run_promptly() {
        crate::secrets::init_for_test();
        let s = Arc::new(State::for_test());
        s.store.create_user("alice", "h", "admin", 0).unwrap();
        let alice = Principal::for_test(&s, "alice", "admin", false);

        // Mock SSE server that sends one delta then holds the connection open.
        let head = "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\n\r\ndata: {\"model\":\"gpt-4o\",\"choices\":[{\"delta\":{\"content\":\"Starting...\"},\"finish_reason\":null}]}\n\n";
        let (base, sent, done, srv) = held_sse(head);

        s.store.set_setting("llm.provider", "openai", "alice", 1).unwrap();
        s.store.set_setting("llm.base_url", &base, "alice", 1).unwrap();

        let created = create_thread(&s, &alice, &CreateThreadReq::default()).unwrap();
        let tid = created["thread"]["id"].as_str().unwrap().to_string();
        let posted =
            post_message(s.clone(), &alice, &tid, &PostMessageReq { text: "Long task".into(), profile: None }).unwrap();
        let run_id = posted["run_id"].as_str().unwrap().to_string();

        // Cancel once the first delta has streamed in, so the cancel lands mid-stream.
        wait_sent(sent).await;
        for _ in 0..200 {
            let (seen, _, _) = stream::hub().subscribe(&run_id, 0).expect("run in hub");
            if seen.iter().any(|e| matches!(e.data, RunEvent::TextDelta { .. })) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        cancel_run(&s, &alice, &run_id).unwrap();

        let mut final_status = String::new();
        for _ in 0..40 {
            let (r, _) = load_run(&s, &run_id).unwrap();
            if r.status == "canceled" {
                final_status = r.status;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(final_status, "canceled");
        done.send(()).unwrap();
        srv.join().unwrap();
    }

    #[tokio::test]
    async fn single_flight_rejects_concurrent_post_with_409_conflict() {
        crate::secrets::init_for_test();
        let s = Arc::new(State::for_test());
        s.store.create_user("alice", "h", "admin", 0).unwrap();
        let alice = Principal::for_test(&s, "alice", "admin", false);

        // Mock SSE server that holds run1 open while a second post_message arrives.
        let head = "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\n\r\ndata: {\"model\":\"gpt-4o\",\"choices\":[{\"delta\":{\"content\":\"Working...\"},\"finish_reason\":null}]}\n\n";
        let (base, sent, done, srv) = held_sse(head);

        s.store.set_setting("llm.provider", "openai", "alice", 1).unwrap();
        s.store.set_setting("llm.base_url", &base, "alice", 1).unwrap();

        let created = create_thread(&s, &alice, &CreateThreadReq::default()).unwrap();
        let tid = created["thread"]["id"].as_str().unwrap().to_string();
        let first =
            post_message(s.clone(), &alice, &tid, &PostMessageReq { text: "First".into(), profile: None }).unwrap();
        let run1_id = first["run_id"].as_str().unwrap().to_string();

        // Second concurrent message on the same thread must fail with 409 CONFLICT and leave no stray message.
        let dup = post_message(s.clone(), &alice, &tid, &PostMessageReq { text: "Concurrent".into(), profile: None });
        let err = dup.unwrap_err();
        assert_eq!(err.0, StatusCode::CONFLICT, "expected 409 CONFLICT, got {err:?}");

        let msgs = load_messages(&s, &tid).unwrap();
        assert_eq!(msgs.len(), 1, "rejected concurrent message must not persist into ai_message");
        assert_eq!(msgs[0].text, "First");

        wait_sent(sent).await;
        cancel_run(&s, &alice, &run1_id).unwrap();
        done.send(()).unwrap();
        srv.join().unwrap();
    }

    #[test]
    fn abandon_open_runs_marks_orphaned_running_runs_failed_idempotently() {
        let s = State::for_test();
        s.store.create_user("alice", "h", "admin", 0).unwrap();
        let alice = Principal::for_test(&s, "alice", "admin", false);
        let created = create_thread(&s, &alice, &CreateThreadReq::default()).unwrap();
        let tid = created["thread"]["id"].as_str().unwrap().to_string();
        let now = now_ms();
        {
            let db = s.store.db.lock().unwrap();
            db.execute(
                "INSERT INTO ai_run (id, thread_id, trigger, status, started_ms) VALUES ('run_orphan_1', ?1, 'user', 'running', ?2)",
                params![tid, now],
            )
            .unwrap();
            db.execute(
                "INSERT INTO ai_run (id, thread_id, trigger, status, started_ms) VALUES ('run_wait_1', ?1, 'user', 'waiting_approval', ?2)",
                params![tid, now],
            )
            .unwrap();
        }

        assert_eq!(abandon_open_runs(&s), 1);
        let (r1, _) = load_run(&s, "run_orphan_1").unwrap();
        assert_eq!(r1.status, "failed");
        assert_eq!(r1.error, "interrupted by server restart");
        assert!(r1.ended_ms > 0);

        // waiting_approval must NOT be clobbered on restart.
        let (r2, _) = load_run(&s, "run_wait_1").unwrap();
        assert_eq!(r2.status, "waiting_approval");

        // Second call is idempotent.
        assert_eq!(abandon_open_runs(&s), 0);
    }

    #[tokio::test]
    async fn sweep_waiting_runs_auto_resumes_after_deploy_approval_and_records_trace() {
        crate::secrets::init_for_test();
        let s = Arc::new(State::for_test());
        s.store.create_user("alice", "h", "admin", 0).unwrap();
        let alice = Principal::for_test(&s, "alice", "admin", false);

        // Seed a pending deploy request in SQLite and a waiting_approval ai_run referencing it.
        let now = now_ms();
        let dr = crate::requests::DeployRequest {
            id: "dr_resume_01".into(),
            name: "sys".into(),
            os: "linux".into(),
            version: 1,
            base_version: 0,
            action_group: "default".into(),
            purpose: "test".into(),
            severity: "normal".into(),
            requester: "alice".into(),
            assignees: vec!["admin".into()],
            assign_reason: "test".into(),
            function_request: String::new(),
            bundle: String::new(),
            file_sha256: String::new(),
            status: "pending".into(),
            created_ms: now,
            decided_by: String::new(),
            decided_ms: 0,
            note: String::new(),
        };
        s.store.put_deploy_request(&dr).unwrap();

        let created =
            create_thread(&s, &alice, &CreateThreadReq { title: "Deploy check".into(), ..Default::default() }).unwrap();
        let tid = created["thread"]["id"].as_str().unwrap().to_string();
        let initial_msgs = serde_json::to_string(&vec![CanonicalMsg::User { text: "Deploy sys v1".into() }]).unwrap();
        {
            let db = s.store.db.lock().unwrap();
            db.execute(
                "INSERT INTO ai_run (id, thread_id, trigger, status, waiting_ref, waiting_json, messages_json, started_ms, ended_ms)
                 VALUES ('run_wait_dr', ?1, 'user', 'waiting_approval', 'deploy:dr_resume_01', '{\"reason\":\"waiting_approval\",\"target\":\"deploy:dr_resume_01\"}', ?2, ?3, ?3)",
                // Started well before the resumed run, so `latest_run` never ties on the same ms.
                params![tid, initial_msgs, now - 60_000],
            )
            .unwrap();
        }

        // While still pending, sweep must do nothing.
        assert_eq!(sweep_waiting_runs(s.clone()), 0);

        // Mock OpenAI SSE server for the resumed run.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let srv = std::thread::spawn(move || {
            let (mut c, _) = listener.accept().unwrap();
            let req = read_req(&mut c);
            let sse = concat!(
                "data: {\"model\":\"gpt-4o\",\"choices\":[{\"delta\":{\"content\":\"Deploy completed.\"},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":60,\"completion_tokens\":8}}\n\n",
                "data: [DONE]\n\n"
            );
            let resp = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ncontent-length: {}\r\n\r\n{sse}",
                sse.len()
            );
            c.write_all(resp.as_bytes()).unwrap();
            req
        });
        s.store.set_setting("llm.provider", "openai", "alice", 1).unwrap();
        s.store.set_setting("llm.base_url", &base, "alice", 1).unwrap();

        // Mark deploy request deployed and trigger sweep_waiting_runs.
        assert!(s.store.decide_deploy_request("dr_resume_01", "deployed", "admin", "ok", now + 100).unwrap());
        assert_eq!(sweep_waiting_runs(s.clone()), 1);
        // Immediate second sweep must be idempotent (0 resumed).
        assert_eq!(sweep_waiting_runs(s.clone()), 0);

        let (prev, _) = load_run(&s, "run_wait_dr").unwrap();
        assert_eq!(prev.status, "completed");

        // Wait for the resumed run to complete.
        let mut resumed_id = String::new();
        for _ in 0..50 {
            if let Some((r, _)) = latest_run(&s, &tid) {
                if r.id != "run_wait_dr" && r.status == "completed" {
                    resumed_id = r.id;
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(!resumed_id.is_empty(), "resumed run should complete automatically");

        let req_body = srv.join().unwrap();
        assert!(req_body.contains("deploy:dr_resume_01") && req_body.contains("deployed"));

        // Verify per-turn trace was recorded for the resumed interactive run.
        let trace = crate::ai::trace_store::get_run_trace(&s, &alice, &resumed_id).unwrap();
        assert_eq!(trace["summary"]["turns"], 1);
        assert_eq!(trace["consumer"], "interactive");
        assert_eq!(trace["otel_attributes"]["gen_ai.system"], "openai");
    }

    /// P0-8: a thread runs with its owner's roles, so only the owner may post to it or answer its
    /// interrupts; an admin with settings.manage may read it but not run it.
    #[tokio::test]
    async fn only_the_thread_owner_can_run_it_even_against_settings_manage() {
        let s = Arc::new(State::for_test());
        s.store.create_user("alice", "h", "operator", 0).unwrap();
        s.store.create_user("boss", "h", "admin", 0).unwrap();
        let alice = Principal::for_test(&s, "alice", "operator", false);
        let boss = Principal::for_test(&s, "boss", "admin", false);
        assert!(boss.has("settings.manage"));
        let created =
            create_thread(&s, &alice, &CreateThreadReq { title: "t".into(), external_ref: String::new(), host: None })
                .unwrap();
        let tid = created["thread"]["id"].as_str().unwrap().to_string();

        assert!(get_thread(&s, &boss, &tid).is_ok(), "an admin may read the thread");
        s.store.set_setting("ai.enabled", "false", "boss", 1).unwrap();
        let e =
            post_message(s.clone(), &alice, &tid, &PostMessageReq { text: "hi".into(), profile: None }).unwrap_err();
        assert_eq!((e.0, e.1.as_str()), (StatusCode::SERVICE_UNAVAILABLE, crate::ai::profiles::AI_DISABLED));
        s.store.set_setting("ai.enabled", "true", "boss", 1).unwrap();
        let e =
            post_message(s.clone(), &boss, &tid, &PostMessageReq { text: "delete everything".into(), profile: None })
                .unwrap_err();
        assert_eq!(e.0, StatusCode::FORBIDDEN);
        let e = reply_interrupt(
            s.clone(),
            &boss,
            &tid,
            &InterruptReplyReq { interrupt_id: "int_x".into(), answer: "yes".into() },
        )
        .unwrap_err();
        assert_eq!(e.0, StatusCode::FORBIDDEN);
        let runs: i64 = s
            .store
            .db
            .lock()
            .unwrap()
            .query_row("SELECT COUNT(*) FROM ai_run WHERE thread_id=?1", [&tid], |r| r.get(0))
            .unwrap();
        assert_eq!(runs, 0, "no run was started for the non-owner");
        // The owner gets past the ownership check (409: nothing is waiting on that interrupt).
        let e = reply_interrupt(
            s.clone(),
            &alice,
            &tid,
            &InterruptReplyReq { interrupt_id: "int_x".into(), answer: "yes".into() },
        )
        .unwrap_err();
        assert_eq!(e.0, StatusCode::CONFLICT);
    }

    /// P0-8: a thread run's tool calls come from the model; with the owner's notify.connect it
    /// still cannot set or remove a credential, which a person can in the web form.
    #[tokio::test]
    async fn a_thread_tool_call_rechecks_cancel_and_owner_right_before_it_runs() {
        use virca_ai::ToolExecutor;
        let s = Arc::new(State::for_test());
        s.store.create_user("alice", "h", "admin", 0).unwrap();
        let run_id = "run_guard_1";
        let _rx = stream::hub().register_run(run_id);
        let shared = Arc::new(RwLock::new(Principal::for_test(&s, "alice", "admin", false).for_model()));
        let exec = VservToolExecutor {
            state: s.clone(),
            principal: shared,
            policy: crate::mcp::TaskToolPolicy::Full,
            completion_tools: &[],
            interactive_tools: true,
            interceptor: None,
            guard: Some({
                let s = s.clone();
                Arc::new(move || thread_run_principal(&s, run_id, "alice"))
            }),
        };
        let call = |name: &str| virca_ai::ToolCall {
            id: "t".into(),
            name: "create_action_group".into(),
            input: json!({"name": name, "os": "linux"}),
            provider_meta: None,
        };
        let has_group = |n: &str| s.store.groups().unwrap().iter().any(|g| g.name == n);

        // Demoted while the model was answering: the call runs with the owner's current roles.
        s.store.update_user("alice", None, Some("viewer"), None).unwrap();
        let out = exec.execute(&call("g-demoted")).await;
        assert!(out.is_error && out.content.contains("group.manage"), "{}", out.content);
        assert!(!has_group("g-demoted"));
        s.store.update_user("alice", None, Some("admin"), None).unwrap();
        assert!(!exec.execute(&call("g-ok")).await.is_error);
        assert!(has_group("g-ok"));
        // Disabled, then canceled: nothing runs.
        s.store.update_user("alice", None, None, Some(true)).unwrap();
        let out = exec.execute(&call("g-disabled")).await;
        assert!(out.is_error && out.content.contains("not an active"), "{}", out.content);
        s.store.update_user("alice", None, None, Some(false)).unwrap();
        stream::hub().cancel(run_id);
        let out = exec.execute(&call("g-canceled")).await;
        assert!(out.is_error && out.content.contains("canceled"), "{}", out.content);
        assert!(!has_group("g-disabled") && !has_group("g-canceled"));
        // A cancel stored for a run the hub no longer tracks counts too.
        assert!(thread_run_principal(&s, "run_guard_2", "alice").is_ok());
        {
            let db = s.store.db.lock().unwrap();
            db.execute("INSERT INTO ai_thread (id, owner, created_ms, updated_ms) VALUES ('t', 'alice', 1, 1)", [])
                .unwrap();
            db.execute("INSERT INTO ai_run (id, thread_id, trigger, status, started_ms) VALUES ('run_guard_2', 't', 'user', 'canceled', 1)", [])
                .unwrap();
        }
        assert!(thread_run_principal(&s, "run_guard_2", "alice").err().is_some_and(|e| e.contains("canceled")));
    }

    #[tokio::test]
    async fn a_thread_run_principal_is_model_driven_and_cannot_change_secrets() {
        crate::secrets::init_for_test();
        let s = Arc::new(State::for_test());
        s.store.create_user("alice", "h", "admin", 0).unwrap();
        let shared = Arc::new(RwLock::new(Principal::for_test(&s, "alice", "admin", false)));
        let token = crate::run_token::issue(
            &s,
            crate::run_token::RunRef::Thread { run_id: "run_p08", owner: "alice" },
            crate::mcp::TaskToolPolicy::Full,
            60_000,
        )
        .unwrap();
        let hooks = ThreadRunHooks {
            state: s.clone(),
            run_id: "run_p08".into(),
            token,
            principal: shared.clone(),
            trace_meta: crate::ai::trace_store::TraceRunMeta {
                run_id: "run_p08".into(),
                consumer: "interactive".into(),
                owner: "alice".into(),
                prompt_id: String::new(),
                prompt_hash: String::new(),
            },
        };
        hooks.before_turn(0).await.unwrap();
        let p = shared.read().unwrap().clone();
        assert!(p.model_driven() && p.has("notify.connect") && p.who() == "alice");

        let args = json!({"smtp": {"host": "mail.example.com", "port": 587, "tls": "starttls", "from": "v@example.com", "password": "hunter2"}});
        let e = crate::mcp::dispatch(&s, &p, "set_notify_connection", &args).await.unwrap_err();
        assert_eq!(e.0, StatusCode::FORBIDDEN);
        let e = crate::mcp::dispatch(&s, &p, "set_notify_connection", &json!({"smtp": {"remove_password": true}}))
            .await
            .unwrap_err();
        assert_eq!(e.0, StatusCode::FORBIDDEN);
        // The incident agent is model-driven too.
        let inc = Principal::for_test(&s, "alice", "admin", false).for_incident(1);
        assert_eq!(
            crate::mcp::dispatch(&s, &inc, "set_notify_connection", &args).await.unwrap_err().0,
            StatusCode::FORBIDDEN
        );
        // The same change from the person's own web form goes through.
        let web = Principal::for_test(&s, "alice", "admin", false);
        let b: crate::notify::ConnBody = serde_json::from_value(args).unwrap();
        assert!(crate::notify::set_connection(&s, &web, &b).is_ok());
    }
}
