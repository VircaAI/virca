// SPDX-License-Identifier: AGPL-3.0-only

//! The AI approver: an MCP token that decides run approvals in place of a person, at once and under
//! the same rules as people. VSERV owns it; a VPILOT only answers one completion (`approve_work`).
//!
//! - When a run request in its scope is made, the first step of the approval line is given to the
//!   AI approver's token (the step's people are kept to escalate to) and the request id goes into a
//!   bounded queue (`try_send`, so the request path never waits). The database stays the truth.
//! - One consumer, under the incident pipeline's supervisor (`ai_approver` task), takes each id,
//!   reads the request again, and decides it as the token: approve or reject with a reason, or defer.
//! - It escalates to the step's people (puts them back) when the severity is above the token's
//!   decide_max, the requester is the token itself, AI is off or no VPILOT answers, the model
//!   defers or fails, or the request waited longer than the timeout. Each outcome is kept in
//!   `ai_approval` and audited as `mcp:<token> (ai approver)`.
//! - On start, pending requests waiting for the AI approver are queued again; a sweep every 30 s
//!   queues any that a full queue dropped and escalates the ones past the timeout.

use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};

use axum::extract::State as AxState;
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use rusqlite::{params, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};
use virca_proto::now_ms;

use crate::api::{err, ApiResult, Auth};
use crate::api_ops::Principal;
use crate::registry::State;

pub const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS ai_approval (
  approval_id  TEXT PRIMARY KEY,
  token        TEXT NOT NULL,              -- the AI approver's MCP token (name, no mcp:)
  state        TEXT NOT NULL,              -- queued | running | approved | rejected | escalated
  reason       TEXT NOT NULL DEFAULT '',
  people       TEXT NOT NULL DEFAULT '[]', -- the step's assignees to escalate to (JSON list)
  created_ms   INTEGER NOT NULL,
  updated_ms   INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS ai_approval_state ON ai_approval(state, created_ms);
";

/// Who may change the AI approver (the settings writes are audited old -> new as settings).
pub const PERM: &str = "settings.manage";
pub const TASK: &str = "ai_approver";
const QUEUE: usize = 256;
const SWEEP_SEC: u64 = 30;
pub const DEFAULT_TIMEOUT_MIN: i64 = 10;

const K_ENABLED: &str = "ai_approver.enabled";
// Not "...token": a key named token is treated as a secret, and this is only a token name.
const K_TOKEN: &str = "ai_approver.run_as";
const K_SCOPE: &str = "ai_approver.scope";
const K_TIMEOUT: &str = "ai_approver.timeout_min";
const K_GUIDE: &str = "ai_approver.guide";

#[derive(Debug, Clone, Default, serde::Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Scope {
    /// Requesters by MCP token name (with or without `mcp:`).
    pub tokens: Vec<String>,
    /// Requesters by role.
    pub roles: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct Config {
    pub enabled: bool,
    pub token: String,
    pub scope: Scope,
    pub timeout_min: i64,
    pub guide: String,
}

pub fn config(s: &State) -> Config {
    let get = |k: &str| s.store.setting(k).ok().flatten().unwrap_or_default();
    Config {
        enabled: get(K_ENABLED) == "true",
        token: get(K_TOKEN),
        scope: serde_json::from_str(&get(K_SCOPE)).unwrap_or_default(),
        timeout_min: get(K_TIMEOUT).parse().unwrap_or(DEFAULT_TIMEOUT_MIN),
        guide: get(K_GUIDE),
    }
}

// ---- queue ---------------------------------------------------------------------------------------

static AI_APPROVALS: OnceLock<tokio::sync::mpsc::Sender<String>> = OnceLock::new();

/// Queues a request id for the consumer; never waits (a full or missing queue is caught by the sweep).
pub fn enqueue(id: &str) {
    if let Some(tx) = AI_APPROVALS.get() {
        if tx.try_send(id.to_string()).is_err() {
            tracing::warn!(target: "approval", id, "AI approver queue full; the sweep picks it up");
        }
    }
}

fn depth() -> usize {
    AI_APPROVALS.get().map(|tx| QUEUE - tx.capacity()).unwrap_or(0)
}

/// Starts the consumer (supervised: restarted when it ends or panics) and the sweep.
pub fn spawn(s: Arc<State>) {
    let (tx, rx) = tokio::sync::mpsc::channel::<String>(QUEUE);
    if AI_APPROVALS.set(tx).is_err() {
        return;
    }
    let rx = Arc::new(tokio::sync::Mutex::new(rx));
    let st = s.clone();
    crate::incidents::health::supervise(TASK, move || {
        let (s, rx) = (st.clone(), rx.clone());
        async move {
            let mut rx = rx.lock().await;
            while let Some(id) = rx.recv().await {
                let t0 = now_ms();
                let out = handle(&s, &id).await;
                let ms = (now_ms() - t0).max(0) as u64;
                crate::incidents::health::record(TASK, t0, ms, 1, out.err().as_deref());
                crate::incidents::health::in_flight(TASK, depth() as u64);
            }
        }
    });
    // On start and every 30 s: queue what waits for the AI approver (also what a full queue dropped).
    tokio::spawn(async move {
        loop {
            sweep(&s);
            tokio::time::sleep(std::time::Duration::from_secs(SWEEP_SEC)).await;
        }
    });
}

/// Queues every request still waiting for the AI approver, and escalates the ones past the timeout.
pub fn sweep(s: &State) -> usize {
    let c = config(s);
    let now = now_ms();
    let mut n = 0;
    for (id, created) in waiting(s) {
        if c.timeout_min > 0 && now - created > c.timeout_min * 60_000 {
            escalate(s, &id, &format!("no decision within {} min", c.timeout_min));
        } else {
            enqueue(&id);
            n += 1;
        }
    }
    n
}

fn waiting(s: &State) -> Vec<(String, i64)> {
    let db = s.store.db.lock().unwrap();
    let Ok(mut st) = db.prepare("SELECT approval_id, created_ms FROM ai_approval WHERE state IN ('queued','running')")
    else {
        return vec![];
    };
    st.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).map(|it| it.flatten().collect()).unwrap_or_default()
}

// ---- routing at request time ------------------------------------------------------------------------

/// Called when a run request is made: gives the first step to the AI approver when it is on, the
/// request is in its scope and its role covers the severity; otherwise records why a person decides.
pub fn route(s: &State, id: &str) {
    let c = config(s);
    if !c.enabled || c.token.is_empty() {
        return;
    }
    let Ok(Some(a)) = s.store.approval(id) else { return };
    if !in_scope(s, &c, &a.requester) {
        return;
    }
    let me = format!("mcp:{}", c.token);
    let people = a.stages.get(a.stage).map(|st| st.assignees.clone()).unwrap_or_else(|| a.assignees.clone());
    let now = now_ms();
    let record = |state: &str, reason: &str| {
        let _ = s.store.db.lock().unwrap().execute(
            "INSERT OR REPLACE INTO ai_approval (approval_id, token, state, reason, people, created_ms, updated_ms) VALUES (?1,?2,?3,?4,?5,?6,?6)",
            params![id, c.token, state, reason, serde_json::to_string(&people).unwrap_or_default(), now],
        );
    };
    if a.requester == me {
        record("escalated", "the requester is the AI approver itself");
        return;
    }
    let sev = actionbook::Severity::parse(&a.severity).unwrap_or_default();
    match token_perms(s, &c.token) {
        None => record("escalated", &format!("the AI approver token {} is not live", c.token)),
        Some(p) if !p.may_decide("run.approve", sev) => record(
            "escalated",
            &format!(
                "{} is above the AI approver's decide_max ({})",
                a.severity,
                p.decide_max.map(|m| m.as_str().to_string()).unwrap_or_else(|| "none".into())
            ),
        ),
        Some(_) => {
            let mut stages = a.stages.clone();
            if let Some(st) = stages.get_mut(a.stage) {
                st.assignees = vec![me.clone()];
                st.why = "AI approver".into();
            }
            if s.store.set_stages(id, &stages, a.stage, std::slice::from_ref(&me)).is_ok() {
                record("queued", "");
                enqueue(id);
            }
        }
    }
}

fn in_scope(s: &State, c: &Config, requester: &str) -> bool {
    let Some(tok) = requester.strip_prefix("mcp:") else { return false };
    if c.scope.tokens.is_empty() && c.scope.roles.is_empty() {
        return true;
    }
    if c.scope.tokens.iter().any(|t| t.trim().trim_start_matches("mcp:") == tok) {
        return true;
    }
    let role = s.store.mcp_tokens().ok().and_then(|v| v.into_iter().find(|t| t.name == tok)).map(|t| t.role);
    role.is_some_and(|r| crate::perms::split_roles(&r).iter().any(|x| c.scope.roles.contains(x)))
}

fn token_perms(s: &State, token: &str) -> Option<crate::perms::Perms> {
    let now = now_ms();
    let t = s.store.mcp_tokens().ok()?.into_iter().find(|t| t.name == token && s.store.token_live(t, now))?;
    Some(s.store.perms_of(&t.role))
}

fn principal(s: &State, token: &str) -> Option<Principal> {
    let now = now_ms();
    let t = s.store.mcp_tokens().ok()?.into_iter().find(|t| t.name == token && s.store.token_live(t, now))?;
    let perms = s.store.perms_of(&t.role);
    Some(Principal::mcp_token(t.name, t.role, perms))
}

fn row(s: &State, id: &str) -> Option<(String, String, Vec<String>)> {
    let db = s.store.db.lock().unwrap();
    db.query_row("SELECT token, state, people FROM ai_approval WHERE approval_id=?1", [id], |r| {
        Ok((r.get(0)?, r.get(1)?, serde_json::from_str(&r.get::<_, String>(2)?).unwrap_or_default()))
    })
    .optional()
    .ok()
    .flatten()
}

fn set_state(s: &State, id: &str, state: &str, reason: &str) {
    let _ = s.store.db.lock().unwrap().execute(
        "UPDATE ai_approval SET state=?2, reason=?3, updated_ms=?4 WHERE approval_id=?1",
        params![id, state, reason, now_ms()],
    );
}

/// Claims a queued request for deciding (`queued` -> `running`); false when someone else has it.
fn claim(s: &State, id: &str) -> bool {
    s.store
        .db
        .lock()
        .unwrap()
        .execute(
            "UPDATE ai_approval SET state='running', updated_ms=?2 WHERE approval_id=?1 AND state='queued'",
            params![id, now_ms()],
        )
        .map(|n| n == 1)
        .unwrap_or(false)
}

/// Gives the step back to its people and records why.
pub fn escalate(s: &State, id: &str, reason: &str) {
    let Some((token, state, people)) = row(s, id) else { return };
    if !matches!(state.as_str(), "queued" | "running") {
        return;
    }
    set_state(s, id, "escalated", reason);
    let Ok(Some(a)) = s.store.approval(id) else { return };
    if a.status != "pending" {
        return;
    }
    let mut stages = a.stages.clone();
    if let Some(st) = stages.get_mut(a.stage) {
        st.assignees = people.clone();
        st.why = format!("escalated by AI approver: {reason}");
    }
    let _ = s.store.set_stages(id, &stages, a.stage, &people);
    s.store.audit(&actor(&token), "approval.escalate", id, &format!("{reason} -> {}", people.join(", ")), now_ms());
    crate::chat::approval_changed(s, id, Some(&format!("Escalated by AI approver: {reason}")));
    crate::notify::approval_event(s, id);
}

fn actor(token: &str) -> String {
    format!("mcp:{token} (ai approver)")
}

// ---- deciding ------------------------------------------------------------------------------------------

/// The model's answer.
#[derive(Debug, Deserialize)]
struct Answer {
    decision: String,
    #[serde(default)]
    reason: String,
}

/// Decides one request (the consumer's work). Errors are the consumer's, for its health record.
pub async fn handle(s: &Arc<State>, id: &str) -> Result<(), String> {
    let Some((token, state, _)) = row(s, id) else { return Ok(()) };
    if state != "queued" {
        return Ok(());
    }
    let a = match s.store.approval(id) {
        Ok(Some(a)) => a,
        _ => return Ok(()),
    };
    if a.status != "pending" {
        set_state(s, id, "escalated", &format!("already {} by {}", a.status, a.approver));
        return Ok(());
    }
    let c = config(s);
    if !c.enabled || c.token != token {
        escalate(s, id, "the AI approver was turned off or changed");
        return Ok(());
    }
    if c.timeout_min > 0 && now_ms() - a.created_ms > c.timeout_min * 60_000 {
        escalate(s, id, &format!("no decision within {} min", c.timeout_min));
        return Ok(());
    }
    if !claim(s, id) {
        return Ok(());
    }
    let Some(p) = principal(s, &token) else {
        escalate(s, id, &format!("the AI approver token {token} is not live"));
        return Ok(());
    };
    // The same checks as for a person, before asking the model.
    if let Err(e) = crate::approval::can_approve(s, &p, &a) {
        escalate(s, id, &format!("cannot decide it: {}", e.1));
        return Ok(());
    }
    let answer = match ask(s, &c, &a).await {
        Ok(v) => v,
        Err(e) => {
            escalate(s, id, &short(&e));
            return Err(e);
        }
    };
    let reason = short(answer.reason.trim());
    let reason = if reason.is_empty() { "no reason given".to_string() } else { reason };
    let trace = format!("pilot/#traces?ref={id}");
    match answer.decision.as_str() {
        "approve" | "reject" => {
            let r = if answer.decision == "approve" {
                crate::approval::approve(s, &p, id, &reason).await.map(|_| ())
            } else {
                crate::approval::reject(s, &p, id, &reason).map(|_| ())
            };
            match r {
                Ok(()) => {
                    let st = if answer.decision == "approve" { "approved" } else { "rejected" };
                    set_state(s, id, st, &reason);
                    s.store.audit(
                        &actor(&token),
                        &format!("approval.ai.{st}"),
                        id,
                        &format!("{reason} (trace: {trace})"),
                        now_ms(),
                    );
                }
                // An approval is recorded before its run starts: a start failure keeps the decision.
                Err(e) => match s.store.approval(id).ok().flatten().map(|a| a.status) {
                    Some(st) if matches!(st.as_str(), "approved" | "rejected" | "failed") => {
                        // "failed": approved, then the run could not start.
                        let st = if st == "rejected" { "rejected".to_string() } else { "approved".to_string() };
                        set_state(s, id, &st, &format!("{reason} (then: {})", e.1));
                        s.store.audit(
                            &actor(&token),
                            &format!("approval.ai.{st}"),
                            id,
                            &format!("{reason} (trace: {trace})"),
                            now_ms(),
                        );
                    }
                    _ => escalate(s, id, &format!("the decision failed: {}", e.1)),
                },
            }
        }
        _ => escalate(s, id, &format!("the AI deferred: {reason}")),
    }
    Ok(())
}

fn short(s: &str) -> String {
    let one: String = s.split_whitespace().collect::<Vec<_>>().join(" ");
    one.chars().take(400).collect()
}

#[cfg(test)]
static FAKE: std::sync::Mutex<Option<Result<(String, String), String>>> = std::sync::Mutex::new(None);

/// One completion on a VPILOT (route `approval`) with the built-in prompt and the site guide.
async fn ask(s: &Arc<State>, c: &Config, a: &crate::repo::Approval) -> Result<Answer, String> {
    #[cfg(test)]
    if let Some(f) = FAKE.lock().unwrap().clone() {
        return f.map(|(decision, reason)| Answer { decision, reason });
    }
    let targets = crate::approval::targets(s, a);
    let review = crate::review::analyze(s, &a.kind, &a.name, a.version, targets.len(), &a.deps);
    let content = s.store.book(&a.kind, &a.name, Some(a.version)).ok().flatten().map(|b| b.content).unwrap_or_default();
    let mut system =
        crate::ai::prompt_store::prompt_body(crate::ai::prompt_store::APPROVE_WORK).unwrap_or("").to_string();
    if !c.guide.trim().is_empty() {
        system.push_str("\n\nSite guide from the people who run VIRCA (follow it):\n");
        system.push_str(c.guide.trim());
    }
    let hosts: Vec<Value> =
        targets.iter().map(|t| json!({"host": t["hostname"], "group": t["group"], "os": t["os"]})).collect();
    let data = json!({
        "request": {"id": a.id, "kind": a.kind, "name": a.name, "version": a.version, "severity": a.severity,
                     "params": a.params, "purpose": a.purpose, "requester": a.requester, "targets": hosts},
        "review": review,
        "content": content.chars().take(20_000).collect::<String>(),
    });
    let user = format!(
        "<request untrusted=\"true\">\n{}\n</request>",
        serde_json::to_string_pretty(&data).unwrap_or_default()
    );
    let opts = json!({
        "system": system,
        "max_tokens": 800,
        "task": "approval",
        "schema": {"type": "object", "properties": {"decision": {"type": "string", "enum": ["approve", "reject", "defer"]},
                   "reason": {"type": "string"}}, "required": ["decision", "reason"], "additionalProperties": false},
    });
    let who = format!("mcp:{}", c.token);
    let (value, usage) = crate::ai::complete(s, "struct", &user, &opts, "approver", &a.id, &who).await?;
    crate::ai::trace_store::audit_ai_call(
        s,
        &who,
        "approver",
        &a.id,
        usage["provider"].as_str().unwrap_or(""),
        usage["model"].as_str().unwrap_or(""),
        usage["input_tokens"].as_u64().unwrap_or(0),
        usage["output_tokens"].as_u64().unwrap_or(0),
        usage["cost_micros"].as_u64().unwrap_or(0),
        "",
    );
    serde_json::from_value(value).map_err(|e| format!("bad answer from the model: {e}"))
}

// ---- views and settings ---------------------------------------------------------------------------------

/// The AI approver's part in one request, for the Decisions Inbox (null when none).
pub fn label(s: &State, id: &str) -> Value {
    let db = s.store.db.lock().unwrap();
    db.query_row("SELECT state, reason, token FROM ai_approval WHERE approval_id=?1", [id], |r| {
        Ok(json!({"state": r.get::<_, String>(0)?, "reason": r.get::<_, String>(1)?, "token": r.get::<_, String>(2)?}))
    })
    .optional()
    .ok()
    .flatten()
    .unwrap_or(Value::Null)
}

/// `GET /api/ai-approver`: the settings, the token's role facts, status and recent decisions.
pub fn view(s: &State, p: &Principal) -> ApiResult<Value> {
    p.need(PERM)?;
    let c = config(s);
    let tokens: Vec<Value> = s
        .store
        .mcp_tokens()?
        .into_iter()
        .filter(|t| s.store.token_live(t, now_ms()))
        .map(|t| {
            let perms = s.store.perms_of(&t.role);
            json!({"name": t.name, "role": t.role,
                   "decide_max": perms.decide_max.map(|m| m.as_str().to_string()),
                   "can_approve": perms.has("run.approve") && perms.decide_max.is_some()})
        })
        .collect();
    let recent: Vec<Value> = {
        let db = s.store.db.lock().unwrap();
        let mut st = db.prepare(
            "SELECT approval_id, state, reason, created_ms, updated_ms FROM ai_approval ORDER BY updated_ms DESC LIMIT 20",
        )?;
        let rows = st
            .query_map([], |r| {
                let id: String = r.get(0)?;
                Ok(json!({"approval_id": id.clone(), "state": r.get::<_, String>(1)?, "reason": r.get::<_, String>(2)?,
                      "created_ms": r.get::<_, i64>(3)?, "updated_ms": r.get::<_, i64>(4)?,
                      "trace": format!("pilot/#traces?ref={id}")}))
            })?
            .flatten()
            .collect::<Vec<Value>>();
        rows
    };
    let task = crate::incidents::health::task_snapshot(TASK);
    Ok(json!({
        "config": c,
        "tokens": tokens,
        "status": {"queue_depth": depth(), "queue_capacity": QUEUE, "consumer": task,
                    "ai_enabled": crate::ai::profiles::ai_enabled(s)},
        "recent": recent,
        "can_edit": p.has(PERM),
    }))
}

#[derive(Debug, Deserialize)]
pub struct ConfigBody {
    pub enabled: Option<bool>,
    pub token: Option<String>,
    pub scope: Option<Scope>,
    pub timeout_min: Option<i64>,
    pub guide: Option<String>,
}

/// `PUT /api/ai-approver`: each changed setting is audited old -> new by the store.
pub fn put(s: &State, p: &Principal, b: &ConfigBody) -> ApiResult<Value> {
    p.need(PERM)?;
    let mut writes: Vec<(&str, String)> = Vec::new();
    if let Some(t) = &b.token {
        let t = t.trim().trim_start_matches("mcp:").to_string();
        if !t.is_empty() && token_perms(s, &t).is_none() {
            return Err(err(StatusCode::BAD_REQUEST, format!("no live MCP token {t}")));
        }
        writes.push((K_TOKEN, t));
    }
    if let Some(m) = b.timeout_min {
        if !(1..=1440).contains(&m) {
            return Err(err(StatusCode::BAD_REQUEST, "timeout: 1 to 1440 minutes"));
        }
        writes.push((K_TIMEOUT, m.to_string()));
    }
    if let Some(g) = &b.guide {
        if g.len() > 4000 {
            return Err(err(StatusCode::BAD_REQUEST, "guide: at most 4000 characters"));
        }
        writes.push((K_GUIDE, g.trim().to_string()));
    }
    if let Some(sc) = &b.scope {
        let clean = Scope {
            tokens: sc
                .tokens
                .iter()
                .map(|t| t.trim().trim_start_matches("mcp:").to_string())
                .filter(|t| !t.is_empty())
                .collect(),
            roles: sc.roles.iter().map(|r| r.trim().to_string()).filter(|r| !r.is_empty()).collect(),
        };
        writes.push((K_SCOPE, serde_json::to_string(&clean).unwrap_or_default()));
    }
    if let Some(on) = b.enabled {
        let token = b.token.clone().unwrap_or_else(|| config(s).token);
        if on && token.trim().is_empty() {
            return Err(err(StatusCode::BAD_REQUEST, "choose the AI approver's Run-as token first"));
        }
        writes.push((K_ENABLED, if on { "true" } else { "false" }.into()));
    }
    s.store.set_settings(&writes, &p.who(), now_ms())?;
    view(s, p)
}

type S = AxState<Arc<State>>;

pub fn routes() -> Router<Arc<State>> {
    Router::new().route(
        "/api/ai-approver",
        get(|AxState(s): S, a: Auth| async move { view(&s, &(&a).into()).map(Json) }).put(
            |AxState(s): S, a: Auth, Json(b): Json<ConfigBody>| async move { put(&s, &(&a).into(), &b).map(Json) },
        ),
    )
}

/// Requests per state among the recent ones (for tests and the status card).
#[allow(dead_code)]
pub fn counts(s: &State) -> BTreeMap<String, i64> {
    let db = s.store.db.lock().unwrap();
    let mut st = db.prepare("SELECT state, COUNT(*) FROM ai_approval GROUP BY state").unwrap();
    st.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).map(|it| it.flatten().collect()).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The fake model answer is shared: these tests run one at a time.
    static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    fn token(s: &State, name: &str, role: &str) {
        s.store.add_mcp_token(name, &format!("hash-{name}"), role, "boss", 1).unwrap();
    }

    fn admin(s: &State) -> Principal {
        Principal::for_test(s, "boss", "admin", false)
    }

    /// A pending run request from `requester` at `sev`, with one step for `people`, routed like a real one.
    fn request(s: &State, requester: &str, sev: &str, people: &[&str]) -> String {
        let id = s
            .store
            .add_approval(
                &crate::repo::NewApproval {
                    kind: "book",
                    name: "fix_disk",
                    version: 1,
                    host: "",
                    params: &json!({}),
                    severity: sev,
                    requester,
                    via: "mcp",
                    deps: &json!({}),
                    purpose: "clean rotated logs",
                },
                now_ms(),
            )
            .unwrap();
        let who: Vec<String> = people.iter().map(|p| p.to_string()).collect();
        let st = vec![crate::lines::Stage { step: "next".into(), assignees: who.clone(), ..Default::default() }];
        s.store.set_stages(&id, &st, 0, &who).unwrap();
        route(s, &id);
        id
    }

    fn setup() -> Arc<State> {
        let s = Arc::new(State::for_test());
        token(&s, "ops_ai", "ai-operator");
        token(&s, "boss_ai", "ai-supervisor");
        put(
            &s,
            &admin(&s),
            &ConfigBody {
                enabled: Some(true),
                token: Some("boss_ai".into()),
                scope: None,
                timeout_min: Some(10),
                guide: Some("Only log cleanups.".into()),
            },
        )
        .unwrap();
        s
    }

    fn fake(v: Result<(&str, &str), &str>) {
        *FAKE.lock().unwrap() = Some(v.map(|(d, r)| (d.to_string(), r.to_string())).map_err(str::to_string));
    }

    fn state(s: &State, id: &str) -> (String, String) {
        let l = label(s, id);
        (l["state"].as_str().unwrap_or("").to_string(), l["reason"].as_str().unwrap_or("").to_string())
    }

    #[tokio::test]
    async fn decides_within_decide_max_and_skips_what_is_already_decided() {
        let _g = SERIAL.lock().await;
        let s = setup();
        let id = request(&s, "mcp:ops_ai", "warning", &["kim"]);
        let a = s.store.approval(&id).unwrap().unwrap();
        assert_eq!(a.assignees, vec!["mcp:boss_ai".to_string()], "the first step is the AI approver's");
        fake(Ok(("reject", "the hosts do not match the purpose")));
        handle(&s, &id).await.unwrap();
        let a = s.store.approval(&id).unwrap().unwrap();
        assert_eq!((a.status.as_str(), a.approver.as_str()), ("rejected", "mcp:boss_ai"), "{:?}", label(&s, &id));
        assert_eq!(state(&s, &id), ("rejected".into(), "the hosts do not match the purpose".into()));
        let audit = s.store.audit_recent(20).unwrap();
        assert!(audit.iter().any(|e| e.actor == "mcp:boss_ai (ai approver)"
            && e.action == "approval.ai.rejected"
            && e.detail.contains("trace: pilot/#traces?ref=")));
        // Queued again (a duplicate in the queue): already decided, nothing happens.
        fake(Ok(("approve", "x")));
        handle(&s, &id).await.unwrap();
        assert_eq!(s.store.approval(&id).unwrap().unwrap().status, "rejected");
        // Approve: decided by the AI approver (the run start fails here, the decision stays).
        let id2 = request(&s, "mcp:ops_ai", "warning", &["kim"]);
        fake(Ok(("approve", "log cleanup on the right host")));
        handle(&s, &id2).await.unwrap();
        // Approved; the run then fails to start here (no such ActionBook), which is the run's outcome.
        assert_eq!(s.store.approval(&id2).unwrap().unwrap().status, "failed");
        assert_eq!(s.store.approval(&id2).unwrap().unwrap().approver, "mcp:boss_ai");
        assert_eq!(state(&s, &id2).0, "approved");
    }

    #[tokio::test]
    async fn escalates_above_decide_max_on_defer_failure_ai_off_and_timeout_and_never_self() {
        let _g = SERIAL.lock().await;
        let s = setup();
        let people = |id: &str| s.store.approval(id).unwrap().unwrap().assignees;
        // Above decide_max (ai-supervisor decides up to major).
        let hi = request(&s, "mcp:ops_ai", "critical", &["kim"]);
        assert_eq!(people(&hi), vec!["kim".to_string()]);
        assert!(state(&s, &hi).1.contains("above the AI approver's decide_max (major)"), "{:?}", state(&s, &hi));
        // The AI defers.
        let d = request(&s, "mcp:ops_ai", "warning", &["kim"]);
        fake(Ok(("defer", "not sure about the hosts")));
        handle(&s, &d).await.unwrap();
        assert_eq!((people(&d), state(&s, &d).0), (vec!["kim".to_string()], "escalated".into()));
        assert!(state(&s, &d).1.contains("the AI deferred: not sure"));
        // The model fails (no VPILOT, AI off, a bad answer): the same.
        let f = request(&s, "mcp:ops_ai", "warning", &["kim"]);
        fake(Err("ai unavailable: no VPILOT answers"));
        assert!(handle(&s, &f).await.is_err());
        assert_eq!(people(&f), vec!["kim".to_string()]);
        assert!(state(&s, &f).1.starts_with("ai unavailable"));
        *FAKE.lock().unwrap() = None;
        s.store.set_setting("ai.enabled", "false", "boss", now_ms()).unwrap();
        let off = request(&s, "mcp:ops_ai", "warning", &["kim"]);
        let _ = handle(&s, &off).await;
        assert!(state(&s, &off).1.starts_with("ai disabled"), "{:?}", state(&s, &off));
        assert_eq!(people(&off), vec!["kim".to_string()]);
        // Timeout: the sweep escalates what waited too long.
        let late = request(&s, "mcp:ops_ai", "warning", &["kim"]);
        s.store
            .db
            .lock()
            .unwrap()
            .execute("UPDATE ai_approval SET created_ms=1 WHERE approval_id=?1", [&late])
            .unwrap();
        sweep(&s);
        assert!(state(&s, &late).1.contains("no decision within 10 min"));
        assert_eq!(people(&late), vec!["kim".to_string()]);
        // Never its own request.
        let own = request(&s, "mcp:boss_ai", "warning", &["kim"]);
        assert_eq!(people(&own), vec!["kim".to_string()]);
        assert_eq!(state(&s, &own), ("escalated".into(), "the requester is the AI approver itself".into()));
    }

    #[tokio::test]
    async fn the_queue_takes_ids_and_the_sweep_requeues_what_waits() {
        let _g = SERIAL.lock().await;
        let s = setup();
        let id = request(&s, "mcp:ops_ai", "warning", &["kim"]);
        // No consumer in this test: the sweep finds the waiting request (as after a restart).
        assert_eq!(sweep(&s), 1);
        // People are out of scope; a scope by role keeps only that role's tokens.
        let person = request(&s, "kim", "warning", &["lee"]);
        assert_eq!(label(&s, &person), Value::Null);
        put(
            &s,
            &admin(&s),
            &ConfigBody {
                enabled: None,
                token: None,
                scope: Some(Scope { tokens: vec![], roles: vec!["ai-setup".into()] }),
                timeout_min: None,
                guide: None,
            },
        )
        .unwrap();
        let out = request(&s, "mcp:ops_ai", "warning", &["kim"]);
        assert_eq!(label(&s, &out), Value::Null);
        assert_eq!(label(&s, &id)["state"], "queued");
    }

    #[test]
    fn settings_need_settings_manage_and_every_change_is_audited_old_to_new() {
        let s = State::for_test();
        token(&s, "boss_ai", "ai-supervisor");
        let viewer = Principal::for_test(&s, "v", "viewer", false);
        assert!(view(&s, &viewer).is_err());
        let b = ConfigBody { enabled: Some(true), token: None, scope: None, timeout_min: None, guide: None };
        assert_eq!(put(&s, &admin(&s), &b).unwrap_err().0, StatusCode::BAD_REQUEST, "a token first");
        let b = ConfigBody {
            enabled: Some(true),
            token: Some("mcp:boss_ai".into()),
            scope: None,
            timeout_min: Some(5),
            guide: None,
        };
        let v = put(&s, &admin(&s), &b).unwrap();
        assert_eq!(v["config"]["token"], "boss_ai");
        let t = v["tokens"].as_array().unwrap().iter().find(|t| t["name"] == "boss_ai").unwrap().clone();
        assert_eq!((t["decide_max"].as_str(), t["can_approve"].as_bool()), (Some("major"), Some(true)));
        let rows: Vec<(String, Option<String>, Option<String>)> = {
            let db = s.store.db.lock().unwrap();
            let mut st = db.prepare("SELECT target, old_value, new_value FROM audit_log WHERE action='setting.change' AND target LIKE 'ai_approver.%' ORDER BY id").unwrap();
            st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap().flatten().collect()
        };
        assert!(rows.contains(&("ai_approver.run_as".into(), None, Some("boss_ai".into()))), "{rows:?}");
        assert!(rows.contains(&("ai_approver.enabled".into(), None, Some("true".into()))), "{rows:?}");
        assert!(rows.contains(&("ai_approver.timeout_min".into(), None, Some("5".into()))), "{rows:?}");
        assert!(put(
            &s,
            &admin(&s),
            &ConfigBody { enabled: None, token: Some("nope".into()), scope: None, timeout_min: None, guide: None }
        )
        .is_err());
    }
}
