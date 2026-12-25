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
  updated_ms   INTEGER NOT NULL,
  -- For operator review (the AI never changes its policy; people do, by hand):
  requester    TEXT NOT NULL DEFAULT '',
  item         TEXT NOT NULL DEFAULT '',   -- book:<name> v<n> | flow:<name> v<n>
  decision     TEXT NOT NULL DEFAULT '',   -- the AI's: approve | reject | defer ('' when it was not asked)
  policy_quote TEXT NOT NULL DEFAULT '',   -- the policy line(s) it relied on
  policy_version INTEGER NOT NULL DEFAULT 0, -- task:approve_work overlay version (0: no policy)
  prompt_sha   TEXT NOT NULL DEFAULT '',
  trace_ref    TEXT NOT NULL DEFAULT '',
  checks       TEXT NOT NULL DEFAULT '[]', -- the facts it was given (JSON list of names)
  decided_ms   INTEGER NOT NULL DEFAULT 0,
  run_id       TEXT NOT NULL DEFAULT '',
  run_status   TEXT NOT NULL DEFAULT '',   -- set when the approved run finishes
  incident_after INTEGER NOT NULL DEFAULT 0, -- an incident on its hosts within a day after the run (id)
  human_decision TEXT NOT NULL DEFAULT '',  -- after an escalation: what a person decided
  human_by     TEXT NOT NULL DEFAULT '',
  flag         TEXT NOT NULL DEFAULT '',   -- an operator's review: wrong | right
  flag_note    TEXT NOT NULL DEFAULT '',
  flag_by      TEXT NOT NULL DEFAULT '',
  flag_ms      INTEGER NOT NULL DEFAULT 0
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
/// The approval policy: the `task:approve_work` overlay (history, diff and revert on both pages).
pub const POLICY_SCOPE: &str = "task:approve_work";
/// How long after a run an incident on its hosts counts as following it.
const INCIDENT_WINDOW_MS: i64 = 24 * 3_600_000;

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
}

pub fn config(s: &State) -> Config {
    let get = |k: &str| s.store.setting(k).ok().flatten().unwrap_or_default();
    Config {
        enabled: get(K_ENABLED) == "true",
        token: get(K_TOKEN),
        scope: serde_json::from_str(&get(K_SCOPE)).unwrap_or_default(),
        timeout_min: get(K_TIMEOUT).parse().unwrap_or(DEFAULT_TIMEOUT_MIN),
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
            "INSERT OR REPLACE INTO ai_approval (approval_id, token, state, reason, people, created_ms, updated_ms, requester, item)
             VALUES (?1,?2,?3,?4,?5,?6,?6,?7,?8)",
            params![id, c.token, state, reason, serde_json::to_string(&people).unwrap_or_default(), now, a.requester,
                    format!("{}:{} v{}", a.kind, a.name, a.version)],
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
#[derive(Debug, Clone, Deserialize)]
struct Answer {
    decision: String,
    #[serde(default)]
    reason: String,
    /// The approval policy line(s) it relied on ("" when none applied).
    #[serde(default)]
    policy_quote: String,
}

/// What the run was given, kept with the decision for review.
#[derive(Debug, Clone, Default)]
struct Given {
    policy_version: i64,
    prompt_sha: String,
    checks: Vec<String>,
}

fn record_answer(s: &State, id: &str, a: &Answer, g: &Given) {
    let _ = s.store.db.lock().unwrap().execute(
        "UPDATE ai_approval SET decision=?2, policy_quote=?3, policy_version=?4, prompt_sha=?5, trace_ref=?6, checks=?7, decided_ms=?8
         WHERE approval_id=?1",
        params![id, a.decision, short(&a.policy_quote), g.policy_version, g.prompt_sha, format!("pilot/#traces?ref={id}"),
                serde_json::to_string(&g.checks).unwrap_or_default(), now_ms()],
    );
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
    let (answer, given) = match ask(s, &c, &a).await {
        Ok(v) => v,
        Err(e) => {
            escalate(s, id, &short(&e));
            return Err(e);
        }
    };
    record_answer(s, id, &answer, &given);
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
/// Tests: the system prompt and the request data of the last run.
#[cfg(test)]
static LAST: std::sync::Mutex<Option<(String, String)>> = std::sync::Mutex::new(None);

/// The facts the AI decides with, gathered by VSERV with read-only lookups: the request, the item
/// and its reviewed content (version, sha256), the target hosts, the last 10 runs of the same item
/// with their outcomes, and recent incidents on those hosts. Their names are kept as the checks.
fn facts(s: &State, a: &crate::repo::Approval) -> (Value, Vec<String>) {
    let targets = crate::approval::targets(s, a);
    let review = crate::review::analyze(s, &a.kind, &a.name, a.version, targets.len(), &a.deps);
    let content = s.store.book(&a.kind, &a.name, Some(a.version)).ok().flatten().map(|b| b.content).unwrap_or_default();
    let current = s.store.book(&a.kind, &a.name, None).ok().flatten().map(|b| b.version).unwrap_or(0);
    let sha = {
        use sha2::Digest;
        hex::encode(sha2::Sha256::digest(content.as_bytes()))
    };
    let hostnames: Vec<String> = targets.iter().filter_map(|t| t["hostname"].as_str().map(str::to_string)).collect();
    let runs: Vec<Value> = if a.kind == "flow" {
        s.store
            .flow_runs_for_flow(&a.name, 10)
            .unwrap_or_default()
            .iter()
            .map(|r| json!({"run": r.fw_exid, "status": r.status, "error": r.error, "ms": r.created_ms}))
            .collect()
    } else {
        s.store.executions_for_book(&a.name, 10).unwrap_or_default().iter()
            .map(|r| json!({"run": r.br_exid, "host": r.hostname, "status": r.status, "error": r.err_msg, "ms": r.created_ms}))
            .collect()
    };
    let incidents: Vec<Value> = crate::incidents::recent_on_hosts(&hostnames, now_ms() - 7 * 86_400_000)
        .into_iter()
        .map(|(id, title, sev, ms)| json!({"incident": id, "title": title, "severity": sev, "ms": ms}))
        .collect();
    let data = json!({
        "request": {"id": a.id, "kind": a.kind, "name": a.name, "version": a.version, "severity": a.severity,
                    "params": a.params, "purpose": a.purpose, "requester": a.requester, "via": a.via},
        "item": {"version_requested": a.version, "version_current": current, "sha256": sha,
                 "content": content.chars().take(20_000).collect::<String>()},
        "review": review,
        "targets": targets,
        "recent_runs": runs,
        "recent_incidents": incidents,
    });
    let checks = ["request", "item_version_sha", "review", "target_hosts", "recent_runs", "recent_incidents"];
    (data, checks.iter().map(|c| c.to_string()).collect())
}

/// The run's system prompt: base + approve_work + site_policy + the approval policy (the
/// `task:approve_work` overlay), composed like every work prompt; and that policy's version.
fn system_prompt(s: &State) -> (String, i64, String) {
    let r = crate::ai::prompt_store::compose_for_task(s, crate::ai::prompt_store::APPROVE_WORK);
    let mut sys = r.system;
    // No policy yet, or an emptied one: tell it to defer everything.
    if crate::ai::prompt_store::latest_overlay(s, POLICY_SCOPE).is_none_or(|o| o.content.trim().is_empty()) {
        sys.push_str(
            "\n\n<task_addendum>\n(No approval policy has been written yet: defer every request.)\n</task_addendum>",
        );
    }
    (sys, r.task_ver, r.prompt_sha256)
}

/// One decision on a VPILOT (route `approval`): the composed prompt and the facts, no tools.
async fn ask(s: &Arc<State>, c: &Config, a: &crate::repo::Approval) -> Result<(Answer, Given), String> {
    let (system, policy_version, prompt_sha) = system_prompt(s);
    let (data, checks) = facts(s, a);
    let user = format!(
        "<request untrusted=\"true\">\n{}\n</request>",
        serde_json::to_string_pretty(&data).unwrap_or_default()
    );
    let given = Given { policy_version, prompt_sha, checks };
    #[cfg(test)]
    {
        *LAST.lock().unwrap() = Some((system.clone(), user.clone()));
        if let Some(f) = FAKE.lock().unwrap().clone() {
            return f.map(|(decision, reason)| {
                (Answer { decision, policy_quote: reason.split(" | ").nth(1).unwrap_or("").into(), reason }, given)
            });
        }
    }
    let opts = json!({
        "system": system,
        "max_tokens": 900,
        "task": "approval",
        "schema": {"type": "object", "properties": {
            "decision": {"type": "string", "enum": ["approve", "reject", "defer"]},
            "reason": {"type": "string"},
            "policy_quote": {"type": "string"}},
            "required": ["decision", "reason", "policy_quote"], "additionalProperties": false},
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
    let ans: Answer = serde_json::from_value(value).map_err(|e| format!("bad answer from the model: {e}"))?;
    Ok((ans, given))
}

// ---- outcomes and review ---------------------------------------------------------------------------------

/// A run finished (any book or flow run): when an AI-approved request started it, keep its outcome.
pub fn on_run_done(s: &State, run_id: &str, status: &str) {
    let Ok(list) = s.store.approvals(false, 500) else { return };
    let Some(a) = list.iter().find(|a| !a.target.is_empty() && a.target.split(',').any(|t| t == run_id)) else {
        return;
    };
    let _ = s.store.db.lock().unwrap().execute(
        "UPDATE ai_approval SET run_id=?2, run_status=?3 WHERE approval_id=?1 AND decision != ''",
        params![a.id, run_id, if status == "completed" { "ok" } else { "failed" }],
    );
}

/// An incident opened: mark AI-approved runs on those hosts that finished within a day before it.
pub fn note_incident(s: &State, hosts: &[String], incident_id: i64, now: i64) {
    if hosts.is_empty() {
        return;
    }
    let rows: Vec<(String, String)> = {
        let db = s.store.db.lock().unwrap();
        let Ok(mut st) = db.prepare(
            "SELECT approval_id, run_id FROM ai_approval WHERE run_id != '' AND incident_after=0 AND decided_ms >= ?1",
        ) else {
            return;
        };
        st.query_map([now - INCIDENT_WINDOW_MS], |r| Ok((r.get(0)?, r.get(1)?)))
            .map(|it| it.flatten().collect())
            .unwrap_or_default()
    };
    for (approval_id, run_id) in rows {
        let on_host = s
            .store
            .execution(&run_id)
            .ok()
            .flatten()
            .is_some_and(|e| hosts.iter().any(|h| h.eq_ignore_ascii_case(&e.hostname)))
            || s.store
                .executions(Some(&run_id), 100)
                .unwrap_or_default()
                .iter()
                .any(|e| hosts.iter().any(|h| h.eq_ignore_ascii_case(&e.hostname)));
        if on_host {
            let _ = s.store.db.lock().unwrap().execute(
                "UPDATE ai_approval SET incident_after=?2 WHERE approval_id=?1",
                params![approval_id, incident_id],
            );
        }
    }
}

/// A person decided a request the AI approver had escalated: keep who and what.
/// (Only escalated rows: the AI's own decisions are made while its row is running.)
pub fn note_human(s: &State, id: &str, decision: &str, by: &str) {
    let _ = s.store.db.lock().unwrap().execute(
        "UPDATE ai_approval SET human_decision=?2, human_by=?3 WHERE approval_id=?1 AND state='escalated'",
        params![id, decision, by],
    );
}

#[derive(Debug, Deserialize)]
pub struct FlagBody {
    /// wrong | right
    pub verdict: String,
    #[serde(default)]
    pub note: String,
}

/// `POST /api/ai-approver/decisions/:id/flag`: an operator marks an AI decision wrong or right.
pub fn flag(s: &State, p: &Principal, id: &str, b: &FlagBody) -> ApiResult<Value> {
    p.need(PERM)?;
    if !matches!(b.verdict.as_str(), "wrong" | "right") {
        return Err(err(StatusCode::BAD_REQUEST, "verdict: wrong or right"));
    }
    let old: Option<String> = s
        .store
        .db
        .lock()
        .unwrap()
        .query_row("SELECT flag FROM ai_approval WHERE approval_id=?1 AND decision != ''", [id], |r| r.get(0))
        .optional()?;
    let Some(old) = old else { return Err(err(StatusCode::NOT_FOUND, "no AI decision for this request")) };
    let note = b.note.trim().chars().take(1000).collect::<String>();
    s.store.db.lock().unwrap().execute(
        "UPDATE ai_approval SET flag=?2, flag_note=?3, flag_by=?4, flag_ms=?5 WHERE approval_id=?1",
        params![id, b.verdict, note, p.who(), now_ms()],
    )?;
    let new = if note.is_empty() { b.verdict.clone() } else { format!("{} ({note})", b.verdict) };
    s.store.audit_change(
        &p.who(),
        "ai_approver.flag",
        id,
        &note,
        (!old.is_empty()).then_some(old.as_str()),
        &new,
        false,
        now_ms(),
    );
    Ok(json!({"flagged": b.verdict}))
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct HistoryQuery {
    pub since_ms: i64,
    pub until_ms: i64,
    pub decision: String,
    pub requester: String,
    pub item: String,
    /// "1": an operator flagged it wrong, or a person decided otherwise after a defer.
    pub disagreed: String,
    /// "1": the approved run failed or an incident followed.
    pub failed: String,
    pub offset: i64,
    pub limit: i64,
}

/// `GET /api/ai-approver/decisions`: the AI's decisions with what they relied on and what followed.
pub fn history(s: &State, p: &Principal, q: &HistoryQuery) -> ApiResult<Value> {
    p.need(PERM)?;
    use rusqlite::types::Value as V;
    let mut conds = vec!["decision != ''".to_string()];
    let mut args: Vec<V> = Vec::new();
    let mut bind = |v: V| {
        args.push(v);
        format!("?{}", args.len())
    };
    if q.since_ms > 0 {
        conds.push(format!("decided_ms >= {}", bind(V::Integer(q.since_ms))));
    }
    if q.until_ms > 0 {
        conds.push(format!("decided_ms < {}", bind(V::Integer(q.until_ms))));
    }
    if !q.decision.is_empty() {
        conds.push(format!("decision = {}", bind(V::Text(q.decision.clone()))));
    }
    if !q.requester.trim().is_empty() {
        conds.push(format!("instr(lower(requester), {}) > 0", bind(V::Text(q.requester.trim().to_lowercase()))));
    }
    if !q.item.trim().is_empty() {
        conds.push(format!("instr(lower(item), {}) > 0", bind(V::Text(q.item.trim().to_lowercase()))));
    }
    // A person disagreed: an operator flagged the decision wrong.
    const DISAGREED: &str = "flag='wrong'";
    if q.disagreed == "1" {
        conds.push(DISAGREED.into());
    }
    const FAILED: &str = "(run_status='failed' OR incident_after != 0)";
    if q.failed == "1" {
        conds.push(FAILED.into());
    }
    let w = conds.join(" AND ");
    let limit = if q.limit <= 0 { 50 } else { q.limit.min(200) };
    let db = s.store.db.lock().unwrap();
    let total: i64 = db.query_row(
        &format!("SELECT COUNT(*) FROM ai_approval WHERE {w}"),
        rusqlite::params_from_iter(args.iter()),
        |r| r.get(0),
    )?;
    let n = args.len();
    let mut pa = args.clone();
    pa.push(V::Integer(limit));
    pa.push(V::Integer(q.offset.max(0)));
    let mut st = db.prepare(&format!(
        "SELECT approval_id, requester, item, decision, reason, policy_quote, policy_version, prompt_sha, trace_ref, checks,
                decided_ms, run_id, run_status, incident_after, human_decision, human_by, flag, flag_note, flag_by, state
         FROM ai_approval WHERE {w} ORDER BY decided_ms DESC LIMIT ?{} OFFSET ?{}",
        n + 1,
        n + 2
    ))?;
    let rows: Vec<Value> = st
        .query_map(rusqlite::params_from_iter(pa.iter()), |r| {
            Ok(json!({
                "approval_id": r.get::<_, String>(0)?, "requester": r.get::<_, String>(1)?, "item": r.get::<_, String>(2)?,
                "decision": r.get::<_, String>(3)?, "reason": r.get::<_, String>(4)?, "policy_quote": r.get::<_, String>(5)?,
                "policy_version": r.get::<_, i64>(6)?, "prompt_sha": r.get::<_, String>(7)?, "trace": r.get::<_, String>(8)?,
                "checks": serde_json::from_str::<Value>(&r.get::<_, String>(9)?).unwrap_or(Value::Null),
                "decided_ms": r.get::<_, i64>(10)?, "run_id": r.get::<_, String>(11)?, "run_status": r.get::<_, String>(12)?,
                "incident_after": r.get::<_, i64>(13)?, "human_decision": r.get::<_, String>(14)?, "human_by": r.get::<_, String>(15)?,
                "flag": r.get::<_, String>(16)?, "flag_note": r.get::<_, String>(17)?, "flag_by": r.get::<_, String>(18)?,
                "state": r.get::<_, String>(19)?,
            }))
        })?
        .flatten()
        .collect();
    // The summary covers the same filters.
    let count = |extra: &str| -> i64 {
        db.query_row(
            &format!("SELECT COUNT(*) FROM ai_approval WHERE {w} AND {extra}"),
            rusqlite::params_from_iter(args.iter()),
            |r| r.get(0),
        )
        .unwrap_or(0)
    };
    let summary = json!({
        "total": total,
        "approve": count("decision='approve'"),
        "reject": count("decision='reject'"),
        "defer": count("decision='defer'"),
        "disagreed": count(DISAGREED),
        "flagged": count("flag != ''"),
        "failed_outcomes": count(FAILED),
    });
    Ok(json!({"rows": rows, "total": total, "summary": summary}))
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
    let policy = crate::ai::prompt_store::latest_overlay(s, POLICY_SCOPE);
    Ok(json!({
        "config": c,
        "policy": {"scope": POLICY_SCOPE, "version": policy.as_ref().map(|o| o.version).unwrap_or(0),
                   "content": policy.as_ref().map(|o| o.content.clone()).unwrap_or_default(),
                   "by": policy.as_ref().map(|o| o.by.clone()).unwrap_or_default(),
                   "ms": policy.as_ref().map(|o| o.ms).unwrap_or(0)},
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
    Router::new()
        .route(
            "/api/ai-approver",
            get(|AxState(s): S, a: Auth| async move { view(&s, &(&a).into()).map(Json) }).put(
                |AxState(s): S, a: Auth, Json(b): Json<ConfigBody>| async move { put(&s, &(&a).into(), &b).map(Json) },
            ),
        )
        .route(
            "/api/ai-approver/decisions",
            get(|AxState(s): S, a: Auth, axum::extract::Query(q): axum::extract::Query<HistoryQuery>| async move {
                history(&s, &(&a).into(), &q).map(Json)
            }),
        )
        .route(
            "/api/ai-approver/decisions/:id/flag",
            axum::routing::post(
                |AxState(s): S,
                 a: Auth,
                 axum::extract::Path(id): axum::extract::Path<String>,
                 Json(b): Json<FlagBody>| async move { flag(&s, &(&a).into(), &id, &b).map(Json) },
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
            &ConfigBody { enabled: Some(true), token: Some("boss_ai".into()), scope: None, timeout_min: Some(10) },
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
        let b = ConfigBody { enabled: Some(true), token: None, scope: None, timeout_min: None };
        assert_eq!(put(&s, &admin(&s), &b).unwrap_err().0, StatusCode::BAD_REQUEST, "a token first");
        let b =
            ConfigBody { enabled: Some(true), token: Some("mcp:boss_ai".into()), scope: None, timeout_min: Some(5) };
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
            &ConfigBody { enabled: None, token: Some("nope".into()), scope: None, timeout_min: None }
        )
        .is_err());
    }

    const POLICY: &str =
        "Approve log cleanup (fix_disk) on web hosts.\nNever approve restarts on prod-* during 09:00-18:00 KST.";

    #[tokio::test]
    async fn the_policy_reaches_the_run_and_an_empty_policy_says_defer() {
        let _g = SERIAL.lock().await;
        let s = setup();
        *FAKE.lock().unwrap() = None;
        // No policy yet: the prompt says to defer everything (the model call itself fails here).
        let a = s.store.approval(&request(&s, "mcp:ops_ai", "warning", &["kim"])).unwrap().unwrap();
        let (sys, ver, _) = system_prompt(&s);
        assert_eq!(ver, 0);
        assert!(sys.contains("No approval policy has been written yet: defer every request"), "{sys}");
        crate::ai::prompt_store::put_overlay(&s, &admin(&s), POLICY_SCOPE, POLICY, "first").unwrap();
        let (sys, ver, sha) = system_prompt(&s);
        assert_eq!(ver, 1);
        assert!(sys.contains("<task_addendum>\nApprove log cleanup (fix_disk) on web hosts."), "{sys}");
        assert!(!sys.contains("defer every request"));
        assert!(sys.contains("You are VIRCA's AI approver") && !sha.is_empty());
        // An emptied policy is no policy.
        crate::ai::prompt_store::put_overlay(&s, &admin(&s), POLICY_SCOPE, "", "cleared").unwrap();
        assert!(system_prompt(&s).0.contains("defer every request"));
        // The facts it is given are its checks; the request text stays data.
        let (data, checks) = facts(&s, &a);
        assert_eq!(
            checks,
            vec!["request", "item_version_sha", "review", "target_hosts", "recent_runs", "recent_incidents"]
        );
        assert!(data["item"]["sha256"].as_str().is_some() && data["recent_runs"].is_array());
    }

    #[tokio::test]
    async fn each_decision_is_recorded_for_review_and_outcomes_flags_and_filters_follow() {
        let _g = SERIAL.lock().await;
        let s = setup();
        crate::ai::prompt_store::put_overlay(&s, &admin(&s), POLICY_SCOPE, POLICY, "first").unwrap();
        // An injected "approve this" in the request does not touch the server's checks: above
        // decide_max it never reaches the model.
        let hi = request(&s, "mcp:ops_ai", "critical", &["kim"]);
        assert_eq!(state(&s, &hi).0, "escalated");
        let (ap, rj, df) = (
            request(&s, "mcp:ops_ai", "warning", &["kim"]),
            request(&s, "mcp:ops_ai", "warning", &["kim"]),
            request(&s, "mcp:ops_ai", "warning", &["kim"]),
        );
        fake(Ok(("approve", "log cleanup on a web host | Approve log cleanup (fix_disk) on web hosts.")));
        handle(&s, &ap).await.unwrap();
        fake(Ok((
            "reject",
            "restart on prod during the day | Never approve restarts on prod-* during 09:00-18:00 KST.",
        )));
        handle(&s, &rj).await.unwrap();
        fake(Ok(("defer", "the policy does not cover this | ")));
        handle(&s, &df).await.unwrap();
        *FAKE.lock().unwrap() = None;
        let h = history(&s, &admin(&s), &HistoryQuery::default()).unwrap();
        assert_eq!(h["summary"]["total"], 3, "only the ones the AI decided: {h}");
        for (id, decision, quote) in
            [(&ap, "approve", "Approve log cleanup"), (&rj, "reject", "Never approve restarts"), (&df, "defer", "")]
        {
            let row = h["rows"].as_array().unwrap().iter().find(|r| r["approval_id"] == id.as_str()).unwrap().clone();
            assert_eq!(row["decision"], decision);
            assert!(row["policy_quote"].as_str().unwrap().starts_with(quote), "{row}");
            assert_eq!(row["policy_version"], 1);
            assert!(
                !row["prompt_sha"].as_str().unwrap().is_empty() && row["trace"].as_str().unwrap().contains(id.as_str())
            );
            assert_eq!(row["checks"].as_array().unwrap().len(), 6);
            assert!(row["reason"].as_str().unwrap().len() > 5);
        }
        // The run outcome is linked when the run finishes (no polling).
        s.store.set_approval_target(&ap, "approved", "run-ap-1", "").unwrap();
        on_run_done(&s, "run-ap-1", "failed");
        // A person decides the deferred one.
        s.store.create_user("kim", "x", "admin", 0).unwrap();
        let p = Principal::for_test(&s, "kim", "admin", false);
        crate::approval::reject(&s, &p, &df, "no").unwrap();
        // An operator flags the approval wrong; that is audited old -> new.
        flag(&s, &admin(&s), &ap, &FlagBody { verdict: "wrong".into(), note: "not a web host".into() }).unwrap();
        assert!(
            flag(&s, &admin(&s), &hi, &FlagBody { verdict: "wrong".into(), note: String::new() }).is_err(),
            "no AI decision"
        );
        let audit = s.store.audit_recent(30).unwrap();
        assert!(audit
            .iter()
            .any(|e| e.action == "ai_approver.flag" && e.new_value.as_deref() == Some("wrong (not a web host)")));
        let q = |q: HistoryQuery| history(&s, &admin(&s), &q).unwrap();
        let row = |v: &Value, id: &str| {
            v["rows"].as_array().unwrap().iter().find(|r| r["approval_id"] == id).cloned().unwrap()
        };
        let all = q(HistoryQuery::default());
        assert_eq!(
            (row(&all, &ap)["run_status"].as_str(), row(&all, &ap)["run_id"].as_str()),
            (Some("failed"), Some("run-ap-1"))
        );
        assert_eq!(
            (row(&all, &df)["human_decision"].as_str(), row(&all, &df)["human_by"].as_str()),
            (Some("rejected"), Some("kim"))
        );
        assert_eq!(all["summary"]["disagreed"], 1);
        assert_eq!(all["summary"]["failed_outcomes"], 1);
        assert_eq!(q(HistoryQuery { decision: "reject".into(), ..Default::default() })["total"], 1);
        assert_eq!(q(HistoryQuery { disagreed: "1".into(), ..Default::default() })["total"], 1);
        assert_eq!(q(HistoryQuery { failed: "1".into(), ..Default::default() })["total"], 1);
        assert_eq!(
            q(HistoryQuery { item: "fix_disk".into(), requester: "ops_ai".into(), ..Default::default() })["total"],
            3
        );
        assert_eq!(q(HistoryQuery { since_ms: now_ms() + 60_000, ..Default::default() })["total"], 0);
    }

    #[test]
    fn the_policy_has_history_and_revert_and_each_change_is_audited_old_to_new() {
        let s = State::for_test();
        let a = admin(&s);
        crate::ai::prompt_store::put_overlay(&s, &a, POLICY_SCOPE, "Approve log cleanup.", "v1").unwrap();
        crate::ai::prompt_store::put_overlay(&s, &a, POLICY_SCOPE, "Defer everything.", "v2").unwrap();
        crate::ai::prompt_store::revert_overlay(&s, &a, POLICY_SCOPE, 1, "").unwrap();
        assert_eq!(crate::ai::prompt_store::latest_overlay(&s, POLICY_SCOPE).unwrap().content, "Approve log cleanup.");
        let rows: Vec<(Option<String>, Option<String>)> = {
            let db = s.store.db.lock().unwrap();
            let mut st = db.prepare("SELECT old_value, new_value FROM audit_log WHERE action='ai.prompt_overlay.put' AND target=?1 ORDER BY id").unwrap();
            st.query_map([POLICY_SCOPE], |r| Ok((r.get(0)?, r.get(1)?))).unwrap().flatten().collect()
        };
        assert_eq!(
            rows,
            vec![
                (None, Some("Approve log cleanup.".into())),
                (Some("Approve log cleanup.".into()), Some("Defer everything.".into())),
                (Some("Defer everything.".into()), Some("Approve log cleanup.".into())),
            ]
        );
        let viewer = Principal::for_test(&s, "v", "viewer", false);
        assert!(
            crate::ai::prompt_store::put_overlay(&s, &viewer, POLICY_SCOPE, "x", "").is_err(),
            "people with settings.manage only"
        );
    }
}
