// SPDX-License-Identifier: AGPL-3.0-only

//! The AI approver: an MCP token that decides run approvals in place of a person, at once and under
//! the same rules as people. VSERV owns it; a VPILOT only answers one completion (`approve_work`).
//!
//! - It works on the approval steps the approval line already names it for, like a person with an
//!   inbox: an MCP token can be an approver (an upper approver of a requester, e.g. mcp:ai_op ->
//!   mcp:ai_sup). When such a step becomes current (the request is made, or the step before is
//!   approved), the request id goes into a bounded queue (`try_send`, so the request path never
//!   waits). Assignees are not changed. The database stays the truth.
//! - One consumer, under the incident pipeline's supervisor (`ai_approver` task), takes each id,
//!   reads the request again, and decides it as the token: approve or reject with a reason, or defer.
//! - It passes the step on, as the line moves past an approver (to the token's upper approver, or
//!   the default approvers), when the severity is above the token's decide_max, the requester is
//!   the token itself, the token is not live, AI is off or no VPILOT answers, the model defers or
//!   fails. Each outcome is kept in `ai_approval` and audited as `mcp:<token> (ai approver)`. It has
//!   no timeout of its own: the approval system's step timeout (`approval.step.timeout.min`)
//!   passes any approver's step on, the AI approver's included.
//! - On start and every 30 s, a sweep finds pending steps that name the token (also ones a full
//!   queue dropped).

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

/// Per token: `ai_approver.on.<token>` = "true" turns that token's AI approver on (default off).
/// Each token's approval policy is its own overlay, `task:approve_work:<token>`.
fn on_key(token: &str) -> String {
    format!("ai_approver.on.{token}")
}

pub fn policy_scope(token: &str) -> String {
    format!("task:approve_work:{token}")
}

/// Whether `token`'s AI approver is switched on (it may still be unusable: see [`usable_token`]).
pub fn is_on(s: &State, token: &str) -> bool {
    s.store.setting(&on_key(token)).ok().flatten().as_deref() == Some("true")
}

/// The AI approver token of a step: the first assignee that is a switched-on AI approver token.
fn step_token(s: &State, assignees: &[String]) -> Option<String> {
    assignees.iter().filter_map(|x| x.strip_prefix("mcp:")).find(|t| is_on(s, t)).map(str::to_string)
}

/// How long after a run an incident on its hosts counts as following it.
const INCIDENT_WINDOW_MS: i64 = 24 * 3_600_000;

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

/// Finds the work: every pending request whose current step names a switched-on AI approver token.
/// New ones are taken up (as when the step became current), waiting ones queued again.
pub fn sweep(s: &State) -> usize {
    let mut n = 0;
    for a in s.store.approvals(true, 5000).unwrap_or_default() {
        if a.status != "pending" || step_token(s, &a.assignees).is_none() {
            continue;
        }
        match row(s, &a.id) {
            None => {
                notice(s, &a.id);
                n += 1;
            }
            Some((_, st, _)) if st == "queued" || st == "running" => {
                enqueue(&a.id);
                n += 1;
            }
            Some(_) => {}
        }
    }
    n
}

// ---- taking up a step --------------------------------------------------------------------------------------

/// A run request's step became current (made, or the previous step approved): when the approval line
/// names the AI approver's token for it, take it up, like a person finding it in their inbox. The
/// assignees are not changed. Its own request, a severity above its decide_max or a token that is not
/// live go straight to the token's upline.
pub fn notice(s: &State, id: &str) {
    let Ok(Some(a)) = s.store.approval(id) else { return };
    if a.status != "pending" {
        return;
    }
    // A step for a token that is off is left to people and the step timeout.
    let Some(token) = step_token(s, &a.assignees) else { return };
    let me = format!("mcp:{token}");
    let now = now_ms();
    let _ = s.store.db.lock().unwrap().execute(
        "INSERT OR REPLACE INTO ai_approval (approval_id, token, state, reason, created_ms, updated_ms, requester, item)
         VALUES (?1,?2,'queued','',?3,?3,?4,?5)",
        params![id, token, now, a.requester, format!("{}:{} v{}", a.kind, a.name, a.version)],
    );
    if a.requester == me {
        escalate(s, id, "the requester is the AI approver itself");
        return;
    }
    let sev = actionbook::Severity::parse(&a.severity).unwrap_or_default();
    match token_perms(s, &token) {
        None => escalate(s, id, &format!("the AI approver token {token} is not live or no longer has the {ROLE} role")),
        Some(p) if !p.may_decide("run.approve", sev) => escalate(
            s,
            id,
            &format!(
                "{} is above the AI approver's decide_max ({})",
                a.severity,
                p.decide_max.map(|m| m.as_str().to_string()).unwrap_or_else(|| "none".into())
            ),
        ),
        Some(_) => enqueue(id),
    }
}

/// The role an AI approver token must hold.
pub const ROLE: &str = "ai-supervisor";

/// Whether `roles` (a comma list, as tokens store it) includes the AI approver role.
pub fn has_role(roles: &str) -> bool {
    crate::perms::split_roles(roles).iter().any(|r| r == ROLE)
}

/// The live AI approver token, only while it holds the ai-supervisor role (otherwise it is treated
/// as not live: its steps pass on).
fn usable_token(s: &State, token: &str) -> Option<crate::repo::McpToken> {
    let now = now_ms();
    s.store.mcp_tokens().ok()?.into_iter().find(|t| t.name == token && s.store.token_live(t, now) && has_role(&t.role))
}

fn token_perms(s: &State, token: &str) -> Option<crate::perms::Perms> {
    usable_token(s, token).map(|t| s.store.perms_of(&t.role))
}

fn principal(s: &State, token: &str) -> Option<Principal> {
    let t = usable_token(s, token)?;
    let perms = s.store.perms_of(&t.role);
    Some(Principal::mcp_token(t.name, t.role, perms))
}

fn row(s: &State, id: &str) -> Option<(String, String, i64)> {
    let db = s.store.db.lock().unwrap();
    db.query_row("SELECT token, state, created_ms FROM ai_approval WHERE approval_id=?1", [id], |r| {
        Ok((r.get(0)?, r.get(1)?, r.get(2)?))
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

/// Passes the step on now, for the AI approver's own reasons (above decide_max, defer, failure, AI
/// off, no VPILOT, token not live), through the approval system's pass-on (the same as a step
/// timeout): to the token's upper approver, or the default approvers. The reason is kept.
pub fn escalate(s: &State, id: &str, reason: &str) {
    let Some((token, state, _)) = row(s, id) else { return };
    if !matches!(state.as_str(), "queued" | "running") {
        return;
    }
    set_state(s, id, "escalated", reason);
    let me = format!("mcp:{token}");
    let passed = crate::approvers::pass_on(
        s,
        id,
        std::slice::from_ref(&me),
        &format!("escalated by AI approver: {reason}"),
        &actor(&token),
    );
    if !matches!(passed, Ok(ref to) if !to.is_empty()) {
        s.store.audit(&actor(&token), "approval.escalate", id, &format!("{reason}; nobody to pass it to"), now_ms());
    }
}

/// The approval system passed a step on (a step timeout, or an escalation): when it was the AI
/// approver's, keep why.
pub fn on_passed(s: &State, id: &str, from: &[String], reason: &str) {
    let Some((token, state, _)) = row(s, id) else { return };
    if matches!(state.as_str(), "queued" | "running") && from.iter().any(|f| *f == format!("mcp:{token}")) {
        set_state(s, id, "escalated", reason.strip_prefix("escalated by AI approver: ").unwrap_or(reason));
    }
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
    if !is_on(s, &token) {
        escalate(s, id, &format!("the AI approver {token} was turned off"));
        return Ok(());
    }
    if !claim(s, id) {
        return Ok(());
    }
    let Some(p) = principal(s, &token) else {
        escalate(s, id, &format!("the AI approver token {token} is not live or no longer has the {ROLE} role"));
        return Ok(());
    };
    // The same checks as for a person, before asking the model.
    if let Err(e) = crate::approval::can_approve(s, &p, &a) {
        escalate(s, id, &format!("cannot decide it: {}", e.1));
        return Ok(());
    }
    let (answer, given) = match ask(s, &token, &a).await {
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
    facts_at(s, a, chrono::Local::now())
}

/// The server's timezone name (TZ, or the /etc/localtime link), else its UTC offset.
fn timezone_name(now: &chrono::DateTime<chrono::Local>) -> String {
    if let Ok(tz) = std::env::var("TZ") {
        if !tz.trim().is_empty() {
            return tz.trim().trim_start_matches(':').to_string();
        }
    }
    std::fs::read_link("/etc/localtime")
        .ok()
        .and_then(|p| p.to_str().and_then(|x| x.split("zoneinfo/").nth(1)).map(str::to_string))
        .unwrap_or_else(|| now.format("UTC%:z").to_string())
}

/// The facts at `now` (tests pick the time). Their paths are [`FACT_KEYS`].
fn facts_at(s: &State, a: &crate::repo::Approval, now: chrono::DateTime<chrono::Local>) -> (Value, Vec<String>) {
    use chrono::{Datelike, Timelike};
    let targets: Vec<Value> = crate::approval::targets(s, a)
        .into_iter()
        .map(|t| {
            let h = t["vid"].as_str().and_then(|v| crate::exec::resolve_host(s, v).ok().flatten());
            json!({"vid": t["vid"], "hostname": t["hostname"], "group": t["group"],
                   "tags": h.as_ref().map(|h| h.tags.clone()).unwrap_or_default(),
                   "state": h.as_ref().map(|h| h.state.clone()).unwrap_or_default(),
                   "os": h.as_ref().map(|h| h.os_type.clone()).unwrap_or_default()})
        })
        .collect();
    let review = crate::review::analyze(s, &a.kind, &a.name, a.version, targets.len(), &a.deps);
    let content = s.store.book(&a.kind, &a.name, Some(a.version)).ok().flatten().map(|b| b.content).unwrap_or_default();
    let current = s.store.book(&a.kind, &a.name, None).ok().flatten().map(|b| b.version).unwrap_or(0);
    let sha = {
        use sha2::Digest;
        hex::encode(sha2::Sha256::digest(content.as_bytes()))
    };
    let hostnames: Vec<String> = targets.iter().filter_map(|t| t["hostname"].as_str().map(str::to_string)).collect();
    let same = |h: &str| hostnames.iter().any(|x| x.eq_ignore_ascii_case(h));
    let runs: Vec<Value> = if a.kind == "flow" {
        s.store
            .flow_runs_for_flow(&a.name, 10)
            .unwrap_or_default()
            .iter()
            .map(|r| json!({"run": r.fw_exid, "status": r.status, "error": r.error, "ms": r.created_ms, "same_target": false}))
            .collect()
    } else {
        s.store
            .executions_for_book(&a.name, 10)
            .unwrap_or_default()
            .iter()
            .map(|r| {
                json!({"run": r.br_exid, "host": r.hostname, "status": r.status, "error": r.err_msg, "ms": r.created_ms,
                       "same_target": same(&r.hostname)})
            })
            .collect()
    };
    let incidents: Vec<Value> = crate::incidents::recent_on_hosts(&hostnames, now_ms() - 7 * 86_400_000)
        .into_iter()
        .map(|(id, title, sev, ms, state)| json!({"incident": id, "title": title, "severity": sev, "ms": ms, "state": state}))
        .collect();
    let (kind, name) = match a.requester.strip_prefix("mcp:") {
        Some(t) => ("token", t.to_string()),
        None => ("person", a.requester.clone()),
    };
    let role = if kind == "token" {
        s.store.mcp_tokens().ok().and_then(|v| v.into_iter().find(|t| t.name == name)).map(|t| t.role)
    } else {
        s.store.user(&name).ok().flatten().map(|u| u.role)
    }
    .unwrap_or_default();
    let weekday = now.weekday();
    let data = json!({
        "request": {"id": a.id, "kind": a.kind, "name": a.name, "version": a.version, "severity": a.severity,
                    "params": a.params, "purpose": a.purpose, "requester": a.requester, "via": a.via},
        "request_time": {"local": now.format("%Y-%m-%d %H:%M").to_string(), "date": now.format("%Y-%m-%d").to_string(),
                         "weekday": weekday.to_string(), "local_hour": now.hour(),
                         "weekend": matches!(weekday, chrono::Weekday::Sat | chrono::Weekday::Sun),
                         "timezone": timezone_name(&now)},
        "requester": {"name": name, "kind": kind, "role": role},
        "item": {"kind": a.kind, "name": a.name, "severity": a.severity, "version_requested": a.version,
                 "version_current": current, "sha256": sha, "content": content.chars().take(20_000).collect::<String>()},
        "review": review,
        "targets": targets,
        "recent_runs": runs,
        "recent_incidents": incidents,
    });
    let checks = [
        "request",
        "request_time",
        "requester",
        "item_version_sha",
        "review",
        "target_hosts",
        "recent_runs",
        "recent_incidents",
    ];
    (data, checks.iter().map(|c| c.to_string()).collect())
}

/// Every fact the AI is given, as paths into the facts (`[]` marks a list). Policy examples may only
/// rely on these (a test checks the AI approver page's examples, web/src/features/settings/core/approvalPolicyExamples.json, against them).
pub const FACT_KEYS: &[&str] = &[
    "request.severity",
    "request.params",
    "request.purpose",
    "request_time.local",
    "request_time.date",
    "request_time.weekday",
    "request_time.local_hour",
    "request_time.weekend",
    "request_time.timezone",
    "requester.name",
    "requester.kind",
    "requester.role",
    "item.kind",
    "item.name",
    "item.severity",
    "item.version_requested",
    "item.version_current",
    "review",
    "targets[].hostname",
    "targets[].group",
    "targets[].tags",
    "targets[].state",
    "targets[].os",
    "recent_runs[].status",
    "recent_runs[].same_target",
    "recent_incidents[].severity",
    "recent_incidents[].state",
    "recent_incidents[].title",
];

/// The run's system prompt: base + approve_work + site_policy + the approval policy (the
/// `task:approve_work` overlay), composed like every work prompt; and that policy's version.
fn system_prompt(s: &State, token: &str) -> (String, i64, String) {
    let scope = policy_scope(token);
    let r = crate::ai::prompt_store::compose_with_task_scope(s, crate::ai::prompt_store::APPROVE_WORK, &scope);
    let mut sys = r.system;
    // No policy yet, or an emptied one: tell it to defer everything.
    if crate::ai::prompt_store::latest_overlay(s, &scope).is_none_or(|o| o.content.trim().is_empty()) {
        sys.push_str(
            "\n\n<task_addendum>\n(No approval policy has been written yet: defer every request.)\n</task_addendum>",
        );
    }
    (sys, r.task_ver, r.prompt_sha256)
}

/// One decision on a VPILOT (route `approval`): the composed prompt and the facts, no tools.
async fn ask(s: &Arc<State>, token: &str, a: &crate::repo::Approval) -> Result<(Answer, Given), String> {
    let (system, policy_version, prompt_sha) = system_prompt(s, token);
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
    let who = format!("mcp:{token}");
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
    /// One AI approver token ("": all).
    pub token: String,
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
    if !q.token.trim().is_empty() {
        conds.push(format!("token = {}", bind(V::Text(q.token.trim().to_string()))));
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
                decided_ms, run_id, run_status, incident_after, human_decision, human_by, flag, flag_note, flag_by, state, token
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
                "state": r.get::<_, String>(19)?, "token": r.get::<_, String>(20)?,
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

/// The ai-supervisor tokens (live), each with its switch, policy version, decisions in the last 7
/// days and its upper approver. For screens that point at the AI approver page too.
fn token_rows(s: &State) -> Vec<Value> {
    let now = now_ms();
    let since = now - 7 * 86_400_000;
    s.store
        .mcp_tokens()
        .unwrap_or_default()
        .into_iter()
        .filter(|t| s.store.token_live(t, now) && has_role(&t.role))
        .map(|t| {
            let perms = s.store.perms_of(&t.role);
            let policy = crate::ai::prompt_store::latest_overlay(s, &policy_scope(&t.name));
            let count = |where_: &str| -> i64 {
                s.store
                    .db
                    .lock()
                    .unwrap()
                    .query_row(
                        &format!("SELECT COUNT(*) FROM ai_approval WHERE token=?1 AND updated_ms >= ?2 AND {where_}"),
                        params![t.name, since],
                        |r| r.get(0),
                    )
                    .unwrap_or(0)
            };
            json!({"name": t.name, "role": t.role, "enabled": is_on(s, &t.name),
                   "decide_max": perms.decide_max.map(|m| m.as_str().to_string()),
                   "policy_version": policy.as_ref().filter(|o| !o.content.trim().is_empty()).map(|o| o.version).unwrap_or(0),
                   "upper": crate::lines::chain(s, &format!("mcp:{}", t.name)).into_iter().next().unwrap_or_default(),
                   "week": {"approved": count("state='approved'"), "rejected": count("state='rejected'"),
                            "escalated": count("state='escalated'")}})
        })
        .collect()
}

/// Tokens switched on that are no longer usable (revoked, expired or without the role).
fn unusable_on(s: &State) -> Vec<String> {
    let db = s.store.db.lock().unwrap();
    let Ok(mut st) = db.prepare("SELECT key FROM setting WHERE key LIKE 'ai_approver.on.%' AND value='true'") else {
        return vec![];
    };
    let keys: Vec<String> =
        st.query_map([], |r| r.get::<_, String>(0)).map(|it| it.flatten().collect()).unwrap_or_default();
    drop(st);
    drop(db);
    keys.into_iter()
        .filter_map(|k| k.strip_prefix("ai_approver.on.").map(str::to_string))
        .filter(|t| usable_token(s, t).is_none())
        .collect()
}

/// `GET /api/ai-approver`: the AI approver tokens, status and recent decisions.
pub fn view(s: &State, p: &Principal) -> ApiResult<Value> {
    p.need(PERM)?;
    let recent: Vec<Value> = {
        let db = s.store.db.lock().unwrap();
        let mut st = db.prepare(
            "SELECT approval_id, state, reason, created_ms, updated_ms, token FROM ai_approval ORDER BY updated_ms DESC LIMIT 20",
        )?;
        let rows = st
            .query_map([], |r| {
                let id: String = r.get(0)?;
                Ok(json!({"approval_id": id.clone(), "state": r.get::<_, String>(1)?, "reason": r.get::<_, String>(2)?,
                      "created_ms": r.get::<_, i64>(3)?, "updated_ms": r.get::<_, i64>(4)?, "token": r.get::<_, String>(5)?,
                      "trace": format!("pilot/#traces?ref={id}")}))
            })?
            .flatten()
            .collect::<Vec<Value>>();
        rows
    };
    let task = crate::incidents::health::task_snapshot(TASK);
    Ok(json!({
        "tokens": token_rows(s),
        // Switched on, but no longer live or no longer an ai-supervisor: their steps pass on.
        "unusable_on": unusable_on(s),
        "status": {"queue_depth": depth(), "queue_capacity": QUEUE, "consumer": task,
                    "ai_enabled": crate::ai::profiles::ai_enabled(s)},
        "recent": recent,
        // The facts the AI is given, for the policy examples and anyone writing a policy.
        "fact_keys": FACT_KEYS,
        "can_edit": p.has(PERM),
    }))
}

#[derive(Debug, Deserialize)]
pub struct TokenBody {
    pub enabled: bool,
}

/// `PUT /api/ai-approver/tokens/:name`: switches one token's AI approver on or off (audited old ->
/// new as the setting `ai_approver.on.<token>`). Only ai-supervisor tokens can be AI approvers.
pub fn set_token(s: &State, p: &Principal, name: &str, b: &TokenBody) -> ApiResult<Value> {
    p.need(PERM)?;
    let t = name.trim().trim_start_matches("mcp:");
    let live = s.store.mcp_tokens()?.into_iter().any(|x| x.name == t && s.store.token_live(&x, now_ms()));
    if !live {
        return Err(err(StatusCode::BAD_REQUEST, format!("no live MCP token {t}")));
    }
    if usable_token(s, t).is_none() {
        return Err(err(
            StatusCode::BAD_REQUEST,
            format!("an AI approver must be an MCP token with the {ROLE} role; {t} does not have it"),
        ));
    }
    s.store.set_setting(&on_key(t), if b.enabled { "true" } else { "false" }, &p.who(), now_ms())?;
    if b.enabled {
        sweep(s);
    }
    view(s, p)
}

type S = AxState<Arc<State>>;

pub fn routes() -> Router<Arc<State>> {
    Router::new()
        .route("/api/ai-approver", get(|AxState(s): S, a: Auth| async move { view(&s, &(&a).into()).map(Json) }))
        .route(
            "/api/ai-approver/tokens/:name",
            axum::routing::put(
                |AxState(s): S,
                 a: Auth,
                 axum::extract::Path(n): axum::extract::Path<String>,
                 Json(b): Json<TokenBody>| async move { set_token(&s, &(&a).into(), &n, &b).map(Json) },
            ),
        )
        .route(
            // Who the AI approver is (no settings): screens use it to point at the AI approver page.
            "/api/ai-approver/who",
            get(|AxState(s): S, a: Auth| async move {
                Principal::from(&a).need("view")?;
                // The ai-supervisor tokens and whether each is on (no policies, no history).
                let tokens: Vec<Value> =
                    token_rows(&s).into_iter().map(|t| json!({"name": t["name"], "enabled": t["enabled"]})).collect();
                Ok::<_, crate::api::ApiError>(Json(json!({"tokens": tokens})))
            }),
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

    /// A pending run request from `requester` at `sev`, with one step for `people`, taken up like a real one.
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
        notice(s, &id);
        id
    }

    fn setup() -> Arc<State> {
        let s = Arc::new(State::for_test());
        token(&s, "ops_ai", "ai-operator");
        token(&s, "boss_ai", "ai-supervisor");
        // The approval line passes past the AI approver to its upline, kim.
        s.store.create_user("kim", "x", "admin", 0).unwrap();
        s.store.set_approvers("mcp:boss_ai", &["kim".to_string()], "boss", 1).unwrap();
        set_token(&s, &admin(&s), "boss_ai", &TokenBody { enabled: true }).unwrap();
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
        let id = request(&s, "mcp:ops_ai", "warning", &["mcp:boss_ai"]);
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
        let id2 = request(&s, "mcp:ops_ai", "warning", &["mcp:boss_ai"]);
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
        let hi = request(&s, "mcp:ops_ai", "critical", &["mcp:boss_ai"]);
        assert_eq!(people(&hi), vec!["kim".to_string()]);
        assert!(state(&s, &hi).1.contains("above the AI approver's decide_max (major)"), "{:?}", state(&s, &hi));
        // The AI defers.
        let d = request(&s, "mcp:ops_ai", "warning", &["mcp:boss_ai"]);
        fake(Ok(("defer", "not sure about the hosts")));
        handle(&s, &d).await.unwrap();
        assert_eq!((people(&d), state(&s, &d).0), (vec!["kim".to_string()], "escalated".into()));
        assert!(state(&s, &d).1.contains("the AI deferred: not sure"));
        // The model fails (no VPILOT, AI off, a bad answer): the same.
        let f = request(&s, "mcp:ops_ai", "warning", &["mcp:boss_ai"]);
        fake(Err("ai unavailable: no VPILOT answers"));
        assert!(handle(&s, &f).await.is_err());
        assert_eq!(people(&f), vec!["kim".to_string()]);
        assert!(state(&s, &f).1.starts_with("ai unavailable"));
        *FAKE.lock().unwrap() = None;
        s.store.set_setting("ai.enabled", "false", "boss", now_ms()).unwrap();
        let off = request(&s, "mcp:ops_ai", "warning", &["mcp:boss_ai"]);
        let _ = handle(&s, &off).await;
        assert!(state(&s, &off).1.starts_with("ai disabled"), "{:?}", state(&s, &off));
        assert_eq!(people(&off), vec!["kim".to_string()]);
        // Timeout is the approval system's, the same for every approver: it passes the step on.
        let late = request(&s, "mcp:ops_ai", "warning", &["mcp:boss_ai"]);
        s.store.db.lock().unwrap().execute("UPDATE approval SET created_ms=1 WHERE id=?1", [&late]).unwrap();
        assert_eq!(crate::approvers::sweep_step_timeouts(&s, now_ms()), 1);
        assert!(state(&s, &late).1.contains("no decision within 60 min"), "{:?}", state(&s, &late));
        assert_eq!(people(&late), vec!["kim".to_string()]);
        // The token loses the ai-supervisor role: treated as not live, its steps pass on and the page warns.
        s.store.db.lock().unwrap().execute("UPDATE mcp_token SET role='ai-operator' WHERE name='boss_ai'", []).unwrap();
        let lost = request(&s, "mcp:ops_ai", "warning", &["mcp:boss_ai"]);
        assert_eq!(people(&lost), vec!["kim".to_string()]);
        assert!(state(&s, &lost).1.contains("no longer has the ai-supervisor role"), "{:?}", state(&s, &lost));
        // It is no longer listed as an AI approver token (the page warns about a switched-on token that is gone).
        assert!(!view(&s, &admin(&s)).unwrap()["tokens"].to_string().contains("boss_ai"));
        assert!(view(&s, &admin(&s)).unwrap()["unusable_on"].to_string().contains("boss_ai"));
        s.store
            .db
            .lock()
            .unwrap()
            .execute("UPDATE mcp_token SET role='ai-supervisor' WHERE name='boss_ai'", [])
            .unwrap();
        // Never its own request.
        let own = request(&s, "mcp:boss_ai", "warning", &["mcp:boss_ai"]);
        assert_eq!(people(&own), vec!["kim".to_string()]);
        assert_eq!(state(&s, &own), ("escalated".into(), "the requester is the AI approver itself".into()));
    }

    #[tokio::test]
    async fn it_takes_up_only_steps_the_line_names_it_for_and_the_sweep_finds_them() {
        let _g = SERIAL.lock().await;
        let s = setup();
        let id = request(&s, "mcp:ops_ai", "warning", &["mcp:boss_ai"]);
        assert_eq!(label(&s, &id)["state"], "queued");
        assert_eq!(
            s.store.approval(&id).unwrap().unwrap().assignees,
            vec!["mcp:boss_ai".to_string()],
            "assignees unchanged"
        );
        // A step for someone else is not its work.
        let other = request(&s, "mcp:ops_ai", "warning", &["lee"]);
        assert_eq!(label(&s, &other), Value::Null);
        // The sweep (and a restart) finds a step that names the token but was not taken up yet.
        let missed = s
            .store
            .add_approval(
                &crate::repo::NewApproval {
                    kind: "book",
                    name: "fix_disk",
                    version: 1,
                    host: "",
                    params: &json!({}),
                    severity: "warning",
                    requester: "mcp:ops_ai",
                    via: "mcp",
                    deps: &json!({}),
                    purpose: "",
                },
                now_ms(),
            )
            .unwrap();
        let me = vec!["mcp:boss_ai".to_string()];
        s.store
            .set_stages(
                &missed,
                &[crate::lines::Stage { step: "next".into(), assignees: me.clone(), ..Default::default() }],
                0,
                &me,
            )
            .unwrap();
        assert_eq!(label(&s, &missed), Value::Null);
        assert_eq!(sweep(&s), 2, "the missed one, and the waiting one queued again");
        assert_eq!(label(&s, &missed)["state"], "queued");
        // A later step that names it is taken up when the earlier step is approved.
        let two = s
            .store
            .add_approval(
                &crate::repo::NewApproval {
                    kind: "book",
                    name: "fix_disk",
                    version: 1,
                    host: "",
                    params: &json!({}),
                    severity: "warning",
                    requester: "mcp:ops_ai",
                    via: "mcp",
                    deps: &json!({}),
                    purpose: "",
                },
                now_ms(),
            )
            .unwrap();
        let stages = vec![
            crate::lines::Stage { step: "next".into(), assignees: vec!["kim".into()], ..Default::default() },
            crate::lines::Stage { step: "next".into(), assignees: me.clone(), ..Default::default() },
        ];
        s.store.set_stages(&two, &stages, 0, &["kim".to_string()]).unwrap();
        let kim = Principal::for_test(&s, "kim", "admin", false);
        crate::approval::approve(&s, &kim, &two, "").await.unwrap();
        assert_eq!(label(&s, &two)["state"], "queued");
    }

    #[test]
    fn each_ai_supervisor_token_is_switched_on_by_itself_and_audited_old_to_new() {
        let s = State::for_test();
        token(&s, "boss_ai", "ai-supervisor");
        token(&s, "both_ai", "ai-operator,ai-supervisor");
        token(&s, "ops_ai", "ai-operator");
        let viewer = Principal::for_test(&s, "v", "viewer", false);
        assert!(view(&s, &viewer).is_err());
        assert!(set_token(&s, &viewer, "boss_ai", &TokenBody { enabled: true }).is_err());
        let v = set_token(&s, &admin(&s), "mcp:boss_ai", &TokenBody { enabled: true }).unwrap();
        let rows = v["tokens"].as_array().unwrap();
        let names: Vec<&str> = rows.iter().map(|t| t["name"].as_str().unwrap()).collect();
        assert!(names.contains(&"boss_ai") && names.contains(&"both_ai") && !names.contains(&"ops_ai"), "{names:?}");
        let boss = rows.iter().find(|t| t["name"] == "boss_ai").unwrap();
        assert_eq!((boss["enabled"].as_bool(), boss["decide_max"].as_str()), (Some(true), Some("major")));
        assert_eq!(rows.iter().find(|t| t["name"] == "both_ai").unwrap()["enabled"], false, "each token on its own");
        assert!(set_token(&s, &admin(&s), "nope", &TokenBody { enabled: true }).is_err());
        let e = set_token(&s, &admin(&s), "ops_ai", &TokenBody { enabled: true }).unwrap_err();
        assert_eq!(e.0, StatusCode::BAD_REQUEST);
        assert!(e.1.contains("ai-supervisor role"), "{}", e.1);
        set_token(&s, &admin(&s), "boss_ai", &TokenBody { enabled: false }).unwrap();
        let rows: Vec<(Option<String>, Option<String>)> = {
            let db = s.store.db.lock().unwrap();
            let mut st = db
                .prepare("SELECT old_value, new_value FROM audit_log WHERE action='setting.change' AND target='ai_approver.on.boss_ai' ORDER BY id")
                .unwrap();
            st.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap().flatten().collect()
        };
        assert_eq!(rows, vec![(None, Some("true".into())), (Some("true".into()), Some("false".into()))]);
    }

    #[tokio::test]
    async fn two_tokens_with_their_own_policies_each_decide_only_their_own_steps() {
        let _g = SERIAL.lock().await;
        let s = setup();
        token(&s, "web_ai", "ai-supervisor");
        set_token(&s, &admin(&s), "web_ai", &TokenBody { enabled: true }).unwrap();
        crate::ai::prompt_store::put_overlay(
            &s,
            &admin(&s),
            &policy_scope("boss_ai"),
            "Approve database log cleanup.",
            "",
        )
        .unwrap();
        crate::ai::prompt_store::put_overlay(&s, &admin(&s), &policy_scope("web_ai"), "Approve web cache purges.", "")
            .unwrap();
        let a = request(&s, "mcp:ops_ai", "warning", &["mcp:boss_ai"]);
        let b = request(&s, "mcp:ops_ai", "warning", &["mcp:web_ai"]);
        assert_eq!(label(&s, &a)["token"], "boss_ai");
        assert_eq!(label(&s, &b)["token"], "web_ai");
        // Each run gets its own token's policy.
        assert!(system_prompt(&s, "boss_ai").0.contains("Approve database log cleanup."));
        assert!(!system_prompt(&s, "boss_ai").0.contains("web cache"));
        assert!(system_prompt(&s, "web_ai").0.contains("Approve web cache purges."));
        fake(Ok(("reject", "not a database cleanup | ")));
        handle(&s, &a).await.unwrap();
        fake(Ok(("approve", "a web cache purge | Approve web cache purges.")));
        handle(&s, &b).await.unwrap();
        *FAKE.lock().unwrap() = None;
        assert_eq!(s.store.approval(&a).unwrap().unwrap().approver, "mcp:boss_ai");
        assert_eq!(s.store.approval(&b).unwrap().unwrap().approver, "mcp:web_ai");
        let h = history(&s, &admin(&s), &HistoryQuery { token: "web_ai".into(), ..Default::default() }).unwrap();
        assert_eq!(h["total"], 1);
        // A token that is off leaves its steps to people and the step timeout.
        set_token(&s, &admin(&s), "web_ai", &TokenBody { enabled: false }).unwrap();
        let off = request(&s, "mcp:ops_ai", "warning", &["mcp:web_ai"]);
        assert_eq!(label(&s, &off), Value::Null);
        assert_eq!(sweep(&s), 0, "nothing for a token that is off");
        s.store.db.lock().unwrap().execute("UPDATE approval SET created_ms=1 WHERE id=?1", [&off]).unwrap();
        assert_eq!(crate::approvers::sweep_step_timeouts(&s, now_ms()), 1);
        assert_ne!(
            s.store.approval(&off).unwrap().unwrap().assignees,
            vec!["mcp:web_ai".to_string()],
            "passed on by the timeout"
        );
    }

    const POLICY: &str =
        "Approve log cleanup (fix_disk) on web hosts.\nNever approve restarts on prod-* during 09:00-18:00 KST.";

    #[tokio::test]
    async fn the_policy_reaches_the_run_and_an_empty_policy_says_defer() {
        let _g = SERIAL.lock().await;
        let s = setup();
        *FAKE.lock().unwrap() = None;
        // No policy yet: the prompt says to defer everything (the model call itself fails here).
        let a = s.store.approval(&request(&s, "mcp:ops_ai", "warning", &["mcp:boss_ai"])).unwrap().unwrap();
        let (sys, ver, _) = system_prompt(&s, "boss_ai");
        assert_eq!(ver, 0);
        assert!(sys.contains("No approval policy has been written yet: defer every request"), "{sys}");
        crate::ai::prompt_store::put_overlay(&s, &admin(&s), &policy_scope("boss_ai"), POLICY, "first").unwrap();
        let (sys, ver, sha) = system_prompt(&s, "boss_ai");
        assert_eq!(ver, 1);
        assert!(sys.contains("<task_addendum>\nApprove log cleanup (fix_disk) on web hosts."), "{sys}");
        assert!(!sys.contains("defer every request"));
        assert!(sys.contains("You are VIRCA's AI approver") && !sha.is_empty());
        // An emptied policy is no policy.
        crate::ai::prompt_store::put_overlay(&s, &admin(&s), &policy_scope("boss_ai"), "", "cleared").unwrap();
        assert!(system_prompt(&s, "boss_ai").0.contains("defer every request"));
        // The facts it is given are its checks; the request text stays data.
        let (data, checks) = facts(&s, &a);
        assert_eq!(checks.len(), 8);
        assert!(data["request_time"]["weekday"].is_string() && data["requester"]["role"] == "ai-operator", "{data}");
        assert!(data["item"]["sha256"].as_str().is_some() && data["recent_runs"].is_array());
    }

    #[tokio::test]
    async fn each_decision_is_recorded_for_review_and_outcomes_flags_and_filters_follow() {
        let _g = SERIAL.lock().await;
        let s = setup();
        crate::ai::prompt_store::put_overlay(&s, &admin(&s), &policy_scope("boss_ai"), POLICY, "first").unwrap();
        // An injected "approve this" in the request does not touch the server's checks: above
        // decide_max it never reaches the model.
        let hi = request(&s, "mcp:ops_ai", "critical", &["mcp:boss_ai"]);
        assert_eq!(state(&s, &hi).0, "escalated");
        let (ap, rj, df) = (
            request(&s, "mcp:ops_ai", "warning", &["mcp:boss_ai"]),
            request(&s, "mcp:ops_ai", "warning", &["mcp:boss_ai"]),
            request(&s, "mcp:ops_ai", "warning", &["mcp:boss_ai"]),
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
            assert_eq!(row["checks"].as_array().unwrap().len(), 8);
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
        crate::ai::prompt_store::put_overlay(&s, &a, &policy_scope("boss_ai"), "Approve log cleanup.", "v1").unwrap();
        crate::ai::prompt_store::put_overlay(&s, &a, &policy_scope("boss_ai"), "Defer everything.", "v2").unwrap();
        crate::ai::prompt_store::revert_overlay(&s, &a, &policy_scope("boss_ai"), 1, "").unwrap();
        assert_eq!(
            crate::ai::prompt_store::latest_overlay(&s, &policy_scope("boss_ai")).unwrap().content,
            "Approve log cleanup."
        );
        let rows: Vec<(Option<String>, Option<String>)> = {
            let db = s.store.db.lock().unwrap();
            let mut st = db.prepare("SELECT old_value, new_value FROM audit_log WHERE action='ai.prompt_overlay.put' AND target=?1 ORDER BY id").unwrap();
            st.query_map([policy_scope("boss_ai")], |r| Ok((r.get(0)?, r.get(1)?))).unwrap().flatten().collect()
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
            crate::ai::prompt_store::put_overlay(&s, &viewer, &policy_scope("boss_ai"), "x", "").is_err(),
            "people with settings.manage only"
        );
    }

    /// Every policy example on the AI approver page uses only facts the AI is given, and every
    /// listed fact is in the facts.
    #[tokio::test]
    async fn policy_examples_use_only_facts_the_ai_gets() {
        let _g = SERIAL.lock().await;
        let s = setup();
        let raw = include_str!("../../../web/src/features/settings/core/approvalPolicyExamples.json");
        let v: Value = serde_json::from_str(raw).unwrap();
        let examples = v["examples"].as_array().unwrap();
        assert!(examples.len() >= 25, "{}", examples.len());
        for e in examples {
            for f in e["facts"].as_array().unwrap() {
                assert!(FACT_KEYS.contains(&f.as_str().unwrap()), "example {}: unknown fact {f}", e["id"]);
            }
            assert!(!e["title"].as_str().unwrap().is_empty() && !e["text"].as_str().unwrap().is_empty());
        }
        let a = s.store.approval(&request(&s, "mcp:ops_ai", "warning", &["mcp:boss_ai"])).unwrap().unwrap();
        let (data, _) = facts(&s, &a);
        for key in FACT_KEYS {
            let mut cur = &data;
            for part in key.split('.') {
                let (name, list) = match part.strip_suffix("[]") {
                    Some(n) => (n, true),
                    None => (part, false),
                };
                cur = &cur[name];
                assert!(!cur.is_null(), "fact {key} is missing: {data}");
                if list {
                    assert!(cur.is_array(), "{key}");
                    break; // the list may be empty here; its entries are built in facts_at
                }
            }
        }
    }
}
