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
  flag_ms      INTEGER NOT NULL DEFAULT 0,
  matched      TEXT NOT NULL DEFAULT '',   -- JSON: each policy item, whether it applied and why not
  item_n       INTEGER NOT NULL DEFAULT 0, -- the item the AI cited
  item_title   TEXT NOT NULL DEFAULT '',
  hosts        TEXT NOT NULL DEFAULT '',   -- the target host names, comma separated (for the log's host filter)
  kind         TEXT NOT NULL DEFAULT 'run' -- run | review (a flow review step, approval_id fr-...)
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
    for r in crate::flow_reviews::pending(s) {
        if step_token(s, &r.assignees).is_none() {
            continue;
        }
        match row(s, &r.id) {
            Some((_, st, _)) if st == "queued" || st == "running" => {
                enqueue(&r.id);
                n += 1;
            }
            Some(_) => {}
            None => {
                notice(s, &r.id);
                n += 1;
            }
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
    if id.starts_with("fr-") {
        notice_review(s, id);
        return;
    }
    let Ok(Some(a)) = s.store.approval(id) else { return };
    if a.status != "pending" {
        return;
    }
    // A step for a token that is off is left to people and the step timeout.
    let Some(token) = step_token(s, &a.assignees) else { return };
    let me = format!("mcp:{token}");
    let now = now_ms();
    let hosts: String = crate::approval::targets(s, &a)
        .into_iter()
        .filter_map(|t| t["hostname"].as_str().map(str::to_string))
        .collect::<Vec<_>>()
        .join(",");
    let _ = s.store.db.lock().unwrap().execute(
        "INSERT OR REPLACE INTO ai_approval (approval_id, token, state, reason, created_ms, updated_ms, requester, item, hosts)
         VALUES (?1,?2,'queued','',?3,?3,?4,?5,?6)",
        params![id, token, now, a.requester, format!("{}:{} v{}", a.kind, a.name, a.version), hosts],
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

/// A flow review step became current or was passed on: when it names a switched-on AI approver token,
/// take it up. Its own flow, a token that is not live or a flow above its decide_max go straight on.
fn notice_review(s: &State, id: &str) {
    let Some(r) = crate::flow_reviews::find(s, id) else { return };
    if r.status != "pending" {
        return;
    }
    let Some(token) = step_token(s, &r.assignees) else { return };
    let me = format!("mcp:{token}");
    let bd = crate::flow_reviews::breakdown(s, &r);
    let hosts = bd["hosts"]
        .as_array()
        .map(|h| h.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(","))
        .unwrap_or_default();
    let now = now_ms();
    let _ = s.store.db.lock().unwrap().execute(
        "INSERT OR REPLACE INTO ai_approval (approval_id, token, state, reason, created_ms, updated_ms, requester, item, hosts, kind)
         VALUES (?1,?2,'queued','',?3,?3,?4,?5,?6,'review')",
        params![id, token, now, r.author, format!("flow:{} v{}", r.name, r.version), hosts],
    );
    if r.author == me {
        escalate(s, id, "the flow was written by the AI approver itself");
        return;
    }
    let sev = actionbook::Severity::parse(bd["summary"]["max_function_severity"].as_str().unwrap_or("normal"))
        .unwrap_or_default();
    match token_perms(s, &token) {
        None => escalate(s, id, &format!("the AI approver token {token} is not live or no longer has the {ROLE} role")),
        Some(p) if !p.may_decide("flow.review", sev) => escalate(
            s,
            id,
            &format!(
                "the flow uses {} functions, above the AI approver's decide_max ({})",
                sev.as_str(),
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
    if id.starts_with("fr-") {
        crate::flow_reviews::pass_on(s, id, &me, &format!("escalated by AI approver: {reason}"), &actor(&token));
        return;
    }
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
    /// The number of the policy item that decided (0 when it defers).
    #[serde(default)]
    item: i64,
}

/// What the run was given, kept with the decision for review.
#[derive(Debug, Clone, Default)]
struct Given {
    policy_version: i64,
    prompt_sha: String,
    checks: Vec<String>,
}

/// The token's policy (its latest version) and that version number.
pub fn policy_of(s: &State, token: &str) -> (crate::ai_policy::Policy, i64) {
    match crate::ai::prompt_store::latest_overlay(s, &policy_scope(token)) {
        Some(o) => (crate::ai_policy::parse(&o.content), o.version),
        None => (Default::default(), 0),
    }
}

fn record_matched(s: &State, id: &str, eval: &[Value], version: i64) {
    let _ = s.store.db.lock().unwrap().execute(
        "UPDATE ai_approval SET matched=?2, policy_version=?3 WHERE approval_id=?1",
        params![id, serde_json::to_string(eval).unwrap_or_default(), version],
    );
}

fn record_answer(s: &State, id: &str, a: &Answer, g: &Given, item_title: &str) {
    let _ = s.store.db.lock().unwrap().execute(
        "UPDATE ai_approval SET decision=?2, policy_quote=?3, policy_version=?4, prompt_sha=?5, trace_ref=?6, checks=?7, decided_ms=?8,
                item_n=?9, item_title=?10
         WHERE approval_id=?1",
        params![id, a.decision, short(&a.policy_quote), g.policy_version, g.prompt_sha, format!("pilot/#traces?ref={id}"),
                serde_json::to_string(&g.checks).unwrap_or_default(), now_ms(), a.item, item_title],
    );
}

/// Decides one request (the consumer's work). Errors are the consumer's, for its health record.
pub async fn handle(s: &Arc<State>, id: &str) -> Result<(), String> {
    let Some((token, state, _)) = row(s, id) else { return Ok(()) };
    if state != "queued" {
        return Ok(());
    }
    if id.starts_with("fr-") {
        return handle_review(s, id, &token).await;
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
    let (data, checks) = facts(s, &a);
    // A request whose content cannot be read is never decided by the AI.
    if let Some(e) = data["breakdown"]["errors"].as_array().and_then(|v| v.first()).and_then(Value::as_str) {
        escalate(s, id, &format!("the request's content cannot be broken down: {e}"));
        return Ok(());
    }
    // The server picks the policy items that apply; none: pass on without asking the AI.
    let (policy, version) = policy_of(s, &token);
    let eval = crate::ai_policy::evaluate(&policy, &data);
    record_matched(s, id, &eval, version);
    let items = crate::ai_policy::applying(&policy, &eval);
    if items.is_empty() {
        // Kept in the Decision history as "no item" (the AI was not asked).
        let _ = s.store.db.lock().unwrap().execute(
            "UPDATE ai_approval SET decision='no_item', decided_ms=?2 WHERE approval_id=?1",
            params![id, now_ms()],
        );
        escalate(s, id, "no policy item applies");
        return Ok(());
    }
    let (answer, given) = match ask(s, &token, &a.id, &data, checks, &items, version).await {
        Ok(v) => v,
        Err(e) => {
            escalate(s, id, &short(&e));
            return Err(e);
        }
    };
    let cited = items.iter().find(|(n, _)| *n as i64 == answer.item).map(|(_, it)| it.title.clone());
    record_answer(s, id, &answer, &given, cited.as_deref().unwrap_or(""));
    if matches!(answer.decision.as_str(), "approve" | "reject") && cited.is_none() {
        escalate(s, id, &format!("the AI cited item {}, which does not apply to this request", answer.item));
        return Ok(());
    }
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

/// The facts for a flow review: the flow version, its diff against the last reviewed version, the
/// breakdown, the author, and the deploy and review state of what it references.
fn review_facts(s: &State, r: &crate::flow_reviews::ReviewRequest, f: &crate::repo::Book) -> (Value, Vec<String>) {
    use chrono::{Datelike, Timelike};
    let now = chrono::Local::now();
    let bd = crate::flow_reviews::breakdown(s, r);
    let versions = s.store.book_versions("flow", &r.name).unwrap_or_default();
    let last = versions
        .iter()
        .filter(|v| v.version < r.version)
        .find(|v| s.store.flow_review(&r.name, &v.sha256).ok().flatten().is_some());
    let diff = match last {
        Some(l) => {
            let old: Vec<&str> = l.content.lines().collect();
            let new: Vec<&str> = f.content.lines().collect();
            let removed: Vec<String> = old.iter().filter(|x| !new.contains(x)).map(|x| format!("- {x}")).collect();
            let added: Vec<String> = new.iter().filter(|x| !old.contains(x)).map(|x| format!("+ {x}")).collect();
            json!({"last_reviewed_version": l.version, "removed": removed, "added": added})
        }
        None => json!({"last_reviewed_version": Value::Null, "note": "no earlier reviewed version"}),
    };
    let cat = crate::content::approved_catalog(s).unwrap_or_default();
    let deployed = crate::content::deployed_names(s).unwrap_or_default();
    let mut books = vec![];
    for b in actionbook::parse(&f.content).map(|sc| sc.book_refs()).unwrap_or_default() {
        let bk = s.store.book("book", &b, None).ok().flatten();
        let imports =
            bk.as_ref().and_then(|x| actionbook::parse(&x.content).ok()).map(|sc| sc.imports()).unwrap_or_default();
        books.push(json!({"name": b, "exists": bk.is_some(), "version": bk.as_ref().map(|x| x.version), "valid": bk.as_ref().map(|x| x.valid),
                          "imports_deployed": imports.iter().all(|i| deployed.contains(i))}));
    }
    let functions: Vec<Value> = bd["functions"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .map(|fun| {
            let name = fun["name"].as_str().unwrap_or("");
            json!({"name": name, "severity": fun["severity"], "approved": cat.get(name).is_some()})
        })
        .collect();
    let (kind, name) = match r.author.strip_prefix("mcp:") {
        Some(t) => ("token", t.to_string()),
        None => ("person", r.author.clone()),
    };
    let role = if kind == "token" {
        s.store.mcp_tokens().ok().and_then(|v| v.into_iter().find(|t| t.name == name)).map(|t| t.role)
    } else {
        s.store.user(&name).ok().flatten().map(|u| u.role)
    }
    .unwrap_or_default();
    let weekday = now.weekday();
    let targets: Vec<Value> = bd["hosts"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .map(|h| {
            let host = h.as_str().and_then(|x| crate::exec::resolve_host(s, x).ok().flatten());
            json!({"hostname": h, "group": host.as_ref().map(|x| x.action_group.clone()).unwrap_or_default(),
               "tags": host.as_ref().map(|x| x.tags.clone()).unwrap_or_default(),
               "state": host.as_ref().map(|x| x.state.clone()).unwrap_or_default()})
        })
        .collect();
    let data = json!({
        "request_kind": "review",
        "request": {"kind": "review", "name": r.name, "version": r.version, "severity": bd["summary"]["max_function_severity"],
                    "requester": r.author},
        "request_time": {"local": now.format("%Y-%m-%d %H:%M").to_string(), "date": now.format("%Y-%m-%d").to_string(),
                         "weekday": weekday.to_string(), "local_hour": now.hour(),
                         "weekend": matches!(weekday, chrono::Weekday::Sat | chrono::Weekday::Sun), "timezone": timezone_name(&now)},
        "requester": {"name": name, "kind": kind, "role": role},
        "item": {"kind": "flow", "name": r.name, "version_requested": r.version, "version_current": f.version,
                 "sha256": f.sha256, "content": f.content.chars().take(4_000).collect::<String>()},
        "diff": diff,
        "breakdown": bd,
        "references": {"books": books, "functions": functions},
        "targets": targets,
    });
    let checks = ["request_kind", "item_version_sha", "diff", "breakdown", "references", "requester", "request_time"];
    (data, checks.iter().map(|c| c.to_string()).collect())
}

/// Decides one flow review step: the same checks as a person (never one's own flow, the flow valid,
/// its functions within decide_max), the token's review items, then `review_flow` like a person.
async fn handle_review(s: &Arc<State>, id: &str, token: &str) -> Result<(), String> {
    let Some(r) = crate::flow_reviews::find(s, id) else { return Ok(()) };
    if r.status != "pending" {
        set_state(s, id, "escalated", &format!("already {}", r.status));
        return Ok(());
    }
    if !is_on(s, token) {
        escalate(s, id, &format!("the AI approver {token} was turned off"));
        return Ok(());
    }
    if !claim(s, id) {
        return Ok(());
    }
    let Some(p) = principal(s, token) else {
        escalate(s, id, &format!("the AI approver token {token} is not live or no longer has the {ROLE} role"));
        return Ok(());
    };
    let Some(f) = s.store.book("flow", &r.name, None).ok().flatten() else {
        escalate(s, id, "the flow no longer exists");
        return Ok(());
    };
    if f.sha256 != r.sha256 {
        escalate(s, id, "the flow changed after the review step opened");
        return Ok(());
    }
    if p.check_not_self(&f.created_by).is_err() || f.created_by == format!("mcp:{token}") {
        escalate(s, id, "the flow was written by the AI approver itself");
        return Ok(());
    }
    if !f.valid {
        escalate(s, id, &format!("the flow is invalid: {}", f.last_error));
        return Ok(());
    }
    let (data, checks) = review_facts(s, &r, &f);
    if let Some(e) = data["breakdown"]["errors"].as_array().and_then(|v| v.first()).and_then(Value::as_str) {
        escalate(s, id, &format!("the flow cannot be broken down: {e}"));
        return Ok(());
    }
    let sev = actionbook::Severity::parse(data["request"]["severity"].as_str().unwrap_or("normal")).unwrap_or_default();
    if !p.perms.may_decide("flow.review", sev) {
        escalate(s, id, &format!("the flow uses {} functions, above the AI approver's decide_max", sev.as_str()));
        return Ok(());
    }
    let (policy, version) = policy_of(s, token);
    let eval = crate::ai_policy::evaluate(&policy, &data);
    record_matched(s, id, &eval, version);
    let items = crate::ai_policy::applying(&policy, &eval);
    if items.is_empty() {
        let _ = s.store.db.lock().unwrap().execute(
            "UPDATE ai_approval SET decision='no_item', decided_ms=?2 WHERE approval_id=?1",
            params![id, now_ms()],
        );
        escalate(s, id, "no policy item applies");
        return Ok(());
    }
    let (answer, given) = match ask(s, token, id, &data, checks, &items, version).await {
        Ok(v) => v,
        Err(e) => {
            escalate(s, id, &short(&e));
            return Err(e);
        }
    };
    let cited = items.iter().find(|(n, _)| *n as i64 == answer.item).map(|(_, it)| it.title.clone());
    record_answer(s, id, &answer, &given, cited.as_deref().unwrap_or(""));
    let reason = short(answer.reason.trim());
    let reason = if reason.is_empty() { "no reason given".to_string() } else { reason };
    match answer.decision.as_str() {
        "approve" if cited.is_some() => match crate::api_ops::review_flow(s, &p, &r.name, &r.sha256, &reason) {
            Ok(_) => {
                set_state(s, id, "approved", &reason);
                s.store.audit(
                    &actor(token),
                    "approval.ai.reviewed",
                    &r.name,
                    &format!("v{} {reason} (trace: pilot/#traces?ref={id})", r.version),
                    now_ms(),
                );
            }
            Err(e) => escalate(s, id, &format!("the review failed: {}", e.1)),
        },
        "approve" | "reject" if cited.is_none() => {
            escalate(s, id, &format!("the AI cited item {}, which does not apply to this request", answer.item))
        }
        "reject" => escalate(s, id, &format!("the AI rejected the review: {reason}")),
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
    let breakdown = crate::breakdown::for_approval(s, a);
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
        "request_kind": "run",
        "request": {"id": a.id, "kind": a.kind, "name": a.name, "version": a.version, "severity": a.severity,
                    "params": a.params, "purpose": a.purpose, "requester": a.requester, "via": a.via},
        "request_time": {"local": now.format("%Y-%m-%d %H:%M").to_string(), "date": now.format("%Y-%m-%d").to_string(),
                         "weekday": weekday.to_string(), "local_hour": now.hour(),
                         "weekend": matches!(weekday, chrono::Weekday::Sat | chrono::Weekday::Sun),
                         "timezone": timezone_name(&now)},
        "requester": {"name": name, "kind": kind, "role": role},
        "item": {"kind": a.kind, "name": a.name, "severity": a.severity, "version_requested": a.version,
                 "version_current": current, "sha256": sha, "content": content.chars().take(4_000).collect::<String>()},
        "breakdown": breakdown,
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
        "breakdown",
        "target_hosts",
        "recent_runs",
        "recent_incidents",
    ];
    (data, checks.iter().map(|c| c.to_string()).collect())
}

/// Every fact the AI is given, as paths into the facts (`[]` marks a list). Policy examples may only
/// rely on these (a test checks the AI approver page's examples, web/src/features/settings/core/approvalPolicyExamples.json, against them).
pub const FACT_KEYS: &[&str] = &[
    "request_kind",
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
    "breakdown.functions[].name",
    "breakdown.functions[].severity",
    "breakdown.summary.max_function_severity",
    "breakdown.summary.writes",
    "breakdown.summary.books",
    "breakdown.fan_out.max_hosts",
    "breakdown.fan_out.parallel",
    "breakdown.fan_out.batch",
    "breakdown.fan_out.est_calls",
    "breakdown.fan_out.flags",
    "breakdown.context.author",
    "breakdown.context.diff",
    "breakdown.context.references",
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
fn system_prompt(s: &State, items: &[(usize, &crate::ai_policy::Item)], review: bool) -> (String, String) {
    let r = crate::ai::prompt_store::compose_with_task_scope(s, crate::ai::prompt_store::APPROVE_WORK, None);
    let mut sys = format!("{}\n\n{}", r.system, crate::ai_policy::render_for_ai(items));
    if review {
        sys.push_str(
            "\n\n<request_kind>This request is an ActionFlow review, not a run: approve means this flow version is \
             reviewed and may run (each run still needs its own approval above the approval-free level); reject or defer \
             passes the review to a person. Judge the flow by its breakdown, its diff against the last reviewed version and \
             the state of what it references.</request_kind>",
        );
    }
    let sha = {
        use sha2::Digest;
        hex::encode(sha2::Sha256::digest(sys.as_bytes()))
    };
    (sys, sha)
}

/// One decision on a VPILOT (route `approval`): the composed prompt and the facts, no tools.
async fn ask(
    s: &Arc<State>,
    token: &str,
    ref_id: &str,
    data: &Value,
    checks: Vec<String>,
    items: &[(usize, &crate::ai_policy::Item)],
    policy_version: i64,
) -> Result<(Answer, Given), String> {
    let (system, prompt_sha) = system_prompt(s, items, data["request_kind"].as_str() == Some("review"));
    let user =
        format!("<request untrusted=\"true\">\n{}\n</request>", serde_json::to_string_pretty(data).unwrap_or_default());
    let given = Given { policy_version, prompt_sha, checks };
    #[cfg(test)]
    {
        *LAST.lock().unwrap() = Some((system.clone(), user.clone()));
        if let Some(f) = FAKE.lock().unwrap().clone() {
            return f.map(|(decision, reason)| {
                // "reason | quote | item"
                let mut parts = reason.split(" | ");
                let _ = parts.next();
                let policy_quote = parts.next().unwrap_or("").to_string();
                let item = parts.next().and_then(|x| x.trim().parse().ok()).unwrap_or(1);
                (Answer { decision, policy_quote, item, reason }, given)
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
            "policy_quote": {"type": "string"},
            "item": {"type": "integer"}},
            "required": ["decision", "reason", "policy_quote", "item"], "additionalProperties": false},
    });
    let who = format!("mcp:{token}");
    let (value, usage) = crate::ai::complete(s, "struct", &user, &opts, "approver", ref_id, &who).await?;
    crate::ai::trace_store::audit_ai_call(
        s,
        &who,
        "approver",
        ref_id,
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
    /// A target host name (part of it).
    pub host: String,
    /// "1": an operator flagged it (wrong or right).
    pub flagged: String,
    /// `run` | `review` ("": both).
    pub kind: String,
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
    if !q.host.trim().is_empty() {
        conds.push(format!("instr(lower(hosts), {}) > 0", bind(V::Text(q.host.trim().to_lowercase()))));
    }
    if !q.kind.is_empty() {
        conds.push(format!("kind = {}", bind(V::Text(q.kind.clone()))));
    }
    if q.flagged == "1" {
        conds.push("flag != ''".into());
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
                decided_ms, run_id, run_status, incident_after, human_decision, human_by, flag, flag_note, flag_by, state, token,
                item_n, item_title, matched, hosts,
                COALESCE((SELECT severity FROM approval WHERE approval.id = ai_approval.approval_id),
                         (SELECT severity FROM flow_review_request f WHERE f.id = ai_approval.approval_id)), kind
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
                "item_n": r.get::<_, i64>(21)?, "item_title": r.get::<_, String>(22)?,
                "matched": serde_json::from_str::<Value>(&r.get::<_, String>(23)?).unwrap_or(Value::Null),
                "hosts": r.get::<_, String>(24)?, "severity": r.get::<_, Option<String>>(25)?.unwrap_or_default(),
                "kind": r.get::<_, String>(26)?,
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
                   "policy_items": policy.as_ref().map(|o| crate::ai_policy::parse(&o.content).items.len()).unwrap_or(0),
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

fn suggest(s: &State) -> Value {
    use std::collections::BTreeSet;
    let hosts = s.store.list().unwrap_or_default();
    let tags: BTreeSet<String> = hosts.iter().flat_map(|h| h.tags.clone()).collect();
    let mut groups: BTreeSet<String> = hosts.iter().map(|h| h.action_group.clone()).filter(|g| !g.is_empty()).collect();
    groups.extend(s.store.groups().unwrap_or_default().into_iter().map(|g| g.name));
    let mut requesters: Vec<String> = s.store.users().unwrap_or_default().into_iter().map(|u| u.username).collect();
    requesters.extend(
        s.store
            .mcp_tokens()
            .unwrap_or_default()
            .into_iter()
            .filter(|t| s.store.token_live(t, now_ms()))
            .map(|t| format!("mcp:{}", t.name)),
    );
    let functions: BTreeSet<String> = crate::content::approved_catalog(s)
        .map(|c| c.functions().map(|f| f.name.clone()).collect())
        .unwrap_or_default();
    json!({"hosts": hosts.iter().map(|h| h.hostname.clone()).collect::<BTreeSet<_>>(), "tags": tags, "groups": groups,
           "requesters": requesters, "roles": s.store.roles().unwrap_or_default().into_iter().map(|r| r.name).collect::<Vec<_>>(),
           "functions": functions})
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
        // Choices for the policy item conditions (hosts, tags, groups, requesters, roles, functions).
        "suggest": suggest(s),
        // The condition fields a policy item may use.
        "condition_fields": crate::ai_policy::CONDITION_FIELDS,
        "can_edit": p.has(PERM),
    }))
}

#[derive(Debug, Deserialize)]
pub struct PolicyBody {
    pub items: Vec<crate::ai_policy::Item>,
    #[serde(default)]
    pub note: String,
}

fn live_supervisor(s: &State, name: &str) -> ApiResult<String> {
    let t = name.trim().trim_start_matches("mcp:").to_string();
    if usable_token(s, &t).is_none() {
        return Err(err(StatusCode::BAD_REQUEST, format!("{t} is not a live MCP token with the {ROLE} role")));
    }
    Ok(t)
}

/// `GET /api/ai-approver/tokens/:name/policy`: the items, version and the plain-text reading.
pub fn get_policy(s: &State, p: &Principal, name: &str) -> ApiResult<Value> {
    p.need(PERM)?;
    let t = name.trim().trim_start_matches("mcp:");
    let (policy, version) = policy_of(s, t);
    let o = crate::ai::prompt_store::latest_overlay(s, &policy_scope(t));
    Ok(json!({"token": t, "scope": policy_scope(t), "version": version, "items": policy.items,
              "by": o.as_ref().map(|o| o.by.clone()).unwrap_or_default(), "ms": o.as_ref().map(|o| o.ms).unwrap_or(0),
              "text": crate::ai_policy::as_text(&policy),
              "summaries": policy.items.iter().map(|i| crate::ai_policy::summary(&i.applies_when)).collect::<Vec<_>>()}))
}

/// `PUT /api/ai-approver/tokens/:name/policy`: saves the whole list as a new version (validated,
/// audited old -> new by the overlay store). Only people change it.
pub fn put_policy(s: &State, p: &Principal, name: &str, b: &PolicyBody) -> ApiResult<Value> {
    p.need(PERM)?;
    let t = live_supervisor(s, name)?;
    let pol = crate::ai_policy::Policy { items: b.items.clone() };
    crate::ai_policy::validate(&pol).map_err(|e| err(StatusCode::BAD_REQUEST, e))?;
    let content =
        if pol.items.is_empty() { String::new() } else { serde_json::to_string_pretty(&pol).unwrap_or_default() };
    crate::ai::prompt_store::put_overlay(s, p, &policy_scope(&t), &content, &b.note)?;
    get_policy(s, p, &t)
}

#[derive(Debug, Deserialize)]
pub struct DraftBody {
    /// What the operator wants, in plain words ("weekends only, dev servers…", "merge items 2 and 4",
    /// "explain why request X would not match").
    pub instruction: String,
    /// The items in the editor now (unsaved ones included); empty for a new policy.
    #[serde(default)]
    pub items: Vec<crate::ai_policy::Item>,
}

/// Item templates people see on the page, a few given to Ask AI as examples.
const TEMPLATES: &str = include_str!("../../../web/src/features/settings/core/approvalPolicyExamples.json");

#[cfg(test)]
static DRAFT_FAKE: std::sync::Mutex<Option<Value>> = std::sync::Mutex::new(None);

/// Turns the model's answer into a checked proposal (or an explanation).
fn proposal_from(value: &Value, current: &[crate::ai_policy::Item]) -> Value {
    let summary = value["summary"].as_str().unwrap_or("").to_string();
    if value["kind"] == "explain" {
        return json!({"kind": "explain", "summary": summary, "explanation": value["explanation"].as_str().unwrap_or(&summary)});
    }
    let mut items: Vec<crate::ai_policy::Item> = vec![];
    let mut problems: Vec<String> = vec![];
    for (i, v) in value["items"].as_array().cloned().unwrap_or_default().into_iter().enumerate() {
        let w: crate::ai_policy::AppliesWhen = match serde_json::from_value(v["applies_when"].clone()) {
            Ok(w) => w,
            Err(e) => {
                problems.push(format!("item {}: conditions: {e}", i + 1));
                Default::default()
            }
        };
        // Keep an item's id when it changes an existing item, so the diff shows changed and moved.
        let id = v["id"]
            .as_str()
            .filter(|id| current.iter().any(|c| c.id == *id))
            .map(str::to_string)
            .unwrap_or_else(|| format!("a{}{}", now_ms() % 1_000_000, i));
        items.push(crate::ai_policy::Item {
            id,
            title: v["title"].as_str().unwrap_or("").to_string(),
            enabled: v["enabled"].as_bool().unwrap_or(true),
            applies_when: w,
            body: v["body"].as_str().unwrap_or("").to_string(),
        });
    }
    if items.is_empty() {
        problems.push("the proposal has no items".into());
    }
    if let Err(e) = crate::ai_policy::validate(&crate::ai_policy::Policy { items: items.clone() }) {
        problems.push(e);
    }
    json!({"kind": "proposal", "summary": summary, "items": items,
           "problem": if problems.is_empty() { Value::Null } else { json!(problems.join("; ")) }})
}

/// `POST /api/ai-approver/tokens/:name/draft`: Ask AI on the whole item list. It gets the current
/// items, the condition fields, the facts the approver AI is given, the choices (hosts, tags, groups,
/// requesters, roles, functions with severities) and a few templates, and returns either a full
/// proposed list (checked with the save validator) and a short summary, or an explanation. It never
/// saves and never decides approvals; audited as `ai_approver.policy_draft`.
pub async fn draft_policy(s: &Arc<State>, p: &Principal, name: &str, b: &DraftBody) -> ApiResult<Value> {
    p.need(PERM)?;
    let ask = b.instruction.trim();
    if ask.is_empty() || ask.len() > 2000 {
        return Err(err(StatusCode::BAD_REQUEST, "say what you want in plain words (up to 2000 characters)"));
    }
    let t = name.trim().trim_start_matches("mcp:");
    let functions: Vec<Value> = crate::content::approved_catalog(s)
        .map(|c| c.functions().map(|f| json!({"name": f.name, "severity": f.severity.as_str()})).collect())
        .unwrap_or_default();
    let examples: Vec<Value> = serde_json::from_str::<Value>(TEMPLATES)
        .ok()
        .and_then(|v| v["templates"].as_array().cloned())
        .unwrap_or_default()
        .into_iter()
        .take(8)
        .map(|e| json!({"title": e["title"], "applies_when": e["applies_when"], "body": e["body"]}))
        .collect();
    let system = format!(
        "You help an operator build and tidy the approval policy of VIRCA's AI approver token {t}. The policy is an ordered \
         list of items; the server picks the enabled items whose applies_when all hold, and the first of those that covers a \
         request decides, so specific items go first and the last item is a catch-all with no conditions that defers. Each item: \
         id (keep the id of an item you keep or change; new items get any new id), title, enabled, applies_when (only these \
         optional fields: {fields}; weekdays mon..sun; times \"HH:MM-HH:MM\" in server time, may cross midnight; dates \
         [{{from,to}}] as YYYY-MM-DD; severities normal|minor|warning|major|critical; name fields take globs like prod-*; host \
         fields must hold for every target host), body (plain sentences saying exactly what to approve, reject or defer, naming \
         functions, hosts and patterns; never vague advice). Function severity normal means read-only. Bodies may rely only on \
         these facts the approver AI is given: {facts}. Prefer names from the choices below. \
         If the operator asks for a change, answer kind \"proposal\" with the FULL new item list and a one or two sentence \
         summary of what changed. If the operator asks a question (for example why a request would not match), answer kind \
         \"explain\" with an explanation and no items. You never save anything.\n\nChoices: {choices}\n\nExample items: {examples}",
        fields = crate::ai_policy::CONDITION_FIELDS.join(", "),
        facts = FACT_KEYS.join(", "),
        choices = json!({"suggest": suggest(s), "functions": functions}),
        examples = Value::Array(examples),
    );
    let user = format!(
        "<current_items>\n{}\n</current_items>\n<operator_request untrusted=\"true\">\n{ask}\n</operator_request>",
        serde_json::to_string_pretty(&b.items).unwrap_or_default()
    );
    let value = {
        #[cfg(test)]
        let fake = DRAFT_FAKE.lock().unwrap().clone();
        #[cfg(not(test))]
        let fake: Option<Value> = None;
        match fake {
            Some(v) => v,
            None => {
                let opts = json!({
                    "system": system, "max_tokens": 3000, "task": "approval",
                    "schema": {"type": "object", "properties": {
                        "kind": {"type": "string", "enum": ["proposal", "explain"]},
                        "summary": {"type": "string"},
                        "explanation": {"type": "string"},
                        "items": {"type": "array", "items": {"type": "object", "properties": {
                            "id": {"type": "string"}, "title": {"type": "string"}, "enabled": {"type": "boolean"},
                            "applies_when": {"type": "object"}, "body": {"type": "string"}},
                            "required": ["title", "applies_when", "body"]}}},
                        "required": ["kind", "summary"]},
                });
                crate::ai::complete(s, "struct", &user, &opts, "approver", &format!("policy:{t}"), &p.who())
                    .await
                    .map_err(|e| err(StatusCode::BAD_GATEWAY, e))?
                    .0
            }
        }
    };
    let out = proposal_from(&value, &b.items);
    s.store.audit(
        &p.who(),
        "ai_approver.policy_draft",
        t,
        &format!(
            "{}: {} ({})",
            out["kind"].as_str().unwrap_or(""),
            short(ask),
            short(out["summary"].as_str().unwrap_or(""))
        ),
        now_ms(),
    );
    Ok(out)
}

#[derive(Debug, Deserialize)]
pub struct TestBody {
    /// A recent approval request to test with, or
    #[serde(default)]
    pub approval_id: String,
    /// sample facts of the same shape as the AI's.
    #[serde(default)]
    pub facts: Option<Value>,
    /// Unsaved items to test (else the saved policy).
    #[serde(default)]
    pub items: Option<Vec<crate::ai_policy::Item>>,
    /// Also run the AI decision (a dry run: nothing is decided).
    #[serde(default)]
    pub ai: bool,
}

/// `POST /api/ai-approver/tokens/:name/test`: which items apply to a request and why each other one
/// does not (no AI call); with `ai`, also the full decision as a dry run (audited, acts on nothing).
pub async fn test_policy(s: &Arc<State>, p: &Principal, name: &str, b: &TestBody) -> ApiResult<Value> {
    p.need(PERM)?;
    let t = name.trim().trim_start_matches("mcp:").to_string();
    let (saved, version) = policy_of(s, &t);
    let policy = match &b.items {
        Some(items) => crate::ai_policy::Policy { items: items.clone() },
        None => saved,
    };
    let (data, checks, ref_id) = if !b.approval_id.trim().is_empty() {
        let a = s
            .store
            .approval(b.approval_id.trim())?
            .ok_or_else(|| err(StatusCode::NOT_FOUND, "no such approval request"))?;
        let (d, c) = facts(s, &a);
        (d, c, a.id)
    } else {
        let d = b.facts.clone().ok_or_else(|| err(StatusCode::BAD_REQUEST, "give approval_id or facts"))?;
        (d, vec!["sample".to_string()], "sample".to_string())
    };
    let eval = crate::ai_policy::evaluate(&policy, &data);
    let items = crate::ai_policy::applying(&policy, &eval);
    let mut out = json!({"items": eval, "breakdown": data["breakdown"], "facts": data,
                         "outcome": if items.is_empty() { "no policy item applies: passes on without asking the AI" } else { "the AI would decide with the items that apply" }});
    if b.ai && !items.is_empty() {
        let (ans, _) = ask(s, &t, &format!("dryrun:{ref_id}"), &data, checks, &items, version)
            .await
            .map_err(|e| err(StatusCode::BAD_GATEWAY, e))?;
        let valid = ans.decision == "defer" || items.iter().any(|(n, _)| *n as i64 == ans.item);
        s.store.audit(
            &p.who(),
            "approval.ai.dry_run",
            &ref_id,
            &format!("token {t}: {} item {} ({})", ans.decision, ans.item, short(&ans.reason)),
            now_ms(),
        );
        out["ai"] = json!({"decision": ans.decision, "reason": ans.reason, "policy_quote": ans.policy_quote,
                           "item": ans.item, "valid_item": valid});
    }
    Ok(out)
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
            "/api/ai-approver/tokens/:name/policy",
            get(|AxState(s): S, a: Auth, axum::extract::Path(n): axum::extract::Path<String>| async move {
                get_policy(&s, &(&a).into(), &n).map(Json)
            })
            .put(
                |AxState(s): S,
                 a: Auth,
                 axum::extract::Path(n): axum::extract::Path<String>,
                 Json(b): Json<PolicyBody>| async move { put_policy(&s, &(&a).into(), &n, &b).map(Json) },
            ),
        )
        .route(
            "/api/ai-approver/tokens/:name/draft",
            axum::routing::post(
                |AxState(s): S,
                 a: Auth,
                 axum::extract::Path(n): axum::extract::Path<String>,
                 Json(b): Json<DraftBody>| async move {
                    draft_policy(&s, &(&a).into(), &n, &b).await.map(Json)
                },
            ),
        )
        .route(
            "/api/ai-approver/tokens/:name/test",
            axum::routing::post(
                |AxState(s): S,
                 a: Auth,
                 axum::extract::Path(n): axum::extract::Path<String>,
                 Json(b): Json<TestBody>| async move {
                    test_policy(&s, &(&a).into(), &n, &b).await.map(Json)
                },
            ),
        )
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
        request_item(s, "fix_disk", requester, sev, people)
    }

    fn request_item(s: &State, name: &str, requester: &str, sev: &str, people: &[&str]) -> String {
        let id = s
            .store
            .add_approval(
                &crate::repo::NewApproval {
                    kind: "book",
                    name,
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
        add_book(&s, "fix_disk", "ACTION \"fix disk\" {\n  STEP \"a\" { ok(\"\"); }\n}\n");
        set_policy(&s, "boss_ai", json!([{"id": "all", "title": "Everything", "body": "Approve log cleanup."}]));
        s
    }

    fn add_book(s: &State, name: &str, content: &str) {
        let nb = crate::repo::NewBook {
            kind: "book",
            name,
            content,
            sha256: name,
            title: name,
            description: "",
            severity: "normal",
            valid: true,
            last_error: "",
            by: "boss",
        };
        s.store.add_book(&nb, now_ms()).unwrap();
    }

    fn set_policy(s: &State, token: &str, items: Value) {
        let items = serde_json::from_value(items).unwrap();
        put_policy(s, &admin(s), token, &PolicyBody { items, note: String::new() }).unwrap();
    }

    fn last_system() -> String {
        LAST.lock().unwrap().clone().map(|x| x.0).unwrap_or_default()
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
        set_policy(
            &s,
            "boss_ai",
            json!([{"id": "db", "title": "DB cleanup", "body": "Approve database log cleanup."}]),
        );
        set_policy(&s, "web_ai", json!([{"id": "web", "title": "Web cache", "body": "Approve web cache purges."}]));
        let a = request(&s, "mcp:ops_ai", "warning", &["mcp:boss_ai"]);
        let b = request(&s, "mcp:ops_ai", "warning", &["mcp:web_ai"]);
        assert_eq!(label(&s, &a)["token"], "boss_ai");
        assert_eq!(label(&s, &b)["token"], "web_ai");
        // Each run gets only its own token's policy items.
        fake(Ok(("reject", "not a database cleanup | Approve database log cleanup. | 1")));
        handle(&s, &a).await.unwrap();
        assert!(last_system().contains("[1] DB cleanup\nApprove database log cleanup."), "{}", last_system());
        assert!(!last_system().contains("web cache"));
        fake(Ok(("approve", "a web cache purge | Approve web cache purges. | 1")));
        handle(&s, &b).await.unwrap();
        assert!(last_system().contains("Approve web cache purges.") && !last_system().contains("database"));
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

    #[tokio::test]
    async fn only_the_items_that_apply_reach_the_ai_in_order_and_none_or_a_bad_item_passes_on() {
        let _g = SERIAL.lock().await;
        let s = setup();
        // No item applies: passes on at once, the AI is not asked.
        set_policy(
            &s,
            "boss_ai",
            json!([{"id": "o", "title": "Other books", "applies_when": {"item_names": ["other_*"]}, "body": "Approve."}]),
        );
        *LAST.lock().unwrap() = None;
        fake(Ok(("approve", "x | y | 1")));
        let none = request(&s, "mcp:ops_ai", "warning", &["mcp:boss_ai"]);
        handle(&s, &none).await.unwrap();
        assert_eq!(state(&s, &none), ("escalated".into(), "no policy item applies".into()));
        assert!(LAST.lock().unwrap().is_none(), "no AI call");
        let h = history(&s, &admin(&s), &HistoryQuery::default()).unwrap();
        let row = h["rows"].as_array().unwrap().iter().find(|r| r["approval_id"] == none.as_str()).unwrap().clone();
        assert_eq!(row["decision"], "no_item");
        assert_eq!(row["matched"][0]["failed"][0], "name fix_disk does not match other_*");
        // Order and first match: only items 3 and 4 apply and are sent, numbered as in the policy.
        set_policy(
            &s,
            "boss_ai",
            json!([
                {"id": "a", "title": "Other books", "applies_when": {"item_names": ["other_*"]}, "body": "Approve other."},
                {"id": "b", "title": "Switched off", "enabled": false, "body": "Approve off."},
                {"id": "c", "title": "Disk fixes", "applies_when": {"item_names": ["fix_*"], "max_severity": "warning"}, "body": "Approve disk fixes."},
                {"id": "d", "title": "Anything else", "body": "Defer anything else."},
            ]),
        );
        let ok = request(&s, "mcp:ops_ai", "warning", &["mcp:boss_ai"]);
        fake(Ok(("approve", "a disk fix | Approve disk fixes. | 3")));
        handle(&s, &ok).await.unwrap();
        let sys = last_system();
        assert!(sys.contains("[3] Disk fixes") && sys.contains("[4] Anything else"), "{sys}");
        assert!(!sys.contains("Approve other.") && !sys.contains("Approve off."));
        assert!(sys.find("[3]").unwrap() < sys.find("[4]").unwrap());
        assert!(sys.contains("The first item that covers the request decides"));
        assert_eq!(state(&s, &ok).0, "approved");
        let h = history(&s, &admin(&s), &HistoryQuery::default()).unwrap();
        let row = h["rows"].as_array().unwrap().iter().find(|r| r["approval_id"] == ok.as_str()).unwrap().clone();
        assert_eq!((row["item_n"].as_i64(), row["item_title"].as_str()), (Some(3), Some("Disk fixes")));
        assert_eq!(row["matched"][1]["failed"], json!(["disabled"]));
        // An item that does not apply in the answer: passes on.
        let bad = request(&s, "mcp:ops_ai", "warning", &["mcp:boss_ai"]);
        fake(Ok(("approve", "x | Approve other. | 1")));
        handle(&s, &bad).await.unwrap();
        assert_eq!(state(&s, &bad).0, "escalated");
        assert!(state(&s, &bad).1.contains("cited item 1, which does not apply"), "{:?}", state(&s, &bad));
        // Content the parser cannot read: passes on before anything else.
        add_book(&s, "broken", "ACTION \"x\" { STEP ");
        let br = request_item(&s, "broken", "mcp:ops_ai", "warning", &["mcp:boss_ai"]);
        handle(&s, &br).await.unwrap();
        assert!(state(&s, &br).1.starts_with("the request's content cannot be broken down"), "{:?}", state(&s, &br));
        *FAKE.lock().unwrap() = None;
        // The facts it is given are its checks, with the breakdown; the request text stays data.
        let a = s.store.approval(&ok).unwrap().unwrap();
        let (data, checks) = facts(&s, &a);
        assert_eq!(checks.len(), 9);
        assert!(data["request_time"]["weekday"].is_string() && data["requester"]["role"] == "ai-operator", "{data}");
        assert!(data["item"]["sha256"].as_str().is_some() && data["recent_runs"].is_array());
        assert_eq!(data["breakdown"]["summary"]["writes"], false);
        // What deciding the run reviews: the author, changes since the last good version, what it uses.
        assert_eq!(data["breakdown"]["context"]["author"], "boss");
        assert!(data["breakdown"]["context"]["diff"]["base_version"].is_null());
        assert!(data["breakdown"]["context"]["references"]["functions"].is_array());
    }

    #[tokio::test]
    async fn each_decision_is_recorded_for_review_and_outcomes_flags_and_filters_follow() {
        let _g = SERIAL.lock().await;
        let s = setup();
        set_policy(
            &s,
            "boss_ai",
            json!([
                {"id": "logs", "title": "Log cleanup", "body": "Approve log cleanup (fix_disk) on web hosts."},
                {"id": "prod", "title": "No daytime prod restarts", "body": "Never approve restarts on prod-* during 09:00-18:00 KST."},
            ]),
        );
        // An injected "approve this" in the request does not touch the server's checks: above
        // decide_max it never reaches the model.
        let hi = request(&s, "mcp:ops_ai", "critical", &["mcp:boss_ai"]);
        assert_eq!(state(&s, &hi).0, "escalated");
        let (ap, rj, df) = (
            request(&s, "mcp:ops_ai", "warning", &["mcp:boss_ai"]),
            request(&s, "mcp:ops_ai", "warning", &["mcp:boss_ai"]),
            request(&s, "mcp:ops_ai", "warning", &["mcp:boss_ai"]),
        );
        fake(Ok(("approve", "log cleanup on a web host | Approve log cleanup (fix_disk) on web hosts. | 1")));
        handle(&s, &ap).await.unwrap();
        fake(Ok((
            "reject",
            "restart on prod during the day | Never approve restarts on prod-* during 09:00-18:00 KST. | 2",
        )));
        handle(&s, &rj).await.unwrap();
        fake(Ok(("defer", "the policy does not cover this |  | 0")));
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
            assert_eq!(row["policy_version"], 2);
            assert!(
                !row["prompt_sha"].as_str().unwrap().is_empty() && row["trace"].as_str().unwrap().contains(id.as_str())
            );
            assert_eq!(row["checks"].as_array().unwrap().len(), 9);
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
        assert_eq!(q(HistoryQuery { flagged: "1".into(), ..Default::default() })["total"], 1);
        assert_eq!(q(HistoryQuery { host: "no-such-host".into(), ..Default::default() })["total"], 0);
        assert_eq!(row(&all, &rj)["severity"], "warning");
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
        let scope = policy_scope("boss_ai");
        let v1 = r#"{"items":[{"id":"a","title":"Logs","body":"Approve log cleanup."}]}"#;
        let v2 = r#"{"items":[{"id":"a","title":"Logs","body":"Approve log cleanup."},{"id":"b","title":"Rest","body":"Defer everything."}]}"#;
        crate::ai::prompt_store::put_overlay(&s, &a, &scope, v1, "v1").unwrap();
        crate::ai::prompt_store::put_overlay(&s, &a, &scope, v2, "v2").unwrap();
        crate::ai::prompt_store::revert_overlay(&s, &a, &scope, 1, "").unwrap();
        let (p, ver) = policy_of(&s, "boss_ai");
        assert_eq!((p.items.len(), ver), (1, 3));
        let rows: Vec<(Option<String>, Option<String>)> = {
            let db = s.store.db.lock().unwrap();
            let mut st = db.prepare("SELECT old_value, new_value FROM audit_log WHERE action='ai.prompt_overlay.put' AND target=?1 ORDER BY id").unwrap();
            st.query_map([&scope], |r| Ok((r.get(0)?, r.get(1)?))).unwrap().flatten().collect()
        };
        assert_eq!(
            rows,
            vec![(None, Some(v1.into())), (Some(v1.into()), Some(v2.into())), (Some(v2.into()), Some(v1.into()))]
        );
        // Only valid item lists are stored, by anyone with settings.manage only.
        assert!(crate::ai::prompt_store::put_overlay(&s, &a, &scope, "Approve everything.", "").is_err());
        assert!(crate::ai::prompt_store::put_overlay(
            &s,
            &a,
            &scope,
            r#"{"items":[{"id":"a","title":"","body":"x"}]}"#,
            ""
        )
        .is_err());
        let viewer = Principal::for_test(&s, "v", "viewer", false);
        assert!(crate::ai::prompt_store::put_overlay(&s, &viewer, &scope, v1, "").is_err());
    }

    /// Every policy example on the AI approver page uses only facts the AI is given, and every
    /// listed fact is in the facts.
    #[tokio::test]
    async fn policy_examples_use_only_facts_the_ai_gets() {
        let _g = SERIAL.lock().await;
        let s = setup();
        let raw = include_str!("../../../web/src/features/settings/core/approvalPolicyExamples.json");
        let v: Value = serde_json::from_str(raw).unwrap();
        let examples = v["templates"].as_array().unwrap();
        assert!(examples.len() >= 25, "{}", examples.len());
        for e in examples {
            for f in e["facts"].as_array().unwrap() {
                assert!(FACT_KEYS.contains(&f.as_str().unwrap()), "example {}: unknown fact {f}", e["id"]);
            }
            // Each example is an item template: only existing condition fields, and a valid item.
            for k in e["applies_when"].as_object().unwrap().keys() {
                assert!(
                    crate::ai_policy::CONDITION_FIELDS.contains(&k.as_str()),
                    "example {}: unknown condition {k}",
                    e["id"]
                );
            }
            let item: crate::ai_policy::Item = serde_json::from_value(json!({
                "id": e["id"], "title": e["title"], "applies_when": e["applies_when"], "body": e["body"]}))
            .unwrap_or_else(|x| panic!("example {}: {x}", e["id"]));
            crate::ai_policy::validate(&crate::ai_policy::Policy { items: vec![item] })
                .unwrap_or_else(|x| panic!("example {}: {x}", e["id"]));
        }
        assert!(
            examples.iter().all(|e| !e["use_when"].as_str().unwrap_or("").is_empty()),
            "every template says when to use it"
        );
        // Starter sets: full, valid item lists ending with a catch-all that defers.
        let sets = v["starter_sets"].as_array().unwrap();
        assert!(sets.len() >= 3);
        for set in sets {
            let p: crate::ai_policy::Policy = serde_json::from_value(json!({"items": set["items"]}))
                .unwrap_or_else(|x| panic!("set {}: {x}", set["id"]));
            crate::ai_policy::validate(&p).unwrap_or_else(|x| panic!("set {}: {x}", set["id"]));
            assert!((2..=5).contains(&p.items.len()), "set {}", set["id"]);
            for it in set["items"].as_array().unwrap() {
                for k in it["applies_when"].as_object().unwrap().keys() {
                    assert!(
                        crate::ai_policy::CONDITION_FIELDS.contains(&k.as_str()),
                        "set {}: unknown condition {k}",
                        set["id"]
                    );
                }
            }
            let last = p.items.last().unwrap();
            assert!(
                last.applies_when == Default::default() && last.body.starts_with("Defer"),
                "set {}: ends with a catch-all",
                set["id"]
            );
        }
        let a = s.store.approval(&request(&s, "mcp:ops_ai", "warning", &["mcp:boss_ai"])).unwrap().unwrap();
        let (data, _) = facts(&s, &a);
        for key in FACT_KEYS {
            // The fan-out is a flow's; this request runs a book.
            if key.starts_with("breakdown.fan_out") {
                continue;
            }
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

    #[tokio::test]
    async fn ask_ai_on_the_whole_list_is_checked_like_a_save_never_saves_and_can_explain() {
        let _g = SERIAL.lock().await;
        let s = setup();
        let current: Vec<crate::ai_policy::Item> = policy_of(&s, "boss_ai").0.items;
        let ask = |v: Value| {
            *DRAFT_FAKE.lock().unwrap() = Some(v);
            let s = s.clone();
            let current = current.clone();
            async move {
                draft_policy(
                    &s,
                    &admin(&s),
                    "boss_ai",
                    &DraftBody { instruction: "weekends only, dev servers".into(), items: current },
                )
                .await
            }
        };
        // A valid proposal keeps the id of the item it changes.
        let v = ask(json!({"kind": "proposal", "summary": "Added a weekend dev item first.", "items": [
            {"id": "new", "title": "Weekend dev", "applies_when": {"weekdays": ["sat", "sun"], "host_tags": ["dev"]}, "body": "Approve restarts and cleanup."},
            {"id": "all", "title": "Everything", "applies_when": {}, "body": "Defer."}]}))
        .await
        .unwrap();
        assert_eq!(v["problem"], Value::Null, "{v}");
        assert_eq!(v["items"][1]["id"], "all");
        assert_ne!(v["items"][0]["id"], "new", "a new item gets a fresh id");
        // An invalid one says why (the save validator), and nothing is stored either way.
        let bad = ask(json!({"kind": "proposal", "summary": "x", "items": [
            {"title": "Bad time", "applies_when": {"times": ["25:00-1"]}, "body": "Approve."}]}))
        .await
        .unwrap();
        assert!(bad["problem"].as_str().unwrap().contains("time range"), "{bad}");
        let unknown = ask(json!({"kind": "proposal", "summary": "x", "items": [
            {"title": "T", "applies_when": {"colour": ["red"]}, "body": "Approve."}]}))
        .await
        .unwrap();
        assert_eq!(unknown["problem"], Value::Null, "unknown fields are dropped: {unknown}");
        assert_eq!(policy_of(&s, "boss_ai").0.items, current, "never saved");
        let ex = ask(
            json!({"kind": "explain", "summary": "Item 1 needs a dev tag.", "explanation": "web-1 has no dev tag."}),
        )
        .await
        .unwrap();
        assert_eq!((ex["kind"].as_str(), ex["explanation"].as_str()), (Some("explain"), Some("web-1 has no dev tag.")));
        assert!(ex.get("items").is_none());
        *DRAFT_FAKE.lock().unwrap() = None;
        assert!(s.store.audit_recent(20).unwrap().iter().any(|e| e.action == "ai_approver.policy_draft"));
        assert!(draft_policy(&s, &admin(&s), "boss_ai", &DraftBody { instruction: " ".into(), items: vec![] })
            .await
            .is_err());
    }

    fn add_flow(s: &State, name: &str, by: &str, content: &str) {
        let nb = crate::repo::NewBook {
            kind: "flow",
            name,
            content,
            sha256: &format!("{name}-{}", content.len()),
            title: name,
            description: "",
            severity: "normal",
            valid: true,
            last_error: "",
            by,
        };
        s.store.add_book(&nb, now_ms()).unwrap();
    }

    const FLOW: &str = "ACTION \"f\" {\n  STEP \"a\" { book_run(\"h\", \"fix_disk\", {}); ok(\"\"); }\n}\n";

    #[tokio::test]
    async fn flow_reviews_reach_the_token_by_the_line_and_it_reviews_like_a_person_within_its_limits() {
        let _g = SERIAL.lock().await;
        let s = setup();
        // ops_ai's reviews go to its upline, the AI approver token.
        s.store.set_approvers("mcp:ops_ai", &["mcp:boss_ai".to_string()], "boss", 1).unwrap();
        add_flow(&s, "f_rev", "mcp:ops_ai", FLOW);
        let id = crate::flow_reviews::open(&s, "f_rev").expect("a review step");
        let r = crate::flow_reviews::find(&s, &id).unwrap();
        assert_eq!(r.assignees, vec!["mcp:boss_ai".to_string()]);
        assert_eq!(label(&s, &id)["token"], "boss_ai");
        // Items without request_kinds apply to runs only: the review passes on, no AI call.
        *LAST.lock().unwrap() = None;
        handle(&s, &id).await.unwrap();
        assert_eq!(state(&s, &id), ("escalated".into(), "no policy item applies".into()));
        assert!(LAST.lock().unwrap().is_none());
        assert_eq!(
            crate::flow_reviews::find(&s, &id).unwrap().assignees,
            vec!["kim".to_string()],
            "passed to the upline"
        );
        // An item opted in to reviews: approve goes through review_flow, audited as the token.
        set_policy(
            &s,
            "boss_ai",
            json!([
            {"id": "rv", "title": "Review read-only flows", "applies_when": {"request_kinds": ["review"], "max_function_severity": "minor"}, "body": "Approve flows whose functions are normal or minor."},
            {"id": "rest", "title": "Runs", "body": "Defer."}]),
        );
        add_flow(&s, "f_rev", "mcp:ops_ai", &format!("{FLOW}// v2\n"));
        let id2 = crate::flow_reviews::open(&s, "f_rev").unwrap();
        assert_eq!(crate::flow_reviews::find(&s, &id).unwrap().status, "superseded");
        fake(Ok(("approve", "only normal functions | Approve flows whose functions are normal or minor. | 1")));
        handle(&s, &id2).await.unwrap();
        *FAKE.lock().unwrap() = None;
        assert!(last_system().contains("This request is an ActionFlow review"));
        let f = s.store.book("flow", "f_rev", None).unwrap().unwrap();
        assert_eq!(s.store.flow_review("f_rev", &f.sha256).unwrap().unwrap().review_by, "mcp:boss_ai");
        assert_eq!(crate::flow_reviews::find(&s, &id2).unwrap().status, "reviewed");
        assert_eq!(state(&s, &id2).0, "approved");
        let audit = s.store.audit_recent(30).unwrap();
        assert!(audit.iter().any(|e| e.action == "flow.review" && e.actor == "mcp:boss_ai"));
        assert!(audit.iter().any(|e| e.action == "approval.ai.reviewed" && e.actor == "mcp:boss_ai (ai approver)"));
        let h = history(&s, &admin(&s), &HistoryQuery { kind: "review".into(), ..Default::default() }).unwrap();
        assert_eq!(h["total"], 2);
        assert_eq!(h["rows"][0]["kind"], "review");
        // Never its own flow.
        add_flow(&s, "f_own", "mcp:boss_ai", FLOW);
        let own = crate::flow_reviews::open(&s, "f_own").unwrap();
        s.store
            .db
            .lock()
            .unwrap()
            .execute("UPDATE flow_review_request SET assignees='[\"mcp:boss_ai\"]' WHERE id=?1", [&own])
            .unwrap();
        notice(&s, &own);
        assert!(state(&s, &own).1.contains("written by the AI approver itself"), "{:?}", state(&s, &own));
        // Functions above its decide_max (major): passes on before the AI.
        let yaml = "wipe:\n  description: \"Wipe\"\n  type: shell\n  severity: critical\n  command: echo wipe\n  parser: raw\n  returns: string\n";
        let v = crate::content::save_function_file(&s, "crit", "linux", yaml, "v1", "boss").unwrap().version;
        s.store.set_function_state("crit", "linux", v, &["draft"], "approved", "boss", "", 0).unwrap();
        add_book(&s, "wipe_all", "import crit;\nACTION \"w\" {\n  STEP \"a\" { wipe(); ok(\"\"); }\n}\n");
        add_flow(
            &s,
            "f_crit",
            "mcp:ops_ai",
            "ACTION \"c\" {\n  STEP \"a\" { book_run(\"h\", \"wipe_all\", {}); ok(\"\"); }\n}\n",
        );
        let hi = crate::flow_reviews::open(&s, "f_crit").unwrap();
        assert_eq!(
            crate::flow_reviews::find(&s, &hi).unwrap().assignees,
            vec!["kim".to_string()],
            "the line skips a token that cannot cover it"
        );
        // Even when a step names it anyway, the hard check passes it on.
        s.store
            .db
            .lock()
            .unwrap()
            .execute("UPDATE flow_review_request SET assignees='[\"mcp:boss_ai\"]' WHERE id=?1", [&hi])
            .unwrap();
        notice(&s, &hi);
        assert!(
            state(&s, &hi).1.contains("critical functions, above the AI approver's decide_max"),
            "{:?}",
            state(&s, &hi)
        );
        // The review breakdown is served for the review step too.
        let b = crate::breakdown::get(&s, &admin(&s), &hi).unwrap();
        assert_eq!(b["summary"]["max_function_severity"], "critical");
    }

    #[tokio::test]
    async fn people_see_their_review_steps_and_reject_closes_one_with_a_reason_for_the_author() {
        let _g = SERIAL.lock().await;
        let s = setup();
        // ops_ai's flows go to kim for review (a person, not the AI approver).
        s.store.set_approvers("mcp:ops_ai", &["kim".to_string()], "boss", 1).unwrap();
        add_flow(&s, "f_inbox", "mcp:ops_ai", FLOW);
        let id = crate::flow_reviews::open(&s, "f_inbox").unwrap();
        let kim = Principal::for_test(&s, "kim", "admin", false);
        s.store.create_user("lee", "x", "supervisor", 0).unwrap();
        let lee = Principal::for_test(&s, "lee", "supervisor", false);
        let mine = |p: &Principal| {
            crate::flow_reviews::list(&s, p, &crate::flow_reviews::ListQ { mine: true }).unwrap()["reviews"]
                .as_array()
                .unwrap()
                .len()
        };
        assert_eq!((mine(&kim), mine(&lee)), (1, 0), "only the assignee");
        assert_eq!(
            crate::flow_reviews::list(&s, &lee, &Default::default()).unwrap()["reviews"].as_array().unwrap().len(),
            1,
            "all pending"
        );
        assert_eq!(crate::flow_reviews::count_for(&s, &kim), 1);
        let d = crate::flow_reviews::get_api(&s, &kim, &id).unwrap();
        assert_eq!((d["can_decide"].as_bool(), d["context"]["diff"]["base_version"].is_null()), (Some(true), true));
        assert!(d["context"]["references"]["books"][0]["exists"] == true, "{d}");
        // Someone not assigned cannot reject; a reason is required.
        assert!(crate::flow_reviews::reject(&s, &lee, &id, "no").is_err());
        assert!(crate::flow_reviews::reject(&s, &kim, &id, " ").is_err());
        crate::flow_reviews::reject(&s, &kim, &id, "calls a book that is not deployed").unwrap();
        let r = crate::flow_reviews::find(&s, &id).unwrap();
        assert_eq!(
            (r.status.as_str(), r.note.as_str(), r.decided_by.as_str()),
            ("rejected", "calls a book that is not deployed", "kim")
        );
        let f = s.store.book("flow", "f_inbox", None).unwrap().unwrap();
        assert!(s.store.flow_review("f_inbox", &f.sha256).unwrap().is_none(), "the version stays unreviewed");
        let st = crate::flow_reviews::state_of(&s, &f);
        assert_eq!((st["state"].as_str(), st["by"].as_str()), (Some("rejected"), Some("kim")));
        assert!(s.store.audit_recent(20).unwrap().iter().any(|e| e.action == "flow.review.reject" && e.actor == "kim"));
        assert_eq!(crate::flow_reviews::count_for(&s, &kim), 0);
        // A new version opens a new step; approving it goes through review_flow.
        add_flow(&s, "f_inbox", "mcp:ops_ai", &format!("{FLOW}// v2\n"));
        let id2 = crate::flow_reviews::open(&s, "f_inbox").unwrap();
        assert_eq!(
            crate::flow_reviews::state_of(&s, &s.store.book("flow", "f_inbox", None).unwrap().unwrap())["state"],
            "needs_review"
        );
        assert!(crate::flow_reviews::approve(&s, &lee, &id2, "").is_err(), "not an assignee");
        crate::flow_reviews::approve(&s, &kim, &id2, "looks fine").unwrap();
        let f2 = s.store.book("flow", "f_inbox", None).unwrap().unwrap();
        assert_eq!(crate::flow_reviews::state_of(&s, &f2)["state"], "reviewed");
        assert_eq!(crate::flow_reviews::find(&s, &id2).unwrap().status, "reviewed");
        assert_eq!(crate::flow_reviews::history(&s, "f_inbox").len(), 2);
    }
}
