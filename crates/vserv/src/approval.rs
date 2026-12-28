// SPDX-License-Identifier: AGPL-3.0-only

//! Run approval: a run above the requester's "Runs up to" for its target groups (see `limits`)
//! waits for one approver.
//!
//! Who decides is fixed when the request is made (see `routing`): the first principal up the
//! requester's Approver chain whose level for those groups covers the severity, else the
//! default approvers. One of them (or their delegate) approves, which starts the run, or rejects.
//! Deciding one's own request needs `self.decide` and is recorded as `self_approved`.

use std::collections::BTreeMap;
use std::sync::Arc;

use actionbook::Severity;
use axum::extract::{Path, Query, State as AxState};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use virca_proto::now_ms;

use crate::api::{err, ApiResult, Auth};
use crate::api_ops::Principal;
use crate::exec::{self, StartRequest};
use crate::registry::State;

/// The action groups whose limits apply to a request: its target hosts' groups.
pub fn groups_of(s: &State, a: &crate::repo::Approval) -> Vec<String> {
    let mut g: Vec<String> = targets(s, a).iter().filter_map(|t| t["group"].as_str().map(String::from)).collect();
    g.sort();
    g.dedup();
    g
}

/// `groups_of` on a connection the caller holds (inside its transaction), so the groups judged are
/// the ones read with the request.
pub(crate) fn groups_of_in(db: &rusqlite::Connection, a: &crate::repo::Approval) -> rusqlite::Result<Vec<String>> {
    use rusqlite::OptionalExtension;
    let mut vids: Vec<String> = Vec::new();
    if a.kind == "flow" {
        if let Some(f) = crate::repo::book_in(db, "flow", &a.name, a.version)? {
            for name in crate::flow::host_params(&f) {
                if let Some(v) = a.params.get(&name).and_then(Value::as_str) {
                    vids.extend(v.split(',').filter(|x| !x.is_empty()).map(String::from));
                }
            }
        }
    } else {
        vids.extend(a.host.split(',').filter(|x| !x.is_empty()).map(String::from));
    }
    let mut out = std::collections::BTreeSet::new();
    for v in &vids {
        let g: Option<String> = db
            .query_row("SELECT action_group FROM host WHERE virca_id=?1 OR hostname=?1", [v], |r| r.get(0))
            .optional()?;
        out.insert(g.unwrap_or_default());
    }
    Ok(out.into_iter().collect())
}

/// A run's limit text for messages: "minor", or "nothing" when every run needs approval.
pub fn limit_text(v: Option<Severity>) -> &'static str {
    v.map(|m| m.as_str()).unwrap_or("nothing")
}

/// Audit entry for a run that started without a per-run approval: an AI schedule's or incident
/// rule's run within its approved limit.
pub fn record_no_approval(s: &State, who: &str, book: &str, hosts: &str, sev: &str, rule: &str) {
    s.store.audit(who, "run.no_approval", book, &format!("{sev} on {hosts}: {rule}"), now_ms());
}

/// Tells chat channels and notifications that an approval changed.
fn announce(s: &State, id: &str, note: Option<&str>) {
    crate::chat::approval_changed(s, id, note);
    crate::notify::approval_event(s, id);
}

/// Returns `(params_preview, risky_functions)` for rendering Slack approval cards (`N3`, `R7`).
pub(crate) fn card_meta(s: &State, a: &crate::repo::Approval) -> (Vec<String>, Vec<String>) {
    let params_preview = crate::chat_cards::format_params_preview(&a.params);
    let target_count = targets(s, a).len();
    let review = crate::review::analyze(s, &a.kind, &a.name, a.version, target_count, &a.deps);
    let risky = review["risky"]
        .as_array()
        .map(|arr| arr.iter().filter_map(Value::as_str).map(String::from).collect::<Vec<_>>())
        .unwrap_or_default();
    (params_preview, risky)
}

/// Records a pending request and returns the response the caller gets instead of a run.
#[allow(clippy::too_many_arguments)]
pub fn request(
    s: &State,
    p: &Principal,
    kind: &str,
    book: &crate::repo::Book,
    severity: crate::content::LiveSeverity,
    host: &str,
    params: &BTreeMap<String, String>,
    purpose: &str,
) -> ApiResult<Value> {
    let requester = p.who();
    let sev = severity.severity();
    let sev_str = severity.as_str();
    let params_json = serde_json::to_value(params).unwrap_or_default();
    let deps = if kind == "flow" {
        crate::flow::full_dependencies(s, book)
    } else {
        // All targets share one group and OS, so the first one stands for all.
        let first = host.split(',').next().unwrap_or("");
        json!({ "functions": crate::requests::used_function_hashes(s, &book.content, first) })
    };
    let id = s.store.add_approval(
        &crate::repo::NewApproval {
            kind,
            name: &book.name,
            version: book.version,
            host,
            params: &params_json,
            severity: sev_str,
            requester: &requester,
            via: if p.via_mcp { "mcp" } else { "web" },
            deps: &deps,
            purpose: purpose.trim(),
        },
        now_ms(),
    )?;
    let saved = s.store.approval(&id)?.ok_or_else(|| err(StatusCode::INTERNAL_SERVER_ERROR, "request vanished"))?;
    let groups = groups_of(s, &saved);
    let stage = crate::routing::assign(s, &requester, sev, crate::approvers::Decision::Run, &groups);
    let assignees = stage.assignees.clone();
    let why = stage.why.clone();
    s.store.set_assignees(&id, &assignees, &why)?;
    s.store.set_stages(&id, std::slice::from_ref(&stage), 0, &assignees)?;
    announce(s, &id, None);
    // The AI approver takes the step up when the chain names its token for it.
    crate::ai_approver::notice(s, &id);
    let what = if host.is_empty() { book.name.clone() } else { format!("{} on {host}", book.name) };
    s.store.audit(&requester, "approval.request", &id, &format!("{kind} {what} ({sev_str})"), now_ms());
    let limit = limit_text(crate::limits::effective(s, &p.perms.roles, &groups).run);
    let message = format!(
        "{sev_str} severity is above what {requester} runs without approval here ({limit}); decided by {}",
        assignees.join(" or ")
    );
    Ok(json!(PendingApproval {
        status: PENDING_APPROVAL.into(),
        approval_id: id,
        severity: sev_str.into(),
        run_limit: limit.into(),
        assignees,
        assign_reason: why,
        message,
        person: RUN_PERSON_STEP.into(),
    }))
}

const PENDING_APPROVAL: &str = "pending_approval";

/// A run request that waits for approval instead of starting.
#[derive(Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct PendingApproval {
    #[cfg_attr(test, ts(type = "\"pending_approval\""))]
    pub status: String,
    pub approval_id: String,
    pub severity: String,
    /// What the requester runs without approval on these targets ("nothing": every run needs it).
    pub run_limit: String,
    /// Who may approve it (one of them decides).
    pub assignees: Vec<String>,
    pub assign_reason: String,
    pub message: String,
    /// What the approver does next, for an AI caller to relay.
    pub person: String,
}

fn may_decide(s: &State, p: &Principal, a: &crate::repo::Approval) -> bool {
    crate::approvers::may_decide(s, &p.who(), a) && (a.requester != p.who() || p.has("self.decide"))
}

/// The same rule for people and tokens: an assigned approver (or delegate) whose roles cover the
/// severity; their own request only with `self.decide`.
pub(crate) fn can_approve(s: &State, p: &Principal, a: &crate::repo::Approval) -> ApiResult<()> {
    let sev = actionbook::Severity::parse(&a.severity).unwrap_or_default();
    let decide = crate::limits::effective(s, &p.perms.roles, &groups_of(s, a)).run;
    if !p.has("run.approve") || decide.is_none_or(|m| m < sev) {
        return Err(err(StatusCode::FORBIDDEN, "permission run.approve required for this severity"));
    }
    p.check_not_self(&a.requester)?;
    if crate::approvers::may_decide(s, &p.who(), a) {
        Ok(())
    } else {
        Err(err(
            StatusCode::FORBIDDEN,
            format!(
                "not_assigned: this request is for {}",
                if a.assignees.is_empty() { "admins".into() } else { a.assignees.join(", ") }
            ),
        ))
    }
}

/// Records `p`'s decision (`status`: approved or rejected) on a pending request in ONE transaction:
/// it reads the request again, checks with the roles `p` holds now that `p` may still decide it (an
/// assignee or their delegate whose level on `groups` covers it; their own request only with
/// self.decide), names `p` on the current step and moves the request, the step and the status in one
/// update guarded by status='pending'. The groups are read in the same transaction. Someone passed
/// over, or whose role or level changed, since the request was first read is refused and nothing is
/// written.
pub(crate) fn record_decision(
    s: &State,
    p: &Principal,
    id: &str,
    status: &str,
    note: &str,
) -> ApiResult<crate::repo::Approval> {
    let who = p.who();
    let now = now_ms();
    s.store.decision(|db| {
        let a =
            crate::repo::approval_in(db, id)?.ok_or_else(|| err(StatusCode::NOT_FOUND, "no such approval request"))?;
        if a.status != "pending" {
            return Err(err(StatusCode::CONFLICT, format!("request is already {}", a.status)));
        }
        let sev = actionbook::Severity::parse(&a.severity).unwrap_or_default();
        let groups = groups_of_in(db, &a)?;
        // What this call was given (a token's or a run's permissions may be fewer than its roles').
        if !p.has("run.approve") {
            return Err(err(StatusCode::FORBIDDEN, "permission run.approve required for this severity"));
        }
        let own = a.requester == who;
        let held_self = crate::approvers::principal_perms_in(db, &who, now).is_some_and(|h| h.has("self.decide"));
        if own && !(p.has("self.decide") && held_self) {
            return Err(err(
                StatusCode::FORBIDDEN,
                "self_decision: your own request needs someone else (or the self.decide permission)",
            ));
        }
        if !crate::approvers::may_decide_on_in(
            db,
            &who,
            sev,
            &a.assignees,
            crate::approvers::Decision::Run,
            &groups,
            now,
        ) {
            return Err(err(
                StatusCode::FORBIDDEN,
                format!(
                    "not_assigned: this request is for {} and needs a level that covers {}",
                    if a.assignees.is_empty() { "admins".into() } else { a.assignees.join(", ") },
                    a.severity
                ),
            ));
        }
        let mut stages = a.stages.clone();
        if let Some(step) = stages.get_mut(a.stage) {
            step.approver = who.clone();
            step.decided_ms = now;
        }
        let stages_json =
            serde_json::to_string(&stages).map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        let n = db.execute(
            "UPDATE approval SET status=?2, approver=?3, self_approved=?4, note=?5, decided_ms=?6, stages=?7
             WHERE id=?1 AND status='pending'",
            rusqlite::params![id, status, who, own as i64, note, now, stages_json],
        )?;
        if n != 1 {
            return Err(err(StatusCode::CONFLICT, "request is no longer pending"));
        }
        Ok(a)
    })
}

pub async fn approve(s: &Arc<State>, p: &Principal, id: &str, note: &str) -> ApiResult<Value> {
    let a = s.store.approval(id)?.ok_or_else(|| err(StatusCode::NOT_FOUND, "no such approval request"))?;
    can_approve(s, p, &a)?;
    let who = p.who();
    let self_approved = a.requester == who;
    let a = record_decision(s, p, id, "approved", note)?;
    s.store.audit(&who, "approval.approve", id, if self_approved { "self_approved" } else { "" }, now_ms());
    crate::ai_approver::note_human(s, id, "approved", &who);
    let mut chat = ChatOnDrop(s.clone(), id.to_string(), format!("Approved by {who}"));
    let params: BTreeMap<String, String> = serde_json::from_value(a.params.clone()).unwrap_or_default();
    if a.kind == "flow" {
        let Some(f) = s.store.book("flow", &a.name, None)? else {
            s.store.set_approval_target(id, "failed", "", "flow no longer exists")?;
            chat.2 = format!("Approved by {who}, failed to start: flow no longer exists");
            return Err(err(StatusCode::CONFLICT, "flow no longer exists"));
        };
        if f.version != a.version {
            s.store.set_approval_target(id, "failed", "", "flow changed after the request")?;
            chat.2 = format!("Approved by {who}, failed to start: flow changed after the request");
            return Err(err(StatusCode::CONFLICT, "content_changed: the flow changed after the request"));
        }
        // Every referenced ActionBook and deployed function it calls must still match what was reviewed.
        let books_val = a.deps.get("books").unwrap_or(&a.deps);
        let pins: BTreeMap<String, i64> = serde_json::from_value(books_val.clone()).unwrap_or_default();
        let mut changed = Vec::new();
        for (name, v) in &pins {
            let now_v = s.store.book("book", name, None)?.map(|b| b.version);
            if now_v != Some(*v) {
                changed.push(format!(
                    "{name} v{v} -> {}",
                    now_v.map(|x| format!("v{x}")).unwrap_or_else(|| "deleted".into())
                ));
            }
        }
        if let Some(fns_val) = a.deps.get("functions") {
            let pinned_fns: BTreeMap<String, String> = serde_json::from_value(fns_val.clone()).unwrap_or_default();
            let now_fns = crate::flow::function_dependencies(s, &f);
            for (k, h) in &pinned_fns {
                if now_fns.get(k) != Some(h) {
                    changed.push(format!("function {k} changed"));
                }
            }
        }
        if !changed.is_empty() {
            let msg = format!("dependency_changed: {}", changed.join(", "));
            s.store.set_approval_target(id, "failed", "", &msg)?;
            chat.2 = format!("Approved by {who}, failed to start: {msg}");
            return Err(err(StatusCode::CONFLICT, msg));
        }
        return match crate::flow::start(s.clone(), f, params, &a.requester, Some(pins)) {
            Ok(fw_exid) => {
                s.store.set_approval_target(id, "approved", &fw_exid, "")?;
                Ok(json!({ "approved": true, "fw_exid": fw_exid }))
            }
            Err((code, msg)) => {
                s.store.set_approval_target(id, "failed", "", &format!("{code}: {msg}"))?;
                chat.2 = format!("Approved by {who}, failed to start: {code}: {msg}");
                Err(err(StatusCode::BAD_REQUEST, format!("{code}: {msg}")))
            }
        };
    }
    let current = s.store.book("book", &a.name, None)?;
    if current.as_ref().map(|b| b.version) != Some(a.version) {
        s.store.set_approval_target(id, "failed", "", "ActionBook changed after the request")?;
        chat.2 = format!("Approved by {who}, failed to start: ActionBook changed after the request");
        return Err(err(StatusCode::CONFLICT, "content_changed: the ActionBook changed after the request"));
    }
    // Functions the book calls must still be the definitions that were reviewed (added functions
    // in the same file do not matter).
    let pinned: BTreeMap<String, String> = serde_json::from_value(a.deps["functions"].clone()).unwrap_or_default();
    if let Some(b) = &current {
        let now = crate::requests::used_function_hashes(s, &b.content, a.host.split(',').next().unwrap_or(""));
        let changed: Vec<String> = pinned
            .iter()
            .filter(|(k, h)| now.get(*k) != Some(*h))
            .map(|(k, _)| format!("function {k} changed"))
            .collect();
        if !changed.is_empty() {
            let msg = format!("dependency_changed: {}", changed.join(", "));
            s.store.set_approval_target(id, "failed", "", &msg)?;
            chat.2 = format!("Approved by {who}, failed to start: {msg}");
            return Err(err(StatusCode::CONFLICT, msg));
        }
    }
    let vids: Vec<&str> = a.host.split(',').filter(|x| !x.is_empty()).collect();
    let mut starts = Vec::new();
    for vid in &vids {
        let r = exec::start(
            s,
            StartRequest {
                host: vid,
                book: &a.name,
                params: params.clone(),
                requester: &a.requester,
                fw_exid: "",
                version: Some(a.version),
                fw_call: -1,
            },
        )
        .await?;
        starts.push(r);
    }
    let sent: Vec<&str> = starts.iter().filter(|r| r.sent).map(|r| r.br_exid.as_str()).collect();
    let errs: Vec<String> =
        starts.iter().filter(|r| !r.sent).map(|r| format!("{}: {}", r.hostname, r.err_msg)).collect();
    let status = if sent.is_empty() { "failed" } else { "approved" };
    if sent.is_empty() {
        chat.2 = format!("Approved by {who}, failed to start: {}", errs.join("; "));
    }
    s.store.set_approval_target(id, status, &sent.join(","), &errs.join("; "))?;
    if vids.len() == 1 {
        return Ok(json!({ "approved": true, "start": starts.into_iter().next() }));
    }
    Ok(json!({ "approved": true, "starts": starts }))
}

/// Refreshes the chat message when approve() returns, whichever way it ends (run started or failed).
struct ChatOnDrop(Arc<State>, String, String);

impl Drop for ChatOnDrop {
    fn drop(&mut self) {
        announce(&self.0, &self.1, Some(&self.2));
        crate::ask::wake();
    }
}

pub fn reject(s: &State, p: &Principal, id: &str, note: &str) -> ApiResult<Value> {
    let a = s.store.approval(id)?.ok_or_else(|| err(StatusCode::NOT_FOUND, "no such approval request"))?;
    can_approve(s, p, &a)?;
    let note = note.trim();
    if note.is_empty() {
        return Err(err(StatusCode::BAD_REQUEST, "a reason is required to reject"));
    }
    let who = p.who();
    let a = record_decision(s, p, id, "rejected", note)?;
    let detail = if a.requester == who { format!("self_rejected: {note}") } else { note.to_string() };
    s.store.audit(&who, "approval.reject", id, &detail, now_ms());
    crate::ai_approver::note_human(s, id, "rejected", &who);
    announce(s, id, Some(&format!("Rejected by {who}: {note}")));
    crate::ask::wake();
    Ok(json!({ "rejected": true }))
}

/// The requester withdraws a pending request.
pub fn cancel(s: &State, p: &Principal, id: &str) -> ApiResult<Value> {
    let a = s.store.approval(id)?.ok_or_else(|| err(StatusCode::NOT_FOUND, "no such approval request"))?;
    if a.requester != p.who() && !p.has("users.manage") {
        return Err(err(StatusCode::FORBIDDEN, "only the requester can cancel this request"));
    }
    if !s.store.decide_approval(id, "canceled", &p.who(), false, "", now_ms())? {
        return Err(err(StatusCode::CONFLICT, format!("request is already {}", a.status)));
    }
    s.store.audit(&p.who(), "approval.cancel", id, "", now_ms());
    announce(s, id, Some("Withdrawn by the requester"));
    crate::ask::wake();
    Ok(json!({ "canceled": true }))
}

/// `mine` keeps the pending requests the caller can decide now.
pub fn list(s: &State, p: &Principal, pending_only: bool, mine: bool) -> ApiResult<Value> {
    p.need("view")?;
    let rows: Vec<Value> = s
        .store
        .approvals(pending_only || mine, if mine { 1000 } else { 200 })?
        .into_iter()
        .map(|a| {
            let can = a.status == "pending" && may_decide(s, p, &a);
            (a, can)
        })
        .filter(|(_, can)| !mine || *can)
        .map(|(a, can)| {
            let mut v = serde_json::to_value(&a).unwrap_or_default();
            v["can_decide"] = json!(can);
            v["ai_approver"] = crate::ai_approver::label(s, &a.id);
            v
        })
        .collect();
    Ok(json!({ "approvals": rows }))
}

pub fn get_one(s: &State, p: &Principal, id: &str) -> ApiResult<Value> {
    p.need("view")?;
    let a = s.store.approval(id)?.ok_or_else(|| err(StatusCode::NOT_FOUND, "no such approval request"))?;
    let can = a.status == "pending" && may_decide(s, p, &a);
    let t = targets(s, &a);
    let review = crate::review::analyze(s, &a.kind, &a.name, a.version, t.len(), &a.deps);
    let groups = groups_of(s, &a);
    let requester_limit =
        crate::approvers::principal_perms_for(s, &a.requester, now_ms(), &groups).and_then(|x| x.run_max);
    Ok(json!({ "approval": a, "targets": t, "can_decide": can, "review": review, "groups": groups,
               "requester_run_limit": limit_text(requester_limit), "ai_approver": crate::ai_approver::label(s, id) }))
}

/// Hosts the request will run on, as {vid, hostname, group}.
pub fn targets(s: &State, a: &crate::repo::Approval) -> Vec<Value> {
    let mut vids: Vec<String> = Vec::new();
    if a.kind == "flow" {
        if let Ok(Some(f)) = s.store.book("flow", &a.name, Some(a.version)) {
            for name in crate::flow::host_params(&f) {
                if let Some(v) = a.params.get(&name).and_then(Value::as_str) {
                    vids.extend(v.split(',').filter(|x| !x.is_empty()).map(String::from));
                }
            }
        }
    } else if !a.host.is_empty() {
        // A book request holds one vid, or several (comma separated) for a run inside a group.
        vids.extend(a.host.split(',').filter(|x| !x.is_empty()).map(String::from));
    }
    vids.iter()
        .map(|v| match exec::resolve_host(s, v).ok().flatten() {
            Some(h) => json!({"vid": h.virca_id, "hostname": h.hostname, "group": h.action_group}),
            None => json!({"vid": v, "hostname": "", "group": ""}),
        })
        .collect()
}

#[derive(Debug, Default, serde::Deserialize)]
#[serde(default)]
pub struct SettingHistoryQuery {
    pub prefix: String,
    pub actor: String,
    pub since_ms: i64,
    pub until_ms: i64,
    pub offset: i64,
    pub limit: i64,
}

/// Configuration with its own versioned history; Settings history links to it.
const OWN_HISTORY: &[(&str, &str, &str)] = &[
    ("Incident rules", "Versions with diff and revert", "#settings/incidentrules"),
    ("AI harness overlays", "site_policy and task:<id> versions with diff and revert", "#settings/aiharness"),
];

/// `GET /api/settings/history`: the configuration changes in the audit log (settings, VPILOTs,
/// users, MCP tokens, roles), newest first, each with its old and new value (secrets only as changed).
pub fn setting_history(s: &State, p: &Principal, q: &SettingHistoryQuery) -> ApiResult<Value> {
    p.need("settings.manage")?;
    let f = crate::store::AuditFilter {
        actor: q.actor.trim().to_string(),
        from_ms: q.since_ms.max(0),
        to_ms: q.until_ms.max(0),
        config_only: true,
        key_prefix: q.prefix.trim().to_string(),
        ..Default::default()
    };
    let limit = if q.limit <= 0 { 50 } else { q.limit.min(200) };
    let offset = q.offset.max(0);
    let (items, total) =
        s.store.audit_page(&f, offset, limit).map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let entries: Vec<Value> = items
        .iter()
        .map(|e| {
            json!({"id": e.id, "at_ms": e.at_ms, "actor": e.actor, "action": e.action, "key": config_key(&e.action, &e.target),
                   "detail": e.detail, "old": e.old_value, "new": e.new_value, "secret": e.secret})
        })
        .collect();
    let own: Vec<Value> =
        OWN_HISTORY.iter().map(|(label, what, href)| json!({"label": label, "what": what, "href": href})).collect();
    Ok(json!({"entries": entries, "total": total, "offset": offset, "limit": limit, "own_history": own}))
}

/// The key a configuration change reads as (the Rust side of `store::CONFIG_KEY`).
pub fn config_key(action: &str, target: &str) -> String {
    if action == "setting.change" {
        target.to_string()
    } else if action.starts_with("mcp.token.") {
        format!("token.{target}")
    } else {
        format!("{}.{target}", action.split('.').next().unwrap_or(action))
    }
}

pub fn settings(s: &State, p: &Principal) -> ApiResult<Value> {
    p.need("view")?;
    Ok(json!({
        "levels": Severity::ALL.iter().map(|l| l.as_str()).collect::<Vec<_>>(),
        "default_approvers": crate::approvers::default_approvers(s),
        "language": content_language(s),
        "host_auto_remove_hours": s.store.setting(crate::registry::AUTO_REMOVE_KEY).ok().flatten().and_then(|v| v.parse::<i64>().ok()).unwrap_or(0),
        "run_keep_days": crate::retention::run_keep_days(s),
        "audit_keep_days": crate::retention::audit_keep_days(s),
        // Unset (null) follows the audit keep days.
        "token_revoked_keep_days": if crate::retention::token_keep_set(s) { json!(crate::retention::token_keep_days(s)) } else { Value::Null },
        "approval_step_timeout_min": crate::approvers::step_timeout_min(s),
        "retention_last_sweep": crate::retention::last_sweep(s),
        "languages": LANGUAGES.iter().map(|(c, n)| json!({"code": c, "name": n})).collect::<Vec<_>>(),
        "can_edit": p.has("settings.manage"),
    }))
}

/// The step timeout for every approver, person or token (`approvers.manage` or `settings.manage`).
pub fn set_step_timeout(s: &State, p: &Principal, m: i64) -> ApiResult<Value> {
    if !(p.has("approvers.manage") || p.has("settings.manage")) {
        return Err(err(StatusCode::FORBIDDEN, "missing permission: approvers.manage"));
    }
    if !(0..=10_080).contains(&m) {
        return Err(err(StatusCode::BAD_REQUEST, "step timeout: 0 (off) to 10080 minutes"));
    }
    s.store.set_setting(crate::approvers::STEP_TIMEOUT_KEY, &m.to_string(), &p.who(), now_ms())?;
    Ok(json!(m))
}

pub fn set_host_auto_remove(s: &State, p: &Principal, h: i64) -> ApiResult<Value> {
    p.need("settings.manage")?;
    if !(0..=24 * 365).contains(&h) {
        return Err(err(StatusCode::BAD_REQUEST, "hours must be 0 (never) to 8760"));
    }
    s.store.set_setting(crate::registry::AUTO_REMOVE_KEY, &h.to_string(), &p.who(), now_ms())?;
    Ok(json!(h))
}

const LANGUAGE_KEY: &str = "content.language";

/// Languages offered for human-readable content. Code identifiers always stay English.
pub const LANGUAGES: &[(&str, &str)] = &[
    ("en", "English"),
    ("ko", "Korean"),
    ("ja", "Japanese"),
    ("zh", "Chinese"),
    ("es", "Spanish"),
    ("de", "German"),
    ("fr", "French"),
];

/// The language people and AI write descriptions, comments, logs and reports in (default English).
pub fn content_language(s: &State) -> &'static str {
    let v = s.store.setting(LANGUAGE_KEY).ok().flatten().unwrap_or_default();
    LANGUAGES.iter().find(|(c, _)| *c == v).map(|(c, _)| *c).unwrap_or("en")
}

/// The writing rule given to MCP clients for the configured language.
pub fn language_rule(s: &State) -> String {
    let code = content_language(s);
    let name = LANGUAGES.iter().find(|(c, _)| *c == code).map(|(_, n)| *n).unwrap_or("English");
    format!(
        "Write human-readable text in {name} ({code}): @description, comments, STEP names, log() and report() text, \
         function description fields and execute purpose. Always write the book or flow name and the ACTION \"...\" title in English so they stay \
         identifiable, and keep identifiers, function and file names, parameter keys and commands in English."
    )
}

pub fn set_language(s: &State, p: &Principal, value: &str) -> ApiResult<Value> {
    p.need("settings.manage")?;
    if !LANGUAGES.iter().any(|(c, _)| *c == value) {
        return Err(err(StatusCode::BAD_REQUEST, "unknown language"));
    }
    s.store.set_setting(LANGUAGE_KEY, value, &p.who(), now_ms())?;
    Ok(json!({ "language": value }))
}

type S = AxState<Arc<State>>;

#[derive(Deserialize)]
struct Decide {
    #[serde(default)]
    note: String,
}

#[derive(Deserialize)]
struct ListQ {
    #[serde(default)]
    pending: bool,
    #[serde(default)]
    mine: bool,
}

#[derive(Deserialize)]
struct SettingsBody {
    #[serde(default)]
    language: Option<String>,
    #[serde(default)]
    host_auto_remove_hours: Option<i64>,
    #[serde(default)]
    run_keep_days: Option<i64>,
    #[serde(default)]
    audit_keep_days: Option<i64>,
    /// Days revoked MCP tokens are kept; -1 = follow the audit keep days.
    #[serde(default)]
    token_revoked_keep_days: Option<i64>,
    #[serde(default)]
    approval_step_timeout_min: Option<i64>,
}

pub fn routes() -> Router<Arc<State>> {
    Router::new()
        .route(
            "/api/approvals",
            get(|AxState(s): S, a: Auth, Query(q): Query<ListQ>| async move { list(&s, &(&a).into(), q.pending, q.mine).map(Json) }),
        )
        .route(
            "/api/approvals/:id/breakdown",
            get(|AxState(s): S, a: Auth, Path(id): Path<String>| async move {
                crate::breakdown::get(&s, &(&a).into(), &id).map(Json)
            }),
        )
        .route("/api/approvals/:id", get(|AxState(s): S, a: Auth, Path(id): Path<String>| async move { get_one(&s, &(&a).into(), &id).map(Json) }))
        .route(
            "/api/approvals/:id/approve",
            post(|AxState(s): S, a: Auth, Path(id): Path<String>, Json(b): Json<Decide>| async move {
                approve(&s, &(&a).into(), &id, &b.note).await.map(Json)
            }),
        )
        .route(
            "/api/approvals/:id/reject",
            post(|AxState(s): S, a: Auth, Path(id): Path<String>, Json(b): Json<Decide>| async move {
                reject(&s, &(&a).into(), &id, &b.note).map(Json)
            }),
        )
        .route(
            "/api/approvals/:id/cancel",
            post(|AxState(s): S, a: Auth, Path(id): Path<String>| async move { cancel(&s, &(&a).into(), &id).map(Json) }),
        )
        .route(
            "/api/settings/history",
            get(|AxState(s): S, a: Auth, Query(q): Query<SettingHistoryQuery>| async move {
                setting_history(&s, &(&a).into(), &q).map(Json)
            }),
        )
        .route(
            "/api/settings",
            get(|AxState(s): S, a: Auth| async move { settings(&s, &(&a).into()).map(Json) }).put(
                |AxState(s): S, a: Auth, Json(b): Json<SettingsBody>| async move {
                    let p: Principal = (&a).into();
                    let mut out = json!({});
                    if let Some(h) = b.host_auto_remove_hours {
                        out["host_auto_remove_hours"] = set_host_auto_remove(&s, &p, h)?;
                    }
                    if let Some(d) = b.run_keep_days {
                        out["run_keep_days"] = crate::retention::set_keep_days(&s, &p, crate::retention::RUN_KEEP_KEY, d)?;
                    }
                    if let Some(d) = b.token_revoked_keep_days {
                        out["token_revoked_keep_days"] =
                            crate::retention::set_token_keep_days(&s, &p, if d < 0 { None } else { Some(d) })?;
                    }
                    if let Some(d) = b.audit_keep_days {
                        out["audit_keep_days"] = crate::retention::set_keep_days(&s, &p, crate::retention::AUDIT_KEEP_KEY, d)?;
                    }
                    if let Some(v) = &b.language {
                        out["language"] = set_language(&s, &p, v)?["language"].clone();
                    }
                    if let Some(m) = b.approval_step_timeout_min {
                        out["approval_step_timeout_min"] = set_step_timeout(&s, &p, m)?;
                    }
                    Ok::<_, crate::api::ApiError>(Json(out))
                },
            ),
        )
}

#[cfg(test)]
mod role_decision_tests {
    use super::*;

    fn approval(requester: &str, assignees: &[&str]) -> crate::repo::Approval {
        crate::repo::Approval {
            id: "a1".into(),
            kind: "book".into(),
            name: "b".into(),
            version: 1,
            host: String::new(),
            params: serde_json::Value::Null,
            severity: "major".into(),
            requester: requester.into(),
            via: "web".into(),
            status: "pending".into(),
            created_ms: 0,
            approver: String::new(),
            self_approved: false,
            decided_ms: 0,
            note: String::new(),
            target: String::new(),
            assignees: assignees.iter().map(|s| s.to_string()).collect(),
            assign_reason: String::new(),
            deps: serde_json::Value::Null,
            purpose: String::new(),
            stages: vec![],
            stage: 0,
        }
    }

    #[test]
    fn own_requests_need_self_decide_for_people_and_tokens() {
        let st = State::for_test();
        st.store.create_user("kim", "x", "operator,supervisor", 0).unwrap();
        st.store.create_user("root", "x", "admin", 0).unwrap();
        st.store.add_mcp_token("ai_sup", "h", "supervisor", "root", 0).unwrap();
        let kim = Principal::for_test(&st, "kim", "operator,supervisor", false);
        let root = Principal::for_test(&st, "root", "admin", false);
        let tok = Principal::for_test(&st, "ai_sup", "supervisor", true);
        // Someone else's request, assigned: allowed for the person and the token alike.
        assert!(can_approve(&st, &kim, &approval("mcp:ai_op", &["kim", "mcp:ai_sup"])).is_ok());
        assert!(can_approve(&st, &tok, &approval("mcp:ai_op", &["kim", "mcp:ai_sup"])).is_ok());
        // Own request: refused without self.decide, for the person and the token.
        assert!(can_approve(&st, &kim, &approval("kim", &["kim"])).is_err());
        assert!(can_approve(&st, &tok, &approval("mcp:ai_sup", &["mcp:ai_sup"])).is_err());
        // admin holds self.decide.
        assert!(can_approve(&st, &root, &approval("root", &["root"])).is_ok());
        // ...and the inbox offers it the decision (can_decide), so its own request never hangs.
        assert!(may_decide(&st, &root, &approval("root", &["root"])));
        assert!(!may_decide(&st, &kim, &approval("kim", &["kim"])));
        // Not assigned: refused.
        assert!(can_approve(&st, &tok, &approval("kim", &["root"])).is_err());
    }
}

#[cfg(test)]
mod line_tests {
    use super::*;

    fn u<T>(r: ApiResult<T>) -> T {
        r.unwrap_or_else(|e| panic!("{} {}", e.0, e.1))
    }

    const FLOW: &str = "/**\n * @description = test flow\n */\nACTION \"F1\" {\n  STEP \"s\" {\n    report({ok: 1});\n    ok();\n  }\n}\n";

    /// AI operator -> AI supervisor -> person supervisor: the first who may decide does, in one step.
    #[tokio::test]
    async fn the_first_approver_up_the_chain_who_may_decide_does_in_one_step() {
        let st = Arc::new(State::for_test());
        st.store.create_user("boss", "x", "admin", 0).unwrap();
        st.store.create_user("kim", "x", "operator,supervisor", 0).unwrap();
        st.store.add_mcp_token("ai_op", "h1", "operator", "boss", 0).unwrap();
        st.store.add_mcp_token("ai_sup", "h2", "ai-supervisor", "boss", 0).unwrap();
        st.store.set_approvers("mcp:ai_op", &["mcp:ai_sup".into()], "boss", 0).unwrap();
        st.store.set_approvers("mcp:ai_sup", &["kim".into()], "boss", 0).unwrap();
        st.store.set_approvers("kim", &["boss".into()], "boss", 0).unwrap();
        let sha = "s1".to_string();
        st.store
            .add_book(
                &crate::repo::NewBook {
                    kind: "flow",
                    name: "f1",
                    content: FLOW,
                    sha256: &sha,
                    title: "F1",
                    description: "",
                    severity: "major",
                    valid: true,
                    last_error: "",
                    by: "mcp:ai_op",
                },
                0,
            )
            .unwrap();
        let book = st.store.book("flow", "f1", None).unwrap().unwrap();
        st.store.add_flow_review("f1", &book.sha256, "kim", "", 0).unwrap();
        let op = Principal::for_test(&st, "ai_op", "operator", true);
        let sup = Principal::for_test(&st, "ai_sup", "ai-supervisor", true);
        let kim = Principal::for_test(&st, "kim", "operator,supervisor", false);

        // One step: the first one up the chain whose level covers major (ai-supervisor).
        let sev = crate::flow::live_severity(&st, &book);
        let r = u(request(&st, &op, "flow", &book, sev, "", &BTreeMap::new(), "test"));
        let id = r["approval_id"].as_str().unwrap().to_string();
        assert_eq!(r["assignees"], json!(["mcp:ai_sup"]), "{r}");
        assert_eq!(r["run_limit"], "minor", "operator runs up to minor without approval");
        assert!(r["message"].as_str().unwrap().contains("decided by mcp:ai_sup"), "{r}");

        // Someone else up the chain cannot jump in; the requester cannot approve.
        assert!(approve(&st, &kim, &id, "").await.is_err());
        assert!(approve(&st, &op, &id, "").await.is_err());
        // One approval decides it.
        let v = u(approve(&st, &sup, &id, "ok").await);
        assert_eq!(v["approved"], json!(true), "{v}");
        let a = st.store.approval(&id).unwrap().unwrap();
        assert_eq!((a.status.as_str(), a.approver.as_str()), ("approved", "mcp:ai_sup"));

        // A rejection ends the request, and says why.
        let r = u(request(&st, &op, "flow", &book, sev, "", &BTreeMap::new(), "again"));
        let id = r["approval_id"].as_str().unwrap().to_string();
        for empty in ["", "  \n"] {
            assert_eq!(reject(&st, &sup, &id, empty).unwrap_err().0, StatusCode::BAD_REQUEST);
        }
        assert_eq!(st.store.approval(&id).unwrap().unwrap().status, "pending");
        u(reject(&st, &sup, &id, "no"));
        assert_eq!(st.store.approval(&id).unwrap().unwrap().status, "rejected");

        // Above the ai-supervisor's limit (critical): the chain passes it over to kim's upper, boss.
        let crit = crate::content::LiveSeverity::for_test(Severity::Critical);
        let r = u(request(&st, &op, "flow", &book, crit, "", &BTreeMap::new(), "critical"));
        assert_eq!(r["assignees"], json!(["boss"]), "{r}");
        assert!(r["assign_reason"].as_str().unwrap().contains("mcp:ai_sup cannot decide critical"), "{r}");
    }

    fn flow_env() -> (Arc<State>, Principal, crate::repo::Book) {
        let st = Arc::new(State::for_test());
        st.store.create_user("boss", "x", "admin", 0).unwrap();
        st.store.create_user("kim", "x", "supervisor", 0).unwrap();
        st.store.create_user("lee", "x", "supervisor", 0).unwrap();
        st.store.add_mcp_token("ai_op", "h1", "operator", "boss", 0).unwrap();
        st.store.set_approvers("mcp:ai_op", &["kim".into()], "boss", 0).unwrap();
        st.store.set_approvers("kim", &["lee".into()], "boss", 0).unwrap();
        let nb = crate::repo::NewBook {
            kind: "flow",
            name: "f1",
            content: FLOW,
            sha256: "s1",
            title: "F1",
            description: "",
            severity: "major",
            valid: true,
            last_error: "",
            by: "mcp:ai_op",
        };
        st.store.add_book(&nb, 0).unwrap();
        let book = st.store.book("flow", "f1", None).unwrap().unwrap();
        let op = Principal::for_test(&st, "ai_op", "operator", true);
        (st, op, book)
    }

    #[tokio::test]
    async fn a_decision_is_checked_again_and_recorded_in_one_transaction() {
        let (st, op, book) = flow_env();
        st.store.add_flow_review("f1", &book.sha256, "boss", "", 0).unwrap();
        let kim = Principal::for_test(&st, "kim", "supervisor", false);
        let lee = Principal::for_test(&st, "lee", "supervisor", false);
        let sev = crate::content::LiveSeverity::for_test(Severity::Major);
        let id = u(request(&st, &op, "flow", &book, sev, "", &BTreeMap::new(), "t"))["approval_id"]
            .as_str()
            .unwrap()
            .to_string();
        // kim's first check passes; kim is passed over before the decision is written.
        let seen = st.store.approval(&id).unwrap().unwrap();
        assert!(can_approve(&st, &kim, &seen).is_ok());
        crate::approvers::pass_on(&st, &id, &["kim".to_string()], "test", "boss").unwrap();
        for status in ["approved", "rejected"] {
            let e = record_decision(&st, &kim, &id, status, "late").unwrap_err();
            assert_eq!(e.0, StatusCode::FORBIDDEN, "{}", e.1);
        }
        let a = st.store.approval(&id).unwrap().unwrap();
        assert_eq!((a.status.as_str(), a.approver.as_str()), ("pending", ""), "nothing was written");
        // lee's role level drops below major between the check and the write: refused as well.
        assert_eq!(a.assignees, ["lee"]);
        st.store.db.lock().unwrap().execute("UPDATE role_def SET run_max='minor' WHERE name='supervisor'", []).unwrap();
        assert_eq!(record_decision(&st, &lee, &id, "approved", "").unwrap_err().0, StatusCode::FORBIDDEN);
        st.store.db.lock().unwrap().execute("UPDATE role_def SET run_max='major' WHERE name='supervisor'", []).unwrap();
        // lee decides: the step names lee, the decider.
        u(approve(&st, &lee, &id, "ok").await);
        let a = st.store.approval(&id).unwrap().unwrap();
        assert_eq!((a.status.as_str(), a.approver.as_str()), ("approved", "lee"));
        assert_eq!(a.stages[a.stage].approver, "lee");
    }

    #[test]
    fn a_decision_reads_the_request_s_groups_in_its_own_transaction() {
        let st = State::for_test();
        st.store.create_user("boss", "x", "admin", 0).unwrap();
        // kim decides up to minor by default, major on web.
        let r = crate::perms::Role {
            name: "web-approver".into(),
            description: String::new(),
            permissions: vec!["view".into(), "run.approve".into()],
            run_max: "minor".into(),
            builtin: false,
        };
        st.store.put_role(&r, "boss", 0).unwrap();
        st.store.create_user("kim", "x", "web-approver", 0).unwrap();
        {
            let db = st.store.db.lock().unwrap();
            db.execute("INSERT INTO role_group_limit (role, action_group, level, updated_by, updated_ms) VALUES ('web-approver','web','major','boss',0)", []).unwrap();
            db.execute(
                "INSERT INTO host (virca_id, hostname, os_type, os_name, os_version, os_arch, version, action_group, state, created_ms, lib_state)
                 VALUES ('h-web', 'web-01', 'linux', '', '', '', '', 'web', 'accepted', 0, 'ok')",
                [],
            )
            .unwrap();
        }
        let id = st
            .store
            .add_approval(
                &crate::repo::NewApproval {
                    kind: "book",
                    name: "fix",
                    version: 1,
                    host: "h-web",
                    params: &json!({}),
                    severity: "major",
                    requester: "boss",
                    via: "web",
                    deps: &json!({}),
                    purpose: "t",
                },
                now_ms(),
            )
            .unwrap();
        let who = vec!["kim".to_string()];
        let stages = vec![crate::routing::Stage { step: "next".into(), assignees: who.clone(), ..Default::default() }];
        st.store.set_stages(&id, &stages, 0, &who).unwrap();
        let kim = Principal::for_test(&st, "kim", "web-approver", false);
        assert!(can_approve(&st, &kim, &st.store.approval(&id).unwrap().unwrap()).is_ok());
        // The host leaves web after the first check: kim's default (minor) no longer covers major.
        st.store.db.lock().unwrap().execute("UPDATE host SET action_group='other' WHERE virca_id='h-web'", []).unwrap();
        assert_eq!(record_decision(&st, &kim, &id, "rejected", "no").unwrap_err().0, StatusCode::FORBIDDEN);
        assert_eq!(st.store.approval(&id).unwrap().unwrap().status, "pending");
        st.store.db.lock().unwrap().execute("UPDATE host SET action_group='web' WHERE virca_id='h-web'", []).unwrap();
        record_decision(&st, &kim, &id, "rejected", "no").unwrap();
        let a = st.store.approval(&id).unwrap().unwrap();
        assert_eq!((a.status.as_str(), a.stages[0].approver.as_str()), ("rejected", "kim"));
        // Decided: a second decision writes nothing, the step included.
        assert_eq!(record_decision(&st, &kim, &id, "approved", "").unwrap_err().0, StatusCode::CONFLICT);
        assert_eq!(st.store.approval(&id).unwrap().unwrap().status, "rejected");
    }

    #[test]
    fn an_unreviewed_or_invalid_flow_is_refused_before_anything_is_asked_or_started() {
        let (st, op, _) = flow_env();
        let e = crate::api_ops::run_flow(&st, &op, "f1", BTreeMap::new(), "t").unwrap_err();
        assert!(e.1.starts_with("flow_not_reviewed"), "{}", e.1);
        st.store
            .db
            .lock()
            .unwrap()
            .execute("UPDATE book SET valid=0, last_error='broken' WHERE name='f1'", [])
            .unwrap();
        let e = crate::api_ops::run_flow(&st, &op, "f1", BTreeMap::new(), "t").unwrap_err();
        assert!(e.1.starts_with("invalid"), "{}", e.1);
        assert!(st.store.approvals(false, 10).unwrap().is_empty(), "no approval was requested");
    }
}

/// What an approver does in the Web UI; the button names must match web/src/contracts/ui-contract.json.
pub const RUN_PERSON_STEP: &str = "The approver (assignees) signs in to the Web UI as themselves, opens Approvals, opens this run, and clicks \"Approve and run\", or Reject with a reason.";

#[cfg(test)]
mod setting_history_tests {
    use super::*;
    use crate::api_ops::Principal;

    fn history(s: &State, p: &Principal, prefix: &str) -> Vec<Value> {
        let q = SettingHistoryQuery { prefix: prefix.into(), ..Default::default() };
        setting_history(s, p, &q).unwrap()["entries"].as_array().unwrap().clone()
    }

    fn audit_rows(s: &State, target: &str) -> i64 {
        s.store
            .db
            .lock()
            .unwrap()
            .query_row("SELECT COUNT(*) FROM audit_log WHERE target=?1", [target], |r| r.get(0))
            .unwrap()
    }

    #[test]
    fn every_setting_change_is_one_audit_row_old_to_new_and_secrets_only_as_changed() {
        crate::secrets::init_for_test();
        let s = State::for_test();
        let admin = Principal::for_test(&s, "boss", "admin", false);
        let key = crate::approvers::STEP_TIMEOUT_KEY;
        set_step_timeout(&s, &admin, 30).unwrap();
        set_step_timeout(&s, &admin, 30).unwrap(); // unchanged: no row
        let mcp = Principal::for_test(&s, "ops_ai", "admin", true);
        set_step_timeout(&s, &mcp, 45).unwrap();
        assert_eq!(audit_rows(&s, key), 2, "one audit row per change, not two");
        let rows = history(&s, &admin, key);
        assert_eq!(rows.len(), 2, "{rows:?}");
        assert_eq!(
            (rows[0]["actor"].as_str(), rows[0]["old"].as_str(), rows[0]["new"].as_str()),
            (Some("mcp:ops_ai"), Some("30"), Some("45"))
        );
        assert_eq!(rows[1]["old"], Value::Null, "did not exist before");

        // Secrets: by name or by a sealed value, never their values.
        s.store.set_setting("chat.slack.bot_token", "xoxb-plain-value", "boss", 1).unwrap();
        s.store.set_setting("x.y", &crate::secrets::seal("hidden").unwrap(), "boss", 1).unwrap();
        s.store
            .set_setting("notify.webhooks", r#"[{"name":"a","url":"https://hooks.example/T/B/X"}]"#, "boss", 1)
            .unwrap();
        for k in ["chat.slack.bot_token", "x.y", "notify.webhooks"] {
            let r = &history(&s, &admin, k)[0];
            assert_eq!((r["secret"].as_bool(), r["new"].as_str()), (Some(true), Some("")), "{k}");
        }

        // Bookkeeping is not history.
        s.store.set_setting("retention.last_sweep", "5", "system", 1).unwrap();
        assert!(history(&s, &admin, "retention.last_sweep").is_empty());

        // The AI switch: one row.
        crate::ai::profiles::set_ai_enabled(&s, &admin, false).unwrap();
        assert_eq!(history(&s, &admin, "ai.enabled")[0]["new"], "false");
        assert_eq!(audit_rows(&s, "ai.enabled"), 1);

        // Settings history needs settings.manage, like the settings pages.
        let viewer = Principal::for_test(&s, "vera", "viewer", false);
        assert!(setting_history(&s, &viewer, &SettingHistoryQuery::default()).is_err());
    }

    #[test]
    fn users_tokens_and_roles_show_old_to_new_and_no_secret_reaches_the_audit_log() {
        let s = State::for_test();
        let admin = Principal::for_test(&s, "boss", "admin", false);
        crate::api::add_user(&s, &admin, "kim", "Pw-for-kim-123!", "operator").unwrap();
        crate::api::change_user(&s, &admin, "kim", None, Some("supervisor"), None, None).unwrap();
        crate::api::change_user(&s, &admin, "kim", Some("New-pw-for-kim-456!"), None, Some(true), None).unwrap();
        crate::api::change_user(&s, &admin, "kim", Some("Another-pw-789!!"), None, None, None).unwrap();
        let u = history(&s, &admin, "user.kim");
        assert_eq!(u.len(), 4, "{u:?}");
        assert_eq!((u[3]["old"].clone(), u[3]["new"].as_str()), (Value::Null, Some("roles=operator")));
        assert_eq!((u[2]["old"].as_str(), u[2]["new"].as_str()), (Some("roles=operator"), Some("roles=supervisor")));
        assert_eq!(
            (u[1]["old"].as_str(), u[1]["new"].as_str()),
            (Some("state=enabled · password"), Some("state=disabled · password changed"))
        );
        assert_eq!((u[0]["secret"].as_bool(), u[0]["new"].as_str()), (Some(true), Some("")), "password alone: changed");

        // Roles: a compact diff.
        let mut r = s.store.role("viewer").unwrap().unwrap();
        r.name = "watch".into();
        r.builtin = false;
        s.store.put_role(&r, "boss", 1).unwrap();
        let before = r.clone();
        r.run_max = "minor".into();
        r.permissions.push("audit.read".into());
        let (old, new) = crate::perms::role_diff_for_test(Some(&before), &r);
        assert_eq!(old, "level=none · permissions -");
        assert_eq!(new, "level=minor · permissions +audit.read");

        let all: String = s
            .store
            .db
            .lock()
            .unwrap()
            .query_row(
                "SELECT group_concat(detail || coalesce(old_value,'') || coalesce(new_value,''), '|') FROM audit_log",
                [],
                |r| r.get::<_, Option<String>>(0),
            )
            .unwrap()
            .unwrap_or_default();
        for secret in ["Pw-for-kim", "New-pw", "Another-pw", "argon2"] {
            assert!(!all.contains(secret), "{secret} in audit_log: {all}");
        }
    }

    #[test]
    fn settings_history_pages_and_filters() {
        let s = State::for_test();
        let admin = Principal::for_test(&s, "boss", "admin", false);
        for i in 0..5 {
            s.store.set_setting("a.k", &i.to_string(), if i % 2 == 0 { "kim" } else { "lee" }, 100 + i).unwrap();
        }
        s.store.audit("kim", "run.start", "a.k", "not a configuration change", 200);
        let page = |q: SettingHistoryQuery| setting_history(&s, &admin, &q).unwrap();
        let p1 = page(SettingHistoryQuery { prefix: "a.".into(), limit: 2, ..Default::default() });
        assert_eq!(p1["entries"].as_array().unwrap().len(), 2);
        assert_eq!(p1["total"], 5, "configuration changes only");
        let p2 = page(SettingHistoryQuery { prefix: "a.".into(), limit: 2, offset: 2, ..Default::default() });
        assert_eq!(p2["entries"][0]["new"], "2");
        let by_lee = page(SettingHistoryQuery { actor: "lee".into(), prefix: "a.".into(), ..Default::default() });
        assert_eq!(by_lee["entries"].as_array().unwrap().len(), 2);
        let since = page(SettingHistoryQuery { prefix: "a.".into(), since_ms: 103, ..Default::default() });
        assert_eq!(since["entries"].as_array().unwrap().len(), 2);
        assert!(p1["own_history"].to_string().contains("#settings/incidentrules"));
    }

    /// Every write to the setting table goes through Store::set_settings (which records history);
    /// only one-time migrations may write it directly.
    #[test]
    fn no_setting_write_bypasses_the_history() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut offenders = vec![];
        let mut stack = vec![dir];
        while let Some(d) = stack.pop() {
            for e in std::fs::read_dir(&d).unwrap().flatten() {
                let path = e.path();
                if path.is_dir() {
                    stack.push(path);
                    continue;
                }
                if path.extension().is_none_or(|x| x != "rs") {
                    continue;
                }
                let full = std::fs::read_to_string(&path).unwrap();
                // This test's own patterns are not writes.
                let text = full.split("mod setting_history_tests").next().unwrap_or("");
                for (n, line) in text.lines().enumerate() {
                    let l = line.to_ascii_uppercase();
                    let writes = ["INTO SETTING ", "INTO SETTING(", "UPDATE SETTING ", "DELETE FROM SETTING"]
                        .iter()
                        .any(|w| l.contains(w));
                    let in_store = path.ends_with("repo.rs")
                        && line.contains(
                            "\"INSERT INTO setting (key, value, updated_by, updated_ms) VALUES (?1,?2,?3,?4)",
                        );
                    let user_flag = path.ends_with("repo.rs") && line.contains("/* user flag */");
                    let allowed = in_store || user_flag || line.contains("'migration") || line.contains("migration.");
                    if writes && !allowed {
                        offenders.push(format!("{}:{}: {}", path.display(), n + 1, line.trim()));
                    }
                }
            }
        }
        assert!(
            offenders.is_empty(),
            "write settings with Store::set_setting(s) so Settings history sees them:\n{}",
            offenders.join("\n")
        );
    }
}
