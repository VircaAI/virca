// SPDX-License-Identifier: AGPL-3.0-only

//! Run approval: runs above the approval-free severity wait for an approver.
//!
//! Who decides is fixed when the request is made: an approval line of one or more steps (see
//! `lines`). Each step is decided by one of its assignees (or their delegate); the last approval
//! starts the run, and a rejection at any step ends the request. Deciding one's own request needs
//! `self.decide` and is recorded as `self_approved`.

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

pub const FREE_MAX_KEY: &str = "approval.free.max";
/// Highest level that may ever run without approval, whatever the setting says.
pub const FREE_CEILING: Severity = Severity::Warning;
pub const FREE_DEFAULT: Severity = Severity::Minor;

pub fn free_max(s: &State) -> Severity {
    let v = s.store.setting(FREE_MAX_KEY).ok().flatten().and_then(|v| Severity::parse(&v)).unwrap_or(FREE_DEFAULT);
    v.min(FREE_CEILING)
}

pub fn needs_approval(s: &State, severity: crate::content::LiveSeverity) -> bool {
    severity.severity() > free_max(s)
}

/// [`needs_approval`] for an ActionBook run on known targets: a no-approval rule of the approval
/// lines (for example "label env=dev, up to major") lets it run at once. Returns the rule when it
/// did, so the caller can record why the run skipped approval.
pub fn needs_approval_for(
    s: &State,
    severity: crate::content::LiveSeverity,
    t: &crate::lines::Target,
) -> (bool, Option<String>) {
    if !needs_approval(s, severity) {
        return (false, None);
    }
    match crate::lines::no_approval(s, severity.severity(), t) {
        Some(rule) => (false, Some(rule)),
        None => (true, None),
    }
}

/// Audit entry for a run that a no-approval rule let through.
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
    let target = crate::lines::Target {
        kind: kind.into(),
        name: book.name.clone(),
        version: book.version,
        vids: targets(s, &saved).iter().filter_map(|t| t["vid"].as_str().map(String::from)).collect(),
        groups: vec![],
    };
    let plan = crate::lines::plan(s, &requester, sev, &target);
    let assignees = plan.stages.first().map(|x| x.assignees.clone()).unwrap_or_default();
    let why = crate::lines::reason_text(&plan);
    s.store.set_assignees(&id, &assignees, &why)?;
    s.store.set_stages(&id, &plan.stages, 0, &assignees)?;
    announce(s, &id, None);
    // The AI approver takes the step up when the approval line names its token for it.
    crate::ai_approver::notice(s, &id);
    let what = if host.is_empty() { book.name.clone() } else { format!("{} on {host}", book.name) };
    s.store.audit(&requester, "approval.request", &id, &format!("{kind} {what} ({sev_str})"), now_ms());
    let message = format!(
        "{sev_str} severity is above {}; the approval line has {} step(s), starting with {}",
        free_max(s).as_str(),
        plan.stages.len(),
        assignees.join(" or ")
    );
    Ok(json!(PendingApproval {
        status: PENDING_APPROVAL.into(),
        approval_id: id,
        severity: sev_str.into(),
        approval_free_max: free_max(s).as_str().into(),
        assignees,
        assign_reason: why,
        stages: plan.stages,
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
    pub approval_free_max: String,
    /// Who may approve the first step.
    pub assignees: Vec<String>,
    pub assign_reason: String,
    pub stages: Vec<crate::lines::Stage>,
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
    if !p.perms.may_decide("run.approve", sev) {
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

pub async fn approve(s: &Arc<State>, p: &Principal, id: &str, note: &str) -> ApiResult<Value> {
    let a = s.store.approval(id)?.ok_or_else(|| err(StatusCode::NOT_FOUND, "no such approval request"))?;
    can_approve(s, p, &a)?;
    let who = p.who();
    if a.stages.iter().take(a.stage).any(|st| st.approver == who) {
        return Err(err(StatusCode::FORBIDDEN, "already_approved: you approved an earlier step of this line"));
    }
    let self_approved = a.requester == who;
    if a.stage + 1 < a.stages.len() {
        let mut stages = a.stages.clone();
        stages[a.stage].approver = who.clone();
        stages[a.stage].decided_ms = now_ms();
        if !s.store.advance_stage(id, a.stage, &stages)? {
            return Err(err(StatusCode::CONFLICT, "this step was already decided"));
        }
        crate::ai_approver::notice(s, id);
        let next = &stages[a.stage + 1];
        announce(
            s,
            id,
            Some(&format!(
                "Step {} of {} approved by {who}; next: {}",
                a.stage + 1,
                stages.len(),
                next.assignees.join(" or ")
            )),
        );
        s.store.audit(
            &who,
            "approval.step",
            id,
            &format!("step {} of {} approved; next: {}", a.stage + 1, stages.len(), next.assignees.join(", ")),
            now_ms(),
        );
        return Ok(json!({
            "approved": false,
            "step_approved": a.stage + 1,
            "steps": stages.len(),
            "next_assignees": next.assignees,
        }));
    }
    if let Some(last) = a.stages.get(a.stage) {
        let mut stages = a.stages.clone();
        stages[a.stage] = crate::lines::Stage { approver: who.clone(), decided_ms: now_ms(), ..last.clone() };
        s.store.set_stages(id, &stages, a.stage, &a.assignees)?;
    }
    if !s.store.decide_approval(id, "approved", &who, self_approved, note, now_ms())? {
        return Err(err(StatusCode::CONFLICT, format!("request is already {}", a.status)));
    }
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

/// The note prefix of a rejection whose category is `review_failed` (the content itself is unsafe
/// or wrong); any other rejection is `other`.
pub const REVIEW_FAILED: &str = "review failed: ";

/// The reject category of a rejected request's note: `review_failed` or `other`.
pub fn reject_category(note: &str) -> &'static str {
    if note.starts_with(REVIEW_FAILED) {
        "review_failed"
    } else {
        "other"
    }
}

/// Rejects a request with a reason and a category: `review_failed` when the content itself is
/// unsafe or wrong (the decision reviews the content, there is no separate review), else `other`.
pub fn reject(s: &State, p: &Principal, id: &str, note: &str, category: &str) -> ApiResult<Value> {
    let a = s.store.approval(id)?.ok_or_else(|| err(StatusCode::NOT_FOUND, "no such approval request"))?;
    can_approve(s, p, &a)?;
    let note = note.trim().trim_start_matches(REVIEW_FAILED).trim();
    if note.is_empty() {
        return Err(err(StatusCode::BAD_REQUEST, "a reason is required to reject"));
    }
    let note = match category {
        "review_failed" => format!("{REVIEW_FAILED}{note}"),
        "" | "other" => note.to_string(),
        c => return Err(err(StatusCode::BAD_REQUEST, format!("category {c} must be review_failed or other"))),
    };
    let note = note.as_str();
    let who = p.who();
    if !s.store.decide_approval(id, "rejected", &who, a.requester == who, note, now_ms())? {
        return Err(err(StatusCode::CONFLICT, format!("request is already {}", a.status)));
    }
    s.store.audit(&who, "approval.reject", id, note, now_ms());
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
            if a.status == "rejected" {
                v["reject_category"] = json!(reject_category(&a.note));
            }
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
    let facts = crate::lines::facts(
        s,
        &crate::lines::Target {
            kind: a.kind.clone(),
            name: a.name.clone(),
            version: a.version,
            vids: t.iter().filter_map(|x| x["vid"].as_str().map(String::from)).collect(),
            groups: vec![],
        },
    );
    Ok(
        json!({ "approval": a, "targets": t, "can_decide": can, "review": review, "familiarity": facts, "can_trust": p.has("approval.trust"),
                "ai_approver": crate::ai_approver::label(s, id),
                "reject_category": if a.status == "rejected" { json!(reject_category(&a.note)) } else { Value::Null } }),
    )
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
    ("Approval lines", "Versions with revert", "#settings/lines"),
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
    crate::lines::need_read(p)?;
    Ok(json!({
        "approval_free_max": free_max(s).as_str(),
        "approval_free_ceiling": FREE_CEILING.as_str(),
        "levels": Severity::ALL.iter().map(|l| l.as_str()).collect::<Vec<_>>(),
        "default_approvers": crate::approvers::default_approvers(s),
        "language": content_language(s),
        "host_auto_remove_hours": s.store.setting(crate::registry::AUTO_REMOVE_KEY).ok().flatten().and_then(|v| v.parse::<i64>().ok()).unwrap_or(0),
        "run_keep_days": crate::retention::run_keep_days(s),
        "audit_keep_days": crate::retention::audit_keep_days(s),
        "approval_step_timeout_min": crate::approvers::step_timeout_min(s),
        "retention_last_sweep": crate::retention::last_sweep(s),
        "languages": LANGUAGES.iter().map(|(c, n)| json!({"code": c, "name": n})).collect::<Vec<_>>(),
        "can_edit": p.has("settings.manage"),
    }))
}

/// The step timeout for every approver, person or token (`lines.manage` or `settings.manage`).
pub fn set_step_timeout(s: &State, p: &Principal, m: i64) -> ApiResult<Value> {
    if !(p.has("lines.manage") || p.has("settings.manage")) {
        return Err(err(StatusCode::FORBIDDEN, "missing permission: lines.manage"));
    }
    if !(0..=10_080).contains(&m) {
        return Err(err(StatusCode::BAD_REQUEST, "step timeout: 0 (off) to 10080 minutes"));
    }
    s.store.set_setting(crate::approvers::STEP_TIMEOUT_KEY, &m.to_string(), &p.who(), now_ms())?;
    Ok(json!(m))
}

pub fn set_free_max(s: &State, p: &Principal, value: &str) -> ApiResult<Value> {
    p.need("settings.manage")?;
    let v = Severity::parse(value).ok_or_else(|| err(StatusCode::BAD_REQUEST, "unknown severity"))?;
    if v > FREE_CEILING {
        return Err(err(
            StatusCode::BAD_REQUEST,
            format!("the most that can run without approval is {}", FREE_CEILING.as_str()),
        ));
    }
    s.store.set_setting(FREE_MAX_KEY, v.as_str(), &p.who(), now_ms())?;
    Ok(json!({ "approval_free_max": v.as_str() }))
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
         function description fields and execute purpose. Always write @name and the ACTION \"...\" title in English so they stay \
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
    /// Reject only: `review_failed` | `other`.
    #[serde(default)]
    category: String,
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
    approval_free_max: Option<String>,
    #[serde(default)]
    language: Option<String>,
    #[serde(default)]
    host_auto_remove_hours: Option<i64>,
    #[serde(default)]
    run_keep_days: Option<i64>,
    #[serde(default)]
    audit_keep_days: Option<i64>,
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
                reject(&s, &(&a).into(), &id, &b.note, &b.category).map(Json)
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
                    if let Some(v) = &b.approval_free_max {
                        out = set_free_max(&s, &p, v)?;
                    }
                    if let Some(h) = b.host_auto_remove_hours {
                        out["host_auto_remove_hours"] = set_host_auto_remove(&s, &p, h)?;
                    }
                    if let Some(d) = b.run_keep_days {
                        out["run_keep_days"] = crate::retention::set_keep_days(&s, &p, crate::retention::RUN_KEEP_KEY, d)?;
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

    const FLOW: &str = "/**\n * @name = f1\n * @description = test flow\n */\nACTION \"F1\" {\n  STEP \"s\" {\n    report({ok: 1});\n    ok();\n  }\n}\n";

    /// AI operator -> AI supervisor -> person supervisor, then the run starts.
    #[tokio::test]
    async fn a_two_step_line_is_decided_in_order() {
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
        let op = Principal::for_test(&st, "ai_op", "operator", true);
        let sup = Principal::for_test(&st, "ai_sup", "ai-supervisor", true);
        let kim = Principal::for_test(&st, "kim", "operator,supervisor", false);

        // Never ran: new target, so the person decides alone (rule 1).
        let sev = crate::flow::live_severity(&st, &book);
        let r = u(request(&st, &op, "flow", &book, sev, "", &BTreeMap::new(), "test"));
        assert_eq!(r["assignees"], json!(["kim"]), "{r}");
        u(cancel(&st, &op, r["approval_id"].as_str().unwrap()));

        // The default line: AI supervisor, then a person.
        let l = crate::lines::Lines {
            group_policies: vec![],
            rules: vec![],
            default_steps: vec!["next".into(), "role:supervisor".into()],
        };
        let boss = Principal::for_test(&st, "boss", "admin", false);
        u(crate::lines::set_lines(&st, &boss, &l));
        let r = u(request(&st, &op, "flow", &book, sev, "", &BTreeMap::new(), "test"));
        let id = r["approval_id"].as_str().unwrap().to_string();
        assert_eq!(r["stages"].as_array().unwrap().len(), 2, "{r}");
        assert_eq!(r["assignees"], json!(["mcp:ai_sup"]));

        // The person cannot jump the queue; the requester cannot approve.
        assert!(approve(&st, &kim, &id, "").await.is_err());
        assert!(approve(&st, &op, &id, "").await.is_err());
        // Step 1 by the AI supervisor moves it on, not run yet.
        let v = u(approve(&st, &sup, &id, "").await);
        assert_eq!((v["approved"].clone(), v["next_assignees"].clone()), (json!(false), json!(["kim"])));
        assert_eq!(st.store.approval(&id).unwrap().unwrap().status, "pending");
        assert!(approve(&st, &sup, &id, "").await.is_err(), "not assigned to step 2");
        // Step 2 by the person starts the run.
        let v = u(approve(&st, &kim, &id, "ok").await);
        assert_eq!(v["approved"], json!(true), "{v}");
        let a = st.store.approval(&id).unwrap().unwrap();
        assert_eq!(a.status, "approved");
        assert_eq!((a.stages[0].approver.as_str(), a.stages[1].approver.as_str()), ("mcp:ai_sup", "kim"));

        // A rejection at step 1 ends the request.
        let r = u(request(&st, &op, "flow", &book, sev, "", &BTreeMap::new(), "again"));
        let id = r["approval_id"].as_str().unwrap().to_string();
        // A rejection says why: the requester, often an AI, has nothing else to act on.
        for empty in ["", "  \n"] {
            assert_eq!(reject(&st, &sup, &id, empty, "other").unwrap_err().0, StatusCode::BAD_REQUEST);
        }
        assert_eq!(st.store.approval(&id).unwrap().unwrap().status, "pending");
        u(reject(&st, &sup, &id, "no", "other"));
        assert_eq!(st.store.approval(&id).unwrap().unwrap().status, "rejected");

        // The same principal cannot approve two stages of the same multi-stage line (`already_approved`),
        // e.g. approving stage 0 as a delegate and then attempting stage 1 as the direct assignee.
        let two_person = crate::lines::Lines {
            group_policies: vec![],
            rules: vec![],
            default_steps: vec!["role:supervisor".into(), "role:admin".into()],
        };
        u(crate::lines::set_lines(&st, &boss, &two_person));
        let now = now_ms();
        st.store
            .set_delegate(
                &crate::repo::Delegate {
                    approver: "kim".into(),
                    delegate: "boss".into(),
                    start_ms: now - 10_000,
                    end_ms: now + 600_000,
                },
                now,
            )
            .unwrap();
        let r2 = u(request(&st, &op, "flow", &book, sev, "", &BTreeMap::new(), "two-stage"));
        let id2 = r2["approval_id"].as_str().unwrap().to_string();
        assert_eq!(r2["stages"].as_array().unwrap().len(), 2, "{r2}");
        u(approve(&st, &boss, &id2, "step1-delegate").await);
        let dup = approve(&st, &boss, &id2, "step2-admin").await.unwrap_err();
        assert_eq!(dup.0, StatusCode::FORBIDDEN);
        assert!(dup.1.contains("already_approved"), "{}", dup.1);
    }
}

/// What an approver does in the Web UI; the button names must match web/src/contracts/ui-contract.json.
pub const RUN_PERSON_STEP: &str = "The approver of the current step (assignees) signs in to the Web UI as themselves, opens Approvals, opens this run, and clicks \"Approve and run\" (or \"Approve step N of M\" when more steps follow), or Reject with a reason.";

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
        set_free_max(&s, &admin, "minor").unwrap();
        set_free_max(&s, &admin, "minor").unwrap(); // unchanged: no row
        let mcp = Principal::for_test(&s, "ops_ai", "admin", true);
        set_free_max(&s, &mcp, "warning").unwrap();
        assert_eq!(audit_rows(&s, FREE_MAX_KEY), 2, "one audit row per change, not two");
        let rows = history(&s, &admin, FREE_MAX_KEY);
        assert_eq!(rows.len(), 2, "{rows:?}");
        assert_eq!(
            (rows[0]["actor"].as_str(), rows[0]["old"].as_str(), rows[0]["new"].as_str()),
            (Some("mcp:ops_ai"), Some("minor"), Some("warning"))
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
        assert_eq!(old, "run_max=none · permissions -");
        assert_eq!(new, "run_max=minor · permissions +audit.read");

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
                    let allowed = in_store || line.contains("'migration") || line.contains("migration.");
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
