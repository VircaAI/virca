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
    if !s.store.decide_approval(id, "rejected", &who, a.requester == who, note, now_ms())? {
        return Err(err(StatusCode::CONFLICT, format!("request is already {}", a.status)));
    }
    s.store.audit(&who, "approval.reject", id, note, now_ms());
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
        json!({ "approval": a, "targets": t, "can_decide": can, "review": review, "familiarity": facts, "can_trust": p.has("approval.trust") }),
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
        "retention_last_sweep": crate::retention::last_sweep(s),
        "languages": LANGUAGES.iter().map(|(c, n)| json!({"code": c, "name": n})).collect::<Vec<_>>(),
        "can_edit": p.has("settings.manage"),
    }))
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
    let before = free_max(s);
    s.store.set_setting(FREE_MAX_KEY, v.as_str(), &p.who(), now_ms())?;
    s.store.audit(
        &p.who(),
        "settings.update",
        FREE_MAX_KEY,
        &format!("{} -> {}", before.as_str(), v.as_str()),
        now_ms(),
    );
    Ok(json!({ "approval_free_max": v.as_str() }))
}

pub fn set_host_auto_remove(s: &State, p: &Principal, h: i64) -> ApiResult<Value> {
    p.need("settings.manage")?;
    if !(0..=24 * 365).contains(&h) {
        return Err(err(StatusCode::BAD_REQUEST, "hours must be 0 (never) to 8760"));
    }
    s.store.set_setting(crate::registry::AUTO_REMOVE_KEY, &h.to_string(), &p.who(), now_ms())?;
    s.store.audit(&p.who(), "settings.update", crate::registry::AUTO_REMOVE_KEY, &h.to_string(), now_ms());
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
    let before = content_language(s);
    s.store.set_setting(LANGUAGE_KEY, value, &p.who(), now_ms())?;
    s.store.audit(&p.who(), "settings.update", LANGUAGE_KEY, &format!("{before} -> {value}"), now_ms());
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
    approval_free_max: Option<String>,
    #[serde(default)]
    language: Option<String>,
    #[serde(default)]
    host_auto_remove_hours: Option<i64>,
    #[serde(default)]
    run_keep_days: Option<i64>,
    #[serde(default)]
    audit_keep_days: Option<i64>,
}

pub fn routes() -> Router<Arc<State>> {
    Router::new()
        .route(
            "/api/approvals",
            get(|AxState(s): S, a: Auth, Query(q): Query<ListQ>| async move { list(&s, &(&a).into(), q.pending, q.mine).map(Json) }),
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
        st.store.add_flow_review("f1", &book.sha256, "kim", "", 0).unwrap();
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
            assert_eq!(reject(&st, &sup, &id, empty).unwrap_err().0, StatusCode::BAD_REQUEST);
        }
        assert_eq!(st.store.approval(&id).unwrap().unwrap().status, "pending");
        u(reject(&st, &sup, &id, "no"));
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
