// SPDX-License-Identifier: AGPL-3.0-only

//! Nothing is disabled silently. Disabling a user or revoking an MCP token is refused while
//! something still depends on it; the check lists each dependent with a link, and a transfer helper
//! moves them in one go (new upper approver, new schedule owner or Run-as token, stop a schedule,
//! pass pending requests on, end delegations, switch the AI approver off). Every move is audited
//! by the function that makes it. Only what is already inactive is deleted.

use std::sync::Arc;

use axum::extract::{Path, State as AxState};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use rusqlite::params;
use serde::Deserialize;
use serde_json::{json, Value};
use virca_proto::now_ms;

use crate::api::{err, ApiResult, Auth};
use crate::api_ops::Principal;
use crate::registry::State;

fn item(kind: &str, target: &str, what: String, href: &str) -> Value {
    json!({"kind": kind, "target": target, "what": what, "href": href})
}

/// Pending run approvals, flow reviews and deploy requests that wait for `who`.
fn pending_for(s: &State, who: &str, out: &mut Vec<Value>) -> anyhow::Result<()> {
    for a in s.store.approvals(true, 10_000)?.into_iter().filter(|a| a.status == "pending") {
        if a.assignees.iter().any(|x| x == who) {
            let what = format!("pending approval {} ({}) waits for them", a.id, a.name);
            out.push(item("pending", &a.id, what, &format!("#approvals/{}", a.id)));
        }
    }
    for f in crate::flow_reviews::pending(s) {
        if f.assignees.iter().any(|x| x == who) {
            let what = format!("flow review of {} v{} waits for them", f.name, f.version);
            out.push(item("review", &f.id, what, &format!("#approvals/review/{}", f.id)));
        }
    }
    for d in s.store.deploy_requests()?.into_iter().filter(|d| d.status == "pending") {
        if d.assignees.iter().any(|x| x == who) {
            let what = format!("pending deploy request {} waits for them", d.id);
            out.push(item("deploy", &d.id.to_string(), what, &format!("#requests/deploy/{}", d.id)));
        }
    }
    Ok(())
}

/// Accounts whose upper approver is `who`. A setup token's upper approver is fixed to the admin who
/// made it: it is listed apart, to be revoked rather than moved.
fn uplines_of(s: &State, who: &str, out: &mut Vec<Value>) -> anyhow::Result<()> {
    for (principal, approver) in s.store.approver_pairs()? {
        if approver != who || principal == who {
            continue;
        }
        if crate::approvers::fixed_upper(s, &principal) {
            let what = format!("setup token {principal} is fixed to them: revoke it first");
            out.push(item("setup_token", &principal, what, "#mcp"));
        } else {
            out.push(item("upline", &principal, format!("upper approver of {principal}"), "#chain"));
        }
    }
    Ok(())
}

/// Pending requests `who` made: not blockers, but canceled on deactivation ("requester disabled" /
/// "requesting token revoked"), audited and told to the approvers who had them. Listed in the dialog.
pub fn will_cancel(s: &State, who: &str) -> anyhow::Result<Vec<Value>> {
    let mut out = vec![];
    for a in s.store.approvals(true, 10_000)?.into_iter().filter(|a| a.status == "pending" && a.requester == who) {
        let what = format!("approval request {} ({} {}, {})", a.id, a.kind, a.name, a.severity);
        out.push(item("approval", &a.id, what, &format!("#approvals/{}", a.id)));
    }
    for d in s.store.deploy_requests()?.into_iter().filter(|d| d.status == "pending" && d.requester == who) {
        let what = format!("deploy request {} ({} to {})", d.id, d.name, d.action_group);
        out.push(item("deploy", &d.id.to_string(), what, &format!("#requests/deploy/{}", d.id)));
    }
    Ok(out)
}

/// What blocks disabling user `name` (empty: it can be disabled).
pub fn user_blockers(s: &State, name: &str) -> anyhow::Result<Vec<Value>> {
    let mut out = vec![];
    uplines_of(s, name, &mut out)?;
    let now = now_ms();
    let delegations: Vec<(String, String)> = s
        .store
        .db
        .lock()
        .unwrap()
        .prepare("SELECT approver, delegate FROM approver_delegate WHERE (approver=?1 OR delegate=?1) AND end_ms>?2")?
        .query_map(params![name, now], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<Result<_, _>>()?;
    for (approver, delegate) in delegations {
        let what =
            if approver == name { format!("delegates to {delegate}") } else { format!("delegate of {approver}") };
        out.push(item("delegation", &format!("{approver}>{delegate}"), what, "#chain"));
    }
    // Schedules that run in their name (Run as); who made a schedule does not matter.
    for sch in s.store.schedules()? {
        if sch.enabled && sch.run_as == name {
            let what = format!("enabled {} schedule {} runs as them", sch.kind, sch.name);
            out.push(item("schedule", &sch.name, what, "#schedules"));
        }
    }
    pending_for(s, name, &mut out)?;
    Ok(out)
}

/// What blocks revoking MCP token `name` (empty: it can be revoked).
pub fn token_blockers(s: &State, name: &str) -> anyhow::Result<Vec<Value>> {
    let me = format!("mcp:{name}");
    let mut out = vec![];
    for sch in s.store.schedules()? {
        if sch.enabled && sch.run_as == me {
            out.push(item(
                "schedule",
                &sch.name,
                format!("enabled {} schedule {} runs as it", sch.kind, sch.name),
                "#schedules",
            ));
        }
    }
    for g in crate::incidents::rules_running_as(name) {
        out.push(item("rule", &g, format!("the execution rules of group {g} act as it"), "#incident-policy"));
    }
    uplines_of(s, &me, &mut out)?;
    if crate::ai_approver::is_on(s, name) {
        out.push(item(
            "ai_approver",
            name,
            "its AI approver switch is on".into(),
            &format!("#ai-approver?token={name}"),
        ));
    }
    pending_for(s, &me, &mut out)?;
    Ok(out)
}

/// Refuses with the list when anything still depends on the account.
pub fn refuse_if_blocked(blockers: &[Value], what: &str) -> ApiResult<()> {
    if blockers.is_empty() {
        return Ok(());
    }
    let list: Vec<&str> = blockers.iter().filter_map(|b| b["what"].as_str()).collect();
    Err(err(StatusCode::CONFLICT, format!("{what} is still in use; move these first: {}", list.join("; "))))
}

#[derive(Deserialize, Default)]
pub struct Transfer {
    /// New upper approver for every account whose upper approver this one is.
    #[serde(default)]
    pub upper_approver: String,
    /// New Run as (a user or `mcp:<token>`; an AI schedule or the execution rules need a token) for
    /// the listed schedules and execution rules, checked like any Run-as change (no escalation).
    #[serde(default)]
    pub run_as: String,
    /// Schedules to stop instead of moving.
    #[serde(default)]
    pub stop_schedules: Vec<String>,
    /// Pass pending run approvals, deploy requests and flow reviews waiting for this account on up
    /// the chain.
    #[serde(default)]
    pub pass_on_pending: bool,
    /// End delegations to and from this user.
    #[serde(default)]
    pub end_delegations: bool,
    /// Switch this token's AI approver off.
    #[serde(default)]
    pub ai_approver_off: bool,
}

fn move_common(s: &State, p: &Principal, who: &str, b: &Transfer, out: &mut Vec<Value>) -> ApiResult<()> {
    if !b.upper_approver.is_empty() {
        for (principal, approver) in s.store.approver_pairs()? {
            if approver == who && principal != who && !crate::approvers::fixed_upper(s, &principal) {
                crate::approvers::set_approvers(s, p, &principal, std::slice::from_ref(&b.upper_approver))?;
                out.push(json!({"moved": principal, "to": b.upper_approver}));
            }
        }
    }
    if b.pass_on_pending {
        for a in s.store.approvals(true, 10_000)?.into_iter().filter(|a| a.status == "pending") {
            if a.assignees.iter().any(|x| x == who) {
                let to = crate::approvers::pass_on(
                    s,
                    &a.id,
                    &[who.to_string()],
                    &format!("{who} is being deactivated"),
                    &p.who(),
                )
                .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
                out.push(json!({"passed_on": a.id, "to": to}));
            }
        }
        let reason = format!("{who} is being deactivated");
        for d in s.store.deploy_requests()?.into_iter().filter(|d| d.status == "pending") {
            if d.assignees.iter().any(|x| x == who) {
                let to = crate::approvers::pass_on_deploy(s, &d, who, &p.who(), "deactivating")
                    .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
                out.push(json!({"passed_on": d.id, "to": to}));
            }
        }
        for r in crate::flow_reviews::pending(s) {
            if r.assignees.iter().any(|x| x == who) {
                let to = crate::flow_reviews::pass_on(s, &r.id, who, &reason, &p.who());
                out.push(json!({"passed_on": r.id, "to": to}));
            }
        }
    }
    Ok(())
}

/// Schedules running as `who`: stopped, or moved to the new Run as (the same check as any Run-as
/// change: no escalation).
fn move_schedules(s: &State, p: &Principal, who: &str, b: &Transfer, done: &mut Vec<Value>) -> ApiResult<()> {
    for sch in s.store.schedules()? {
        if !(sch.enabled && sch.run_as == who) {
            continue;
        }
        if b.stop_schedules.contains(&sch.name) {
            crate::schedules::set_enabled(s, p, &sch.id, false)?;
            done.push(json!({"schedule": sch.name, "state": "stopped"}));
        } else if !b.run_as.is_empty() {
            let body =
                crate::schedules::RunAsBody { run_as: b.run_as.clone(), reason: format!("{who} is being deactivated") };
            let v = crate::schedules::change_run_as(s, p, &sch.id, &body)?;
            let within = v["schedule"]["within_run_as"].as_bool().unwrap_or(true);
            done.push(json!({"schedule": sch.name, "run_as": v["schedule"]["run_as"], "within": within}));
        }
    }
    Ok(())
}

/// `POST /api/users/:name/transfer`: moves what depends on user `name`, then lists what is left.
pub fn transfer_user(s: &State, p: &Principal, name: &str, b: &Transfer) -> ApiResult<Value> {
    p.need("users.manage")?;
    s.store.user(name)?.ok_or_else(|| err(StatusCode::NOT_FOUND, format!("no user {name}")))?;
    crate::guard::may_change_user(s, p, name)?;
    let mut done = vec![];
    move_common(s, p, name, b, &mut done)?;
    move_schedules(s, p, name, b, &mut done)?;
    if b.end_delegations {
        let n = s.store.clear_delegations(Some(name), now_ms())?;
        if n > 0 {
            s.store.audit(
                &p.who(),
                "approvers.delegation.end",
                name,
                &format!("{n} ended before deactivation"),
                now_ms(),
            );
            done.push(json!({"delegations_ended": n}));
        }
    }
    Ok(json!({"done": done, "blockers": user_blockers(s, name)?}))
}

fn token_by_id(s: &State, id: i64) -> ApiResult<crate::repo::McpToken> {
    s.store.mcp_tokens()?.into_iter().find(|t| t.id == id).ok_or_else(|| err(StatusCode::NOT_FOUND, "no such token"))
}

/// `POST /api/mcp-tokens/:id/transfer`: moves what depends on a token, then lists what is left.
pub fn transfer_token(s: &State, p: &Principal, id: i64, b: &Transfer) -> ApiResult<Value> {
    p.need("tokens.manage")?;
    let t = token_by_id(s, id)?;
    crate::guard::may_change_token(s, p, &t)?;
    let me = format!("mcp:{}", t.name);
    let mut done = vec![];
    move_common(s, p, &me, b, &mut done)?;
    move_schedules(s, p, &me, b, &mut done)?;
    if !b.run_as.is_empty() && !crate::incidents::rules_running_as(&t.name).is_empty() {
        crate::incidents::move_run_as(s, p, &t.name, &b.run_as)?;
        done.push(json!({"execution_rules_run_as": b.run_as}));
    }
    if b.ai_approver_off && crate::ai_approver::is_on(s, &t.name) {
        crate::ai_approver::set_token(s, p, &t.name, &crate::ai_approver::TokenBody { enabled: false })?;
        done.push(json!({"ai_approver": "off"}));
    }
    Ok(json!({"done": done, "blockers": token_blockers(s, &t.name)?}))
}

/// `GET /api/roles/:name/off-impact`: who and what turning a role off affects (shown before it is
/// turned off; it is the one deactivation that cannot be cleaned up first).
pub fn role_off_impact(s: &State, p: &Principal, role: &str) -> ApiResult<Value> {
    p.need("roles.manage")?;
    let holders = s.store.role_holders(role)?;
    let mut schedules = vec![];
    for sch in s.store.schedules()?.into_iter().filter(|x| x.enabled) {
        let runs_as = sch.run_as.clone();
        if holders.contains(&runs_as) {
            schedules.push(json!({"name": sch.name, "runs_as": runs_as}));
        }
    }
    let mut approvers = vec![];
    for (principal, approver) in s.store.approver_pairs()? {
        if holders.contains(&approver) && principal != approver {
            approvers.push(json!({"approver": approver, "of": principal}));
        }
    }
    Ok(json!({"role": role, "holders": holders, "schedules": schedules, "approvers": approvers}))
}

type S = AxState<Arc<State>>;

pub fn routes() -> Router<Arc<State>> {
    Router::new()
        .route(
            "/api/users/:name/disable-check",
            get(|AxState(s): S, a: Auth, Path(n): Path<String>| async move {
                a.need("users.manage")?;
                Ok::<_, crate::api::ApiError>(Json(
                    json!({"name": n, "blockers": user_blockers(&s, &n)?, "will_cancel": will_cancel(&s, &n)?}),
                ))
            }),
        )
        .route(
            "/api/users/:name/transfer",
            post(|AxState(s): S, a: Auth, Path(n): Path<String>, Json(b): Json<Transfer>| async move {
                transfer_user(&s, &(&a).into(), &n, &b).map(Json)
            }),
        )
        .route(
            "/api/mcp-tokens/:id/revoke-check",
            get(|AxState(s): S, a: Auth, Path(id): Path<i64>| async move {
                a.need("tokens.manage")?;
                let t = token_by_id(&s, id)?;
                let me = format!("mcp:{}", t.name);
                Ok::<_, crate::api::ApiError>(Json(
                    json!({"name": t.name, "blockers": token_blockers(&s, &t.name)?, "will_cancel": will_cancel(&s, &me)?}),
                ))
            }),
        )
        .route(
            "/api/mcp-tokens/:id/transfer",
            post(|AxState(s): S, a: Auth, Path(id): Path<i64>, Json(b): Json<Transfer>| async move {
                transfer_token(&s, &(&a).into(), id, &b).map(Json)
            }),
        )
        .route(
            "/api/roles/:name/off-impact",
            get(|AxState(s): S, a: Auth, Path(n): Path<String>| async move {
                role_off_impact(&s, &(&a).into(), &n).map(Json)
            }),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pending_for_lead(s: &State) -> String {
        let id = s
            .store
            .add_approval(
                &crate::repo::NewApproval {
                    kind: "book",
                    name: "b",
                    version: 1,
                    host: "",
                    params: &json!({}),
                    severity: "warning",
                    requester: "op",
                    via: "web",
                    deps: &json!({}),
                    purpose: "",
                },
                1,
            )
            .unwrap();
        let st = crate::routing::Stage { step: "next".into(), assignees: vec!["lead".into()], ..Default::default() };
        s.store.set_stages(&id, &[st], 0, &["lead".to_string()]).unwrap();
        id
    }

    fn ask(s: &State, boss: &Principal, name: &str, run_as: &str) {
        let b = crate::schedules::Body {
            name: name.into(),
            kind: "ask".into(),
            prompt: "check hosts".into(),
            run_as: run_as.into(),
            cron: "*/15 * * * *".into(),
            ..Default::default()
        };
        crate::schedules::create(s, boss, &b).unwrap();
    }

    #[test]
    fn a_user_is_disabled_only_after_what_depends_on_them_is_moved() {
        let s = State::for_test();
        s.store.create_user("boss", "x", "admin", 0).unwrap();
        s.store.create_user("lead", "x", "supervisor", 0).unwrap();
        s.store.create_user("op", "x", "operator", 0).unwrap();
        s.store.set_approvers("op", &["lead".into()], "boss", 0).unwrap();
        let boss = Principal::for_test(&s, "boss", "admin", false);
        s.store.add_mcp_token("watch", "h-watch", "ai-operator", "", 1).unwrap();
        // A book schedule owned by lead runs as lead; an AI schedule lead merely made does not.
        ask(&s, &boss, "nightly", "watch");
        ask(&s, &boss, "ai_only", "watch");
        let db = s.store.db.lock().unwrap();
        db.execute("UPDATE schedule SET kind='book', run_as='lead', created_by='lead' WHERE name='nightly'", [])
            .unwrap();
        db.execute("UPDATE schedule SET created_by='lead' WHERE name='ai_only'", []).unwrap();
        drop(db);
        let id = pending_for_lead(&s);
        let kinds = |n: &str| -> Vec<String> {
            user_blockers(&s, n).unwrap().iter().map(|b| b["kind"].as_str().unwrap().to_string()).collect()
        };
        assert_eq!(kinds("lead"), ["upline", "schedule", "pending"]);
        let e = crate::api::change_user(&s, &boss, "lead", None, None, Some(true), None).unwrap_err();
        assert_eq!(e.0, StatusCode::CONFLICT);
        assert!(e.1.contains("upper approver of op") && e.1.contains("nightly"), "{}", e.1);
        let t = Transfer {
            upper_approver: "boss".into(),
            stop_schedules: vec!["nightly".into()],
            pass_on_pending: true,
            ..Default::default()
        };
        let v = transfer_user(&s, &boss, "lead", &t).unwrap();
        assert_eq!(v["blockers"], json!([]), "{v}");
        assert_eq!(s.store.approvers_of("op").unwrap(), vec!["boss".to_string()]);
        assert!(!s.store.schedule("nightly").unwrap().unwrap().enabled);
        assert!(s.store.schedule("ai_only").unwrap().unwrap().enabled, "an AI schedule runs as its token");
        assert!(!s.store.approval(&id).unwrap().unwrap().assignees.contains(&"lead".to_string()));
        crate::api::change_user(&s, &boss, "lead", None, None, Some(true), None).unwrap();
    }

    #[test]
    fn disabling_a_requester_lists_then_cancels_their_pending_requests_and_tells_the_approvers() {
        let s = State::for_test();
        s.store.create_user("boss", "x", "admin", 0).unwrap();
        s.store.create_user("lead", "x", "supervisor", 0).unwrap();
        s.store.create_user("op", "x", "operator", 0).unwrap();
        let boss = Principal::for_test(&s, "boss", "admin", false);
        let id = pending_for_lead(&s);
        // Not a blocker: listed so the person disabling sees what goes.
        assert!(user_blockers(&s, "op").unwrap().is_empty());
        let listed = will_cancel(&s, "op").unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0]["target"], id.as_str());
        crate::api::change_user(&s, &boss, "op", None, None, Some(true), None).unwrap();
        let a = s.store.approval(&id).unwrap().unwrap();
        assert_eq!((a.status.as_str(), a.note.as_str()), ("canceled", "requester disabled"));
        assert!(s.store.audit_recent(20).unwrap().iter().any(|e| e.action == "approval.cancel" && e.target == id));
        let told: i64 = s
            .store
            .db
            .lock()
            .unwrap()
            .query_row("SELECT COUNT(*) FROM notify_event WHERE kind='approval.canceled'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(told, 1, "the approvers who had it are told");
    }

    #[test]
    fn a_token_is_its_own_account_and_is_revoked_only_after_its_dependents_move() {
        let s = State::for_test();
        s.store.create_user("boss", "x", "admin", 0).unwrap();
        s.store.create_user("maker", "x", "operator", 0).unwrap();
        s.store.create_user("op", "x", "operator", 0).unwrap();
        let boss = Principal::for_test(&s, "boss", "admin", false);
        s.store.add_mcp_token("sup", "h-sup", "ai-supervisor", "", 1).unwrap();
        s.store.add_mcp_token("spare", "h-spare", "ai-supervisor", "", 1).unwrap();
        s.store.add_mcp_token("mine", "h-mine", "ai-operator", "maker", 1).unwrap();
        let id = |n: &str| s.store.mcp_tokens().unwrap().into_iter().find(|t| t.name == n).unwrap().id;
        s.store.set_token_owner(id("mine"), "maker").unwrap();
        // Its creator disabled: the token still works (only shown as info in the list).
        crate::api::change_user(&s, &boss, "maker", None, None, Some(true), None).unwrap();
        let mine = s.store.mcp_tokens().unwrap().into_iter().find(|t| t.name == "mine").unwrap();
        assert!(s.store.token_live(&mine, now_ms()));
        ask(&s, &boss, "watch", "sup");
        s.store.set_approvers("op", &["mcp:sup".into()], "boss", 0).unwrap();
        crate::ai_approver::set_token(&s, &boss, "sup", &crate::ai_approver::TokenBody { enabled: true }).unwrap();
        let kinds: Vec<String> =
            token_blockers(&s, "sup").unwrap().iter().map(|b| b["kind"].as_str().unwrap().to_string()).collect();
        assert_eq!(kinds, ["schedule", "upline", "ai_approver"]);
        let t = Transfer {
            run_as: "spare".into(),
            upper_approver: "boss".into(),
            ai_approver_off: true,
            ..Default::default()
        };
        let v = transfer_token(&s, &boss, id("sup"), &t).unwrap();
        assert_eq!(v["blockers"], json!([]), "{v}");
        assert_eq!(s.store.schedule("watch").unwrap().unwrap().run_as, "mcp:spare");
        assert!(!crate::ai_approver::is_on(&s, "sup"));
        assert!(s.store.audit_recent(30).unwrap().iter().any(|a| a.action == "schedule.run_as"));
        // A role turned off lists what it affects first.
        let v = role_off_impact(&s, &boss, "ai-supervisor").unwrap();
        assert!(v["schedules"].as_array().unwrap().iter().any(|x| x["name"] == "watch"), "{v}");
    }
}
