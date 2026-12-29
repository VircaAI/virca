// SPDX-License-Identifier: AGPL-3.0-only

//! Designated approvers: who decides a run approval request.
//!
//! Every principal (a username, or `mcp:<token name>`) may list approvers; any one of them decides.
//! An approver may name a delegate for a period. The assignees are fixed when the request is made:
//! 1. the requester's approvers (plus active delegates) who can approve the severity;
//! 2. otherwise their approvers, one level up at a time;
//! 3. otherwise the default approvers (Settings), then every active admin.
//!
//! Approvers may be users or tokens (`mcp:<name>`); `role:<name>` entries expand to every holder.
//! The decision ceiling comes from the permissions of the approver's roles (`perms`).

use std::collections::BTreeSet;
use std::sync::Arc;

use actionbook::Severity;
use axum::extract::{Path, State as AxState};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use virca_proto::now_ms;

use crate::api::{err, ApiResult, Auth};
use crate::api_ops::Principal;
use crate::registry::State;
use crate::repo::{Approval, Delegate};
use crate::store::User;

pub const DEFAULT_KEY: &str = "approval.default.approvers";

/// What is being decided: a run, or deploying a function file to an action group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Run,
    Deploy,
    /// An ActionFlow version's review (it cannot run before one).
    Review,
}

/// The permission a decision needs (its ceiling comes from the holder's roles).
pub fn decision_perm(d: Decision) -> &'static str {
    match d {
        Decision::Run => "run.approve",
        Decision::Deploy => "deploy.decide",
        Decision::Review => "flow.review",
    }
}

fn active(u: &User, now: i64) -> bool {
    u.can_act(now)
}

/// Permissions of an active principal: an enabled, unlocked user, or a live token (`mcp:<name>`).
pub fn principal_perms(s: &State, name: &str, now: i64) -> Option<crate::perms::Perms> {
    principal_perms_in(&s.store.db.lock().unwrap(), name, now)
}

/// `principal_perms` on a connection the caller holds (inside its transaction).
pub(crate) fn principal_perms_in(db: &rusqlite::Connection, name: &str, now: i64) -> Option<crate::perms::Perms> {
    let role = match name.strip_prefix("mcp:") {
        Some(t) => crate::repo::live_token_in(db, t, now).ok()??.role,
        None => crate::store::user_in(db, name).ok()?.filter(|u| active(u, now))?.role,
    };
    // A holder whose every role is turned off is inactive: passed over like a disabled account.
    Some(crate::perms::perms_of_in(db, &role)).filter(|p| p.turned_off().is_none())
}

/// `principal_perms` with the decide and run limits that apply on `groups` (role defaults plus
/// per-group overrides; the strictest group).
pub fn principal_perms_for(s: &State, name: &str, now: i64, groups: &[String]) -> Option<crate::perms::Perms> {
    principal_perms_for_in(&s.store.db.lock().unwrap(), name, now, groups)
}

pub(crate) fn principal_perms_for_in(
    db: &rusqlite::Connection,
    name: &str,
    now: i64,
    groups: &[String],
) -> Option<crate::perms::Perms> {
    let mut p = principal_perms_in(db, name, now)?;
    let l = crate::limits::effective_in(db, &p.roles, groups);
    p.run_max = l.run;
    Some(p)
}

fn can_cover(p: &crate::perms::Perms, sev: Severity, d: Decision) -> bool {
    p.may_decide(decision_perm(d), sev)
}

/// Every live principal (enabled, non-expired users and live tokens) holding `role`.
pub fn holders(s: &State, role: &str) -> Vec<String> {
    let now = now_ms();
    let mut out: Vec<String> = s
        .store
        .users()
        .unwrap_or_default()
        .into_iter()
        .filter(|u| u.live(now) && crate::perms::split_roles(&u.role).iter().any(|r| r == role))
        .map(|u| u.username)
        .collect();
    out.extend(
        s.store
            .mcp_tokens()
            .unwrap_or_default()
            .into_iter()
            .filter(|t| s.store.token_live(t, now) && crate::perms::split_roles(&t.role).iter().any(|r| r == role))
            .map(|t| format!("mcp:{}", t.name)),
    );
    out
}

fn delegate_now(s: &State, approver: &str, now: i64) -> Option<String> {
    delegate_now_in(&s.store.db.lock().unwrap(), approver, now)
}

fn delegate_now_in(db: &rusqlite::Connection, approver: &str, now: i64) -> Option<String> {
    let d = crate::repo::delegate_of_in(db, approver).ok().flatten()?;
    (d.start_ms <= now && now <= d.end_ms).then_some(d.delegate)
}

/// Default approvers from Settings: usernames and `role:<name>` entries. Starts as `role:admin`.
pub fn default_approvers(s: &State) -> Vec<String> {
    s.store
        .setting(DEFAULT_KEY)
        .ok()
        .flatten()
        .and_then(|v| serde_json::from_str::<Vec<String>>(&v).ok())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| vec!["role:admin".into()])
}

/// Keeps the names that are active and can approve `sev`, adding each one's active delegate.
fn usable(s: &State, names: &[String], sev: Severity, d: Decision, groups: &[String], now: i64) -> Vec<String> {
    let mut out = BTreeSet::new();
    for n in names {
        for cand in std::iter::once(n.clone()).chain(delegate_now(s, n, now)) {
            if principal_perms_for(s, &cand, now, groups).is_some_and(|p| can_cover(&p, sev, d)) {
                out.insert(cand);
            }
        }
    }
    out.into_iter().collect()
}

/// Who decides a request (a run, deploy or review, or a reassignment): the next approver up the
/// chain who can decide `sev` on `groups`, else the default approvers.
pub fn assign_for(s: &State, requester: &str, sev: Severity, d: Decision, groups: &[String]) -> (Vec<String>, String) {
    let st = crate::routing::assign(s, requester, sev, d, groups);
    (st.assignees, st.why)
}

/// Whether principal `who` may decide `a` now: an assignee or an assignee's current delegate, and
/// holding the permission with a ceiling that covers the severity. Requests made before assignees
/// existed fall back to admin role holders. (Deciding one's own request is checked by the caller.)
pub fn may_decide(s: &State, who: &str, a: &Approval) -> bool {
    let groups = crate::approval::groups_of(s, a);
    may_decide_on(s, who, Severity::parse(&a.severity).unwrap_or_default(), &a.assignees, Decision::Run, &groups)
}

pub fn may_decide_on(
    s: &State,
    who: &str,
    sev: Severity,
    assignees: &[String],
    d: Decision,
    groups: &[String],
) -> bool {
    may_decide_on_in(&s.store.db.lock().unwrap(), who, sev, assignees, d, groups, now_ms())
}

/// `may_decide_on` at `now`, on a connection the caller holds, so a decision checks who may make it
/// in the transaction that records it.
#[allow(clippy::too_many_arguments)]
pub(crate) fn may_decide_on_in(
    db: &rusqlite::Connection,
    who: &str,
    sev: Severity,
    assignees: &[String],
    d: Decision,
    groups: &[String],
    now: i64,
) -> bool {
    let Some(p) = principal_perms_for_in(db, who, now, groups) else { return false };
    if !can_cover(&p, sev, d) {
        return false;
    }
    if assignees.is_empty() {
        return p.is_admin();
    }
    assignees.iter().any(|x| x == who || delegate_now_in(db, x, now).as_deref() == Some(who))
}

fn retire_principal(s: &State, who: &str, by: &str, cancel_note: &str, reason_tag: &str) -> anyhow::Result<()> {
    let now = now_ms();
    for a in s.store.approvals(true, 10_000)? {
        if a.requester == who {
            if s.store.decide_approval(&a.id, "canceled", by, false, cancel_note, now)? {
                s.store.audit(by, "approval.cancel", &a.id, cancel_note, now);
                crate::chat::approval_changed(s, &a.id, None);
                crate::notify::approval_event(s, &a.id);
            }
            continue;
        }
        if !a.assignees.iter().any(|x| x == who) {
            continue;
        }
        let sev = Severity::parse(&a.severity).unwrap_or_default();
        let groups = crate::approval::groups_of(s, &a);
        let rest: Vec<String> = a.assignees.iter().filter(|x| *x != who).cloned().collect();
        let left =
            usable(s, &rest, sev, Decision::Run, &groups, now).into_iter().filter(|x| x != who).collect::<Vec<_>>();
        let (to, why) = if left.is_empty() {
            // Never back to `who` (a default approver, say) nor to the requester.
            let (v, r) = assign_for(s, who, sev, Decision::Run, &groups);
            let v: Vec<String> = v.into_iter().filter(|x| x != who && *x != a.requester).collect();
            (v, format!("reassigned:{reason_tag} ({r})"))
        } else {
            (left, format!("reassigned:{reason_tag}"))
        };
        if to.is_empty() {
            s.store.audit(by, "approval.reassign", &a.id, &format!("{who}: nobody to pass it to ({reason_tag})"), now);
            crate::notify::emit(
                s,
                crate::notify::Event {
                    kind: "approval.stuck".into(),
                    title: format!("Approval {} waits for {} with nobody to pass it to", a.id, a.assignees.join(", ")),
                    text: reason_tag.to_string(),
                    link: format!("approvals/{}", a.id),
                    key: format!("approval.stuck:{}:{}", a.id, a.stage),
                    ..Default::default()
                },
            );
            continue;
        }
        let mut stages = a.stages.clone();
        if let Some(st) = stages.get_mut(a.stage) {
            st.assignees = to.clone();
            st.why = why.clone();
        }
        s.store.set_stages(&a.id, &stages, a.stage, &to)?;
        s.store.audit(by, "approval.reassign", &a.id, &format!("{who} -> {}", to.join(", ")), now);
        crate::chat::approval_changed(s, &a.id, None);
        crate::notify::approval_event(s, &a.id);
    }

    let drs = s.store.deploy_requests()?;
    for d in drs.iter().filter(|d| d.status == "pending") {
        if d.requester == who {
            if s.store.decide_deploy_request(&d.id, "canceled", by, cancel_note, now)? {
                let other_pending = s.store.deploy_requests()?.iter().any(|x| {
                    x.id != d.id && x.status == "pending" && x.name == d.name && x.os == d.os && x.version == d.version
                });
                if !other_pending {
                    let _ = s.store.set_function_state(&d.name, &d.os, d.version, &["review"], "draft", by, "", now);
                }
                s.store.audit(by, "deploy.cancel", &d.id, cancel_note, now);
                crate::chat::deploy_changed(s, &d.id);
                crate::notify::deploy_event(s, &d.id);
            }
            continue;
        }
        if d.assignees.iter().any(|x| x == who) {
            pass_on_deploy(s, d, who, by, reason_tag)?;
        }
    }

    Ok(())
}

/// Moves a pending deploy request off `who`: to its other assignees who may still decide it, else up
/// `who`'s chain (or the default approvers).
pub(crate) fn pass_on_deploy(
    s: &State,
    d: &crate::requests::DeployRequest,
    who: &str,
    by: &str,
    reason_tag: &str,
) -> anyhow::Result<Vec<String>> {
    let now = now_ms();
    let sev = Severity::parse(&d.severity).unwrap_or_default();
    let groups = vec![d.action_group.clone()];
    let rest: Vec<String> = d.assignees.iter().filter(|x| *x != who).cloned().collect();
    let left =
        usable(s, &rest, sev, Decision::Deploy, &groups, now).into_iter().filter(|x| x != who).collect::<Vec<_>>();
    let (to, why) = if left.is_empty() {
        // Up `who`'s chain, else the default approvers; never `who` again (they may be a default
        // approver) nor the requester, as run approvals and flow reviews pass on.
        let (v, r) = assign_for(s, who, sev, Decision::Deploy, &groups);
        let v: Vec<String> = v.into_iter().filter(|x| x != who && *x != d.requester).collect();
        (v, format!("reassigned:{reason_tag} ({r})"))
    } else {
        (left, format!("reassigned:{reason_tag}"))
    };
    if to.is_empty() {
        // Nobody to pass it to: it stays, and admins hear about it once.
        s.store.audit(by, "deploy.reassign", &d.id, &format!("{who}: nobody to pass it to ({reason_tag})"), now);
        crate::notify::emit(
            s,
            crate::notify::Event {
                kind: "approval.stuck".into(),
                title: format!(
                    "Deploy request {} waits for {} with nobody to pass it to",
                    d.id,
                    d.assignees.join(", ")
                ),
                text: reason_tag.to_string(),
                link: format!("requests/deploy/{}", d.id),
                key: format!("deploy.stuck:{}:{who}", d.id),
                ..Default::default()
            },
        );
        return Ok(vec![]);
    }
    s.store.set_deploy_assignees(&d.id, &to, &why)?;
    s.store.audit(by, "deploy.reassign", &d.id, &format!("{who} -> {}", to.join(", ")), now);
    crate::chat::deploy_changed(s, &d.id);
    crate::notify::deploy_event(s, &d.id);
    Ok(to)
}

/// A user was disabled: re-route pending requests that only they could decide, cancel the ones they
/// made, and drop delegations given by or to them.
pub fn on_user_disabled(s: &State, user: &str, by: &str) -> anyhow::Result<()> {
    retire_principal(s, user, by, "requester disabled", "approver_disabled")?;
    s.store.clear_delegations(Some(user), now_ms())?;
    Ok(())
}

/// A token was revoked: cancel its pending requests and re-route requests assigned to it.
pub fn on_token_revoked(s: &State, token: &str, by: &str) -> anyhow::Result<()> {
    let who = format!("mcp:{token}");
    retire_principal(s, &who, by, "requesting token revoked", "approver_revoked")
}

/// approvers status of one principal: ok | unset | inactive.
fn status(s: &State, approvers: &[String], now: i64) -> &'static str {
    if approvers.is_empty() {
        "unset"
    } else if approvers
        .iter()
        .any(|a| principal_perms(s, a, now).is_some_and(|p| p.may_decide_somewhere("run.approve")))
    {
        "ok"
    } else {
        "inactive"
    }
}

/// Every live principal with its approvers and status. Disabled or expired users, and revoked,
/// expired or owner-inactive tokens, are left out of both the rows and the gap count.
pub fn overview(s: &State) -> anyhow::Result<Value> {
    let now = now_ms();
    let mut rows = Vec::new();
    for u in s.store.users()? {
        if !u.live(now) {
            continue;
        }
        let ap = s.store.approvers_of(&u.username)?;
        let up = crate::routing::upper(s, &u.username);
        rows.push(json!({"principal": u.username, "kind": "user", "roles": crate::perms::split_roles(&u.role), "status": status(s, &ap, now), "approvers": ap, "upper": up, "chain": crate::routing::chain(s, &u.username)}));
    }
    for t in s.store.mcp_tokens()? {
        if !s.store.token_live(&t, now) {
            continue;
        }
        let p = format!("mcp:{}", t.name);
        let ap = s.store.approvers_of(&p)?;
        let up = crate::routing::upper(s, &p);
        rows.push(json!({"principal": p.clone(), "kind": "token", "roles": crate::perms::split_roles(&t.role), "status": status(s, &ap, now), "approvers": ap, "upper": up, "chain": crate::routing::chain(s, &p)}));
    }
    let gaps = rows.iter().filter(|r| r["status"] != "ok").count();
    Ok(json!({"principals": rows, "gaps": gaps, "default_approvers": default_approvers(s)}))
}

fn require_admin_web(p: &Principal) -> ApiResult<()> {
    p.need("approvers.manage")
}

fn check_users(s: &State, names: &[String]) -> ApiResult<Vec<String>> {
    let now = now_ms();
    let mut out = BTreeSet::new();
    for n in names.iter().map(|n| n.trim()).filter(|n| !n.is_empty()) {
        if principal_perms(s, n, now).is_none() {
            return Err(err(StatusCode::BAD_REQUEST, format!("{n} is not an active user or token")));
        }
        out.insert(n.to_string());
    }
    Ok(out.into_iter().collect())
}

fn principal_exists(s: &State, p: &str) -> anyhow::Result<bool> {
    Ok(match p.strip_prefix("mcp:") {
        Some(t) => s.store.mcp_tokens()?.iter().any(|x| x.name == t && !x.is_revoked_flag()),
        None => s.store.user(p)?.is_some(),
    })
}

/// Live principals other than `me` that may approve runs: the choices for `me`'s upper approver.
fn approver_candidates(s: &State, me: &str) -> anyhow::Result<Vec<String>> {
    let now = now_ms();
    let mut names: Vec<String> = s.store.users()?.into_iter().filter(|u| u.live(now)).map(|u| u.username).collect();
    names.extend(
        s.store.mcp_tokens()?.into_iter().filter(|t| s.store.token_live(t, now)).map(|t| format!("mcp:{}", t.name)),
    );
    Ok(names
        .into_iter()
        .filter(|n| n != me)
        .filter(|n| principal_perms(s, n, now).is_some_and(|p| p.may_decide_somewhere("run.approve")))
        .collect())
}

/// A token with the ai-setup role keeps the admin who made it as its upper approver.
pub fn fixed_upper(s: &State, principal: &str) -> bool {
    principal.strip_prefix("mcp:").is_some_and(|t| {
        s.store
            .mcp_tokens()
            .unwrap_or_default()
            .iter()
            .any(|x| x.name == t && x.role.split(',').any(|r| r.trim() == "ai-setup"))
    })
}

pub(crate) fn validate_upper(s: &State, principal: &str, approvers: &[String]) -> ApiResult<Vec<String>> {
    if !principal_exists(s, principal)? {
        return Err(err(StatusCode::NOT_FOUND, format!("no user or token {principal}")));
    }
    let list = check_users(s, approvers)?;
    if list.len() > 1 {
        return Err(err(StatusCode::BAD_REQUEST, "one upper approver per user or token"));
    }
    if list.iter().any(|x| x == principal) {
        return Err(err(StatusCode::BAD_REQUEST, "a principal cannot be its own upper approver"));
    }
    if list.first().is_some_and(|x| crate::routing::chain(s, x).iter().any(|c| c == principal)) {
        return Err(err(StatusCode::BAD_REQUEST, "this would make the approver chain loop"));
    }
    if fixed_upper(s, principal) {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "a setup token's upper approver is the admin who made it and cannot change",
        ));
    }
    Ok(list)
}

pub fn set_approvers(s: &State, p: &Principal, principal: &str, approvers: &[String]) -> ApiResult<Value> {
    require_admin_web(p)?;
    crate::guard::may_set_approvers_of(s, p, principal)?;
    let list = validate_upper(s, principal, approvers)?;
    let before = s.store.approvers_of(principal)?;
    s.store.set_approvers(principal, &list, &p.who(), now_ms())?;
    s.store.audit(
        &p.who(),
        "approvers.set",
        principal,
        &format!("[{}] -> [{}]", before.join(", "), list.join(", ")),
        now_ms(),
    );
    Ok(json!({"principal": principal, "approvers": list}))
}

/// The stored approvers of one principal, live or not, so an editor never saves over an assignment
/// it could not see. The live-only `overview` leaves expired and owner-inactive principals out.
pub fn approvers_for(s: &State, p: &Principal, principal: &str) -> ApiResult<Value> {
    require_admin_web(p)?;
    if !principal_exists(s, principal)? {
        return Err(err(StatusCode::NOT_FOUND, format!("no user or token {principal}")));
    }
    let ap = s.store.approvers_of(principal)?;
    Ok(json!({"principal": principal, "approvers": ap, "upper": crate::routing::upper(s, principal)}))
}

/// Principals that list `user` as an approver; `sole` when nobody else in their list is usable.
pub fn approver_of(s: &State, user: &str) -> anyhow::Result<Vec<Value>> {
    let now = now_ms();
    let mut out = Vec::new();
    for (principal, a) in s.store.approver_pairs()? {
        if a != user {
            continue;
        }
        let others = s.store.approvers_of(&principal)?;
        let sole = !others.iter().any(|o| o != user && principal_perms(s, o, now).is_some());
        out.push(json!({"principal": principal, "sole": sole}));
    }
    Ok(out)
}

pub fn replace(s: &State, p: &Principal, from: &str, to: &str) -> ApiResult<Value> {
    require_admin_web(p)?;
    // Each chain it rewrites is checked as if set alone: not the caller's own, not an admin's.
    for (principal, approver) in s.store.approver_pairs()? {
        if approver == from {
            crate::guard::may_set_approvers_of(s, p, &principal)?;
        }
    }
    if !to.is_empty() {
        check_users(s, &[to.to_string()])?;
    }
    // Setup tokens keep the admin who made them.
    let keep: Vec<String> =
        s.store.mcp_tokens()?.iter().map(|t| format!("mcp:{}", t.name)).filter(|n| fixed_upper(s, n)).collect();
    let changed = s.store.replace_approver(from, to, &keep, &p.who(), now_ms())?;
    let what = if to.is_empty() { format!("removed {from}") } else { format!("{from} -> {to}") };
    s.store.audit(&p.who(), "approvers.replace", from, &format!("{what} in {} lists", changed.len()), now_ms());
    Ok(json!({"changed": changed}))
}

pub(crate) fn validate_default_entries(s: &State, entries: &[String]) -> ApiResult<Vec<String>> {
    let roles: Vec<String> = s.store.roles()?.into_iter().map(|r| r.name).collect();
    let mut list = Vec::new();
    for e in entries.iter().map(|e| e.trim()).filter(|e| !e.is_empty()) {
        match e.strip_prefix("role:") {
            Some(r) if roles.iter().any(|x| x == r) => list.push(e.to_string()),
            Some(r) => return Err(err(StatusCode::BAD_REQUEST, format!("unknown role {r}"))),
            None => list.extend(check_users(s, &[e.to_string()])?),
        }
    }
    if list.is_empty() {
        list.push("role:admin".into());
    }
    Ok(list)
}

pub fn set_default(s: &State, p: &Principal, entries: &[String]) -> ApiResult<Value> {
    require_admin_web(p)?;
    crate::guard::may_set_default_approvers(s, p)?;
    let list = validate_default_entries(s, entries)?;
    s.store.set_setting(DEFAULT_KEY, &serde_json::to_string(&list).unwrap_or_default(), &p.who(), now_ms())?;
    Ok(json!({"default_approvers": list}))
}

fn me_view(s: &State, user: &str) -> anyhow::Result<Value> {
    let now = now_ms();
    s.store.clear_delegations(None, now)?;
    let approves: Vec<String> =
        s.store.approver_pairs()?.into_iter().filter(|(_, a)| a == user).map(|(p, _)| p).collect();
    Ok(json!({
        "delegate": s.store.delegate_of(user)?,
        "delegated_to_me": s.store.delegations_to(user)?,
        "i_approve": approves,
        "my_approvers": s.store.approvers_of(user)?,
    }))
}

type S = AxState<Arc<State>>;

#[derive(Deserialize)]
struct ListBody {
    approvers: Vec<String>,
}

#[derive(Deserialize)]
struct ReplaceBody {
    from: String,
    #[serde(default)]
    to: String,
}

#[derive(Deserialize)]
struct DefaultBody {
    default_approvers: Vec<String>,
}

#[derive(Deserialize)]
struct DelegateBody {
    delegate: String,
    start_ms: i64,
    end_ms: i64,
}

pub fn routes() -> Router<Arc<State>> {
    Router::new()
        .route(
            "/api/approvers",
            get(|AxState(s): S, a: Auth| async move {
                require_admin_web(&(&a).into())?;
                Ok::<_, crate::api::ApiError>(Json(overview(&s)?))
            }),
        )
        .route(
            "/api/approvers/default",
            post(|AxState(s): S, a: Auth, Json(b): Json<DefaultBody>| async move {
                set_default(&s, &(&a).into(), &b.default_approvers).map(Json)
            }),
        )
        .route(
            "/api/approvers/replace",
            post(|AxState(s): S, a: Auth, Json(b): Json<ReplaceBody>| async move {
                replace(&s, &(&a).into(), b.from.trim(), b.to.trim()).map(Json)
            }),
        )
        .route(
            "/api/approvers/of/:user",
            get(|AxState(s): S, a: Auth, Path(user): Path<String>| async move {
                require_admin_web(&(&a).into())?;
                Ok::<_, crate::api::ApiError>(Json(json!({"principals": approver_of(&s, &user)?})))
            }),
        )
        .route(
            "/api/approvers/for/:principal",
            get(|AxState(s): S, a: Auth, Path(principal): Path<String>| async move {
                approvers_for(&s, &(&a).into(), &principal).map(Json)
            })
            .post(|AxState(s): S, a: Auth, Path(principal): Path<String>, Json(b): Json<ListBody>| async move {
                set_approvers(&s, &(&a).into(), &principal, &b.approvers).map(Json)
            }),
        )
        .route(
            "/api/me/approver-candidates",
            get(|AxState(s): S, a: Auth| async move {
                Ok::<_, crate::api::ApiError>(Json(approver_candidates(&s, &a.user.username)?))
            }),
        )
        .route(
            "/api/me/delegate",
            get(|AxState(s): S, a: Auth| async move { Ok::<_, crate::api::ApiError>(Json(me_view(&s, &a.user.username)?)) })
                .put(|AxState(s): S, a: Auth, Json(b): Json<DelegateBody>| async move {
                    let me = a.user.username.clone();
                    let d = b.delegate.trim();
                    if d == me {
                        return Err(err(StatusCode::BAD_REQUEST, "you cannot be your own delegate"));
                    }
                    check_users(&s, &[d.to_string()])?;
                    if b.end_ms <= b.start_ms || b.end_ms <= now_ms() {
                        return Err(err(StatusCode::BAD_REQUEST, "the period must end after it starts, in the future"));
                    }
                    let del = Delegate { approver: me.clone(), delegate: d.into(), start_ms: b.start_ms, end_ms: b.end_ms };
                    s.store.set_delegate(&del, now_ms())?;
                    s.store.audit(&me, "delegate.set", d, &format!("{} - {}", b.start_ms, b.end_ms), now_ms());
                    Ok(Json(me_view(&s, &me)?))
                })
                .delete(|AxState(s): S, a: Auth| async move {
                    let me = a.user.username.clone();
                    if s.store.remove_delegate(&me)? {
                        s.store.audit(&me, "delegate.clear", &me, "", now_ms());
                    }
                    Ok::<_, crate::api::ApiError>(Json(me_view(&s, &me)?))
                }),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user(s: &State, name: &str, role: &str) {
        s.store.create_user(name, "x", role, 0).unwrap();
    }

    #[test]
    fn a_role_with_only_a_group_level_counts_as_an_approver() {
        let s = State::for_test();
        user(&s, "boss", "admin");
        let r = crate::perms::Role {
            name: "grp-approver".into(),
            description: String::new(),
            permissions: vec!["view".into(), "run.approve".into()],
            run_max: String::new(),
            builtin: false,
        };
        s.store.put_role(&r, "boss", 0).unwrap();
        user(&s, "lead", "grp-approver");
        let now = now_ms();
        // No default level and no group level: not an approver anywhere.
        assert_eq!(status(&s, &["lead".to_string()], now), "inactive");
        assert!(!approver_candidates(&s, "boss").unwrap().contains(&"lead".to_string()));
        // A level for one group only, above the (empty) default: an approver there.
        s.store
            .db
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO role_group_limit (role, action_group, level, updated_by, updated_ms) VALUES ('grp-approver','prod','major','boss',0)",
                [],
            )
            .unwrap();
        assert_eq!(status(&s, &["lead".to_string()], now), "ok");
        assert!(approver_candidates(&s, "boss").unwrap().contains(&"lead".to_string()));
    }

    #[test]
    fn single_step_goes_up_the_chain_and_falls_back() {
        let s = State::for_test();
        user(&s, "boss", "admin");
        user(&s, "lead", "operator,supervisor");
        user(&s, "op", "operator");
        // No upper approver: default group (role:admin).
        assert_eq!(assign_for(&s, "op", Severity::Major, Decision::Run, &[]).0, vec!["boss".to_string()]);
        s.store.set_approvers("op", &["lead".into()], "boss", 0).unwrap();
        s.store.set_approvers("lead", &["boss".into()], "boss", 0).unwrap();
        assert_eq!(assign_for(&s, "op", Severity::Major, Decision::Run, &[]).0, vec!["lead".to_string()]);
        // Supervisors decide up to major; critical goes up the chain.
        assert_eq!(assign_for(&s, "op", Severity::Critical, Decision::Run, &[]).0, vec!["boss".to_string()]);
        // A disabled approver is passed over.
        s.store.update_user("lead", None, None, Some(true)).unwrap();
        assert_eq!(assign_for(&s, "op", Severity::Major, Decision::Run, &[]).0, vec!["boss".to_string()]);
    }

    #[test]
    fn a_setup_token_keeps_its_admin_upper_approver() {
        let s = State::for_test();
        user(&s, "boss", "admin");
        user(&s, "lead", "supervisor");
        s.store.add_mcp_token("ai_setup", "h", "ai-setup", "boss", 0).unwrap();
        let admin = Principal::for_test(&s, "boss", "admin", false);
        for to in ["lead", "boss"] {
            let e = set_approvers(&s, &admin, "mcp:ai_setup", &[to.into()]).unwrap_err();
            assert!(format!("{e:?}").contains("cannot change"), "{e:?}");
        }
        // Replacing the admin everywhere passes over the setup token.
        s.store.set_approvers("mcp:ai_setup", &["boss".into()], "boss", 0).unwrap();
        s.store.set_approvers("lead", &["boss".into()], "boss", 0).unwrap();
        let r = replace(&s, &admin, "boss", "lead2").map(|_| ());
        assert!(r.is_err(), "lead2 does not exist");
        user(&s, "boss2", "admin");
        replace(&s, &admin, "boss", "boss2").unwrap();
        assert_eq!(s.store.approvers_of("mcp:ai_setup").unwrap(), vec!["boss".to_string()]);
        assert_eq!(s.store.approvers_of("lead").unwrap(), vec!["boss2".to_string()]);
    }

    #[test]
    fn delegate_decides_for_its_step() {
        let s = State::for_test();
        user(&s, "boss", "admin");
        user(&s, "a", "operator,supervisor");
        user(&s, "b", "supervisor");
        let now = now_ms();
        let d = Delegate { approver: "a".into(), delegate: "b".into(), start_ms: now - 1000, end_ms: now + 60_000 };
        s.store.set_delegate(&d, now).unwrap();
        assert!(may_decide_on(&s, "b", Severity::Minor, &["a".into()], Decision::Run, &[]));
        s.store.remove_delegate("a").unwrap();
        assert!(!may_decide_on(&s, "b", Severity::Minor, &["a".into()], Decision::Run, &[]));
    }

    #[test]
    fn one_upper_approver_and_no_loops() {
        let s = State::for_test();
        user(&s, "boss", "admin");
        user(&s, "a", "operator,supervisor");
        user(&s, "b", "operator,supervisor");
        let root = Principal::for_test(&s, "boss", "admin", false);
        assert!(set_approvers(&s, &root, "a", &["b".into(), "boss".into()]).is_err(), "one only");
        assert!(set_approvers(&s, &root, "a", &["a".into()]).is_err(), "not itself");
        assert!(set_approvers(&s, &root, "a", &["b".into()]).is_ok());
        assert!(set_approvers(&s, &root, "b", &["a".into()]).is_err(), "loop");
        assert!(set_approvers(&s, &root, "b", &["boss".into()]).is_ok());
        assert_eq!(crate::routing::chain(&s, "a"), vec!["b".to_string(), "boss".to_string()]);
    }

    /// People and tokens are judged the same way: by the permissions of their roles.
    #[test]
    fn tokens_and_people_decide_by_roles_alike() {
        let s = State::for_test();
        user(&s, "boss", "admin");
        user(&s, "op", "operator");
        user(&s, "person", "operator,supervisor");
        s.store.add_mcp_token("ai_op", "h1", "operator", "boss", 0).unwrap();
        s.store.add_mcp_token("ai_sup", "h2", "supervisor", "boss", 0).unwrap();
        let who = vec!["person".to_string(), "mcp:ai_sup".to_string()];
        assert!(may_decide_on(&s, "mcp:ai_sup", Severity::Major, &who, Decision::Run, &[]));
        assert!(may_decide_on(&s, "person", Severity::Major, &who, Decision::Run, &[]));
        assert!(!may_decide_on(&s, "mcp:ai_sup", Severity::Critical, &who, Decision::Run, &[]), "above the ceiling");
        assert!(
            !may_decide_on(&s, "op", Severity::Minor, &["op".into()], Decision::Run, &[]),
            "operator cannot decide"
        );
        assert!(!may_decide_on(&s, "mcp:ai_op", Severity::Minor, &["mcp:ai_op".into()], Decision::Run, &[]));
        // A token that is not assigned cannot decide, like a person.
        assert!(!may_decide_on(&s, "mcp:ai_sup", Severity::Minor, &["person".into()], Decision::Run, &[]));
        // Giving the token another role changes what it may do, nothing else.
        s.store.set_token_roles(1, "operator,supervisor").unwrap();
        assert!(principal_perms(&s, "mcp:ai_op", now_ms()).unwrap().has("run.approve"));
    }

    #[test]
    fn expired_users_and_tokens_are_excluded_from_holders_and_admin_checks() {
        let s = State::for_test();
        let past = now_ms() - 60_000;
        user(&s, "live_admin", "admin");
        user(&s, "exp_admin", "admin");
        s.store.set_user_expiry("exp_admin", past).unwrap();
        user(&s, "live_sup", "supervisor");
        user(&s, "exp_sup", "supervisor");
        s.store.set_user_expiry("exp_sup", past).unwrap();
        s.store.add_mcp_token("live_tok", "h1", "supervisor", "live_admin", 0).unwrap();
        s.store.add_mcp_token("exp_tok", "h2", "supervisor", "live_admin", 0).unwrap();
        let tid = s.store.mcp_tokens().unwrap().into_iter().find(|t| t.name == "exp_tok").unwrap().id;
        s.store.set_token_expiry(tid, past).unwrap();

        let sup_holders = holders(&s, "supervisor");
        assert!(sup_holders.contains(&"live_sup".to_string()), "{sup_holders:?}");
        assert!(sup_holders.contains(&"mcp:live_tok".to_string()), "{sup_holders:?}");
        assert!(!sup_holders.contains(&"exp_sup".to_string()), "expired user leaked into holders: {sup_holders:?}");
        assert!(
            !sup_holders.contains(&"mcp:exp_tok".to_string()),
            "expired token leaked into holders: {sup_holders:?}"
        );

        // Disabling an already-expired admin is allowed when 1 live admin remains; disabling the
        // sole live admin is still blocked.
        let exp = s.store.user("exp_admin").unwrap().unwrap();
        let live = s.store.user("live_admin").unwrap().unwrap();
        assert!(crate::api::check_not_last_admin(&s, &exp, None, Some(true)).is_ok());
        assert!(crate::api::check_not_last_admin(&s, &live, None, Some(true)).is_err());
    }

    fn token(s: &State, name: &str, role: &str, owner: &str) -> i64 {
        s.store.add_mcp_token(name, &format!("hash-{name}"), role, "boss", 0).unwrap();
        let id = s.store.mcp_tokens().unwrap().into_iter().find(|t| t.name == name).unwrap().id;
        if !owner.is_empty() {
            s.store.set_token_owner(id, owner).unwrap();
        }
        id
    }

    fn rows(v: &Value) -> Vec<(String, String)> {
        let mut out: Vec<(String, String)> = v["principals"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| (r["principal"].as_str().unwrap().to_string(), r["status"].as_str().unwrap().to_string()))
            .collect();
        out.sort();
        out
    }

    /// Only live principals are listed and counted as gaps: disabled or expired users, revoked or
    /// expired tokens, and personal tokens whose owner is disabled, expired or gone are left out.
    #[test]
    fn overview_lists_and_counts_only_live_principals() {
        let s = State::for_test();
        let past = now_ms() - 60_000;
        user(&s, "boss", "admin");
        user(&s, "sup", "operator,supervisor");
        user(&s, "off", "supervisor");
        s.store.update_user("off", None, None, Some(true)).unwrap();
        user(&s, "gone", "supervisor");
        s.store.set_user_expiry("gone", past).unwrap();
        token(&s, "pub", "supervisor", "");
        let rid = token(&s, "rev", "supervisor", "");
        s.store.revoke_mcp_token(rid).unwrap();
        let eid = token(&s, "exp", "supervisor", "");
        s.store.set_token_expiry(eid, past).unwrap();
        token(&s, "of_off", "supervisor", "off");
        token(&s, "of_gone", "supervisor", "gone");
        token(&s, "of_ghost", "supervisor", "ghost");
        s.store.set_approvers("sup", &["boss".into()], "boss", 0).unwrap();
        s.store.set_approvers("mcp:pub", &["gone".into()], "boss", 0).unwrap();

        let v = overview(&s).unwrap();
        assert_eq!(
            rows(&v),
            vec![
                ("boss".to_string(), "unset".to_string()),
                // A token is its own account: its creator being disabled, expired or gone does not matter.
                ("mcp:of_ghost".to_string(), "unset".to_string()),
                ("mcp:of_gone".to_string(), "unset".to_string()),
                ("mcp:of_off".to_string(), "unset".to_string()),
                ("mcp:pub".to_string(), "inactive".to_string()),
                ("sup".to_string(), "ok".to_string()),
            ],
            "{v}"
        );
        assert_eq!(v["gaps"], 5, "{v}");
    }

    #[test]
    fn overview_keeps_a_personal_token_when_its_owner_goes_inactive() {
        let s = State::for_test();
        user(&s, "boss", "admin");
        user(&s, "owner", "operator");
        token(&s, "mine", "operator", "owner");
        s.store.set_approvers("boss", &["owner".into()], "boss", 0).unwrap();
        let v = overview(&s).unwrap();
        assert_eq!(
            rows(&v),
            vec![
                ("boss".to_string(), "inactive".to_string()),
                ("mcp:mine".to_string(), "unset".to_string()),
                ("owner".to_string(), "unset".to_string()),
            ],
            "{v}"
        );
        assert_eq!(v["gaps"], 3, "{v}");
        s.store.update_user("owner", None, None, Some(true)).unwrap();
        let v = overview(&s).unwrap();
        assert_eq!(
            rows(&v),
            vec![("boss".to_string(), "inactive".to_string()), ("mcp:mine".to_string(), "unset".to_string())],
            "{v}"
        );
        assert_eq!(v["gaps"], 2, "{v}");
    }

    #[test]
    fn approver_candidates_are_live_deciders_other_than_me() {
        let s = State::for_test();
        let past = now_ms() - 60_000;
        user(&s, "boss", "admin");
        user(&s, "sup", "supervisor");
        user(&s, "op", "operator");
        user(&s, "off", "supervisor");
        s.store.update_user("off", None, None, Some(true)).unwrap();
        user(&s, "gone", "supervisor");
        s.store.set_user_expiry("gone", past).unwrap();
        token(&s, "pub", "supervisor", "");
        let rid = token(&s, "rev", "supervisor", "");
        s.store.revoke_mcp_token(rid).unwrap();
        let eid = token(&s, "exp", "supervisor", "");
        s.store.set_token_expiry(eid, past).unwrap();
        token(&s, "of_off", "supervisor", "off");
        token(&s, "of_ghost", "supervisor", "ghost");
        token(&s, "viewer", "viewer", "");
        let toks = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert_eq!(approver_candidates(&s, "boss").unwrap(), toks(&["sup", "mcp:pub", "mcp:of_off", "mcp:of_ghost"]));
        assert_eq!(approver_candidates(&s, "sup").unwrap(), toks(&["boss", "mcp:pub", "mcp:of_off", "mcp:of_ghost"]));
        // A locked-out supervisor is still live but cannot act, so it is not offered.
        s.store.login_failed("sup", 1, 60_000, now_ms()).unwrap();
        assert_eq!(approver_candidates(&s, "boss").unwrap(), toks(&["mcp:pub", "mcp:of_off", "mcp:of_ghost"]));
    }

    /// Setting an upper approver still works for a principal that exists but is no longer live, so
    /// the Users and MCP pages can prepare an expired account or token before it is renewed.
    #[test]
    fn upper_approver_can_be_set_for_an_existing_inactive_principal() {
        let s = State::for_test();
        let past = now_ms() - 60_000;
        user(&s, "boss", "admin");
        user(&s, "gone", "operator");
        s.store.set_user_expiry("gone", past).unwrap();
        let eid = token(&s, "exp", "operator", "");
        s.store.set_token_expiry(eid, past).unwrap();
        let rid = token(&s, "rev", "operator", "");
        s.store.revoke_mcp_token(rid).unwrap();
        let admin = Principal::for_test(&s, "boss", "admin", false);
        assert!(set_approvers(&s, &admin, "gone", &["boss".into()]).is_ok());
        assert!(set_approvers(&s, &admin, "mcp:exp", &["boss".into()]).is_ok());
        let e = set_approvers(&s, &admin, "mcp:rev", &["boss".into()]).unwrap_err();
        assert!(format!("{e:?}").contains("no user or token"), "{e:?}");
        let e = set_approvers(&s, &admin, "ghost", &["boss".into()]).unwrap_err();
        assert!(format!("{e:?}").contains("no user or token"), "{e:?}");
    }

    /// The editor reads the stored upper approver of principals the live-only overview leaves out.
    #[test]
    fn approvers_for_reads_the_stored_assignment_of_any_existing_principal() {
        let s = State::for_test();
        let past = now_ms() - 60_000;
        user(&s, "boss", "admin");
        user(&s, "bob", "supervisor");
        user(&s, "live", "operator");
        user(&s, "gone", "operator");
        token(&s, "old", "operator", "");
        token(&s, "gones", "operator", "gone");
        let rid = token(&s, "rev", "operator", "");
        let admin = Principal::for_test(&s, "boss", "admin", false);
        for p in ["live", "gone", "mcp:old", "mcp:gones", "mcp:rev"] {
            set_approvers(&s, &admin, p, &["bob".into()]).unwrap();
        }
        s.store.set_user_expiry("gone", past).unwrap();
        s.store.set_token_expiry(token_id(&s, "old"), past).unwrap();
        s.store.revoke_mcp_token(rid).unwrap();
        let listed = rows(&overview(&s).unwrap());
        for p in ["live", "gone", "mcp:old", "mcp:gones"] {
            assert_eq!(
                listed.iter().any(|(n, _)| n == p),
                p == "live" || p == "mcp:gones",
                "{p} in the live overview (a token outlives its creator)"
            );
            let v = approvers_for(&s, &admin, p).unwrap_or_else(|e| panic!("{p}: {}", e.1));
            assert_eq!(v, json!({"principal": p, "approvers": ["bob"], "upper": "bob"}), "{p}");
        }
        for p in ["mcp:rev", "ghost", "mcp:ghost"] {
            assert_eq!(approvers_for(&s, &admin, p).unwrap_err().0, StatusCode::NOT_FOUND, "{p}");
        }
        let viewer = Principal::for_test(&s, "live", "viewer", false);
        assert_eq!(approvers_for(&s, &viewer, "gone").unwrap_err().0, StatusCode::FORBIDDEN);
    }

    fn token_id(s: &State, name: &str) -> i64 {
        s.store.mcp_tokens().unwrap().into_iter().find(|t| t.name == name).unwrap().id
    }
}

// ---- step timeout: pass a step on ---------------------------------------------------------------------

/// How long a run approval step may wait for a decision before it is passed on (0: never).
pub const STEP_TIMEOUT_KEY: &str = "approval.step.timeout.min";
pub const STEP_TIMEOUT_DEFAULT: i64 = 60;

pub fn step_timeout_min(s: &State) -> i64 {
    s.store.setting(STEP_TIMEOUT_KEY).ok().flatten().and_then(|v| v.parse().ok()).unwrap_or(STEP_TIMEOUT_DEFAULT)
}

/// Passes the current step of run approval `id` on from `from` (some of its assignees), the way the
/// approver chain moves past an approver: to each one's upper approver (the next who can decide the
/// severity) or, without one, the default approvers. Other assignees keep the step. Returns the new
/// assignees, or an empty list when there is nobody to pass it to (the step is then left as it is).
pub fn pass_on(s: &State, id: &str, from: &[String], reason: &str, actor: &str) -> anyhow::Result<Vec<String>> {
    let Some(a) = s.store.approval(id)? else { return Ok(vec![]) };
    if a.status != "pending" {
        return Ok(vec![]);
    }
    let sev = Severity::parse(&a.severity).unwrap_or_default();
    let groups = crate::approval::groups_of(s, &a);
    let mut to: Vec<String> = a.assignees.iter().filter(|x| !from.contains(x)).cloned().collect();
    let kept = to.len();
    for f in from {
        for p in assign_for(s, f, sev, Decision::Run, &groups).0 {
            if !from.contains(&p) && p != a.requester && !to.contains(&p) {
                to.push(p);
            }
        }
    }
    if to.len() == kept && kept == 0 {
        return Ok(vec![]);
    }
    let now = now_ms();
    let mut stages = a.stages.clone();
    if let Some(st) = stages.get_mut(a.stage) {
        st.assignees = to.clone();
        st.why = format!("passed on: {reason}");
        st.assigned_ms = now;
    }
    s.store.set_stages(id, &stages, a.stage, &to)?;
    s.store.audit(actor, "approval.pass_on", id, &format!("{reason}: {} -> {}", from.join(", "), to.join(", ")), now);
    crate::ai_approver::on_passed(s, id, from, reason);
    crate::chat::approval_changed(s, id, Some(&format!("Passed on ({reason}) to {}", to.join(" or "))));
    crate::notify::approval_event(s, id);
    Ok(to)
}

/// When the current step began waiting for its assignees.
fn step_since(a: &Approval) -> i64 {
    let st = a.stages.get(a.stage);
    match st.map(|s| s.assigned_ms).filter(|m| *m > 0) {
        Some(m) => m,
        None if a.stage > 0 => {
            a.stages.get(a.stage - 1).map(|p| p.decided_ms).filter(|m| *m > 0).unwrap_or(a.created_ms)
        }
        None => a.created_ms,
    }
}

/// Passes on every pending run approval step that waited longer than the step timeout. A step with
/// nobody to pass to stays, and `approval.stuck` is notified once per step.
pub fn sweep_step_timeouts(s: &State, now: i64) -> usize {
    let min = step_timeout_min(s);
    if min <= 0 {
        return 0;
    }
    let mut n = 0;
    for a in s.store.approvals(true, 5000).unwrap_or_default() {
        if a.status != "pending" || now - step_since(&a) <= min * 60_000 {
            continue;
        }
        let reason = format!("no decision within {min} min");
        match pass_on(s, &a.id, &a.assignees, &reason, "system") {
            Ok(to) if !to.is_empty() => n += 1,
            _ => {
                // Nobody above: keep the step, warn once (the key folds repeats).
                crate::notify::emit(
                    s,
                    crate::notify::Event {
                        kind: "approval.stuck".into(),
                        title: format!(
                            "Approval {} waits for {} with nobody to pass it to",
                            a.id,
                            a.assignees.join(", ")
                        ),
                        text: reason.clone(),
                        link: format!("approvals/{}", a.id),
                        key: format!("approval.stuck:{}:{}", a.id, a.stage),
                        ..Default::default()
                    },
                );
            }
        }
    }
    n + crate::flow_reviews::sweep_timeouts(s, now)
}

/// Checks step timeouts every minute, supervised (restarted when it ends or panics).
pub fn spawn_step_timeouts(s: std::sync::Arc<State>) {
    crate::incidents::health::supervise("approval_timeout", move || {
        let s = s.clone();
        async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(60)).await;
                let t0 = now_ms();
                let n = sweep_step_timeouts(&s, t0);
                crate::incidents::health::record("approval_timeout", t0, (now_ms() - t0).max(0) as u64, n as u64, None);
            }
        }
    });
}

#[cfg(test)]
mod step_timeout_tests {
    use super::*;
    use serde_json::json;

    fn pending(s: &State, assignees: &[&str]) -> String {
        let id = s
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
                1,
            )
            .unwrap();
        let who: Vec<String> = assignees.iter().map(|x| x.to_string()).collect();
        let st = vec![crate::routing::Stage { step: "next".into(), assignees: who.clone(), ..Default::default() }];
        s.store.set_stages(&id, &st, 0, &who).unwrap();
        id
    }

    #[test]
    fn a_timed_out_step_passes_to_the_upline_for_people_and_tokens_alike_or_stays_and_warns() {
        let s = State::for_test();
        s.store.create_user("lee", "x", "supervisor", 0).unwrap();
        s.store.create_user("kim", "x", "admin", 0).unwrap();
        s.store.set_approvers("lee", &["kim".to_string()], "boss", 1).unwrap();
        let id = pending(&s, &["lee"]);
        assert_eq!(step_timeout_min(&s), STEP_TIMEOUT_DEFAULT);
        let now = now_ms();
        // Not yet: started just now.
        s.store
            .db
            .lock()
            .unwrap()
            .execute("UPDATE approval SET created_ms=?2 WHERE id=?1", rusqlite::params![id, now])
            .unwrap();
        assert_eq!(sweep_step_timeouts(&s, now), 0);
        // Waited longer than the timeout: passed on to lee's upline, recorded as passed on by timeout.
        assert_eq!(sweep_step_timeouts(&s, now + 61 * 60_000), 1);
        let a = s.store.approval(&id).unwrap().unwrap();
        assert_eq!(a.assignees, vec!["kim".to_string()]);
        assert!(a.stages[0].why.contains("no decision within 60 min"), "{:?}", a.stages[0]);
        let audit = s.store.audit_recent(10).unwrap();
        assert!(audit.iter().any(|e| e.action == "approval.pass_on" && e.detail.contains("lee -> kim")), "{audit:?}");
        // The timer restarts for the new assignee.
        assert_eq!(sweep_step_timeouts(&s, now + 62 * 60_000), 0);
        // Off.
        s.store.set_setting(STEP_TIMEOUT_KEY, "0", "boss", 1).unwrap();
        assert_eq!(sweep_step_timeouts(&s, now + 10_000 * 60_000), 0);
        s.store.set_setting(STEP_TIMEOUT_KEY, "60", "boss", 1).unwrap();
        // Nobody above (an admin with no upline, no default approvers but itself): the step stays.
        let stuck = pending(&s, &["kim"]);
        sweep_step_timeouts(&s, now_ms() + 61 * 60_000);
        assert_eq!(s.store.approval(&stuck).unwrap().unwrap().assignees, vec!["kim".to_string()]);
    }
}
