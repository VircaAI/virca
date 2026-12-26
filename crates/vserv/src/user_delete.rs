// SPDX-License-Identifier: AGPL-3.0-only

//! Deleting a user account. Only a disabled account can be deleted, never the built-in `admin`,
//! the last admin or yourself. Whatever still depends on the person (pending steps they decide or
//! asked for, being someone else's upper approver or delegate, approval lines, default approvers,
//! live tokens they own, enabled schedules they made) blocks the delete and is listed with a link,
//! so it can be reassigned first. History (audit, runs, authors, decided approvals) keeps the name
//! as text. Their own upline, sessions, invites, personal settings, Slack links and notification
//! preferences go with the account.

use std::sync::Arc;

use axum::extract::{Path, State as AxState};
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use rusqlite::params;
use serde_json::{json, Value};
use virca_proto::now_ms;

use crate::api::{err, ApiResult, Auth};
use crate::api_ops::Principal;
use crate::registry::State;

/// The account VSERV is set up with; it is never deleted.
const BUILTIN_ADMIN: &str = "admin";

fn r(what: String, href: &str) -> Value {
    json!({"what": what, "href": href})
}

/// What still depends on `name` and blocks deleting it (empty: it can be deleted).
pub fn blockers(s: &State, name: &str) -> anyhow::Result<Vec<Value>> {
    let mut out = vec![];
    for a in s.store.approvals(true, 10_000)? {
        if a.assignees.iter().any(|x| x == name) {
            out.push(r(
                format!("pending approval {} ({}) waits for them", a.id, a.name),
                &format!("#approvals/{}", a.id),
            ));
        } else if a.requester == name {
            out.push(r(
                format!("pending approval {} ({}) was requested by them", a.id, a.name),
                &format!("#approvals/{}", a.id),
            ));
        }
    }
    for f in crate::flow_reviews::pending(s) {
        if f.assignees.iter().any(|x| x == name) {
            out.push(r(
                format!("flow review of {} v{} waits for them", f.name, f.version),
                &format!("#approvals/review/{}", f.id),
            ));
        }
    }
    for d in s.store.deploy_requests()?.into_iter().filter(|d| d.status == "pending") {
        if d.assignees.iter().any(|x| x == name) || d.requester == name {
            out.push(r(format!("pending deploy request {}", d.id), &format!("#requests/deploy/{}", d.id)));
        }
    }
    for (principal, approver) in s.store.approver_pairs()? {
        if approver == name && principal != name {
            out.push(r(format!("upper approver of {principal}"), "#chain"));
        }
    }
    let delegated: Vec<String> = s
        .store
        .db
        .lock()
        .unwrap()
        .prepare("SELECT approver FROM approver_delegate WHERE delegate=?1 AND end_ms>?2")?
        .query_map(params![name, now_ms()], |row| row.get(0))?
        .collect::<Result<_, _>>()?;
    for a in delegated {
        out.push(r(format!("delegate of {a}"), "#chain"));
    }
    let quoted = json!(name).to_string();
    if s.store.setting(crate::lines::LINES_KEY)?.is_some_and(|v| v.contains(&quoted)) {
        out.push(r("named in the approval lines".into(), "#settings/lines"));
    }
    if crate::approvers::default_approvers(s).iter().any(|x| x == name) {
        out.push(r("one of the default approvers".into(), "#settings/lines"));
    }
    for t in s.store.mcp_tokens()? {
        if t.owner == name && !t.is_revoked() {
            out.push(r(format!("owns the live MCP token {}", t.name), "#mcp"));
        }
    }
    for sch in s.store.schedules()? {
        if sch.enabled && sch.created_by == name {
            out.push(r(format!("enabled schedule {}", sch.name), "#schedules"));
        }
    }
    Ok(out)
}

fn check(s: &State, p: &Principal, name: &str) -> ApiResult<()> {
    p.need("users.manage")?;
    let u = s.store.user(name)?.ok_or_else(|| err(StatusCode::NOT_FOUND, format!("no user {name}")))?;
    if name == BUILTIN_ADMIN {
        return Err(err(StatusCode::CONFLICT, "the built-in admin account cannot be deleted"));
    }
    if name == p.who() {
        return Err(err(StatusCode::CONFLICT, "you cannot delete your own account"));
    }
    if !u.is_disabled_flag() {
        return Err(err(StatusCode::CONFLICT, "disable the account first, then delete it"));
    }
    let is_admin = crate::perms::split_roles(&u.role).iter().any(|x| x == "admin");
    if is_admin && s.store.admin_count()? < 1 {
        return Err(err(StatusCode::CONFLICT, "at least one active admin must remain"));
    }
    Ok(())
}

/// `GET /api/users/:name/delete-check`: what would block deleting the user.
pub fn delete_check(s: &State, p: &Principal, name: &str) -> ApiResult<Value> {
    p.need("users.manage")?;
    Ok(json!({"name": name, "blockers": blockers(s, name)?}))
}

/// `DELETE /api/users/:name`: deletes a disabled user that nothing depends on any more.
pub fn delete(s: &State, p: &Principal, name: &str) -> ApiResult<Value> {
    check(s, p, name)?;
    let b = blockers(s, name)?;
    if !b.is_empty() {
        let list: Vec<&str> = b.iter().filter_map(|x| x["what"].as_str()).collect();
        return Err(err(StatusCode::CONFLICT, format!("still in use: {}", list.join("; "))));
    }
    let role = s.store.user(name)?.map(|u| u.role).unwrap_or_default();
    {
        let db = s.store.db.lock().unwrap();
        db.execute("DELETE FROM user_session WHERE username=?1", [name])?;
        db.execute("DELETE FROM password_invite WHERE username=?1", [name])?;
        db.execute("DELETE FROM principal_approver WHERE principal=?1", [name])?;
        db.execute("DELETE FROM approver_delegate WHERE approver=?1", [name])?;
        db.execute("DELETE FROM chat_link WHERE username=?1", [name])?;
        db.execute("DELETE FROM chat_link_code WHERE username=?1", [name])?;
        db.execute("DELETE FROM notify_sub WHERE principal=?1", [name])?;
        db.execute("DELETE FROM user WHERE username=?1", [name])?;
    }
    s.store.delete_user_setting(&format!("welcome.seen.{name}"))?;
    s.store.audit_change(
        &p.who(),
        "user.deleted",
        name,
        &role,
        Some(&format!("roles={role}")),
        "deleted",
        false,
        now_ms(),
    );
    Ok(json!({"deleted": name}))
}

type S = AxState<Arc<State>>;

pub fn routes() -> Router<Arc<State>> {
    Router::new().route(
        "/api/users/:name/delete-check",
        get(
            |AxState(s): S, a: Auth, Path(n): Path<String>| async move { delete_check(&s, &(&a).into(), &n).map(Json) },
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup() -> (State, Principal) {
        let s = State::for_test();
        s.store.create_user("admin", "x", "admin", 0).unwrap();
        let admin = Principal::for_test(&s, "admin", "admin", false);
        (s, admin)
    }

    fn disable(s: &State, name: &str) {
        s.store.db.lock().unwrap().execute("UPDATE user SET disabled=1 WHERE username=?1", [name]).unwrap();
    }

    #[test]
    fn a_disabled_user_is_deleted_with_its_own_upline_sessions_and_preferences() {
        let (s, admin) = setup();
        s.store.create_user("temp", "x", "operator", 0).unwrap();
        s.store.set_approvers("temp", &["admin".to_string()], "admin", 0).unwrap();
        s.store.set_setting("welcome.seen.temp", "1", "temp", 0).unwrap();
        assert!(delete(&s, &admin, "temp").is_err(), "an active account is disabled first");
        disable(&s, "temp");
        assert!(
            delete_check(&s, &admin, "temp").unwrap()["blockers"].as_array().unwrap().is_empty(),
            "its own upline does not block"
        );
        delete(&s, &admin, "temp").unwrap();
        assert!(s.store.user("temp").unwrap().is_none());
        assert!(s.store.approvers_of("temp").unwrap().is_empty());
        assert!(s.store.setting("welcome.seen.temp").unwrap().is_none());
        assert!(s.store.audit_recent(10).unwrap().iter().any(|e| e.action == "user.deleted" && e.target == "temp"));
    }

    #[test]
    fn being_someones_upper_approver_or_owning_a_live_token_blocks_and_is_listed() {
        let (s, admin) = setup();
        s.store.create_user("lead", "x", "supervisor", 0).unwrap();
        s.store.create_user("op", "x", "operator", 0).unwrap();
        s.store.set_approvers("op", &["lead".to_string()], "admin", 0).unwrap();
        disable(&s, "lead");
        let b = delete_check(&s, &admin, "lead").unwrap();
        assert_eq!(b["blockers"][0]["what"], "upper approver of op");
        assert_eq!(b["blockers"][0]["href"], "#chain");
        let e = delete(&s, &admin, "lead").unwrap_err();
        assert!(e.1.contains("upper approver of op"), "{}", e.1);
        assert!(s.store.user("lead").unwrap().is_some());
        // A live personal token blocks; revoked, it does not.
        s.store.create_user("tok_owner", "x", "operator", 0).unwrap();
        s.store.add_mcp_token("mine", "h", "operator", "tok_owner", 0).unwrap();
        s.store.db.lock().unwrap().execute("UPDATE mcp_token SET owner='tok_owner' WHERE name='mine'", []).unwrap();
        disable(&s, "tok_owner");
        assert!(delete(&s, &admin, "tok_owner").is_err());
        s.store
            .db
            .lock()
            .unwrap()
            .execute("UPDATE mcp_token SET revoked=1, revoked_ms=1 WHERE name='mine'", [])
            .unwrap();
        delete(&s, &admin, "tok_owner").unwrap();
    }

    #[test]
    fn the_builtin_admin_yourself_and_non_managers_cannot_delete() {
        let (s, admin) = setup();
        disable(&s, "admin");
        assert!(delete(&s, &admin, "admin").is_err());
        s.store.create_user("boss", "x", "admin", 0).unwrap();
        let boss = Principal::for_test(&s, "boss", "admin", false);
        disable(&s, "boss");
        assert!(delete(&s, &boss, "boss").is_err(), "not yourself");
        s.store.create_user("lee", "x", "supervisor", 0).unwrap();
        s.store.create_user("gone", "x", "operator", 0).unwrap();
        disable(&s, "gone");
        let lee = Principal::for_test(&s, "lee", "supervisor", false);
        assert!(delete(&s, &lee, "gone").is_err(), "needs users.manage");
        assert!(delete(&s, &admin, "nobody").is_err());
    }
}
