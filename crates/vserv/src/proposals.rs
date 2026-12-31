// SPDX-License-Identifier: AGPL-3.0-only

//! Change proposals: someone with `settings.propose` (for example an ai-setup token) asks for a
//! settings change, and a person who holds the permission the change needs confirms it. Applying
//! runs the normal checks with the confirming person's permissions.

use std::sync::Arc;

use axum::extract::{Path, State as AxState};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use virca_proto::now_ms;

use crate::api::{err, ApiResult, Auth};
use crate::api_ops::Principal;
use crate::registry::State;

pub const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS proposal (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  kind        TEXT NOT NULL,   -- settings | role_limits | default_approvers | upper_approver | invite_user | change_user
  payload     TEXT NOT NULL,
  summary     TEXT NOT NULL,
  reason      TEXT NOT NULL DEFAULT '',
  status      TEXT NOT NULL DEFAULT 'pending', -- pending | applied | rejected | failed
  created_by  TEXT NOT NULL,
  created_ms  INTEGER NOT NULL,
  decided_by  TEXT NOT NULL DEFAULT '',
  decided_ms  INTEGER NOT NULL DEFAULT 0,
  note        TEXT NOT NULL DEFAULT ''
);
";

#[derive(Debug, Clone, Serialize)]
pub struct Proposal {
    pub id: i64,
    pub kind: String,
    pub payload: Value,
    pub summary: String,
    pub reason: String,
    pub status: String,
    pub created_by: String,
    pub created_ms: i64,
    pub decided_by: String,
    pub decided_ms: i64,
    pub note: String,
    /// The permission a person needs to confirm it.
    pub needs: String,
}

const COLS: &str = "id, kind, payload, summary, reason, status, created_by, created_ms, decided_by, decided_ms, note";

fn row(r: &rusqlite::Row) -> rusqlite::Result<Proposal> {
    let kind: String = r.get(1)?;
    Ok(Proposal {
        id: r.get(0)?,
        needs: needs(&kind).to_string(),
        kind,
        payload: serde_json::from_str(&r.get::<_, String>(2)?).unwrap_or(Value::Null),
        summary: r.get(3)?,
        reason: r.get(4)?,
        status: r.get(5)?,
        created_by: r.get(6)?,
        created_ms: r.get(7)?,
        decided_by: r.get(8)?,
        decided_ms: r.get(9)?,
        note: r.get(10)?,
    })
}

/// The permission that confirming a proposal of this kind needs.
pub fn needs(kind: &str) -> &'static str {
    match kind {
        "default_approvers" | "upper_approver" => "approvers.manage",
        "invite_user" | "change_user" => "users.manage",
        "role_limits" => "roles.manage",
        _ => "settings.manage",
    }
}

pub fn list(s: &State, pending_only: bool) -> anyhow::Result<Vec<Proposal>> {
    let db = s.store.db.lock().unwrap();
    let mut st = db
        .prepare(&format!("SELECT {COLS} FROM proposal WHERE (?1=0 OR status='pending') ORDER BY id DESC LIMIT 200"))?;
    let v = st.query_map([pending_only as i64], row)?.collect::<Result<Vec<_>, _>>()?;
    Ok(v)
}

fn get_one(s: &State, id: i64) -> ApiResult<Proposal> {
    let db = s.store.db.lock().unwrap();
    db.query_row(&format!("SELECT {COLS} FROM proposal WHERE id=?1"), [id], row)
        .map_err(|_| err(StatusCode::NOT_FOUND, "no such proposal"))
}

#[derive(Debug, Deserialize)]
pub struct ProposeBody {
    pub kind: String,
    #[serde(default)]
    pub payload: Value,
    /// Why, in a few sentences.
    #[serde(default)]
    pub reason: String,
}

#[derive(Deserialize)]
struct SettingsChange {
    #[serde(default)]
    language: Option<String>,
    #[serde(default)]
    host_auto_remove_hours: Option<i64>,
    #[serde(default)]
    run_keep_days: Option<i64>,
    #[serde(default)]
    audit_keep_days: Option<i64>,
}

/// A role's per-group limits, as `PUT /api/roles/:name/group-limits` takes them (the whole list).
#[derive(Deserialize)]
struct RoleLimitsChange {
    role: String,
    #[serde(default)]
    limits: Vec<crate::limits::GroupLimit>,
}

#[derive(Deserialize)]
struct DefaultChange {
    default_approvers: Vec<String>,
}

#[derive(Deserialize)]
struct UpperChange {
    principal: String,
    /// '' to clear.
    #[serde(default)]
    approver: String,
}

fn roles_list<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum R {
        One(String),
        Many(Vec<String>),
    }
    Ok(match R::deserialize(d)? {
        R::One(s) => s,
        R::Many(v) => v.join(","),
    })
}

/// change_user: roles, enable/disable or expiry of an existing user (never the password).
#[derive(Deserialize)]
struct UserEdit {
    username: String,
    #[serde(default, deserialize_with = "roles_list")]
    roles: String,
    #[serde(default)]
    disabled: Option<bool>,
    #[serde(default)]
    expires_hours: Option<i64>,
}

#[derive(Deserialize)]
struct InviteChange {
    username: String,
    /// "operator,supervisor" or ["operator", "supervisor"].
    #[serde(default, deserialize_with = "roles_list")]
    roles: String,
    #[serde(default)]
    expires_hours: Option<i64>,
}

fn parse<T: for<'de> Deserialize<'de>>(v: &Value) -> ApiResult<T> {
    serde_json::from_value(v.clone()).map_err(|e| err(StatusCode::BAD_REQUEST, format!("payload: {e}")))
}

/// Checks a proposal's payload as far as possible without applying it, and describes it.
fn check(s: &State, kind: &str, payload: &Value) -> ApiResult<String> {
    Ok(match kind {
        "settings" => {
            let c: SettingsChange = parse(payload)?;
            let mut parts = Vec::new();
            if let Some(v) = &c.language {
                if !crate::approval::LANGUAGES.iter().any(|(code, _)| code == v) {
                    return Err(err(StatusCode::BAD_REQUEST, "unknown language"));
                }
                parts.push(format!("content language {v}"));
            }
            if let Some(h) = c.host_auto_remove_hours {
                if !(0..=24 * 365).contains(&h) {
                    return Err(err(StatusCode::BAD_REQUEST, "hours must be 0 (never) to 8760"));
                }
                parts.push(format!("remove inactive hosts after {h}h"));
            }
            if let Some(d) = c.run_keep_days {
                crate::retention::check_keep_days(d)?;
                parts.push(format!("keep finished runs {d} days (0 = forever)"));
            }
            if let Some(d) = c.audit_keep_days {
                crate::retention::check_keep_days(d)?;
                crate::retention::check_audit_keep_days(d)?;
                parts.push(format!("keep audit log {d} days (0 = forever)"));
            }
            if parts.is_empty() {
                return Err(err(StatusCode::BAD_REQUEST, "nothing to change"));
            }
            parts.join("; ")
        }
        "role_limits" => {
            let c: RoleLimitsChange = parse(payload)?;
            s.store.role(&c.role)?.ok_or_else(|| err(StatusCode::BAD_REQUEST, format!("no role {}", c.role)))?;
            let mut parts = Vec::new();
            for l in &c.limits {
                if s.store.group(&l.action_group)?.is_none() {
                    return Err(err(StatusCode::BAD_REQUEST, format!("no action group {}", l.action_group)));
                }
                if !l.level.is_empty() && actionbook::Severity::parse(&l.level).is_none() {
                    return Err(err(StatusCode::BAD_REQUEST, "level must be a severity or empty (none)"));
                }
                // What starts with no approval is the part a person must not miss: name it.
                let lvl = if l.level.is_empty() { "nothing" } else { &l.level };
                parts
                    .push(format!("{} on {}: RUNS WITHOUT APPROVAL (and decides) up to {lvl}", c.role, l.action_group));
            }
            if parts.is_empty() {
                parts.push(format!("{}: remove every group override", c.role));
            }
            parts.join("; ")
        }
        "default_approvers" => {
            let c: DefaultChange = parse(payload)?;
            let list = crate::approvers::validate_default_entries(s, &c.default_approvers)?;
            format!("default approvers: {}", list.join(", "))
        }
        "upper_approver" => {
            let c: UpperChange = parse(payload)?;
            let raw: Vec<String> =
                if c.approver.trim().is_empty() { vec![] } else { vec![c.approver.trim().to_string()] };
            let list = crate::approvers::validate_upper(s, c.principal.trim(), &raw)?;
            if list.is_empty() {
                format!("{}: no upper approver", c.principal.trim())
            } else {
                format!("upper approver of {}: {}", c.principal.trim(), list[0])
            }
        }
        "invite_user" => {
            let c: InviteChange = parse(payload)?;
            crate::auth::check_username(&c.username).map_err(|m| err(StatusCode::BAD_REQUEST, m))?;
            let roles = if c.roles.trim().is_empty() { "operator,supervisor".to_string() } else { c.roles.clone() };
            let roles = s.store.normalize_roles(&roles).map_err(|m| err(StatusCode::BAD_REQUEST, m))?;
            crate::mcp::expiry_from(c.expires_hours)?;
            if s.store.user(&c.username)?.is_some() {
                return Err(err(StatusCode::CONFLICT, format!("user {} already exists", c.username)));
            }
            let temp = match c.expires_hours.unwrap_or(0) {
                0 => String::new(),
                h => format!(", temporary {h}h"),
            };
            format!("new user {} ({roles}{temp})", c.username)
        }
        "change_user" => {
            let c: UserEdit = parse(payload)?;
            let u = s
                .store
                .user(&c.username)?
                .ok_or_else(|| err(StatusCode::NOT_FOUND, format!("no user {}", c.username)))?;
            let mut what = Vec::new();
            let mut new_roles = None;
            if !c.roles.trim().is_empty() {
                let r = s.store.normalize_roles(&c.roles).map_err(|m| err(StatusCode::BAD_REQUEST, m))?;
                what.push(format!("roles {} -> {r}", u.role));
                new_roles = Some(r);
            }
            match c.disabled {
                Some(true) => what.push("disable".into()),
                Some(false) => what.push("enable".into()),
                None => {}
            }
            match c.expires_hours {
                Some(0) => what.push("no end date".into()),
                Some(h) => {
                    crate::mcp::expiry_from(Some(h))?;
                    what.push(format!("ends in {h}h"));
                }
                None => {}
            }
            if what.is_empty() {
                return Err(err(StatusCode::BAD_REQUEST, "change_user needs roles, disabled or expires_hours"));
            }
            crate::api::check_not_last_admin(s, &u, new_roles.as_deref(), c.disabled)?;
            format!("user {}: {}", c.username, what.join(", "))
        }
        _ => {
            return Err(err(
                StatusCode::BAD_REQUEST,
                "kind is settings, role_limits, default_approvers, upper_approver, invite_user or change_user",
            ))
        }
    })
}

pub fn propose(s: &State, p: &Principal, b: &ProposeBody) -> ApiResult<Value> {
    p.need("settings.propose")?;
    let summary = check(s, &b.kind, &b.payload)?;
    let who = p.who();
    let reason: String = b.reason.trim().chars().take(1000).collect();
    let id = {
        let db = s.store.db.lock().unwrap();
        db.execute(
            "INSERT INTO proposal (kind, payload, summary, reason, created_by, created_ms) VALUES (?1,?2,?3,?4,?5,?6)",
            rusqlite::params![b.kind, b.payload.to_string(), summary, reason, who, now_ms()],
        )
        .map_err(anyhow::Error::from)?;
        db.last_insert_rowid()
    };
    s.store.audit(&who, "proposal.create", &id.to_string(), &summary, now_ms());
    crate::chat::proposal_changed(s, id);
    crate::notify::proposal_created(s, id, &summary, &who);
    let mut out = json!({"proposal_id": id, "summary": summary, "status": "pending", "needs": needs(&b.kind),
              "message": format!("waiting for a person with {} to confirm it in Settings -> Proposals", needs(&b.kind)),
              "person": "A person with that permission signs in to the Web UI, opens Settings -> Proposals, and clicks Apply (or Reject) on this proposal."});
    if b.kind == "invite_user" {
        if let Some(user) = b.payload["username"].as_str() {
            let is_setup_tok = p.perms.roles.iter().any(|r| r == "ai-setup");
            out["next"] = json!(invite_next(user, &who, is_setup_tok));
        }
    }
    Ok(out)
}

/// What happens after a new account is applied, so the AI can tell the person to switch to it.
/// Decisions follow upper approvers: requests already made stay with the person they went to.
fn invite_next(user: &str, requester: &str, is_setup_tok: bool) -> String {
    let step2 = if is_setup_tok {
        "2) Requests from this ai-setup token stay with the admin who created it; once daily tokens exist, each person's token goes to them."
            .to_string()
    } else {
        format!(
            "2) If {user} should decide this AI's requests from now on, propose kind upper_approver for {requester} -> {user}; \
until then requests keep going to the current approver."
        )
    };
    format!(
        "After it is applied: 1) the admin gives {user} a first password (on the Apply screen or in Users). \
{step2} Requests already waiting stay with the person they went to \
(for example admin), so that person decides them first. 3) Tell the person to sign out and sign in to the Web UI as \
{user}, and to decide from there from now on: Requests (Deploy all), Approvals, Settings -> Proposals for what {user} \
may confirm. The admin account is for setup and administration."
    )
}

fn finish(s: &State, id: i64, status: &str, by: &str, note: &str) -> ApiResult<bool> {
    let db = s.store.db.lock().unwrap();
    let n = db
        .execute(
            "UPDATE proposal SET status=?2, decided_by=?3, decided_ms=?4, note=?5 WHERE id=?1 AND status='pending'",
            rusqlite::params![id, status, by, now_ms(), note],
        )
        .map_err(anyhow::Error::from)?;
    Ok(n == 1)
}

pub(crate) fn may_confirm(p: &Principal, pr: &Proposal) -> ApiResult<()> {
    p.need(needs(&pr.kind))?;
    if p.is_author(&pr.created_by) {
        return Err(err(StatusCode::FORBIDDEN, "self_decision: someone other than the proposer confirms it"));
    }
    if pr.status != "pending" {
        return Err(err(StatusCode::CONFLICT, format!("proposal is already {}", pr.status)));
    }
    Ok(())
}

fn apply_change(s: &State, p: &Principal, pr: &Proposal, password: &str) -> ApiResult<()> {
    apply_kind(s, p, &pr.kind, &pr.payload, Some(password))
}

/// Applies a change of `kind` with `p`'s own permissions. `password`: the first password a person
/// confirming an invite gives; `None` when the caller applies it directly (`apply_change` tool),
/// so an invited account gets no password and its person sets one from an invite link.
fn apply_kind(s: &State, p: &Principal, kind: &str, payload: &Value, password: Option<&str>) -> ApiResult<()> {
    match kind {
        "settings" => {
            let c: SettingsChange = parse(payload)?;
            if let Some(v) = &c.language {
                crate::approval::set_language(s, p, v)?;
            }
            if let Some(h) = c.host_auto_remove_hours {
                crate::approval::set_host_auto_remove(s, p, h)?;
            }
            if let Some(d) = c.run_keep_days {
                crate::retention::set_keep_days(s, p, crate::retention::RUN_KEEP_KEY, d)?;
            }
            if let Some(d) = c.audit_keep_days {
                crate::retention::set_keep_days(s, p, crate::retention::AUDIT_KEEP_KEY, d)?;
            }
        }
        "role_limits" => {
            let c: RoleLimitsChange = parse(payload)?;
            crate::limits::set_for_role(s, p, &c.role, &crate::limits::LimitsBody { limits: c.limits })?;
        }
        "default_approvers" => {
            let c: DefaultChange = parse(payload)?;
            crate::approvers::set_default(s, p, &c.default_approvers)?;
        }
        "upper_approver" => {
            let c: UpperChange = parse(payload)?;
            let list: Vec<String> =
                if c.approver.trim().is_empty() { vec![] } else { vec![c.approver.trim().to_string()] };
            crate::approvers::set_approvers(s, p, c.principal.trim(), &list)?;
        }
        "invite_user" => {
            let c: InviteChange = parse(payload)?;
            let expires = crate::mcp::expiry_from(c.expires_hours)?;
            crate::guard::may_outlive(s, p, expires)?;
            match password {
                Some("") => return Err(err(StatusCode::BAD_REQUEST, "set a first password for the new user")),
                Some(pw) => {
                    crate::api::add_user(s, p, &c.username, pw, &c.roles)?;
                }
                None => {
                    crate::api::add_invited_user(s, p, &c.username, &c.roles)?;
                }
            }
            let admin = p.who();
            if expires != 0 {
                s.store.set_user_expiry(&c.username, expires)?;
                s.store.audit(
                    &admin,
                    "user.expiry",
                    &c.username,
                    &format!("{}h", c.expires_hours.unwrap_or(0)),
                    now_ms(),
                );
            }
            // The admin who confirms the invite becomes the new person's upper approver. A
            // confirmer who is not an admin, or a direct change (an AI token is no person's
            // approver), leaves it unset: the default approvers decide until it is set.
            if password.is_some() {
                match crate::approvers::set_approvers(s, p, &c.username, &[admin]) {
                    Err(e) if e.0 != StatusCode::FORBIDDEN => return Err(e),
                    _ => {}
                }
            }
        }
        "change_user" => {
            let c: UserEdit = parse(payload)?;
            let roles = Some(c.roles.trim()).filter(|r| !r.is_empty());
            crate::api::change_user(s, p, &c.username, None, roles, c.disabled, c.expires_hours)?;
        }
        _ => return Err(err(StatusCode::BAD_REQUEST, "unknown proposal kind")),
    }
    Ok(())
}

/// `apply_change` (MCP): makes a change of the same kinds as a proposal directly, with the caller's
/// own permissions and the same checks (the kind's permission, nothing beyond the caller's own:
/// `guard`). An invited account gets no password: its person sets one from the invite link an
/// admin sends from Users in the Web UI.
pub fn apply_direct(s: &State, p: &Principal, kind: &str, payload: &Value) -> ApiResult<Value> {
    p.need(needs(kind))?;
    // Whose chain or account it is decides first: nobody changes their own or an admin's.
    match kind {
        "upper_approver" => {
            let c: UpperChange = parse(payload)?;
            crate::guard::may_set_approvers_of(s, p, c.principal.trim())?;
        }
        "change_user" => {
            let c: UserEdit = parse(payload)?;
            crate::guard::may_change_user(s, p, &c.username)?;
        }
        _ => {}
    }
    let summary = check(s, kind, payload)?;
    apply_kind(s, p, kind, payload, None)?;
    let mut v = json!({"applied": true, "kind": kind, "summary": summary});
    if kind == "invite_user" {
        v["note"] = json!("the account has no password yet: the person sets one from a one-time invite link (Users -> Send invite in the Web UI); it has no upper approver until one is set (upper_approver), so the default approvers decide for it");
    }
    Ok(v)
}

/// Confirms and applies a proposal with the confirming person's permissions.
pub fn apply(s: &State, p: &Principal, id: i64, note: &str, password: &str) -> ApiResult<Value> {
    let pr = get_one(s, id)?;
    may_confirm(p, &pr)?;
    let who = p.who();
    match apply_change(s, p, &pr, password) {
        Ok(()) => {
            finish(s, id, "applied", &who, note)?;
            s.store.audit(&who, "proposal.apply", &id.to_string(), &pr.summary, now_ms());
            crate::chat::proposal_changed(s, id);
            Ok(json!({"applied": true}))
        }
        Err(e) if e.0 == StatusCode::FORBIDDEN || e.1.contains("first password") => Err(e),
        Err(e) => {
            finish(s, id, "failed", &who, &e.1)?;
            s.store.audit(&who, "proposal.failed", &id.to_string(), &e.1, now_ms());
            crate::chat::proposal_changed(s, id);
            Err(e)
        }
    }
}

pub fn reject(s: &State, p: &Principal, id: i64, note: &str) -> ApiResult<Value> {
    let pr = get_one(s, id)?;
    may_confirm(p, &pr)?;
    let note = note.trim();
    if note.is_empty() {
        return Err(err(StatusCode::BAD_REQUEST, "a reason is required to reject"));
    }
    let who = p.who();
    finish(s, id, "rejected", &who, note)?;
    s.store.audit(&who, "proposal.reject", &id.to_string(), note, now_ms());
    crate::chat::proposal_changed(s, id);
    Ok(json!({"rejected": true}))
}

type S = AxState<Arc<State>>;

#[derive(Deserialize)]
struct DecideBody {
    #[serde(default)]
    note: String,
    /// First password, for an invite_user proposal.
    #[serde(default)]
    password: String,
}

pub fn routes() -> Router<Arc<State>> {
    Router::new()
        .route(
            "/api/proposals",
            get(|AxState(s): S, a: Auth| async move {
                let p: Principal = (&a).into();
                p.need("view")?;
                let rows: Vec<Value> = list(&s, false)?
                    .into_iter()
                    .map(|x| {
                        let can = x.status == "pending" && may_confirm(&p, &x).is_ok();
                        let mut v = serde_json::to_value(&x).unwrap_or_default();
                        v["can_decide"] = json!(can);
                        v
                    })
                    .collect();
                Ok::<_, crate::api::ApiError>(Json(json!({ "proposals": rows })))
            })
            .post(|AxState(s): S, a: Auth, Json(b): Json<ProposeBody>| async move {
                propose(&s, &(&a).into(), &b).map(Json)
            }),
        )
        .route(
            "/api/proposals/:id/apply",
            post(|AxState(s): S, a: Auth, Path(id): Path<i64>, Json(b): Json<DecideBody>| async move {
                apply(&s, &(&a).into(), id, &b.note, &b.password).map(Json)
            }),
        )
        .route(
            "/api/proposals/:id/reject",
            post(|AxState(s): S, a: Auth, Path(id): Path<i64>, Json(b): Json<DecideBody>| async move {
                reject(&s, &(&a).into(), id, &b.note).map(Json)
            }),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn u<T>(r: ApiResult<T>) -> T {
        r.unwrap_or_else(|e| panic!("{} {}", e.0, e.1))
    }

    #[test]
    fn invite_roles_may_be_a_string_or_a_list() {
        let a: InviteChange =
            serde_json::from_value(json!({"username": "u", "roles": ["operator", "supervisor"]})).unwrap();
        let b: InviteChange = serde_json::from_value(json!({"username": "u", "roles": "operator,supervisor"})).unwrap();
        let c: InviteChange = serde_json::from_value(json!({"username": "u"})).unwrap();
        assert_eq!(
            (a.roles.as_str(), b.roles.as_str(), c.roles.as_str()),
            ("operator,supervisor", "operator,supervisor", "")
        );
    }

    #[test]
    fn a_setup_token_proposes_and_a_person_confirms() {
        let s = State::for_test();
        s.store.create_user("boss", "x", "admin", 0).unwrap();
        s.store.create_user("kim", "x", "operator,supervisor", 0).unwrap();
        s.store.add_mcp_token("ai_setup", "h", "test-setup", "boss", 0).unwrap();
        let ai = Principal::for_test(&s, "ai_setup", "test-setup", true);
        let boss = Principal::for_test(&s, "boss", "admin", false);
        let kim = Principal::for_test(&s, "kim", "operator,supervisor", false);

        // ai-setup cannot change general settings directly; it proposes them.
        assert!(crate::approval::set_language(&s, &ai, "ko").is_err());
        // Bad proposals are refused up front.
        let bad = ProposeBody { kind: "settings".into(), payload: json!({"language": "xx"}), reason: String::new() };
        assert!(propose(&s, &ai, &bad).is_err());
        assert!(propose(&s, &kim, &bad).is_err(), "settings.propose needed");

        let body = ProposeBody { kind: "settings".into(), payload: json!({"language": "ko"}), reason: "team".into() };
        let id = u(propose(&s, &ai, &body))["proposal_id"].as_i64().unwrap();
        assert_eq!(crate::approval::content_language(&s), "en", "not applied yet");
        // A person without settings.manage cannot confirm.
        assert!(apply(&s, &kim, id, "", "").is_err());
        u(apply(&s, &boss, id, "ok", ""));
        assert_eq!(crate::approval::content_language(&s), "ko");
        assert!(apply(&s, &boss, id, "", "").is_err(), "already applied");

        // Widening what runs without approval in a group reaches the limits only through a person,
        // and the summary the person reads says so in words.
        let g = crate::groups::ActionGroup {
            name: "dev".into(),
            os: "linux".into(),
            description: String::new(),
            tags: vec![],
            created_by: "boss".into(),
            created_ms: 0,
            updated_ms: 0,
        };
        s.store.put_group(&g, true).unwrap();
        let lim = json!({"role": "operator", "limits": [{"action_group": "dev", "level": "warning"}]});
        let body = ProposeBody { kind: "role_limits".into(), payload: lim, reason: "lab".into() };
        let v = u(propose(&s, &ai, &body));
        let summary = v["summary"].as_str().unwrap();
        assert!(summary.contains("operator on dev: RUNS WITHOUT APPROVAL (and decides) up to warning"), "{summary}");
        let id = v["proposal_id"].as_i64().unwrap();
        s.store.add_mcp_token("ai_setup_2", "h2", "test-setup", "boss", 0).unwrap();
        let ai2 = Principal::for_test(&s, "ai_setup_2", "test-setup", true);
        assert_eq!(
            apply(&s, &ai2, id, "", "").unwrap_err().0,
            StatusCode::FORBIDDEN,
            "another token cannot confirm it"
        );
        let op = vec!["operator".to_string()];
        let dev = vec!["dev".to_string()];
        assert_eq!(crate::limits::effective(&s, &op, &dev).run, Some(actionbook::Severity::Minor));
        u(apply(&s, &boss, id, "ok", ""));
        assert_eq!(crate::limits::effective(&s, &op, &dev).run, Some(actionbook::Severity::Warning));

        // Upper approver: needs approvers.manage; the normal checks run on apply.
        let up = ProposeBody {
            kind: "upper_approver".into(),
            payload: json!({"principal": "kim", "approver": "boss"}),
            reason: String::new(),
        };
        let id = u(propose(&s, &ai, &up))["proposal_id"].as_i64().unwrap();
        u(apply(&s, &boss, id, "", ""));
        assert_eq!(crate::routing::upper(&s, "kim").as_deref(), Some("boss"));

        // Invite a temporary user: the confirming admin sets the first password.
        let inv = ProposeBody {
            kind: "invite_user".into(),
            payload: json!({"username": "contractor1", "roles": "operator", "expires_hours": 8}),
            reason: String::new(),
        };
        let id = u(propose(&s, &ai, &inv))["proposal_id"].as_i64().unwrap();
        assert!(apply(&s, &boss, id, "", "").is_err(), "password needed");
        assert_eq!(u(get_one(&s, id)).status, "pending");
        u(apply(&s, &boss, id, "", "Contractor-pass-1"));
        let c = s.store.user("contractor1").unwrap().unwrap();
        assert!(c.expires_ms > now_ms() && !c.expired(now_ms()));
        assert_eq!(
            crate::routing::upper(&s, "contractor1").as_deref(),
            Some("boss"),
            "the confirming admin is the upper approver"
        );

        // Change a user: roles and disable, confirmed by an admin.
        let ch = ProposeBody {
            kind: "change_user".into(),
            payload: json!({"username": "contractor1", "roles": ["operator", "supervisor"], "disabled": true}),
            reason: String::new(),
        };
        let r = u(propose(&s, &ai, &ch));
        let id = r["proposal_id"].as_i64().unwrap();
        u(apply(&s, &boss, id, "", ""));
        let c = s.store.user("contractor1").unwrap().unwrap();
        assert!(c.is_disabled_flag() && c.role.contains("supervisor"), "{} {}", c.is_disabled_flag(), c.role);
        let empty = ProposeBody {
            kind: "change_user".into(),
            payload: json!({"username": "contractor1"}),
            reason: String::new(),
        };
        assert!(propose(&s, &ai, &empty).is_err(), "nothing to change");

        // Rejection.
        let id = u(propose(&s, &ai, &body))["proposal_id"].as_i64().unwrap();
        // The proposer, usually an AI, acts on why: a rejection without it is refused.
        assert_eq!(reject(&s, &boss, id, " ").unwrap_err().0, StatusCode::BAD_REQUEST);
        assert!(list(&s, true).unwrap().iter().any(|x| x.id == id), "still pending");
        u(reject(&s, &boss, id, "no"));
        assert_eq!(u(get_one(&s, id)).status, "rejected");
    }
}
