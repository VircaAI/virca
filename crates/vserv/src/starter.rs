// SPDX-License-Identifier: AGPL-3.0-only

//! Starter accounts: the default people and MCP tokens an admin can create in one step (nothing
//! is created at first start). Idempotent per name: an existing account is skipped and reported.
//! People get the approver chain operman -> superman -> admin through the approver chain; the
//! ai-supervisor token is listed as an AI approver with its switch off.

use std::sync::Arc;

use axum::extract::State as AxState;
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::api::{err, ApiResult, Auth};
use crate::api_ops::Principal;
use crate::registry::State;
use virca_proto::now_ms;

/// (name, role, person?)
pub const ACCOUNTS: [(&str, &str, bool); 5] = [
    ("superman", "supervisor", true),
    ("operman", "operator", true),
    ("ai_superman", "ai-supervisor", false),
    ("ai_operman", "ai-operator", false),
    ("ai_setman", "ai-setup", false),
];

/// The upper approver each starter person gets: operman -> superman -> admin.
const LINE: [(&str, &str); 2] = [("operman", "superman"), ("superman", "admin")];

fn exists(s: &State, name: &str, person: bool) -> anyhow::Result<bool> {
    Ok(if person { s.store.user(name)?.is_some() } else { s.store.mcp_tokens()?.iter().any(|t| t.name == name) })
}

fn need_admin(p: &Principal) -> ApiResult<()> {
    if !p.perms.is_admin() {
        return Err(err(StatusCode::FORBIDDEN, "starter accounts are created by an admin"));
    }
    Ok(())
}

/// `GET /api/starter-accounts`: the five accounts and whether each exists.
pub fn view(s: &State, p: &Principal) -> ApiResult<Value> {
    need_admin(p)?;
    let mut rows = vec![];
    for (name, role, person) in ACCOUNTS {
        rows.push(json!({"name": name, "role": role, "kind": if person { "person" } else { "token" },
                         "exists": exists(s, name, person)?}));
    }
    Ok(json!({"accounts": rows}))
}

#[derive(Deserialize, Default)]
pub struct CreateBody {
    /// The starter names to create (others are left alone).
    pub names: Vec<String>,
    /// Passwords of the people among `names`.
    #[serde(default)]
    pub passwords: std::collections::HashMap<String, String>,
}

/// `POST /api/starter-accounts`: creates the chosen accounts that do not exist yet. Token values are
/// returned once. Every account is audited as usual, and the whole step as `starter.accounts`.
pub fn create(s: &State, p: &Principal, b: &CreateBody) -> ApiResult<Value> {
    need_admin(p)?;
    let chosen: Vec<_> = ACCOUNTS.iter().filter(|(n, _, _)| b.names.iter().any(|x| x == n)).collect();
    if chosen.len() != b.names.len() {
        return Err(err(StatusCode::BAD_REQUEST, "unknown starter account name"));
    }
    // Check every password first, so a bad one creates nothing.
    for (name, _, person) in &chosen {
        if *person && !exists(s, name, true)? {
            let Some(pw) = b.passwords.get(*name).filter(|p| !p.is_empty()) else {
                return Err(err(StatusCode::BAD_REQUEST, format!("{name} needs a password")));
            };
            s.auth.policy.check(pw).map_err(|m| err(StatusCode::BAD_REQUEST, format!("{name}: {m}")))?;
        }
    }
    let (mut created, mut skipped, mut tokens) = (vec![], vec![], vec![]);
    for (name, role, person) in chosen {
        if exists(s, name, *person)? {
            skipped.push(*name);
            continue;
        }
        if *person {
            let Some(pw) = b.passwords.get(*name).filter(|p| !p.is_empty()) else {
                return Err(err(StatusCode::BAD_REQUEST, format!("{name} needs a password")));
            };
            crate::api::add_user(s, p, name, pw, role)?;
        } else {
            let t = crate::mcp::issue_token(
                s,
                p,
                &crate::mcp::NewToken { name: name.to_string(), role: role.to_string(), expires_hours: None },
            )?;
            tokens.push(t);
            if *role == crate::ai_approver::ROLE {
                // Listed on the AI approver page, switched off until an admin turns it on.
                crate::ai_approver::set_token(s, p, name, &crate::ai_approver::TokenBody { enabled: false })?;
            }
        }
        created.push(*name);
    }
    // The approver chain, for starter people that have no upper approver yet.
    let mut line = vec![];
    for (who, up) in LINE {
        let up_ok = up == "admin" || s.store.user(up)?.is_some();
        if s.store.user(who)?.is_some() && up_ok && s.store.approvers_of(who)?.is_empty() {
            crate::approvers::set_approvers(s, p, who, &[up.to_string()])?;
            line.push(format!("{who} -> {up}"));
        }
    }
    s.store.audit(
        &p.who(),
        "starter.accounts",
        "starter",
        &format!("created [{}] skipped [{}] line [{}]", created.join(", "), skipped.join(", "), line.join(", ")),
        now_ms(),
    );
    Ok(json!({"created": created, "skipped": skipped, "tokens": tokens, "line": line}))
}

type S = AxState<Arc<State>>;

pub fn routes() -> Router<Arc<State>> {
    Router::new().route(
        "/api/starter-accounts",
        get(|AxState(s): S, a: Auth| async move { view(&s, &(&a).into()).map(Json) }).post(
            |AxState(s): S, a: Auth, Json(b): Json<CreateBody>| async move { create(&s, &(&a).into(), &b).map(Json) },
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A request for `names`; with `with_passwords`, both people get the same generated password.
    fn body(names: &[&str], with_passwords: bool) -> CreateBody {
        let pw = crate::auth::token(16);
        let passwords = if with_passwords {
            ["superman", "operman"].map(|n| (n.to_string(), pw.clone())).into()
        } else {
            Default::default()
        };
        CreateBody { names: names.iter().map(|n| n.to_string()).collect(), passwords }
    }

    #[tokio::test]
    async fn admin_creates_the_starter_accounts_once_with_their_upper_approvers() {
        let s = State::for_test();
        s.store.create_user("admin", "x", "admin", 0).unwrap();
        let admin = Principal::for_test(&s, "admin", "admin", false);
        let all: Vec<&str> = ACCOUNTS.iter().map(|a| a.0).collect();
        let r = create(&s, &admin, &body(&all, true)).unwrap();
        assert_eq!(r["created"].as_array().unwrap().len(), 5, "{r}");
        assert_eq!(r["tokens"].as_array().unwrap().len(), 3);
        assert!(r["tokens"][0]["token"].as_str().unwrap().starts_with("vmcp_"));
        assert_eq!(s.store.user("superman").unwrap().unwrap().role, "supervisor");
        assert_eq!(s.store.user("operman").unwrap().unwrap().role, "operator");
        assert_eq!(s.store.approvers_of("operman").unwrap(), vec!["superman"]);
        assert_eq!(s.store.approvers_of("superman").unwrap(), vec!["admin"]);
        // ai_superman is listed as an AI approver, switched off.
        assert_eq!(s.store.setting(&crate::ai_approver::on_key("ai_superman")).unwrap().as_deref(), Some("false"));
        assert!(!crate::ai_approver::is_on(&s, "ai_superman"));
        // Again: everything exists, nothing is created.
        let again = create(&s, &admin, &body(&all, true)).unwrap();
        assert_eq!((again["created"].as_array().unwrap().len(), again["skipped"].as_array().unwrap().len()), (0, 5));
        assert!(view(&s, &admin).unwrap()["accounts"].as_array().unwrap().iter().all(|a| a["exists"] == true));
        assert!(s.store.audit_recent(50).unwrap().iter().any(|e| e.action == "starter.accounts"));
    }

    #[tokio::test]
    async fn only_admin_and_people_need_a_password_and_a_subset_can_be_skipped() {
        let s = State::for_test();
        s.store.create_user("admin", "x", "admin", 0).unwrap();
        s.store.create_user("lee", "x", "supervisor", 0).unwrap();
        let admin = Principal::for_test(&s, "admin", "admin", false);
        let lee = Principal::for_test(&s, "lee", "supervisor", false);
        assert!(view(&s, &lee).is_err() && create(&s, &lee, &body(&["ai_operman"], false)).is_err());
        assert!(create(&s, &admin, &body(&["superman", "ai_operman"], false)).is_err(), "a person needs a password");
        assert!(s.store.mcp_tokens().unwrap().is_empty(), "a refused request creates nothing");
        assert!(create(&s, &admin, &body(&["nobody"], false)).is_err());
        let r = create(&s, &admin, &body(&["ai_operman"], false)).unwrap();
        assert_eq!(r["created"], json!(["ai_operman"]));
        assert!(s.store.user("superman").unwrap().is_none());
    }
}
