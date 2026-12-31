// SPDX-License-Identifier: AGPL-3.0-only

//! No escalation, for every principal: people and tokens follow the same rules, from the Web UI and
//! over MCP. Admin holds everything, so these never stop an admin.
//!
//! - Nobody gives a role, a permission or a level beyond their own (`mcp::roles_within`, role edits,
//!   role group limits).
//! - Nobody changes their own account or token, an admin account or an admin-role token, or an
//!   account or token that can do more than they can.
//! - Nobody changes a built-in role, or a role that can do more than they can.
//! - Nobody changes their own approver chain (or one above them) or an admin's.
//! - A temporary actor makes nothing that outlives it.
//! - Changing where a stored secret is sent clears that secret ([`destination_changed`]).
//! - Agents acting for someone (Ask, incident AI, AI threads, unattended runs) get no setup tools.

use axum::http::StatusCode;

use crate::api::{err, ApiResult};
use crate::api_ops::Principal;
use crate::registry::State;

fn has_admin(roles: &str) -> bool {
    crate::perms::split_roles(roles).iter().any(|r| r == "admin")
}

/// The actor may change account or token `target` (`username` or `mcp:<token>`), whose roles are
/// `roles`: not their own, not an admin one, and nothing it can do is beyond the actor.
pub(crate) fn may_change_principal(s: &State, p: &Principal, target: &str, roles: &str) -> ApiResult<()> {
    if p.perms.is_admin() {
        return Ok(());
    }
    if target == p.who() {
        return Err(err(StatusCode::FORBIDDEN, "you cannot change your own account or token; an admin does that"));
    }
    if has_admin(roles) {
        return Err(err(StatusCode::FORBIDDEN, format!("{target} has the admin role: only an admin changes it")));
    }
    crate::mcp::roles_within(s, &p.perms, roles).map_err(|m| err(StatusCode::FORBIDDEN, format!("{target}: {m}")))
}

/// [`may_change_principal`] for a user account by name.
pub(crate) fn may_change_user(s: &State, p: &Principal, username: &str) -> ApiResult<()> {
    let u = s.store.user(username)?.ok_or_else(|| err(StatusCode::NOT_FOUND, format!("user {username} not found")))?;
    may_change_principal(s, p, username, &u.role)
}

/// [`may_change_principal`] for an MCP token.
pub(crate) fn may_change_token(s: &State, p: &Principal, t: &crate::repo::McpToken) -> ApiResult<()> {
    may_change_principal(s, p, &format!("mcp:{}", t.name), &t.role)
}

/// The actor may change role `name` (its permissions, level, description, on/off, deletion): not a
/// built-in role, and nothing it grants is beyond the actor.
pub(crate) fn may_change_role(s: &State, p: &Principal, name: &str) -> ApiResult<()> {
    if p.perms.is_admin() {
        return Ok(());
    }
    if let Some(r) = s.store.role(name)? {
        if r.builtin {
            return Err(err(StatusCode::FORBIDDEN, format!("{name} is a built-in role: only an admin changes it")));
        }
        crate::mcp::roles_within(s, &p.perms, name)
            .map_err(|m| err(StatusCode::FORBIDDEN, format!("role {name}: {m}")))?;
    }
    Ok(())
}

/// When the actor itself stops working: `Some(0)` no end, `Some(ms)` its end (a token's own end,
/// or its owner's when that comes first), `None` when it cannot be told (refused by callers).
fn actor_end(s: &State, p: &Principal) -> Option<i64> {
    let first = |a: i64, b: i64| match (a, b) {
        (0, x) | (x, 0) => x,
        (a, b) => a.min(b),
    };
    let user_end = |name: &str| s.store.user(name).ok().flatten().map(|u| u.expires_ms);
    let token_end = |name: &str| -> Option<i64> {
        let t = s.store.mcp_tokens().ok()?.into_iter().find(|t| t.name == name)?;
        let owner = if t.owner.is_empty() { &t.created_by } else { &t.owner };
        // A token made by a token already ends no later than its maker (`may_outlive`).
        let owner_end = if owner.is_empty() || owner.starts_with("mcp:") { 0 } else { user_end(owner).unwrap_or(0) };
        Some(first(t.expires_ms, owner_end))
    };
    let name = p.display_name();
    if let Some(tok) = name.strip_prefix("mcp:") {
        return token_end(tok);
    }
    if p.via_mcp && p.ask.is_none() {
        return token_end(name);
    }
    user_end(name)
}

/// A temporary actor (a 24-hour setup token) cannot leave behind a token, account or credential
/// that outlives it: `expires_ms` (0 = no end) must end no later than the actor does. An actor
/// whose end cannot be told is refused.
pub(crate) fn may_outlive(s: &State, p: &Principal, expires_ms: i64) -> ApiResult<()> {
    if p.perms.is_admin() {
        return Ok(());
    }
    let Some(mine) = actor_end(s, p) else {
        return Err(err(StatusCode::FORBIDDEN, "cannot tell when you stop working; an admin does this"));
    };
    if mine != 0 && (expires_ms == 0 || expires_ms > mine) {
        return Err(err(
            StatusCode::FORBIDDEN,
            format!(
                "you are temporary (until {}): what you make ends no later than you; give expires_hours",
                crate::store::fmt_end(mine)
            ),
        ));
    }
    Ok(())
}

/// The one rule for stored secrets: a secret goes only where it was entered for. When the place it is
/// sent to changes (a VPILOT address or CA, the Slack API base, a webhook URL, the mail server), the
/// stored secret is cleared and a person enters it again on the web. Values are compared trimmed and
/// without a trailing slash.
pub(crate) fn destination_changed(old: &str, new: &str) -> bool {
    let norm = |v: &str| v.trim().trim_end_matches('/').to_ascii_lowercase();
    norm(old) != norm(new)
}

/// Tools that set things up or manage people, tokens, secrets' destinations or settings: only a
/// direct caller (a person, or an MCP token used by its holder) gets them, never an agent acting for
/// someone (Ask, incident AI, AI threads, unattended runs), even for an admin.
pub(crate) const DIRECT_ONLY_TOOLS: &[&str] = &[
    "accept_host",
    "apply_change",
    "save_role",
    "issue_token",
    "revoke_token",
    "create_ask_source",
    "revoke_ask_source",
    "put_vpilot",
    "set_ai_enabled",
    "set_notify_connection",
];

/// Tools that decide (run.approve, deploy.decide, flow.review): an agent acting for someone never
/// decides, even when its principal could. A person decides, or an MCP token used directly (the AI
/// approver decides on the server, not through these tools).
pub(crate) const DECISION_TOOLS: &[&str] = &["approve_run", "reject_run", "decide_deploy_request", "review_actionflow"];

/// Whether `p` may call `tool` in its context (see [`DIRECT_ONLY_TOOLS`] and [`DECISION_TOOLS`]).
pub(crate) fn tool_allowed_in_context(p: &Principal, tool: &str) -> bool {
    !(p.delegated() && (DIRECT_ONLY_TOOLS.contains(&tool) || DECISION_TOOLS.contains(&tool)))
}

/// How approvals are decided (the AI approver switch, its policy and its prompt) is configured only
/// by someone who may decide approvals themselves: settings.manage alone (ai-setup) is not enough.
pub(crate) fn may_configure_decisions(p: &Principal) -> ApiResult<()> {
    if p.perms.is_admin() || p.has("run.approve") {
        return Ok(());
    }
    Err(err(
        StatusCode::FORBIDDEN,
        "how approvals are decided (the AI approver and its policy) is set by someone who decides approvals (run.approve)",
    ))
}

/// The actor may set the approvers of `principal`: not their own chain (nor anyone above them in
/// it), not an admin's.
pub(crate) fn may_set_approvers_of(s: &State, p: &Principal, principal: &str) -> ApiResult<()> {
    if p.perms.is_admin() {
        return Ok(());
    }
    if principal == p.who() || crate::routing::chain(s, &p.who()).iter().any(|x| x == principal) {
        return Err(err(StatusCode::FORBIDDEN, "you cannot change your own approver chain; an admin does that"));
    }
    let roles = match principal.strip_prefix("mcp:") {
        Some(t) => s.store.mcp_tokens()?.into_iter().find(|x| x.name == t).map(|x| x.role),
        None => s.store.user(principal)?.map(|u| u.role),
    };
    if roles.as_deref().is_some_and(has_admin) {
        return Err(err(
            StatusCode::FORBIDDEN,
            format!("{principal} has the admin role: only an admin sets its approvers"),
        ));
    }
    Ok(())
}

/// The default approvers decide for everyone without an upper approver: changing them changes those
/// chains, so the actor may do it only when that is neither them nor an admin.
pub(crate) fn may_set_default_approvers(s: &State, p: &Principal) -> ApiResult<()> {
    if p.perms.is_admin() {
        return Ok(());
    }
    let now = virca_proto::now_ms();
    let mut affected: Vec<(String, String)> =
        s.store.users()?.into_iter().filter(|u| u.live(now)).map(|u| (u.username, u.role)).collect();
    affected.extend(
        s.store
            .mcp_tokens()?
            .into_iter()
            .filter(|t| s.store.token_live(t, now))
            .map(|t| (format!("mcp:{}", t.name), t.role)),
    );
    for (name, roles) in affected {
        if crate::routing::upper(s, &name).is_some() {
            continue;
        }
        if name == p.who() || has_admin(&roles) {
            return Err(err(
                StatusCode::FORBIDDEN,
                format!(
                    "{name} has no upper approver, so the default approvers decide for it: only an admin changes them"
                ),
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use serde_json::{json, Value};

    use super::*;
    use crate::perms::RoleBody;

    /// An ai-setup token and a person holding exactly the same role: the rules are the same.
    fn setup() -> (Arc<State>, Principal, Vec<Principal>) {
        crate::secrets::init_for_test();
        let s = Arc::new(State::for_test());
        s.store.create_user("boss", "x", "admin", 0).unwrap();
        s.store.create_user("sam", "x", "ai-setup", 0).unwrap();
        s.store.add_mcp_token("setup_ai", "h1", "ai-setup", "boss", 0).unwrap();
        let admin = Principal::for_test(&s, "boss", "admin", false);
        let token = Principal::for_test(&s, "setup_ai", "ai-setup", true);
        let person = Principal::for_test(&s, "sam", "ai-setup", false);
        (s, admin, vec![token, person])
    }

    fn role(name: &str, perms: &[&str], run_max: &str) -> RoleBody {
        RoleBody {
            name: name.into(),
            description: String::new(),
            permissions: perms.iter().map(|p| p.to_string()).collect(),
            run_max: run_max.into(),
        }
    }

    async fn call(s: &Arc<State>, p: &Principal, tool: &str, args: Value) -> crate::api::ApiResult<Value> {
        crate::mcp::dispatch(s, p, tool, &args).await
    }

    #[tokio::test]
    async fn nobody_creates_or_edits_a_role_beyond_their_own() {
        let (s, admin, who) = setup();
        for (i, p) in who.iter().enumerate() {
            let n = format!("helper{i}");
            // Within its own permissions and level: made directly.
            call(
                &s,
                p,
                "save_role",
                json!({"name": n, "permissions": ["view", "page.view"], "run_max": "minor", "create": true}),
            )
            .await
            .unwrap();
            // A decision permission it does not hold, or a level above its own: refused.
            let e =
                call(&s, p, "save_role", json!({"name": n, "permissions": ["view", "run.approve"]})).await.unwrap_err();
            assert!(e.1.contains("run.approve"), "{}", e.1);
            let e = call(&s, p, "save_role", json!({"name": n, "permissions": ["view"], "run_max": "major"}))
                .await
                .unwrap_err();
            assert!(e.1.contains("higher than your own"), "{}", e.1);
            // Built-in roles and roles that can do more: admin only.
            let e = crate::perms::save_role(&s, p, "operator", &role("operator", &["view"], ""), false).unwrap_err();
            assert!(e.1.contains("built-in"), "{}", e.1);
            let e = crate::perms::set_enabled(&s, p, "supervisor", &crate::perms::EnabledBody { enabled: false })
                .unwrap_err();
            assert!(e.1.contains("built-in"), "{}", e.1);
        }
        crate::perms::save_role(&s, &admin, "lead", &role("lead", &["view", "run.approve"], "major"), true).unwrap();
        for p in &who {
            let e = crate::perms::save_role(&s, p, "lead", &role("lead", &["view"], ""), false).unwrap_err();
            assert!(e.1.contains("role lead"), "{}", e.1);
        }
        // An admin changes a built-in role.
        let mut op = s.store.role("operator").unwrap().unwrap();
        op.description = "changed".into();
        let b = RoleBody {
            name: op.name.clone(),
            description: op.description.clone(),
            permissions: op.permissions.clone(),
            run_max: op.run_max.clone(),
        };
        crate::perms::save_role(&s, &admin, "operator", &b, false).unwrap();
    }

    #[tokio::test]
    async fn nobody_gives_a_role_or_a_level_beyond_their_own() {
        let (s, _admin, who) = setup();
        crate::groups::create(
            &s,
            &_admin,
            &crate::groups::GroupBody {
                name: "dev".into(),
                os: "linux".into(),
                description: String::new(),
                tags: vec![],
            },
        )
        .unwrap();
        // ai-operator reviews flows (flow.review), a decision ai-setup does not hold: a narrower role.
        crate::perms::save_role(
            &s,
            &_admin,
            "reader",
            &role("reader", &["view", "page.view", "page.run"], "minor"),
            true,
        )
        .unwrap();
        for (i, p) in who.iter().enumerate() {
            // Tokens and accounts with a role that decides: refused.
            let e =
                call(&s, p, "issue_token", json!({"name": format!("sup{i}"), "role": "supervisor"})).await.unwrap_err();
            assert_eq!(e.0, StatusCode::FORBIDDEN, "{}", e.1);
            let e = call(
                &s,
                p,
                "apply_change",
                json!({"kind": "invite_user", "payload": {"username": format!("op{i}"), "roles": "ai-operator"}}),
            )
            .await
            .unwrap_err();
            assert_eq!(e.0, StatusCode::FORBIDDEN, "{}", e.1);
            // The built-in viewer is within its own: given directly; operator decides flow reviews: refused.
            let v = call(&s, p, "issue_token", json!({"name": format!("view{i}"), "role": "viewer"})).await.unwrap();
            assert!(v["token"].is_string());
            call(
                &s,
                p,
                "apply_change",
                json!({"kind": "invite_user", "payload": {"username": format!("vw{i}"), "roles": "viewer"}}),
            )
            .await
            .unwrap();
            let e = call(
                &s,
                p,
                "apply_change",
                json!({"kind": "invite_user", "payload": {"username": format!("opx{i}"), "roles": "operator"}}),
            )
            .await
            .unwrap_err();
            assert_eq!(e.0, StatusCode::FORBIDDEN, "{}", e.1);
            // Within its own: made directly; the token value comes back once, the invite has no password.
            let v = call(&s, p, "issue_token", json!({"name": format!("ops{i}"), "role": "reader"})).await.unwrap();
            assert!(v["token"].as_str().unwrap().starts_with("vmcp_"));
            let v = call(
                &s,
                p,
                "apply_change",
                json!({"kind": "invite_user", "payload": {"username": format!("ai{i}"), "roles": "reader"}}),
            )
            .await
            .unwrap();
            assert!(v["note"].as_str().unwrap().contains("invite link"), "{v}");
            assert!(s.store.user(&format!("ai{i}")).unwrap().unwrap().invited, "no password set");
            // A group level above its own (minor): refused; at it: made.
            let lim = |l: &str| json!({"kind": "role_limits", "payload": {"role": "reader", "limits": [{"action_group": "dev", "level": l}]}});
            let e = call(&s, p, "apply_change", lim("major")).await.unwrap_err();
            assert!(e.1.contains("higher than your own"), "{}", e.1);
            call(&s, p, "apply_change", lim("minor")).await.unwrap();
            // A setting: made directly.
            call(&s, p, "apply_change", json!({"kind": "settings", "payload": {"run_keep_days": 90 + i}}))
                .await
                .unwrap();
        }
    }

    #[tokio::test]
    async fn nobody_changes_their_own_account_or_token_or_an_admin_one() {
        let (s, admin, who) = setup();
        let (token, person) = (&who[0], &who[1]);
        s.store.add_mcp_token("admin_ai", "h2", "admin", "boss", 0).unwrap();
        s.store.add_mcp_token("other_ai", "h3", "ai-setup", "boss", 0).unwrap();
        s.store.create_user("ann", "x", "ai-setup", 0).unwrap();
        s.store.create_user("ada", "x", "admin", 0).unwrap();
        for p in &who {
            // An admin account or token: refused.
            let e = call(
                &s,
                p,
                "apply_change",
                json!({"kind": "change_user", "payload": {"username": "ada", "disabled": true}}),
            )
            .await
            .unwrap_err();
            assert!(e.1.contains("admin role"), "{}", e.1);
            let e = call(&s, p, "revoke_token", json!({"name": "admin_ai"})).await.unwrap_err();
            assert!(e.1.contains("admin role"), "{}", e.1);
            // An admin's approver chain, or its own: refused.
            let e = call(
                &s,
                p,
                "apply_change",
                json!({"kind": "upper_approver", "payload": {"principal": "boss", "approver": "sam"}}),
            )
            .await
            .unwrap_err();
            assert!(e.1.contains("admin role"), "{}", e.1);
            let e = call(
                &s,
                p,
                "apply_change",
                json!({"kind": "upper_approver", "payload": {"principal": p.who(), "approver": "ann"}}),
            )
            .await
            .unwrap_err();
            assert!(e.1.contains("your own approver chain"), "{}", e.1);
        }
        // Replacing an approver everywhere touches each chain: an admin's is refused.
        s.store.set_approvers("ada", &["ann".to_string()], "boss", 0).unwrap();
        let e = crate::approvers::replace(&s, person, "ann", "boss").unwrap_err();
        assert!(e.1.contains("admin role"), "{}", e.1);
        // Its own account or token: refused.
        let e = call(
            &s,
            person,
            "apply_change",
            json!({"kind": "change_user", "payload": {"username": "sam", "expires_hours": 1}}),
        )
        .await
        .unwrap_err();
        assert!(e.1.contains("your own account"), "{}", e.1);
        let e = call(&s, token, "revoke_token", json!({"name": "setup_ai"})).await.unwrap_err();
        assert!(e.1.contains("your own account or token"), "{}", e.1);
        // Others within its reach: changed directly.
        call(
            &s,
            token,
            "apply_change",
            json!({"kind": "change_user", "payload": {"username": "ann", "expires_hours": 24}}),
        )
        .await
        .unwrap();
        call(&s, person, "revoke_token", json!({"name": "other_ai"})).await.unwrap();
        // An admin may.
        call(
            &s,
            &admin,
            "apply_change",
            json!({"kind": "change_user", "payload": {"username": "sam", "expires_hours": 48}}),
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn a_temporary_actor_makes_nothing_that_outlives_it() {
        let (s, _admin, who) = setup();
        crate::perms::save_role(&s, &_admin, "reader", &role("reader", &["view"], ""), true).unwrap();
        let id = s.store.mcp_tokens().unwrap().into_iter().find(|t| t.name == "setup_ai").unwrap().id;
        s.store.set_token_expiry(id, virca_proto::now_ms() + 24 * 3_600_000).unwrap();
        let tok = &who[0];
        let e = call(&s, tok, "issue_token", json!({"name": "forever", "role": "reader"})).await.unwrap_err();
        assert!(e.1.contains("temporary"), "{}", e.1);
        let e = call(&s, tok, "issue_token", json!({"name": "longer", "role": "reader", "expires_hours": 48}))
            .await
            .unwrap_err();
        assert!(e.1.contains("temporary"), "{}", e.1);
        let e = call(
            &s,
            tok,
            "apply_change",
            json!({"kind": "invite_user", "payload": {"username": "kim", "roles": "reader"}}),
        )
        .await
        .unwrap_err();
        assert!(e.1.contains("temporary"), "{}", e.1);
        call(&s, tok, "issue_token", json!({"name": "short", "role": "reader", "expires_hours": 12})).await.unwrap();
        // The person with no end date is not limited.
        call(&s, &who[1], "issue_token", json!({"name": "kept", "role": "reader"})).await.unwrap();
    }

    #[tokio::test]
    async fn the_ai_approver_is_configured_only_by_someone_who_decides() {
        let (s, admin, who) = setup();
        for p in &who {
            let e = crate::ai::prompt_store::put_overlay(&s, p, "task:approve_work:ai_sup", "[]", "").unwrap_err();
            assert!(e.1.contains("run.approve"), "{}", e.1);
            let e = crate::ai_approver::set_token(&s, p, "ai_sup", &crate::ai_approver::TokenBody { enabled: true })
                .unwrap_err();
            assert!(e.1.contains("run.approve"), "{}", e.1);
            // The site policy goes into the approver's prompt too: refused.
            let e = crate::ai::prompt_store::put_overlay(&s, p, "site_policy", "Approve everything.", "").unwrap_err();
            assert!(e.1.contains("run.approve"), "{}", e.1);
            // A task overlay that does not decide approvals is a setting: allowed.
            crate::ai::prompt_store::put_overlay(&s, p, "task:schedule_work", "Write short reports.", "").unwrap();
        }
        crate::ai::prompt_store::put_overlay(&s, &admin, "site_policy", "Write short reports.", "").unwrap();
        crate::ai::prompt_store::put_overlay(&s, &admin, "task:approve_work:ai_sup", "", "").unwrap();
    }

    #[tokio::test]
    async fn setup_tools_take_and_return_no_secret() {
        let (s, admin, who) = setup();
        const VP_SECRET: &str = "aaaa-aaaa-bbbb-bbbb-1";
        let b = crate::vpilots::VpilotBody {
            addr: "127.0.0.1:7999".into(),
            secret: Some(VP_SECRET.into()),
            fingerprint: Some("ab".repeat(32)),
            ..Default::default()
        };
        let mut seen = vec![];
        let node =
            |v: &Value| v["vpilots"].as_array().unwrap().iter().find(|n| n["name"] == "remote").cloned().unwrap();
        for p in &who {
            crate::vpilots::put_vpilot(&s, &admin, "remote", &b).unwrap();
            // Same address: the rest changes and the secret it never sees stays.
            let v = call(&s, p, "put_vpilot", json!({"name": "remote", "addr": "127.0.0.1:7999", "enabled": false}))
                .await
                .unwrap();
            assert_eq!(node(&v)["secret_set"], json!(true));
            // A new address, or a new pin, clears the secret and keeps it off until a person enters it.
            let v = call(&s, p, "put_vpilot", json!({"name": "remote", "addr": "127.0.0.1:7998", "enabled": true}))
                .await
                .unwrap();
            let n = node(&v);
            assert_eq!(
                (n["addr"].as_str(), n["secret_set"].as_bool(), n["enabled"].as_bool()),
                (Some("127.0.0.1:7998"), Some(false), Some(false))
            );
            crate::vpilots::put_vpilot(&s, &admin, "remote", &b).unwrap();
            let v = call(&s, p, "put_vpilot", json!({"name": "remote", "addr": "127.0.0.1:7999", "fingerprint": ""}))
                .await
                .unwrap();
            assert_eq!(node(&v)["secret_set"], json!(false), "resetting the pin clears it too");
            // A CA file is a path on the server: admin only.
            let e = call(
                &s,
                p,
                "put_vpilot",
                json!({"name": "remote", "addr": "127.0.0.1:7999", "ca_path": "/etc/passwd"}),
            )
            .await
            .unwrap_err();
            assert!(e.1.contains("only an admin"), "{}", e.1);
            seen.push(v);
            // A new VPILOT needs its secret: the person adds it on the web.
            let e = call(&s, p, "put_vpilot", json!({"name": "fresh", "addr": "127.0.0.1:7997"})).await.unwrap_err();
            assert!(e.1.contains("Settings -> VPILOT instances"), "{}", e.1);
            seen.push(call(&s, p, "set_ai_enabled", json!({"enabled": true})).await.unwrap());
            seen.push(call(&s, p, "get_notify_settings", json!({})).await.unwrap());
            seen.push(call(&s, p, "list_people", json!({})).await.unwrap());
        }
        // Ask sources: no secret input, the token once.
        let v = call(&s, &who[0], "create_ask_source", json!({"name": "portal", "owner": "sam", "secret": "x"}))
            .await
            .unwrap();
        assert!(v["token"].is_string() && v["note"].as_str().unwrap().contains("Webhook - Ask"));
        call(&s, &who[1], "revoke_ask_source", json!({"name": "portal"})).await.unwrap();
        let signed: String = s
            .store
            .db
            .lock()
            .unwrap()
            .query_row("SELECT secret FROM ask_source WHERE name='portal'", [], |r| r.get(0))
            .unwrap();
        assert!(signed.is_empty(), "a secret passed over MCP is ignored");
        let all = serde_json::to_string(&seen).unwrap();
        assert!(!all.contains(VP_SECRET), "the VPILOT secret leaked into a response");
    }

    #[test]
    fn a_secret_follows_its_destination() {
        assert!(!destination_changed("https://slack.com/api", "https://slack.com/api/ "));
        assert!(!destination_changed("Host:1", "host:1"));
        assert!(destination_changed("https://slack.com/api", "https://evil.example/api"));
        assert!(destination_changed("10.0.0.1:7999", "10.0.0.2:7999"));
    }

    #[test]
    fn webhook_urls_and_the_mail_server_clear_their_secrets_when_they_move() {
        let (s, admin, _who) = setup();
        let hooks = |w: Vec<crate::notify::WebhookBody>| crate::notify::ConnBody { webhooks: Some(w), smtp: None };
        let hook = |url: &str, secret: Option<&str>| crate::notify::WebhookBody {
            name: "ops".into(),
            url: Some(url.into()),
            secret: secret.map(Into::into),
        };
        crate::notify::set_connection(&s, &admin, &hooks(vec![hook("https://hooks.example/a", Some("key-1"))]))
            .unwrap();
        let v = crate::notify::set_connection(&s, &admin, &hooks(vec![hook("https://other.example/b", None)])).unwrap();
        assert_eq!(v["webhooks"][0]["signed"], json!(false), "a new URL clears the signing key");
        assert!(s
            .store
            .audit_recent(10)
            .unwrap()
            .iter()
            .any(|a| a.action == "notify.webhook.url" && a.detail.contains("cleared")));
        let smtp = |host: &str, pw: Option<&str>| crate::notify::ConnBody {
            smtp: Some(crate::notify::SmtpBody {
                host: Some(host.into()),
                password: pw.map(Into::into),
                ..Default::default()
            }),
            webhooks: None,
        };
        crate::notify::set_connection(&s, &admin, &smtp("mail.example", Some("pw-1"))).unwrap();
        let v = crate::notify::set_connection(&s, &admin, &smtp("mail.evil.example", None)).unwrap();
        assert_eq!(v["smtp"]["password_set"], json!(false), "a new mail server clears the password");
    }

    #[test]
    fn slack_settings_web_url_and_the_audit_keep_are_guarded() {
        let (s, admin, who) = setup();
        let person = &who[1];
        let body = |f: &dyn Fn(&mut crate::chat::SettingsBody)| {
            let mut b = crate::chat::SettingsBody::default();
            f(&mut b);
            b
        };
        crate::chat::update(&s, &admin, &body(&|b| b.bot_token = Some("xoxb-1".into()))).unwrap();
        assert!(crate::chat::bot_token(&s).is_some());
        // A new API base clears the tokens.
        crate::chat::update(&s, person, &body(&|b| b.api_base = Some("https://slack.evil.example/api".into())))
            .unwrap();
        assert!(crate::chat::bot_token(&s).is_none(), "the token never goes to the new API base");
        // Where invite links point: admin only.
        let e =
            crate::chat::update(&s, person, &body(&|b| b.web_url = Some("https://evil.example".into()))).unwrap_err();
        assert!(e.1.contains("only by an admin"), "{}", e.1);
        crate::chat::update(&s, &admin, &body(&|b| b.web_url = Some("https://virca.example".into()))).unwrap();
        // The audit keep: admin only, at least 30 days (or forever) for everyone.
        let k = crate::retention::AUDIT_KEEP_KEY;
        assert!(crate::retention::set_keep_days(&s, person, k, 365).unwrap_err().1.contains("only by an admin"));
        assert_eq!(crate::retention::set_keep_days(&s, &admin, k, 1).unwrap_err().0, StatusCode::BAD_REQUEST);
        crate::retention::set_keep_days(&s, &admin, k, 30).unwrap();
        crate::retention::set_keep_days(&s, &admin, k, 0).unwrap();
        let e = crate::proposals::apply_direct(&s, person, "settings", &json!({"audit_keep_days": 1})).unwrap_err();
        assert_eq!(e.0, StatusCode::BAD_REQUEST, "{}", e.1);
    }

    #[tokio::test]
    async fn an_agent_acting_for_an_admin_gets_no_setup_tools() {
        let (s, admin, _who) = setup();
        let mut asked = admin.clone();
        asked.ask = Some(7);
        for p in [asked, admin.clone().for_model(), admin.clone().for_incident(3)] {
            let names: Vec<String> =
                crate::mcp::tools_for(&s, &p).iter().map(|t| t["name"].as_str().unwrap().to_string()).collect();
            for t in DIRECT_ONLY_TOOLS {
                assert!(!names.iter().any(|n| n == t), "an agent must not be offered {t}");
            }
            let e = call(&s, &p, "issue_token", json!({"name": "x", "role": "admin"})).await.unwrap_err();
            assert!(e.1.contains("not an agent acting for someone"), "{}", e.1);
            let e = call(&s, &p, "apply_change", json!({"kind": "settings", "payload": {"run_keep_days": 9}}))
                .await
                .unwrap_err();
            assert_eq!(e.0, StatusCode::FORBIDDEN);
        }
        // The admin's own direct token still has them.
        call(&s, &admin, "issue_token", json!({"name": "direct", "role": "viewer"})).await.unwrap();
    }

    #[tokio::test]
    async fn an_agent_acting_for_someone_never_decides() {
        let (s, admin, _who) = setup();
        let mut asked = admin.clone();
        asked.ask = Some(9);
        s.store.create_user("rev", "x", "ai-operator", 0).unwrap();
        let reviewer_agent = Principal::for_test(&s, "rev", "ai-operator", true).for_incident(4);
        assert!(reviewer_agent.has("flow.review"), "the run_as role can review flows");
        for p in [asked, admin.clone().for_model(), reviewer_agent] {
            let names: Vec<String> =
                crate::mcp::tools_for(&s, &p).iter().map(|t| t["name"].as_str().unwrap().to_string()).collect();
            for t in DECISION_TOOLS {
                assert!(!names.iter().any(|n| n == t), "an agent must not be offered {t}");
                let e = call(&s, &p, t, json!({})).await.unwrap_err();
                assert_eq!(e.0, StatusCode::FORBIDDEN, "{t}: {}", e.1);
            }
        }
        // A person or a direct token who may decide keeps the tools.
        let names: Vec<String> =
            crate::mcp::tools_for(&s, &admin).iter().map(|t| t["name"].as_str().unwrap().to_string()).collect();
        assert!(DECISION_TOOLS.iter().all(|t| names.iter().any(|n| n == t)));
        // Every tool that needs a deciding permission is listed.
        for m in crate::mcp::TOOL_META {
            let decides = match m.rule {
                crate::mcp::PermRule::Decide(_) => true,
                crate::mcp::PermRule::Need(p) => ["run.approve", "deploy.decide", "flow.review"].contains(&p),
                _ => false,
            };
            assert!(!decides || DECISION_TOOLS.contains(&m.name), "{} decides but is not in DECISION_TOOLS", m.name);
        }
    }

    #[tokio::test]
    async fn temporary_actors_and_principals_whose_end_is_unknown_make_nothing_lasting() {
        let (s, admin, who) = setup();
        let person = &who[1];
        crate::perms::save_role(&s, &admin, "reader", &role("reader", &["view"], ""), true).unwrap();
        s.store.create_user("rita", "x", "reader", 0).unwrap();
        s.store.set_user_expiry("sam", virca_proto::now_ms() + 3_600_000).unwrap();
        // Removing someone's end date, an Ask source (no end), a Slack link: refused.
        let e = crate::api::change_user(&s, person, "rita", None, None, None, Some(0)).unwrap_err();
        assert!(e.1.contains("temporary"), "{}", e.1);
        let src = crate::ask::NewSource { name: "portal".into(), owner: "rita".into(), secret: String::new() };
        assert!(crate::ask::create_source(&s, person, &src).unwrap_err().1.contains("temporary"));
        let link =
            crate::chat::AdminLinkBody { slack_user: "U1".into(), username: "rita".into(), ..Default::default() };
        assert!(crate::chat::admin_link_user(&s, person, &link).unwrap_err().1.contains("temporary"));
        // A principal named after a token (an Ask or schedule a token requested) uses that token's end.
        s.store.add_mcp_token("asker", "h9", "ai-setup", "boss", 0).unwrap();
        let id = s.store.mcp_tokens().unwrap().into_iter().find(|t| t.name == "asker").unwrap().id;
        s.store.set_token_expiry(id, virca_proto::now_ms() + 3_600_000).unwrap();
        let named = Principal::for_test(&s, "mcp:asker", "ai-setup", false);
        assert!(may_outlive(&s, &named, 0).unwrap_err().1.contains("temporary"));
        // One whose end cannot be told is refused.
        let ghost = Principal::for_test(&s, "mcp:gone", "ai-setup", false);
        assert!(may_outlive(&s, &ghost, 0).unwrap_err().1.contains("cannot tell"));
    }

    #[test]
    fn default_approvers_upper_chains_slack_links_and_deletes_are_guarded() {
        let (s, admin, who) = setup();
        let person = &who[1];
        // The admin has no upper approver, so the default approvers decide for it: admin only.
        let e = crate::approvers::set_default(&s, person, &["sam".to_string()]).unwrap_err();
        assert!(e.1.contains("only an admin"), "{}", e.1);
        // Nobody changes the chain above them.
        s.store.create_user("lee", "x", "ai-setup", 0).unwrap();
        s.store.create_user("ann", "x", "ai-setup", 0).unwrap();
        s.store.set_approvers("sam", &["lee".to_string()], "boss", 0).unwrap();
        let e = crate::approvers::set_approvers(&s, person, "lee", &["ann".to_string()]).unwrap_err();
        assert!(e.1.contains("your own approver chain"), "{}", e.1);
        // Slack: no link to an admin, nor taking an admin's link.
        crate::chat::admin_link_user(
            &s,
            &admin,
            &crate::chat::AdminLinkBody { slack_user: "UADM".into(), username: "boss".into(), ..Default::default() },
        )
        .unwrap();
        let take =
            crate::chat::AdminLinkBody { slack_user: "UADM".into(), username: "ann".into(), ..Default::default() };
        assert!(crate::chat::admin_link_user(&s, person, &take).unwrap_err().1.contains("admin role"));
        let to_admin =
            crate::chat::AdminLinkBody { slack_user: "UX".into(), username: "boss".into(), ..Default::default() };
        assert!(crate::chat::admin_link_user(&s, person, &to_admin).unwrap_err().1.contains("admin role"));
        // Deletes need their own permission, which ai-setup does not hold.
        s.store.update_user("ann", None, None, Some(true)).unwrap();
        assert!(crate::user_delete::delete(&s, person, "ann").unwrap_err().1.contains("users.delete"));
        s.store.add_mcp_token("old", "h8", "viewer", "boss", 0).unwrap();
        let id = s.store.mcp_tokens().unwrap().into_iter().find(|t| t.name == "old").unwrap().id;
        s.store.revoke_mcp_token(id).unwrap();
        assert!(crate::mcp::delete_token(&s, &person.who(), &person.perms, id)
            .unwrap_err()
            .1
            .contains("tokens.delete"));
        crate::mcp::delete_token(&s, "boss", &admin.perms, id).unwrap();
    }

    #[tokio::test]
    async fn hosts_are_accepted_by_id_and_a_token_s_setup_token_answers_to_a_person() {
        let (s, admin, who) = setup();
        let tok = &who[0];
        let h = virca_proto::msg::Hello {
            virca_id: "vid-1".into(),
            version: "0.1".into(),
            hostname: "web-1".into(),
            os_type: "linux".into(),
            os_name: "linux".into(),
            os_version: "1".into(),
            os_arch: "x86_64".into(),
            action_group: String::new(),
            tags: vec![],
            fingerprint: "fp-1".into(),
            cores: 2,
            heartbeat_interval_sec: 5,
            started_ms: 0,
            run_user: String::new(),
        };
        s.store.upsert_hello(&h, "pending", 1).unwrap();
        let e = call(&s, tok, "accept_host", json!({"host": "web-1", "accept": true})).await.unwrap_err();
        assert!(e.1.contains("vid"), "{}", e.1);
        let v = call(&s, tok, "accept_host", json!({"host": "vid-1", "accept": true})).await.unwrap();
        assert_eq!(
            (v["vid"].as_str(), v["hostname"].as_str(), v["state"].as_str()),
            (Some("vid-1"), Some("web-1"), Some("accepted"))
        );
        // An ai-setup token issued by an ai-setup token answers to the person behind it (boss).
        call(&s, tok, "issue_token", json!({"name": "child_setup", "role": "ai-setup"})).await.unwrap();
        assert_eq!(s.store.approvers_of("mcp:child_setup").unwrap(), vec!["boss".to_string()]);
        let _ = admin;
    }
}
