// SPDX-License-Identifier: AGPL-3.0-only

//! Role levels, the whole approval rule: each role has one level (`run_max`), a default plus
//! optional overrides per action group. A holder's own run at or below the level for its targets
//! starts without approval; above it, it is sent for approval. As an upper approver, a holder
//! (with run.approve) decides requests at or below that level for their targets; above it the
//! request goes further up the chain. A principal with several roles gets the most permissive
//! role; a run on several groups gets the strictest group. A host outside any group uses the
//! role default.

use std::collections::BTreeSet;
use std::sync::Arc;

use actionbook::Severity;
use axum::extract::{Path, State as AxState};
use axum::http::StatusCode;
use axum::routing::put;
use axum::{Json, Router};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use virca_proto::now_ms;

use crate::api::{err, ApiResult, Auth};
use crate::api_ops::Principal;
use crate::registry::State;

pub const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS role_group_limit (
  role         TEXT NOT NULL,
  action_group TEXT NOT NULL,
  level        TEXT NOT NULL,     -- a severity, or '' = none
  updated_by   TEXT NOT NULL DEFAULT '',
  updated_ms   INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (role, action_group)
);
";

/// One role's level for one action group (a severity, or "" for none).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct GroupLimit {
    pub action_group: String,
    #[serde(default)]
    pub level: String,
}

/// The level that applies to a principal on a set of target groups, as what it runs without
/// approval (`run`) and what it decides as an approver (`decide`): the same level.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Limits {
    /// At or below: runs start without approval. `None`: every run needs approval.
    pub run: Option<Severity>,
    /// At or below: may approve or reject (with run.approve). Always equal to `run`.
    pub decide: Option<Severity>,
}

fn sev(v: &str) -> Option<Severity> {
    Severity::parse(v)
}

pub fn overrides_in(db: &Connection, role: &str) -> rusqlite::Result<Vec<GroupLimit>> {
    let mut st = db.prepare("SELECT action_group, level FROM role_group_limit WHERE role=?1 ORDER BY action_group")?;
    let rows = st.query_map([role], |r| Ok(GroupLimit { action_group: r.get(0)?, level: r.get(1)? }))?;
    rows.collect()
}

/// One role's level on one group (`None`: no group, the default).
fn role_level_in(db: &Connection, role: &str, group: Option<&str>) -> Option<Severity> {
    if let Some(g) = group.filter(|g| !g.is_empty()) {
        let o: Option<String> = db
            .query_row("SELECT level FROM role_group_limit WHERE role=?1 AND action_group=?2", params![role, g], |r| {
                r.get(0)
            })
            .optional()
            .ok()
            .flatten();
        if let Some(l) = o {
            return sev(&l);
        }
    }
    db.query_row("SELECT run_max FROM role_def WHERE name=?1", [role], |r| r.get::<_, String>(0))
        .optional()
        .ok()
        .flatten()
        .and_then(|v| sev(&v))
}

/// The limits of `roles` on `groups`: per group the most permissive role, then the strictest
/// group. No groups (or only hosts outside any group) means the role defaults.
pub fn effective_in(db: &Connection, roles: &[String], groups: &[String]) -> Limits {
    let gs: BTreeSet<Option<&str>> = if groups.is_empty() {
        BTreeSet::from([None])
    } else {
        groups.iter().map(|g| Some(g.as_str()).filter(|g| !g.is_empty())).collect()
    };
    let mut out: Option<Option<Severity>> = None;
    for g in gs {
        let best = roles.iter().map(|r| role_level_in(db, r, g)).max().flatten();
        out = Some(match out {
            None => best,
            Some(o) => o.min(best),
        });
    }
    let level = out.flatten();
    Limits { run: level, decide: level }
}

pub fn effective(s: &State, roles: &[String], groups: &[String]) -> Limits {
    effective_in(&s.store.db.lock().unwrap(), roles, groups)
}

/// The action groups of target hosts (vids or hostnames); a host outside any group gives "".
pub fn groups_of_hosts(s: &State, hosts: &[String]) -> Vec<String> {
    let db = s.store.db.lock().unwrap();
    let mut out = BTreeSet::new();
    for h in hosts.iter().map(|h| h.trim()).filter(|h| !h.is_empty()) {
        let g: Option<String> = db
            .query_row("SELECT action_group FROM host WHERE virca_id=?1 OR hostname=?1", [h], |r| r.get(0))
            .optional()
            .ok()
            .flatten();
        out.insert(g.unwrap_or_default());
    }
    out.into_iter().collect()
}

/// Whether a run of `sev` by `p` on `groups` needs approval: above the run limit.
pub fn needs_approval(s: &State, p: &crate::perms::Perms, sev: Severity, groups: &[String]) -> bool {
    effective(s, &p.roles, groups).run.is_none_or(|m| sev > m)
}

/// Whether `p` holds `perm` (run.approve, deploy.decide, flow.review) with a decide limit on
/// `groups` that covers `sev`.
pub fn decides(s: &State, p: &crate::perms::Perms, perm: &str, sev: Severity, groups: &[String]) -> bool {
    p.has(perm) && effective(s, &p.roles, groups).decide.is_some_and(|m| m >= sev)
}

/// Role-to-groups summary for an action group: which roles override it, and how.
pub fn for_group(s: &State, group: &str) -> anyhow::Result<Vec<Value>> {
    let db = s.store.db.lock().unwrap();
    let mut st = db.prepare("SELECT role, level FROM role_group_limit WHERE action_group=?1 ORDER BY role")?;
    let rows =
        st.query_map([group], |r| Ok(json!({"role": r.get::<_, String>(0)?, "level": r.get::<_, String>(1)?})))?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// Deletes a group's overrides (the group is being deleted); returns how many.
pub fn delete_group(s: &State, group: &str) -> anyhow::Result<usize> {
    Ok(s.store.db.lock().unwrap().execute("DELETE FROM role_group_limit WHERE action_group=?1", [group])?)
}

#[derive(Deserialize)]
pub struct LimitsBody {
    #[serde(default)]
    pub limits: Vec<GroupLimit>,
}

/// `PUT /api/roles/:name/group-limits`: replaces a role's per-group levels. Needs roles.manage;
/// nobody sets a level above their own, and raising what runs without approval is a person's
/// decision in the Web UI: an MCP token may only propose it.
pub fn set_for_role(s: &State, p: &Principal, role: &str, b: &LimitsBody) -> ApiResult<Value> {
    p.need("roles.manage")?;
    if role == "admin" {
        return Err(err(StatusCode::BAD_REQUEST, "admin is critical on every target"));
    }
    s.store.role(role)?.ok_or_else(|| err(StatusCode::NOT_FOUND, format!("no role {role}")))?;
    let mut seen = BTreeSet::new();
    for l in &b.limits {
        if s.store.group(&l.action_group)?.is_none() {
            return Err(err(StatusCode::BAD_REQUEST, format!("no action group {}", l.action_group)));
        }
        if !seen.insert(l.action_group.clone()) {
            return Err(err(StatusCode::BAD_REQUEST, format!("action group {} is listed twice", l.action_group)));
        }
        if !l.level.is_empty() && sev(&l.level).is_none() {
            return Err(err(StatusCode::BAD_REQUEST, "level must be a severity or empty (none)"));
        }
        if let Some(m) = sev(&l.level) {
            if p.perms.run_max.is_none_or(|c| m > c) {
                return Err(err(StatusCode::FORBIDDEN, "cannot set a level higher than your own"));
            }
        }
    }
    let before = overrides_in(&s.store.db.lock().unwrap(), role)?;
    if p.via_mcp {
        // A token may lower but never raise what runs without approval.
        let db = s.store.db.lock().unwrap();
        for l in &b.limits {
            if sev(&l.level) > role_level_in(&db, role, Some(&l.action_group)) {
                return Err(err(
                    StatusCode::FORBIDDEN,
                    "raising what runs without approval is decided by a person in the Web UI; propose it instead",
                ));
            }
        }
    }
    let who = p.who();
    let now = now_ms();
    {
        let mut db = s.store.db.lock().unwrap();
        let tx = db.transaction()?;
        tx.execute("DELETE FROM role_group_limit WHERE role=?1", [role])?;
        for l in &b.limits {
            tx.execute(
                "INSERT INTO role_group_limit (role, action_group, level, updated_by, updated_ms) VALUES (?1,?2,?3,?4,?5)",
                params![role, l.action_group, l.level, who, now],
            )?;
        }
        tx.commit()?;
    }
    let after = overrides_in(&s.store.db.lock().unwrap(), role)?;
    let show = |v: &[GroupLimit]| {
        v.iter()
            .map(|l| format!("{}: {}", l.action_group, if l.level.is_empty() { "none" } else { &l.level }))
            .collect::<Vec<_>>()
            .join("; ")
    };
    s.store.audit_change(&who, "role.group_limits", role, "", Some(&show(&before)), &show(&after), false, now);
    Ok(json!({"role": role, "group_limits": after}))
}

type S = AxState<Arc<State>>;

pub fn routes() -> Router<Arc<State>> {
    Router::new().route(
        "/api/roles/:name/group-limits",
        put(|AxState(s): S, a: Auth, Path(n): Path<String>, Json(b): Json<LimitsBody>| async move {
            set_for_role(&s, &(&a).into(), &n, &b).map(Json)
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup() -> (State, Principal) {
        let s = State::for_test();
        s.store.create_user("boss", "x", "admin", 0).unwrap();
        let boss = Principal::for_test(&s, "boss", "admin", false);
        for (g, os) in [("dev", "linux"), ("prod", "linux")] {
            let b =
                crate::groups::GroupBody { name: g.into(), os: os.into(), description: String::new(), tags: vec![] };
            crate::groups::create(&s, &boss, &b).unwrap();
        }
        (s, boss)
    }

    fn lim(g: &str, level: &str) -> GroupLimit {
        GroupLimit { action_group: g.into(), level: level.into() }
    }

    #[test]
    fn group_levels_apply_the_most_permissive_role_and_the_strictest_group() {
        let (s, boss) = setup();
        let r = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        set_for_role(&s, &boss, "operator", &LimitsBody { limits: vec![lim("dev", "warning"), lim("prod", "normal")] })
            .unwrap();
        set_for_role(&s, &boss, "supervisor", &LimitsBody { limits: vec![lim("prod", "warning")] }).unwrap();
        let op = r(&["operator"]);
        assert_eq!(effective(&s, &op, &[]).run, Some(Severity::Minor), "no group: the default");
        assert_eq!(effective(&s, &op, &r(&["dev"])).run, Some(Severity::Warning));
        assert_eq!(effective(&s, &op, &r(&["prod"])).run, Some(Severity::Normal));
        assert_eq!(effective(&s, &op, &r(&["dev", "prod"])).run, Some(Severity::Normal), "dev + prod: prod");
        assert_eq!(
            effective(&s, &op, &r(&["dev", ""])).run,
            Some(Severity::Minor),
            "a host outside any group: default"
        );
        let sup = r(&["supervisor"]);
        assert_eq!(
            effective(&s, &sup, &r(&["prod"])),
            Limits { run: Some(Severity::Warning), decide: Some(Severity::Warning) }
        );
        assert_eq!(effective(&s, &sup, &r(&["dev"])).decide, Some(Severity::Major), "one level runs and decides");
        // Two roles: the more permissive one per group.
        assert_eq!(effective(&s, &r(&["operator", "supervisor"]), &r(&["prod"])).run, Some(Severity::Warning));
        // A level of "" is none.
        set_for_role(&s, &boss, "operator", &LimitsBody { limits: vec![lim("prod", "")] }).unwrap();
        assert_eq!(effective(&s, &op, &r(&["prod"])).run, None);
        assert!(s
            .store
            .audit_recent(10)
            .unwrap()
            .iter()
            .any(|e| e.action == "role.group_limits" && e.target == "operator"));
        assert_eq!(delete_group(&s, "prod").unwrap(), 2);
    }

    #[test]
    fn nobody_sets_a_level_above_their_own_and_a_token_cannot_raise_runs() {
        let (s, _boss) = setup();
        s.store.create_user("lead", "x", "supervisor", 0).unwrap();
        let mut lead = Principal::for_test(&s, "lead", "supervisor", false);
        lead.perms.set.insert("roles.manage".into());
        let e = set_for_role(&s, &lead, "operator", &LimitsBody { limits: vec![lim("dev", "critical")] }).unwrap_err();
        assert_eq!(e.0, StatusCode::FORBIDDEN);
        s.store.add_mcp_token("setup_ai", "h", "admin", "boss", 0).unwrap();
        let tok = Principal::for_test(&s, "mcp:setup_ai", "admin", true);
        let e = set_for_role(&s, &tok, "operator", &LimitsBody { limits: vec![lim("dev", "warning")] }).unwrap_err();
        assert!(e.1.contains("propose"), "{}", e.1);
        set_for_role(&s, &tok, "operator", &LimitsBody { limits: vec![lim("dev", "normal")] }).unwrap();
        assert!(set_for_role(&s, &tok, "operator", &LimitsBody { limits: vec![lim("nope", "normal")] }).is_err());
    }
}
