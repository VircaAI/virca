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

/// The level that applies to a principal on a set of target groups: what it runs without
/// approval and what it decides as an approver.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Limits {
    /// At or below: runs start without approval and, with a deciding permission, decisions.
    /// `None`: every run needs approval and nothing is decided.
    pub run: Option<Severity>,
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
    Limits { run: out.flatten() }
}

pub fn effective(s: &State, roles: &[String], groups: &[String]) -> Limits {
    effective_in(&s.store.db.lock().unwrap(), roles, groups)
}

/// Where one level is compared with another.
#[derive(Debug, Clone)]
pub enum Scope {
    /// On these target groups, as a run there is judged: the strictest of them ("" = hosts outside
    /// any group; none = the role defaults).
    Targets(Vec<String>),
    /// On every action group and on hosts outside any group, each on its own: for what has no fixed
    /// targets (an incident agent run, a role's or a token's roles) and may act anywhere.
    Everywhere,
}

/// Every action group plus "" (hosts outside any group, where the role defaults apply).
pub fn every_group_in(db: &Connection) -> Vec<String> {
    let mut out = vec![String::new()];
    if let Ok(mut st) = db.prepare("SELECT name FROM action_group ORDER BY name") {
        out.extend(
            st.query_map([], |r| r.get::<_, String>(0)).map(|it| it.flatten().collect::<Vec<_>>()).unwrap_or_default(),
        );
    }
    out
}

/// One place where a level is above another: where, theirs, mine.
#[derive(Debug, Clone, PartialEq)]
pub struct Above {
    pub place: String,
    pub theirs: Option<Severity>,
    pub mine: Option<Severity>,
}

impl Above {
    /// "on group web", "outside any group", "by default" or "on web, db".
    pub fn place_text(&self) -> String {
        match self.place.as_str() {
            "" => "outside any group".into(),
            "*default" => "by default".into(),
            g => format!("on {g}"),
        }
    }
}

/// The first place in `scope` where `theirs` (a level read per group list) is above `mine`; `None`
/// when `mine` covers `theirs` everywhere in it.
pub fn first_above(
    db: &Connection,
    scope: &Scope,
    mine: impl Fn(&[String]) -> Option<Severity>,
    theirs: impl Fn(&[String]) -> Option<Severity>,
) -> Option<Above> {
    let places: Vec<(String, Vec<String>)> = match scope {
        Scope::Targets(g) if g.is_empty() => vec![("*default".into(), vec![])],
        Scope::Targets(g) => vec![(g.join(", "), g.clone())],
        Scope::Everywhere => every_group_in(db).into_iter().map(|g| (g.clone(), vec![g])).collect(),
    };
    places.into_iter().find_map(|(place, gs)| {
        let (t, m) = (theirs(&gs), mine(&gs));
        t.is_some_and(|t| m.is_none_or(|m| t > m)).then_some(Above { place, theirs: t, mine: m })
    })
}

/// [`first_above`] for two role sets: where the levels of `theirs` are above those of `mine`.
pub fn roles_above(db: &Connection, scope: &Scope, mine: &[String], theirs: &[String]) -> Option<Above> {
    first_above(db, scope, |g| effective_in(db, mine, g).run, |g| effective_in(db, theirs, g).run)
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
#[cfg(test)]
pub fn needs_approval(s: &State, p: &crate::perms::Perms, sev: Severity, groups: &[String]) -> bool {
    effective(s, &p.roles, groups).run.is_none_or(|m| sev > m)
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
/// nobody sets a level above their own (people and tokens alike).
pub fn set_for_role(s: &State, p: &Principal, role: &str, b: &LimitsBody) -> ApiResult<Value> {
    p.need("roles.manage")?;
    if role == "admin" {
        return Err(err(StatusCode::BAD_REQUEST, "admin is critical on every target"));
    }
    s.store.role(role)?.ok_or_else(|| err(StatusCode::NOT_FOUND, format!("no role {role}")))?;
    crate::guard::may_change_role(s, p, role)?;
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
        // Nobody sets a level on a group above their own level on that group.
        if let Some(m) = sev(&l.level) {
            let mine = effective(s, &p.perms.roles, std::slice::from_ref(&l.action_group)).run;
            if mine.is_none_or(|c| m > c) {
                return Err(err(
                    StatusCode::FORBIDDEN,
                    format!(
                        "cannot set a level on {} higher than your own there ({})",
                        l.action_group,
                        crate::approval::limit_text(mine)
                    ),
                ));
            }
        }
    }
    let before = overrides_in(&s.store.db.lock().unwrap(), role)?;
    // A group whose row is removed falls back to the role default there: that is the level being
    // set on it, so it is checked like a level set directly.
    let default = s.store.role(role)?.map(|r| sev(&r.run_max)).unwrap_or_default();
    let removed: Vec<&GroupLimit> =
        before.iter().filter(|o| !b.limits.iter().any(|l| l.action_group == o.action_group)).collect();
    for o in &removed {
        let mine = effective(s, &p.perms.roles, std::slice::from_ref(&o.action_group)).run;
        if default.is_some_and(|m| mine.is_none_or(|c| m > c)) {
            return Err(err(
                StatusCode::FORBIDDEN,
                format!(
                    "removing {}'s level falls back to the default {} there, higher than your own ({})",
                    o.action_group,
                    crate::approval::limit_text(default),
                    crate::approval::limit_text(mine)
                ),
            ));
        }
    }
    let who = p.who();
    let now = now_ms();
    {
        let mut db = s.store.db.lock().unwrap();
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let was = overrides_in(&tx, role)?;
        tx.execute("DELETE FROM role_group_limit WHERE role=?1", [role])?;
        for l in &b.limits {
            tx.execute(
                "INSERT INTO role_group_limit (role, action_group, level, updated_by, updated_ms) VALUES (?1,?2,?3,?4,?5)",
                params![role, l.action_group, l.level, who, now],
            )?;
        }
        let set =
            |v: &[GroupLimit]| v.iter().map(|l| (l.action_group.clone(), l.level.clone())).collect::<BTreeSet<_>>();
        if set(&was) != set(&b.limits) {
            crate::store::revoke_invites_of_role(&tx, role)?;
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
        assert_eq!(effective(&s, &sup, &r(&["prod"])), Limits { run: Some(Severity::Warning) });
        assert_eq!(effective(&s, &sup, &r(&["dev"])).run, Some(Severity::Major), "no override: the default");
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

    /// A custom role (built-in ones are changed only by an admin): view and run.execute, `run_max`.
    fn custom(s: &State, name: &str, run_max: &str) {
        let r = crate::perms::Role {
            name: name.into(),
            description: String::new(),
            permissions: vec!["view".into(), "run.execute".into()],
            run_max: run_max.into(),
            builtin: false,
        };
        s.store.put_role(&r, "boss", 0).unwrap();
    }

    #[test]
    fn a_group_level_is_set_only_within_the_setter_s_own_level_on_that_group() {
        let (s, boss) = setup();
        // lead runs up to major by default but only minor on prod.
        let r = crate::perms::Role {
            name: "lead-role".into(),
            description: String::new(),
            permissions: vec!["view".into(), "run.execute".into(), "roles.manage".into()],
            run_max: "major".into(),
            builtin: false,
        };
        s.store.put_role(&r, "boss", 0).unwrap();
        set_for_role(&s, &boss, "lead-role", &LimitsBody { limits: vec![lim("prod", "minor")] }).unwrap();
        s.store.create_user("lead", "x", "lead-role", 0).unwrap();
        let lead = Principal::for_test(&s, "lead", "lead-role", false);
        custom(&s, "worker", "minor");
        // Above lead's level on prod, though below lead's default: refused.
        let e = set_for_role(&s, &lead, "worker", &LimitsBody { limits: vec![lim("prod", "warning")] }).unwrap_err();
        assert_eq!(e.0, StatusCode::FORBIDDEN, "{}", e.1);
        // Within lead's level there: allowed.
        set_for_role(&s, &lead, "worker", &LimitsBody { limits: vec![lim("dev", "warning"), lim("prod", "minor")] })
            .unwrap();
        // A built-in role is changed only by an admin.
        let e = set_for_role(&s, &lead, "operator", &LimitsBody { limits: vec![lim("dev", "minor")] }).unwrap_err();
        assert!(e.1.contains("built-in"), "{}", e.1);
    }

    #[test]
    fn removing_a_group_level_is_checked_like_setting_the_default_there() {
        let (s, boss) = setup();
        // lead runs up to major by default but only minor on prod.
        let r = crate::perms::Role {
            name: "lead-role".into(),
            description: String::new(),
            permissions: vec!["view".into(), "run.execute".into(), "roles.manage".into()],
            run_max: "major".into(),
            builtin: false,
        };
        s.store.put_role(&r, "boss", 0).unwrap();
        set_for_role(&s, &boss, "lead-role", &LimitsBody { limits: vec![lim("prod", "minor")] }).unwrap();
        s.store.create_user("lead", "x", "lead-role", 0).unwrap();
        let lead = Principal::for_test(&s, "lead", "lead-role", false);
        // senior (default major) is held to normal on prod; removing that row gives it major there.
        custom(&s, "senior", "major");
        set_for_role(&s, &boss, "senior", &LimitsBody { limits: vec![lim("prod", "normal"), lim("dev", "minor")] })
            .unwrap();
        let e = set_for_role(&s, &lead, "senior", &LimitsBody { limits: vec![lim("dev", "minor")] }).unwrap_err();
        assert_eq!(e.0, StatusCode::FORBIDDEN, "{}", e.1);
        assert!(e.1.contains("removing prod"), "{}", e.1);
        // Removing dev's row is fine: lead's level on dev (major) covers the default there.
        set_for_role(&s, &lead, "senior", &LimitsBody { limits: vec![lim("prod", "normal")] }).unwrap();
        // A token follows the same rules: senior runs more than an ai-setup token (minor) anywhere.
        s.store.add_mcp_token("setup_ai", "h", "ai-setup", "boss", 0).unwrap();
        let tok = Principal::for_test(&s, "mcp:setup_ai", "ai-setup", true);
        let e = set_for_role(&s, &tok, "senior", &LimitsBody { limits: vec![] }).unwrap_err();
        assert_eq!(e.0, StatusCode::FORBIDDEN, "{}", e.1);
    }

    #[test]
    fn nobody_sets_a_level_above_their_own_people_and_tokens_alike() {
        let (s, _boss) = setup();
        s.store.create_user("lead", "x", "supervisor", 0).unwrap();
        let mut lead = Principal::for_test(&s, "lead", "supervisor", false);
        lead.perms.set.insert("roles.manage".into());
        custom(&s, "worker", "minor");
        let e = set_for_role(&s, &lead, "worker", &LimitsBody { limits: vec![lim("dev", "critical")] }).unwrap_err();
        assert_eq!(e.0, StatusCode::FORBIDDEN);
        // An ai-setup token (level minor) sets levels up to its own, directly; above it, refused.
        s.store.add_mcp_token("setup_ai", "h", "ai-setup", "boss", 0).unwrap();
        let tok = Principal::for_test(&s, "mcp:setup_ai", "ai-setup", true);
        let e = set_for_role(&s, &tok, "worker", &LimitsBody { limits: vec![lim("dev", "warning")] }).unwrap_err();
        assert!(e.1.contains("higher than your own"), "{}", e.1);
        set_for_role(&s, &tok, "worker", &LimitsBody { limits: vec![lim("dev", "minor")] }).unwrap();
        // An admin token raises like an admin person, built-in roles too.
        s.store.add_mcp_token("admin_ai", "h2", "admin", "boss", 0).unwrap();
        let adm = Principal::for_test(&s, "mcp:admin_ai", "admin", true);
        set_for_role(&s, &adm, "operator", &LimitsBody { limits: vec![lim("dev", "warning")] }).unwrap();
        assert!(set_for_role(&s, &tok, "worker", &LimitsBody { limits: vec![lim("nope", "normal")] }).is_err());
    }
}
