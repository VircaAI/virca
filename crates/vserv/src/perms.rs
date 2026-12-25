// SPDX-License-Identifier: AGPL-3.0-only

//! Roles and permissions. A role is a named set of permissions plus a decision ceiling (the highest
//! severity its holder may approve or deploy). People and MCP tokens hold one or more roles; what
//! they may do is the union. Seven roles are built in (viewer, operator, ai-operator, supervisor,
//! ai-supervisor, ai-setup, admin); admins add more in the Web UI. People and AI tokens follow the same
//! permissions; only Web-only actions (accounts, settings, deleting content, accepting hosts) and
//! "a token never decides its own request" differ by channel.

use std::collections::BTreeSet;

use actionbook::Severity;
use rusqlite::{params, OptionalExtension};
use serde::Serialize;

use crate::store::Store;

/// (key, area, description, limited by the decision ceiling, Web UI only)
pub const CATALOG: &[(&str, &str, &str, bool, bool)] = &[
    ("view", "Look", "See hosts, groups, functions, ActionBooks, runs, reports, logs, schedules, Help", false, false),
    (
        "host.inspect",
        "Hosts",
        "Inspect a host: processes, usage, filesystems, network, packages (read-only)",
        false,
        false,
    ),
    ("host.accept", "Hosts", "Accept, reject or remove hosts", false, true),
    ("host.tags", "Hosts", "Edit host tags", false, false),
    ("host.move", "Hosts", "Move a host to another action group (its function files are replaced)", false, false),
    ("group.manage", "Groups", "Create and edit action groups", false, false),
    (
        "function.write",
        "Functions",
        "Write and validate function files; record and claim function requests",
        false,
        false,
    ),
    ("deploy.request", "Functions", "Ask to deploy a function file to an action group", false, false),
    ("deploy.decide", "Functions", "Decide deploy requests (your own only with self.decide)", true, false),
    ("function.undeploy", "Functions", "Undeploy a function file from a group", false, false),
    ("function.delete", "Functions", "Delete a function file that no group has, with all its versions", false, false),
    (
        "request.decline",
        "Functions",
        "Decline any function request (writers decline the ones they claimed)",
        false,
        false,
    ),
    ("book.write", "Automation", "Write ActionBooks and ActionFlows", false, false),
    ("book.delete", "Automation", "Delete ActionBooks and ActionFlows", false, true),
    ("page.write", "Reports", "Write ActionPage report templates (running and reading reports needs only view)", false, false),
    ("page.delete", "Reports", "Delete ActionPage report templates", false, true),
    ("flow.review", "Automation", "Review an ActionFlow so it can run (not your own, unless admin)", false, false),
    (
        "run.execute",
        "Runs",
        "Run ActionBooks and ActionFlows (approval above the approval-free level) and cancel runs",
        false,
        false,
    ),
    ("run.approve", "Runs", "Approve or reject runs and risky schedules", true, false),
    (
        "approval.trust",
        "Runs",
        "Mark hosts as known and ActionBook or ActionFlow versions as known or familiar, for approval lines",
        false,
        false,
    ),
    ("schedule.manage", "Runs", "Create, edit, turn on/off and delete schedules", false, false),
    ("self.decide", "Decisions", "Decide your own requests (approve your own run or schedule, deploy your own file, review your own flow); recorded as self-approved", false, false),
    ("users.manage", "Admin", "Manage users and their roles", false, true),
    ("roles.manage", "Admin", "Create and edit roles", false, true),
    ("tokens.manage", "Admin", "Issue and revoke MCP tokens", false, true),
    ("tokens.own", "Account", "Create and revoke your own MCP tokens, with roles that do not go beyond yours", false, true),
    ("approvers.manage", "Admin", "Set approvers and default approvers", false, true),
    (
        "settings.propose",
        "Admin",
        "Propose changes to Settings, approval lines, approvers and new user accounts; a person confirms them",
        false,
        false,
    ),
    ("settings.manage", "Admin", "Change Settings (approval level, log limits, host removal)", false, true),
    (
        "ai.harness.view",
        "AI",
        "See the AI harness: built-in prompts, overlays and their history, tool policies, the context card (changing overlays needs settings.manage)",
        false,
        true,
    ),
    (
        "pilot.view",
        "AI",
        "Open the VPILOT console: see the AI settings (keys only as hints) and run traces",
        false,
        true,
    ),
    (
        "pilot.manage",
        "AI",
        "Change AI settings in the VPILOT console: LLM keys, profiles, routes, budgets",
        false,
        true,
    ),
    (
        "vpilot.manage",
        "AI",
        "Register and change the VPILOTs VIRCA sends AI work to (addresses, trust, secrets) and turn all AI on or off",
        false,
        true,
    ),
    (
        "lines.manage",
        "Admin",
        "Change approval line rules and familiarity settings (previewed, kept in history, revertible)",
        false,
        false,
    ),
    ("notify.self", "Notifications", "Choose your own notifications and mute what you requested yourself", false, false),
    ("notify.silence", "Notifications", "Mute notifications for any scope for a while (with a reason)", false, false),
    ("notify.manage", "Notifications", "Write team notification rules (previewed, kept in history, revertible)", false, false),
    (
        "notify.connect",
        "Notifications",
        "Set up mail and webhooks for notifications (secret values only on the web)",
        false,
        false,
    ),
    ("audit.read", "Admin", "Read the audit log", false, true),
    ("log.read", "Admin", "Read the VSERV program log (vserv.log)", false, true),
    (
        "db.manage",
        "Admin",
        "Browse the server databases, run read-only SQL and edit or delete rows (secrets masked, account tables read-only)",
        false,
        true,
    ),
    ("incident.view", "Incidents", "See event sources, adapters, incident rules, alerts, incidents and the incident processor", false, false),
    ("event.manage", "Incidents", "Make and revoke event sources, write adapter definitions, reprocess dead events", false, false),
    ("incident.rules", "Incidents", "Change the incident rules and turn the incident processor on or off", false, false),
    ("incident.resolve", "Incidents", "Close an open incident and open a resolved one again", false, false),
    ("ask.view", "Ask", "See everyone's ask requests (people always see their own)", false, true),
    (
        "ask.work",
        "Ask",
        "Claim ask requests as an external runner; only requests from people with no more permissions than the token",
        false,
        false,
    ),
    ("ask.manage", "Ask", "Make and revoke webhook sources; reject and reopen any request", false, true),
];

pub fn known(p: &str) -> bool {
    CATALOG.iter().any(|c| c.0 == p)
}

/// The run ceiling of each built-in role (what its holders may start); missing = cannot run.
/// People's roles stay at critical, so nothing changes for people unless an admin lowers it.
pub const BUILTIN_RUN_MAX: &[(&str, Severity)] = &[
    ("operator", Severity::Critical),
    ("supervisor", Severity::Critical),
    ("ai-operator", Severity::Minor),
    ("ai-setup", Severity::Minor),
    ("admin", Severity::Critical),
];

fn builtin_run_max(name: &str) -> &'static str {
    BUILTIN_RUN_MAX.iter().find(|(n, _)| *n == name).map(|(_, m)| m.as_str()).unwrap_or("")
}

/// (name, description, permissions, decision ceiling)
pub const BUILTIN: &[(&str, &str, &[&str], Option<Severity>)] = &[
    ("viewer", "Looks: hosts, runs, reports, logs, Help.", &["view", "notify.self", "tokens.own"], None),
    (
        "operator",
        "Writes and runs: functions, ActionBooks, ActionFlows, schedules; asks for deploys.",
        &[
            "view",
            "host.inspect",
            "host.accept",
            "host.tags",
            "function.write",
            "deploy.request",
            "book.write",
            "book.delete",
            "page.write",
            "page.delete",
            "run.execute",
            "schedule.manage",
            "notify.self",
            "tokens.own",
        ],
        None,
    ),
    (
        "ai-operator",
        "For an unattended AI (AI schedules, incident AI actions): looks, inspects hosts, runs existing ActionBooks and ActionFlows (up to its run ceiling, minor) and closes incidents. Writes, deploys, approves and administers nothing.",
        &["view", "host.inspect", "run.execute", "incident.view", "incident.resolve"],
        None,
    ),
    (
        "supervisor",
        "Decides: deploy requests, run and schedule approvals, flow reviews, action groups.",
        &[
            "view",
            "host.inspect",
            "host.tags",
            "host.move",
            "group.manage",
            "deploy.decide",
            "function.undeploy",
            "function.delete",
            "request.decline",
            "flow.review",
            "run.approve",
            "approval.trust",
            "ask.view",
            "incident.view",
            "incident.resolve",
            "notify.self",
            "notify.silence",
            "notify.manage",
            "notify.connect",
            "tokens.own",
        ],
        Some(Severity::Major),
    ),
    (
        "ai-supervisor",
        "For an AI approval step: decides run and schedule approvals, deploy requests and flow reviews within its ceiling (never its own request), so approval lines can tell the steps apart. Administers nothing.",
        &["view", "host.inspect", "deploy.decide", "request.decline", "flow.review", "run.approve"],
        Some(Severity::Major),
    ),
    (
        "ai-setup",
        "Sets up the environment with an admin: everything ai-operator does, plus writing functions, ActionBooks, ActionFlows and reports, creating action groups (setup needs them first), asking for deploys, creating schedules (which need approval above the approval-free level) and proposing every other change for a person to confirm. Decides and administers nothing.",
        &[
            "view",
            "host.inspect",
            "run.execute",
            "incident.view",
            "incident.resolve",
            "function.write",
            "book.write",
            "page.write",
            "deploy.request",
            "schedule.manage",
            "group.manage",
            "settings.propose",
            "audit.read",
            "ai.harness.view",
            "pilot.view",
        ],
        None,
    ),
    (
        "admin",
        "Everything, decisions up to critical; accounts, roles, tokens and Settings.",
        &[],
        Some(Severity::Critical),
    ),
];

pub const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS role_def (
  name        TEXT PRIMARY KEY,
  description TEXT NOT NULL DEFAULT '',
  permissions TEXT NOT NULL DEFAULT '[]',
  decide_max  TEXT NOT NULL DEFAULT '',     -- '' = no decisions
  run_max     TEXT NOT NULL DEFAULT '',     -- '' = cannot run ActionBooks/ActionFlows
  builtin     INTEGER NOT NULL DEFAULT 0,
  updated_by  TEXT NOT NULL DEFAULT '',
  updated_ms  INTEGER NOT NULL DEFAULT 0
);
";

#[derive(Debug, Clone, Serialize)]
pub struct Role {
    pub name: String,
    pub description: String,
    pub permissions: Vec<String>,
    pub decide_max: String,
    /// The highest severity a holder may start (people and AI alike); '' = cannot run.
    pub run_max: String,
    pub builtin: bool,
}

/// Effective permissions of a set of roles.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Perms {
    pub roles: Vec<String>,
    pub set: BTreeSet<String>,
    #[serde(serialize_with = "ser_sev")]
    pub decide_max: Option<Severity>,
    /// The highest severity these roles may start (the highest of the roles); `None` = cannot run.
    #[serde(serialize_with = "ser_sev")]
    pub run_max: Option<Severity>,
}

fn ser_sev<S: serde::Serializer>(v: &Option<Severity>, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(v.map(|x| x.as_str()).unwrap_or(""))
}

impl Perms {
    pub fn has(&self, p: &str) -> bool {
        self.set.contains(p)
    }

    /// May decide `sev` under permission `p` (run.approve or deploy.decide).
    pub fn may_decide(&self, p: &str, sev: Severity) -> bool {
        self.has(p) && self.decide_max.is_some_and(|m| m >= sev)
    }

    pub fn is_admin(&self) -> bool {
        self.roles.iter().any(|r| r == "admin")
    }
}

pub fn need(p: &Perms, perm: &str) -> crate::api::ApiResult<()> {
    if p.has(perm) {
        Ok(())
    } else {
        Err(crate::api::err(axum::http::StatusCode::FORBIDDEN, format!("missing permission {perm}")))
    }
}

pub fn split_roles(s: &str) -> Vec<String> {
    let mut v: Vec<String> = s.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect();
    v.sort();
    v.dedup();
    v
}

fn all_perms() -> Vec<String> {
    CATALOG.iter().map(|c| c.0.to_string()).collect()
}

/// Creates the role table, inserts missing built-in roles and keeps admin at every permission.
pub fn migrate(db: &rusqlite::Connection) -> rusqlite::Result<()> {
    db.execute_batch(SCHEMA)?;
    let ser = |v: &Vec<String>| serde_json::to_string(v).unwrap_or_else(|_| "[]".into());
    // role_def from before run ceilings: add the column and set each existing role once to what it
    // could start before (any role with run.execute could start anything).
    let has_run_max: i64 =
        db.query_row("SELECT COUNT(*) FROM pragma_table_info('role_def') WHERE name='run_max'", [], |r| r.get(0))?;
    if has_run_max == 0 {
        db.execute("ALTER TABLE role_def ADD COLUMN run_max TEXT NOT NULL DEFAULT ''", [])?;
        let rows: Vec<(String, String, bool)> = db
            .prepare("SELECT name, permissions, builtin FROM role_def")?
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get::<_, i64>(2)? != 0)))?
            .collect::<Result<_, _>>()?;
        for (name, perms, builtin) in rows {
            let run_max = if builtin {
                builtin_run_max(&name)
            } else if serde_json::from_str::<Vec<String>>(&perms).unwrap_or_default().iter().any(|p| p == "run.execute")
            {
                Severity::Critical.as_str()
            } else {
                ""
            };
            db.execute("UPDATE role_def SET run_max=?1 WHERE name=?2", params![run_max, name])?;
        }
    }
    for (name, desc, perms, max) in BUILTIN {
        let list: Vec<String> =
            if *name == "admin" { all_perms() } else { perms.iter().map(|s| s.to_string()).collect() };
        db.execute(
                "INSERT OR IGNORE INTO role_def (name, description, permissions, decide_max, run_max, builtin) VALUES (?1,?2,?3,?4,?5,1)",
                params![name, desc, ser(&list), max.map(|m| m.as_str()).unwrap_or(""), builtin_run_max(name)],
            )?;
    }
    // Tests: a role with the broad setup permissions ai-setup had before it was narrowed, for tests
    // about what a token may not do even when its role allows the tool.
    #[cfg(test)]
    db.execute(
        "INSERT OR IGNORE INTO role_def (name, description, permissions, decide_max, builtin) VALUES ('test-setup', 'tests', ?1, '', 0)",
        params![ser(&[
            "view", "host.inspect", "host.accept", "host.tags", "host.move", "group.manage", "function.write", "deploy.request",
            "book.write", "page.write", "run.execute", "schedule.manage", "audit.read", "settings.propose",
            "lines.manage", "notify.self", "notify.silence", "notify.manage", "notify.connect", "incident.view",
            "incident.resolve", "event.manage", "incident.rules",
        ].iter().map(|x| x.to_string()).collect())],
    )?;
    db.execute(
        "UPDATE role_def SET permissions=?1, decide_max='critical', run_max='critical' WHERE name='admin'",
        params![ser(&all_perms())],
    )?;
    // Permissions added after a database was created go to their built-in roles once.
    let added: &[(&str, &str)] = &[
        ("approval.trust", "supervisor"),
        ("notify.self", "viewer"),
        ("notify.self", "operator"),
        ("notify.self", "supervisor"),
        ("notify.silence", "supervisor"),
        ("notify.manage", "supervisor"),
        ("notify.connect", "supervisor"),
        ("tokens.own", "viewer"),
        ("tokens.own", "operator"),
        ("tokens.own", "supervisor"),
        ("ask.view", "supervisor"),
        ("incident.resolve", "ai-operator"),
        ("incident.resolve", "supervisor"),
        ("incident.resolve", "ai-setup"),
        ("ai.harness.view", "ai-setup"),
        ("pilot.view", "ai-setup"),
    ];
    for (perm, role) in added {
        let key = if *perm == "approval.trust" {
            format!("perms.added.{perm}")
        } else {
            format!("perms.added.{perm}@{role}")
        };
        let done: bool = db
            .query_row("SELECT COUNT(*) FROM setting WHERE key=?1", [&key], |r| r.get::<_, i64>(0))
            .map(|n| n > 0)
            .unwrap_or(true);
        if done {
            continue;
        }
        let cur: Option<String> =
            db.query_row("SELECT permissions FROM role_def WHERE name=?1", [role], |r| r.get(0)).ok();
        if let Some(cur) = cur {
            let mut list: Vec<String> = serde_json::from_str(&cur).unwrap_or_default();
            if !list.iter().any(|p| p == perm) {
                list.push(perm.to_string());
                db.execute("UPDATE role_def SET permissions=?1 WHERE name=?2", params![ser(&list), role])?;
            }
        }
        db.execute(
            "INSERT OR REPLACE INTO setting (key, value, updated_by, updated_ms) VALUES (?1, '1', 'migration', 0)",
            [&key],
        )?;
    }
    Ok(())
}

impl Store {
    pub fn roles(&self) -> anyhow::Result<Vec<Role>> {
        let db = self.db.lock().unwrap();
        let mut st = db.prepare(
            "SELECT name, description, permissions, decide_max, builtin, run_max FROM role_def ORDER BY builtin DESC, name",
        )?;
        let v = st
            .query_map([], |r| {
                Ok(Role {
                    name: r.get(0)?,
                    description: r.get(1)?,
                    permissions: serde_json::from_str(&r.get::<_, String>(2)?).unwrap_or_default(),
                    decide_max: r.get(3)?,
                    builtin: r.get::<_, i64>(4)? != 0,
                    run_max: r.get(5)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let mut v = v;
        v.sort_by_key(|r| (BUILTIN.iter().position(|b| b.0 == r.name).unwrap_or(BUILTIN.len()), r.name.clone()));
        Ok(v)
    }

    pub fn role(&self, name: &str) -> anyhow::Result<Option<Role>> {
        let db = self.db.lock().unwrap();
        db.query_row(
            "SELECT name, description, permissions, decide_max, builtin, run_max FROM role_def WHERE name=?1",
            [name],
            |r| {
                Ok(Role {
                    name: r.get(0)?,
                    description: r.get(1)?,
                    permissions: serde_json::from_str(&r.get::<_, String>(2)?).unwrap_or_default(),
                    decide_max: r.get(3)?,
                    builtin: r.get::<_, i64>(4)? != 0,
                    run_max: r.get(5)?,
                })
            },
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn put_role(&self, r: &Role, by: &str, now: i64) -> anyhow::Result<()> {
        let db = self.db.lock().unwrap();
        db.execute(
            "INSERT INTO role_def (name, description, permissions, decide_max, builtin, updated_by, updated_ms, run_max) VALUES (?1,?2,?3,?4,0,?5,?6,?7)
             ON CONFLICT(name) DO UPDATE SET description=?2, permissions=?3, decide_max=?4, updated_by=?5, updated_ms=?6, run_max=?7",
            params![r.name, r.description, serde_json::to_string(&r.permissions)?, r.decide_max, by, now, r.run_max],
        )?;
        Ok(())
    }

    pub fn delete_role(&self, name: &str) -> anyhow::Result<bool> {
        let db = self.db.lock().unwrap();
        Ok(db.execute("DELETE FROM role_def WHERE name=?1 AND builtin=0", [name])? > 0)
    }

    /// Who holds `role` (usernames and token names).
    pub fn role_holders(&self, role: &str) -> anyhow::Result<Vec<String>> {
        let db = self.db.lock().unwrap();
        let mut out = Vec::new();
        for (sql, prefix) in
            [("SELECT username, role FROM user", ""), ("SELECT name, role FROM mcp_token WHERE revoked=0", "mcp:")]
        {
            let mut st = db.prepare(sql)?;
            let rows = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
            for row in rows {
                let (n, roles) = row?;
                if split_roles(&roles).iter().any(|x| x == role) {
                    out.push(format!("{prefix}{n}"));
                }
            }
        }
        Ok(out)
    }

    /// Checks a comma separated role list against the defined roles; returns it normalised.
    pub fn normalize_roles(&self, input: &str) -> Result<String, String> {
        let names = split_roles(input);
        if names.is_empty() {
            return Err("give at least one role".into());
        }
        let defined: Vec<String> = self.roles().map_err(|e| e.to_string())?.into_iter().map(|r| r.name).collect();
        if let Some(bad) = names.iter().find(|n| !defined.contains(n)) {
            return Err(format!("unknown role {bad} (roles: {})", defined.join(", ")));
        }
        Ok(names.join(","))
    }

    pub fn set_token_roles(&self, id: i64, roles: &str) -> anyhow::Result<bool> {
        let db = self.db.lock().unwrap();
        Ok(db.execute("UPDATE mcp_token SET role=?2 WHERE id=?1 AND revoked=0", params![id, roles])? > 0)
    }

    pub fn perms_of(&self, roles: &str) -> Perms {
        perms_of_in(&self.db.lock().unwrap(), roles)
    }
}

/// `Store::perms_of` on a connection the caller holds (inside its transaction).
pub(crate) fn perms_of_in(db: &rusqlite::Connection, roles: &str) -> Perms {
    let names = split_roles(roles);
    let mut p = Perms { roles: names.clone(), ..Default::default() };
    for n in &names {
        let row: Option<(String, String, String)> = db
            .query_row("SELECT permissions, decide_max, run_max FROM role_def WHERE name=?1", [n], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .optional()
            .ok()
            .flatten();
        if let Some((list, max, run)) = row {
            p.set.extend(serde_json::from_str::<Vec<String>>(&list).unwrap_or_default());
            if let Some(m) = Severity::parse(&max) {
                p.decide_max = Some(p.decide_max.map_or(m, |c| c.max(m)));
            }
            if let Some(m) = Severity::parse(&run) {
                p.run_max = Some(p.run_max.map_or(m, |c| c.max(m)));
            }
        }
    }
    p
}

// ---- API -------------------------------------------------------------------------

use std::sync::Arc;

use axum::extract::{Path, State as AxState};
use axum::http::StatusCode;
use axum::routing::{get, put};
use axum::{Json, Router};
use serde_json::{json, Value};

use crate::api::{err, ApiResult, Auth};
use crate::registry::State;

#[derive(serde::Deserialize)]
pub struct RoleBody {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub permissions: Vec<String>,
    #[serde(default)]
    pub decide_max: String,
    #[serde(default)]
    pub run_max: String,
}

pub fn catalog_json() -> Value {
    json!(CATALOG
        .iter()
        .map(|(k, area, desc, ceiling, no_mcp)| json!({"key": k, "area": area, "description": desc, "ceiling": ceiling, "web_only": no_mcp}))
        .collect::<Vec<_>>())
}

fn roles_view(s: &State) -> ApiResult<Value> {
    let roles: Vec<Value> = s
        .store
        .roles()?
        .into_iter()
        .map(|r| {
            let holders = s.store.role_holders(&r.name).unwrap_or_default();
            let mut v = json!(r);
            v["holders"] = json!(holders);
            v
        })
        .collect();
    // The approval-free level, so a Run-as chooser can say whether a role's run ceiling needs approval.
    Ok(
        json!({"roles": roles, "permissions": catalog_json(), "approval_free_max": crate::approval::free_max(s).as_str()}),
    )
}

/// A role change as a compact diff: permissions removed (old side) and added (new side), and the
/// other fields that changed. A new role lists everything on the new side.
fn role_diff(before: Option<&Role>, after: &Role) -> (String, String) {
    let none = |v: &str| if v.is_empty() { "none".to_string() } else { v.to_string() };
    let Some(b) = before else {
        return (
            String::new(),
            format!(
                "permissions={} · run_max={} · decide_max={}",
                after.permissions.join(","),
                none(&after.run_max),
                none(&after.decide_max)
            ),
        );
    };
    let removed: Vec<&str> =
        b.permissions.iter().filter(|p| !after.permissions.contains(p)).map(String::as_str).collect();
    let added: Vec<&str> =
        after.permissions.iter().filter(|p| !b.permissions.contains(p)).map(String::as_str).collect();
    let (mut old, mut new) = crate::store::field_diff(&[
        ("run_max", none(&b.run_max), none(&after.run_max)),
        ("decide_max", none(&b.decide_max), none(&after.decide_max)),
        ("description", b.description.clone(), after.description.clone()),
    ]);
    let push = |side: &mut String, s: String| {
        if !side.is_empty() {
            side.push_str(" · ");
        }
        side.push_str(&s);
    };
    if !removed.is_empty() || !added.is_empty() {
        push(&mut old, format!("permissions -{}", if removed.is_empty() { "".into() } else { removed.join(",-") }));
        push(&mut new, format!("permissions +{}", if added.is_empty() { "".into() } else { added.join(",+") }));
    }
    (old, new)
}

#[cfg(test)]
pub(crate) fn role_diff_for_test(before: Option<&Role>, after: &Role) -> (String, String) {
    role_diff(before, after)
}

fn save_role(s: &State, a: &Auth, name: &str, b: &RoleBody, create: bool) -> ApiResult<Value> {
    a.need("roles.manage")?;
    let ok_name = !name.is_empty()
        && name.len() <= 40
        && name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_');
    if !ok_name {
        return Err(err(StatusCode::BAD_REQUEST, "role name: a-z 0-9 - _ only, up to 40 characters"));
    }
    if name == "admin" {
        return Err(err(StatusCode::BAD_REQUEST, "admin always has every permission"));
    }
    let existing = s.store.role(name)?;
    if create && existing.is_some() {
        return Err(err(StatusCode::CONFLICT, format!("role {name} exists")));
    }
    if !create && existing.is_none() {
        return Err(err(StatusCode::NOT_FOUND, format!("no role {name}")));
    }
    if let Some(bad) = b.permissions.iter().find(|p| !known(p)) {
        return Err(err(StatusCode::BAD_REQUEST, format!("unknown permission {bad}")));
    }
    if !b.decide_max.is_empty() && Severity::parse(&b.decide_max).is_none() {
        return Err(err(StatusCode::BAD_REQUEST, "decide_max must be empty or a severity"));
    }
    if !b.run_max.is_empty() && Severity::parse(&b.run_max).is_none() {
        return Err(err(StatusCode::BAD_REQUEST, "run_max must be empty or a severity"));
    }
    if let Some(m) = Severity::parse(&b.run_max) {
        if a.perms.run_max.is_none_or(|c| m > c) {
            return Err(err(StatusCode::FORBIDDEN, "cannot set run_max higher than your own"));
        }
    }
    if let Some(x) = b.permissions.iter().find(|p| !a.perms.set.contains(p.as_str())) {
        return Err(err(StatusCode::FORBIDDEN, format!("cannot grant permission {x} that you do not hold")));
    }
    if let Some(m) = Severity::parse(&b.decide_max) {
        if a.perms.decide_max.is_none_or(|c| m > c) {
            return Err(err(StatusCode::FORBIDDEN, "cannot set decide_max higher than your own"));
        }
    }
    let mut perms = b.permissions.clone();
    perms.sort();
    perms.dedup();
    let r = Role {
        name: name.into(),
        description: b.description.trim().into(),
        permissions: perms,
        decide_max: b.decide_max.clone(),
        run_max: b.run_max.clone(),
        builtin: existing.as_ref().is_some_and(|e| e.builtin),
    };
    let now = virca_proto::now_ms();
    s.store.put_role(&r, &a.user.username, now)?;
    let (old, new) = role_diff(existing.as_ref(), &r);
    if existing.is_none() || !new.is_empty() {
        s.store.audit_change(
            &a.user.username,
            if create { "role.create" } else { "role.update" },
            name,
            &format!("{} | max {} | run_max {}", r.permissions.join(","), r.decide_max, r.run_max),
            existing.as_ref().map(|_| old.as_str()),
            &new,
            false,
            now,
        );
    }
    roles_view(s)
}

type S = AxState<Arc<State>>;

pub fn routes() -> Router<Arc<State>> {
    Router::new()
        .route(
            "/api/roles",
            get(|AxState(s): S, a: Auth| async move {
                a.need("view")?;
                roles_view(&s).map(Json)
            })
            .post(|AxState(s): S, a: Auth, Json(b): Json<RoleBody>| async move {
                save_role(&s, &a, &b.name.clone(), &b, true).map(Json)
            }),
        )
        .route(
            "/api/roles/:name",
            put(|AxState(s): S, a: Auth, Path(n): Path<String>, Json(b): Json<RoleBody>| async move {
                save_role(&s, &a, &n, &b, false).map(Json)
            })
            .delete(|AxState(s): S, a: Auth, Path(n): Path<String>| async move {
                a.need("roles.manage")?;
                let r = s.store.role(&n)?.ok_or_else(|| err(StatusCode::NOT_FOUND, format!("no role {n}")))?;
                if r.builtin {
                    return Err(err(StatusCode::BAD_REQUEST, "built-in roles cannot be deleted"));
                }
                let holders = s.store.role_holders(&n)?;
                if !holders.is_empty() {
                    return Err(err(StatusCode::CONFLICT, format!("still given to {}", holders.join(", "))));
                }
                s.store.delete_role(&n)?;
                let (_, was) = role_diff(None, &r);
                s.store.audit_change(
                    &a.user.username,
                    "role.delete",
                    &n,
                    "",
                    Some(&was),
                    "(removed)",
                    false,
                    virca_proto::now_ms(),
                );
                roles_view(&s).map(Json)
            }),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roles_combine_and_admin_has_everything() {
        let st = Store::memory();
        let both = st.perms_of("operator,supervisor");
        assert!(both.has("book.write") && both.has("run.approve"));
        assert!(both.may_decide("run.approve", Severity::Major));
        assert!(!both.may_decide("run.approve", Severity::Critical));
        let op = st.perms_of("operator");
        assert!(!op.may_decide("run.approve", Severity::Normal), "operators request, they do not decide");
        let admin = st.perms_of("admin");
        assert!(CATALOG.iter().all(|c| admin.has(c.0)));
        assert!(admin.may_decide("deploy.decide", Severity::Critical));
        assert!(st.perms_of("nope").set.is_empty());
        assert_eq!(st.normalize_roles("supervisor, operator").unwrap(), "operator,supervisor");
        assert!(st.normalize_roles("operator,ghost").is_err());
        assert!(st.normalize_roles("").is_err());
        // A custom role adds exactly what it lists.
        let r = Role {
            name: "approver-minor".into(),
            description: String::new(),
            permissions: vec!["view".into(), "run.approve".into()],
            decide_max: "minor".into(),
            run_max: String::new(),
            builtin: false,
        };
        st.put_role(&r, "t", 0).unwrap();
        let p = st.perms_of("approver-minor");
        assert!(p.may_decide("run.approve", Severity::Minor) && !p.may_decide("run.approve", Severity::Warning));
        assert!(!p.has("book.write"));
        assert!(st.delete_role("approver-minor").unwrap());
        assert!(!st.delete_role("operator").unwrap(), "built-in roles stay");
        for (_, _, perms, _) in BUILTIN {
            assert!(perms.iter().all(|p| known(p)), "unknown permission in a built-in role");
        }
    }

    #[test]
    fn built_in_run_ceilings_keep_people_at_critical_and_ai_at_minor() {
        let st = Store::memory();
        let run_max = |r: &str| st.perms_of(r).run_max;
        for r in ["admin", "operator", "supervisor"] {
            assert_eq!(run_max(r), Some(Severity::Critical), "{r}");
        }
        for r in ["ai-operator", "ai-setup"] {
            assert_eq!(run_max(r), Some(Severity::Minor), "{r}");
        }
        for r in ["viewer", "ai-supervisor"] {
            assert_eq!(run_max(r), None, "{r} cannot run");
        }
        assert_eq!(run_max("viewer,ai-operator"), Some(Severity::Minor), "the highest of the roles");
    }

    #[test]
    fn migrate_does_not_overwrite_custom_roles_or_admin_edits() {
        let st = Store::memory();
        let custom = Role {
            name: "ops-custom".into(),
            description: "custom".into(),
            permissions: vec!["view".into()],
            run_max: String::new(),
            decide_max: String::new(),
            builtin: false,
        };
        st.put_role(&custom, "admin", 1).unwrap();
        let mut sup = st.role("supervisor").unwrap().unwrap();
        sup.permissions.retain(|p| p != "approval.trust");
        st.put_role(&sup, "admin", 2).unwrap();

        migrate(&st.db.lock().unwrap()).unwrap();
        assert_eq!(st.role("ops-custom").unwrap().unwrap().permissions, vec!["view".to_string()]);
        assert!(!st.role("supervisor").unwrap().unwrap().permissions.contains(&"approval.trust".to_string()));
        let admin = st.perms_of("admin");
        assert!(CATALOG.iter().all(|c| admin.has(c.0)));
        assert_eq!(admin.decide_max, Some(Severity::Critical));
    }

    #[test]
    fn later_permissions_reach_existing_built_in_roles_once() {
        let st = Store::memory();
        let later = ["incident.resolve", "ai.harness.view", "pilot.view"];
        // Roles saved before these permissions existed.
        {
            let db = st.db.lock().unwrap();
            for (name, _, _, _) in BUILTIN.iter().filter(|b| b.0 != "admin") {
                let cur: String =
                    db.query_row("SELECT permissions FROM role_def WHERE name=?1", [name], |r| r.get(0)).unwrap();
                let mut list: Vec<String> = serde_json::from_str(&cur).unwrap();
                list.retain(|p| !later.contains(&p.as_str()));
                db.execute(
                    "UPDATE role_def SET permissions=?1 WHERE name=?2",
                    params![serde_json::to_string(&list).unwrap(), name],
                )
                .unwrap();
            }
            for p in later {
                db.execute("DELETE FROM setting WHERE key LIKE ?1", [format!("perms.added.{p}@%")]).unwrap();
            }
        }
        migrate(&st.db.lock().unwrap()).unwrap();
        for (name, _, perms, _) in BUILTIN.iter().filter(|b| b.0 != "admin") {
            let now = st.role(name).unwrap().unwrap().permissions;
            for p in later {
                assert_eq!(now.iter().any(|x| x == p), perms.contains(&p), "{p} on {name} as on a fresh install");
            }
        }
        // Taken away by an admin afterwards, it stays away.
        let mut sup = st.role("supervisor").unwrap().unwrap();
        sup.permissions.retain(|p| p != "incident.resolve");
        st.put_role(&sup, "admin", 2).unwrap();
        migrate(&st.db.lock().unwrap()).unwrap();
        assert!(!st.role("supervisor").unwrap().unwrap().permissions.contains(&"incident.resolve".to_string()));
    }

    /// main.db tables as the first release created them, where they differ from now.
    const FIRST_RELEASE_TABLES: &str = "
CREATE TABLE role_def (
  name        TEXT PRIMARY KEY,
  description TEXT NOT NULL DEFAULT '',
  permissions TEXT NOT NULL DEFAULT '[]',
  decide_max  TEXT NOT NULL DEFAULT '',     -- '' = no decisions
  builtin     INTEGER NOT NULL DEFAULT 0,
  updated_by  TEXT NOT NULL DEFAULT '',
  updated_ms  INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE audit_log (
  id      INTEGER PRIMARY KEY AUTOINCREMENT,
  at_ms   INTEGER NOT NULL,
  actor   TEXT NOT NULL,
  action  TEXT NOT NULL,
  target  TEXT NOT NULL DEFAULT '',
  detail  TEXT NOT NULL DEFAULT ''
);
CREATE INDEX audit_log_at ON audit_log(at_ms);
INSERT INTO role_def (name, permissions, builtin) VALUES
  ('operator', '[\"view\",\"book.write\",\"run.execute\"]', 1),
  ('ai-supervisor', '[\"view\",\"run.approve\"]', 1),
  ('runs-all', '[\"view\",\"run.execute\"]', 0),
  ('looks', '[\"view\"]', 0);
";

    #[test]
    fn first_release_main_db_opens_with_run_ceilings_back_filled_once() {
        let dir = std::env::temp_dir().join(format!("vserv-perms-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("main.db");
        rusqlite::Connection::open(&path).unwrap().execute_batch(FIRST_RELEASE_TABLES).unwrap();
        let st = Store::open(&path).unwrap();
        let run_max = |r: &str| st.role(r).unwrap().unwrap().run_max;
        assert_eq!(run_max("operator"), "critical", "a built-in role gets its own ceiling");
        assert_eq!(run_max("ai-supervisor"), "");
        assert_eq!(run_max("runs-all"), "critical", "a custom role with run.execute could start anything");
        assert_eq!(run_max("looks"), "");
        st.audit("boss", "test", "x", "", 0);
        let n: i64 = st.db.lock().unwrap().query_row("SELECT COUNT(*) FROM audit_log", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 1, "audit_log has its new columns");
        // Once the column exists, a later open keeps what an admin set.
        let mut r = st.role("runs-all").unwrap().unwrap();
        r.run_max = "minor".into();
        st.put_role(&r, "boss", 1).unwrap();
        drop(st);
        let st = Store::open(&path).unwrap();
        assert_eq!(st.role("runs-all").unwrap().unwrap().run_max, "minor");
    }
}
