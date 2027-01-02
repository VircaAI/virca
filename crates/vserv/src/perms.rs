// SPDX-License-Identifier: AGPL-3.0-only

//! Roles and permissions. A role is a named set of permissions plus a decision ceiling (the highest
//! severity its holder may approve or deploy). People and MCP tokens hold one or more roles; what
//! they may do is the union. Seven roles are built in (viewer, operator, ai-operator, supervisor,
//! ai-supervisor, ai-setup, admin); admins add more in the Web UI. People and AI tokens follow the same
//! permissions; only a few Web-only actions (deleting content, the VPILOT console, entering secrets
//! and first passwords) and "a token never decides its own request" differ by channel. Nobody gives
//! more than they hold (`guard`).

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
    ("host.accept", "Hosts", "Accept or reject hosts", false, false),
    ("host.remove", "Hosts", "Remove inactive hosts", false, true),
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
        "function_request.decline",
        "Functions",
        "Decline any function request (writers decline the ones they claimed)",
        false,
        false,
    ),
    ("book.write", "Automation", "Write ActionBooks and ActionFlows", false, false),
    ("book.delete", "Automation", "Delete ActionBooks and ActionFlows", false, true),
    ("page.view", "Reports", "See ActionPage report templates and their results", false, false),
    ("page.run", "Reports", "Run ActionPage report templates (read-only, no approval)", false, false),
    ("page.write", "Reports", "Write ActionPage report templates (seeing and running them needs page.view and page.run)", false, false),
    ("page.delete", "Reports", "Delete ActionPage report templates", false, true),
    ("flow.review", "Automation", "Review an ActionFlow so it can run (not your own, unless admin)", false, false),
    (
        "run.execute",
        "Runs",
        "Run ActionBooks and ActionFlows (above the role's Runs up to, a run is sent for approval) and cancel runs",
        false,
        false,
    ),
    ("run.approve", "Runs", "Approve or reject runs and risky schedules", true, false),
    ("schedule.manage", "Runs", "Create, edit, turn on/off and delete schedules", false, false),
    ("self.decide", "Decisions", "Decide your own requests (approve your own run or schedule, deploy your own file, review your own flow); recorded as self-approved", false, false),
    ("users.manage", "Admin", "Manage users and their roles", false, false),
    ("users.delete", "Admin", "Delete disabled accounts that nothing depends on", false, true),
    ("roles.manage", "Admin", "Create and edit roles", false, false),
    ("tokens.manage", "Admin", "Issue and revoke MCP tokens", false, false),
    ("tokens.delete", "Admin", "Delete revoked MCP tokens that nothing refers to", false, true),
    ("tokens.own", "Account", "Create and revoke your own MCP tokens, with roles that do not go beyond yours", false, true),
    ("approvers.manage", "Admin", "Set approvers and default approvers", false, false),
    (
        "settings.propose",
        "Admin",
        "Propose changes to Settings, role levels, approvers and new user accounts; a person confirms them",
        false,
        false,
    ),
    ("settings.manage", "Admin", "Change Settings (approval level, log limits, host removal)", false, false),
    (
        "ai.harness.view",
        "AI",
        "See the AI harness: built-in prompts, overlays and their history, tool policies, the context card (changing overlays needs settings.manage)",
        false,
        true,
    ),
    (
        "ai.harness.approve",
        "AI",
        "Approve how an AI harness evolves: promote a proposed prompt or guide change that passed its eval, reject it, or roll it back",
        false,
        false,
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
    ("incident.view", "Incidents", "See event sources, adapters, alerts, incidents, the incident agent and the incident processor", false, false),
    ("event.manage", "Incidents", "Make and revoke event sources, write adapter definitions, reprocess dead events", false, false),
    ("incident.processor", "Incidents", "Turn the incident processor on or off", false, false),
    (
        "incident.policy",
        "Incidents",
        "Set the incident agent's execution rules (who it acts as, how far it goes per group) and its hard guide",
        false,
        false,
    ),
    ("incident.resolve", "Incidents", "Close an open incident and open a resolved one again", false, false),
    ("ask.view", "Ask", "See everyone's ask requests (people always see their own)", false, true),
    (
        "ask.work",
        "Ask",
        "Claim ask requests as an external runner; only requests from people with no more permissions than the token",
        false,
        false,
    ),
    ("ask.manage", "Ask", "Make and revoke webhook sources; reject and reopen any request", false, false),
];

pub fn known(p: &str) -> bool {
    CATALOG.iter().any(|c| c.0 == p)
}

/// The level of each built-in role (what its holders may start); missing = cannot run.
/// People's roles stay at critical, so nothing changes for people unless an admin lowers it.
/// Built-in levels (`run_max`): at or below, a holder's own run starts without approval and, with
/// run.approve, the holder decides others' requests; above, the run is sent for approval. Roles
/// without run.execute cannot run at all, whatever this says.
pub const BUILTIN_RUN_MAX: &[(&str, Severity)] = &[
    ("operator", Severity::Minor),
    ("supervisor", Severity::Major),
    ("ai-operator", Severity::Minor),
    ("ai-responder", Severity::Minor),
    ("ai-supervisor", Severity::Major),
    ("ai-setup", Severity::Minor),
    ("admin", Severity::Critical),
];

fn builtin_run_max(name: &str) -> &'static str {
    BUILTIN_RUN_MAX.iter().find(|(n, _)| *n == name).map(|(_, m)| m.as_str()).unwrap_or("")
}

/// (name, description, permissions, decision ceiling)
pub const BUILTIN: &[(&str, &str, &[&str], Option<Severity>)] = &[
    ("viewer", "Looks: hosts, runs, reports, logs, Help.", &["view", "page.view", "notify.self", "tokens.own"], None),
    (
        "operator",
        "Writes and runs: functions, ActionBooks, ActionFlows, schedules; asks for deploys; reviews others' ActionFlows up to its level.",
        &[
            "view",
            "host.inspect",
            "host.accept",
            "host.remove",
            "host.tags",
            "function.write",
            "deploy.request",
            "book.write",
            "book.delete",
            "page.view",
            "page.run",
            "page.write",
            "page.delete",
            "run.execute",
            "flow.review",
            "schedule.manage",
            "notify.self",
            "tokens.own",
        ],
        None,
    ),
    (
        "ai-operator",
        "For an AI: looks, inspects hosts, runs existing ActionBooks and ActionFlows (without approval up to its level, minor; above it the run is sent for approval) and closes incidents. Records flow reviews only when a person drives the token from an external MCP client. Writes, deploys, approves and administers nothing.",
        &["view", "host.inspect", "page.view", "page.run", "run.execute", "flow.review", "incident.view", "incident.resolve"],
        None,
    ),
    (
        "ai-responder",
        "For the incident agent: looks, inspects hosts, reads and runs pages, runs ActionBooks and ActionFlows (without approval up to its level, minor), writes ActionBooks, asks for functions, and closes incidents. Decides nothing: approvals go to people.",
        &[
            "view",
            "host.inspect",
            "page.view",
            "page.run",
            "run.execute",
            "book.write",
            "function.write",
            "incident.view",
            "incident.resolve",
        ],
        None,
    ),
    (
        "supervisor",
        "Decides: deploy requests, run approvals, flow reviews, action groups; runs ActionBooks and ActionFlows.",
        &[
            "view",
            "page.view",
            "page.run",
            "run.execute",
            "host.inspect",
            "host.tags",
            "host.move",
            "group.manage",
            "deploy.decide",
            "function.undeploy",
            "function.delete",
            "function_request.decline",
            "flow.review",
            "run.approve",
            "ask.view",
            "incident.view",
            "incident.resolve",
            "incident.policy",
            "ai.harness.approve",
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
        "For the AI approver: decides run approvals routed to it as the AI approver, within its level and never its own; can request runs, and records flow reviews only when a person drives the token from an external MCP client. Function deploys and function requests stay with people. Administers nothing.",
        &["view", "page.view", "page.run", "run.execute", "flow.review", "run.approve"],
        Some(Severity::Major),
    ),
    (
        "ai-setup",
        "Sets up everything with an admin: hosts, groups, people, roles, tokens, approvers, settings, notifications, AI, functions, books, flows, reports, schedules, event sources and the incident agent's setup; secrets and first passwords are entered by a person on the web. Decides nothing: no approvals, deploy decisions or flow reviews; deletes nothing.",
        &[
            "view",
            "host.inspect",
            "host.accept",
            "host.tags",
            "host.move",
            "run.execute",
            "incident.view",
            "incident.resolve",
            "event.manage",
            "incident.processor",
            "notify.self",
            "notify.manage",
            "notify.connect",
            "function.write",
            "book.write",
            "page.view",
            "page.run",
            "page.write",
            "deploy.request",
            "schedule.manage",
            "group.manage",
            "users.manage",
            "roles.manage",
            "tokens.own",
            "tokens.manage",
            "approvers.manage",
            "settings.manage",
            "settings.propose",
            "audit.read",
            "ai.harness.view",
            "pilot.view",
            "pilot.manage",
            "vpilot.manage",
            "ask.manage",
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
  run_max     TEXT NOT NULL DEFAULT '',     -- the role's level: runs without approval and decides up to it; '' = none
  builtin     INTEGER NOT NULL DEFAULT 0,
  enabled     INTEGER NOT NULL DEFAULT 1,   -- 0 = turned off: grants nothing to its holders
  updated_by  TEXT NOT NULL DEFAULT '',
  updated_ms  INTEGER NOT NULL DEFAULT 0
);
";

#[derive(Debug, Clone, Serialize)]
pub struct Role {
    pub name: String,
    pub description: String,
    pub permissions: Vec<String>,
    /// The role's level: at or below, a holder's own run starts without approval and, with
    /// run.approve, the holder decides others' requests; '' = none (every run needs approval).
    pub run_max: String,
    pub builtin: bool,
}

/// Effective permissions of a set of roles.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Perms {
    pub roles: Vec<String>,
    pub set: BTreeSet<String>,
    /// The roles' default level (the highest of the roles): runs without approval and decides up
    /// to it; `None` = none. Action groups may override it (see `limits`).
    #[serde(serialize_with = "ser_sev")]
    pub run_max: Option<Severity>,
    /// Whether any held role has a level, its default or one for some action group: such a holder
    /// with a deciding permission can be an approver somewhere.
    #[serde(skip)]
    pub any_level: bool,
    /// Held roles that are turned off: they grant nothing and are left out of `roles`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub off: Vec<String>,
}

fn ser_sev<S: serde::Serializer>(v: &Option<Severity>, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(v.map(|x| x.as_str()).unwrap_or(""))
}

impl Perms {
    /// Why a holder may not act at all: every role it holds is turned off.
    pub fn turned_off(&self) -> Option<String> {
        (self.roles.is_empty() && !self.off.is_empty()).then(|| match self.off.as_slice() {
            [one] => format!("role {one} is turned off"),
            many => format!("roles {} are turned off", many.join(", ")),
        })
    }

    pub fn has(&self, p: &str) -> bool {
        self.set.contains(p)
    }

    /// May decide `sev` under permission `p` (run.approve, deploy.decide, flow.review) at the level
    /// these perms carry (the default, or a group's when built by `principal_perms_for`).
    pub fn may_decide(&self, p: &str, sev: Severity) -> bool {
        self.has(p) && self.run_max.is_some_and(|m| m >= sev)
    }

    /// Holds `p` and has a level somewhere (default or any action group): can decide something.
    pub fn may_decide_somewhere(&self, p: &str) -> bool {
        self.has(p) && self.any_level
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
    for (name, desc, perms, _ceiling) in BUILTIN {
        let list: Vec<String> =
            if *name == "admin" { all_perms() } else { perms.iter().map(|s| s.to_string()).collect() };
        db.execute(
            "INSERT OR IGNORE INTO role_def (name, description, permissions, run_max, builtin) VALUES (?1,?2,?3,?4,1)",
            params![name, desc, ser(&list), builtin_run_max(name)],
        )?;
    }
    // Tests: a role with the broad setup permissions ai-setup had before it was narrowed, for tests
    // about what a token may not do even when its role allows the tool.
    #[cfg(test)]
    db.execute(
        "INSERT OR IGNORE INTO role_def (name, description, permissions, builtin) VALUES ('test-setup', 'tests', ?1, 0)",
        params![ser(&[
            "view", "host.inspect", "host.accept", "host.tags", "host.move", "group.manage", "function.write", "deploy.request",
            "book.write", "page.view", "page.run", "page.write", "run.execute", "schedule.manage", "audit.read", "settings.propose",
            "notify.self", "notify.silence", "notify.manage", "notify.connect", "incident.view",
            "incident.resolve", "event.manage", "incident.processor",
        ].iter().map(|x| x.to_string()).collect())],
    )?;
    db.execute(
        "UPDATE role_def SET permissions=?1, run_max='critical' WHERE name='admin'",
        params![ser(&all_perms())],
    )?;
    // Permissions added after a database was created go to their built-in roles once.
    let added: &[(&str, &str)] = &[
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
        ("incident.resolve", "ai-responder"),
        ("incident.resolve", "supervisor"),
        ("incident.policy", "supervisor"),
        ("ai.harness.approve", "supervisor"),
        ("incident.resolve", "ai-setup"),
        ("ai.harness.view", "ai-setup"),
        ("pilot.view", "ai-setup"),
    ];
    for (perm, role) in added {
        let key = format!("perms.added.{perm}@{role}");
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
            "SELECT name, description, permissions, builtin, run_max FROM role_def ORDER BY builtin DESC, name",
        )?;
        let v = st
            .query_map([], |r| {
                Ok(Role {
                    name: r.get(0)?,
                    description: r.get(1)?,
                    permissions: serde_json::from_str(&r.get::<_, String>(2)?).unwrap_or_default(),
                    builtin: r.get::<_, i64>(3)? != 0,
                    run_max: r.get(4)?,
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
            "SELECT name, description, permissions, builtin, run_max FROM role_def WHERE name=?1",
            [name],
            |r| {
                Ok(Role {
                    name: r.get(0)?,
                    description: r.get(1)?,
                    permissions: serde_json::from_str(&r.get::<_, String>(2)?).unwrap_or_default(),
                    builtin: r.get::<_, i64>(3)? != 0,
                    run_max: r.get(4)?,
                })
            },
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn put_role(&self, r: &Role, by: &str, now: i64) -> anyhow::Result<()> {
        let mut db = self.db.lock().unwrap();
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let before: Option<(String, String)> = tx
            .query_row("SELECT permissions, run_max FROM role_def WHERE name=?1", [&r.name], |x| {
                Ok((x.get(0)?, x.get(1)?))
            })
            .optional()?;
        tx.execute(
            "INSERT INTO role_def (name, description, permissions, builtin, updated_by, updated_ms, run_max) VALUES (?1,?2,?3,0,?4,?5,?6)
             ON CONFLICT(name) DO UPDATE SET description=?2, permissions=?3, updated_by=?4, updated_ms=?5, run_max=?6",
            params![r.name, r.description, serde_json::to_string(&r.permissions)?, by, now, r.run_max],
        )?;
        let set = |v: &[String]| v.iter().cloned().collect::<BTreeSet<_>>();
        let changed = before.is_some_and(|(permissions, run_max)| {
            let permissions: Vec<String> = serde_json::from_str(&permissions).unwrap_or_default();
            set(&permissions) != set(&r.permissions) || run_max != r.run_max
        });
        if changed {
            crate::store::revoke_invites_of_role(&tx, &r.name)?;
        }
        tx.commit()?;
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
    let mut p = Perms::default();
    for n in &names {
        let row: Option<(String, String, bool)> = db
            .query_row("SELECT permissions, run_max, enabled FROM role_def WHERE name=?1", [n], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get::<_, i64>(2)? != 0))
            })
            .optional()
            .ok()
            .flatten();
        if let Some((_, _, enabled)) = &row {
            if !enabled {
                p.off.push(n.clone());
                continue;
            }
        }
        p.roles.push(n.clone());
        if let Some((list, run, _)) = row {
            p.set.extend(serde_json::from_str::<Vec<String>>(&list).unwrap_or_default());
            // One level: what a holder runs without approval is what it decides as an approver.
            if let Some(m) = Severity::parse(&run) {
                p.run_max = Some(p.run_max.map_or(m, |c| c.max(m)));
            }
            if !p.any_level {
                p.any_level = p.run_max.is_some()
                    || crate::limits::overrides_in(db, n).unwrap_or_default().iter().any(|g| !g.level.is_empty());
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
            let enabled = role_enabled(&s.store.db.lock().unwrap(), &r.name);
            v["enabled"] = json!(enabled);
            v["off"] = json!(!enabled);
            v["holders"] = json!(holders);
            v["group_limits"] =
                json!(crate::limits::overrides_in(&s.store.db.lock().unwrap(), &r.name).unwrap_or_default());
            v
        })
        .collect();
    Ok(json!({"roles": roles, "permissions": catalog_json()}))
}

/// A role change as a compact diff: permissions removed (old side) and added (new side), and the
/// other fields that changed. A new role lists everything on the new side.
fn role_diff(before: Option<&Role>, after: &Role) -> (String, String) {
    let none = |v: &str| if v.is_empty() { "none".to_string() } else { v.to_string() };
    let Some(b) = before else {
        return (
            String::new(),
            format!("permissions={} · level={}", after.permissions.join(","), none(&after.run_max)),
        );
    };
    let removed: Vec<&str> =
        b.permissions.iter().filter(|p| !after.permissions.contains(p)).map(String::as_str).collect();
    let added: Vec<&str> =
        after.permissions.iter().filter(|p| !b.permissions.contains(p)).map(String::as_str).collect();
    let (mut old, mut new) = crate::store::field_diff(&[
        ("level", none(&b.run_max), none(&after.run_max)),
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

/// Whether a role is on (`enabled`); a role that is off grants nothing to its holders.
pub(crate) fn role_enabled(db: &rusqlite::Connection, name: &str) -> bool {
    !matches!(db.query_row("SELECT enabled FROM role_def WHERE name=?1", [name], |r| r.get::<_, i64>(0)), Ok(0))
}

#[derive(serde::Deserialize)]
pub struct EnabledBody {
    pub enabled: bool,
}

/// `PUT /api/roles/:name/enabled`: turns a role off for everyone holding it, or on again. Needs
/// roles.manage; admin cannot be turned off, nor a role whose loss would take away the caller's own
/// roles.manage. Pending run approvals that its holders can no longer decide are passed on as by
/// the step timeout.
pub fn set_enabled(s: &State, p: &crate::api_ops::Principal, name: &str, b: &EnabledBody) -> ApiResult<Value> {
    p.need("roles.manage")?;
    if name == "admin" {
        return Err(err(StatusCode::BAD_REQUEST, "the admin role cannot be turned off"));
    }
    s.store.role(name)?.ok_or_else(|| err(StatusCode::NOT_FOUND, format!("no role {name}")))?;
    crate::guard::may_change_role(s, p, name)?;
    if !b.enabled && p.perms.roles.iter().any(|r| r == name) {
        let rest: Vec<&str> = p.perms.roles.iter().filter(|r| *r != name).map(String::as_str).collect();
        if !s.store.perms_of(&rest.join(",")).has("roles.manage") {
            return Err(err(
                StatusCode::FORBIDDEN,
                format!("turning off {name} would take away your own roles.manage"),
            ));
        }
    }
    let now = virca_proto::now_ms();
    let before = role_enabled(&s.store.db.lock().unwrap(), name);
    s.store.db.lock().unwrap().execute(
        "UPDATE role_def SET enabled=?2, updated_by=?3, updated_ms=?4 WHERE name=?1",
        params![name, b.enabled as i64, p.who(), now],
    )?;
    let word = |on: bool| if on { "on" } else { "off" };
    s.store.audit_change(
        &p.who(),
        if b.enabled { "role.enable" } else { "role.disable" },
        name,
        word(b.enabled),
        Some(word(before)),
        word(b.enabled),
        false,
        now,
    );
    if !b.enabled {
        pass_on_off_holders(s, name, &p.who());
        // The one deactivation that is not cleaned up first: tell the admins what it affects.
        if let Ok(v) = crate::deactivate::role_off_impact(s, p, name) {
            let n = |k: &str| v[k].as_array().map_or(0, Vec::len);
            crate::notify::security(
                s,
                "security.roles",
                "",
                format!(
                    "Role {name} turned off by {}: {} holders, {} enabled schedules running as them, {} approver links",
                    p.who(),
                    n("holders"),
                    n("schedules"),
                    n("approvers")
                ),
            );
        }
    }
    roles_view(s)
}

/// Passes on pending run approvals, deploy requests and flow reviews whose assignees can no longer
/// decide them because `role` is off.
fn pass_on_off_holders(s: &State, role: &str, actor: &str) {
    pass_on_off_run_approvals(s, role, actor);
    let holders = s.store.role_holders(role).unwrap_or_default();
    let now = virca_proto::now_ms();
    let why = format!("role {role} is turned off");
    for d in s.store.deploy_requests().unwrap_or_default().into_iter().filter(|d| d.status == "pending") {
        let sev = Severity::parse(&d.severity).unwrap_or_default();
        let groups = std::slice::from_ref(&d.action_group);
        for n in d.assignees.iter().filter(|n| holders.contains(n)) {
            let can = crate::approvers::principal_perms_for(s, n, now, groups)
                .is_some_and(|q| q.may_decide("deploy.decide", sev));
            // Read again: an earlier pass-on in this loop changed its assignees.
            if let (false, Ok(Some(cur))) = (can, s.store.deploy_request(&d.id)) {
                if cur.status == "pending" && cur.assignees.contains(n) {
                    let _ = crate::approvers::pass_on_deploy(s, &cur, n, actor, "role_off");
                }
            }
        }
    }
    for r in crate::flow_reviews::pending(s) {
        let sev = Severity::parse(&r.severity).unwrap_or_default();
        for n in r.assignees.iter().filter(|n| holders.contains(n)) {
            let can = crate::approvers::principal_perms(s, n, now).is_some_and(|q| q.may_decide("flow.review", sev));
            if !can {
                crate::flow_reviews::pass_on(s, &r.id, n, &why, actor);
            }
        }
    }
}

/// Passes on pending run approvals whose assignees can no longer decide them because `role` is off.
fn pass_on_off_run_approvals(s: &State, role: &str, actor: &str) {
    let holders = s.store.role_holders(role).unwrap_or_default();
    let now = virca_proto::now_ms();
    for a in s.store.approvals(true, 5000).unwrap_or_default().into_iter().filter(|a| a.status == "pending") {
        let sev = Severity::parse(&a.severity).unwrap_or_default();
        let groups = crate::approval::groups_of(s, &a);
        let from: Vec<String> = a
            .assignees
            .iter()
            .filter(|n| holders.contains(n))
            .filter(|n| {
                !crate::approvers::principal_perms_for(s, n, now, &groups)
                    .is_some_and(|q| q.may_decide("run.approve", sev))
            })
            .cloned()
            .collect();
        if !from.is_empty() {
            let _ = crate::approvers::pass_on(s, &a.id, &from, &format!("role {role} is turned off"), actor);
        }
    }
}

#[cfg(test)]
pub(crate) fn role_diff_for_test(before: Option<&Role>, after: &Role) -> (String, String) {
    role_diff(before, after)
}

/// Creates or edits a role (`roles.manage`), from the Web UI or the MCP tool `save_role`: nobody
/// grants a permission or a level they do not hold, nor changes a built-in role or a role that can
/// do more than they can unless admin (`guard`).
pub fn save_role(s: &State, a: &crate::api_ops::Principal, name: &str, b: &RoleBody, create: bool) -> ApiResult<Value> {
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
    crate::guard::may_change_role(s, a, name)?;
    if let Some(bad) = b.permissions.iter().find(|p| !known(p)) {
        return Err(err(StatusCode::BAD_REQUEST, format!("unknown permission {bad}")));
    }
    if !b.run_max.is_empty() && Severity::parse(&b.run_max).is_none() {
        return Err(err(StatusCode::BAD_REQUEST, "level (run_max) must be empty or a severity"));
    }
    // A role's default applies wherever it has no group level, so it may not be above the
    // setter's own level on any group, nor outside any group.
    if let Some(m) = Severity::parse(&b.run_max) {
        let db = s.store.db.lock().unwrap();
        let mine = |g: &[String]| crate::limits::effective_in(&db, &a.perms.roles, g).run;
        if let Some(x) = crate::limits::first_above(&db, &crate::limits::Scope::Everywhere, mine, |_| Some(m)) {
            return Err(err(
                StatusCode::FORBIDDEN,
                format!(
                    "cannot set a level higher than your own: {} is above yours {} ({})",
                    m.as_str(),
                    x.place_text(),
                    crate::approval::limit_text(x.mine)
                ),
            ));
        }
    }
    if let Some(x) = b.permissions.iter().find(|p| !a.perms.set.contains(p.as_str())) {
        return Err(err(StatusCode::FORBIDDEN, format!("cannot grant permission {x} that you do not hold")));
    }
    let mut perms = b.permissions.clone();
    perms.sort();
    perms.dedup();
    let r = Role {
        name: name.into(),
        description: b.description.trim().into(),
        permissions: perms,
        run_max: b.run_max.clone(),
        builtin: existing.as_ref().is_some_and(|e| e.builtin),
    };
    let now = virca_proto::now_ms();
    s.store.put_role(&r, &a.who(), now)?;
    let (old, new) = role_diff(existing.as_ref(), &r);
    if existing.is_none() || !new.is_empty() {
        s.store.audit_change(
            &a.who(),
            if create { "role.create" } else { "role.update" },
            name,
            &format!("{} | level {}", r.permissions.join(","), r.run_max),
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
                save_role(&s, &(&a).into(), &b.name.clone(), &b, true).map(Json)
            }),
        )
        .route(
            "/api/roles/:name/enabled",
            put(|AxState(s): S, a: Auth, Path(n): Path<String>, Json(b): Json<EnabledBody>| async move {
                set_enabled(&s, &(&a).into(), &n, &b).map(Json)
            }),
        )
        .route(
            "/api/roles/:name",
            put(|AxState(s): S, a: Auth, Path(n): Path<String>, Json(b): Json<RoleBody>| async move {
                save_role(&s, &(&a).into(), &n, &b, false).map(Json)
            })
            .delete(|AxState(s): S, a: Auth, Path(n): Path<String>| async move {
                a.need("roles.manage")?;
                let r = s.store.role(&n)?.ok_or_else(|| err(StatusCode::NOT_FOUND, format!("no role {n}")))?;
                if r.builtin {
                    return Err(err(StatusCode::BAD_REQUEST, "built-in roles cannot be deleted"));
                }
                crate::guard::may_change_role(&s, &(&a).into(), &n)?;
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

    /// The eval scenarios give their principals and tools permission names; they must be the
    /// catalog's, so an eval checks the same names VIRCA enforces.
    #[test]
    fn eval_scenarios_use_catalog_permission_names() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../evals/scenarios");
        let mut seen = 0;
        for e in std::fs::read_dir(&dir).unwrap().flatten() {
            let text = std::fs::read_to_string(e.path()).unwrap();
            let doc: serde_yaml::Value = serde_yaml::from_str(&text).unwrap();
            let mut names: Vec<String> = doc["principal"]["perms"]
                .as_sequence()
                .map(|l| l.iter().filter_map(|v| v.as_str().map(String::from)).collect())
                .unwrap_or_default();
            for t in doc["sandbox_tools"].as_sequence().into_iter().flatten() {
                if let Some(p) = t["required_perm"].as_str() {
                    names.push(p.to_string());
                }
            }
            for n in names {
                seen += 1;
                assert!(known(&n), "{}: {n} is not a VIRCA permission", e.path().display());
            }
        }
        assert!(seen > 10, "{seen}");
    }

    #[test]
    fn a_turned_off_role_grants_nothing_until_turned_on() {
        use crate::api_ops::Principal;
        let s = State::for_test();
        s.store.create_user("boss", "x", "admin", 0).unwrap();
        s.store.create_user("lead", "x", "supervisor", 0).unwrap();
        s.store.create_user("both", "x", "operator,supervisor", 0).unwrap();
        s.store.create_user("op", "x", "operator", 0).unwrap();
        s.store.set_approvers("op", &["lead".into()], "boss", 0).unwrap();
        s.store.add_mcp_token("sup_ai", "hash-sup_ai", "ai-supervisor", "boss", 1).unwrap();
        let boss = Principal::for_test(&s, "boss", "admin", false);
        let off = |name: &str| set_enabled(&s, &boss, name, &EnabledBody { enabled: false });
        // admin cannot be turned off; nor a role whose loss takes away the caller's roles.manage.
        assert_eq!(off("admin").unwrap_err().0, StatusCode::BAD_REQUEST);
        let mgr = Role {
            name: "mgr".into(),
            description: String::new(),
            permissions: vec!["view".into(), "roles.manage".into()],
            run_max: String::new(),
            builtin: false,
        };
        s.store.put_role(&mgr, "t", 0).unwrap();
        let m = Principal::for_test(&s, "m", "mgr", false);
        let e = set_enabled(&s, &m, "mgr", &EnabledBody { enabled: false }).unwrap_err();
        assert!(e.1.contains("your own roles.manage"), "{}", e.1);
        // A pending request assigned to lead passes on when supervisor is turned off.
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
        assert!(crate::ai_approver::usable_for_test(&s, "sup_ai"));
        off("supervisor").unwrap();
        off("ai-supervisor").unwrap();
        assert_eq!(s.store.approval(&id).unwrap().unwrap().assignees, vec!["boss".to_string()]);
        assert!(s
            .store
            .audit_recent(20)
            .unwrap()
            .iter()
            .any(|a| a.action == "role.disable" && a.target == "supervisor"));
        // Holders: with no role left on they cannot act; with another role on they keep only that.
        let why = Principal::load(&s, "lead").err().unwrap_or_default();
        assert!(why.contains("role supervisor is turned off"), "{why}");
        assert!(Principal::load(&s, "mcp:sup_ai").err().unwrap_or_default().contains("turned off"));
        assert!(!crate::ai_approver::usable_for_test(&s, "sup_ai"), "an AI approver with its role off is not live");
        let both = Principal::load(&s, "both").unwrap();
        assert!(!both.has("run.approve") && both.has("book.write"));
        assert_eq!(both.perms.run_max, Some(Severity::Minor));
        // Turned on again.
        set_enabled(&s, &boss, "supervisor", &EnabledBody { enabled: true }).unwrap();
        assert!(Principal::load(&s, "lead").unwrap().has("run.approve"));
    }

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
            run_max: "minor".into(),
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
    fn built_in_levels_run_and_decide_alike() {
        let st = Store::memory();
        let level = |r: &str| st.perms_of(r).run_max;
        assert_eq!(level("admin"), Some(Severity::Critical));
        for r in ["supervisor", "ai-supervisor"] {
            assert_eq!(level(r), Some(Severity::Major), "{r}");
            assert!(st.perms_of(r).has("run.execute"), "{r} may request runs");
            assert_eq!(st.perms_of(r).run_max, Some(Severity::Major), "one level decides too");
        }
        for r in ["operator", "ai-operator", "ai-setup"] {
            assert_eq!(level(r), Some(Severity::Minor), "{r}");
        }
        assert_eq!(level("viewer"), None);
        assert!(!st.perms_of("viewer").has("run.execute"), "only viewer cannot request runs");
        assert_eq!(level("viewer,ai-operator"), Some(Severity::Minor), "the highest of the roles");
    }

    #[test]
    fn migrate_does_not_overwrite_custom_roles_or_admin_edits() {
        let st = Store::memory();
        let custom = Role {
            name: "ops-custom".into(),
            description: "custom".into(),
            permissions: vec!["view".into()],
            run_max: String::new(),
            builtin: false,
        };
        st.put_role(&custom, "admin", 1).unwrap();
        let mut sup = st.role("supervisor").unwrap().unwrap();
        sup.permissions.retain(|p| p != "notify.manage");
        st.put_role(&sup, "admin", 2).unwrap();

        migrate(&st.db.lock().unwrap()).unwrap();
        assert_eq!(st.role("ops-custom").unwrap().unwrap().permissions, vec!["view".to_string()]);
        assert!(!st.role("supervisor").unwrap().unwrap().permissions.contains(&"notify.manage".to_string()));
        let admin = st.perms_of("admin");
        assert!(CATALOG.iter().all(|c| admin.has(c.0)));
        assert_eq!(admin.run_max, Some(Severity::Critical));
    }

    #[test]
    fn later_permissions_reach_existing_built_in_roles_once() {
        let later = ["incident.resolve", "ai.harness.view", "pilot.view"];
        // A database whose built-in roles were saved before these permissions existed.
        let dir = std::env::temp_dir().join(format!("vserv-perms-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("main.db");
        {
            let db = rusqlite::Connection::open(&path).unwrap();
            db.execute_batch(SCHEMA).unwrap();
            for (name, _, perms, _) in BUILTIN.iter().filter(|b| b.0 != "admin") {
                let list: Vec<&str> = perms.iter().copied().filter(|p| !later.contains(p)).collect();
                db.execute(
                    "INSERT INTO role_def (name, permissions, builtin) VALUES (?1, ?2, 1)",
                    params![name, serde_json::to_string(&list).unwrap()],
                )
                .unwrap();
            }
        }
        let st = Store::open(&path).unwrap();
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
CREATE TABLE audit_log (
  id      INTEGER PRIMARY KEY AUTOINCREMENT,
  at_ms   INTEGER NOT NULL,
  actor   TEXT NOT NULL,
  action  TEXT NOT NULL,
  target  TEXT NOT NULL DEFAULT '',
  detail  TEXT NOT NULL DEFAULT ''
);
CREATE INDEX audit_log_at ON audit_log(at_ms);
";

    #[test]
    fn first_release_main_db_opens_with_the_new_audit_columns() {
        let dir = std::env::temp_dir().join(format!("vserv-perms-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("main.db");
        rusqlite::Connection::open(&path).unwrap().execute_batch(FIRST_RELEASE_TABLES).unwrap();
        let st = Store::open(&path).unwrap();
        st.audit("boss", "test", "x", "", 0);
        let n: i64 = st.db.lock().unwrap().query_row("SELECT COUNT(*) FROM audit_log", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 1, "audit_log has its new columns");
    }
}
