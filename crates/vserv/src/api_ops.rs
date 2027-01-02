// SPDX-License-Identifier: AGPL-3.0-only

//! Functions, deployments, ActionBooks, ActionFlows and runs.
//!
//! Each operation takes a [`Principal`] so the Web API and MCP share one set of rules:
//! - viewer reads, operator writes and runs, supervisor decides;
//! - function approval and deploy go through deploy requests (see `requests`);
//! - what anyone may do comes from the permissions of their roles (`perms`), the same for people
//!   and MCP tokens; deciding your own request or flow needs `self.decide`.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Path, Query, State as AxState};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use virca_proto::now_ms;

use crate::api::{err, ApiResult, Auth};
use crate::content::{self, OSES};
use crate::exec::{self, StartRequest};
use crate::registry::State;

/// Who is acting: a person (Web UI) or an MCP token, with the permissions of its roles. `via_mcp`
/// only names the principal (`mcp:<token>`); it never decides what is allowed.
///
/// `name` is private so callers cannot accidentally pass a bare token name to `audit`,
/// `set_setting`, or ownership checks: use [`Principal::who`] for actor identity,
/// [`Principal::is_author`] for self-decision checks, [`Principal::human_username`] when an
/// operation requires a real user account, and [`Principal::display_name`] only for UI/chat labels.
#[derive(Clone)]
pub struct Principal {
    name: String,
    /// Comma separated roles, for display.
    pub role: String,
    pub via_mcp: bool,
    pub perms: crate::perms::Perms,
    /// Set when a runner acts for the person who sent an ask request: `name` is that person.
    pub ask: Option<i64>,
    /// Set when the AI agent handles an incident: the principal is the incident processor's
    /// (user or token, unchanged), and its runs are linked to this incident.
    pub incident: Option<i64>,
    /// The `ask_run` row a builtin runner acts in: its writes to the request (finish, wait,
    /// checkpoint) count only while that run still holds the claim.
    ask_run: Option<i64>,
    /// Set when a language model chooses the calls (builtin agent, AI thread, incident agent):
    /// what it sends is model output, never a person's form input. See [`Principal::model_driven`].
    model: bool,
    /// Set when the ask run was claimed by an external runner (`external:<name>` in `ask_run.runner`).
    external_runner: bool,
    /// Set only when a trigger started the run with no person present (a schedule firing, an
    /// response step) and for what that run starts (flow books, handoffs, the AI's runs).
    /// Never set because an AI or an MCP token is involved: an external MCP client or an
    /// interactive Ask is a person's request. Unattended, a run above the Run-as level is refused
    /// instead of being sent for approval.
    pub unattended: Option<Trigger>,
    /// A run whose tools are narrowed to a fixed allow-list on top of its role (the incident
    /// agent's [`crate::mcp::TOOL_PROFILES`]): tools outside it are neither listed nor callable.
    pub tool_profile: Option<&'static str>,
    /// The incident agent run (`incident_agent_run` id) a principal with a tool profile acts in.
    pub agent_run: Option<i64>,
}

/// The trigger an unattended run acts for, and whose name it runs in.
#[derive(Debug, Clone, PartialEq)]
pub struct Trigger {
    /// "schedule" or "agent".
    pub kind: &'static str,
    /// The schedule's name, or the incident (`incident #N`) the agent acts on.
    pub name: String,
    /// Its Run as (a user or `mcp:<token>`).
    pub run_as: String,
}

impl Trigger {
    pub fn schedule(name: &str, run_as: &str) -> Self {
        Trigger { kind: "schedule", name: name.to_string(), run_as: run_as.to_string() }
    }
    /// The incident agent acting on incident `name` (`incident #N`) as its group's Run as.
    pub fn agent(name: &str, run_as: &str) -> Self {
        Trigger { kind: "agent", name: name.to_string(), run_as: run_as.to_string() }
    }
    /// How runs it starts name their requester: `schedule:<name> as <run_as>` or
    /// `agent:<name> as <run_as>`, so the account stays visible and [`Principal::load`] can rebuild it.
    pub fn requester(&self) -> String {
        format!("{}:{} as {}", self.kind, self.name, self.run_as)
    }
    fn label(&self) -> String {
        let what = if self.kind == "agent" { "the incident agent on" } else { "schedule" };
        format!("{what} {} as {}", self.name, self.run_as)
    }
}

/// What a run request does: start now (with the rule that let an unattended run through, if any)
/// or wait for approval.
#[derive(Debug, Clone, PartialEq)]
pub enum RunGate {
    Start(Option<String>),
    Approval,
}

impl Principal {
    /// The principal behind a stored actor string (`user` or `mcp:<token>`) as it stands now: an
    /// expired token or inactive user cannot act any more.
    pub fn load(s: &State, who: &str) -> Result<Principal, String> {
        // An unattended run's requester (`schedule:<name> as <run_as>`, `rule:<name> as <run_as>`):
        // that Run as, still marked unattended, so a book it hands off to is refused above the
        // level instead of being queued for approval.
        for (prefix, kind) in [("schedule:", "schedule"), ("agent:", "agent")] {
            if let Some(rest) = who.strip_prefix(prefix) {
                let (name, run_as) = rest.split_once(" as ").ok_or_else(|| format!("{who}: no Run as"))?;
                let p = Principal::load(s, run_as)?;
                let t = Trigger { kind, name: name.to_string(), run_as: run_as.to_string() };
                return Ok(p.with_unattended(Some(t)));
            }
        }
        let now = now_ms();
        match who.strip_prefix("mcp:") {
            Some(name) => {
                let t = s
                    .store
                    .mcp_tokens()
                    .map_err(|e| e.to_string())?
                    .into_iter()
                    .find(|t| t.name == name && s.store.token_live(t, now))
                    .ok_or_else(|| format!("token {name} is revoked or expired"))?;
                let perms = s.store.perms_of(&t.role);
                if let Some(why) = perms.turned_off() {
                    return Err(format!("token {name}: {why}"));
                }
                Ok(Principal::mcp_token(t.name, t.role, perms))
            }
            None => {
                let u = s
                    .store
                    .user(who)
                    .ok()
                    .flatten()
                    .filter(|u| u.can_act(now))
                    .ok_or_else(|| format!("{who} is not an active user"))?;
                let perms = s.store.perms_of(&u.role);
                if let Some(why) = perms.turned_off() {
                    return Err(format!("{who}: {why}"));
                }
                Ok(Principal::user(u.username, u.role, perms))
            }
        }
    }

    pub fn user(username: impl Into<String>, role: impl Into<String>, perms: crate::perms::Perms) -> Self {
        Principal {
            name: username.into(),
            role: role.into(),
            via_mcp: false,
            perms,
            ask: None,
            ask_run: None,
            incident: None,
            model: false,
            external_runner: false,
            unattended: None,
            tool_profile: None,
            agent_run: None,
        }
    }

    pub fn mcp_token(token_name: impl Into<String>, role: impl Into<String>, perms: crate::perms::Perms) -> Self {
        Principal {
            name: token_name.into(),
            role: role.into(),
            via_mcp: true,
            perms,
            ask: None,
            ask_run: None,
            incident: None,
            model: false,
            external_runner: false,
            unattended: None,
            tool_profile: None,
            agent_run: None,
        }
    }

    pub fn ask_runner(
        username: impl Into<String>,
        role: impl Into<String>,
        perms: crate::perms::Perms,
        ask_id: i64,
    ) -> Self {
        Principal {
            name: username.into(),
            role: role.into(),
            via_mcp: true,
            perms,
            ask: Some(ask_id),
            ask_run: None,
            incident: None,
            model: true,
            external_runner: false,
            unattended: None,
            tool_profile: None,
            agent_run: None,
        }
    }

    /// The same principal, acting for one alert incident (the built-in incident AI agent).
    pub fn for_incident(mut self, incident_id: i64) -> Self {
        self.incident = Some(incident_id);
        self.model = true;
        self
    }

    /// The same principal, acting for an AI schedule or incident agent run.
    /// Who a run it starts is requested by: an unattended run's [`Trigger::requester`] so its
    /// handoffs stay unattended (and show the account); otherwise [`Self::who`].
    pub fn run_requester(&self) -> String {
        self.unattended.as_ref().map(Trigger::requester).unwrap_or_else(|| self.who())
    }

    pub fn with_unattended(mut self, t: Option<Trigger>) -> Self {
        self.unattended = t;
        self
    }

    /// Whether a run of `sev` on `groups` starts now or waits for approval, by the principal's
    /// "Runs up to" for those groups (people and AI alike; run.execute is checked by the caller).
    /// An unattended run (a schedule or incident action, see [`Trigger`]) starts within that limit,
    /// with the rule to record, and is refused above it: unattended runs never queue approvals.
    pub fn run_gate(
        &self,
        s: &State,
        what: &str,
        sev: crate::content::LiveSeverity,
        groups: &[String],
    ) -> ApiResult<RunGate> {
        let limit = crate::limits::effective(s, &self.perms.roles, groups).run;
        let within = limit.is_some_and(|m| sev.severity() <= m);
        let Some(c) = &self.unattended else {
            return Ok(if within { RunGate::Start(None) } else { RunGate::Approval });
        };
        // Nobody is there to ask: a Run as that may not run at all is refused, whatever its level.
        if !self.has("run.execute") {
            return Err(crate::api::err(
                StatusCode::FORBIDDEN,
                format!("{} cannot run {what}: role {} lacks run.execute", c.label(), self.perms.roles.join(",")),
            ));
        }
        if !within {
            return Err(crate::api::err(
                StatusCode::FORBIDDEN,
                format!(
                    "above the run limit of role {} ({}): {what} is {}",
                    self.perms.roles.join(","),
                    crate::approval::limit_text(limit),
                    sev.as_str()
                ),
            ));
        }
        Ok(RunGate::Start(Some(format!(
            "{} within its Run-as level {}",
            c.label(),
            crate::approval::limit_text(limit)
        ))))
    }

    /// The same principal, acting in one builtin `ask_run`.
    pub fn in_ask_run(mut self, run_id: i64) -> Self {
        self.ask_run = Some(run_id);
        self
    }

    /// The same principal, marked as acting for an external runner rather than the built-in AI agent.
    pub fn by_external_runner(mut self, external: bool) -> Self {
        self.external_runner = external;
        self
    }

    /// The `ask_run` this principal acts in (builtin runner); `None` for a request token.
    pub fn ask_run(&self) -> Option<i64> {
        self.ask_run
    }

    /// The same principal, with a language model choosing its calls (an AI thread run).
    pub fn for_model(mut self) -> Self {
        self.model = true;
        self
    }

    /// Whether an agent acts for someone: an Ask run, the incident AI, an AI thread (a model choosing
    /// the calls) or an unattended run. Such a principal gets no setup tools (`guard`).
    pub fn delegated(&self) -> bool {
        self.ask.is_some() || self.incident.is_some() || self.model || self.unattended.is_some()
    }

    /// Whether the call's arguments come from an MCP client or a model rather than a person's own
    /// form: such calls never set or remove credentials.
    pub fn model_driven(&self) -> bool {
        self.via_mcp || self.model
    }

    #[cfg(test)]
    pub fn for_test(s: &State, name: &str, roles: &str, via_mcp: bool) -> Self {
        Principal {
            name: name.into(),
            role: roles.into(),
            via_mcp,
            perms: s.store.perms_of(roles),
            ask: None,
            ask_run: None,
            incident: None,
            model: false,
            external_runner: false,
            unattended: None,
            tool_profile: None,
            agent_run: None,
        }
    }

    pub fn need(&self, perm: &str) -> ApiResult<()> {
        crate::perms::need(&self.perms, perm)
    }

    pub fn has(&self, perm: &str) -> bool {
        self.perms.has(perm)
    }

    /// Canonical actor identity for audit logs, settings, requesters, and approver matching:
    /// `username` for people (including ask runners acting on their behalf), or `mcp:<token>`.
    pub fn who(&self) -> String {
        if self.via_mcp && self.ask.is_none() {
            format!("mcp:{}", self.name)
        } else {
            self.name.clone()
        }
    }

    /// Actor string for MCP call audit entries (includes ask context when running for a request).
    pub fn mcp_audit_actor(&self) -> String {
        match (self.ask, self.incident) {
            (Some(id), _) if self.external_runner => format!("{} (ask #{id}, external agent)", self.name),
            (Some(id), _) => format!("{} (ask #{id}, ai agent)", self.name),
            (None, Some(id)) if self.tool_profile.is_some() => {
                format!("{} (incident #{id}, incident agent)", self.who())
            }
            (None, Some(id)) => format!("{} (incident #{id}, ai agent)", self.who()),
            (None, None) if self.tool_profile.is_some() => format!("{} (incident formation)", self.who()),
            _ => self.who(),
        }
    }

    /// Bare username when this principal is a human user (not a standalone MCP token).
    pub fn human_username(&self) -> Option<&str> {
        (!self.via_mcp).then_some(self.name.as_str())
    }

    /// Bare display label (username or token name without `mcp:` prefix). Never use for audit or
    /// authorization keys — use [`Principal::who`] instead.
    pub fn display_name(&self) -> &str {
        &self.name
    }

    /// True if `author` refers to this principal (handles legacy content rows saved as bare token name).
    pub fn is_author(&self, author: &str) -> bool {
        author == self.who() || author == self.name
    }

    /// Deciding something that `author` asked for or wrote: needs `self.decide` when it is you.
    pub fn check_not_self(&self, author: &str) -> ApiResult<bool> {
        let mine = self.is_author(author);
        if mine && !self.has("self.decide") {
            return Err(err(
                StatusCode::FORBIDDEN,
                "self_decision: your own request needs someone else (or the self.decide permission)",
            ));
        }
        Ok(mine)
    }
}

impl From<&Auth> for Principal {
    fn from(a: &Auth) -> Self {
        Principal::user(a.user.username.clone(), a.user.role.clone(), a.perms.clone())
    }
}

fn bad(msg: impl Into<String>) -> crate::api::ApiError {
    err(StatusCode::BAD_REQUEST, msg)
}

fn not_found(msg: impl Into<String>) -> crate::api::ApiError {
    err(StatusCode::NOT_FOUND, msg)
}

fn check_os(os: &str) -> ApiResult<()> {
    if OSES.contains(&os) {
        Ok(())
    } else {
        Err(bad(format!("os must be one of {}", OSES.join(", "))))
    }
}

// ---- functions -----------------------------------------------------------------

/// Each action group of the file's OS and where the file stands there: `deployed` (vN), `pending`
/// (a request waits), `rejected` (the last decision after the deployed version refused it) or
/// `none`. A deploy is decided per group, so this, not the file state, says where a file runs.
fn group_status(
    name: &str,
    os: &str,
    groups: &[crate::groups::ActionGroup],
    deployed: &[crate::repo::Deployment],
    requests: &[crate::requests::DeployRequest],
) -> Vec<Value> {
    groups
        .iter()
        .filter(|g| g.os == os)
        .map(|g| {
            let dep = deployed.iter().find(|d| d.action_group == g.name && d.name == name && d.os == os);
            let mine = |d: &&crate::requests::DeployRequest| d.action_group == g.name && d.name == name && d.os == os;
            let pending = requests.iter().filter(mine).filter(|d| d.status == "pending").max_by_key(|d| d.created_ms);
            let rejected = requests
                .iter()
                .filter(mine)
                .filter(|d| d.status == "rejected" && d.decided_ms > dep.map(|x| x.deployed_ms).unwrap_or(0))
                .max_by_key(|d| d.decided_ms);
            let status = if pending.is_some() {
                "pending"
            } else if rejected.is_some() {
                "rejected"
            } else if dep.is_some() {
                "deployed"
            } else {
                "none"
            };
            json!({
                "action_group": g.name,
                "status": status,
                "deployed": dep.map(|d| json!({"version": d.version, "by": d.deployed_by, "ms": d.deployed_ms})),
                "pending": pending.map(|d| json!({"id": d.id, "version": d.version, "by": d.requester, "ms": d.created_ms})),
                "rejected": rejected.map(|d| json!({"id": d.id, "version": d.version, "by": d.decided_by, "ms": d.decided_ms, "note": d.note})),
            })
        })
        .collect()
}

pub fn list_functions(s: &State, p: &Principal) -> ApiResult<Value> {
    p.need("view")?;
    let deployed = s.store.deployments(None, None)?;
    let groups_all = s.store.groups()?;
    let requests = s.store.deploy_requests()?;
    let files: Vec<Value> = s
        .store
        .function_files()?
        .into_iter()
        .map(|f| {
            let groups: Vec<Value> = deployed
                .iter()
                .filter(|d| d.name == f.name && d.os == f.os)
                .map(|d| json!({"action_group": d.action_group, "version": d.version}))
                .collect();
            let mut v = serde_json::to_value(&f).unwrap_or_default();
            v["deployed"] = Value::Array(groups);
            v["groups"] = json!(group_status(&f.name, &f.os, &groups_all, &deployed, &requests));
            v
        })
        .collect();
    Ok(json!({ "files": files }))
}

pub fn get_function(s: &State, p: &Principal, name: &str, os: &str, version: Option<i64>) -> ApiResult<Value> {
    p.need("view")?;
    let f =
        s.store.function_file(name, os, version)?.ok_or_else(|| not_found(format!("no function file {os}/{name}")))?;
    let versions = s.store.function_versions(name, os)?;
    let groups =
        group_status(name, os, &s.store.groups()?, &s.store.deployments(None, None)?, &s.store.deploy_requests()?);
    Ok(json!({ "file": f, "versions": versions, "groups": groups }))
}

pub fn save_function(s: &State, p: &Principal, name: &str, os: &str, content: &str, note: &str) -> ApiResult<Value> {
    p.need("function.write")?;
    let saved = content::save_function_file(s, name, os, content, note, &p.who()).map_err(bad)?;
    Ok(json!({ "name": name, "os": os, "version": saved.version, "state": "draft", "check": saved.check }))
}

pub fn validate_function(name: &str, content: &str) -> Value {
    serde_json::to_value(content::check_function_file(name, content)).unwrap_or_default()
}

/// `force` removes it even while ActionBooks import it; those books then fail on this group's hosts.
pub async fn undeploy(s: &State, p: &Principal, group: &str, name: &str, os: &str, force: bool) -> ApiResult<Value> {
    p.need("function.undeploy")?;
    let used = crate::requests::users_of(s, name, &content_fn_names(s, name, os)?)?;
    let books: Vec<&str> = used.0.iter().filter_map(|b| b["name"].as_str()).collect();
    if !books.is_empty() && !force {
        return Err(err(
            StatusCode::CONFLICT,
            format!(
                "ActionBooks still import {name}: {}",
                used.0.iter().filter_map(|b| b["name"].as_str()).collect::<Vec<_>>().join(", ")
            ),
        ));
    }
    if !s.store.undeploy(group, name, os)? {
        return Err(not_found("not deployed"));
    }
    audit_undeploy(s, p, group, name, os, &books);
    crate::deploy::push_group(s, Some(group)).await;
    Ok(json!({ "deployed": false }))
}

/// Deletes a function file and all its versions from VSERV. Refused while a group has it or a deploy
/// request for it waits; while ActionBooks import it unless `force`. `dry_run` only reports.
pub fn delete_function(s: &State, p: &Principal, name: &str, os: &str, force: bool, dry_run: bool) -> ApiResult<Value> {
    p.need("function.delete")?;
    let versions = s.store.function_versions(name, os)?;
    if versions.is_empty() {
        return Err(not_found("no such function file"));
    }
    let groups: Vec<String> =
        s.store.deployments(None, Some(os))?.into_iter().filter(|d| d.name == name).map(|d| d.action_group).collect();
    let pending = s.store.pending_requests_for_file(name, os)?;
    let used = crate::requests::users_of(s, name, &content_fn_names(s, name, os)?)?;
    let books: Vec<&str> = used.0.iter().filter_map(|b| b["name"].as_str()).collect();
    let report = json!({"name": name, "os": os, "versions": versions.len(), "deployed_to": groups, "pending_requests": pending, "used_by": books});
    if dry_run {
        return Ok(report);
    }
    let deployed = |groups: &[String]| {
        err(StatusCode::CONFLICT, format!("{name} is deployed to {}: undeploy it first", groups.join(", ")))
    };
    let requested =
        || err(StatusCode::CONFLICT, format!("a deploy request for {name} is waiting: decide or cancel it first"));
    if !groups.is_empty() {
        return Err(deployed(&groups));
    }
    if !pending.is_empty() {
        return Err(requested());
    }
    if !books.is_empty() && !force {
        return Err(err(StatusCode::CONFLICT, format!("ActionBooks still import {name}: {}", books.join(", "))));
    }
    // Deployments and pending requests are checked again in the transaction that deletes.
    let n = match s.store.delete_function_file(name, os)? {
        crate::repo::FileDeletion::Deleted(n) => n,
        crate::repo::FileDeletion::Deployed(groups) => return Err(deployed(&groups)),
        crate::repo::FileDeletion::Requested(_) => return Err(requested()),
    };
    let detail = if books.is_empty() {
        format!("{n} versions")
    } else {
        format!("{n} versions; forced, still imported by {}", books.join(", "))
    };
    s.store.audit(&p.who(), "function.delete", &format!("{os}/{name}"), &detail, now_ms());
    Ok(json!({"deleted": n}))
}

#[derive(Deserialize)]
struct DeleteQ {
    #[serde(default)]
    force: bool,
    #[serde(default)]
    dry_run: bool,
}

fn audit_undeploy(s: &State, p: &Principal, group: &str, name: &str, os: &str, books: &[&str]) {
    let detail = if books.is_empty() {
        group.to_string()
    } else {
        format!("{group}; forced, still imported by {}", books.join(", "))
    };
    s.store.audit(&p.who(), "function.undeploy", &format!("{os}/{name}"), &detail, now_ms());
}

/// Several function files out of one group at once. Each file is checked like a single undeploy;
/// files still imported by ActionBooks stay and are reported. `dry_run` only reports.
pub async fn undeploy_many(
    s: &State,
    p: &Principal,
    group: &str,
    names: &[String],
    dry_run: bool,
    force: bool,
) -> ApiResult<Value> {
    p.need("function.undeploy")?;
    if names.is_empty() && !dry_run {
        return Err(err(StatusCode::BAD_REQUEST, "name the files to undeploy"));
    }
    let deployed = s.store.deployments(Some(group), None)?;
    let mut files = vec![];
    let mut removed = 0;
    for d in deployed.iter().filter(|d| names.is_empty() || names.iter().any(|n| n == &d.name)) {
        let used = crate::requests::users_of(s, &d.name, &content_fn_names(s, &d.name, &d.os)?)?;
        let books: Vec<&str> = used.0.iter().filter_map(|b| b["name"].as_str()).collect();
        let ok = books.is_empty();
        if (ok || force) && !dry_run && s.store.undeploy(group, &d.name, &d.os)? {
            audit_undeploy(s, p, group, &d.name, &d.os, &books);
            removed += 1;
        }
        files.push(json!({"name": d.name, "os": d.os, "version": d.version, "ok": ok, "used_by": books}));
    }
    if removed > 0 {
        crate::deploy::push_group(s, Some(group)).await;
    }
    Ok(json!({"group": group, "dry_run": dry_run, "removed": removed, "files": files}))
}

#[derive(Deserialize)]
struct UndeployMany {
    #[serde(default)]
    names: Vec<String>,
    #[serde(default)]
    dry_run: bool,
    #[serde(default)]
    force: bool,
}

fn content_fn_names(s: &State, name: &str, os: &str) -> anyhow::Result<Vec<String>> {
    let f = s.store.function_file(name, os, None)?;
    Ok(f.map(|f| crate::requests::function_hashes(&f.content).into_keys().collect()).unwrap_or_default())
}

// ---- books and flows -----------------------------------------------------------

fn check_kind(kind: &str) -> ApiResult<()> {
    if kind == "book" || kind == "flow" {
        Ok(())
    } else {
        Err(not_found("unknown kind"))
    }
}

pub fn list_books(s: &State, p: &Principal, kind: &str) -> ApiResult<Value> {
    p.need("view")?;
    check_kind(kind)?;
    let mut items = vec![];
    for b in s.store.books(kind)? {
        let mut v = serde_json::to_value(&b).unwrap_or_default();
        if kind == "flow" {
            v["reviewed"] = json!(s.store.flow_review(&b.name, &b.sha256)?.is_some());
            v["review_state"] = crate::flow_reviews::state_of(s, &b);
            let cur = s.store.book(kind, &b.name, None)?;
            v["durable"] = json!(cur.as_ref().is_some_and(crate::flow::is_durable));
            v["concurrency"] = json!(cur.as_ref().map(crate::flow::concurrency_of));
        }
        items.push(v);
    }
    Ok(json!({ "items": items }))
}

pub fn get_book(s: &State, p: &Principal, kind: &str, name: &str, version: Option<i64>) -> ApiResult<Value> {
    p.need("view")?;
    check_kind(kind)?;
    let b = s.store.book(kind, name, version)?.ok_or_else(|| not_found(format!("no {kind} {name}")))?;
    let review = if kind == "flow" { s.store.flow_review(name, &b.sha256)? } else { None };
    // The same analysis approvers see, so anyone can tell what it does before running it.
    let deps = if kind == "flow" { crate::flow::full_dependencies(s, &b) } else { json!({}) };
    let analysis = crate::review::analyze(s, kind, name, b.version, 0, &deps);
    let runs: Vec<Value> = if kind == "book" {
        s.store.executions_for_book(name, 10)?.into_iter().map(|e| json!(e)).collect()
    } else {
        s.store.flow_runs_for_flow(name, 10)?.into_iter().map(|r| json!(r)).collect()
    };
    let durable = kind == "flow" && crate::flow::is_durable(&b);
    let concurrency = if kind == "flow" { json!(crate::flow::concurrency_of(&b)) } else { Value::Null };
    Ok(json!({ "item": b, "versions": s.store.book_versions(kind, name)?, "review": review,
               "review_state": if kind == "flow" { crate::flow_reviews::state_of(s, &b) } else { Value::Null },
               "review_history": if kind == "flow" { json!(crate::flow_reviews::history(s, name)) } else { Value::Null },
               "analysis": analysis, "runs": runs,
               "durable": durable, "concurrency": concurrency }))
}

pub fn save_book(s: &State, p: &Principal, kind: &str, name: &str, content: &str) -> ApiResult<Value> {
    p.need("book.write")?;
    check_kind(kind)?;
    let before = s.store.book(kind, name, None)?.map(|b| b.version).unwrap_or(0);
    let who = p.who();
    let saved = content::save_script(s, kind, name, content, &who).map_err(bad)?;
    if saved.version != before {
        crate::notify::book_saved(s, kind, name, saved.version, &who);
        if kind == "flow" {
            crate::flow_reviews::open(s, name);
        }
    }
    Ok(json!({ "name": name, "version": saved.version, "check": saved.check }))
}

pub fn validate_book(s: &State, p: &Principal, kind: &str, content: &str) -> ApiResult<Value> {
    p.need("view")?;
    check_kind(kind)?;
    Ok(serde_json::to_value(content::check_script(s, kind, "", content)?).unwrap_or_default())
}

/// Deletes an ActionBook or ActionFlow with all versions. Refused while schedules, workflows
/// or waiting approvals use it, unless `force`. `dry_run` only reports the users.
pub fn delete_book(s: &State, p: &Principal, kind: &str, name: &str, force: bool, dry_run: bool) -> ApiResult<Value> {
    p.need("book.delete")?;
    check_kind(kind)?;
    let book = s.store.book(kind, name, None)?.ok_or_else(|| not_found("not found"))?;
    let schedules: Vec<String> =
        s.store.schedules()?.into_iter().filter(|x| x.kind == kind && x.target == name).map(|x| x.name).collect();
    let flows: Vec<String> = if kind == "book" {
        s.store
            .books("flow")?
            .into_iter()
            .filter_map(|f| s.store.book("flow", &f.name, None).ok().flatten())
            .filter(|f| crate::flow::dependencies(s, f).contains_key(name))
            .map(|f| f.name)
            .collect()
    } else {
        vec![]
    };
    let approvals: Vec<String> =
        s.store.approvals(true, 1000)?.into_iter().filter(|a| a.kind == kind && a.name == name).map(|a| a.id).collect();
    let used = !(schedules.is_empty() && flows.is_empty() && approvals.is_empty());
    let report = json!({"name": name, "kind": kind, "versions": book.version, "schedules": schedules, "flows": flows,
        "pending_approvals": approvals.len()});
    if dry_run {
        return Ok(report);
    }
    if used && !force {
        return Err(err(StatusCode::CONFLICT, format!("{name} is still in use: {report}")));
    }
    if !s.store.delete_book(kind, name)? {
        return Err(not_found("not found"));
    }
    let detail = if used { format!("forced while in use: {report}") } else { String::new() };
    s.store.audit(&p.who(), &format!("{kind}.delete"), name, &detail, now_ms());
    Ok(json!({ "deleted": true }))
}

pub fn review_flow(s: &State, p: &Principal, name: &str, sha256: &str, note: &str) -> ApiResult<Value> {
    p.need("flow.review")?;
    // Only a person records a review: in the Web UI, or driving a token from an external MCP client.
    // VIRCA's own AI runs (asks, schedules, incident agents, AI threads) may only give an opinion.
    if p.model || p.ask.is_some() || p.ask_run.is_some() || p.incident.is_some() || p.unattended.is_some() {
        return Err(err(
            StatusCode::FORBIDDEN,
            "a built-in AI run cannot record a flow review: give your opinion; a person reviews it",
        ));
    }
    let f = s.store.book("flow", name, None)?.ok_or_else(|| not_found(format!("no flow {name}")))?;
    if f.sha256 != sha256 {
        return Err(err(StatusCode::CONFLICT, "content_changed: the flow changed after you opened it"));
    }
    if !f.valid {
        return Err(bad(format!("invalid: {}", f.last_error)));
    }
    // Capped by the reviewer's default level, like every decision.
    let sev = crate::flow::live_severity(s, &f);
    if !p.perms.may_decide("flow.review", sev.severity()) {
        return Err(err(
            StatusCode::FORBIDDEN,
            format!(
                "the flow is {}, above your level ({})",
                sev.as_str(),
                crate::approval::limit_text(p.perms.run_max)
            ),
        ));
    }
    let who = p.who();
    let own = p.check_not_self(&f.created_by)?;
    s.store.add_flow_review(name, &f.sha256, &who, note, now_ms())?;
    s.store.audit(
        &who,
        "flow.review",
        name,
        &format!("v{}{}", f.version, if own { " self_reviewed" } else { "" }),
        now_ms(),
    );
    Ok(json!({ "reviewed": true }))
}

pub fn run_flow(
    s: &Arc<State>,
    p: &Principal,
    name: &str,
    mut params: BTreeMap<String, String>,
    purpose: &str,
) -> ApiResult<Value> {
    p.need("run.execute")?;
    let f = s.store.book("flow", name, None)?.ok_or_else(|| not_found(format!("no flow {name}")))?;
    crate::flow::normalize_hosts(s, &f, &mut params).map_err(|m| bad(format!("invalid_params: {m}")))?;
    let principal = p.run_requester();
    let reviewed = s.store.flow_review(&f.name, &f.sha256)?.is_some();
    // Judge by the books the flow references now, not the severity stored when it was saved.
    let sev = crate::flow::live_severity(s, &f);
    // Decided once over every host the flow's params name; at run time it may not leave them.
    let groups = crate::limits::groups_of_hosts(s, &crate::flow::param_hosts(&f, &params));
    // Only a valid flow reviewed in its current content runs; nothing else is started or queued.
    if !f.valid {
        return Err(bad(format!("invalid: {}", f.last_error)));
    }
    if !reviewed {
        return Err(bad("flow_not_reviewed: this flow content has no review"));
    }
    match p.run_gate(s, &f.name, sev, &groups)? {
        RunGate::Approval => {
            crate::flow::check_params(&f, &params).map_err(|m| bad(format!("invalid_params: {m}")))?;
            return crate::approval::request(s, p, "flow", &f, sev, "", &params, purpose);
        }
        RunGate::Start(Some(rule)) => {
            crate::approval::record_no_approval(s, &principal, &f.name, "flow", sev.as_str(), &rule)
        }
        RunGate::Start(None) => {}
    }
    match crate::flow::start(s.clone(), f, params, &principal, None) {
        Ok(fw_exid) => Ok(json!(FlowRunStarted { fw_exid })),
        Err((code, msg)) => Err(bad(format!("{code}: {msg}"))),
    }
}

/// Run lists are paged: `page` is 0-based, `size` 1-200 (default 50); `from_ms`/`to_ms` limit
/// the start time (`to_ms` exclusive, 0 = open).
#[derive(Deserialize, Default)]
#[serde(default)]
pub struct ListPage {
    pub page: i64,
    pub size: i64,
    pub from_ms: i64,
    pub to_ms: i64,
}

impl ListPage {
    fn bounds(&self) -> (i64, i64) {
        let size = if self.size <= 0 { 50 } else { self.size.min(200) };
        (self.page.max(0) * size, size)
    }
}

pub fn flow_runs(s: &State, p: &Principal, q: &ListPage) -> ApiResult<Value> {
    p.need("view")?;
    let (offset, size) = q.bounds();
    let (runs, total) = s.store.flow_runs_page(offset, size, q.from_ms, q.to_ms)?;
    Ok(json!({ "runs": runs, "total": total, "page": offset / size, "size": size }))
}

pub fn flow_run(s: &State, p: &Principal, fw_exid: &str) -> ApiResult<Value> {
    p.need("view")?;
    let r = s.store.flow_run(fw_exid)?.ok_or_else(|| not_found("no such run"))?;
    // The flow's own report() calls are stored as the run result.
    let reports = if r.result.is_array() { r.result.clone() } else { json!([]) };
    let (log, log_total) = crate::action_logs::tail_lines(crate::flow::log(s, fw_exid));
    Ok(json!({ "run": r, "reports": reports, "books": s.store.executions(Some(fw_exid), 1000)?, "log": log,
               "log_total": log_total, "log_shown_max": crate::action_logs::TAIL_LINES }))
}

/// Variable snapshots of a durable flow run, newest first; `n` picks one to include its variables.
pub fn flow_run_vars(s: &State, p: &Principal, fw_exid: &str, n: Option<usize>) -> ApiResult<Value> {
    p.need("view")?;
    s.store.flow_run(fw_exid)?.ok_or_else(|| not_found("no such run"))?;
    Ok(crate::flow::snapshots(s, fw_exid, n))
}

#[derive(Deserialize, Default)]
pub struct VarsQuery {
    #[serde(default)]
    pub n: Option<usize>,
}

// ---- runs ------------------------------------------------------------------------

pub async fn execute_book(
    s: &State,
    p: &Principal,
    host: &str,
    book: &str,
    params: BTreeMap<String, String>,
    wait_sec: u64,
    purpose: &str,
) -> ApiResult<Value> {
    p.need("run.execute")?;
    let principal = p.run_requester();
    if let Some(b) = s.store.book("book", book, None)? {
        let resolved_host = exec::resolve_host(s, host)?;
        let grp_os = resolved_host.as_ref().map(|h| (h.action_group.as_str(), content::fn_os(&h.os_type)));
        let sev = content::live_book_severity(s, &b, grp_os);
        let groups: Vec<String> = resolved_host.iter().map(|h| h.action_group.clone()).collect();
        let gate = p.run_gate(s, &b.name, sev, &groups)?;
        // Every valid book is checked before it starts or is sent for approval.
        if b.valid {
            let Some(h) = resolved_host else {
                return Err(not_found(format!("no host {host}")));
            };
            if h.state != "accepted" {
                return Err(bad(format!("host_not_accepted: {} is {}", h.hostname, h.state)));
            }
            if !crate::groups::host_matches(s, &h) {
                return Err(bad(format!(
                    "group_os_mismatch: {} does not match group {} OS",
                    h.hostname, h.action_group
                )));
            }
            crate::flow::check_params(&b, &params).map_err(|m| bad(format!("invalid_params: {m}")))?;
            let os = content::fn_os(&h.os_type);
            let deployed: std::collections::BTreeSet<String> =
                s.store.deployments(Some(&h.action_group), Some(os))?.into_iter().map(|d| d.name).collect();
            let missing: Vec<String> = actionbook::parse(&b.content)
                .map(|sc| sc.imports().into_iter().filter(|i| !deployed.contains(i)).collect())
                .unwrap_or_default();
            if !missing.is_empty() {
                return Err(bad(format!(
                    "function_not_deployed: {} not deployed to group {}",
                    missing.join(", "),
                    h.action_group
                )));
            }
            match &gate {
                RunGate::Approval => {
                    return crate::approval::request(s, p, "book", &b, sev, &h.virca_id, &params, purpose)
                }
                RunGate::Start(Some(rule)) => {
                    crate::approval::record_no_approval(s, &principal, &b.name, &h.hostname, sev.as_str(), rule)
                }
                RunGate::Start(None) => {}
            }
        }
    }
    let r = exec::start(
        s,
        StartRequest { host, book, params, requester: &principal, fw_exid: "", version: None, fw_call: -1 },
    )
    .await?;
    if !r.sent || wait_sec == 0 {
        return Ok(serde_json::to_value(&r).unwrap_or_default());
    }
    let e = exec::wait(s, &r.br_exid, Duration::from_secs(wait_sec.min(600))).await?;
    Ok(json!({ "start": r, "execution": e }))
}

/// A flow run that started without approval.
#[derive(Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct FlowRunStarted {
    pub fw_exid: String,
}

/// A book run on an action group that started without approval: one result per host.
#[derive(Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct GroupRunStarted {
    pub group: String,
    pub runs: Vec<exec::StartResult>,
}

/// Hosts (vids) of one action group a book runs on, after the checks every group run needs: the
/// group exists, targets are in it, the book is valid and its imports are deployed there.
pub fn group_targets(
    s: &State,
    group: &str,
    targets: &str,
    book: &str,
) -> ApiResult<(crate::groups::ActionGroup, Vec<String>, crate::repo::Book, content::LiveSeverity)> {
    let g = s.store.group(group)?.ok_or_else(|| not_found(format!("no action group {group}")))?;
    let in_group: Vec<crate::store::Host> =
        s.store.list()?.into_iter().filter(|h| h.action_group == g.name && h.state == "accepted").collect();
    let hosts: Vec<crate::store::Host> = if targets.trim().is_empty() || targets.trim() == "all" {
        in_group
    } else {
        exec::expand_hosts_in_group(s, targets, &g.name).map_err(|m| bad(format!("invalid_targets: {m}")))?
    };
    if hosts.is_empty() {
        return Err(bad(format!("no accepted hosts in group {} match", g.name)));
    }
    let b = s.store.book("book", book, None)?.ok_or_else(|| not_found(format!("no ActionBook {book}")))?;
    if !b.valid {
        return Err(bad(format!("ActionBook {book} is invalid: {}", b.last_error)));
    }
    let sev = content::live_book_severity(s, &b, Some((&g.name, &g.os)));
    let deployed: std::collections::BTreeSet<String> =
        s.store.deployments(Some(&g.name), Some(&g.os))?.into_iter().map(|d| d.name).collect();
    let missing: Vec<String> = actionbook::parse(&b.content)
        .map(|sc| sc.imports().into_iter().filter(|i| !deployed.contains(i)).collect())
        .unwrap_or_default();
    if !missing.is_empty() {
        return Err(bad(format!("function_not_deployed: {} not deployed to group {}", missing.join(", "), g.name)));
    }
    let vids: Vec<String> = hosts.iter().map(|h| h.virca_id.clone()).collect();
    Ok((g, vids, b, sev))
}

/// Runs an ActionBook on all (`targets` empty or "all") or some hosts of one action group. Targets
/// are vids, hostnames or conditions, and must all be in the group. One approval covers them all.
pub async fn execute_in_group(
    s: &State,
    p: &Principal,
    group: &str,
    targets: &str,
    book: &str,
    params: BTreeMap<String, String>,
    purpose: &str,
) -> ApiResult<Value> {
    p.need("run.execute")?;
    let (g, vids, b, sev) = group_targets(s, group, targets, book)?;
    crate::flow::check_params(&b, &params).map_err(|m| bad(format!("invalid_params: {m}")))?;
    let principal = p.run_requester();
    match p.run_gate(s, &b.name, sev, std::slice::from_ref(&g.name))? {
        RunGate::Approval => return crate::approval::request(s, p, "book", &b, sev, &vids.join(","), &params, purpose),
        RunGate::Start(Some(rule)) => crate::approval::record_no_approval(
            s,
            &principal,
            &b.name,
            &format!("group {}", g.name),
            sev.as_str(),
            &rule,
        ),
        RunGate::Start(None) => {}
    }
    let mut runs = Vec::new();
    for vid in &vids {
        let r = exec::start(
            s,
            StartRequest {
                host: vid,
                book,
                params: params.clone(),
                requester: &principal,
                fw_exid: "",
                version: None,
                fw_call: -1,
            },
        )
        .await?;
        runs.push(r);
    }
    Ok(json!(GroupRunStarted { group: g.name, runs }))
}

pub fn executions(s: &State, p: &Principal, q: &ListPage) -> ApiResult<Value> {
    p.need("view")?;
    let (offset, size) = q.bounds();
    let (executions, total) = s.store.executions_page(offset, size, q.from_ms, q.to_ms)?;
    // Alive signals for the open runs on this page only (one file stat each).
    let alive: serde_json::Map<String, Value> = executions
        .iter()
        .filter(|e| matches!(e.status.as_str(), "sent" | "running"))
        .map(|e| (e.br_exid.clone(), exec::alive(s, e)))
        .collect();
    Ok(json!({ "executions": executions, "alive": alive, "total": total, "page": offset / size, "size": size }))
}

pub fn execution(s: &State, p: &Principal, br_exid: &str) -> ApiResult<Value> {
    p.need("view")?;
    let e = s.store.execution(br_exid)?.ok_or_else(|| not_found("no such run"))?;
    let (events, log_total) = crate::action_logs::tail(exec::events(s, br_exid));
    let alive = exec::alive(s, &e);
    Ok(
        json!({ "execution": e, "alive": alive, "events": events, "log_total": log_total, "log_shown_max": crate::action_logs::TAIL_LINES }),
    )
}

/// What an ActionBook run reported for operators and AI: the `report(...)` data in order.
/// `result` and the run log are kept for debugging and management.
pub fn execution_report(s: &State, p: &Principal, br_exid: &str) -> ApiResult<Value> {
    p.need("view")?;
    let e = s.store.execution(br_exid)?.ok_or_else(|| not_found("no such run"))?;
    let reports: Vec<Value> = exec::events(s, br_exid)
        .into_iter()
        .filter(|ev| ev["kind"] == "report")
        .map(|ev| json!({"step": ev["step"], "data": ev["data"]}))
        .collect();
    Ok(json!({
        "br_exid": e.br_exid, "book": e.book, "version": e.version, "vid": e.host_id, "hostname": e.hostname,
        "status": e.status, "err_code": e.err_code, "err_msg": e.err_msg, "reports": reports,
    }))
}

// ---- HTTP ------------------------------------------------------------------------

/// `GET /api/syntax`: what the script editor completes and checks against.
#[derive(Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct SyntaxResponse {
    pub book_builtins: Vec<String>,
    pub flow_builtins: Vec<String>,
    /// Approved catalog functions.
    pub functions: Vec<SyntaxFunction>,
    pub templates: SyntaxTemplates,
}

#[derive(Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct SyntaxFunction {
    pub name: String,
    pub severity: String,
    /// The `import` line that brings the function into a script.
    pub import: String,
    pub description: String,
}

/// Starter content for a new script.
#[derive(Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct SyntaxTemplates {
    pub book: String,
    pub flow: String,
}

fn names<S: ToString>(v: impl IntoIterator<Item = S>) -> Vec<String> {
    v.into_iter().map(|n| n.to_string()).collect()
}

type S = AxState<Arc<State>>;

#[derive(Deserialize)]
struct VersionQ {
    version: Option<i64>,
}

#[derive(Deserialize)]
struct FnSave {
    name: String,
    os: String,
    content: String,
    #[serde(default)]
    note: String,
}

#[derive(Deserialize)]
struct FnValidate {
    #[serde(default)]
    name: String,
    content: String,
}

#[derive(Deserialize)]
struct GroupBody {
    action_group: String,
    #[serde(default)]
    force: bool,
}

#[derive(Deserialize)]
struct BookSave {
    name: String,
    content: String,
}

#[derive(Deserialize)]
struct Content {
    content: String,
}

#[derive(Deserialize)]
struct FlowReview {
    sha256: String,
    #[serde(default)]
    note: String,
}

#[derive(Deserialize)]
struct RunBody {
    #[serde(default)]
    params: BTreeMap<String, String>,
    #[serde(default)]
    purpose: String,
}

#[derive(Deserialize)]
struct ExecBody {
    #[serde(default)]
    host: String,
    #[serde(default)]
    group: String,
    #[serde(default)]
    targets: String,
    book: String,
    #[serde(default)]
    params: BTreeMap<String, String>,
    #[serde(default)]
    purpose: String,
}

pub fn routes() -> Router<Arc<State>> {
    Router::new()
        .route(
            "/api/functions",
            get(|AxState(s): S, a: Auth| async move { list_functions(&s, &(&a).into()).map(Json) }).post(
                |AxState(s): S, a: Auth, Json(b): Json<FnSave>| async move {
                    save_function(&s, &(&a).into(), &b.name, &b.os, &b.content, &b.note).map(Json)
                },
            ),
        )
        .route(
            "/api/functions/validate",
            post(|a: Auth, Json(b): Json<FnValidate>| async move {
                Principal::from(&a).need("view")?;
                Ok::<_, crate::api::ApiError>(Json(validate_function(&b.name, &b.content)))
            }),
        )
        .route(
            "/api/functions/:os/:name",
            get(|AxState(s): S, a: Auth, Path((os, name)): Path<(String, String)>, Query(q): Query<VersionQ>| async move {
                check_os(&os)?;
                get_function(&s, &(&a).into(), &name, &os, q.version).map(Json)
            })
            .delete(|AxState(s): S, a: Auth, Path((os, name)): Path<(String, String)>, Query(q): Query<DeleteQ>| async move {
                check_os(&os)?;
                delete_function(&s, &(&a).into(), &name, &os, q.force, q.dry_run).map(Json)
            }),
        )
        .route(
            "/api/functions/:os/:name/undeploy",
            post(|AxState(s): S, a: Auth, Path((os, name)): Path<(String, String)>, Json(b): Json<GroupBody>| async move {
                undeploy(&s, &(&a).into(), b.action_group.trim(), &name, &os, b.force).await.map(Json)
            }),
        )
        .route(
            "/api/action-groups/:name/undeploy",
            post(|AxState(s): S, a: Auth, Path(group): Path<String>, Json(b): Json<UndeployMany>| async move {
                undeploy_many(&s, &(&a).into(), group.trim(), &b.names, b.dry_run, b.force).await.map(Json)
            }),
        )
        .route(
            "/api/syntax",
            get(|AxState(s): S, a: Auth| async move {
                Principal::from(&a).need("view")?;
                let cat = content::approved_catalog(&s)?;
                let functions = cat
                    .functions()
                    .map(|f| SyntaxFunction {
                        name: f.name.clone(),
                        severity: f.severity.as_str().into(),
                        import: f.import.clone(),
                        description: f.description.clone(),
                    })
                    .collect();
                Ok::<_, crate::api::ApiError>(Json(SyntaxResponse {
                    book_builtins: names(actionbook::builtin_names(actionbook::Mode::Book)),
                    flow_builtins: names(actionbook::builtin_names(actionbook::Mode::Flow)),
                    functions,
                    templates: SyntaxTemplates {
                        book: crate::templates::STARTER_BOOK.into(),
                        flow: crate::templates::STARTER_FLOW.into(),
                    },
                }))
            }),
        )
        .route("/api/groups", get(|AxState(s): S, a: Auth| async move { crate::groups::list(&s, &(&a).into()).map(Json) }))
        .route(
            "/api/scripts/:kind",
            get(|AxState(s): S, a: Auth, Path(kind): Path<String>| async move {
                list_books(&s, &(&a).into(), &kind).map(Json)
            })
            .post(|AxState(s): S, a: Auth, Path(kind): Path<String>, Json(b): Json<BookSave>| async move {
                save_book(&s, &(&a).into(), &kind, &b.name, &b.content).map(Json)
            }),
        )
        .route(
            "/api/scripts/:kind/validate",
            post(|AxState(s): S, a: Auth, Path(kind): Path<String>, Json(b): Json<Content>| async move {
                validate_book(&s, &(&a).into(), &kind, &b.content).map(Json)
            }),
        )
        .route(
            "/api/scripts/:kind/:name",
            get(|AxState(s): S, a: Auth, Path((kind, name)): Path<(String, String)>, Query(q): Query<VersionQ>| async move {
                get_book(&s, &(&a).into(), &kind, &name, q.version).map(Json)
            })
            .delete(|AxState(s): S, a: Auth, Path((kind, name)): Path<(String, String)>, Query(q): Query<DeleteQ>| async move {
                delete_book(&s, &(&a).into(), &kind, &name, q.force, q.dry_run).map(Json)
            }),
        )
        .route(
            "/api/flows/:name/review",
            post(|AxState(s): S, a: Auth, Path(name): Path<String>, Json(b): Json<FlowReview>| async move {
                review_flow(&s, &(&a).into(), &name, &b.sha256, &b.note).map(Json)
            }),
        )
        .route(
            "/api/flows/:name/run",
            post(|AxState(s): S, a: Auth, Path(name): Path<String>, Json(b): Json<RunBody>| async move {
                run_flow(&s, &(&a).into(), &name, b.params, &b.purpose).map(Json)
            }),
        )
        .route(
            "/api/flow-runs",
            get(|AxState(s): S, a: Auth, Query(q): Query<ListPage>| async move { flow_runs(&s, &(&a).into(), &q).map(Json) }),
        )
        .route(
            "/api/flow-runs/:id",
            get(|AxState(s): S, a: Auth, Path(id): Path<String>| async move { flow_run(&s, &(&a).into(), &id).map(Json) }),
        )
        .route(
            "/api/flow-runs/:id/vars",
            get(|AxState(s): S, a: Auth, Path(id): Path<String>, Query(q): Query<VarsQuery>| async move {
                flow_run_vars(&s, &(&a).into(), &id, q.n).map(Json)
            }),
        )
        .route(
            "/api/flow-runs/:id/cancel",
            post(|AxState(s): S, a: Auth, Path(id): Path<String>| async move {
                Principal::from(&a).need("run.execute")?;
                let ok = crate::flow::cancel(&s, &id, &a.user.username).await?;
                Ok::<_, crate::api::ApiError>(Json(json!({ "canceled": ok })))
            }),
        )
        .route(
            "/api/executions",
            get(|AxState(s): S, a: Auth, Query(q): Query<ListPage>| async move { executions(&s, &(&a).into(), &q).map(Json) }).post(
                |AxState(s): S, a: Auth, Json(b): Json<ExecBody>| async move {
                    if b.group.is_empty() {
                        execute_book(&s, &(&a).into(), &b.host, &b.book, b.params, 0, &b.purpose).await.map(Json)
                    } else {
                        execute_in_group(&s, &(&a).into(), &b.group, &b.targets, &b.book, b.params, &b.purpose)
                            .await
                            .map(Json)
                    }
                },
            ),
        )
        .route(
            "/api/executions/:br_exid",
            get(|AxState(s): S, a: Auth, Path(id): Path<String>| async move { execution(&s, &(&a).into(), &id).map(Json) }),
        )
        .route(
            "/api/executions/:br_exid/cancel",
            post(|AxState(s): S, a: Auth, Path(id): Path<String>| async move {
                Principal::from(&a).need("run.execute")?;
                let ok = exec::cancel(&s, &id, &a.user.username).await?;
                Ok::<_, crate::api::ApiError>(Json(json!({ "canceled": ok })))
            }),
        )
}

#[cfg(test)]
mod trigger_tests {
    use super::*;

    #[test]
    fn the_incident_agent_names_its_runs_as_the_agent_not_a_rule() {
        let t = Trigger::agent("incident #5", "mcp:responder");
        assert_eq!(t.requester(), "agent:incident #5 as mcp:responder");
        assert_eq!(t.label(), "the incident agent on incident #5 as mcp:responder");
    }
}
