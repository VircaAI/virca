// SPDX-License-Identifier: AGPL-3.0-only

//! Approval lines: who decides a request, in which order.
//!
//! Every principal names one upper approver; following them gives a chain. A line is a list of
//! steps walked up that chain: `next` (the next approver) or `role:<name>` (the first approver up
//! the chain holding that role; skipped when an earlier step already has it). Approvers who are
//! inactive or whose ceiling is below the severity are passed over. An admin fills any step and
//! ends the line. When the chain runs out, the default approvers (Settings) take the step.
//!
//! Which line applies comes from one global rule table (first match wins) on three conditions:
//! minimum severity, target host tags, and familiarity (computed from run history).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use actionbook::Severity;
use axum::extract::State as AxState;
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use virca_proto::now_ms;

use crate::api::{err, ApiResult, Auth};
use crate::api_ops::Principal;
use crate::approvers::{decision_perm, principal_perms, Decision};
use crate::registry::State;

pub const LINES_KEY: &str = "approval.lines";
pub const FAMILIAR_KEY: &str = "approval.familiar";
const MAX_CHAIN: usize = 16;
const MAX_RULES: usize = 20;
const MAX_STEPS: usize = 6;
const DAY_MS: i64 = 86_400_000;

pub const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS trust_mark (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  kind        TEXT NOT NULL,              -- host | book | flow
  name        TEXT NOT NULL,              -- host vid, or ActionBook / ActionFlow name
  version     INTEGER NOT NULL DEFAULT 0, -- 0 for a host
  grp         TEXT NOT NULL DEFAULT '',   -- action group ('' for a host or an ActionFlow)
  level       TEXT NOT NULL,              -- known | familiar
  note        TEXT NOT NULL DEFAULT '',
  created_by  TEXT NOT NULL,
  created_ms  INTEGER NOT NULL,
  UNIQUE(kind, name, version, grp)
);
";

/// A person's explicit judgement that a host is known, or that a version is known or familiar in
/// a group. Approval lines use it instead of waiting for run history.
#[derive(Debug, Clone, Serialize)]
pub struct Mark {
    pub id: i64,
    pub kind: String,
    pub name: String,
    pub version: i64,
    pub group: String,
    pub level: String,
    pub note: String,
    pub created_by: String,
    pub created_ms: i64,
}

fn mark_row(r: &rusqlite::Row) -> rusqlite::Result<Mark> {
    Ok(Mark {
        id: r.get(0)?,
        kind: r.get(1)?,
        name: r.get(2)?,
        version: r.get(3)?,
        group: r.get(4)?,
        level: r.get(5)?,
        note: r.get(6)?,
        created_by: r.get(7)?,
        created_ms: r.get(8)?,
    })
}

const MARK_COLS: &str = "id, kind, name, version, grp, level, note, created_by, created_ms";

/// The button that marks work familiar, in Slack cards and the Web UI (ui-contract.json).
pub const MARK_FAMILIAR: &str = "Mark familiar";

pub fn marks(s: &State) -> anyhow::Result<Vec<Mark>> {
    let db = s.store.db.lock().unwrap();
    let mut st = db.prepare(&format!("SELECT {MARK_COLS} FROM trust_mark ORDER BY created_ms DESC"))?;
    let v = st.query_map([], mark_row)?.collect::<Result<Vec<_>, _>>()?;
    Ok(v)
}

fn mark_of(s: &State, kind: &str, name: &str, version: i64, group: &str) -> Option<Mark> {
    let db = s.store.db.lock().unwrap();
    db.query_row(
        &format!("SELECT {MARK_COLS} FROM trust_mark WHERE kind=?1 AND name=?2 AND version=?3 AND grp=?4"),
        rusqlite::params![kind, name, version, group],
        mark_row,
    )
    .ok()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct Rule {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_severity: Option<String>,
    /// Matches only up to this severity; required on a no-approval rule.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_severity: Option<String>,
    /// `new_target` | `familiar`
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub familiarity: Option<String>,
    /// `next` / `role:<name>` steps, or the single step `none`: runs that match need no approval.
    pub steps: Vec<String>,
}

/// The step of a no-approval rule.
pub const NO_APPROVAL: &str = "none";
/// The highest severity a no-approval rule may cover; critical always needs approval.
pub const NO_APPROVAL_CEILING: Severity = Severity::Major;

impl Rule {
    pub fn is_no_approval(&self) -> bool {
        self.steps.len() == 1 && self.steps[0] == NO_APPROVAL
    }
}

/// Approval rules of its own for some action groups, checked before the common rules. A run whose
/// target hosts all belong to the policy's groups uses its rules; a rule here may also let the run
/// start right away.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct GroupPolicy {
    /// A name people recognise, e.g. "development servers".
    #[serde(default)]
    pub name: String,
    pub groups: Vec<String>,
    pub rules: Vec<Rule>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct Lines {
    /// Policies for particular action groups, checked first, in order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub group_policies: Vec<GroupPolicy>,
    /// The common rules: every run no group policy decides.
    pub rules: Vec<Rule>,
    /// Steps when no rule matches.
    pub default_steps: Vec<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct FamiliarCfg {
    /// A host registered fewer days ago than this makes the request a new target.
    pub new_host_days: i64,
    /// Look-back window for successful runs.
    pub window_days: i64,
    /// Successful runs in the window (and no failures) to count as familiar.
    pub min_success: i64,
}

impl Default for FamiliarCfg {
    fn default() -> Self {
        FamiliarCfg { new_host_days: 30, window_days: 30, min_success: 10 }
    }
}

fn steps(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_string()).collect()
}

impl Default for Lines {
    fn default() -> Self {
        Lines {
            rules: vec![
                Rule {
                    min_severity: None,
                    max_severity: None,
                    familiarity: Some("new_target".into()),
                    steps: steps(&["role:supervisor"]),
                },
                Rule {
                    min_severity: Some("critical".into()),
                    max_severity: None,
                    familiarity: None,
                    steps: steps(&["next", "role:supervisor"]),
                },
                Rule {
                    min_severity: None,
                    max_severity: None,
                    familiarity: Some("familiar".into()),
                    steps: steps(&["next"]),
                },
            ],
            default_steps: steps(&["next", "role:supervisor"]),
            group_policies: vec![],
        }
    }
}

pub fn lines(s: &State) -> Lines {
    s.store.setting(LINES_KEY).ok().flatten().and_then(|v| serde_json::from_str(&v).ok()).unwrap_or_default()
}

pub fn familiar_cfg(s: &State) -> FamiliarCfg {
    s.store.setting(FAMILIAR_KEY).ok().flatten().and_then(|v| serde_json::from_str(&v).ok()).unwrap_or_default()
}

/// One step of a request's approval line, fixed when the request is made.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct Stage {
    pub step: String,
    pub assignees: Vec<String>,
    #[serde(default)]
    pub why: String,
    #[serde(default)]
    pub approver: String,
    #[serde(default)]
    pub decided_ms: i64,
}

/// What a request is about, for picking its line.
#[derive(Debug, Clone, Default)]
pub struct Target {
    /// `book` | `flow`
    pub kind: String,
    pub name: String,
    pub version: i64,
    /// Target host vids.
    pub vids: Vec<String>,
    /// Action groups when no hosts are known yet (a schedule on a group).
    pub groups: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Plan {
    /// `new_target` | `familiar` | `normal`
    pub familiarity: String,
    pub familiarity_why: String,
    /// The group policy that decided, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy: Option<String>,
    /// Index of the matching rule (in the policy, or in the common rules), or None for the default steps.
    pub rule: Option<usize>,
    pub reason: String,
    pub stages: Vec<Stage>,
}

/// The one upper approver of a principal (the first user or token entry).
pub fn upper(s: &State, principal: &str) -> Option<String> {
    s.store.approvers_of(principal).ok()?.into_iter().find(|e| !e.starts_with("role:"))
}

fn has_role(s: &State, principal: &str, role: &str) -> bool {
    let now = now_ms();
    let roles = match principal.strip_prefix("mcp:") {
        Some(t) => s
            .store
            .mcp_tokens()
            .ok()
            .and_then(|v| v.into_iter().find(|x| x.name == t && s.store.token_live(x, now)))
            .map(|x| x.role),
        None => s.store.user(principal).ok().flatten().filter(|u| u.live(now)).map(|u| u.role),
    };
    roles.is_some_and(|r| crate::perms::split_roles(&r).iter().any(|x| x == role))
}

/// The chain above `principal`: each upper approver in turn, stopping at a loop.
pub fn chain(s: &State, principal: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::from([principal.to_string()]);
    let mut cur = principal.to_string();
    while out.len() < MAX_CHAIN {
        let Some(up) = upper(s, &cur) else { break };
        if !seen.insert(up.clone()) {
            break;
        }
        out.push(up.clone());
        cur = up;
    }
    out
}

fn default_group(s: &State, sev: Severity, d: Decision, now: i64) -> (Vec<String>, &'static str) {
    let cover = |n: &String| principal_perms(s, n, now).is_some_and(|p| p.may_decide(decision_perm(d), sev));
    let mut def = BTreeSet::new();
    for e in crate::approvers::default_approvers(s) {
        match e.strip_prefix("role:") {
            Some(r) => def.extend(crate::approvers::holders(s, r).into_iter().filter(cover)),
            None if cover(&e) => {
                def.insert(e);
            }
            None => {}
        }
    }
    if !def.is_empty() {
        return (def.into_iter().collect(), "default approvers");
    }
    let admins: Vec<String> = crate::approvers::holders(s, "admin");
    let live: Vec<String> = admins.iter().filter(|a| principal_perms(s, a, now).is_some()).cloned().collect();
    (if live.is_empty() { admins } else { live }, "admins")
}

/// Walks `steps` up the requester's chain and returns the stages.
pub fn resolve(s: &State, requester: &str, sev: Severity, d: Decision, steps: &[String]) -> Vec<Stage> {
    let now = now_ms();
    let upchain = chain(s, requester);
    let mut pos = 0;
    let mut stages: Vec<Stage> = Vec::new();
    for step in steps {
        let role = step.strip_prefix("role:");
        if let Some(r) = role {
            if stages.iter().any(|st| st.assignees.len() == 1 && has_role(s, &st.assignees[0], r)) {
                continue;
            }
        }
        let mut passed = Vec::new();
        let mut found = None;
        while pos < upchain.len() {
            let n = &upchain[pos];
            pos += 1;
            let Some(p) = principal_perms(s, n, now) else {
                passed.push(format!("{n} inactive"));
                continue;
            };
            if !p.may_decide(decision_perm(d), sev) {
                passed.push(format!("{n} cannot decide {}", sev.as_str()));
                continue;
            }
            match role {
                Some(r) if !p.is_admin() && !has_role(s, n, r) => passed.push(format!("{n} lacks {r}")),
                _ => {
                    found = Some((n.clone(), p.is_admin()));
                    break;
                }
            }
        }
        let note = if passed.is_empty() { String::new() } else { format!(" (passed over: {})", passed.join(", ")) };
        match found {
            Some((n, admin)) => {
                stages.push(Stage {
                    step: step.clone(),
                    assignees: vec![n],
                    why: format!("chain{note}"),
                    ..Default::default()
                });
                if admin {
                    break;
                }
            }
            None => {
                let (g, from) = default_group(s, sev, d, now);
                let why = if upchain.is_empty() {
                    format!("no upper approver: {from}")
                } else {
                    format!("end of chain: {from}{note}")
                };
                stages.push(Stage { step: step.clone(), assignees: g, why, ..Default::default() });
                break;
            }
        }
    }
    if stages.is_empty() {
        let (g, from) = default_group(s, sev, d, now);
        stages.push(Stage { step: "next".into(), assignees: g, why: from.into(), ..Default::default() });
    }
    stages
}

struct HostInfo {
    vid: String,
    group: String,
    created_ms: i64,
    hostname: String,
}

fn host_info(s: &State, vid: &str) -> Option<HostInfo> {
    let db = s.store.db.lock().unwrap();
    db.query_row(
        "SELECT action_group, created_ms, hostname, virca_id FROM host WHERE virca_id=?1 OR hostname=?1",
        [vid],
        |r| Ok(HostInfo { group: r.get(0)?, created_ms: r.get(1)?, hostname: r.get(2)?, vid: r.get(3)? }),
    )
    .ok()
}

/// (status, created_ms) of past runs of this exact version.
fn history(s: &State, t: &Target, group: Option<&str>) -> Vec<(String, i64)> {
    let db = s.store.db.lock().unwrap();
    let rows = if t.kind == "flow" {
        db.prepare("SELECT status, created_ms FROM flow_run WHERE name=?1 AND version=?2").and_then(|mut st| {
            st.query_map(rusqlite::params![t.name, t.version], |r| Ok((r.get(0)?, r.get(1)?)))?.collect()
        })
    } else {
        db.prepare(
            "SELECT e.status, e.created_ms FROM execution e JOIN host h ON h.virca_id=e.host_id
             WHERE e.book=?1 AND e.version=?2 AND h.action_group=?3",
        )
        .and_then(|mut st| {
            st.query_map(rusqlite::params![t.name, t.version, group.unwrap_or("")], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect()
        })
    };
    rows.unwrap_or_default()
}

/// One target host for the familiarity picture.
#[derive(Debug, Clone, Serialize)]
pub struct HostFact {
    pub vid: String,
    pub hostname: String,
    pub group: String,
    pub days: i64,
    pub new: bool,
    pub known_by: String,
}

/// One group (or the whole ActionFlow) for the familiarity picture.
#[derive(Debug, Clone, Serialize)]
pub struct ScopeFact {
    /// Action group; empty for an ActionFlow.
    pub group: String,
    pub runs: usize,
    pub ok: i64,
    pub failed: usize,
    /// known | familiar | '' (no mark)
    pub mark: String,
    pub mark_by: String,
    /// new_target | familiar | normal
    pub label: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Facts {
    pub kind: String,
    pub name: String,
    pub version: i64,
    pub label: String,
    pub why: String,
    pub hosts: Vec<HostFact>,
    pub scopes: Vec<ScopeFact>,
    pub familiar: FamiliarCfg,
}

fn effective_vids(s: &State, t: &Target) -> Vec<String> {
    if !t.vids.is_empty() {
        return t.vids.clone();
    }
    if t.groups.is_empty() {
        return Vec::new();
    }
    s.store
        .list()
        .unwrap_or_default()
        .into_iter()
        .filter(|h| h.state == "accepted" && t.groups.contains(&h.action_group))
        .map(|h| h.virca_id)
        .collect()
}

/// Familiarity of a request with what it rests on: host age and marks, run history and marks.
pub fn facts(s: &State, t: &Target) -> Facts {
    let cfg = familiar_cfg(s);
    let now = now_ms();
    let vids = effective_vids(s, t);
    let hosts: Vec<HostFact> = vids
        .iter()
        .filter_map(|v| {
            let h = host_info(s, v)?;
            let vid = h.vid.clone();
            let known = mark_of(s, "host", &vid, 0, "").map(|m| m.created_by).unwrap_or_default();
            let young = h.created_ms > now - cfg.new_host_days * DAY_MS;
            Some(HostFact {
                vid,
                hostname: h.hostname,
                group: h.group,
                days: (now - h.created_ms) / DAY_MS,
                new: young && known.is_empty(),
                known_by: known,
            })
        })
        .collect();
    let groups: Vec<String> = if t.kind == "flow" {
        vec![String::new()]
    } else {
        let mut g: BTreeSet<String> = hosts.iter().map(|h| h.group.clone()).collect();
        g.extend(t.groups.iter().cloned());
        g.into_iter().collect()
    };
    let scopes: Vec<ScopeFact> = groups
        .iter()
        .map(|g| {
            let h = history(s, t, if t.kind == "flow" { None } else { Some(g) });
            let recent: Vec<&(String, i64)> = h.iter().filter(|(_, at)| *at > now - cfg.window_days * DAY_MS).collect();
            let ok = recent.iter().filter(|(st, _)| st == "completed").count() as i64;
            let failed = recent.iter().filter(|(st, _)| st == "failed" || st == "timeout").count();
            let m = mark_of(s, &t.kind, &t.name, t.version, g);
            let mark = m.as_ref().map(|m| m.level.clone()).unwrap_or_default();
            let label = if mark == "familiar" {
                "familiar"
            } else if h.is_empty() && mark.is_empty() {
                "new_target"
            } else if ok >= cfg.min_success && failed == 0 {
                "familiar"
            } else {
                "normal"
            };
            ScopeFact {
                group: g.clone(),
                runs: h.len(),
                ok,
                failed,
                mark,
                mark_by: m.map(|m| m.created_by).unwrap_or_default(),
                label: label.into(),
            }
        })
        .collect();
    let where_ = |g: &str| {
        if t.kind == "flow" {
            String::new()
        } else {
            format!(" in group {}", if g.is_empty() { "(none)" } else { g })
        }
    };
    let (label, why) = if let Some(h) = hosts.iter().find(|h| h.new) {
        let ago = match h.days {
            0 => "today".to_string(),
            1 => "1 day ago".to_string(),
            d => format!("{d} days ago"),
        };
        ("new_target", format!("host {} registered {ago}", h.hostname))
    } else if scopes.is_empty() {
        ("normal", "no target hosts known".to_string())
    } else if let Some(sc) = scopes.iter().find(|x| x.label == "new_target") {
        ("new_target", format!("{} v{} never ran{}", t.name, t.version, where_(&sc.group)))
    } else {
        let notes: Vec<String> = scopes
            .iter()
            .map(|x| {
                if x.mark == "familiar" {
                    format!("marked familiar by {}{}", x.mark_by, where_(&x.group))
                } else {
                    format!("{} successful, {} failed{} in {} days", x.ok, x.failed, where_(&x.group), cfg.window_days)
                }
            })
            .collect();
        (if scopes.iter().all(|x| x.label == "familiar") { "familiar" } else { "normal" }, notes.join("; "))
    };
    Facts {
        kind: t.kind.clone(),
        name: t.name.clone(),
        version: t.version,
        label: label.into(),
        why,
        hosts,
        scopes,
        familiar: cfg,
    }
}

/// Familiarity of a request and why: `new_target`, `familiar` or `normal`.
pub fn familiarity(s: &State, t: &Target) -> (String, String) {
    let f = facts(s, t);
    (f.label, f.why)
}

#[derive(Debug, Deserialize)]
pub struct MarkBody {
    /// host | book | flow
    pub kind: String,
    pub name: String,
    #[serde(default)]
    pub version: i64,
    #[serde(default)]
    pub group: String,
    /// known | familiar (a host: known)
    #[serde(default)]
    pub level: String,
    #[serde(default)]
    pub note: String,
}

pub fn mark(s: &State, p: &Principal, b: &MarkBody) -> ApiResult<Value> {
    p.need("approval.trust")?;
    let who = p.who();
    let (kind, name, version, group, level) = match b.kind.as_str() {
        "host" => {
            let h = host_info(s, b.name.trim()).ok_or_else(|| err(StatusCode::NOT_FOUND, "no such host"))?;
            ("host", h.vid, 0, String::new(), "known".to_string())
        }
        "book" | "flow" => {
            let bk = s
                .store
                .book(&b.kind, b.name.trim(), Some(b.version))?
                .ok_or_else(|| err(StatusCode::NOT_FOUND, format!("no {} {} v{}", b.kind, b.name, b.version)))?;
            if b.level != "known" && b.level != "familiar" {
                return Err(err(StatusCode::BAD_REQUEST, "level is known or familiar"));
            }
            let g = if b.kind == "flow" { String::new() } else { b.group.trim().to_string() };
            (b.kind.as_str(), bk.name, bk.version, g, b.level.clone())
        }
        _ => return Err(err(StatusCode::BAD_REQUEST, "kind is host, book or flow")),
    };
    let note: String = b.note.trim().chars().take(500).collect();
    {
        let db = s.store.db.lock().unwrap();
        db.execute(
            "INSERT INTO trust_mark (kind, name, version, grp, level, note, created_by, created_ms) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)
             ON CONFLICT(kind, name, version, grp) DO UPDATE SET level=?5, note=?6, created_by=?7, created_ms=?8",
            rusqlite::params![kind, name, version, group, level, note, who, now_ms()],
        )
        .map_err(anyhow::Error::from)?;
    }
    let what = match kind {
        "host" => format!("host {name} known"),
        _ => format!(
            "{kind} {name} v{version}{} {level}",
            if group.is_empty() { String::new() } else { format!(" in {group}") }
        ),
    };
    s.store.audit(&who, "trust.mark", &name, &what, now_ms());
    Ok(json!({ "marked": what }))
}

pub fn unmark(s: &State, p: &Principal, id: i64) -> ApiResult<Value> {
    p.need("approval.trust")?;
    let m = marks(s)?.into_iter().find(|m| m.id == id).ok_or_else(|| err(StatusCode::NOT_FOUND, "no such mark"))?;
    s.store.db.lock().unwrap().execute("DELETE FROM trust_mark WHERE id=?1", [id]).map_err(anyhow::Error::from)?;
    let who = p.who();
    s.store.audit(
        &who,
        "trust.unmark",
        &m.name,
        &format!("{} {} v{} {} {}", m.kind, m.name, m.version, m.group, m.level),
        now_ms(),
    );
    Ok(json!({ "removed": true }))
}

/// Action groups of a request's target hosts (the request's groups when no hosts are known yet).
fn target_groups(s: &State, t: &Target) -> BTreeSet<String> {
    let vids = effective_vids(s, t);
    if vids.is_empty() {
        return t.groups.iter().cloned().collect();
    }
    vids.iter().map(|v| host_info(s, v).map(|h| h.group).unwrap_or_default()).collect()
}

/// The first group policy covering every target group of an ActionBook request. ActionFlows can
/// reach hosts of any group, so they always use the common rules.
fn policy_for<'a>(s: &State, l: &'a Lines, t: &Target) -> Option<(usize, &'a GroupPolicy)> {
    if t.kind == "flow" {
        return None;
    }
    let groups = target_groups(s, t);
    if groups.is_empty() || groups.iter().any(|g| g.is_empty()) {
        return None;
    }
    l.group_policies.iter().enumerate().find(|(_, p)| groups.iter().all(|g| p.groups.contains(g)))
}

fn policy_name(i: usize, p: &GroupPolicy) -> String {
    if p.name.trim().is_empty() {
        format!("group policy {} ({})", i + 1, p.groups.join(", "))
    } else {
        format!("group policy \"{}\"", p.name.trim())
    }
}

fn rule_matches(r: &Rule, sev: Severity, fam: &str) -> bool {
    if let Some(m) = r.min_severity.as_deref().and_then(Severity::parse) {
        if sev < m {
            return false;
        }
    }
    if let Some(m) = r.max_severity.as_deref().and_then(Severity::parse) {
        if sev > m {
            return false;
        }
    }
    r.familiarity.as_deref().is_none_or(|f| f == fam)
}

pub fn describe(r: &Rule) -> String {
    let mut c = Vec::new();
    if let Some(f) = &r.familiarity {
        c.push(f.clone());
    }
    if let Some(m) = &r.min_severity {
        c.push(format!("severity >= {m}"));
    }
    if let Some(m) = &r.max_severity {
        c.push(format!("severity <= {m}"));
    }
    if c.is_empty() {
        "always".into()
    } else {
        c.join(" and ")
    }
}

/// The approval line for a run request: the first matching rule of its group policy, else of the
/// common rules, else the default line. A start-right-away rule is never a line; when one matched
/// but the run still needs approval, the next matching rule decides.
pub fn plan(s: &State, requester: &str, sev: Severity, t: &Target) -> Plan {
    let (fam, fam_why) = familiarity(s, t);
    let l = lines(s);
    let pick = |rules: &[Rule]| rules.iter().position(|r| !r.is_no_approval() && rule_matches(r, sev, &fam));
    let mut policy = None;
    let mut found = None;
    if let Some((pi, p)) = policy_for(s, &l, t) {
        if let Some(i) = pick(&p.rules) {
            let name = policy_name(pi, p);
            found = Some((p.rules[i].steps.clone(), format!("{name}, rule {}: {}", i + 1, describe(&p.rules[i])), i));
            policy = Some(name);
        }
    }
    if found.is_none() {
        if let Some(i) = pick(&l.rules) {
            found = Some((l.rules[i].steps.clone(), format!("rule {}: {}", i + 1, describe(&l.rules[i])), i));
        }
    }
    let (steps, reason, hit) = match found {
        Some((st, why, i)) => (st, why, Some(i)),
        None => (l.default_steps.clone(), "no rule matched: default line".to_string(), None),
    };
    let stages = resolve(s, requester, sev, Decision::Run, &steps);
    Plan { familiarity: fam, familiarity_why: fam_why, policy, rule: hit, reason, stages }
}

/// When the request's group policy lets it start right away: why (e.g. `group policy "development
/// servers", rule 1: severity <= major`). `None` means it follows its approval line as usual.
pub fn no_approval(s: &State, sev: Severity, t: &Target) -> Option<String> {
    if sev > NO_APPROVAL_CEILING {
        return None;
    }
    let l = lines(s);
    let (pi, p) = policy_for(s, &l, t)?;
    let (fam, _) = familiarity(s, t);
    let i = p.rules.iter().position(|r| rule_matches(r, sev, &fam))?;
    p.rules[i].is_no_approval().then(|| format!("{}, rule {}: {}", policy_name(pi, p), i + 1, describe(&p.rules[i])))
}

/// Group policies that let runs on `group` start with no approval.
pub fn start_right_away_policies(s: &State, group: &str) -> Vec<String> {
    lines(s)
        .group_policies
        .iter()
        .enumerate()
        .filter(|(_, p)| p.groups.iter().any(|g| g == group) && p.rules.iter().any(Rule::is_no_approval))
        .map(|(i, p)| policy_name(i, p))
        .collect()
}

/// Group policies that name a group (for refusing to delete a group still in use).
pub fn policies_using_group(s: &State, group: &str) -> Vec<String> {
    lines(s)
        .group_policies
        .iter()
        .enumerate()
        .filter(|(_, p)| p.groups.iter().any(|g| g == group))
        .map(|(i, p)| policy_name(i, p))
        .collect()
}

/// One line of text for `assign_reason`.
pub fn reason_text(p: &Plan) -> String {
    if p.reason.contains(&p.familiarity) {
        format!("{} ({})", p.reason, p.familiarity_why)
    } else {
        format!("{} ({}: {})", p.reason, p.familiarity, p.familiarity_why)
    }
}

fn check_steps(s: &State, v: &[String]) -> ApiResult<()> {
    if v.is_empty() || v.len() > MAX_STEPS {
        return Err(err(StatusCode::BAD_REQUEST, format!("a line has 1 to {MAX_STEPS} steps")));
    }
    let roles: Vec<String> = s.store.roles()?.into_iter().map(|r| r.name).collect();
    for st in v {
        match st.strip_prefix("role:") {
            None if st == "next" => {}
            Some(r) if roles.iter().any(|x| x == r) => {}
            Some(r) => return Err(err(StatusCode::BAD_REQUEST, format!("unknown role {r}"))),
            None if st == NO_APPROVAL => {
                return Err(err(
                    StatusCode::BAD_REQUEST,
                    "none is a whole line on its own, in a rule with max_severity",
                ))
            }
            None => return Err(err(StatusCode::BAD_REQUEST, format!("unknown step {st}: use next or role:<name>"))),
        }
    }
    Ok(())
}

#[cfg(test)]
pub fn set_lines(s: &State, p: &Principal, l: &Lines) -> ApiResult<Value> {
    set_lines_noted(s, p, l, "edited")
}

fn set_lines_noted(s: &State, p: &Principal, l: &Lines, note: &str) -> ApiResult<Value> {
    let (clean, _) = apply(s, p, Some(l), None, note)?;
    Ok(json!({ "lines": clean }))
}

/// Validates every part and the caller's right first, then writes approval lines and familiarity
/// in one transaction, so a refused or failed change never leaves half of it saved.
pub fn apply(
    s: &State,
    p: &Principal,
    lines: Option<&Lines>,
    familiar: Option<&FamiliarCfg>,
    note: &str,
) -> ApiResult<(Option<Lines>, Option<FamiliarCfg>)> {
    p.need("lines.manage")?;
    let clean = lines.map(|l| check_lines(s, l)).transpose()?;
    if let Some(c) = &clean {
        // A token or a built-in AI thread (acting with its owner's permissions) never decides what
        // runs without approval; only a person's own Web UI edit does.
        if p.model_driven() && adds_no_approval(&self::lines(s), c) {
            return Err(err(
                StatusCode::FORBIDDEN,
                "a token or AI cannot add or change a start-right-away policy: a person decides what runs without approval. Propose it with propose_change (kind approval_lines)",
            ));
        }
    }
    if let Some(c) = familiar {
        check_familiar(c)?;
    }
    let before = familiar_cfg(s);
    if let Some(c) = familiar.filter(|c| **c != before) {
        // Familiarity decides which rule a run meets, so moving its thresholds under an unchanged
        // start-right-away policy that reads familiarity can let more runs start without approval.
        let after = clean.clone().unwrap_or_else(|| self::lines(s));
        if p.model_driven() && familiar_moves_no_approval(&after) {
            return Err(err(
                StatusCode::FORBIDDEN,
                format!(
                    "a token or AI cannot change familiarity ({}/{}/{} -> {}/{}/{}) while a start-right-away policy uses it: a person decides what runs without approval. Propose it with propose_change (kind approval_lines)",
                    before.new_host_days, before.window_days, before.min_success, c.new_host_days, c.window_days, c.min_success
                ),
            ));
        }
    }
    let who = p.who();
    let now = now_ms();
    let mut writes = Vec::new();
    if let Some(l) = &clean {
        writes.push((LINES_KEY, serde_json::to_string(l).unwrap_or_default()));
    }
    if let Some(c) = familiar {
        writes.push((FAMILIAR_KEY, serde_json::to_string(c).unwrap_or_default()));
    }
    s.store.set_settings(&writes, &who, now)?;
    if let Some(l) = &clean {
        s.store.audit(&who, "settings.update", LINES_KEY, &format!("{} rules", l.rules.len()), now);
        crate::notify::remember(s, LINES_KEY, &json!(l), &who, note);
    }
    if let Some(c) = familiar {
        s.store.audit(
            &who,
            "settings.update",
            FAMILIAR_KEY,
            &format!(
                "{}/{}/{} -> {}/{}/{}",
                before.new_host_days,
                before.window_days,
                before.min_success,
                c.new_host_days,
                c.window_days,
                c.min_success
            ),
            now,
        );
        crate::notify::remember(s, FAMILIAR_KEY, &json!(c), &who, note);
    }
    Ok((clean, familiar.cloned()))
}

/// Whether `new` holds a group policy with a start-right-away rule that `old` does not hold as it
/// is. The whole policy is compared (groups and every rule in order): more groups, a higher
/// ceiling, or dropping an approval rule in front of it would each let more runs start.
fn adds_no_approval(old: &Lines, new: &Lines) -> bool {
    new.group_policies
        .iter()
        .filter(|p| p.rules.iter().any(Rule::is_no_approval))
        .any(|p| !old.group_policies.iter().any(|q| q.groups == p.groups && q.rules == p.rules))
}

/// Whether a group policy with a start-right-away rule has any rule that reads familiarity: the
/// start rule itself, or a rule in front of it that keeps new targets or unfamiliar runs out.
fn familiar_moves_no_approval(l: &Lines) -> bool {
    l.group_policies.iter().any(|p| match p.rules.iter().rposition(Rule::is_no_approval) {
        Some(last) => p.rules[..=last].iter().any(|r| r.familiarity.is_some()),
        None => false,
    })
}

/// Restores a remembered approval lines or familiarity value.
pub fn restore(s: &State, p: &Principal, key: &str, value: Value, note: &str) -> ApiResult<Value> {
    match key {
        LINES_KEY => {
            let l: Lines = serde_json::from_value(value).map_err(|e| err(StatusCode::BAD_REQUEST, e.to_string()))?;
            set_lines_noted(s, p, &l, note)
        }
        FAMILIAR_KEY => {
            let c: FamiliarCfg =
                serde_json::from_value(value).map_err(|e| err(StatusCode::BAD_REQUEST, e.to_string()))?;
            set_familiar_noted(s, p, &c, note)
        }
        k => Err(err(StatusCode::BAD_REQUEST, format!("{k} cannot be restored"))),
    }
}

fn check_rule(s: &State, r: &Rule, may_start: bool) -> ApiResult<()> {
    if r.is_no_approval() {
        if !may_start {
            return Err(err(
                StatusCode::BAD_REQUEST,
                "start right away belongs in a group policy; the common rules always name approvers",
            ));
        }
        let max =
            r.max_severity.as_deref().and_then(Severity::parse).ok_or_else(|| {
                err(StatusCode::BAD_REQUEST, "a start-right-away rule needs max_severity (up to major)")
            })?;
        if max > NO_APPROVAL_CEILING {
            return Err(err(StatusCode::BAD_REQUEST, "critical always needs approval: max_severity goes up to major"));
        }
    } else {
        check_steps(s, &r.steps)?;
    }
    for m in [&r.min_severity, &r.max_severity].into_iter().flatten() {
        if Severity::parse(m).is_none() {
            return Err(err(StatusCode::BAD_REQUEST, format!("unknown severity {m}")));
        }
    }
    if let Some(f) = &r.familiarity {
        if f != "new_target" && f != "familiar" {
            return Err(err(StatusCode::BAD_REQUEST, "familiarity is new_target or familiar"));
        }
    }
    Ok(())
}

fn clean_rule(r: &mut Rule) {
    r.min_severity = r.min_severity.as_deref().and_then(Severity::parse).map(|m| m.as_str().to_string());
    r.max_severity = r.max_severity.as_deref().and_then(Severity::parse).map(|m| m.as_str().to_string());
}

/// Validates approval lines and returns them cleaned up.
pub fn check_lines(s: &State, l: &Lines) -> ApiResult<Lines> {
    if l.rules.len() > MAX_RULES {
        return Err(err(StatusCode::BAD_REQUEST, format!("at most {MAX_RULES} rules")));
    }
    for r in &l.rules {
        check_rule(s, r, false)?;
    }
    check_steps(s, &l.default_steps)?;
    if l.group_policies.len() > MAX_RULES {
        return Err(err(StatusCode::BAD_REQUEST, format!("at most {MAX_RULES} group policies")));
    }
    let mut clean = l.clone();
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    for (i, p) in clean.group_policies.iter_mut().enumerate() {
        p.name = p.name.trim().to_string();
        p.groups = p.groups.iter().map(|g| g.trim().to_string()).filter(|g| !g.is_empty()).collect();
        p.groups.dedup();
        if p.groups.is_empty() {
            return Err(err(StatusCode::BAD_REQUEST, format!("group policy {} has no action group", i + 1)));
        }
        if p.rules.is_empty() || p.rules.len() > MAX_RULES {
            return Err(err(StatusCode::BAD_REQUEST, format!("group policy {} needs 1 to {MAX_RULES} rules", i + 1)));
        }
        for g in &p.groups {
            if s.store.group(g)?.is_none() {
                return Err(err(StatusCode::BAD_REQUEST, format!("no action group {g}")));
            }
            if let Some(j) = seen.insert(g.clone(), i) {
                return Err(err(
                    StatusCode::BAD_REQUEST,
                    format!(
                        "action group {g} is in group policies {} and {}; a group belongs to one policy",
                        j + 1,
                        i + 1
                    ),
                ));
            }
        }
        for r in &p.rules {
            check_rule(s, r, true)?;
        }
        p.rules.iter_mut().for_each(clean_rule);
    }
    clean.rules.iter_mut().for_each(clean_rule);
    Ok(clean)
}

pub fn check_familiar(c: &FamiliarCfg) -> ApiResult<()> {
    if !(0..=365).contains(&c.new_host_days)
        || !(1..=365).contains(&c.window_days)
        || !(1..=1000).contains(&c.min_success)
    {
        return Err(err(StatusCode::BAD_REQUEST, "new host days 0-365, window 1-365 days, successful runs 1-1000"));
    }
    Ok(())
}

fn set_familiar_noted(s: &State, p: &Principal, c: &FamiliarCfg, note: &str) -> ApiResult<Value> {
    apply(s, p, None, Some(c), note)?;
    Ok(json!({ "familiar": c }))
}

/// Who may read approval lines: everyone with `view` (Help shows the policy), and those who edit
/// them or the approval settings, so the Approval lines settings page works without `view`.
pub fn need_read(p: &Principal) -> ApiResult<()> {
    if p.has("view") || p.has("lines.manage") || p.has("settings.manage") {
        return Ok(());
    }
    Err(err(StatusCode::FORBIDDEN, "missing permission: view"))
}

/// `GET /api/approval-lines`: the lines and the choices the editor offers.
#[derive(Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct LinesView {
    pub lines: Lines,
    /// The common rules in words, in order.
    pub described: Vec<String>,
    pub familiar: FamiliarCfg,
    pub defaults: LinesDefaults,
    pub roles: Vec<String>,
    /// Action group names, for group policies.
    pub groups: Vec<String>,
    pub levels: Vec<String>,
    pub can_edit: bool,
}

#[derive(Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct LinesDefaults {
    pub lines: Lines,
    pub familiar: FamiliarCfg,
}

pub fn view(s: &State, p: &Principal) -> ApiResult<LinesView> {
    need_read(p)?;
    let l = lines(s);
    Ok(LinesView {
        described: l.rules.iter().map(describe).collect(),
        lines: l,
        familiar: familiar_cfg(s),
        defaults: LinesDefaults { lines: Lines::default(), familiar: FamiliarCfg::default() },
        roles: s.store.roles()?.into_iter().map(|r| r.name).collect(),
        groups: s.store.groups()?.into_iter().map(|g| g.name).collect(),
        levels: Severity::ALL.iter().map(|l| l.as_str().to_string()).collect(),
        can_edit: p.has("lines.manage"),
    })
}

#[derive(Deserialize)]
pub struct PreviewBody {
    pub requester: String,
    #[serde(default)]
    pub kind: String,
    pub name: String,
    #[serde(default)]
    pub hosts: Vec<String>,
    #[serde(default)]
    pub group: String,
}

/// Which line a run request would get, without making one.
pub fn preview(s: &State, p: &Principal, b: &PreviewBody) -> ApiResult<Value> {
    need_read(p)?;
    let kind = if b.kind == "flow" { "flow" } else { "book" };
    let book = s
        .store
        .book(kind, &b.name, None)?
        .ok_or_else(|| err(StatusCode::NOT_FOUND, format!("no {kind} {}", b.name)))?;
    let vids: Vec<String> = b.hosts.iter().map(|h| h.trim().to_string()).filter(|h| !h.is_empty()).collect();
    let sev = if kind == "flow" {
        crate::flow::live_severity(s, &book)
    } else {
        let group_os = if !b.group.is_empty() {
            s.store.group(&b.group).ok().flatten().map(|g| (g.name, g.os))
        } else {
            vids.first()
                .and_then(|v| host_info(s, v))
                .and_then(|h| s.store.group(&h.group).ok().flatten().map(|g| (g.name, g.os)))
        };
        crate::content::live_book_severity(s, &book, group_os.as_ref().map(|(g, o)| (g.as_str(), o.as_str())))
    };
    let t = Target {
        kind: kind.into(),
        name: book.name.clone(),
        version: book.version,
        vids,
        groups: if b.group.is_empty() { vec![] } else { vec![b.group.clone()] },
    };
    let free = no_approval(s, sev.severity(), &t);
    let needs = crate::approval::needs_approval(s, sev) && free.is_none();
    let pl = plan(s, b.requester.trim(), sev.severity(), &t);
    Ok(
        json!({ "severity": sev.as_str(), "version": book.version, "needs_approval": needs, "no_approval_rule": free, "plan": pl }),
    )
}

type S = AxState<Arc<State>>;

#[derive(Deserialize)]
pub struct PutBody {
    #[serde(default)]
    pub lines: Option<Lines>,
    #[serde(default)]
    pub familiar: Option<FamiliarCfg>,
}

/// Sets approval lines and/or familiarity (MCP and Web UI).
pub fn put(s: &State, p: &Principal, b: &PutBody) -> ApiResult<LinesView> {
    apply(s, p, b.lines.as_ref(), b.familiar.as_ref(), "edited")?;
    view(s, p)
}

pub fn routes() -> Router<Arc<State>> {
    Router::new()
        .route(
            "/api/approval-lines",
            get(|AxState(s): S, a: Auth| async move { view(&s, &(&a).into()).map(Json) }).put(
                |AxState(s): S, a: Auth, Json(b): Json<PutBody>| async move { put(&s, &(&a).into(), &b).map(Json) },
            ),
        )
        .route(
            "/api/trust",
            get(|AxState(s): S, a: Auth| async move {
                let p: Principal = (&a).into();
                need_read(&p)?;
                Ok::<_, crate::api::ApiError>(Json(json!({ "marks": marks(&s)?, "can_edit": p.has("approval.trust") })))
            })
            .post(|AxState(s): S, a: Auth, Json(b): Json<MarkBody>| async move {
                mark(&s, &(&a).into(), &b).map(Json)
            }),
        )
        .route(
            "/api/trust/:id",
            axum::routing::delete(
                |AxState(s): S, a: Auth, axum::extract::Path(id): axum::extract::Path<i64>| async move {
                    unmark(&s, &(&a).into(), id).map(Json)
                },
            ),
        )
        .route(
            "/api/approval-lines/preview",
            post(|AxState(s): S, a: Auth, Json(b): Json<PreviewBody>| async move {
                preview(&s, &(&a).into(), &b).map(Json)
            }),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user(s: &State, name: &str, role: &str) {
        s.store.create_user(name, "x", role, 0).unwrap();
    }

    fn token(s: &State, name: &str, role: &str) {
        s.store.add_mcp_token(name, &format!("h-{name}"), role, "boss", 0).unwrap();
    }

    fn up(s: &State, who: &str, to: &str) {
        s.store.set_approvers(who, &[to.to_string()], "boss", 0).unwrap();
    }

    fn who(st: &[Stage]) -> Vec<Vec<String>> {
        st.iter().map(|x| x.assignees.clone()).collect()
    }

    fn setup() -> State {
        let s = State::for_test();
        user(&s, "boss", "admin");
        user(&s, "kim", "operator,supervisor");
        user(&s, "lee", "operator");
        token(&s, "ai_op", "operator");
        token(&s, "ai_sup", "ai-supervisor");
        up(&s, "mcp:ai_op", "mcp:ai_sup");
        up(&s, "mcp:ai_sup", "kim");
        up(&s, "kim", "boss");
        up(&s, "lee", "kim");
        s
    }

    fn v(x: &[&str]) -> Vec<String> {
        x.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn steps_walk_the_chain() {
        let s = setup();
        let r = |req: &str, sev, st: &[&str]| who(&resolve(&s, req, sev, Decision::Run, &v(st)));
        // AI operator -> AI supervisor -> person supervisor.
        assert_eq!(
            r("mcp:ai_op", Severity::Major, &["next", "role:supervisor"]),
            vec![v(&["mcp:ai_sup"]), v(&["kim"])]
        );
        // AI supervisor alone.
        assert_eq!(r("mcp:ai_op", Severity::Major, &["next"]), vec![v(&["mcp:ai_sup"])]);
        // Straight to a person: the AI supervisor is passed over.
        assert_eq!(r("mcp:ai_op", Severity::Major, &["role:supervisor"]), vec![v(&["kim"])]);
        // A person whose upper already holds supervisor: one step.
        assert_eq!(r("lee", Severity::Major, &["next", "role:supervisor"]), vec![v(&["kim"])]);
        // Ceiling too low: passed over upward to admin, which ends the line.
        assert_eq!(r("mcp:ai_op", Severity::Critical, &["next", "role:supervisor"]), vec![v(&["boss"])]);
        // No upper approver: the default approvers (role:admin).
        assert_eq!(r("boss", Severity::Major, &["next"]), vec![v(&["boss"])]);
        // A disabled approver is passed over.
        s.store.update_user("kim", None, None, Some(true)).unwrap();
        assert_eq!(
            r("mcp:ai_op", Severity::Major, &["next", "role:supervisor"]),
            vec![v(&["mcp:ai_sup"]), v(&["boss"])]
        );
    }

    #[test]
    fn rules_pick_the_line_by_familiarity_severity_and_tags() {
        let s = setup();
        let t = Target { kind: "flow".into(), name: "f".into(), version: 1, ..Default::default() };
        // Never ran: new target -> a person.
        let p = plan(&s, "mcp:ai_op", Severity::Major, &t);
        assert_eq!((p.familiarity.as_str(), p.rule), ("new_target", Some(0)));
        assert_eq!(who(&p.stages), vec![v(&["kim"])]);
        // Ran 10 times without failure: familiar -> AI supervisor alone.
        {
            let db = s.store.db.lock().unwrap();
            for i in 0..10 {
                db.execute(
                    "INSERT INTO flow_run (fw_exid, name, version, status, requester, created_ms) VALUES (?1,'f',1,'completed','x',?2)",
                    rusqlite::params![format!("r{i}"), now_ms() - 1000],
                )
                .unwrap();
            }
        }
        let p = plan(&s, "mcp:ai_op", Severity::Major, &t);
        assert_eq!(p.familiarity, "familiar");
        assert_eq!(who(&p.stages), vec![v(&["mcp:ai_sup"])]);
        // Critical comes before familiar: two steps (the AI supervisor cannot decide critical, so boss).
        let p = plan(&s, "mcp:ai_op", Severity::Critical, &t);
        assert_eq!(p.rule, Some(1));
        // A failure makes it normal: default line, AI supervisor then a person.
        s.store
            .db
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO flow_run (fw_exid, name, version, status, requester, created_ms) VALUES ('rf','f',1,'failed','x',?1)",
                [now_ms()],
            )
            .unwrap();
        let p = plan(&s, "mcp:ai_op", Severity::Major, &t);
        assert_eq!((p.familiarity.as_str(), p.rule), ("normal", None));
        assert_eq!(who(&p.stages), vec![v(&["mcp:ai_sup"]), v(&["kim"])]);
        // A severity range.
        let r = Rule {
            min_severity: Some("warning".into()),
            max_severity: Some("major".into()),
            familiarity: None,
            steps: v(&["role:admin"]),
        };
        assert!(rule_matches(&r, Severity::Major, "familiar"));
        assert!(!rule_matches(&r, Severity::Critical, "familiar"));
        assert!(!rule_matches(&r, Severity::Minor, "familiar"));
    }

    #[test]
    fn people_mark_hosts_known_and_versions_familiar() {
        let s = setup();
        user(&s, "viewer1", "viewer");
        let kim = Principal::for_test(&s, "kim", "operator,supervisor", false);
        let aisup = Principal::for_test(&s, "ai_sup", "ai-supervisor", true);
        let flow = "/**\n * @name = f\n */\nACTION \"F\" {\n  STEP \"s\" {\n    ok();\n  }\n}\n";
        s.store
            .add_book(
                &crate::repo::NewBook {
                    kind: "flow",
                    name: "f",
                    content: flow,
                    sha256: "s",
                    title: "F",
                    description: "",
                    severity: "major",
                    valid: true,
                    last_error: "",
                    by: "x",
                },
                0,
            )
            .unwrap();
        let t = Target { kind: "flow".into(), name: "f".into(), version: 1, ..Default::default() };
        assert_eq!(familiarity(&s, &t).0, "new_target");
        let fam = MarkBody {
            kind: "flow".into(),
            name: "f".into(),
            version: 1,
            group: String::new(),
            level: "familiar".into(),
            note: "checked".into(),
        };
        // The AI supervisor role does not hold approval.trust by default.
        assert!(mark(&s, &aisup, &fam).is_err());
        // A person supervisor marks it familiar: one run or none is enough.
        assert!(mark(&s, &kim, &fam).is_ok());
        let (label, why) = familiarity(&s, &t);
        assert_eq!(label, "familiar", "{why}");
        assert!(why.contains("marked familiar by kim"), "{why}");
        assert_eq!(who(&plan(&s, "mcp:ai_op", Severity::Major, &t).stages), vec![v(&["mcp:ai_sup"])]);
        // A new version is judged again.
        let t2 = Target { version: 2, ..t.clone() };
        assert_eq!(familiarity(&s, &t2).0, "new_target");
        // Known only: no longer new, but not familiar either.
        let id = marks(&s).unwrap()[0].id;
        assert!(unmark(&s, &kim, id).is_ok());
        assert!(mark(&s, &kim, &MarkBody { level: "known".into(), ..fam }).is_ok());
        assert_eq!(familiarity(&s, &t).0, "normal");
        // A host registered today is new until marked known.
        s.store
            .db
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO host (virca_id, hostname, os_type, os_name, os_version, os_arch, version, action_group, state, created_ms)
                 VALUES ('v1','web1','linux','','','','','web','accepted',?1)",
                [now_ms()],
            )
            .unwrap();
        let tb = Target { kind: "book".into(), name: "b".into(), version: 1, vids: v(&["v1"]), groups: vec![] };
        let f = facts(&s, &tb);
        assert_eq!((f.label.as_str(), f.hosts[0].new), ("new_target", true));
        let host = MarkBody {
            kind: "host".into(),
            name: "web1".into(),
            version: 0,
            group: String::new(),
            level: String::new(),
            note: String::new(),
        };
        assert!(mark(&s, &kim, &host).is_ok());
        let f = facts(&s, &tb);
        assert!(!f.hosts[0].new);
        // Still never ran in group web: new target for that reason now.
        assert!(f.why.contains("never ran in group web"), "{}", f.why);
    }

    #[test]
    fn settings_are_checked() {
        let s = setup();
        let boss = Principal::for_test(&s, "boss", "admin", false);
        let kim = Principal::for_test(&s, "kim", "operator,supervisor", false);
        let mut l = Lines::default();
        assert!(set_lines(&s, &kim, &l).is_err(), "settings.manage needed");
        l.default_steps = v(&["role:nobody"]);
        assert!(set_lines(&s, &boss, &l).is_err());
        l.default_steps = v(&["up"]);
        assert!(set_lines(&s, &boss, &l).is_err());
        l.default_steps = v(&["next"]);
        assert!(set_lines(&s, &boss, &l).is_ok());
        assert_eq!(lines(&s).default_steps, v(&["next"]));
        assert!(apply(
            &s,
            &boss,
            None,
            Some(&FamiliarCfg { new_host_days: 1, window_days: 0, min_success: 1 }),
            "edited"
        )
        .is_err());
        assert!(apply(
            &s,
            &boss,
            None,
            Some(&FamiliarCfg { new_host_days: 1, window_days: 10, min_success: 5 }),
            "edited"
        )
        .is_ok());
        assert_eq!(familiar_cfg(&s).min_success, 5);
    }

    #[test]
    fn group_policies_decide_for_their_groups_before_the_common_rules() {
        let s = setup();
        let boss = Principal::for_test(&s, "boss", "admin", false);
        for (vid, group) in [("d1", "dev-api"), ("d2", "dev-web"), ("p1", "prod-db"), ("p2", "prod-api")] {
            s.store
                .db
                .lock()
                .unwrap()
                .execute(
                    "INSERT INTO host (virca_id, hostname, os_type, os_name, os_version, os_arch, version, action_group, state, created_ms)
                     VALUES (?1,?1,'linux','','','','',?2,'accepted',0)",
                    rusqlite::params![vid, group],
                )
                .unwrap();
            let g = crate::groups::ActionGroup {
                name: group.into(),
                os: "linux".into(),
                description: String::new(),
                tags: vec![],
                created_by: "boss".into(),
                created_ms: 0,
                updated_ms: 0,
            };
            s.store.put_group(&g, true).unwrap();
        }
        let start = Rule {
            min_severity: None,
            max_severity: Some("major".into()),
            familiarity: None,
            steps: v(&[NO_APPROVAL]),
        };
        let dba = Rule { min_severity: None, max_severity: None, familiarity: None, steps: v(&["role:admin"]) };
        let dev = GroupPolicy {
            name: "development servers".into(),
            groups: v(&["dev-api", "dev-web"]),
            rules: vec![start.clone()],
        };
        let db = GroupPolicy { name: String::new(), groups: v(&["prod-db"]), rules: vec![dba.clone()] };
        let mut l = Lines::default();

        // Checks: start right away only in a policy, with a ceiling up to major; groups exist, once each.
        l.rules.insert(0, start.clone());
        assert!(set_lines(&s, &boss, &l).is_err(), "common rules cannot start right away");
        l.rules.remove(0);
        let with = |ps: Vec<GroupPolicy>| Lines { group_policies: ps, ..Lines::default() };
        assert!(set_lines(
            &s,
            &boss,
            &with(vec![GroupPolicy { rules: vec![Rule { max_severity: None, ..start.clone() }], ..dev.clone() }])
        )
        .is_err());
        assert!(set_lines(
            &s,
            &boss,
            &with(vec![GroupPolicy {
                rules: vec![Rule { max_severity: Some("critical".into()), ..start.clone() }],
                ..dev.clone()
            }])
        )
        .is_err());
        assert!(set_lines(&s, &boss, &with(vec![GroupPolicy { groups: v(&["nope"]), ..dev.clone() }])).is_err());
        assert!(set_lines(&s, &boss, &with(vec![GroupPolicy { groups: vec![], ..dev.clone() }])).is_err());
        assert!(
            set_lines(&s, &boss, &with(vec![dev.clone(), GroupPolicy { groups: v(&["dev-web"]), ..db.clone() }]))
                .is_err(),
            "a group in two policies"
        );
        set_lines(&s, &boss, &with(vec![dev.clone(), db.clone()])).unwrap();

        let book = |vids: &[&str]| Target {
            kind: "book".into(),
            name: "restart".into(),
            version: 1,
            vids: v(vids),
            groups: vec![],
        };
        let why = no_approval(&s, Severity::Major, &book(&["d1"])).unwrap();
        assert!(why.contains("development servers") && why.contains("rule 1"), "{why}");
        assert!(no_approval(&s, Severity::Major, &book(&["d1", "d2"])).is_some(), "both groups are in the policy");
        assert!(
            no_approval(&s, Severity::Major, &book(&["d1", "p2"])).is_none(),
            "a group outside the policy keeps approval"
        );
        assert!(no_approval(&s, Severity::Critical, &book(&["d1"])).is_none(), "critical always needs approval");
        assert!(
            no_approval(&s, Severity::Major, &Target { kind: "flow".into(), ..book(&["d1"]) }).is_none(),
            "flows use the common rules"
        );
        let sched =
            Target { kind: "book".into(), name: "restart".into(), version: 1, vids: vec![], groups: v(&["dev-web"]) };
        assert!(no_approval(&s, Severity::Minor, &sched).is_some(), "a schedule on a group in the policy");

        // The prod-db policy names its own line; prod-api falls to the common rules.
        let p = plan(&s, "lee", Severity::Major, &book(&["p1"]));
        assert!(p.policy.as_deref().unwrap().contains("prod-db"), "{p:?}");
        assert_eq!(p.stages[0].step, "role:admin");
        let p = plan(&s, "lee", Severity::Major, &book(&["p2"]));
        assert_eq!(p.policy, None);
        // Critical on a dev host: its policy has no matching approval rule, so the common rules decide.
        let p = plan(&s, "lee", Severity::Critical, &book(&["d1"]));
        assert_eq!(p.policy, None);
        assert!(p.stages.iter().all(|st| st.step != NO_APPROVAL));

        // A token edits approval lines but never decides what starts without approval: it cannot add,
        // widen or move a start-right-away policy, also not by restoring an older version.
        token(&s, "ai_setup", "test-setup");
        let ai = Principal::for_test(&s, "ai_setup", "test-setup", true);
        let now = with(vec![dev.clone(), db.clone()]);
        set_lines(&s, &ai, &now).unwrap();
        let mut stricter = now.clone();
        stricter.group_policies[1].rules = vec![Rule { steps: v(&["next", "role:admin"]), ..dba.clone() }];
        stricter.default_steps = v(&["next", "role:supervisor"]);
        set_lines(&s, &ai, &stricter).expect("a token changes approval steps");
        set_lines(&s, &ai, &with(vec![db.clone()])).expect("a token removes a start-right-away policy");
        // A built-in AI thread runs with its owner's permissions (here an admin's), but is refused
        // the same way: the owner's own Web UI edit below is what may widen it.
        let thread = Principal::for_test(&s, "boss", "admin", false).for_model();
        for bad in [
            with(vec![dev.clone(), db.clone()]),
            with(vec![GroupPolicy { groups: v(&["prod-db"]), ..dev.clone() }]),
            with(vec![GroupPolicy { rules: vec![dba.clone(), start.clone()], ..db.clone() }]),
        ] {
            for who in [&ai, &thread] {
                let e = set_lines(&s, who, &bad).unwrap_err();
                assert_eq!(e.0, StatusCode::FORBIDDEN);
                assert!(e.1.contains("propose_change"), "{}", e.1);
            }
        }
        set_lines(&s, &boss, &with(vec![dev.clone(), db.clone()])).unwrap();
        let wider = GroupPolicy { groups: v(&["dev-api", "dev-web", "prod-api"]), ..dev.clone() };
        assert!(set_lines(&s, &ai, &with(vec![wider, db.clone()])).is_err(), "more groups");
        let shadow =
            Rule { min_severity: Some("major".into()), max_severity: None, familiarity: None, steps: v(&["next"]) };
        let guarded = GroupPolicy { rules: vec![shadow, start.clone()], ..dev.clone() };
        set_lines(&s, &boss, &with(vec![guarded.clone(), db.clone()])).unwrap();
        assert!(set_lines(&s, &ai, &with(vec![dev.clone(), db.clone()])).is_err(), "dropping the rule in front of it");
        set_lines(&s, &ai, &with(vec![guarded, db.clone()])).expect("unchanged start-right-away policy");
        set_lines(&s, &boss, &with(vec![dev.clone(), db.clone()])).unwrap();

        // A group in a policy cannot be deleted, even when it has no hosts.
        let empty = crate::groups::ActionGroup {
            name: "staging".into(),
            os: "linux".into(),
            description: String::new(),
            tags: vec![],
            created_by: "boss".into(),
            created_ms: 0,
            updated_ms: 0,
        };
        s.store.put_group(&empty, true).unwrap();
        set_lines(
            &s,
            &boss,
            &with(vec![dev.clone(), GroupPolicy { groups: v(&["prod-db", "staging"]), ..db.clone() }]),
        )
        .unwrap();
        let e = crate::groups::delete(&s, &boss, "staging").unwrap_err();
        assert!(e.1.contains("approval lines use this group"), "{}", e.1);
    }

    #[test]
    fn a_token_cannot_remove_approval_through_apply_or_put() {
        // `apply` is the one write path for approval lines: `set_lines`, `put` (PUT /api/approval-lines
        // and the MCP set_approval_lines tool) and confirmed proposals all go through it, so the
        // start-right-away check must hold there, before anything is saved.
        let s = setup();
        for (vid, group) in [("d1", "dev-api"), ("p1", "prod-db")] {
            s.store
                .db
                .lock()
                .unwrap()
                .execute(
                    "INSERT INTO host (virca_id, hostname, os_type, os_name, os_version, os_arch, version, action_group, state, created_ms)
                     VALUES (?1,?1,'linux','','','','',?2,'accepted',0)",
                    rusqlite::params![vid, group],
                )
                .unwrap();
            let g = crate::groups::ActionGroup {
                name: group.into(),
                os: "linux".into(),
                description: String::new(),
                tags: vec![],
                created_by: "boss".into(),
                created_ms: 0,
                updated_ms: 0,
            };
            s.store.put_group(&g, true).unwrap();
        }
        token(&s, "ai_setup", "test-setup");
        let ai = Principal::for_test(&s, "ai_setup", "test-setup", true);
        let boss = Principal::for_test(&s, "boss", "admin", false);
        let start = Rule {
            min_severity: None,
            max_severity: Some("major".into()),
            familiarity: None,
            steps: v(&[NO_APPROVAL]),
        };
        let dba = Rule { min_severity: None, max_severity: None, familiarity: None, steps: v(&["role:admin"]) };
        let guarded = GroupPolicy { name: "prod".into(), groups: v(&["prod-db"]), rules: vec![dba.clone()] };
        let open = GroupPolicy { name: "dev".into(), groups: v(&["dev-api"]), rules: vec![start.clone()] };
        let with = |ps: Vec<GroupPolicy>| Lines { group_policies: ps, ..Lines::default() };
        let saved = |s: &State| (serde_json::to_value(lines(s)).unwrap(), familiar_cfg(s));

        apply(&s, &boss, Some(&with(vec![guarded.clone()])), None, "edited").unwrap();
        let before = saved(&s);
        let familiar = FamiliarCfg { new_host_days: 3, window_days: 14, min_success: 2 };
        assert_ne!(familiar, before.1);

        // apply with lines alone, with lines and familiarity together, and put: each refused, nothing saved.
        let e = apply(&s, &ai, Some(&with(vec![guarded.clone(), open.clone()])), None, "edited").unwrap_err();
        assert_eq!(e.0, StatusCode::FORBIDDEN);
        assert!(e.1.contains("propose_change"), "{}", e.1);
        let e = apply(&s, &ai, Some(&with(vec![open.clone()])), Some(&familiar), "edited").unwrap_err();
        assert_eq!(e.0, StatusCode::FORBIDDEN);
        let body = PutBody { lines: Some(with(vec![guarded.clone(), open.clone()])), familiar: Some(familiar) };
        assert_eq!(put(&s, &ai, &body).map(drop).unwrap_err().0, StatusCode::FORBIDDEN);
        // Turning the guarded policy into a start-right-away one is refused too.
        let opened = GroupPolicy { rules: vec![start.clone()], ..guarded.clone() };
        assert_eq!(apply(&s, &ai, Some(&with(vec![opened])), None, "edited").unwrap_err().0, StatusCode::FORBIDDEN);
        assert_eq!(saved(&s), before, "a refused change saves neither lines nor familiarity");

        // The token still edits familiarity and lines that add no start-right-away rule.
        apply(&s, &ai, None, Some(&familiar), "edited").unwrap();
        let stricter =
            GroupPolicy { rules: vec![Rule { steps: v(&["next", "role:admin"]), ..dba.clone() }], ..guarded.clone() };
        put(&s, &ai, &PutBody { lines: Some(with(vec![stricter])), familiar: None }).unwrap();
        // A person adds the policy; the token may then keep or remove it, never re-add it.
        apply(&s, &boss, Some(&with(vec![guarded.clone(), open.clone()])), None, "edited").unwrap();
        apply(&s, &ai, Some(&with(vec![guarded.clone(), open.clone()])), None, "edited").expect("unchanged policy");
        apply(&s, &ai, Some(&with(vec![guarded.clone()])), None, "edited").expect("a token removes it");
        assert_eq!(
            apply(&s, &ai, Some(&with(vec![guarded, open])), None, "edited").unwrap_err().0,
            StatusCode::FORBIDDEN
        );
    }

    /// A start-right-away policy that reads familiarity is widened by lowering the familiarity
    /// thresholds alone, with the policy itself unchanged; that is a person's move too.
    #[test]
    fn a_token_cannot_widen_start_right_away_through_familiarity() {
        let s = setup();
        s.store
            .db
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO host (virca_id, hostname, os_type, os_name, os_version, os_arch, version, action_group, state, created_ms)
                 VALUES ('d1','d1','linux','','','','','dev','accepted',0)",
                [],
            )
            .unwrap();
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
        // One successful run of restart v1 on the dev host: normal at 10 runs, familiar at 1.
        s.store
            .db
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO execution (br_exid, book, version, host_id, status, requester, created_ms)
                 VALUES ('e1','restart',1,'d1','completed','x',?1)",
                [now_ms() - 1000],
            )
            .unwrap();
        token(&s, "ai_setup", "test-setup");
        let ai = Principal::for_test(&s, "ai_setup", "test-setup", true);
        let thread = Principal::for_test(&s, "boss", "admin", false).for_model();
        let boss = Principal::for_test(&s, "boss", "admin", false);
        let start = Rule {
            min_severity: None,
            max_severity: Some("major".into()),
            familiarity: Some("familiar".into()),
            steps: v(&[NO_APPROVAL]),
        };
        let policy = Lines {
            group_policies: vec![GroupPolicy { name: "lab".into(), groups: v(&["dev"]), rules: vec![start] }],
            ..Lines::default()
        };
        set_lines(&s, &boss, &policy).unwrap();
        let book = Target { kind: "book".into(), name: "restart".into(), version: 1, vids: v(&["d1"]), groups: vec![] };
        assert!(no_approval(&s, Severity::Major, &book).is_none(), "one success is not familiar at 10");

        let before = familiar_cfg(&s);
        let lower = FamiliarCfg { min_success: 1, ..before };
        for who in [&ai, &thread] {
            // Directly, alongside the unchanged policy, through PUT, and by restoring a value.
            let e = apply(&s, who, None, Some(&lower), "edited").unwrap_err();
            assert_eq!(e.0, StatusCode::FORBIDDEN, "{}", e.1);
            assert!(e.1.contains("propose_change"), "{}", e.1);
            assert_eq!(apply(&s, who, Some(&policy), Some(&lower), "edited").unwrap_err().0, StatusCode::FORBIDDEN);
            let body = PutBody { lines: None, familiar: Some(lower) };
            assert_eq!(put(&s, who, &body).map(drop).unwrap_err().0, StatusCode::FORBIDDEN);
            let e = restore(&s, who, FAMILIAR_KEY, json!(lower), "restored").unwrap_err();
            assert_eq!(e.0, StatusCode::FORBIDDEN);
            // Saving the value already in force changes nothing and stays allowed.
            apply(&s, who, None, Some(&before), "edited").expect("unchanged familiarity");
        }
        assert_eq!(familiar_cfg(&s), before);
        assert!(no_approval(&s, Severity::Major, &book).is_none(), "the refused change left approval in place");

        // A person may lower it, and then the run starts right away.
        apply(&s, &boss, None, Some(&lower), "edited").unwrap();
        assert!(no_approval(&s, Severity::Major, &book).is_some());
        // Once no start-right-away policy reads familiarity, a token tunes it again.
        set_lines(&s, &boss, &Lines::default()).unwrap();
        apply(&s, &ai, None, Some(&before), "edited").expect("no start-right-away policy reads it");
        apply(&s, &thread, None, Some(&lower), "edited").expect("no start-right-away policy reads it");
    }

    /// Moving a host into a group whose policy starts runs right away widens that policy to one
    /// more host, so it is a person's move, like adding the policy.
    #[tokio::test]
    async fn a_token_cannot_move_a_host_into_a_start_right_away_group() {
        let s = std::sync::Arc::new(setup());
        let boss = Principal::for_test(&s, "boss", "admin", false);
        token(&s, "ai_setup", "test-setup");
        let ai = Principal::for_test(&s, "ai_setup", "test-setup", true);
        for (vid, group) in [("h1", "prod"), ("h2", "prod")] {
            s.store
                .db
                .lock()
                .unwrap()
                .execute(
                    "INSERT INTO host (virca_id, hostname, os_type, os_name, os_version, os_arch, version, action_group, state, created_ms)
                     VALUES (?1,?1,'linux','','','','',?2,'accepted',0)",
                    rusqlite::params![vid, group],
                )
                .unwrap();
        }
        for group in ["prod", "dev", "stage"] {
            let g = crate::groups::ActionGroup {
                name: group.into(),
                os: "linux".into(),
                description: String::new(),
                tags: vec![],
                created_by: "boss".into(),
                created_ms: 0,
                updated_ms: 0,
            };
            s.store.put_group(&g, true).unwrap();
        }
        let start = Rule {
            min_severity: None,
            max_severity: Some("major".into()),
            familiarity: None,
            steps: v(&[NO_APPROVAL]),
        };
        let keep = Rule { min_severity: None, max_severity: None, familiarity: None, steps: v(&["role:admin"]) };
        let l = Lines {
            group_policies: vec![
                GroupPolicy { name: "lab".into(), groups: v(&["dev"]), rules: vec![start] },
                GroupPolicy { name: String::new(), groups: v(&["stage"]), rules: vec![keep] },
            ],
            ..Lines::default()
        };
        set_lines(&s, &boss, &l).unwrap();
        let group_of = |vid: &str| s.store.get(vid).unwrap().unwrap().action_group;

        // A token and a built-in AI thread with an admin owner's permissions are both refused.
        let thread = Principal::for_test(&s, "boss", "admin", false).for_model();
        for who in [&ai, &thread] {
            let e = crate::api::configure_host(&s, who, "h1", "dev", vec![], None).await.unwrap_err();
            assert_eq!(e.0, StatusCode::FORBIDDEN, "{}", e.1);
            assert!(e.1.contains("lab"), "names the policy: {}", e.1);
            assert_eq!(group_of("h1"), "prod");
        }
        // A policy that keeps approval, and tags inside any group, are the token's to set.
        crate::api::configure_host(&s, &ai, "h1", "stage", vec![], None).await.unwrap();
        crate::api::configure_host(&s, &boss, "h2", "dev", vec![], None).await.unwrap();
        crate::api::configure_host(&s, &ai, "h2", "dev", vec!["env=dev".into()], None).await.unwrap();
        assert_eq!((group_of("h1"), group_of("h2")), ("stage".to_string(), "dev".to_string()));
    }
}
