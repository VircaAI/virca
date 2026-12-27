// SPDX-License-Identifier: AGPL-3.0-only

//! Scheduled runs: an ActionBook (on an action group, all or some hosts) or an ActionFlow repeated
//! on a cron expression in the server's local time.
//!
//! - A risky schedule (severity above the approval-free level) is approved once, when it is saved,
//!   by someone who could approve such a run. The approval is bound to the content (sha256), the
//!   severity and what the content calls (function hashes for a book, ActionBook versions for a
//!   flow). When any of these change, the schedule stops running (`approval_expired`) until it is
//!   approved again. Editing what runs (target, group, hosts, params) also needs a new approval.
//! - An ActionFlow must also be reviewed in its current content.
//! - A run that would overlap the previous run of the same schedule is skipped. Missed fire times
//!   (vserv was down) are not caught up: one `skipped_misfire` entry, then the next time.
//! - Runs are requested as `schedule:<name>` and show up in Runs like any other run.

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::extract::{Path, State as AxState};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use virca_proto::now_ms;

use crate::api::{err, ApiError, ApiResult, Auth};
use crate::api_ops::Principal;
use crate::cron::Cron;
use crate::registry::State;
use crate::store::Store;

pub const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS schedule (
  id                TEXT PRIMARY KEY,
  name              TEXT NOT NULL UNIQUE,
  kind              TEXT NOT NULL,              -- book | flow | ask
  target            TEXT NOT NULL,              -- ActionBook, ActionFlow, or ask label
  grp               TEXT NOT NULL DEFAULT '',   -- action group (book only)
  targets           TEXT NOT NULL DEFAULT '',   -- '' or 'all', or vids/hostnames/conditions (book only)
  params            TEXT NOT NULL DEFAULT '{}',
  cron              TEXT NOT NULL,
  purpose           TEXT NOT NULL DEFAULT '',
  enabled           INTEGER NOT NULL DEFAULT 1,
  next_fire_ms      INTEGER NOT NULL DEFAULT 0,
  last_fire_ms      INTEGER NOT NULL DEFAULT 0,
  last_status       TEXT NOT NULL DEFAULT '',
  last_ref          TEXT NOT NULL DEFAULT '',   -- br_exid list (comma), a fw_exid, or ask:<id>
  last_detail       TEXT NOT NULL DEFAULT '',
  approval_state    TEXT NOT NULL DEFAULT 'not_needed', -- not_needed | pending | approved | expired
  assignees         TEXT NOT NULL DEFAULT '[]',
  approved_by       TEXT NOT NULL DEFAULT '',
  approved_ms       INTEGER NOT NULL DEFAULT 0,
  approved_sha256   TEXT NOT NULL DEFAULT '',
  approved_severity TEXT NOT NULL DEFAULT '',
  approved_deps     TEXT NOT NULL DEFAULT '{}',
  created_by        TEXT NOT NULL,
  created_ms        INTEGER NOT NULL,
  updated_by        TEXT NOT NULL,
  updated_ms        INTEGER NOT NULL,
  prompt            TEXT NOT NULL DEFAULT '',
  run_as            TEXT NOT NULL DEFAULT '',
  ai_limits         TEXT NOT NULL DEFAULT '{}',
  delegated_by      TEXT NOT NULL DEFAULT ''   -- who last chose run_as (create/update), never a toggle
);
CREATE TABLE IF NOT EXISTS schedule_run (
  schedule_id TEXT NOT NULL,
  planned_ms  INTEGER NOT NULL,
  fired_ms    INTEGER NOT NULL,
  status      TEXT NOT NULL,    -- started | skipped_overlap | skipped_misfire | approval_needed | approval_expired | flow_not_reviewed | owner_inactive | role_exceeded | ai_disabled | failed
  ref         TEXT NOT NULL DEFAULT '',
  detail      TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (schedule_id, planned_ms)
);
";

/// Fires closer together than this are refused for book/flow schedules.
pub const MIN_GAP_MIN: i64 = 5;
/// Fires closer together than this are refused for AI (`kind = "ask"`) schedules.
pub const MIN_AI_GAP_MIN: i64 = 15;
const MAX_AI_PROMPT: usize = 8_000;
/// A fire time missed by more than this (vserv was down) is skipped, not run late.
const MISFIRE_GRACE_MS: i64 = 60 * 60_000;
const TICK_SEC: u64 = 15;
const RUNS_KEPT: i64 = 500;

#[derive(Debug, Clone, Serialize)]
pub struct Schedule {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub target: String,
    pub group: String,
    pub targets: String,
    pub params: BTreeMap<String, String>,
    pub cron: String,
    pub purpose: String,
    pub enabled: bool,
    pub next_fire_ms: i64,
    pub last_fire_ms: i64,
    pub last_status: String,
    pub last_ref: String,
    pub last_detail: String,
    pub approval_state: String,
    pub assignees: Vec<String>,
    pub approved_by: String,
    pub approved_ms: i64,
    pub approved_sha256: String,
    pub approved_severity: String,
    #[serde(skip)]
    pub approved_deps: Value,
    pub created_by: String,
    pub created_ms: i64,
    pub updated_by: String,
    pub updated_ms: i64,
    /// The approval line while approval is pending or once approved.
    pub stages: Vec<crate::routing::Stage>,
    pub stage: usize,
    pub prompt: String,
    pub run_as: String,
    pub ai_limits: Value,
    /// Who last chose run_as through `create`/`update`, for the record. Enabling or disabling never
    /// changes it.
    pub delegated_by: String,
}

const COLS: &str = "id, name, kind, target, grp, targets, params, cron, purpose, enabled, next_fire_ms, last_fire_ms,
  last_status, last_ref, last_detail, approval_state, assignees, approved_by, approved_ms, approved_sha256,
  approved_severity, approved_deps, created_by, created_ms, updated_by, updated_ms, stages, stage,
  prompt, run_as, ai_limits, delegated_by";

fn row(r: &rusqlite::Row) -> rusqlite::Result<Schedule> {
    Ok(Schedule {
        id: r.get(0)?,
        name: r.get(1)?,
        kind: r.get(2)?,
        target: r.get(3)?,
        group: r.get(4)?,
        targets: r.get(5)?,
        params: serde_json::from_str(&r.get::<_, String>(6)?).unwrap_or_default(),
        cron: r.get(7)?,
        purpose: r.get(8)?,
        enabled: r.get::<_, i64>(9)? != 0,
        next_fire_ms: r.get(10)?,
        last_fire_ms: r.get(11)?,
        last_status: r.get(12)?,
        last_ref: r.get(13)?,
        last_detail: r.get(14)?,
        approval_state: r.get(15)?,
        assignees: serde_json::from_str(&r.get::<_, String>(16)?).unwrap_or_default(),
        approved_by: r.get(17)?,
        approved_ms: r.get(18)?,
        approved_sha256: r.get(19)?,
        approved_severity: r.get(20)?,
        approved_deps: serde_json::from_str(&r.get::<_, String>(21)?).unwrap_or(Value::Null),
        created_by: r.get(22)?,
        created_ms: r.get(23)?,
        updated_by: r.get(24)?,
        updated_ms: r.get(25)?,
        stages: serde_json::from_str(&r.get::<_, String>(26)?).unwrap_or_default(),
        stage: r.get::<_, i64>(27)?.max(0) as usize,
        prompt: r.get(28)?,
        run_as: r.get(29)?,
        ai_limits: serde_json::from_str(&r.get::<_, String>(30)?).unwrap_or_else(|_| json!({})),
        delegated_by: r.get(31)?,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct ScheduleRun {
    pub planned_ms: i64,
    pub fired_ms: i64,
    pub status: String,
    #[serde(rename = "ref")]
    pub ref_: String,
    pub detail: String,
}

impl Store {
    pub fn schedules(&self) -> anyhow::Result<Vec<Schedule>> {
        let db = self.db.lock().unwrap();
        let mut st = db.prepare(&format!("SELECT {COLS} FROM schedule ORDER BY name"))?;
        let v = st.query_map([], row)?.collect::<Result<Vec<_>, _>>()?;
        Ok(v)
    }

    pub fn schedule(&self, id_or_name: &str) -> anyhow::Result<Option<Schedule>> {
        let db = self.db.lock().unwrap();
        db.query_row(&format!("SELECT {COLS} FROM schedule WHERE id=?1 OR name=?1"), [id_or_name], row)
            .optional()
            .map_err(Into::into)
    }

    pub fn put_schedule(&self, s: &Schedule, create: bool) -> anyhow::Result<bool> {
        let db = self.db.lock().unwrap();
        let p = params![
            s.id,
            s.name,
            s.kind,
            s.target,
            s.group,
            s.targets,
            serde_json::to_string(&s.params)?,
            s.cron,
            s.purpose,
            s.enabled as i64,
            s.next_fire_ms,
            s.last_fire_ms,
            s.last_status,
            s.last_ref,
            s.last_detail,
            s.approval_state,
            serde_json::to_string(&s.assignees)?,
            s.approved_by,
            s.approved_ms,
            s.approved_sha256,
            s.approved_severity,
            s.approved_deps.to_string(),
            s.created_by,
            s.created_ms,
            s.updated_by,
            s.updated_ms,
            serde_json::to_string(&s.stages)?,
            s.stage as i64,
            s.prompt,
            s.run_as,
            s.ai_limits.to_string(),
            s.delegated_by,
        ];
        let n = if create {
            db.execute(
                &format!("INSERT OR IGNORE INTO schedule ({COLS}) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23,?24,?25,?26,?27,?28,?29,?30,?31,?32)"),
                p,
            )?
        } else {
            db.execute(
                "UPDATE schedule SET name=?2, kind=?3, target=?4, grp=?5, targets=?6, params=?7, cron=?8, purpose=?9,
                 enabled=?10, next_fire_ms=?11, last_fire_ms=?12, last_status=?13, last_ref=?14, last_detail=?15,
                 approval_state=?16, assignees=?17, approved_by=?18, approved_ms=?19, approved_sha256=?20,
                 approved_severity=?21, approved_deps=?22, created_by=?23, created_ms=?24, updated_by=?25, updated_ms=?26, stages=?27, stage=?28,
                 prompt=?29, run_as=?30, ai_limits=?31, delegated_by=?32
                 WHERE id=?1",
                p,
            )?
        };
        Ok(n > 0)
    }

    pub fn delete_schedule(&self, id: &str) -> anyhow::Result<bool> {
        let db = self.db.lock().unwrap();
        db.execute("DELETE FROM schedule_run WHERE schedule_id=?1", [id])?;
        db.execute("DELETE FROM schedule_observation WHERE schedule_id=?1", [id])?;
        db.execute("DELETE FROM schedule_watch WHERE schedule_id=?1", [id])?;
        Ok(db.execute("DELETE FROM schedule WHERE id=?1", [id])? > 0)
    }

    pub fn add_schedule_run(&self, id: &str, r: &ScheduleRun) -> anyhow::Result<()> {
        let db = self.db.lock().unwrap();
        db.execute(
            "INSERT OR REPLACE INTO schedule_run (schedule_id, planned_ms, fired_ms, status, ref, detail) VALUES (?1,?2,?3,?4,?5,?6)",
            params![id, r.planned_ms, r.fired_ms, r.status, r.ref_, r.detail],
        )?;
        db.execute(
            "DELETE FROM schedule_run WHERE schedule_id=?1 AND planned_ms NOT IN
             (SELECT planned_ms FROM schedule_run WHERE schedule_id=?1 ORDER BY planned_ms DESC LIMIT ?2)",
            params![id, RUNS_KEPT],
        )?;
        Ok(())
    }

    pub fn schedule_runs(&self, id: &str, limit: i64) -> anyhow::Result<Vec<ScheduleRun>> {
        let db = self.db.lock().unwrap();
        let mut st = db.prepare(
            "SELECT planned_ms, fired_ms, status, ref, detail FROM schedule_run WHERE schedule_id=?1 ORDER BY planned_ms DESC LIMIT ?2",
        )?;
        let v = st
            .query_map(params![id, limit], |r| {
                Ok(ScheduleRun {
                    planned_ms: r.get(0)?,
                    fired_ms: r.get(1)?,
                    status: r.get(2)?,
                    ref_: r.get(3)?,
                    detail: r.get(4)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(v)
    }
}

fn bad(m: impl Into<String>) -> ApiError {
    err(StatusCode::BAD_REQUEST, m.into())
}

/// What a schedule runs right now: content hash, live severity and what the content calls.
struct Live {
    sha256: String,
    severity: crate::content::LiveSeverity,
    deps: Value,
    reviewed: bool,
}

fn ask_schedule_sha256(prompt: &str, run_as: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(prompt.as_bytes());
    h.update(b"\0");
    h.update(run_as.as_bytes());
    hex::encode(h.finalize())
}

/// What the role of the MCP token `run_as` (`mcp:<name>`) runs without approval on `groups`
/// (its default with no groups), read now; `None` when it runs nothing that way or the token is gone.
pub(crate) fn role_run_max(s: &State, run_as: &str, groups: &[String]) -> Option<actionbook::Severity> {
    let p = Principal::load(s, run_as).ok()?;
    if !p.has("run.execute") {
        return None;
    }
    crate::limits::effective(s, &p.perms.roles, groups).run
}

/// Whether `who` (the person registering an unattended run: schedule creator or rule editor) runs at
/// least what the Run-as role runs without approval on `groups`. Then the registration counts as the
/// one-time approval; above it, a person whose level covers it approves once.
pub(crate) fn within_registrar(
    s: &State,
    who: &Principal,
    run_as_level: actionbook::Severity,
    groups: &[String],
) -> bool {
    who.has("run.execute")
        && crate::limits::effective(s, &who.perms.roles, groups).run.is_some_and(|m| m >= run_as_level)
}

/// The action groups whose limits apply to a schedule's runs.
pub fn groups_of(s: &State, sch: &Schedule) -> Vec<String> {
    target_of(s, sch).groups(s)
}

/// The per-run limits an AI schedule may set; a positive integer caps that limit, anything else
/// leaves the global default in force.
const AI_LIMIT_KEYS: &[&str] = &["max_turns", "max_tokens", "max_cost_micros"];

/// The bounded limits of `ai_limits`, normalized: only positive integer caps of known keys.
/// `max_turns` saturates at `u32::MAX`, the largest cap the runner can apply, so the approval check
/// and the runner see the same bound.
fn ai_bounds(limits: &Value) -> Value {
    let mut out = serde_json::Map::new();
    for k in AI_LIMIT_KEYS {
        if let Some(mut v) = limits.get(*k).and_then(Value::as_u64).filter(|v| *v > 0) {
            if *k == "max_turns" {
                v = v.min(u64::from(u32::MAX));
            }
            out.insert((*k).into(), json!(v));
        }
    }
    Value::Object(out)
}

/// Whether `new` lets an AI run do more than `old`: a cap raised or removed. Adding or lowering a
/// cap is a tightening and does not count.
fn ai_limits_expanded(old: &Value, new: &Value) -> bool {
    let (old, new) = (ai_bounds(old), ai_bounds(new));
    AI_LIMIT_KEYS.iter().any(|k| match (old.get(*k).and_then(Value::as_u64), new.get(*k).and_then(Value::as_u64)) {
        (Some(o), Some(n)) => n > o,
        (Some(_), None) => true,
        (None, _) => false,
    })
}

fn live(s: &State, sch: &Schedule) -> Result<Live, String> {
    if sch.kind == "ask" {
        // An AI schedule may start what its Run-as role's run ceiling allows: that is its severity.
        // The approval records it (approved_severity): a raised ceiling expires it, a lowered one
        // keeps it and the cap simply shrinks.
        let run_max = role_run_max(s, &sch.run_as, &[]);
        let sev = crate::content::LiveSeverity::fixed(run_max.unwrap_or(actionbook::Severity::Normal));
        return Ok(Live {
            sha256: ask_schedule_sha256(&sch.prompt, &sch.run_as),
            severity: sev,
            deps: json!({ "run_as": sch.run_as, "run_max": run_max.map(|m| m.as_str()).unwrap_or(""), "ai_limits": ai_bounds(&sch.ai_limits) }),
            reviewed: true,
        });
    }
    if sch.kind == "flow" {
        let f = s
            .store
            .book("flow", &sch.target, None)
            .ok()
            .flatten()
            .ok_or(format!("ActionFlow {} no longer exists", sch.target))?;
        if !f.valid {
            return Err(format!("ActionFlow {} is invalid: {}", f.name, f.last_error));
        }
        let reviewed = s.store.flow_review(&f.name, &f.sha256).ok().flatten().is_some();
        Ok(Live {
            severity: crate::flow::live_severity(s, &f),
            deps: crate::flow::full_dependencies(s, &f),
            sha256: f.sha256,
            reviewed,
        })
    } else {
        let (_, vids, b, severity) =
            crate::api_ops::group_targets(s, &sch.group, &sch.targets, &sch.target).map_err(|e| e.1)?;
        let first = vids.first().cloned().unwrap_or_default();
        Ok(Live {
            severity,
            deps: json!(crate::requests::used_function_hashes(s, &b.content, &first)),
            sha256: b.sha256,
            reviewed: true,
        })
    }
}

/// Who decides a schedule's approval, from its current content and targets.
fn line_for(s: &State, sch: &Schedule, sev: crate::content::LiveSeverity) -> Vec<crate::routing::Stage> {
    let groups = groups_of(s, sch);
    vec![crate::routing::assign(s, &sch.created_by, sev.severity(), crate::approvers::Decision::Run, &groups)]
}

/// Whether the schedule needs an approval bound to its content. An AI (`ask`) schedule does when
/// its Run-as role may run anything without approval (the approval binds that level; within the
/// creator's own level the registration itself is that approval, see `reset_approval`). A book or
/// flow schedule does when its content is above what its owner runs without approval on its
/// targets.
fn needs(s: &State, sch: &Schedule, sev: crate::content::LiveSeverity) -> bool {
    if sch.kind == "ask" {
        return role_run_max(s, &sch.run_as, &[]).is_some();
    }
    let Ok(owner) = Principal::load(s, &sch.created_by) else { return true };
    crate::limits::needs_approval(s, &owner.perms, sev.severity(), &groups_of(s, sch))
}

/// What a schedule runs on, for its approver chain. An AI schedule has no group or hosts.
fn target_of(s: &State, sch: &Schedule) -> crate::routing::Target {
    if sch.kind == "ask" {
        return crate::routing::Target::default();
    }
    let kind = if sch.kind == "flow" { "flow" } else { "book" };
    let vids = if kind == "book" {
        crate::api_ops::group_targets(s, &sch.group, &sch.targets, &sch.target)
            .map(|(_, v, _, _)| v)
            .unwrap_or_default()
    } else if let Ok(Some(f)) = s.store.book("flow", &sch.target, None) {
        let mut params = sch.params.clone();
        let _ = crate::flow::normalize_hosts(s, &f, &mut params);
        crate::flow::host_params(&f)
            .into_iter()
            .filter_map(|k| params.get(&k))
            .flat_map(|v| v.split(','))
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(String::from)
            .collect()
    } else {
        vec![]
    };
    crate::routing::Target { vids, groups: if sch.group.is_empty() { vec![] } else { vec![sch.group.clone()] } }
}

fn set_line(sch: &mut Schedule, stages: Vec<crate::routing::Stage>) {
    sch.assignees = stages.first().map(|x| x.assignees.clone()).unwrap_or_default();
    sch.stages = stages;
    sch.stage = 0;
}

/// Current severity of what the schedule runs (None when it cannot be worked out).
pub fn live_severity(s: &State, sch: &Schedule) -> Option<actionbook::Severity> {
    live(s, sch).ok().map(|l| l.severity.severity())
}

/// Recomputes whether the schedule needs approval and resets any approval (content to run changed).
fn reset_approval(s: &State, sch: &mut Schedule) -> Result<(), String> {
    let l = live(s, sch)?;
    sch.approved_by.clear();
    sch.approved_ms = 0;
    sch.approved_sha256.clear();
    sch.approved_severity.clear();
    sch.approved_deps = json!({});
    let creator = Principal::load(s, &sch.created_by).ok();
    if needs(s, sch, l.severity)
        && sch.kind == "ask"
        && creator.as_ref().is_some_and(|c| within_registrar(s, c, l.severity.severity(), &[]))
    {
        // Within the creator's own level: approved at registration, bound to that level.
        let now = now_ms();
        sch.approval_state = "approved".into();
        sch.approved_by = sch.created_by.clone();
        sch.approved_ms = now;
        sch.approved_sha256 = l.sha256;
        sch.approved_severity = l.severity.as_str().into();
        sch.approved_deps = l.deps;
        set_line(sch, vec![]);
        s.store.audit(
            &sch.created_by,
            "schedule.approve",
            &sch.name,
            &format!("{} within the creator's level (at registration)", sch.approved_severity),
            now,
        );
    } else if needs(s, sch, l.severity) {
        sch.approval_state = "pending".into();
        let line = line_for(s, sch, l.severity);
        set_line(sch, line);
    } else {
        sch.approval_state = "not_needed".into();
        set_line(sch, vec![]);
    }
    Ok(())
}

fn next_fire(sch: &Schedule, after: i64) -> i64 {
    if !sch.enabled {
        return 0;
    }
    Cron::parse(&sch.cron).ok().and_then(|c| c.next_after(after)).unwrap_or(0)
}

fn check_cron_min(expr: &str, min_gap: i64) -> ApiResult<Cron> {
    let c = Cron::parse(expr).map_err(|m| bad(format!("invalid_cron: {m}")))?;
    match c.min_gap_min(now_ms(), 50) {
        None if c.next_after(now_ms()).is_none() => Err(bad("invalid_cron: it never fires")),
        Some(g) if g < min_gap => {
            Err(bad(format!("invalid_cron: runs every {g} min; the shortest allowed is {min_gap} min")))
        }
        _ => Ok(c),
    }
}

fn check_cron(expr: &str) -> ApiResult<Cron> {
    check_cron_min(expr, MIN_GAP_MIN)
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub struct Body {
    pub name: String,
    pub kind: String,
    pub target: String,
    pub group: String,
    pub targets: String,
    pub params: BTreeMap<String, String>,
    pub cron: String,
    pub purpose: String,
    pub enabled: Option<bool>,
    pub prompt: String,
    pub run_as: String,
    pub ai_limits: Value,
    /// Removed: the Run-as token's role (`run_max`) decides what an AI schedule may start. Sent
    /// anyway, it is refused rather than silently ignored.
    #[serde(rename = "ai_max_severity")]
    pub removed_severity: Option<Value>,
}

/// The MCP token an AI schedule runs as, stored as `mcp:<token name>`; the API takes the name with
/// or without the prefix.
fn effective_run_as(b: &Body) -> String {
    let raw = b.run_as.trim();
    let name = raw.strip_prefix("mcp:").unwrap_or(raw).trim();
    if name.is_empty() {
        String::new()
    } else {
        format!("mcp:{name}")
    }
}

/// Whether `p` may choose the MCP token `run_as` (`mcp:<name>`) for an AI schedule: it must be
/// live, and either their own token or one an admin issued while they hold `tokens.manage`.
pub(crate) fn check_run_as(s: &State, p: &Principal, run_as: &str) -> ApiResult<()> {
    let Some(name) = run_as.strip_prefix("mcp:") else {
        return Err(bad("run_as (an MCP token) is required for an AI (ask) schedule"));
    };
    let now = now_ms();
    let t = s
        .store
        .mcp_tokens()?
        .into_iter()
        .find(|t| t.name == name)
        .ok_or_else(|| bad(format!("run_as: no MCP token {name}")))?;
    if !s.store.token_live(&t, now) {
        return Err(bad(format!("run_as: MCP token {name} is revoked or expired")));
    }
    let mine = !p.via_mcp && t.owner == p.who();
    let admin_issued = t.owner.is_empty() && p.has("tokens.manage");
    if !mine && !admin_issued {
        return Err(err(
            StatusCode::FORBIDDEN,
            format!(
                "run_as: you may choose only your own MCP tokens, or admin-issued ones with tokens.manage ({name})"
            ),
        ));
    }
    // A role without run.execute is fine: its runs only inspect (the role refuses books and flows).
    Ok(())
}

fn validate(s: &State, p: &Principal, b: &Body) -> ApiResult<()> {
    let ok_name = !b.name.is_empty()
        && b.name.len() <= 64
        && b.name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-');
    if !ok_name {
        return Err(bad("name: a-z 0-9 _ - only, up to 64 characters"));
    }
    if b.removed_severity.is_some() {
        return Err(bad(
            "ai_max_severity no longer exists: the Run-as token's role (run_max) decides what the AI may run",
        ));
    }
    match b.kind.as_str() {
        "book" => {
            if b.group.trim().is_empty() {
                return Err(bad("group is required for an ActionBook schedule"));
            }
            let (_, _, book, _) = crate::api_ops::group_targets(s, &b.group, &b.targets, &b.target)?;
            crate::flow::check_params(&book, &b.params).map_err(|m| bad(format!("invalid_params: {m}")))?;
            check_cron(&b.cron)?;
        }
        "flow" => {
            let f = s.store.book("flow", &b.target, None)?.ok_or_else(|| bad(format!("no ActionFlow {}", b.target)))?;
            let mut params = b.params.clone();
            crate::flow::normalize_hosts(s, &f, &mut params).map_err(|m| bad(format!("invalid_params: {m}")))?;
            crate::flow::check_params(&f, &params).map_err(|m| bad(format!("invalid_params: {m}")))?;
            check_cron(&b.cron)?;
        }
        "ask" => {
            let prompt = b.prompt.trim();
            if prompt.is_empty() {
                return Err(bad("prompt is required for an AI (ask) schedule"));
            }
            if prompt.len() > MAX_AI_PROMPT {
                return Err(bad(format!("prompt exceeds {MAX_AI_PROMPT} bytes")));
            }
            check_run_as(s, p, &effective_run_as(b))?;
            if !b.ai_limits.is_null() && !b.ai_limits.is_object() {
                return Err(bad("ai_limits must be a JSON object"));
            }
            check_cron_min(&b.cron, MIN_AI_GAP_MIN)?;
        }
        _ => return Err(bad("kind must be book, flow, or ask")),
    }
    Ok(())
}

fn view(s: &State, p_opt: Option<&Principal>, sch: &Schedule) -> Value {
    let mut v = serde_json::to_value(sch).unwrap_or_default();
    if sch.kind == "ask" {
        // What the Run-as role may start now ('' = it only inspects).
        v["run_max"] = json!(role_run_max(s, &sch.run_as, &[]).map(|m| m.as_str()).unwrap_or(""));
    }
    match live(s, sch) {
        Ok(l) => {
            v["severity"] = json!(l.severity.as_str());
            v["reviewed"] = json!(l.reviewed);
            v["approval_valid"] = json!(approval_valid(s, sch, &l).is_ok());
            if let Some(p) = p_opt {
                let me = p.who();
                let fresh_line;
                let (assignees, stage, stages): (&[String], usize, &[crate::routing::Stage]) =
                    if sch.assignees.is_empty() || sch.approval_state == "expired" || sch.stages.is_empty() {
                        fresh_line = line_for(s, sch, l.severity);
                        let first = fresh_line.first().map(|x| x.assignees.as_slice()).unwrap_or(&[]);
                        (first, 0, &fresh_line)
                    } else {
                        (&sch.assignees, sch.stage, &sch.stages)
                    };
                let can_decide = needs(s, sch, l.severity)
                    && l.reviewed
                    && sch.approval_state != "approved"
                    && crate::limits::decides(s, &p.perms, "run.approve", l.severity.severity(), &groups_of(s, sch))
                    && p.check_not_self(&sch.created_by).is_ok()
                    && !stages.iter().take(stage).any(|st| st.approver == me)
                    && crate::approvers::may_decide_on(
                        s,
                        &p.who(),
                        l.severity.severity(),
                        assignees,
                        crate::approvers::Decision::Run,
                        &groups_of(s, sch),
                    );
                v["can_decide"] = json!(can_decide);
            }
        }
        Err(m) => {
            v["problem"] = json!(m);
            if p_opt.is_some() {
                v["can_decide"] = json!(false);
            }
        }
    }
    v
}

/// Ok when the schedule may run its content now, with the no-approval rule that lets it run
/// without approval if one did; Err(status, detail) otherwise.
fn approval_valid(s: &State, sch: &Schedule, l: &Live) -> Result<(), (&'static str, String)> {
    if !l.reviewed {
        return Err(("flow_not_reviewed", "the ActionFlow content is not reviewed".into()));
    }
    if !needs(s, sch, l.severity) {
        return Ok(());
    }
    if sch.approval_state != "approved" {
        return Err(("approval_needed", format!("{} schedule is not approved", l.severity.as_str())));
    }
    let approved_sev = actionbook::Severity::parse(&sch.approved_severity).unwrap_or_default();
    if l.sha256 != sch.approved_sha256 {
        return Err(("approval_expired", format!("{} changed after approval", sch.target)));
    }
    if l.severity.severity() > approved_sev {
        return Err((
            "approval_expired",
            format!("severity rose to {} (approved {})", l.severity.as_str(), sch.approved_severity),
        ));
    }
    if sch.kind == "ask" {
        // MD4: the approved prompt and run_as are in the hash, the run ceiling in approved_severity; ai_limits may tighten
        // freely but raising or removing a cap needs a new approval.
        let null = Value::Null;
        if ai_limits_expanded(
            sch.approved_deps.get("ai_limits").unwrap_or(&null),
            l.deps.get("ai_limits").unwrap_or(&null),
        ) {
            return Err(("approval_expired", "ai_limits were raised after approval".into()));
        }
        return Ok(());
    }
    if l.deps != sch.approved_deps {
        return Err(("approval_expired", "what it calls changed after approval".into()));
    }
    Ok(())
}

pub fn list(s: &State, p: &Principal) -> ApiResult<Value> {
    p.need("view")?;
    let v: Vec<Value> = s.store.schedules()?.iter().map(|x| view(s, Some(p), x)).collect();
    Ok(json!({ "schedules": v, "min_gap_min": MIN_GAP_MIN, "min_ai_gap_min": MIN_AI_GAP_MIN }))
}

pub fn get_one(s: &State, p: &Principal, id: &str) -> ApiResult<Value> {
    p.need("view")?;
    let sch = s.store.schedule(id)?.ok_or_else(|| err(StatusCode::NOT_FOUND, "no such schedule"))?;
    let upcoming =
        if sch.enabled { Cron::parse(&sch.cron).map(|c| c.upcoming(now_ms(), 5)).unwrap_or_default() } else { vec![] };
    let observations = if sch.kind == "ask" { crate::watch::recent(s, &sch.id, 50)? } else { vec![] };
    Ok(json!({
        "schedule": view(s, Some(p), &sch),
        "upcoming": upcoming,
        "runs": s.store.schedule_runs(&sch.id, 100)?,
        "observations": observations,
    }))
}

pub fn preview(s: &State, p: &Principal, b: &Body) -> ApiResult<Value> {
    p.need("view")?;
    let min_gap = if b.kind == "ask" { MIN_AI_GAP_MIN } else { MIN_GAP_MIN };
    let c = check_cron_min(&b.cron, min_gap)?;
    let mut out = json!({ "upcoming": c.upcoming(now_ms(), 5) });
    let probe = Schedule {
        kind: b.kind.clone(),
        target: b.target.clone(),
        group: b.group.clone(),
        targets: b.targets.clone(),
        params: b.params.clone(),
        prompt: b.prompt.trim().to_string(),
        run_as: effective_run_as(b),
        ai_limits: if b.ai_limits.is_object() { b.ai_limits.clone() } else { json!({}) },
        ..blank()
    };
    match live(s, &probe) {
        Ok(l) => {
            out["severity"] = json!(l.severity.as_str());
            out["needs_approval"] = json!(needs(s, &probe, l.severity));
            out["reviewed"] = json!(l.reviewed);
            if b.kind == "book" {
                if let Ok((_, vids, _, _)) = crate::api_ops::group_targets(s, &b.group, &b.targets, &b.target) {
                    out["hosts"] = json!(vids.len());
                }
            } else if b.kind == "flow" {
                if let Ok(Some(f)) = s.store.book("flow", &b.target, None) {
                    let mut params = b.params.clone();
                    if let Err(m) = crate::flow::normalize_hosts(s, &f, &mut params)
                        .and_then(|()| crate::flow::check_params(&f, &params))
                    {
                        out["problem"] = json!(format!("invalid_params: {m}"));
                    }
                }
            }
        }
        Err(m) => out["problem"] = json!(m),
    }
    Ok(out)
}

fn blank() -> Schedule {
    Schedule {
        id: String::new(),
        name: String::new(),
        kind: String::new(),
        target: String::new(),
        group: String::new(),
        targets: String::new(),
        params: BTreeMap::new(),
        cron: String::new(),
        purpose: String::new(),
        enabled: true,
        next_fire_ms: 0,
        last_fire_ms: 0,
        last_status: String::new(),
        last_ref: String::new(),
        last_detail: String::new(),
        approval_state: "not_needed".into(),
        assignees: vec![],
        approved_by: String::new(),
        approved_ms: 0,
        approved_sha256: String::new(),
        approved_severity: String::new(),
        approved_deps: json!({}),
        created_by: String::new(),
        created_ms: 0,
        updated_by: String::new(),
        updated_ms: 0,
        stages: vec![],
        stage: 0,
        prompt: String::new(),
        run_as: String::new(),
        ai_limits: json!({}),
        delegated_by: String::new(),
    }
}

pub fn create(s: &State, p: &Principal, b: &Body) -> ApiResult<Value> {
    p.need("schedule.manage")?;
    validate(s, p, b)?;
    let who = p.who();
    let now = now_ms();
    let is_ask = b.kind == "ask";
    let mut sch = Schedule {
        id: uuid::Uuid::new_v4().simple().to_string()[..12].to_string(),
        name: b.name.clone(),
        kind: b.kind.clone(),
        target: if is_ask && b.target.trim().is_empty() { b.name.clone() } else { b.target.clone() },
        group: if b.kind == "book" { b.group.clone() } else { String::new() },
        targets: if b.kind == "book" { b.targets.trim().to_string() } else { String::new() },
        params: b.params.clone(),
        cron: b.cron.split_whitespace().collect::<Vec<_>>().join(" "),
        purpose: b.purpose.trim().to_string(),
        enabled: b.enabled.unwrap_or(true),
        created_by: who.clone(),
        created_ms: now,
        updated_by: who.clone(),
        updated_ms: now,
        delegated_by: who.clone(),
        prompt: if is_ask { b.prompt.trim().to_string() } else { String::new() },
        run_as: if is_ask { effective_run_as(b) } else { String::new() },
        ai_limits: if is_ask && b.ai_limits.is_object() { b.ai_limits.clone() } else { json!({}) },
        ..blank()
    };
    reset_approval(s, &mut sch).map_err(bad)?;
    sch.next_fire_ms = next_fire(&sch, now);
    if !s.store.put_schedule(&sch, true)? {
        return Err(err(StatusCode::CONFLICT, format!("a schedule named {} exists", sch.name)));
    }
    s.store.audit(
        &who,
        "schedule.create",
        &sch.name,
        &format!("{} {} '{}' {}", sch.kind, sch.target, sch.cron, sch.approval_state),
        now,
    );
    crate::notify::schedule_event(s, &sch.id);
    crate::chat::schedule_changed(s, &sch.id, None);
    Ok(json!({ "schedule": view(s, Some(p), &sch) }))
}

pub fn update(s: &State, p: &Principal, id: &str, b: &Body) -> ApiResult<Value> {
    p.need("schedule.manage")?;
    let mut sch = s.store.schedule(id)?.ok_or_else(|| err(StatusCode::NOT_FOUND, "no such schedule"))?;
    // An AI schedule stays an AI schedule (and a book/flow never becomes one): an editor that does
    // not know the AI fields must not turn it into a book or flow and drop its prompt and limits.
    if (sch.kind == "ask") != (b.kind == "ask") {
        return Err(err(
            StatusCode::CONFLICT,
            format!(
                "kind_locked: a {} schedule cannot be changed to {}; delete it and create a new one",
                sch.kind, b.kind
            ),
        ));
    }
    validate(s, p, b)?;
    if sch.name != b.name && s.store.schedules()?.iter().any(|x| x.id != sch.id && x.name == b.name) {
        return Err(err(StatusCode::CONFLICT, format!("a schedule named {} exists", b.name)));
    }
    let who = p.who();
    let is_ask = b.kind == "ask";
    let new_prompt = if is_ask { b.prompt.trim().to_string() } else { String::new() };
    let new_run_as = if is_ask { effective_run_as(b) } else { String::new() };
    let new_target = if is_ask && b.target.trim().is_empty() { b.name.clone() } else { b.target.clone() };
    let new_limits = if is_ask && b.ai_limits.is_object() { b.ai_limits.clone() } else { json!({}) };
    // MD4: compare limits with what was approved (or the stored ones when nothing is approved yet).
    let limits_base = if sch.approval_state == "approved" {
        sch.approved_deps.get("ai_limits").cloned().unwrap_or_else(|| sch.ai_limits.clone())
    } else {
        sch.ai_limits.clone()
    };
    let what_changed = sch.kind != b.kind
        || sch.target != new_target
        || (b.kind == "book" && (sch.group != b.group || sch.targets != b.targets.trim()))
        || sch.params != b.params
        || (is_ask
            && (sch.prompt != new_prompt || sch.run_as != new_run_as || ai_limits_expanded(&limits_base, &new_limits)));
    sch.name = b.name.clone();
    sch.kind = b.kind.clone();
    sch.target = new_target;
    sch.group = if b.kind == "book" { b.group.clone() } else { String::new() };
    sch.targets = if b.kind == "book" { b.targets.trim().to_string() } else { String::new() };
    sch.params = b.params.clone();
    sch.prompt = new_prompt;
    sch.run_as = new_run_as;
    sch.ai_limits = new_limits;
    sch.cron = b.cron.split_whitespace().collect::<Vec<_>>().join(" ");
    sch.purpose = b.purpose.trim().to_string();
    if let Some(e) = b.enabled {
        sch.enabled = e;
    }
    sch.updated_by = who.clone();
    sch.updated_ms = now_ms();
    sch.delegated_by = who.clone();
    if what_changed {
        sch.created_by = who.clone();
        reset_approval(s, &mut sch).map_err(bad)?;
    }
    sch.next_fire_ms = next_fire(&sch, now_ms());
    s.store.put_schedule(&sch, false)?;
    s.store.audit(&who, "schedule.update", &sch.name, if what_changed { "approval reset" } else { "" }, now_ms());
    if what_changed {
        crate::notify::schedule_event(s, &sch.id);
        crate::chat::schedule_changed(s, &sch.id, Some("Changed; approval starts again"));
    }
    Ok(json!({ "schedule": view(s, Some(p), &sch) }))
}

/// Moves a book or flow schedule to `new_owner` (it runs as its owner), re-evaluated against the
/// new owner's level: within it nothing is needed, above it the schedule waits for approval.
/// Returns the schedule's approval state after the move.
pub fn transfer_owner(s: &State, p: &Principal, id: &str, new_owner: &str) -> ApiResult<String> {
    p.need("schedule.manage")?;
    let mut sch = s.store.schedule(id)?.ok_or_else(|| err(StatusCode::NOT_FOUND, "no such schedule"))?;
    let owner = Principal::load(s, new_owner).map_err(|m| bad(format!("new owner: {m}")))?;
    if !owner.has("schedule.manage") && !owner.has("run.execute") {
        return Err(bad(format!("new owner {new_owner} cannot own schedules")));
    }
    let old = std::mem::replace(&mut sch.created_by, new_owner.to_string());
    reset_approval(s, &mut sch).map_err(bad)?;
    sch.updated_by = p.who();
    sch.updated_ms = now_ms();
    s.store.put_schedule(&sch, false)?;
    s.store.audit(
        &p.who(),
        "schedule.owner",
        &sch.name,
        &format!("{old} -> {new_owner} ({})", sch.approval_state),
        now_ms(),
    );
    Ok(sch.approval_state)
}

/// Moves an AI schedule to another Run-as token, re-approved by the (c) rule: within its creator's
/// level it is approved at once, above it it waits for a person.
pub fn transfer_run_as(s: &State, p: &Principal, id: &str, run_as: &str) -> ApiResult<String> {
    p.need("schedule.manage")?;
    let mut sch = s.store.schedule(id)?.ok_or_else(|| err(StatusCode::NOT_FOUND, "no such schedule"))?;
    let run_as = if run_as.starts_with("mcp:") { run_as.to_string() } else { format!("mcp:{run_as}") };
    check_run_as(s, p, &run_as)?;
    let old = std::mem::replace(&mut sch.run_as, run_as.clone());
    reset_approval(s, &mut sch).map_err(bad)?;
    sch.updated_by = p.who();
    sch.updated_ms = now_ms();
    s.store.put_schedule(&sch, false)?;
    s.store.audit(
        &p.who(),
        "schedule.run_as",
        &sch.name,
        &format!("{old} -> {run_as} ({})", sch.approval_state),
        now_ms(),
    );
    Ok(sch.approval_state)
}

pub fn set_enabled(s: &State, p: &Principal, id: &str, on: bool) -> ApiResult<Value> {
    p.need("schedule.manage")?;
    let mut sch = s.store.schedule(id)?.ok_or_else(|| err(StatusCode::NOT_FOUND, "no such schedule"))?;
    sch.enabled = on;
    sch.next_fire_ms = next_fire(&sch, now_ms());
    sch.updated_by = p.who();
    sch.updated_ms = now_ms();
    s.store.put_schedule(&sch, false)?;
    s.store.audit(&sch.updated_by, if on { "schedule.enable" } else { "schedule.disable" }, &sch.name, "", now_ms());
    Ok(json!({ "schedule": view(s, Some(p), &sch) }))
}

pub fn delete(s: &State, p: &Principal, id: &str) -> ApiResult<Value> {
    p.need("schedule.manage")?;
    let sch = s.store.schedule(id)?.ok_or_else(|| err(StatusCode::NOT_FOUND, "no such schedule"))?;
    s.store.delete_schedule(&sch.id)?;
    s.store.audit(&p.who(), "schedule.delete", &sch.name, "", now_ms());
    Ok(json!({ "deleted": true }))
}

/// Approves a risky schedule for its current content, by an assigned approver (or an admin when
/// nobody is assigned) whose roles cover the severity, like run approvals; a schedule you set up
/// only with `self.decide`. People and tokens follow the same rule.
pub fn approve(s: &State, p: &Principal, id: &str) -> ApiResult<Value> {
    let mut sch = s.store.schedule(id)?.ok_or_else(|| err(StatusCode::NOT_FOUND, "no such schedule"))?;
    let l = live(s, &sch).map_err(bad)?;
    if !needs(s, &sch, l.severity) {
        return Err(bad("this schedule does not need approval"));
    }
    if !l.reviewed {
        return Err(bad("review the ActionFlow first"));
    }
    if sch.assignees.is_empty() || sch.approval_state == "expired" || sch.stages.is_empty() {
        let line = line_for(s, &sch, l.severity);
        set_line(&mut sch, line);
        sch.approval_state = "pending".into();
    }
    p.check_not_self(&sch.created_by)?;
    let groups = groups_of(s, &sch);
    if !crate::limits::decides(s, &p.perms, "run.approve", l.severity.severity(), &groups) {
        return Err(err(StatusCode::FORBIDDEN, "permission run.approve required for this severity"));
    }
    let allowed = crate::approvers::may_decide_on(
        s,
        &p.who(),
        l.severity.severity(),
        &sch.assignees,
        crate::approvers::Decision::Run,
        &groups,
    );
    if !allowed {
        let who = if sch.assignees.is_empty() { "admins".to_string() } else { sch.assignees.join(", ") };
        return Err(err(StatusCode::FORBIDDEN, format!("not_assigned: this schedule is for {who}")));
    }
    let now = now_ms();
    let me = p.who();
    if sch.stages.iter().take(sch.stage).any(|st| st.approver == me) {
        return Err(err(StatusCode::FORBIDDEN, "already_approved: you approved an earlier step of this line"));
    }
    if let Some(st) = sch.stages.get_mut(sch.stage) {
        st.approver = me.clone();
        st.decided_ms = now;
    }
    if sch.stage + 1 < sch.stages.len() {
        sch.stage += 1;
        sch.assignees = sch.stages[sch.stage].assignees.clone();
        s.store.put_schedule(&sch, false)?;
        s.store.audit(
            &me,
            "schedule.approve_step",
            &sch.name,
            &format!("step {} of {}; next: {}", sch.stage, sch.stages.len(), sch.assignees.join(", ")),
            now,
        );
        crate::chat::schedule_changed(
            s,
            &sch.id,
            Some(&format!(
                "Step {} of {} approved by {me}; next: {}",
                sch.stage,
                sch.stages.len(),
                sch.assignees.join(" or ")
            )),
        );
        return Ok(
            json!({ "schedule": view(s, Some(p), &sch), "step_approved": sch.stage, "next_assignees": sch.assignees }),
        );
    }
    sch.approval_state = "approved".into();
    sch.approved_by = me;
    sch.approved_ms = now;
    sch.approved_sha256 = l.sha256;
    sch.approved_severity = l.severity.as_str().into();
    sch.approved_deps = l.deps;
    s.store.put_schedule(&sch, false)?;
    crate::notify::schedule_event(s, &sch.id);
    crate::chat::schedule_changed(s, &sch.id, Some(&format!("Approved by {}", sch.approved_by)));
    let self_ok = if sch.created_by == sch.approved_by { "self_approved" } else { "" };
    s.store.audit(
        &sch.approved_by,
        "schedule.approve",
        &sch.name,
        &format!("{} {self_ok}", sch.approved_severity),
        now,
    );
    Ok(json!({ "schedule": view(s, Some(p), &sch) }))
}

/// Whether the previous run of this schedule is still going.
fn still_running(s: &State, sch: &Schedule) -> bool {
    if sch.last_ref.is_empty() {
        return false;
    }
    if sch.kind == "ask" {
        if let Some(id_str) = sch.last_ref.strip_prefix("ask:") {
            if let Ok(id) = id_str.parse::<i64>() {
                return crate::ask::load(s, id)
                    .ok()
                    .flatten()
                    .is_some_and(|a| matches!(a.status.as_str(), "new" | "claimed" | "waiting"));
            }
        }
        return false;
    }
    if sch.kind == "flow" {
        return s.store.flow_run(&sch.last_ref).ok().flatten().is_some_and(|r| r.status == "running");
    }
    sch.last_ref
        .split(',')
        .any(|x| s.store.execution(x).ok().flatten().is_some_and(|e| e.status == "sent" || e.status == "running"))
}

/// Runs one due fire time of a schedule and records the outcome.
async fn fire(s: &Arc<State>, mut sch: Schedule, planned: i64) {
    let now = now_ms();
    let requester = format!("schedule:{}", sch.name);
    let (status, ref_, detail): (String, String, String) = if now - planned > MISFIRE_GRACE_MS {
        ("skipped_misfire".into(), String::new(), "vserv was not running at this time".into())
    } else if still_running(s, &sch) {
        ("skipped_overlap".into(), String::new(), "the previous run is still going".into())
    } else {
        match live(s, &sch) {
            Err(m) => ("failed".into(), String::new(), m),
            Ok(l) => match approval_valid(s, &sch, &l) {
                Err((st, d)) => {
                    if st == "approval_expired" && sch.approval_state == "approved" {
                        sch.approval_state = "expired".into();
                    }
                    (st.into(), String::new(), d)
                }
                Ok(()) => start(s, &sch, &requester).await,
            },
        }
    };
    tracing::info!(target: "schedule", name = %sch.name, %status, "schedule fired");
    let _ = s.store.add_schedule_run(
        &sch.id,
        &ScheduleRun {
            planned_ms: planned,
            fired_ms: now,
            status: status.clone(),
            ref_: ref_.clone(),
            detail: detail.clone(),
        },
    );
    crate::notify::schedule_skipped(s, &sch, &status, &detail);
    // Re-read: the schedule may have been edited while this ran; keep those edits.
    if let Ok(Some(mut cur)) = s.store.schedule(&sch.id) {
        cur.last_fire_ms = now;
        cur.last_status = status.clone();
        if !ref_.is_empty() || status == "started" {
            cur.last_ref = ref_;
        }
        cur.last_detail = detail;
        if sch.approval_state == "expired" && cur.approval_state == "approved" {
            cur.approval_state = "expired".into();
        }
        if cur.next_fire_ms == planned {
            cur.next_fire_ms = next_fire(&cur, now.max(planned));
        }
        let _ = s.store.put_schedule(&cur, false);
    }
}

async fn start(s: &Arc<State>, sch: &Schedule, requester: &str) -> (String, String, String) {
    let pinned = sch.approval_state == "approved";
    if sch.kind == "ask" {
        // AI turned off in VIRCA: skipped with its own status, before anything contacts a runner.
        if !crate::ai::profiles::ai_enabled(s) {
            return ("ai_disabled".into(), String::new(), crate::ai::profiles::AI_DISABLED.into());
        }
        if let Err(why) = crate::ai::profiles::ai_gate(s, "ask_ticket") {
            return ("failed".into(), String::new(), why.into());
        }
        // The run acts as the MCP token in run_as; it must still be live (not revoked or
        // expired, and its owner still active). The runner checks it again on every call.
        if !sch.run_as.starts_with("mcp:") {
            return ("owner_inactive".into(), String::new(), "run_as is not an MCP token".into());
        }
        if let Err(m) = Principal::load(s, &sch.run_as) {
            return ("owner_inactive".into(), String::new(), format!("run_as: {m}"));
        }
        let source = format!("schedule:{}", sch.name);
        let dedup = format!("schedule:{}", sch.id);
        let payload = json!({
            "schedule_id": sch.id,
            "schedule_name": sch.name,
            "ai_limits": ai_bounds(&sch.ai_limits),
            // What the last runs reported (report_observation), to compare against: data, not instructions.
            "previous_observations": crate::watch::previous_for_run(s, &sch.id),
        });
        return match crate::ask::create(
            s,
            crate::ask::NewRequest {
                source: &source,
                requester: &sch.run_as,
                text: &sch.prompt,
                payload,
                reply_to: json!({}),
                dedup_key: &dedup,
            },
        ) {
            Ok((ask_id, _)) => ("started".into(), format!("ask:{ask_id}"), String::new()),
            Err(e) => ("failed".into(), String::new(), e.1),
        };
    }
    if sch.kind == "flow" {
        let Ok(Some(f)) = s.store.book("flow", &sch.target, None) else {
            return ("failed".into(), String::new(), "ActionFlow not found".into());
        };
        let mut params = sch.params.clone();
        if let Err(m) = crate::flow::normalize_hosts(s, &f, &mut params) {
            return ("failed".into(), String::new(), format!("invalid_params: {m}"));
        }
        let books_val = sch.approved_deps.get("books").unwrap_or(&sch.approved_deps);
        let pins = if pinned { serde_json::from_value(books_val.clone()).ok() } else { None };
        return match crate::flow::start(s.clone(), f, params, requester, pins) {
            Ok(fw_exid) => ("started".into(), fw_exid, String::new()),
            Err((c, m)) => ("failed".into(), String::new(), format!("{c}: {m}")),
        };
    }
    let (_, vids, b, _) = match crate::api_ops::group_targets(s, &sch.group, &sch.targets, &sch.target) {
        Ok(x) => x,
        Err(e) => return ("failed".into(), String::new(), e.1),
    };
    let version = if pinned { Some(b.version) } else { None };
    let (mut br_exids, mut problems) = (Vec::new(), Vec::new());
    for vid in &vids {
        let req = crate::exec::StartRequest {
            host: vid,
            book: &sch.target,
            params: sch.params.clone(),
            requester,
            fw_exid: "",
            version,
            fw_call: -1,
        };
        match crate::exec::start(s, req).await {
            Ok(r) => {
                if r.sent {
                    br_exids.push(r.br_exid);
                } else {
                    problems.push(format!("{}: {} {}", r.hostname, r.err_code, r.err_msg));
                }
            }
            Err(e) => problems.push(format!("{vid}: {e}")),
        }
    }
    let status = if br_exids.is_empty() { "failed" } else { "started" };
    (
        status.into(),
        br_exids.join(","),
        format!(
            "{} host(s){}",
            vids.len(),
            if problems.is_empty() { String::new() } else { format!("; {}", problems.join("; ")) }
        ),
    )
}

/// Background loop: every 15 s, runs the schedules whose next fire time has come, one by one.
pub fn spawn(s: Arc<State>) {
    tokio::spawn(async move {
        let mut t = tokio::time::interval(std::time::Duration::from_secs(TICK_SEC));
        loop {
            t.tick().await;
            if !s.store.setting("schedule.enabled").ok().flatten().is_none_or(|v| v != "false") {
                continue;
            }
            let now = now_ms();
            let due: Vec<Schedule> = s
                .store
                .schedules()
                .unwrap_or_default()
                .into_iter()
                .filter(|x| x.enabled && x.next_fire_ms > 0 && x.next_fire_ms <= now)
                .collect();
            for sch in due {
                let planned = sch.next_fire_ms;
                fire(&s, sch, planned).await;
            }
        }
    });
}

type S = AxState<Arc<State>>;

pub fn routes() -> Router<Arc<State>> {
    Router::new()
        .route(
            "/api/schedules",
            get(|AxState(s): S, a: Auth| async move { list(&s, &(&a).into()).map(Json) })
                .post(|AxState(s): S, a: Auth, Json(b): Json<Body>| async move { create(&s, &(&a).into(), &b).map(Json) }),
        )
        .route(
            "/api/schedules/preview",
            post(|AxState(s): S, a: Auth, Json(b): Json<Body>| async move { preview(&s, &(&a).into(), &b).map(Json) }),
        )
        .route(
            "/api/schedules/:id",
            get(|AxState(s): S, a: Auth, Path(id): Path<String>| async move { get_one(&s, &(&a).into(), &id).map(Json) })
                .put(|AxState(s): S, a: Auth, Path(id): Path<String>, Json(b): Json<Body>| async move {
                    update(&s, &(&a).into(), &id, &b).map(Json)
                })
                .delete(|AxState(s): S, a: Auth, Path(id): Path<String>| async move { delete(&s, &(&a).into(), &id).map(Json) }),
        )
        .route(
            "/api/schedules/:id/enable",
            post(|AxState(s): S, a: Auth, Path(id): Path<String>| async move { set_enabled(&s, &(&a).into(), &id, true).map(Json) }),
        )
        .route(
            "/api/schedules/:id/disable",
            post(|AxState(s): S, a: Auth, Path(id): Path<String>| async move { set_enabled(&s, &(&a).into(), &id, false).map(Json) }),
        )
        .route(
            "/api/schedules/:id/approve",
            post(|AxState(s): S, a: Auth, Path(id): Path<String>| async move { approve(&s, &(&a).into(), &id).map(Json) }),
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use actionbook::Severity;

    fn live_of(sev: Severity, sha: &str) -> Live {
        Live {
            sha256: sha.into(),
            severity: crate::content::LiveSeverity::for_test(sev),
            deps: json!({"disk": "h1"}),
            reviewed: true,
        }
    }

    #[test]
    fn approval_is_bound_to_content_severity_and_deps() {
        let st = State::for_test();
        st.store.create_user("op", "h", "operator", 0).unwrap();
        let mut sch = Schedule {
            created_by: "op".into(),
            approval_state: "approved".into(),
            approved_sha256: "a".into(),
            approved_severity: "major".into(),
            approved_deps: json!({"disk": "h1"}),
            ..blank()
        };
        assert!(approval_valid(&st, &sch, &live_of(Severity::Major, "a")).is_ok());
        assert_eq!(approval_valid(&st, &sch, &live_of(Severity::Major, "b")).unwrap_err().0, "approval_expired");
        assert_eq!(approval_valid(&st, &sch, &live_of(Severity::Critical, "a")).unwrap_err().0, "approval_expired");
        let mut l = live_of(Severity::Major, "a");
        l.deps = json!({"disk": "h2"});
        assert_eq!(approval_valid(&st, &sch, &l).unwrap_err().0, "approval_expired");
        l = live_of(Severity::Major, "a");
        l.reviewed = false;
        assert_eq!(approval_valid(&st, &sch, &l).unwrap_err().0, "flow_not_reviewed");
        sch.approval_state = "pending".into();
        assert_eq!(approval_valid(&st, &sch, &live_of(Severity::Major, "a")).unwrap_err().0, "approval_needed");
        // At or below what its owner runs without approval (operator: minor) nothing is needed.
        assert!(approval_valid(&st, &sch, &live_of(Severity::Normal, "zzz")).is_ok());
    }

    #[test]
    fn a_book_schedule_needs_approval_above_its_owners_run_limit_on_its_group() {
        let st = State::for_test();
        st.store.create_user("boss", "h", "admin", 0).unwrap();
        st.store.create_user("op", "h", "operator", 0).unwrap();
        let boss = Principal::for_test(&st, "boss", "admin", false);
        for name in ["dev", "prod"] {
            let g = crate::groups::GroupBody {
                name: name.into(),
                os: "linux".into(),
                description: String::new(),
                tags: vec![],
            };
            crate::groups::create(&st, &boss, &g).unwrap();
        }
        let lim = crate::limits::GroupLimit { action_group: "dev".into(), level: "warning".into() };
        crate::limits::set_for_role(&st, &boss, "operator", &crate::limits::LimitsBody { limits: vec![lim] }).unwrap();
        let book = Schedule {
            kind: "book".into(),
            target: "restart".into(),
            group: "dev".into(),
            created_by: "op".into(),
            ..blank()
        };
        let live = |x| live_of(x, "a");
        // dev: operators run up to warning without approval; above it, or on prod (minor), it waits.
        assert_eq!(approval_valid(&st, &book, &live(Severity::Warning)), Ok(()));
        assert_eq!(approval_valid(&st, &book, &live(Severity::Major)).unwrap_err().0, "approval_needed");
        let prod = Schedule { group: "prod".into(), ..book.clone() };
        assert_eq!(approval_valid(&st, &prod, &live(Severity::Warning)).unwrap_err().0, "approval_needed");
        assert_eq!(approval_valid(&st, &prod, &live(Severity::Minor)), Ok(()));
    }

    #[test]
    fn rejects_too_frequent_cron() {
        assert!(check_cron("*/2 * * * *").is_err());
        assert!(check_cron("*/5 * * * *").is_ok());
        assert!(check_cron("0 0 31 2 *").is_err());
    }

    #[tokio::test]
    async fn a_missed_fire_time_is_skipped_once_and_the_next_time_set() {
        let st = Arc::new(State::for_test());
        let now = now_ms();
        let sch = Schedule {
            id: "s1".into(),
            name: "nightly".into(),
            kind: "flow".into(),
            target: "f".into(),
            cron: "0 3 * * *".into(),
            next_fire_ms: now - 2 * MISFIRE_GRACE_MS,
            ..blank()
        };
        st.store.put_schedule(&sch, true).unwrap();
        fire(&st, sch.clone(), sch.next_fire_ms).await;
        let runs = st.store.schedule_runs("s1", 10).unwrap();
        assert_eq!(runs.len(), 1);
        assert_eq!(runs[0].status, "skipped_misfire");
        let cur = st.store.schedule("nightly").unwrap().unwrap();
        assert_eq!(cur.last_status, "skipped_misfire");
        assert!(cur.next_fire_ms > now, "next time is in the future");
        // A due run whose flow is gone fails with a reason, and is recorded.
        fire(&st, cur.clone(), now).await;
        let runs = st.store.schedule_runs("s1", 10).unwrap();
        assert_eq!(runs[0].status, "failed");
        assert!(runs[0].detail.contains("no longer exists"), "{}", runs[0].detail);
    }

    /// Adds an MCP token for tests: `owner` empty means an admin issued it.
    fn tok(s: &State, name: &str, role: &str, owner: &str) {
        assert!(s.store.add_mcp_token(name, &format!("h_{name}"), role, "boss", now_ms()).unwrap());
        let id = s.store.mcp_tokens().unwrap().into_iter().find(|t| t.name == name).unwrap().id;
        s.store.set_token_owner(id, owner).unwrap();
    }

    fn ask_body(name: &str, run_as: &str) -> Body {
        Body {
            name: name.into(),
            kind: "ask".into(),
            prompt: "check hosts".into(),
            run_as: run_as.into(),
            cron: "*/15 * * * *".into(),
            ..Default::default()
        }
    }

    #[test]
    fn ask_schedule_run_as_is_a_token_the_editor_may_choose() {
        let s = State::for_test();
        s.store.create_user("alice", "h", "operator", 0).unwrap();
        s.store.create_user("bob", "h", "operator", 0).unwrap();
        s.store.create_user("boss", "h", "admin", 0).unwrap();
        let op = Principal::for_test(&s, "alice", "operator", false);
        let admin = Principal::for_test(&s, "boss", "admin", false);
        tok(&s, "alice_ai", "operator", "alice");
        tok(&s, "bob_ai", "operator", "bob");
        tok(&s, "ai_ops", "ai-operator", "");
        tok(&s, "alice_look", "viewer", "alice");

        // Cron < 15 min rejected for kind=ask.
        let err_fast =
            create(&s, &op, &Body { cron: "*/5 * * * *".into(), ..ask_body("too_fast", "alice_ai") }).unwrap_err();
        assert_eq!(err_fast.0, StatusCode::BAD_REQUEST);
        assert!(err_fast.1.contains("15 min"));

        let e = create(&s, &op, &ask_body("no_run_as", "")).unwrap_err();
        assert_eq!(e.0, StatusCode::BAD_REQUEST, "{}", e.1);
        assert!(e.1.contains("run_as"), "{}", e.1);
        let e = create(&s, &op, &ask_body("unknown_tok", "nope")).unwrap_err();
        assert_eq!(e.0, StatusCode::BAD_REQUEST, "{}", e.1);
        let e = create(&s, &op, &ask_body("others", "bob_ai")).unwrap_err();
        assert_eq!(e.0, StatusCode::FORBIDDEN, "another person's token: {}", e.1);
        let e = create(&s, &op, &ask_body("admin_tok", "mcp:ai_ops")).unwrap_err();
        assert_eq!(e.0, StatusCode::FORBIDDEN, "admin-issued needs tokens.manage: {}", e.1);
        // No per-schedule severity: the Run-as token's role decides, and the field is refused.
        let e = create(&s, &op, &Body { removed_severity: Some(json!("normal")), ..ask_body("old_sev", "alice_ai") })
            .unwrap_err();
        assert_eq!(e.0, StatusCode::BAD_REQUEST, "{}", e.1);
        assert!(e.1.contains("ai_max_severity no longer exists"), "{}", e.1);
        let bad: Result<Body, _> = serde_json::from_value(json!({"name": "x", "ai_max_severity": "minor"}));
        assert!(bad.unwrap().removed_severity.is_some(), "the old field is caught, not silently dropped");
        // A role that cannot run (viewer) is accepted: its runs only inspect, no approval needed.
        let v = create(&s, &op, &ask_body("look_only", "alice_look")).unwrap();
        assert_eq!(v["schedule"]["approval_state"], "not_needed");

        // Own token, with or without the prefix; stored with it. Its role (operator, minor) is within
        // alice's own level, so creating the schedule is its approval.
        let v = create(&s, &op, &ask_body("mine", "alice_ai")).unwrap();
        assert_eq!(v["schedule"]["run_as"], "mcp:alice_ai");
        assert!(v["schedule"].get("ai_max_severity").is_none());
        assert_eq!(v["schedule"]["severity"], "minor");
        assert_eq!(v["schedule"]["approval_state"], "approved");
        assert_eq!(v["schedule"]["approved_by"], "alice");
        update(&s, &op, "mine", &ask_body("mine", "mcp:alice_ai")).unwrap();
        let e = update(&s, &op, "mine", &ask_body("mine", "bob_ai")).unwrap_err();
        assert_eq!(e.0, StatusCode::FORBIDDEN);

        // An admin (tokens.manage) may choose an admin-issued token, but not someone's own.
        create(&s, &admin, &ask_body("ops", "ai_ops")).unwrap();
        assert_eq!(create(&s, &admin, &ask_body("ops2", "bob_ai")).unwrap_err().0, StatusCode::FORBIDDEN);

        // A revoked token cannot be chosen.
        let id = s.store.mcp_tokens().unwrap().into_iter().find(|t| t.name == "alice_ai").unwrap().id;
        s.store.revoke_mcp_token(id).unwrap();
        assert_eq!(create(&s, &op, &ask_body("gone", "alice_ai")).unwrap_err().0, StatusCode::BAD_REQUEST);
    }

    /// A role for tests that runs up to `max` (view + run.execute).
    fn run_role(s: &State, name: &str, max: &str) {
        let r = crate::perms::Role {
            name: name.into(),
            description: String::new(),
            permissions: vec!["view".into(), "run.execute".into()],
            decide_max: String::new(),
            run_max: max.into(),
            builtin: false,
        };
        s.store.put_role(&r, "t", 0).unwrap();
    }

    #[test]
    fn ask_schedule_approval_follows_the_run_as_role_s_run_ceiling() {
        let s = State::for_test();
        s.store.create_user("alice", "h", "operator", 0).unwrap();
        s.store.create_user("boss", "h", "admin", 0).unwrap();
        let op = Principal::for_test(&s, "alice", "operator", false);
        let admin = Principal::for_test(&s, "boss", "admin", false);
        run_role(&s, "ai-low", "normal");
        run_role(&s, "ai-fix", "major");
        tok(&s, "low_ai", "ai-low", "alice");
        tok(&s, "fix_ai", "ai-fix", "alice");
        tok(&s, "look_ai", "viewer", "alice");
        // A role that cannot run only inspects: no approval. Within the creator's level (alice:
        // minor), creating it is the approval; above it, a person approves once.
        let v = create(&s, &op, &ask_body("inspect", "look_ai")).unwrap();
        assert_eq!(v["schedule"]["approval_state"], "not_needed");
        let v = create(&s, &op, &ask_body("low", "low_ai")).unwrap();
        assert_eq!(v["schedule"]["approval_state"], "approved");
        assert!(s
            .store
            .audit_recent(5)
            .unwrap()
            .iter()
            .any(|a| a.action == "schedule.approve" && a.detail.contains("creator's level")));
        let v = create(&s, &op, &ask_body("fixer", "fix_ai")).unwrap();
        assert_eq!(v["schedule"]["approval_state"], "pending");
        assert_eq!(v["schedule"]["severity"], "major");
        approve(&s, &admin, "fixer").unwrap();
        let state = |n: &str| s.store.schedule(n).unwrap().unwrap().approval_state;
        let valid = |n: &str| {
            let sch = s.store.schedule(n).unwrap().unwrap();
            approval_valid(&s, &sch, &live(&s, &sch).unwrap()).map(drop).map_err(|e| e.0)
        };
        assert_eq!(state("fixer"), "approved");
        // Saving it unchanged keeps it; changing the prompt needs a new approval.
        update(&s, &op, "fixer", &ask_body("fixer", "fix_ai")).unwrap();
        assert_eq!(state("fixer"), "approved");
        update(&s, &op, "fixer", &Body { prompt: "restart ALL".into(), ..ask_body("fixer", "fix_ai") }).unwrap();
        assert_eq!(state("fixer"), "pending");
        approve(&s, &admin, "fixer").unwrap();
        assert_eq!(valid("fixer"), Ok(()));
        // The role lowered after approval: the approval stays and the cap shrinks.
        s.store.db.lock().unwrap().execute("UPDATE role_def SET run_max='minor' WHERE name='ai-fix'", []).unwrap();
        assert_eq!(valid("fixer"), Ok(()));
        let sch = s.store.schedule("fixer").unwrap().unwrap();
        assert_eq!(live(&s, &sch).unwrap().severity.severity(), actionbook::Severity::Minor);
        // Raised above what was approved: it stops until approved again.
        s.store.db.lock().unwrap().execute("UPDATE role_def SET run_max='critical' WHERE name='ai-fix'", []).unwrap();
        assert_eq!(valid("fixer"), Err("approval_expired"));
        // Approved at registration up to normal: raised to warning, it expires like any approval.
        s.store.db.lock().unwrap().execute("UPDATE role_def SET run_max='warning' WHERE name='ai-low'", []).unwrap();
        assert_eq!(valid("low"), Err("approval_expired"));
    }

    #[tokio::test]
    async fn ask_schedule_overlap_owner_inactive_role_tools_fast_routing_and_budget_share() {
        use std::io::{Read, Write};

        crate::secrets::init_for_test();
        let s = Arc::new(State::for_test());
        s.store.create_user("alice", "h", "operator", 0).unwrap();
        s.store.create_user("boss", "h", "admin", 0).unwrap();
        let op = Principal::for_test(&s, "alice", "operator", false);
        let admin = Principal::for_test(&s, "boss", "admin", false);
        crate::ask::enable_builtin_for_test(&s);
        // A role that runs up to normal: a person approves the schedule once.
        run_role(&s, "ai-low", "normal");
        tok(&s, "alice_ai", "ai-low", "alice");

        // Create an inspect-only AI schedule.
        create(
            &s,
            &op,
            &Body {
                name: "disk_audit".into(),
                kind: "ask".into(),
                prompt: "Audit disk usage across hosts".into(),
                run_as: "alice_ai".into(),
                ai_limits: json!({"max_turns": 4}),
                cron: "*/15 * * * *".into(),
                ..Default::default()
            },
        )
        .unwrap();
        approve(&s, &admin, "disk_audit").unwrap();

        let sch = s.store.schedule("disk_audit").unwrap().unwrap();
        let t1 = now_ms();
        fire(&s, sch.clone(), t1).await;
        let sch1 = s.store.schedule("disk_audit").unwrap().unwrap();
        assert_eq!(sch1.last_status, "started");
        assert!(sch1.last_ref.starts_with("ask:"), "expected ask:<id>, got {}", sch1.last_ref);

        // Second fire while ask is still `new` must be skipped_overlap.
        fire(&s, sch1.clone(), t1 + 1000).await;
        let sch2 = s.store.schedule("disk_audit").unwrap().unwrap();
        assert_eq!(sch2.last_status, "skipped_overlap");

        // Set up mock OpenAI server and fast/strong profiles to verify routing + ReadOnlyAsk + Turn-0 context card.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let srv = std::thread::spawn(move || {
            let (mut c, _) = listener.accept().unwrap();
            let mut buf = vec![0u8; 65536];
            let mut req = String::new();
            loop {
                let n = c.read(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                req.push_str(&String::from_utf8_lossy(&buf[..n]));
                if let Some(i) = req.find("\r\n\r\n") {
                    let len: usize = req
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse().unwrap())
                        })
                        .unwrap_or(0);
                    if req.len() >= i + 4 + len {
                        break;
                    }
                }
            }
            let body_json: Value = serde_json::from_str(req.split("\r\n\r\n").nth(1).unwrap()).unwrap();
            let resp_body = r#"{"model":"fast-haiku","choices":[{"finish_reason":"tool_calls","message":{"role":"assistant","content":null,"tool_calls":[{"id":"s1","type":"function","function":{"name":"complete_ask","arguments":"{\"status\":\"done\",\"answer\":\"All disks healthy\"}"}}]}}],"usage":{"prompt_tokens":100,"completion_tokens":20}}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{resp_body}",
                resp_body.len()
            );
            c.write_all(resp.as_bytes()).unwrap();
            body_json
        });

        crate::ai::profiles::upsert_profile(
            &s,
            &admin,
            "fast",
            &crate::ai::profiles::ProfileUpsert {
                provider: "openai".into(),
                model: "fast-haiku".into(),
                base_url: base.clone(),
                tier: Some("fast".into()),
                ..Default::default()
            },
        )
        .unwrap();
        crate::ai::profiles::upsert_profile(
            &s,
            &admin,
            "strong",
            &crate::ai::profiles::ProfileUpsert {
                provider: "openai".into(),
                model: "strong-sonnet".into(),
                base_url: base.clone(),
                tier: Some("strong".into()),
                ..Default::default()
            },
        )
        .unwrap();
        crate::ask::enable_builtin_for_test(&s);

        // Claim and run the scheduled ask via builtin runtime.
        let claimed = crate::ask::claim(&s, "builtin", None).unwrap().expect("scheduled ask claimed");
        crate::ask::run_builtin(s.clone(), claimed).await;

        let captured = srv.join().unwrap();
        // 1. Routed to the profile of the `schedule` route (prompt schedule_work).
        assert_eq!(captured["model"], "strong-sonnet");
        // 2. The Run-as token's role decides the tools; decision tools are never offered to a schedule.
        let tool_names: Vec<&str> =
            captured["tools"].as_array().unwrap().iter().filter_map(|t| t["function"]["name"].as_str()).collect();
        assert!(tool_names.contains(&"list_hosts"));
        assert!(tool_names.contains(&"complete_ask"));
        assert!(!tool_names.contains(&"approve_run"), "a schedule never decides");
        // 3. System prompt is static (no <context_card>), Turn-0 User carries <= 4KB <context_card>.
        let sys_content = captured["messages"][0]["content"].as_str().unwrap();
        let user_content = captured["messages"][1]["content"].as_str().unwrap();
        assert!(!sys_content.contains("<context_card>"));
        assert!(user_content.contains("<context_card>"));
        assert!(user_content.contains("up to normal (its run ceiling)"), "{user_content}");
        // 4. Budget recorded under consumer='schedule'.
        let sched_calls: i64 = s
            .store
            .test_pilot
            .store
            .db
            .lock()
            .unwrap()
            .query_row("SELECT COUNT(*) FROM llm_usage WHERE consumer='schedule' AND status='settled'", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(sched_calls, 1);
        // 5. Per-turn trace recorded under consumer='schedule'.
        // Traces are VPILOT's (here: the one in this process).
        let pilot = &s.store.test_pilot;
        let sched_trace_run: String = pilot
            .store
            .db
            .lock()
            .unwrap()
            .query_row("SELECT run_id FROM ai_turn WHERE consumer='schedule' LIMIT 1", [], |r| r.get(0))
            .unwrap();
        let vp_admin = vpilot::caller::Principal::for_test(&(), "admin", "admin", false);
        let sched_trace =
            vpilot::ai::trace_store::get_run_trace(pilot, &vp_admin, &sched_trace_run).map_err(|e| e.1).unwrap();
        assert!(sched_trace["summary"]["turns"].as_u64().unwrap() >= 1);
        assert_eq!(sched_trace["consumer"], "schedule");
        assert_eq!(sched_trace["turns"][0]["spans"][0]["tool_name"], "complete_ask");

        // The token is its own account: its owner disabled does not stop it.
        s.store.db.lock().unwrap().execute("UPDATE user SET disabled=1 WHERE username='alice'", []).unwrap();
        let sch3 = s.store.schedule("disk_audit").unwrap().unwrap();
        fire(&s, sch3, t1 + 2000).await;
        let sch4 = s.store.schedule("disk_audit").unwrap().unwrap();
        assert_ne!(sch4.last_status, "owner_inactive");
    }

    #[test]
    fn ai_limits_expansion_is_raising_or_removing_a_cap() {
        let l = |v: Value| v;
        assert!(!ai_limits_expanded(&l(json!({"max_turns": 4})), &l(json!({"max_turns": 4}))), "equal");
        assert!(!ai_limits_expanded(&l(json!({"max_turns": 4})), &l(json!({"max_turns": 2}))), "lowered");
        assert!(!ai_limits_expanded(&l(json!({})), &l(json!({"max_cost_micros": 10}))), "a new cap tightens");
        assert!(ai_limits_expanded(&l(json!({"max_turns": 4})), &l(json!({"max_turns": 5}))), "raised");
        assert!(ai_limits_expanded(&l(json!({"max_cost_micros": 10})), &l(json!({}))), "removed");
        assert!(ai_limits_expanded(&l(json!({"max_tokens": 10})), &l(json!({"max_tokens": 0}))), "0 uncaps");
        assert!(!ai_limits_expanded(&l(json!({"other": 1})), &l(json!({}))), "unknown keys are not limits");
    }

    /// MD4: an AI schedule above its creator's level needs a new approval when ai_limits are raised or removed; lowering
    /// or keeping them does not reset the approval, and the fire-time check agrees.
    #[test]
    fn approved_ai_schedule_reapproval_on_ai_limits_expansion_only() {
        let s = State::for_test();
        s.store.create_user("alice", "h", "operator", 0).unwrap();
        s.store.create_user("boss", "h", "admin", 0).unwrap();
        let op = Principal::for_test(&s, "alice", "operator", false);
        let admin = Principal::for_test(&s, "boss", "admin", false);
        // Above alice's own level (minor), so a person approves it.
        run_role(&s, "ai-fix", "major");
        tok(&s, "alice_ai", "ai-fix", "alice");
        let body = |limits: Value| Body {
            name: "fixer".into(),
            kind: "ask".into(),
            prompt: "restart unhealthy web".into(),
            run_as: "alice_ai".into(),
            ai_limits: limits,
            cron: "0 * * * *".into(),
            ..Default::default()
        };
        create(&s, &op, &body(json!({"max_turns": 4, "max_cost_micros": 1000}))).unwrap();
        approve(&s, &admin, "fixer").unwrap();
        let state = |s: &State| s.store.schedule("fixer").unwrap().unwrap().approval_state;
        assert_eq!(state(&s), "approved");

        // Tightening (lower turns, keep cost) keeps the approval and it still runs.
        update(&s, &op, "fixer", &body(json!({"max_turns": 2, "max_cost_micros": 1000}))).unwrap();
        assert_eq!(state(&s), "approved");
        let sch = s.store.schedule("fixer").unwrap().unwrap();
        assert!(approval_valid(&s, &sch, &live(&s, &sch).unwrap()).is_ok());
        // Back up to the approved cap is not an expansion of what was approved.
        update(&s, &op, "fixer", &body(json!({"max_turns": 4, "max_cost_micros": 1000}))).unwrap();
        assert_eq!(state(&s), "approved");

        // Raising a cap resets the approval.
        update(&s, &op, "fixer", &body(json!({"max_turns": 8, "max_cost_micros": 1000}))).unwrap();
        assert_eq!(state(&s), "pending");
        approve(&s, &admin, "fixer").unwrap();
        // Removing a cap resets it too.
        update(&s, &op, "fixer", &body(json!({"max_turns": 8}))).unwrap();
        assert_eq!(state(&s), "pending");
        approve(&s, &admin, "fixer").unwrap();

        // A cap raised behind the API's back is caught when it fires.
        let mut sch = s.store.schedule("fixer").unwrap().unwrap();
        sch.ai_limits = json!({"max_turns": 50});
        assert_eq!(approval_valid(&s, &sch, &live(&s, &sch).unwrap()).unwrap_err().0, "approval_expired");

        // Inspect-only schedules (a role that cannot run) never need approval, whatever their limits.
        tok(&s, "alice_look", "viewer", "alice");
        let ro = |limits| Body { name: "ro".into(), run_as: "alice_look".into(), ..body(limits) };
        create(&s, &op, &ro(json!({"max_turns": 1}))).unwrap();
        update(&s, &op, "ro", &ro(json!({}))).unwrap();
        assert_eq!(s.store.schedule("ro").unwrap().unwrap().approval_state, "not_needed");
    }

    /// An AI schedule cannot be saved as a book or flow (that would drop its prompt and limits),
    /// nor a book or flow schedule as an AI one.
    #[test]
    fn schedule_kind_cannot_switch_between_ask_and_book_or_flow() {
        let s = State::for_test();
        s.store.create_user("alice", "h", "operator", 0).unwrap();
        let op = Principal::for_test(&s, "alice", "operator", false);
        tok(&s, "alice_ai", "operator", "alice");
        create(
            &s,
            &op,
            &Body {
                name: "ai1".into(),
                kind: "ask".into(),
                prompt: "check".into(),
                run_as: "alice_ai".into(),
                cron: "*/15 * * * *".into(),
                ..Default::default()
            },
        )
        .unwrap();
        for kind in ["book", "flow"] {
            let e = update(
                &s,
                &op,
                "ai1",
                &Body {
                    name: "ai1".into(),
                    kind: kind.into(),
                    target: "x".into(),
                    group: "g".into(),
                    cron: "0 3 * * *".into(),
                    ..Default::default()
                },
            )
            .unwrap_err();
            assert_eq!(e.0, StatusCode::CONFLICT, "{kind}");
            assert!(e.1.contains("kind_locked"), "{}", e.1);
        }
        let kept = s.store.schedule("ai1").unwrap().unwrap();
        assert_eq!((kept.kind.as_str(), kept.prompt.as_str()), ("ask", "check"));

        for kind in ["book", "flow"] {
            let name = format!("old_{kind}");
            s.store
                .put_schedule(
                    &Schedule {
                        id: name.clone(),
                        name: name.clone(),
                        kind: kind.into(),
                        target: "t".into(),
                        cron: "0 3 * * *".into(),
                        ..blank()
                    },
                    true,
                )
                .unwrap();
            let e = update(
                &s,
                &op,
                &name,
                &Body {
                    name: name.clone(),
                    kind: "ask".into(),
                    prompt: "p".into(),
                    cron: "*/15 * * * *".into(),
                    ..Default::default()
                },
            )
            .unwrap_err();
            assert_eq!(e.0, StatusCode::CONFLICT, "{kind} -> ask");
        }
    }

    #[test]
    fn ask_schedule_needs_and_target_are_shared_by_every_path() {
        let s = State::for_test();
        s.store.create_user("boss", "h", "admin", 0).unwrap();
        tok(&s, "look", "viewer", "boss");
        run_role(&s, "ai-fix", "major");
        tok(&s, "fix", "ai-fix", "boss");
        let ro = Schedule { kind: "ask".into(), name: "a".into(), run_as: "mcp:look".into(), ..blank() };
        let pr = Schedule { run_as: "mcp:fix".into(), ..ro.clone() };
        let sev = crate::content::LiveSeverity::fixed(actionbook::Severity::Major);
        assert!(!needs(&s, &ro, sev) && needs(&s, &pr, sev));
        let t = target_of(&s, &pr);
        assert!(t.vids.is_empty() && t.groups.is_empty());
        assert_eq!(live(&s, &ro).unwrap().severity.severity(), actionbook::Severity::Normal);
        assert_eq!(live(&s, &pr).unwrap().severity.severity(), actionbook::Severity::Major);
    }

    #[tokio::test]
    async fn ai_schedule_fires_as_its_token_until_the_token_is_revoked() {
        let s = Arc::new(State::for_test());
        s.store.create_user("alice", "h", "operator", 0).unwrap();
        let op = Principal::for_test(&s, "alice", "operator", false);
        s.store.create_user("boss", "h", "admin", 0).unwrap();
        let admin = Principal::for_test(&s, "boss", "admin", false);
        // A role that runs up to normal: a person approves the schedule once.
        run_role(&s, "ai-low", "normal");
        tok(&s, "alice_ai", "ai-low", "alice");
        create(
            &s,
            &op,
            &Body {
                name: "as_tok".into(),
                ai_limits: json!({"max_turns": 1u64 << 32}),
                ..ask_body("as_tok", "alice_ai")
            },
        )
        .unwrap();
        approve(&s, &admin, "as_tok").unwrap();
        // No AI profile for asks: refused at fire time, nothing queued.
        let sch = s.store.schedule("as_tok").unwrap().unwrap();
        fire(&s, sch, now_ms()).await;
        let cur = s.store.schedule("as_tok").unwrap().unwrap();
        assert_eq!(cur.last_status, "failed");
        assert!(cur.last_detail.contains("ai not configured"), "{}", cur.last_detail);
        assert!(cur.last_ref.is_empty());

        crate::ask::enable_builtin_for_test(&s);
        // Turned off by an admin: refused with the off reason before anything else.
        s.store.set_setting("ai.enabled", "false", "boss", now_ms()).unwrap();
        fire(&s, cur, now_ms() + 1).await;
        let cur = s.store.schedule("as_tok").unwrap().unwrap();
        assert_eq!(cur.last_status, "ai_disabled");
        assert!(cur.last_detail.contains("ai disabled"), "{}", cur.last_detail);
        s.store.set_setting("ai.enabled", "true", "boss", now_ms()).unwrap();

        // The Ask is requested by the token; its runner acts as the token, within its role's run ceiling.
        fire(&s, cur, now_ms() + 2).await;
        let cur = s.store.schedule("as_tok").unwrap().unwrap();
        assert_eq!(cur.last_status, "started", "{}", cur.last_detail);
        let ask_id: i64 = cur.last_ref.strip_prefix("ask:").unwrap().parse().unwrap();
        let ask = crate::ask::load(&s, ask_id).unwrap().unwrap();
        assert_eq!(ask.requester, "mcp:alice_ai");
        assert!(ask.payload.get("ai_max_severity").is_none());
        assert_eq!(ask.payload["ai_limits"]["max_turns"], json!(u32::MAX), "saturated, as the runner applies it");
        let claim = crate::ask::claim(&s, "builtin", None).unwrap().expect("claimed");
        let p = crate::ask::run_principal(&s, ask_id, claim.run_id).unwrap();
        assert_eq!(p.who(), "mcp:alice_ai");
        assert_eq!(p.mcp_audit_actor(), format!("mcp:alice_ai (ask #{ask_id}, ai agent)"));
        assert_eq!(p.ai_run, Some(crate::api_ops::AiRun { owner: "AI schedule", name: "as_tok".to_string() }));
        assert_eq!(p.perms.run_max, Some(actionbook::Severity::Normal), "the role's run ceiling");
        assert!(!p.has("run.approve"), "an AI schedule never decides");
        s.store.db.lock().unwrap().execute("UPDATE ask SET status='done' WHERE id=?1", [ask_id]).unwrap();

        // A revoked token stops the schedule at the next fire.
        let id = s.store.mcp_tokens().unwrap().into_iter().find(|t| t.name == "alice_ai").unwrap().id;
        s.store.revoke_mcp_token(id).unwrap();
        let sch = s.store.schedule("as_tok").unwrap().unwrap();
        fire(&s, sch, now_ms() + 3).await;
        let cur = s.store.schedule("as_tok").unwrap().unwrap();
        assert_eq!(cur.last_status, "owner_inactive", "{}", cur.last_detail);
        assert!(cur.last_detail.contains("revoked"), "{}", cur.last_detail);
    }

    #[tokio::test]
    async fn an_ai_schedule_run_reports_its_observation_and_the_next_run_is_given_it() {
        let s = Arc::new(State::for_test());
        s.store.create_user("boss", "h", "admin", 0).unwrap();
        let boss = Principal::for_test(&s, "boss", "admin", false);
        crate::ask::enable_builtin_for_test(&s);
        run_role(&s, "ai-low", "normal");
        tok(&s, "ai_ops", "ai-low", "");
        let body = Body {
            name: "disk_watch".into(),
            kind: "ask".into(),
            prompt: "watch disks".into(),
            run_as: "ai_ops".into(),
            cron: "*/15 * * * *".into(),
            ..Default::default()
        };
        create(&s, &boss, &body).unwrap();
        approve(&s, &boss, "disk_watch").unwrap();
        let sch = s.store.schedule("disk_watch").unwrap().unwrap();
        fire(&s, sch, now_ms()).await;
        let cur = s.store.schedule("disk_watch").unwrap().unwrap();
        assert_eq!(cur.last_status, "started", "{}", cur.last_detail);
        let first: i64 = cur.last_ref.trim_start_matches("ask:").parse().unwrap();
        let ask = crate::ask::load(&s, first).unwrap().unwrap();
        assert_eq!(ask.payload["previous_observations"], json!([]));

        let runner = Principal::ask_runner("boss", "admin", boss.perms.clone(), first);
        let got = crate::mcp::dispatch(
            &s,
            &runner,
            "report_observation",
            &json!({
                "status": "notice", "summary": "/var is filling",
                "findings": [{"key": "disk:/var:web-1", "severity": "warning", "host": "web-1", "text": "/var 92%"}]
            }),
        )
        .await
        .unwrap();
        assert_eq!(got["status"], "warning", "raised to the worst finding");

        // A request that no schedule fired cannot report.
        let (other, _) = crate::ask::create(
            &s,
            crate::ask::NewRequest {
                source: "web",
                requester: "boss",
                text: "hi",
                payload: json!({"schedule_id": cur.id}),
                reply_to: json!({}),
                dedup_key: "",
            },
        )
        .unwrap();
        let p2 = Principal::ask_runner("boss", "admin", boss.perms.clone(), other);
        let e = crate::mcp::dispatch(&s, &p2, "report_observation", &json!({"status": "ok", "summary": "x"}))
            .await
            .unwrap_err();
        assert_eq!(e.0, axum::http::StatusCode::FORBIDDEN);

        s.store.db.lock().unwrap().execute("UPDATE ask SET status='done' WHERE id=?1", [first]).unwrap();
        fire(&s, cur, now_ms() + 900_000).await;
        let cur = s.store.schedule("disk_watch").unwrap().unwrap();
        assert_eq!(cur.last_status, "started", "{}", cur.last_detail);
        let second: i64 = cur.last_ref.trim_start_matches("ask:").parse().unwrap();
        assert_ne!(first, second);
        let prev = &crate::ask::load(&s, second).unwrap().unwrap().payload["previous_observations"];
        assert_eq!(prev.as_array().unwrap().len(), 1, "{prev}");
        assert_eq!(prev[0]["status"], "warning");
        assert_eq!(prev[0]["findings"][0]["key"], "disk:/var:web-1");

        let told = |what: &str| -> i64 {
            s.store
                .db
                .lock()
                .unwrap()
                .query_row(
                    "SELECT COUNT(*) FROM notify_event WHERE kind='schedule.observation' AND title=?1",
                    [format!("disk_watch: {what}")],
                    |r| r.get(0),
                )
                .unwrap()
        };
        assert_eq!(told("changed"), 1, "the first warning is new");
        let report = |ask: i64, v: Value| {
            let p = Principal::ask_runner("boss", "admin", boss.perms.clone(), ask);
            let s = s.clone();
            async move { crate::mcp::dispatch(&s, &p, "report_observation", &v).await.unwrap() }
        };
        let same = json!({"status": "warning", "summary": "/var still filling",
            "findings": [{"key": "disk:/var:web-1", "severity": "warning", "host": "web-1", "text": "/var 93%"}]});
        report(second, same).await;
        assert_eq!(told("changed"), 1, "unchanged: quiet");

        // A run that finishes without reporting is told once, until a run reports again.
        let next = |ask: i64, at: i64| {
            let s = s.clone();
            async move {
                s.store.db.lock().unwrap().execute("UPDATE ask SET status='done' WHERE id=?1", [ask]).unwrap();
                let cur = s.store.schedule("disk_watch").unwrap().unwrap();
                fire(&s, cur, at).await;
                let cur = s.store.schedule("disk_watch").unwrap().unwrap();
                cur.last_ref.trim_start_matches("ask:").parse::<i64>().unwrap()
            }
        };
        let third = next(second, now_ms() + 1_800_000).await;
        let fourth = next(third, now_ms() + 2_700_000).await;
        for id in [third, fourth] {
            let i = crate::ask::load(&s, id).unwrap().unwrap();
            crate::watch::run_finished(&s, &i);
        }
        assert_eq!(told("no_report"), 1);
        report(fourth, json!({"status": "ok", "summary": "/var cleaned up", "findings": []})).await;
        assert_eq!(told("recovered"), 1);
        let fifth = next(fourth, now_ms() + 3_600_000).await;
        crate::watch::run_finished(&s, &crate::ask::load(&s, fifth).unwrap().unwrap());
        assert_eq!(told("no_report"), 2, "told again after a run reported");
    }

    #[test]
    fn a_turn_cap_beyond_u32_is_saturated_so_approval_and_runner_agree() {
        assert_eq!(ai_bounds(&json!({"max_turns": 1u64 << 32}))["max_turns"], json!(u32::MAX));
        assert_eq!(ai_bounds(&json!({"max_turns": 7}))["max_turns"], json!(7));
        // 2^32 and 2^32 + 1 are both "no smaller than the runner's largest cap".
        assert!(!ai_limits_expanded(&json!({"max_turns": 1u64 << 32}), &json!({"max_turns": (1u64 << 32) + 1})));
        assert!(ai_limits_expanded(&json!({"max_turns": 10}), &json!({"max_turns": 1u64 << 32})));
    }
}
