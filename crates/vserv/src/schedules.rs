// SPDX-License-Identifier: AGPL-3.0-only

//! Scheduled runs: an ActionBook (on an action group, all or some hosts) or an ActionFlow repeated
//! on a cron expression in the server's local time.
//!
//! - Every schedule runs in the name of its Run as (a user or `mcp:<token>`). Nothing is approved:
//!   a run within the Run-as level for its targets starts, above it it is refused (`role_exceeded`).
//!   A Run as that no longer holds run.execute is refused the same way (`role_exceeded`), whatever
//!   its level; one that cannot act at all (disabled, revoked, expired, roles off) is `owner_inactive`.
//!   Saving a schedule above its Run-as level is refused; setting Run as needs a level that covers it.
//! - An ActionFlow must also be reviewed in its current content.
//! - A run that would overlap the previous run of the same schedule is skipped. Missed fire times
//!   (vserv was down) are not caught up: one `skipped_misfire` entry, then the next time.
//! - Runs are requested as `schedule:<name> as <run_as>` and show up in Runs like any other run.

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
  created_by        TEXT NOT NULL,              -- history only: who made it

  created_ms        INTEGER NOT NULL,
  updated_by        TEXT NOT NULL,
  updated_ms        INTEGER NOT NULL,
  prompt            TEXT NOT NULL DEFAULT '',
  run_as            TEXT NOT NULL DEFAULT '',  -- runs in the name of: a user or mcp:<token> (ask: a token)
  ai_limits         TEXT NOT NULL DEFAULT '{}',
  delegated_by      TEXT NOT NULL DEFAULT ''   -- who last set run_as
);
CREATE TABLE IF NOT EXISTS schedule_run (
  schedule_id TEXT NOT NULL,
  planned_ms  INTEGER NOT NULL,
  fired_ms    INTEGER NOT NULL,
  status      TEXT NOT NULL,    -- started | skipped_overlap | skipped_misfire | flow_not_reviewed | owner_inactive | role_exceeded | ai_disabled | failed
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
    /// Who made it (history only; runs act as `run_as`).
    pub created_by: String,
    pub created_ms: i64,
    pub updated_by: String,
    pub updated_ms: i64,
    pub prompt: String,
    /// Whose name every run is in: a user or `mcp:<token>` (an AI schedule: a token). Its level for
    /// the targets is the only authority; a run above it is refused, never sent for approval.
    pub run_as: String,
    pub ai_limits: Value,
    /// Who last set run_as, for the record.
    pub delegated_by: String,
}

const COLS: &str = "id, name, kind, target, grp, targets, params, cron, purpose, enabled, next_fire_ms, last_fire_ms,
  last_status, last_ref, last_detail, created_by, created_ms, updated_by, updated_ms,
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
        created_by: r.get(15)?,
        created_ms: r.get(16)?,
        updated_by: r.get(17)?,
        updated_ms: r.get(18)?,
        prompt: r.get(19)?,
        run_as: r.get(20)?,
        ai_limits: serde_json::from_str(&r.get::<_, String>(21)?).unwrap_or_else(|_| json!({})),
        delegated_by: r.get(22)?,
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
            s.created_by,
            s.created_ms,
            s.updated_by,
            s.updated_ms,
            s.prompt,
            s.run_as,
            s.ai_limits.to_string(),
            s.delegated_by,
        ];
        let n = if create {
            db.execute(
                &format!("INSERT OR IGNORE INTO schedule ({COLS}) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23)"),
                p,
            )?
        } else {
            db.execute(
                "UPDATE schedule SET name=?2, kind=?3, target=?4, grp=?5, targets=?6, params=?7, cron=?8, purpose=?9,
                 enabled=?10, next_fire_ms=?11, last_fire_ms=?12, last_status=?13, last_ref=?14, last_detail=?15,
                 created_by=?16, created_ms=?17, updated_by=?18, updated_ms=?19,
                 prompt=?20, run_as=?21, ai_limits=?22, delegated_by=?23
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

/// What a schedule runs right now: its live severity, and whether a flow's content is reviewed.
struct Live {
    severity: crate::content::LiveSeverity,
    reviewed: bool,
}

/// What `run_as` (a user or `mcp:<token>`) runs on `groups` (its default with no groups), read now;
/// `None` when it runs nothing (no run.execute, no level, or it cannot act).
pub(crate) fn role_run_max(s: &State, run_as: &str, groups: &[String]) -> Option<actionbook::Severity> {
    let p = Principal::load(s, run_as).ok()?;
    if !p.has("run.execute") {
        return None;
    }
    crate::limits::effective(s, &p.perms.roles, groups).run
}

/// No escalation: `p` may set Run as to `run_as` only when `p`'s own level covers what `run_as`
/// runs, on the work's targets, or everywhere (each group and outside any group) for work without
/// fixed targets such as an AI schedule or an incident agent run.
pub(crate) fn check_level_covers(
    s: &State,
    p: &Principal,
    run_as: &str,
    scope: &crate::limits::Scope,
) -> ApiResult<()> {
    let Some(them) = Principal::load(s, run_as).ok().filter(|t| t.has("run.execute")) else { return Ok(()) };
    let mine_runs = p.has("run.execute");
    let db = s.store.db.lock().unwrap();
    let mine = |g: &[String]| if mine_runs { crate::limits::effective_in(&db, &p.perms.roles, g).run } else { None };
    let theirs = |g: &[String]| crate::limits::effective_in(&db, &them.perms.roles, g).run;
    if let Some(x) = crate::limits::first_above(&db, scope, mine, theirs) {
        return Err(err(
            StatusCode::FORBIDDEN,
            format!(
                "Run as {run_as} runs up to {} {}, above your own level ({}): a person whose level covers it sets it",
                crate::approval::limit_text(x.theirs),
                x.place_text(),
                crate::approval::limit_text(x.mine)
            ),
        ));
    }
    Ok(())
}

/// The action groups whose limits apply to a schedule's runs.
pub fn groups_of(s: &State, sch: &Schedule) -> Vec<String> {
    target_of(s, sch).groups(s)
}

/// Where a Run-as change is checked: the targets' groups, or everywhere for an AI schedule (its AI
/// may run work on any host).
fn scope_of(s: &State, sch: &Schedule) -> crate::limits::Scope {
    if sch.kind == "ask" {
        crate::limits::Scope::Everywhere
    } else {
        crate::limits::Scope::Targets(groups_of(s, sch))
    }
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

fn live(s: &State, sch: &Schedule) -> Result<Live, String> {
    if sch.kind == "ask" {
        // An AI schedule may start what its Run-as role allows: that is its severity.
        let run_max = role_run_max(s, &sch.run_as, &[]);
        let sev = crate::content::LiveSeverity::fixed(run_max.unwrap_or(actionbook::Severity::Normal));
        return Ok(Live { severity: sev, reviewed: true });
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
        Ok(Live { severity: crate::flow::live_severity(s, &f), reviewed })
    } else {
        let (_, _, _, severity) =
            crate::api_ops::group_targets(s, &sch.group, &sch.targets, &sch.target).map_err(|e| e.1)?;
        Ok(Live { severity, reviewed: true })
    }
}

/// What a schedule runs on. An AI schedule has no group or hosts.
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

/// Whose name the schedule runs in: an AI schedule's MCP token (`mcp:<name>`; the API takes the name
/// with or without the prefix), or for a book or flow a user or `mcp:<token>`, by default `who`.
fn effective_run_as(b: &Body, who: &str) -> String {
    let raw = b.run_as.trim();
    if b.kind == "ask" {
        let name = raw.strip_prefix("mcp:").unwrap_or(raw).trim();
        return if name.is_empty() { String::new() } else { format!("mcp:{name}") };
    }
    if raw.is_empty() {
        who.to_string()
    } else {
        raw.to_string()
    }
}

/// Whether `p` may set `run_as` for a schedule on `groups`: it must be able to act; a token must be
/// `p`'s own or one an admin issued while `p` holds `tokens.manage`; and `p`'s own level on the
/// targets must cover what `run_as` runs there (no escalation).
pub(crate) fn check_run_as(s: &State, p: &Principal, run_as: &str, scope: &crate::limits::Scope) -> ApiResult<()> {
    if run_as.is_empty() {
        return Err(bad("run_as is required: whose name the schedule runs in"));
    }
    if let Some(name) = run_as.strip_prefix("mcp:") {
        let t = s
            .store
            .mcp_tokens()?
            .into_iter()
            .find(|t| t.name == name)
            .ok_or_else(|| bad(format!("run_as: no MCP token {name}")))?;
        if !s.store.token_live(&t, now_ms()) {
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
    } else if let Err(m) = Principal::load(s, run_as) {
        return Err(bad(format!("run_as: {m}")));
    }
    check_level_covers(s, p, run_as, scope)
}

fn validate(s: &State, b: &Body) -> ApiResult<()> {
    let ok_name = !b.name.is_empty()
        && b.name.len() <= 64
        && b.name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-');
    if !ok_name {
        return Err(bad("name: a-z 0-9 _ - only, up to 64 characters"));
    }
    if b.removed_severity.is_some() {
        return Err(bad("ai_max_severity no longer exists: the Run-as level decides what the AI may run"));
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
            if !effective_run_as(b, "").starts_with("mcp:") {
                return Err(bad("run_as (an MCP token) is required for an AI (ask) schedule"));
            }
            if !b.ai_limits.is_null() && !b.ai_limits.is_object() {
                return Err(bad("ai_limits must be a JSON object"));
            }
            check_cron_min(&b.cron, MIN_AI_GAP_MIN)?;
        }
        _ => return Err(bad("kind must be book, flow, or ask")),
    }
    Ok(())
}

/// The schedule `b` describes, for working out its targets before it is stored.
fn probe(b: &Body, run_as: String) -> Schedule {
    Schedule {
        kind: b.kind.clone(),
        target: b.target.clone(),
        group: b.group.clone(),
        targets: b.targets.clone(),
        params: b.params.clone(),
        prompt: b.prompt.trim().to_string(),
        run_as,
        ai_limits: if b.ai_limits.is_object() { b.ai_limits.clone() } else { json!({}) },
        ..blank()
    }
}

/// Why the schedule's runs would be refused now (its content above what Run as runs on its
/// targets, or Run as cannot act), or None when they fit.
fn refused_now(s: &State, sch: &Schedule) -> Option<String> {
    if let Err(m) = Principal::load(s, &sch.run_as) {
        return Some(format!("Run as {} cannot act: {m}", sch.run_as));
    }
    if sch.kind == "ask" {
        return None;
    }
    let l = live(s, sch).ok()?;
    let run_max = role_run_max(s, &sch.run_as, &groups_of(s, sch));
    (!run_max.is_some_and(|m| l.severity.severity() <= m))
        .then(|| format!("would be refused now ({} > {})", l.severity.as_str(), crate::approval::limit_text(run_max)))
}

/// Saving refuses a schedule whose runs would be refused right away.
fn check_fits(s: &State, sch: &Schedule) -> ApiResult<()> {
    match refused_now(s, sch) {
        Some(why) => {
            Err(bad(format!("{} {} {why}: choose a Run as whose level on its targets covers it", sch.kind, sch.target)))
        }
        None => Ok(()),
    }
}

fn view(s: &State, _p: Option<&Principal>, sch: &Schedule) -> Value {
    let mut v = serde_json::to_value(sch).unwrap_or_default();
    // What its Run as runs on its targets now ('' = nothing: every run is refused, or it only inspects).
    let run_max = role_run_max(s, &sch.run_as, &groups_of(s, sch));
    v["run_max"] = json!(run_max.map(|m| m.as_str()).unwrap_or(""));
    match live(s, sch) {
        Ok(l) => {
            v["severity"] = json!(l.severity.as_str());
            v["reviewed"] = json!(l.reviewed);
            v["within_run_as"] = json!(sch.kind == "ask" || run_max.is_some_and(|m| l.severity.severity() <= m));
        }
        Err(m) => v["problem"] = json!(m),
    }
    if let Some(why) = refused_now(s, sch) {
        v["refused_now"] = json!(why);
    }
    v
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
    let probe = probe(b, effective_run_as(b, &p.who()));
    match live(s, &probe) {
        Ok(l) => {
            out["severity"] = json!(l.severity.as_str());
            let run_max = role_run_max(s, &probe.run_as, &groups_of(s, &probe));
            out["run_max"] = json!(run_max.map(|m| m.as_str()).unwrap_or(""));
            out["within_run_as"] = json!(b.kind == "ask" || run_max.is_some_and(|m| l.severity.severity() <= m));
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

pub(crate) fn blank() -> Schedule {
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
        created_by: String::new(),
        created_ms: 0,
        updated_by: String::new(),
        updated_ms: 0,
        prompt: String::new(),
        run_as: String::new(),
        ai_limits: json!({}),
        delegated_by: String::new(),
    }
}

pub fn create(s: &State, p: &Principal, b: &Body) -> ApiResult<Value> {
    p.need("schedule.manage")?;
    validate(s, b)?;
    let who = p.who();
    let run_as = effective_run_as(b, &who);
    check_run_as(s, p, &run_as, &scope_of(s, &probe(b, run_as.clone())))?;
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
        run_as,
        ai_limits: if is_ask && b.ai_limits.is_object() { b.ai_limits.clone() } else { json!({}) },
        ..blank()
    };
    check_fits(s, &sch)?;
    sch.next_fire_ms = next_fire(&sch, now);
    if !s.store.put_schedule(&sch, true)? {
        return Err(err(StatusCode::CONFLICT, format!("a schedule named {} exists", sch.name)));
    }
    s.store.audit(
        &who,
        "schedule.create",
        &sch.name,
        &format!("{} {} '{}' as {}", sch.kind, sch.target, sch.cron, sch.run_as),
        now,
    );
    Ok(json!({ "schedule": view(s, Some(p), &sch) }))
}

/// Whether two states of a schedule run the same thing: what, with which params, where, and for an
/// AI schedule the prompt and its limits.
fn same_work(a: &Schedule, b: &Schedule) -> bool {
    a.kind == b.kind
        && a.target == b.target
        && a.group == b.group
        && a.targets == b.targets
        && a.params == b.params
        && a.prompt == b.prompt
        && a.ai_limits == b.ai_limits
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
    validate(s, b)?;
    if sch.name != b.name && s.store.schedules()?.iter().any(|x| x.id != sch.id && x.name == b.name) {
        return Err(err(StatusCode::CONFLICT, format!("a schedule named {} exists", b.name)));
    }
    let who = p.who();
    let is_ask = b.kind == "ask";
    // Left out, Run as stays what it was.
    let new_run_as = if b.run_as.trim().is_empty() && !is_ask { sch.run_as.clone() } else { effective_run_as(b, &who) };
    let scope = scope_of(s, &probe(b, new_run_as.clone()));
    let groups = groups_of(s, &probe(b, new_run_as.clone()));
    let before = sch.clone();
    let old_run_as = std::mem::replace(&mut sch.run_as, new_run_as);
    sch.name = b.name.clone();
    sch.kind = b.kind.clone();
    sch.target = if is_ask && b.target.trim().is_empty() { b.name.clone() } else { b.target.clone() };
    sch.group = if b.kind == "book" { b.group.clone() } else { String::new() };
    sch.targets = if b.kind == "book" { b.targets.trim().to_string() } else { String::new() };
    sch.params = b.params.clone();
    sch.prompt = if is_ask { b.prompt.trim().to_string() } else { String::new() };
    sch.ai_limits = if is_ask && b.ai_limits.is_object() { b.ai_limits.clone() } else { json!({}) };
    sch.cron = b.cron.split_whitespace().collect::<Vec<_>>().join(" ");
    sch.purpose = b.purpose.trim().to_string();
    if let Some(e) = b.enabled {
        sch.enabled = e;
    }
    sch.updated_by = who.clone();
    sch.updated_ms = now_ms();
    // Pointing a schedule at other work puts that work under its Run as, so it is checked like a
    // Run-as change. An edit of the name, the cron, the purpose or enabled alone is not.
    if old_run_as != sch.run_as || groups != groups_of(s, &before) || !same_work(&before, &sch) {
        check_run_as(s, p, &sch.run_as, &scope)?;
    }
    check_fits(s, &sch)?;
    if old_run_as != sch.run_as {
        sch.delegated_by = who.clone();
        s.store.audit(&who, "schedule.run_as", &sch.name, &format!("{old_run_as} -> {}", sch.run_as), now_ms());
    }
    sch.next_fire_ms = next_fire(&sch, now_ms());
    s.store.put_schedule(&sch, false)?;
    s.store.audit(&who, "schedule.update", &sch.name, "", now_ms());
    Ok(json!({ "schedule": view(s, Some(p), &sch) }))
}

#[derive(Deserialize)]
pub struct RunAsBody {
    pub run_as: String,
    #[serde(default)]
    pub reason: String,
}

/// `POST /api/schedules/:id/run-as`: changes whose name the schedule runs in (A -> B). Needs
/// schedule.manage and a level on its targets that covers B's (no escalation); audited with the reason.
pub fn change_run_as(s: &State, p: &Principal, id: &str, b: &RunAsBody) -> ApiResult<Value> {
    p.need("schedule.manage")?;
    let mut sch = s.store.schedule(id)?.ok_or_else(|| err(StatusCode::NOT_FOUND, "no such schedule"))?;
    let raw = b.run_as.trim();
    let to = if sch.kind == "ask" && !raw.starts_with("mcp:") { format!("mcp:{raw}") } else { raw.to_string() };
    check_run_as(s, p, &to, &scope_of(s, &sch))?;
    let from = std::mem::replace(&mut sch.run_as, to.clone());
    check_fits(s, &sch)?;
    sch.delegated_by = p.who();
    sch.updated_by = p.who();
    sch.updated_ms = now_ms();
    s.store.put_schedule(&sch, false)?;
    let why = if b.reason.trim().is_empty() { String::new() } else { format!(" ({})", b.reason.trim()) };
    s.store.audit(&p.who(), "schedule.run_as", &sch.name, &format!("{from} -> {to}{why}"), now_ms());
    Ok(json!({ "schedule": view(s, Some(p), &sch) }))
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
async fn fire(s: &Arc<State>, sch: Schedule, planned: i64) {
    let now = now_ms();
    let (status, ref_, detail): (String, String, String) = if now - planned > MISFIRE_GRACE_MS {
        ("skipped_misfire".into(), String::new(), "vserv was not running at this time".into())
    } else if still_running(s, &sch) {
        ("skipped_overlap".into(), String::new(), "the previous run is still going".into())
    } else {
        match live(s, &sch) {
            Err(m) => ("failed".into(), String::new(), m),
            Ok(l) if !l.reviewed => {
                ("flow_not_reviewed".into(), String::new(), "the ActionFlow content is not reviewed".into())
            }
            Ok(l) => start(s, &sch, l.severity).await,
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
        if cur.next_fire_ms == planned {
            cur.next_fire_ms = next_fire(&cur, now.max(planned));
        }
        let _ = s.store.put_schedule(&cur, false);
    }
}

/// The principal a schedule's runs act as: its Run as, marked unattended, so a run above its level
/// is refused instead of being sent for approval.
pub(crate) fn run_principal(s: &State, sch: &Schedule) -> Result<Principal, String> {
    let p = Principal::load(s, &sch.run_as).map_err(|m| format!("run_as: {m}"))?;
    Ok(p.with_unattended(Some(crate::api_ops::Trigger::schedule(&sch.name, &sch.run_as))))
}

async fn start(s: &Arc<State>, sch: &Schedule, sev: crate::content::LiveSeverity) -> (String, String, String) {
    // Runs act as Run as: it must still be able to act (not disabled, revoked, expired, or its roles off).
    let p = match run_principal(s, sch) {
        Ok(p) => p,
        Err(m) => return ("owner_inactive".into(), String::new(), m),
    };
    // `schedule:<name> as <run_as>`: what it starts shows the account and stays unattended.
    let requester = p.run_requester();
    let requester = requester.as_str();
    if sch.kind == "ask" {
        // AI turned off in VIRCA: skipped with its own status, before anything contacts a runner.
        if !crate::ai::profiles::ai_enabled(s) {
            return ("ai_disabled".into(), String::new(), crate::ai::profiles::AI_DISABLED.into());
        }
        if let Err(why) = crate::ai::profiles::ai_gate(s, "ask_ticket") {
            return ("failed".into(), String::new(), why.into());
        }
        if !sch.run_as.starts_with("mcp:") {
            return ("owner_inactive".into(), String::new(), "run_as is not an MCP token".into());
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
    // Above Run as's level on its targets: refused and stopped here, never sent for approval.
    if let Err(e) = p.run_gate(s, &sch.target, sev, &groups_of(s, sch)) {
        return ("role_exceeded".into(), String::new(), e.1);
    }
    crate::approval::record_no_approval(
        s,
        &sch.run_as,
        &sch.target,
        &sch.name,
        sev.as_str(),
        &format!("schedule {} runs as {}", sch.name, sch.run_as),
    );
    if sch.kind == "flow" {
        let Ok(Some(f)) = s.store.book("flow", &sch.target, None) else {
            return ("failed".into(), String::new(), "ActionFlow not found".into());
        };
        let mut params = sch.params.clone();
        if let Err(m) = crate::flow::normalize_hosts(s, &f, &mut params) {
            return ("failed".into(), String::new(), format!("invalid_params: {m}"));
        }
        return match crate::flow::start(s.clone(), f, params, requester, None) {
            Ok(fw_exid) => ("started".into(), fw_exid, String::new()),
            Err((c, m)) => ("failed".into(), String::new(), format!("{c}: {m}")),
        };
    }
    let (_, vids, _, _) = match crate::api_ops::group_targets(s, &sch.group, &sch.targets, &sch.target) {
        Ok(x) => x,
        Err(e) => return ("failed".into(), String::new(), e.1),
    };
    let (mut br_exids, mut problems) = (Vec::new(), Vec::new());
    for vid in &vids {
        let req = crate::exec::StartRequest {
            host: vid,
            book: &sch.target,
            params: sch.params.clone(),
            requester,
            fw_exid: "",
            version: None,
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
    (status.into(), br_exids.join(","), problems.join("; "))
}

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
            "/api/schedules/:id/run-as",
            post(|AxState(s): S, a: Auth, Path(id): Path<String>, Json(b): Json<RunAsBody>| async move {
                change_run_as(&s, &(&a).into(), &id, &b).map(Json)
            }),
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use actionbook::Severity;

    fn sched(kind: &str, name: &str, run_as: &str, group: &str) -> Schedule {
        Schedule {
            kind: kind.into(),
            name: name.into(),
            id: name.into(),
            target: format!("{name}_t"),
            group: group.into(),
            run_as: run_as.into(),
            ..blank()
        }
    }

    #[tokio::test]
    async fn an_unattended_run_above_its_run_as_level_is_refused_never_queued_for_approval() {
        let s = Arc::new(State::for_test());
        s.store.create_user("boss", "h", "admin", 0).unwrap();
        s.store.create_user("op", "h", "operator", 0).unwrap();
        let sev = |x| crate::content::LiveSeverity::for_test(x);
        // A book schedule running as op (minor) with a major book: refused, no approval row.
        let book = sched("book", "nightly", "op", "");
        s.store.put_schedule(&book, true).unwrap();
        let (st, _, detail) = start(&s, &book, sev(Severity::Major)).await;
        assert_eq!(st, "role_exceeded", "{detail}");
        // A flow schedule: its live severity is the highest book it runs; above the level, refused.
        let flow = sched("flow", "sweep", "op", "");
        let (st, _, _) = start(&s, &flow, sev(Severity::Warning)).await;
        assert_eq!(st, "role_exceeded");
        assert!(s.store.approvals(false, 10).unwrap().is_empty(), "never sent for approval");
        // A book it hands off to keeps the unattended mark: refused above the level too.
        let p = Principal::load(&s, "schedule:nightly as op").unwrap();
        assert_eq!(p.run_requester(), "schedule:nightly as op", "the account stays visible");
        assert!(p.run_gate(&s, "next", sev(Severity::Major), &[]).is_err());
        // An AI schedule's run (run_actionbook) is unattended too; an interactive Ask and an
        // external MCP client (a person driving a token) ask for approval instead.
        let ai = crate::ask::ask_principal(&s, "op", "operator", 1)
            .with_unattended(Some(crate::api_ops::Trigger::schedule("watch", "op")));
        s.store.add_mcp_token("op_ai", "h-op_ai", "ai-operator", "op", 1).unwrap();
        let external = Principal::load(&s, "mcp:op_ai").unwrap();
        assert!(external.unattended.is_none(), "a token used from an MCP client is a person's request");
        assert_eq!(external.run_gate(&s, "fix", sev(Severity::Major), &[]).unwrap(), crate::api_ops::RunGate::Approval);
        assert!(ai.run_gate(&s, "fix", sev(Severity::Major), &[]).is_err());
        let interactive = crate::ask::ask_principal(&s, "op", "operator", 2);
        assert_eq!(
            interactive.run_gate(&s, "fix", sev(Severity::Major), &[]).unwrap(),
            crate::api_ops::RunGate::Approval
        );
    }

    #[tokio::test]
    async fn a_run_as_without_run_execute_is_refused_at_fire_time_whatever_its_level() {
        let s = Arc::new(State::for_test());
        s.store.create_user("boss", "h", "admin", 0).unwrap();
        // A level but no run.execute (taken away after the schedule was saved).
        let r = crate::perms::Role {
            name: "looks-high".into(),
            description: String::new(),
            permissions: vec!["view".into()],
            run_max: "major".into(),
            builtin: false,
        };
        s.store.put_role(&r, "boss", 0).unwrap();
        s.store.create_user("ex", "h", "looks-high", 0).unwrap();
        let book = sched("book", "nightly", "ex", "");
        s.store.put_schedule(&book, true).unwrap();
        let (st, _, detail) = start(&s, &book, crate::content::LiveSeverity::for_test(Severity::Minor)).await;
        assert_eq!(st, "role_exceeded", "{detail}");
        assert!(detail.contains("run.execute"), "{detail}");
        assert!(s.store.approvals(false, 10).unwrap().is_empty(), "never sent for approval");
    }

    #[test]
    fn an_ai_schedule_s_run_as_is_checked_on_every_group_not_only_the_default() {
        let s = State::for_test();
        s.store.create_user("boss", "h", "admin", 0).unwrap();
        let boss = Principal::for_test(&s, "boss", "admin", false);
        crate::ask::enable_builtin_for_test(&s);
        let g = crate::groups::GroupBody {
            name: "web".into(),
            os: "linux".into(),
            description: String::new(),
            tags: vec![],
        };
        crate::groups::create(&s, &boss, &g).unwrap();
        // lead runs up to major everywhere; lead's token runs up to minor by default but critical on web.
        let r = crate::perms::Role {
            name: "planner".into(),
            description: String::new(),
            permissions: vec!["view".into(), "run.execute".into(), "schedule.manage".into()],
            run_max: "major".into(),
            builtin: false,
        };
        s.store.put_role(&r, "boss", 0).unwrap();
        s.store.create_user("lead", "h", "planner", 0).unwrap();
        run_role(&s, "ai-web", "minor");
        s.store
            .db
            .lock()
            .unwrap()
            .execute("INSERT INTO role_group_limit (role, action_group, level, updated_by, updated_ms) VALUES ('ai-web','web','critical','boss',0)", [])
            .unwrap();
        tok(&s, "lead_ai", "ai-web", "lead");
        let lead = Principal::for_test(&s, "lead", "planner", false);
        let body = Body {
            name: "watch".into(),
            kind: "ask".into(),
            prompt: "Watch the disks".into(),
            run_as: "lead_ai".into(),
            cron: "*/15 * * * *".into(),
            ..Default::default()
        };
        // The AI may run work on web hosts, where its token runs more than lead: refused.
        let e = create(&s, &lead, &body).unwrap_err();
        assert_eq!(e.0, StatusCode::FORBIDDEN, "{}", e.1);
        assert!(e.1.contains("on web"), "{}", e.1);
    }

    #[test]
    fn run_as_is_explicit_and_set_only_within_your_own_level() {
        let s = State::for_test();
        s.store.create_user("boss", "h", "admin", 0).unwrap();
        s.store.create_user("alice", "h", "operator", 0).unwrap();
        let op = Principal::for_test(&s, "alice", "operator", false);
        let admin = Principal::for_test(&s, "boss", "admin", false);
        // A book or flow schedule runs as its creator unless told otherwise.
        let b = Body { kind: "book".into(), ..Default::default() };
        assert_eq!(effective_run_as(&b, "alice"), "alice");
        run_role(&s, "ai-low", "normal");
        run_role(&s, "ai-fix", "major");
        tok(&s, "low_ai", "ai-low", "alice");
        tok(&s, "fix_ai", "ai-fix", "alice");
        tok(&s, "ops_fix", "ai-fix", "");
        // No escalation: alice (minor) cannot set a Run as that runs up to major.
        let e = create(&s, &op, &ask_body("fixer", "fix_ai")).unwrap_err();
        assert!(e.1.contains("above your own level"), "{}", e.1);
        let v = create(&s, &op, &ask_body("low", "low_ai")).unwrap();
        assert_eq!(v["schedule"]["run_as"], "mcp:low_ai");
        assert!(v["schedule"].get("approval_state").is_none(), "nothing to approve");
        // Saving refuses a schedule whose runs would be refused right away.
        let src = "ACTION \"Go\" { STEP \"s\" { ok(\"ok\"); } }\n";
        crate::content::save_script(&s, "flow", "f_major", src, "boss").unwrap();
        s.store.db.lock().unwrap().execute("UPDATE book SET severity='major' WHERE name='f_major'", []).unwrap();
        let f = s.store.book("flow", "f_major", None).unwrap().unwrap();
        crate::api_ops::review_flow(&s, &admin, "f_major", &f.sha256, "ok").unwrap();
        let fb = Body {
            name: "big".into(),
            kind: "flow".into(),
            target: "f_major".into(),
            cron: "0 3 * * *".into(),
            ..Default::default()
        };
        let e = create(&s, &op, &fb).unwrap_err();
        assert!(e.1.contains("would be refused now (major > minor)"), "{}", e.1);
        assert!(create(&s, &admin, &fb).is_ok(), "an admin (critical) runs it");
        // A higher-level person changes it A -> B, audited with the reason.
        let own = RunAsBody { run_as: "fix_ai".into(), reason: String::new() };
        assert!(change_run_as(&s, &op, "low", &own).unwrap_err().1.contains("above your own level"));
        let body = RunAsBody { run_as: "ops_fix".into(), reason: "needs restarts".into() };
        let v = change_run_as(&s, &admin, "low", &body).unwrap();
        assert_eq!(v["schedule"]["run_as"], "mcp:ops_fix");
        assert!(s
            .store
            .audit_recent(5)
            .unwrap()
            .iter()
            .any(|a| a.action == "schedule.run_as" && a.detail == "mcp:low_ai -> mcp:ops_fix (needs restarts)"));
        // Pointing it at other work is checked like setting its Run as; an edit of the cron is not.
        let mut edit = ask_body("low", "ops_fix");
        edit.cron = "0 * * * *".into();
        update(&s, &op, "low", &edit).unwrap();
        edit.prompt = "restart everything".into();
        let e = update(&s, &op, "low", &edit).unwrap_err();
        assert!(e.1.contains("run_as"), "{}", e.1);
        assert_eq!(s.store.schedule("low").unwrap().unwrap().prompt, "check hosts", "nothing was saved");
        update(&s, &admin, "low", &edit).unwrap();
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
        // A role that cannot run (viewer) is accepted: its runs only inspect.
        let v = create(&s, &op, &ask_body("look_only", "alice_look")).unwrap();
        assert_eq!(v["schedule"]["run_max"], "");

        // Own token, with or without the prefix; stored with it. Its role (operator, minor) is within
        // alice's own level, so she may set it.
        let v = create(&s, &op, &ask_body("mine", "alice_ai")).unwrap();
        assert_eq!(v["schedule"]["run_as"], "mcp:alice_ai");
        assert!(v["schedule"].get("ai_max_severity").is_none());
        assert_eq!(v["schedule"]["severity"], "minor");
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
            run_max: max.into(),
            builtin: false,
        };
        s.store.put_role(&r, "t", 0).unwrap();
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
        assert!(user_content.contains("up to normal (its level)"), "{user_content}");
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

    #[tokio::test]
    async fn ai_schedule_fires_as_its_token_until_the_token_is_revoked() {
        let s = Arc::new(State::for_test());
        s.store.create_user("alice", "h", "operator", 0).unwrap();
        let op = Principal::for_test(&s, "alice", "operator", false);
        s.store.create_user("boss", "h", "admin", 0).unwrap();
        let _admin = Principal::for_test(&s, "boss", "admin", false);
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
        assert_eq!(p.unattended, Some(crate::api_ops::Trigger::schedule("as_tok", "mcp:alice_ai")));
        assert_eq!(p.perms.run_max, Some(actionbook::Severity::Normal), "the role's level");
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
    }
}
