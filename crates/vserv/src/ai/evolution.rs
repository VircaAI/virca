// SPDX-License-Identifier: AGPL-3.0-only

//! How an evolving harness bundle changes (design §7.6, §7.11): a proposed overlay version (from the
//! agent's reflection or a person) goes proposed → shadow → active, or rejected; an active one can
//! be rolled back. Only the active version runs. The gate:
//!
//! - **Scope:** only an evolving bundle's overlay scopes ([`crate::ai::harness::may_evolve`]); never
//!   the AI approver's policies (D18), the site policy, the base prompts or the hard guide.
//! - **Size:** a small change to the active text (at most [`MAX_DIFF_BYTES`] more or fewer bytes, and
//!   the usual overlay size).
//! - **Eval:** promoting needs a passing live replay eval (`virca-eval run --bundle … --tier live`
//!   with the proposal as the task addendum) reported to `harness_eval_run` for that version.
//! - **Who:** promoting, rejecting and rolling back need `ai.harness.approve` (D7).
//!
//! Every step is audited; the eval runs and the versions' statuses make the evolution timeline.

use std::sync::Arc;

use axum::extract::{Path, State as AxState};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use rusqlite::{params, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};
use virca_proto::now_ms;

use crate::api::{err, ApiResult, Auth};
use crate::api_ops::Principal;
use crate::registry::State;

pub const APPROVE_PERM: &str = "ai.harness.approve";
/// Candidate incidents with a final outcome a soft guide in shadow needs before automatic promotion.
pub const AUTO_PROMOTE_MIN: usize = 5;
/// Incidents with a final outcome on each side before an automatic rollback compares them.
pub const ROLLBACK_MIN: usize = 5;
/// How much lower the average outcome score after a promotion must be to roll it back.
pub const ROLLBACK_DROP: f64 = 1.0;
/// How long after a promotion its score is watched.
pub const WATCH_MS: i64 = 14 * 86_400_000;
/// Who an automatic step is recorded as.
pub const AUTO_BY: &str = "incident agent evolution (automatic)";
/// How much a proposal may add to or take from the active text.
pub const MAX_DIFF_BYTES: usize = 1_500;

pub const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS harness_eval_run (
  id          INTEGER PRIMARY KEY,
  scope       TEXT NOT NULL,
  version     INTEGER NOT NULL,
  sha256      TEXT NOT NULL DEFAULT '',     -- the overlay text the eval ran with
  tier        TEXT NOT NULL,                -- live | replay
  total       INTEGER NOT NULL DEFAULT 0,
  failed      INTEGER NOT NULL DEFAULT 0,
  passed      INTEGER NOT NULL DEFAULT 0,   -- 1: a live run with every scenario passing
  report      TEXT NOT NULL DEFAULT '{}',
  by          TEXT NOT NULL,
  created_ms  INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS harness_eval_run_scope ON harness_eval_run(scope, version);
";

fn db_err(e: impl std::fmt::Display) -> crate::api::ApiError {
    err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
}

/// The active version of `scope`: (version, content).
fn active(db: &rusqlite::Connection, scope: &str) -> Option<(i64, String)> {
    db.query_row(
        "SELECT version, content FROM ai_prompt_overlay WHERE scope=?1 AND status='active' ORDER BY version DESC LIMIT 1",
        [scope],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )
    .optional()
    .ok()
    .flatten()
}

/// Stores a proposal for an evolving scope; returns its version. `by` is who proposes (a person, or
/// the incident agent's reflection). `cases` are the incident ids it cites.
pub fn propose(s: &State, by: &str, scope: &str, content: &str, note: &str, cases: &[i64]) -> ApiResult<i64> {
    let scope = scope.trim();
    crate::ai::prompt_store::validate_scope(scope)?;
    if !crate::ai::harness::may_evolve(scope) {
        return Err(err(
            StatusCode::FORBIDDEN,
            format!("{scope} does not evolve: only an evolving harness bundle's overlays take proposals"),
        ));
    }
    let content = content.trim();
    if content.len() > crate::ai::prompt_store::MAX_OVERLAY_BYTES {
        return Err(err(
            StatusCode::BAD_REQUEST,
            format!("a proposal is at most {} bytes", crate::ai::prompt_store::MAX_OVERLAY_BYTES),
        ));
    }
    let db = s.store.db.lock().unwrap();
    let (base, base_text) = active(&db, scope).unwrap_or((0, String::new()));
    if content == base_text {
        return Err(err(StatusCode::BAD_REQUEST, "the proposal is the same as the active text"));
    }
    if content.len().abs_diff(base_text.len()) > MAX_DIFF_BYTES {
        return Err(err(
            StatusCode::BAD_REQUEST,
            format!("a proposal changes at most {MAX_DIFF_BYTES} bytes of the active text (small, easy to undo)"),
        ));
    }
    let next: i64 = db
        .query_row("SELECT COALESCE(MAX(version), 0) + 1 FROM ai_prompt_overlay WHERE scope=?1", [scope], |r| r.get(0))
        .unwrap_or(1);
    let now = now_ms();
    db.execute(
        "INSERT INTO ai_prompt_overlay (scope, version, content, sha256, by, ms, note, status, cases, base_version)
         VALUES (?1,?2,?3,?4,?5,?6,?7,'proposed',?8,?9)",
        params![
            scope,
            next,
            content,
            crate::ai::prompt_store::sha256_hex(content),
            by,
            now,
            note.trim(),
            json!(cases).to_string(),
            base
        ],
    )
    .map_err(db_err)?;
    drop(db);
    s.store.audit(by, "ai.harness.propose", scope, &format!("v{next} (from v{base}): {}", note.trim()), now);
    Ok(next)
}

/// Soft guide versions in status shadow, (scope, version): what candidate runs try.
pub fn shadow_guides(s: &State) -> Vec<(String, i64)> {
    let db = s.store.db.lock().unwrap();
    db.prepare("SELECT scope, version FROM ai_prompt_overlay WHERE status='shadow' AND scope LIKE 'incident_guide:%' ORDER BY id LIMIT 20")
        .and_then(|mut q| q.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).map(|it| it.flatten().collect()))
        .unwrap_or_default()
}

/// The candidate verdicts of a version summed: (judged, better, worse, harmful).
fn tally(verdicts: &[Value]) -> (usize, usize, usize, usize) {
    let n = |v: &str| verdicts.iter().filter(|x| x["verdict"] == v).count();
    let judged = verdicts.iter().filter(|x| x["verdict"] != "pending").count();
    (judged, n("better"), n("worse"), n("harmful"))
}

/// Whether a soft guide in shadow may be promoted without a person (D20): the default execution
/// rules allow it, its live eval passed, at least [`AUTO_PROMOTE_MIN`] candidate incidents are
/// judged with at least one better, none worse and none harmful.
pub fn auto_promotable(verdicts: &[Value], eval_passed: bool, on: bool) -> Result<(), String> {
    let (judged, better, worse, harmful) = tally(verdicts);
    if !on {
        return Err("automatic promotion is off (default execution rules)".into());
    }
    if !eval_passed {
        return Err("no passing live replay eval".into());
    }
    if harmful > 0 {
        return Err(format!("{harmful} harmful candidate decision(s)"));
    }
    if judged < AUTO_PROMOTE_MIN {
        return Err(format!("{judged} of {AUTO_PROMOTE_MIN} candidate incidents judged"));
    }
    if better == 0 || worse > 0 {
        return Err(format!("{better} better and {worse} worse: it needs some better and none worse"));
    }
    Ok(())
}

/// Whether a promoted version's score dropped: averages of final outcome scores after (with it) and
/// before (with the version it replaced), each over at least [`ROLLBACK_MIN`] incidents.
pub fn score_dropped(after: &[i64], before: &[i64]) -> Option<(f64, f64)> {
    if after.len() < ROLLBACK_MIN || before.len() < ROLLBACK_MIN {
        return None;
    }
    let avg = |v: &[i64]| v.iter().sum::<i64>() as f64 / v.len() as f64;
    let (a, b) = (avg(after), avg(before));
    (a < b - ROLLBACK_DROP).then_some((a, b))
}

fn set_status(s: &State, scope: &str, version: i64, status: &str, note: &str, now: i64) {
    let _ = s.store.db.lock().unwrap().execute(
        "UPDATE ai_prompt_overlay SET status=?3, decided_by=?4, decided_ms=?5 WHERE scope=?1 AND version=?2",
        params![scope, version, status, AUTO_BY, now],
    );
    s.store.audit(AUTO_BY, &format!("ai.harness.auto_{status}"), scope, &format!("v{version} → {status}: {note}"), now);
}

/// The automatic steps, run now and then by the incident processor: promote soft guides that passed
/// (only when turned on), and roll back promoted versions whose score dropped (always).
pub fn auto_tick(s: &State, now: i64) {
    // The reflection: queued when enough new cases came in since the last one.
    let c = crate::incidents::agent::conf(s);
    let _ = crate::incidents::agent::maybe_reflect(&c, now);
    let on = crate::incidents::outcome::auto_promote_on();
    for (scope, version) in shadow_guides(s) {
        let (sha, base): (String, i64) = match s.store.db.lock().unwrap().query_row(
            "SELECT sha256, base_version FROM ai_prompt_overlay WHERE scope=?1 AND version=?2",
            params![scope, version],
            |r| Ok((r.get(0)?, r.get(1)?)),
        ) {
            Ok(x) => x,
            Err(_) => continue,
        };
        let passed = eval_passed(&s.store.db.lock().unwrap(), &scope, version, &sha);
        let verdicts = crate::incidents::outcome::candidate_verdicts(s, &scope, version);
        let running = active(&s.store.db.lock().unwrap(), &scope).map(|(v, _)| v).unwrap_or(0);
        if running == base && auto_promotable(&verdicts, passed, on).is_ok() {
            let (judged, better, _, _) = tally(&verdicts);
            set_status(
                s,
                &scope,
                version,
                "active",
                &format!("eval passed, {better} of {judged} candidate incidents better, none worse or harmful"),
                now,
            );
        }
    }
    let promoted: Vec<(String, i64, i64, i64)> = s
        .store
        .db
        .lock()
        .unwrap()
        .prepare(
            "SELECT scope, version, base_version, decided_ms FROM ai_prompt_overlay
             WHERE status='active' AND base_version>0 AND decided_ms>=?1 AND scope LIKE 'incident_guide:%'",
        )
        .and_then(|mut q| {
            q.query_map([now - WATCH_MS], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
                .map(|it| it.flatten().collect())
        })
        .unwrap_or_default();
    for (scope, version, base, at) in promoted {
        let after = crate::incidents::outcome::scores_with_guide(&scope, version, at);
        let before = crate::incidents::outcome::scores_with_guide(&scope, base, at - WATCH_MS);
        if let Some((a, b)) = score_dropped(&after, &before) {
            set_status(
                s,
                &scope,
                version,
                "rolled_back",
                &format!("average outcome score {a:.1} after against {b:.1} before"),
                now,
            );
        }
    }
}

/// Whether a live replay eval passed for `scope` v`version` (with that exact text).
pub fn eval_passed(db: &rusqlite::Connection, scope: &str, version: i64, sha: &str) -> bool {
    db.query_row(
        "SELECT COUNT(*) > 0 FROM harness_eval_run WHERE scope=?1 AND version=?2 AND sha256=?3 AND passed=1",
        params![scope, version, sha],
        |r| r.get(0),
    )
    .unwrap_or(false)
}

/// Moves a version: shadow (try it next to the active one; settings.manage), promote (make it the
/// active one: ai.harness.approve and a passing live eval), reject, or rollback (an active version
/// stops running and the one before it runs again): ai.harness.approve.
pub fn act(s: &State, p: &Principal, scope: &str, version: i64, action: &str, note: &str) -> ApiResult<Value> {
    if !crate::ai::harness::may_evolve(scope) {
        return Err(err(StatusCode::FORBIDDEN, format!("{scope} does not evolve")));
    }
    match action {
        "shadow" => p.need("settings.manage")?,
        "promote" | "reject" | "rollback" => p.need(APPROVE_PERM)?,
        _ => return Err(err(StatusCode::NOT_FOUND, "action is shadow, promote, reject or rollback")),
    }
    let db = s.store.db.lock().unwrap();
    let (status, sha, base): (String, String, i64) = db
        .query_row(
            "SELECT status, sha256, base_version FROM ai_prompt_overlay WHERE scope=?1 AND version=?2",
            params![scope, version],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(db_err)?
        .ok_or_else(|| err(StatusCode::NOT_FOUND, format!("no {scope} v{version}")))?;
    let next = match (action, status.as_str()) {
        ("shadow", "proposed") => "shadow",
        ("promote", "proposed" | "shadow") => {
            let running = active(&db, scope).map(|(v, _)| v).unwrap_or(0);
            if running != base {
                return Err(err(
                    StatusCode::CONFLICT,
                    format!("v{version} changes v{base} but v{running} runs now: reject it and propose again from the running text"),
                ));
            }
            if !eval_passed(&db, scope, version, &sha) {
                return Err(err(
                    StatusCode::CONFLICT,
                    format!("v{version} has no passing live replay eval: run virca-eval run --bundle … --tier live with it and report the result"),
                ));
            }
            "active"
        }
        ("reject", "proposed" | "shadow") => "rejected",
        ("rollback", "active") => "rolled_back",
        (a, st) => return Err(err(StatusCode::CONFLICT, format!("cannot {a} a version that is {st}"))),
    };
    let now = now_ms();
    db.execute(
        "UPDATE ai_prompt_overlay SET status=?3, decided_by=?4, decided_ms=?5 WHERE scope=?1 AND version=?2",
        params![scope, version, next, p.who(), now],
    )
    .map_err(db_err)?;
    let running = active(&db, scope).map(|(v, _)| v).unwrap_or(0);
    drop(db);
    s.store.audit(
        &p.who(),
        &format!("ai.harness.{action}"),
        scope,
        &format!("v{version} → {next}; v{running} runs now. {}", note.trim()),
        now,
    );
    Ok(json!({"scope": scope, "version": version, "status": next, "active_version": running}))
}

#[derive(Deserialize)]
pub struct EvalBody {
    pub scope: String,
    pub version: i64,
    /// A virca-eval report (`--format json`).
    pub report: Value,
}

/// `POST /api/ai/harness/eval-runs` (settings.manage): the report of a replay eval for a proposal.
/// It passes when it is a live (Tier 2) run in which every scenario passed.
pub fn submit_eval(s: &State, p: &Principal, b: &EvalBody) -> ApiResult<Value> {
    p.need("settings.manage")?;
    let sha: String = s
        .store
        .db
        .lock()
        .unwrap()
        .query_row(
            "SELECT sha256 FROM ai_prompt_overlay WHERE scope=?1 AND version=?2",
            params![b.scope, b.version],
            |r| r.get(0),
        )
        .optional()
        .map_err(db_err)?
        .ok_or_else(|| err(StatusCode::NOT_FOUND, format!("no {} v{}", b.scope, b.version)))?;
    store_report(s, &b.scope, b.version, &sha, b.report.get("report").unwrap_or(&b.report), &p.who())
}

/// Keeps an eval report for `scope` v`version` (text `sha`); it passes when it is a live run in which
/// every scenario passed.
fn store_report(s: &State, scope: &str, version: i64, sha: &str, report: &Value, by: &str) -> ApiResult<Value> {
    let tier = report["tier"].as_str().unwrap_or("").to_string();
    let total =
        report["total"].as_i64().or_else(|| report["scenarios"].as_array().map(|l| l.len() as i64)).unwrap_or(0);
    let failed = report["failed"].as_i64().unwrap_or(total);
    let passed = tier == "live" && total > 0 && failed == 0;
    let now = now_ms();
    s.store
        .db
        .lock()
        .unwrap()
        .execute(
            "INSERT INTO harness_eval_run (scope, version, sha256, tier, total, failed, passed, report, by, created_ms) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
            params![scope, version, sha, tier, total, failed, passed as i64, report.to_string(), by, now],
        )
        .map_err(db_err)?;
    s.store.audit(
        by,
        "ai.harness.eval",
        scope,
        &format!("v{version}: {tier} {}/{} passed", total - failed, total),
        now,
    );
    Ok(json!({"passed": passed, "tier": tier, "total": total, "failed": failed}))
}

/// Incidents a live eval replays, scenarios it runs at most, and what it may spend at most.
pub const EVAL_INCIDENTS: usize = 5;
pub const EVAL_MAX_SCENARIOS: usize = 8;
pub const EVAL_RESERVE_MICROS: u64 = 2_000_000;
/// An automatic eval of the same text is tried at most once per this long.
pub const EVAL_RETRY_MS: i64 = 86_400_000;

static EVALS_RUNNING: std::sync::Mutex<std::collections::BTreeSet<(String, i64)>> =
    std::sync::Mutex::new(std::collections::BTreeSet::new());

fn eval_running(scope: &str, version: i64) -> bool {
    EVALS_RUNNING.lock().unwrap().contains(&(scope.to_string(), version))
}

/// Who reads the agent's traces for an eval VSERV runs itself.
fn eval_reader() -> Principal {
    let mut perms = crate::perms::Perms::default();
    for x in ["view", "settings.manage", "incident.view"] {
        perms.set.insert(x.to_string());
    }
    Principal::user(AUTO_BY, "system", perms)
}

/// Runs a live (Tier 2) replay eval of `scope` v`version` through VPILOT: the latest incidents the
/// agent planned for are replayed on the task's model route with the proposed text added to the task
/// prompt, within the eval share of the daily budget. The report (or the error) is kept in
/// `harness_eval_run`.
pub async fn run_eval(s: &State, scope: &str, version: i64, by: &str) -> ApiResult<Value> {
    if !crate::ai::harness::may_evolve(scope) {
        return Err(err(StatusCode::FORBIDDEN, format!("{scope} does not evolve")));
    }
    let o = crate::ai::prompt_store::overlay_version(s, scope, version)
        .ok_or_else(|| err(StatusCode::NOT_FOUND, format!("no {scope} v{version}")))?;
    if !EVALS_RUNNING.lock().unwrap().insert((scope.to_string(), version)) {
        return Err(err(StatusCode::CONFLICT, format!("an eval of {scope} v{version} is already running")));
    }
    let result = eval_once(s, scope, version, &o.content).await;
    EVALS_RUNNING.lock().unwrap().remove(&(scope.to_string(), version));
    let report = match result {
        Ok(r) => r,
        Err(e) => json!({"tier": "error", "total": 0, "failed": 0, "error": e}),
    };
    store_report(s, scope, version, &o.sha256, &report, by)
}

async fn eval_once(s: &State, scope: &str, version: i64, addendum: &str) -> Result<Value, String> {
    let reader = eval_reader();
    let mut bundles = Vec::new();
    for iid in crate::incidents::agent::recent_agent_incidents(EVAL_INCIDENTS) {
        if let Ok((b, _)) = crate::incidents::replay::build(s, &reader, iid).await {
            bundles.push(b);
        }
    }
    if bundles.is_empty() {
        return Err("no incident the agent planned for to replay yet".into());
    }
    let req = vpilot::runs::RunEvalReq {
        bundles,
        task_addendum: addendum.to_string(),
        prompts: crate::ai::prompt_store::embedded_files(),
        task: if scope == "task:incident_form" { "incident_triage".into() } else { "incident_respond".into() },
        max_scenarios: EVAL_MAX_SCENARIOS,
        reserve_micros: EVAL_RESERVE_MICROS,
        ref_id: format!("{scope}@v{version}"),
    };
    let pool = crate::pilot_host::pool(s)?.clone();
    let raw = pool
        .call(
            virca_proto::pilot::method::RUN_EVAL,
            serde_json::to_string(&req).unwrap_or_default(),
            Some(std::time::Duration::from_secs(1800)),
        )
        .await
        .map_err(|e| format!("{}: {e}", crate::ai::profiles::AI_UNAVAILABLE))?;
    let v: Value = serde_json::from_str(&raw).map_err(|e| format!("bad VPILOT answer: {e}"))?;
    if let Some(e) = v["error"].as_str() {
        return Err(e.to_string());
    }
    Ok(v["report"].clone())
}

/// When automatic promotion is on: a live eval for each soft guide in shadow whose text has none yet
/// (tried at most once a day per text). Off, a person starts evals from the review queue.
pub async fn eval_tick(s: std::sync::Arc<State>) {
    if !crate::incidents::outcome::auto_promote_on() {
        return;
    }
    let now = now_ms();
    for (scope, version) in shadow_guides(&s) {
        let tried: bool = s
            .store
            .db
            .lock()
            .unwrap()
            .query_row(
                "SELECT COUNT(*) > 0 FROM harness_eval_run e JOIN ai_prompt_overlay o ON o.scope=e.scope AND o.version=e.version
                 WHERE e.scope=?1 AND e.version=?2 AND e.sha256=o.sha256 AND (e.passed=1 OR e.created_ms>=?3)",
                params![scope, version, now - EVAL_RETRY_MS],
                |r| r.get(0),
            )
            .unwrap_or(true);
        if !tried && !eval_running(&scope, version) {
            let _ = run_eval(&s, &scope, version, AUTO_BY).await;
        }
    }
}

/// `GET /api/ai/harness/evolution` (incident.view or ai.harness.view): the bundles, the proposals
/// waiting for review (with the active text they change), and every decided version (the timeline).
pub fn list(s: &State, p: &Principal) -> ApiResult<Value> {
    if !p.has("incident.view") && !p.has(crate::ai::harness::VIEW) {
        return Err(err(StatusCode::FORBIDDEN, "missing permission incident.view"));
    }
    // Candidate verdicts read the incidents store and may read this one: computed before locking it.
    let verdicts: std::collections::BTreeMap<(String, i64), Vec<Value>> = shadow_guides(s)
        .into_iter()
        .map(|(sc, v)| {
            let list = crate::incidents::outcome::candidate_verdicts(s, &sc, v);
            ((sc, v), list)
        })
        .collect();
    let db = s.store.db.lock().unwrap();
    let rows: Vec<Value> = db
        .prepare(
            "SELECT scope, version, content, sha256, by, ms, note, status, cases, base_version, decided_by, decided_ms
             FROM ai_prompt_overlay ORDER BY ms DESC LIMIT 300",
        )
        .and_then(|mut q| {
            q.query_map([], |r| {
                Ok(json!({"scope": r.get::<_, String>(0)?, "version": r.get::<_, i64>(1)?, "content": r.get::<_, String>(2)?,
                          "sha256": r.get::<_, String>(3)?, "by": r.get::<_, String>(4)?, "ms": r.get::<_, i64>(5)?,
                          "note": r.get::<_, String>(6)?, "status": r.get::<_, String>(7)?,
                          "cases": serde_json::from_str::<Value>(&r.get::<_, String>(8)?).unwrap_or(json!([])),
                          "base_version": r.get::<_, i64>(9)?, "decided_by": r.get::<_, String>(10)?, "decided_ms": r.get::<_, i64>(11)?}))
            })
            .map(|it| it.flatten().collect())
        })
        .unwrap_or_default();
    let evolving: Vec<Value> =
        rows.into_iter().filter(|r| crate::ai::harness::may_evolve(r["scope"].as_str().unwrap_or(""))).collect();
    let mut proposals = Vec::new();
    let mut timeline = Vec::new();
    for mut r in evolving {
        let scope = r["scope"].as_str().unwrap_or("").to_string();
        let base = r["base_version"].as_i64().unwrap_or(0);
        let evals: Vec<Value> = db
            .prepare("SELECT tier, total, failed, passed, by, created_ms, COALESCE(json_extract(report, '$.error'), '') FROM harness_eval_run WHERE scope=?1 AND version=?2 ORDER BY id DESC")
            .and_then(|mut q| {
                q.query_map(params![scope, r["version"].as_i64().unwrap_or(0)], |x| {
                    Ok(json!({"tier": x.get::<_, String>(0)?, "total": x.get::<_, i64>(1)?, "failed": x.get::<_, i64>(2)?,
                              "passed": x.get::<_, i64>(3)? == 1, "by": x.get::<_, String>(4)?, "created_ms": x.get::<_, i64>(5)?,
                              "error": x.get::<_, String>(6)?}))
                })
                .map(|it| it.flatten().collect())
            })
            .unwrap_or_default();
        r["evals"] = json!(evals);
        r["eval_running"] = json!(eval_running(&scope, r["version"].as_i64().unwrap_or(0)));
        if let Some(verdicts) = verdicts.get(&(scope.clone(), r["version"].as_i64().unwrap_or(0))) {
            let (judged, better, worse, harmful) = tally(verdicts);
            r["candidates"] = json!({"runs": verdicts.len(), "judged": judged, "better": better, "worse": worse, "harmful": harmful,
                                     "list": verdicts.iter().take(20).collect::<Vec<_>>()});
        }
        if matches!(r["status"].as_str(), Some("proposed" | "shadow")) {
            r["base_content"] = json!(db
                .query_row(
                    "SELECT content FROM ai_prompt_overlay WHERE scope=?1 AND version=?2",
                    params![scope, base],
                    |x| x.get::<_, String>(0)
                )
                .unwrap_or_default());
            proposals.push(r);
        } else {
            timeline.push(r);
        }
    }
    drop(db);
    Ok(json!({"bundles": crate::ai::harness::bundles(), "proposals": proposals, "timeline": timeline,
              "reflection": crate::incidents::agent::reflection_status(),
              "can_approve": p.has(APPROVE_PERM), "can_manage": p.has("settings.manage"), "max_diff_bytes": MAX_DIFF_BYTES}))
}

#[derive(Deserialize)]
pub struct ProposeBody {
    pub content: String,
    #[serde(default)]
    pub note: String,
    #[serde(default)]
    pub cases: Vec<i64>,
}

#[derive(Deserialize, Default)]
pub struct ActBody {
    #[serde(default)]
    pub note: String,
}

pub fn routes() -> Router<Arc<State>> {
    type S = AxState<Arc<State>>;
    Router::new()
        .route(
            "/api/ai/harness/evolution",
            get(|AxState(s): S, a: Auth| async move { list(&s, &(&a).into()).map(Json) }),
        )
        .route(
            "/api/ai/harness/eval-runs",
            post(|AxState(s): S, a: Auth, Json(b): Json<EvalBody>| async move {
                submit_eval(&s, &(&a).into(), &b).map(Json)
            }),
        )
        .route(
            "/api/ai/harness/proposals/:scope",
            post(|AxState(s): S, a: Auth, Path(scope): Path<String>, Json(b): Json<ProposeBody>| async move {
                let p: Principal = (&a).into();
                p.need("settings.manage")?;
                propose(&s, &p.who(), &scope, &b.content, &b.note, &b.cases).map(|v| Json(json!({"version": v})))
            }),
        )
        .route(
            "/api/ai/harness/proposals/:scope/:version/eval",
            post(|AxState(s): S, a: Auth, Path((scope, version)): Path<(String, i64)>| async move {
                let p: Principal = (&a).into();
                p.need("settings.manage")?;
                if !crate::ai::harness::may_evolve(&scope) {
                    return Err(err(StatusCode::FORBIDDEN, format!("{scope} does not evolve")));
                }
                if eval_running(&scope, version) {
                    return Err(err(StatusCode::CONFLICT, format!("an eval of {scope} v{version} is already running")));
                }
                let who = p.who();
                tokio::spawn(async move {
                    let _ = run_eval(&s, &scope, version, &who).await;
                });
                Ok(Json(json!({"started": true, "note": "the result shows under Eval when it finishes"})))
            }),
        )
        .route(
            "/api/ai/harness/proposals/:scope/:version/:action",
            post(
                |AxState(s): S,
                 a: Auth,
                 Path((scope, version, action)): Path<(String, i64, String)>,
                 Json(b): Json<ActBody>| async move {
                    act(&s, &(&a).into(), &scope, version, &action, &b.note).map(Json)
                },
            ),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(tier: &str, total: i64, failed: i64) -> Value {
        json!({"tier": tier, "total": total, "failed": failed, "scenarios": []})
    }

    #[test]
    fn automatic_promotion_needs_the_switch_an_eval_enough_better_incidents_and_nothing_worse_or_harmful() {
        let v = |verdicts: &[&str]| -> Vec<Value> { verdicts.iter().map(|x| json!({"verdict": x})).collect() };
        let good = v(&["better", "same", "same", "neutral", "better", "pending"]);
        assert!(auto_promotable(&good, true, true).is_ok());
        assert!(auto_promotable(&good, true, false).unwrap_err().contains("off"), "off by default");
        assert!(auto_promotable(&good, false, true).unwrap_err().contains("eval"));
        assert!(auto_promotable(&v(&["better", "same", "same", "same", "harmful"]), true, true)
            .unwrap_err()
            .contains("harmful"));
        assert!(auto_promotable(&v(&["better", "same", "same", "same", "worse"]), true, true)
            .unwrap_err()
            .contains("worse"));
        assert!(auto_promotable(&v(&["same", "same", "same", "same", "same"]), true, true).is_err(), "no better one");
        assert!(auto_promotable(&v(&["better", "same", "pending", "pending", "pending"]), true, true)
            .unwrap_err()
            .contains("judged"));
    }

    #[test]
    fn a_promotion_is_rolled_back_when_the_average_score_drops() {
        assert_eq!(score_dropped(&[1, 1, 1, 1, 1], &[3, 3, 3, 3, 3]), Some((1.0, 3.0)));
        assert_eq!(score_dropped(&[3, 2, 3, 3, 3], &[3, 3, 3, 3, 3]), None, "within the margin");
        assert_eq!(score_dropped(&[-5, -5], &[3, 3, 3, 3, 3]), None, "too few incidents after");
    }

    #[test]
    fn a_proposal_goes_through_eval_and_a_persons_approval_before_it_runs_and_can_be_rolled_back() {
        let s = State::for_test();
        let admin = Principal::for_test(&s, "boss", "admin", false);
        let ops = Principal::for_test(&s, "oscar", "operator", false);
        let scope = "incident_guide:global";
        crate::ai::prompt_store::put_overlay(&s, &admin, scope, "Lead with the likely cause.", "").unwrap();
        // Only evolving bundles take proposals; never the AI approver's policy or the site policy.
        assert!(propose(&s, "agent", "task:approve_work:boss_ai", "x", "", &[]).is_err());
        assert!(propose(&s, "agent", "site_policy", "x", "", &[]).is_err());
        assert!(propose(&s, "agent", scope, "Lead with the likely cause.", "", &[]).is_err(), "no change");
        assert!(propose(&s, "agent", scope, &"x".repeat(MAX_DIFF_BYTES + 100), "", &[]).is_err(), "too big a change");
        let v = propose(
            &s,
            "incident agent",
            scope,
            "Lead with the likely cause. Name the failing host first.",
            "cases 3, 5",
            &[3, 5],
        )
        .unwrap();
        assert_eq!(crate::ai::prompt_store::latest_overlay(&s, scope).unwrap().version, 1, "a proposal does not run");
        assert!(act(&s, &ops, scope, v, "promote", "").is_err(), "needs ai.harness.approve");
        act(&s, &admin, scope, v, "shadow", "").unwrap();
        let e = act(&s, &admin, scope, v, "promote", "").unwrap_err();
        assert!(format!("{e:?}").contains("no passing live replay eval"), "{e:?}");
        let b = |r: Value| EvalBody { scope: scope.into(), version: v, report: r };
        assert_eq!(
            submit_eval(&s, &admin, &b(report("replay", 4, 0))).unwrap()["passed"],
            false,
            "Tier 1 is not the gate"
        );
        assert_eq!(submit_eval(&s, &admin, &b(report("live", 4, 1))).unwrap()["passed"], false);
        assert_eq!(submit_eval(&s, &admin, &b(json!({"report": report("live", 4, 0)}))).unwrap()["passed"], true);
        let r = act(&s, &admin, scope, v, "promote", "better on 4 replays").unwrap();
        assert_eq!((r["status"].clone(), r["active_version"].clone()), (json!("active"), json!(v)));
        assert!(crate::ai::prompt_store::latest_overlay(&s, scope).unwrap().content.contains("failing host"));
        // Rolled back: the version before it runs again.
        let r = act(&s, &admin, scope, v, "rollback", "score dropped").unwrap();
        assert_eq!(r["active_version"], 1);
        assert!(act(&s, &admin, scope, v, "promote", "").is_err(), "a rolled back version is done");
        let l = list(&s, &admin).unwrap();
        assert_eq!(l["proposals"].as_array().unwrap().len(), 0);
        assert!(l["timeline"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x["status"] == "rolled_back" && x["cases"] == json!([3, 5])));
        assert_eq!(l["bundles"].as_array().unwrap().iter().find(|b| b["id"] == "approver").unwrap()["evolves"], false);
        // A proposal cannot be reverted to (that would skip the gate).
        let v3 = propose(&s, "incident agent", scope, "Lead with the cause!", "", &[]).unwrap();
        assert!(crate::ai::prompt_store::revert_overlay(&s, &admin, scope, v3, "").is_err());
        act(&s, &admin, scope, v3, "reject", "").unwrap();
        // A rejected one never runs.
        let v2 = propose(&s, "incident agent", scope, "Lead with the cause.", "", &[]).unwrap();
        act(&s, &admin, scope, v2, "reject", "").unwrap();
        assert_eq!(crate::ai::prompt_store::latest_overlay(&s, scope).unwrap().version, 1);
    }
}
