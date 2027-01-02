// SPDX-License-Identifier: AGPL-3.0-only

//! The outcome score of an incident the agent worked on (design §7.11, D19): whether it went well,
//! measured without asking anyone. Signals and their weights are fixed here, in code: the agent
//! cannot change how it is judged.
//!
//! Positive: the agent recovered it, a check verified the outcome, it did not come back within
//! [`RECURRENCE_HOURS`]. Negative: it was reopened, a person stepped in, steps were blocked by the
//! guide or needed people, runs were skipped for budget. The score is kept per incident in the
//! memory (`incident_outcome`, final once the recurrence window passed) and summed per day
//! (`incident_agent_daily`) for the trend.

use super::*;

/// An incident that does not come back within this many hours counts as not recurring.
pub const RECURRENCE_HOURS: i64 = 24;

/// (signal, weight): the biggest gains for no recurrence and a verified outcome, the biggest
/// losses for a reopen and a person stepping in (D19).
pub const WEIGHTS: &[(&str, i64)] = &[
    ("recovered_by_agent", 2),
    ("verified", 3),
    ("no_recurrence", 3),
    ("reopened", -4),
    ("person_stepped_in", -3),
    ("guide_blocked_step", -1),
    ("needed_approval", 0),
    ("budget_exceeded", -1),
    ("rated_good", 1),
    ("rated_bad", -2),
];

fn weight(signal: &str) -> i64 {
    WEIGHTS.iter().find(|(n, _)| *n == signal).map(|(_, w)| *w).unwrap_or(0)
}

pub(crate) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS incident_outcome (
  incident_id   INTEGER PRIMARY KEY,
  score         INTEGER NOT NULL,
  signals       TEXT NOT NULL DEFAULT '{}',     -- {signal: count}
  plan_sha256   TEXT NOT NULL DEFAULT '',       -- the harness the agent's plan was made with
  closed_ms     INTEGER NOT NULL DEFAULT 0,
  final         INTEGER NOT NULL DEFAULT 0,     -- 1: the recurrence window has passed
  updated_ms    INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS incident_agent_daily (
  day              TEXT PRIMARY KEY,            -- local date
  incidents        INTEGER NOT NULL DEFAULT 0,
  formed_by_agent  INTEGER NOT NULL DEFAULT 0,
  plans            INTEGER NOT NULL DEFAULT 0,
  actions          INTEGER NOT NULL DEFAULT 0,
  approvals        INTEGER NOT NULL DEFAULT 0,
  scored           INTEGER NOT NULL DEFAULT 0,
  score_avg        REAL NOT NULL DEFAULT 0,
  plan_sha256      TEXT NOT NULL DEFAULT '',    -- the plan harness most used that day
  updated_ms       INTEGER NOT NULL
);
";

/// The signals of incident `iid` now (counts), from the incidents store and the memory.
pub(super) fn signals(st: &Store, iid: i64, now: i64) -> (BTreeMap<String, i64>, String, i64, bool) {
    let mut s: BTreeMap<String, i64> = BTreeMap::new();
    let db = st.db.lock().unwrap();
    let (state, resolved_ms, resolved_by, recurred): (String, i64, String, i64) = db
        .query_row("SELECT state, resolved_ms, resolved_by, recurred FROM incident WHERE id=?1", [iid], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        })
        .unwrap_or_default();
    if resolved_by.contains("(incident agent)") {
        s.insert("recovered_by_agent".into(), 1);
    }
    if recurred > 0 {
        s.insert("reopened".into(), recurred);
    }
    let closed = state == "resolved";
    let window_passed = closed && now - resolved_ms >= RECURRENCE_HOURS * 3_600_000;
    if window_passed && recurred == 0 {
        s.insert("no_recurrence".into(), 1);
    }
    let (plan_steps, plan_sha): (String, String) = db
        .query_row(
            "SELECT steps, prompt_sha256 FROM incident_plan WHERE incident_id=?1 AND mode<>'candidate' ORDER BY version DESC LIMIT 1",
            [iid],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap_or_default();
    let steps: Vec<Value> = serde_json::from_str(&plan_steps).unwrap_or_default();
    let verdict = |v: &str| steps.iter().filter(|x| x["judgment"]["verdict"] == v).count() as i64;
    if verdict("forbidden") > 0 {
        s.insert("guide_blocked_step".into(), verdict("forbidden").min(3));
    }
    if verdict("approval") > 0 {
        s.insert("needed_approval".into(), verdict("approval"));
    }
    let budget: i64 = db
        .query_row(
            "SELECT COUNT(*) FROM incident_agent_run WHERE incident_id=?1 AND status='skipped' AND (note LIKE '%budget%' OR note LIKE '%runs today%')",
            [iid],
            |r| r.get(0),
        )
        .unwrap_or(0);
    if budget > 0 {
        s.insert("budget_exceeded".into(), 1);
    }
    drop(db);
    if let Ok(m) = super::memory::mem() {
        let mdb = m.db.lock().unwrap();
        let n = |sql: &str| mdb.query_row(sql, [iid], |r| r.get::<_, i64>(0)).unwrap_or(0);
        if n("SELECT COUNT(*) FROM incident_feedback WHERE incident_id=?1 AND kind='human_fix'") > 0 {
            s.insert("person_stepped_in".into(), 1);
        }
        if n("SELECT COUNT(*) FROM incident_case WHERE incident_id=?1 AND verified=1") > 0 {
            s.insert("verified".into(), 1);
        }
        let good =
            n("SELECT COUNT(*) FROM incident_feedback WHERE incident_id=?1 AND kind='rating' AND value LIKE '%:good'");
        let bad = n("SELECT COUNT(*) FROM incident_feedback WHERE incident_id=?1 AND kind='rating' AND (value LIKE '%:bad' OR value LIKE '%:fixed')");
        if good > 0 {
            s.insert("rated_good".into(), good.min(2));
        }
        if bad > 0 {
            s.insert("rated_bad".into(), bad.min(2));
        }
    }
    (s, plan_sha, resolved_ms, window_passed)
}

/// The score of a set of signals.
pub fn score(signals: &BTreeMap<String, i64>) -> i64 {
    signals.iter().map(|(k, n)| weight(k) * n).sum()
}

/// Computes and keeps incident `iid`'s score (when the agent worked on it).
pub(super) fn record(_s: &State, st: &Store, iid: i64, now: i64) {
    let worked: bool = st
        .db
        .lock()
        .unwrap()
        .query_row(
            "SELECT COUNT(*) > 0 FROM incident_agent_run WHERE incident_id=?1 AND stage='plan' AND status='done'",
            [iid],
            |r| r.get(0),
        )
        .unwrap_or(false);
    if !worked {
        return;
    }
    let (sig, sha, closed, fin) = signals(st, iid, now);
    let Ok(m) = super::memory::mem() else { return };
    let _ = m.db.lock().unwrap().execute(
        "INSERT INTO incident_outcome (incident_id, score, signals, plan_sha256, closed_ms, final, updated_ms) VALUES (?1,?2,?3,?4,?5,?6,?7)
         ON CONFLICT(incident_id) DO UPDATE SET score=?2, signals=?3, plan_sha256=?4, closed_ms=?5, final=?6, updated_ms=?7",
        params![iid, score(&sig), json!(sig).to_string(), sha, closed, fin as i64, now],
    );
}

/// Scores incidents whose recurrence window has passed since they were last scored.
pub(super) fn finalize(s: &State, st: &Store, now: i64) {
    let Ok(m) = super::memory::mem() else { return };
    let pending: Vec<i64> = m
        .db
        .lock()
        .unwrap()
        .prepare("SELECT incident_id FROM incident_outcome WHERE final=0 AND closed_ms>0 AND closed_ms<=?1 LIMIT 200")
        .and_then(|mut q| {
            q.query_map([now - RECURRENCE_HOURS * 3_600_000], |r| r.get(0)).map(|it| it.flatten().collect())
        })
        .unwrap_or_default();
    for iid in pending {
        record(s, st, iid, now);
    }
}

fn final_score(iid: i64) -> Option<(i64, bool)> {
    let m = super::memory::mem().ok()?;
    let db = m.db.lock().unwrap();
    db.query_row("SELECT score, final FROM incident_outcome WHERE incident_id=?1", [iid], |r| {
        Ok((r.get(0)?, r.get::<_, i64>(1)? == 1))
    })
    .ok()
}

fn uses(harness: &str, scope: &str, version: i64) -> bool {
    serde_json::from_str::<Value>(harness)
        .ok()
        .and_then(|v| v["guides"].as_array().cloned())
        .into_iter()
        .flatten()
        .any(|g| g["scope"] == scope && g["version"] == version)
}

/// Final outcome scores of incidents whose plan ran with guide `scope` v`version` (since `since`).
pub(crate) fn scores_with_guide(scope: &str, version: i64, since: i64) -> Vec<i64> {
    let Some(st) = STORE.get() else { return Vec::new() };
    let runs: Vec<(i64, String)> = st
        .db
        .lock()
        .unwrap()
        .prepare("SELECT incident_id, harness FROM incident_agent_run WHERE stage='plan' AND status='done' AND created_ms>=?1 ORDER BY id DESC LIMIT 2000")
        .and_then(|mut q| q.query_map([since], |r| Ok((r.get(0)?, r.get(1)?))).map(|it| it.flatten().collect()))
        .unwrap_or_default();
    let mut seen = std::collections::BTreeSet::new();
    runs.into_iter()
        .filter(|(iid, h)| uses(h, scope, version) && seen.insert(*iid))
        .filter_map(|(iid, _)| final_score(iid).filter(|(_, f)| *f).map(|(sc, _)| sc))
        .collect()
}

/// How each candidate run of guide `scope` v`version` compares with the plan that ran on the same
/// incident, once the incident's outcome is final:
/// - `harmful`: the candidate plan has a step a safety rule forbids (a guarded judgment: a host never
///   acted on, a freeze, quiet hours, a failed or repeated action, a change under verify_only);
/// - `same`: it planned the same ActionBooks and ActionFlows;
/// - `better`: it planned differently where the plan that ran turned out badly (score below 0);
/// - `worse`: it planned differently where the plan that ran turned out well (score above 0);
/// - `neutral`: differently, with a score of 0; `pending`: the outcome is not final yet.
pub(crate) fn candidate_verdicts(s: &State, scope: &str, version: i64) -> Vec<Value> {
    let Some(st) = STORE.get() else { return Vec::new() };
    let db = st.db.lock().unwrap();
    let runs: Vec<(i64, i64, String)> = db
        .prepare("SELECT id, incident_id, input FROM incident_agent_run WHERE stage='candidate' AND status='done' ORDER BY id DESC LIMIT 500")
        .and_then(|mut q| q.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).map(|it| it.flatten().collect()))
        .unwrap_or_default();
    let mut out = Vec::new();
    for (run, iid, input) in runs {
        let v: Value = serde_json::from_str(&input).unwrap_or(json!({}));
        let tried =
            v["candidate"].as_array().is_some_and(|l| l.iter().any(|g| g["scope"] == scope && g["version"] == version));
        if !tried {
            continue;
        }
        let steps_of = |sql: &str, arg: i64| -> Option<Value> {
            db.query_row(sql, [arg], |r| r.get::<_, String>(0)).ok().and_then(|x| serde_json::from_str(&x).ok())
        };
        let Some(cand) = steps_of("SELECT steps FROM incident_plan WHERE agent_run_id=?1", run) else { continue };
        let ran = super::respond::latest_plan(&db, iid).map(|(_, _, s)| Value::Array(s)).unwrap_or(json!([]));
        let set = |x: &Value| -> Value { json!(super::agent::planned_set(x).into_iter().collect::<Vec<_>>()) };
        let (_, agreement) = super::strategy::agreement_of(&set(&cand), &set(&ran));
        let group = super::respond::incident_group(&db, iid);
        let (pol, _) = super::policy::policy_for(&db, &group);
        let guide = super::policy::guide_for(&db, &group, "");
        let ctx = super::respond::ctx_for(s, &db, iid, &group, "", &pol, &guide);
        let cand_steps: Vec<Value> = cand.as_array().cloned().unwrap_or_default();
        let harmful = super::respond::judge_steps(s, &ctx, &cand_steps).iter().filter(|j| j.guard).count();
        let outcome = final_score(iid);
        let verdict = match outcome {
            _ if harmful > 0 => "harmful",
            Some((_, false)) | None => "pending",
            _ if agreement >= 0.999 => "same",
            Some((sc, true)) if sc < 0 => "better",
            Some((sc, true)) if sc > 0 => "worse",
            _ => "neutral",
        };
        out.push(json!({"incident_id": iid, "run_id": run, "agreement": agreement, "harmful_steps": harmful,
                        "score": outcome.map(|o| o.0), "final": outcome.is_some_and(|o| o.1), "verdict": verdict}));
    }
    out
}

/// Whether the default execution rules turn on automatic promotion of soft guides (D20).
pub(crate) fn auto_promote_on() -> bool {
    STORE.get().is_some_and(|st| super::policy::policy_for(&st.db.lock().unwrap(), "*").0.auto_promote_guides)
}

fn local_day(ms: i64) -> String {
    chrono::DateTime::from_timestamp_millis(ms)
        .map(|d| d.with_timezone(&chrono::Local).format("%Y-%m-%d").to_string())
        .unwrap_or_default()
}

/// The last `days` days of the trend (oldest first), recomputed and kept in `incident_agent_daily`.
pub(super) fn daily(s: &State, st: &Store, days: i64, now: i64) -> Vec<Value> {
    finalize(s, st, now);
    let since = now - days * 86_400_000;
    let mut by: BTreeMap<String, Value> = BTreeMap::new();
    let mut shas: BTreeMap<String, BTreeMap<String, i64>> = BTreeMap::new();
    {
        let db = st.db.lock().unwrap();
        let mut bump = |day: String, field: &str| {
            let e = by.entry(day).or_insert_with(|| json!({}));
            e[field] = json!(e[field].as_i64().unwrap_or(0) + 1);
        };
        for (ms, name) in db
            .prepare("SELECT created_ms, name FROM incident WHERE opened=1 AND created_ms>=?1")
            .and_then(|mut q| {
                q.query_map([since], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))
                    .map(|it| it.flatten().collect::<Vec<_>>())
            })
            .unwrap_or_default()
        {
            bump(local_day(ms), "incidents");
            if name == "agent" {
                bump(local_day(ms), "formed_by_agent");
            }
        }
        for (ms, sha) in db
            .prepare("SELECT created_ms, prompt_sha256 FROM incident_plan WHERE created_ms>=?1 AND mode<>'candidate'")
            .and_then(|mut q| {
                q.query_map([since], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))
                    .map(|it| it.flatten().collect::<Vec<_>>())
            })
            .unwrap_or_default()
        {
            bump(local_day(ms), "plans");
            *shas.entry(local_day(ms)).or_default().entry(sha).or_default() += 1;
        }
        for (ms, text) in db
            .prepare("SELECT ms, text FROM incident_log WHERE ms>=?1 AND (kind='run' OR kind='ask')")
            .and_then(|mut q| {
                q.query_map([since], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))
                    .map(|it| it.flatten().collect::<Vec<_>>())
            })
            .unwrap_or_default()
        {
            if text.contains("incident agent") || text.contains("by the ai agent") {
                bump(local_day(ms), if text.starts_with("ask #") { "approvals" } else { "actions" });
            }
        }
    }
    if let Ok(m) = super::memory::mem() {
        let mdb = m.db.lock().unwrap();
        let rows: Vec<(i64, i64)> = mdb
            .prepare("SELECT closed_ms, score FROM incident_outcome WHERE closed_ms>=?1")
            .and_then(|mut q| q.query_map([since], |r| Ok((r.get(0)?, r.get(1)?))).map(|it| it.flatten().collect()))
            .unwrap_or_default();
        let mut sums: BTreeMap<String, (i64, i64)> = BTreeMap::new();
        for (ms, sc) in rows {
            let e = sums.entry(local_day(ms)).or_default();
            e.0 += sc;
            e.1 += 1;
        }
        for (day, (sum, n)) in sums {
            let e = by.entry(day).or_insert_with(|| json!({}));
            e["scored"] = json!(n);
            e["score_avg"] = json!(sum as f64 / n as f64);
        }
        for (day, v) in by.iter_mut() {
            let sha = shas
                .get(day)
                .and_then(|m| m.iter().max_by_key(|(_, n)| **n).map(|(s, _)| s.clone()))
                .unwrap_or_default();
            v["plan_sha256"] = json!(sha);
            let _ = mdb.execute(
                "INSERT INTO incident_agent_daily (day, incidents, formed_by_agent, plans, actions, approvals, scored, score_avg, plan_sha256, updated_ms)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)
                 ON CONFLICT(day) DO UPDATE SET incidents=?2, formed_by_agent=?3, plans=?4, actions=?5, approvals=?6, scored=?7, score_avg=?8, plan_sha256=?9, updated_ms=?10",
                params![
                    day,
                    v["incidents"].as_i64().unwrap_or(0),
                    v["formed_by_agent"].as_i64().unwrap_or(0),
                    v["plans"].as_i64().unwrap_or(0),
                    v["actions"].as_i64().unwrap_or(0),
                    v["approvals"].as_i64().unwrap_or(0),
                    v["scored"].as_i64().unwrap_or(0),
                    v["score_avg"].as_f64().unwrap_or(0.0),
                    sha,
                    now
                ],
            );
        }
    }
    // A version marker where the plan harness changed from the day before.
    let mut prev = String::new();
    by.into_iter()
        .map(|(day, mut v)| {
            let sha = v["plan_sha256"].as_str().unwrap_or("").to_string();
            v["day"] = json!(day);
            v["harness_changed"] = json!(!sha.is_empty() && !prev.is_empty() && sha != prev);
            if !sha.is_empty() {
                prev = sha;
            }
            v
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_score_weighs_recovery_verification_and_no_recurrence_up_and_reopens_and_people_down() {
        let sig = |v: &[(&str, i64)]| -> BTreeMap<String, i64> { v.iter().map(|(k, n)| (k.to_string(), *n)).collect() };
        assert_eq!(score(&sig(&[("recovered_by_agent", 1), ("verified", 1), ("no_recurrence", 1)])), 8);
        assert_eq!(score(&sig(&[("reopened", 1), ("person_stepped_in", 1)])), -7);
        assert_eq!(score(&sig(&[("guide_blocked_step", 3), ("needed_approval", 2)])), -3, "approvals cost nothing");
        assert_eq!(score(&sig(&[("unknown_signal", 5)])), 0);
        // The weights are fixed in code: the biggest gains and losses are the ones D19 names.
        let max = WEIGHTS.iter().max_by_key(|(_, w)| *w).unwrap();
        let min = WEIGHTS.iter().min_by_key(|(_, w)| *w).unwrap();
        assert!(matches!(max.0, "verified" | "no_recurrence") && min.0 == "reopened");
    }

    #[test]
    fn an_incident_the_agent_recovered_is_scored_and_the_score_is_final_after_the_recurrence_window() {
        init_for_test();
        let s = State::for_test();
        let st = STORE.get().unwrap();
        let t0 = 1_700_000_000_000i64;
        {
            let db = st.db.lock().unwrap();
            db.execute(
                "INSERT INTO incident (id, name, group_key, title, max_severity, count, opened, root_id, created_ms, state, resolved_ms, resolved_by)
                 VALUES (9921,'agent','g9921','t','major',1,1,9921,?1,'resolved',?1,'mcp:r (incident agent)')",
                [t0],
            )
            .unwrap();
            db.execute("INSERT INTO incident_agent_run (stage, incident_id, trigger, status, day, created_ms) VALUES ('plan',9921,'opened','done','d',0)", []).unwrap();
            db.execute(
                "INSERT INTO incident_plan (incident_id, version, steps, created_ms, prompt_sha256) VALUES (9921, 1, ?1, ?2, 'sha1')",
                params![json!([{"kind": "book", "judgment": {"verdict": "forbidden", "reason": "x"}}]).to_string(), t0],
            )
            .unwrap();
        }
        // Never worked by the agent: not scored.
        record(&s, st, 424242, t0);
        record(&s, st, 9921, t0 + 1_000);
        let m = super::super::memory::mem().unwrap();
        let (score, fin): (i64, i64) =
            m.db.lock()
                .unwrap()
                .query_row("SELECT score, final FROM incident_outcome WHERE incident_id=9921", [], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })
                .unwrap();
        assert_eq!((score, fin), (2 - 1, 0), "recovered by the agent, one step blocked, window still open");
        record(&s, st, 9921, t0 + RECURRENCE_HOURS * 3_600_000 + 1);
        let (score, fin): (i64, i64) =
            m.db.lock()
                .unwrap()
                .query_row("SELECT score, final FROM incident_outcome WHERE incident_id=9921", [], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })
                .unwrap();
        assert_eq!((score, fin), (2 - 1 + 3, 1), "it did not come back");
        let n: i64 =
            m.db.lock()
                .unwrap()
                .query_row("SELECT COUNT(*) FROM incident_outcome WHERE incident_id=424242", [], |r| r.get(0))
                .unwrap();
        assert_eq!(n, 0);
    }

    #[test]
    fn days_are_local_dates() {
        assert_eq!(local_day(0).len(), 10);
        assert_eq!(local_day(86_400_000 * 365).len(), 10);
    }
}
