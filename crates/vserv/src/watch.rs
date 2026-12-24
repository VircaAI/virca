// SPDX-License-Identifier: AGPL-3.0-only
//! Watchers: what an AI schedule (`kind = "ask"`, a prompt job) saw on each run.
//!
//! A run of an AI schedule reports its observation once with the MCP tool `report_observation`:
//! an overall status, a short summary and findings, each with a stable `key` naming the problem
//! (`kind:target:host`). The next run of the schedule reads the last few observations, and the key
//! set (with severities) is what later runs are compared against.

use axum::http::StatusCode;
use rusqlite::params;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use virca_proto::now_ms;

use crate::api::{err, ApiResult};
use crate::registry::State;

pub const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS schedule_observation (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  schedule_id  TEXT NOT NULL,
  ask_id       INTEGER NOT NULL,
  at_ms        INTEGER NOT NULL,
  status       TEXT NOT NULL,      -- ok | notice | warning | critical
  summary      TEXT NOT NULL,
  findings     TEXT NOT NULL,      -- JSON array of findings
  fingerprint  TEXT NOT NULL,      -- sha256 of the sorted key:severity list
  UNIQUE (ask_id)
);
CREATE INDEX IF NOT EXISTS schedule_observation_by_schedule ON schedule_observation(schedule_id, id);
";

/// Observations kept per schedule; older ones are dropped when a new one is stored.
pub const KEEP_PER_SCHEDULE: i64 = 200;
const MAX_FINDINGS: usize = 50;
const MAX_SUMMARY: usize = 2_000;
const MAX_TEXT: usize = 500;
const MAX_KEY: usize = 200;
pub const LEVELS: &[&str] = &["ok", "notice", "warning", "critical"];

pub fn level_rank(l: &str) -> usize {
    LEVELS.iter().position(|x| *x == l).unwrap_or(0)
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Finding {
    pub key: String,
    pub severity: String,
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub text: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Observation {
    pub id: i64,
    pub schedule_id: String,
    pub ask_id: i64,
    pub at_ms: i64,
    pub status: String,
    pub summary: String,
    pub findings: Vec<Finding>,
    pub fingerprint: String,
}

fn cut(s: &str, max: usize) -> String {
    let s = s.trim();
    if s.len() <= max {
        return s.to_string();
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

pub fn fingerprint(findings: &[Finding]) -> String {
    use sha2::{Digest, Sha256};
    let mut keys: Vec<String> = findings.iter().map(|f| format!("{}:{}", f.key, f.severity)).collect();
    keys.sort();
    keys.dedup();
    hex::encode(Sha256::digest(keys.join("\n").as_bytes()))
}

/// Checks and normalizes what a run reported: known levels, bounded sizes, one finding per key
/// (the most severe wins), and an overall status no lower than its worst finding.
fn parse(a: &Value) -> ApiResult<(String, String, Vec<Finding>)> {
    let bad = |m: &str| err(StatusCode::BAD_REQUEST, m.to_string());
    let status = a.get("status").and_then(Value::as_str).unwrap_or("").trim().to_string();
    if !LEVELS.contains(&status.as_str()) {
        return Err(bad("status is ok, notice, warning or critical"));
    }
    let summary = cut(a.get("summary").and_then(Value::as_str).unwrap_or(""), MAX_SUMMARY);
    if summary.is_empty() {
        return Err(bad("summary required: one or two sentences"));
    }
    let raw = match a.get("findings") {
        None | Some(Value::Null) => vec![],
        Some(Value::Array(v)) => v.clone(),
        Some(_) => return Err(bad("findings must be an array")),
    };
    if raw.len() > MAX_FINDINGS {
        return Err(bad(&format!("at most {MAX_FINDINGS} findings; group similar ones under one key")));
    }
    let mut out: Vec<Finding> = Vec::new();
    for f in raw {
        let mut f: Finding =
            serde_json::from_value(f).map_err(|e| bad(&format!("a finding needs key and severity: {e}")))?;
        f.key = cut(&f.key, MAX_KEY);
        f.severity = f.severity.trim().to_string();
        f.host = cut(&f.host, MAX_KEY);
        f.text = cut(&f.text, MAX_TEXT);
        if f.key.is_empty() {
            return Err(bad("a finding needs a key such as disk:/var:web-1"));
        }
        if !LEVELS.contains(&f.severity.as_str()) || f.severity == "ok" {
            return Err(bad("a finding's severity is notice, warning or critical"));
        }
        match out.iter_mut().find(|o| o.key == f.key) {
            Some(o) if level_rank(&f.severity) > level_rank(&o.severity) => *o = f,
            Some(_) => {}
            None => out.push(f),
        }
    }
    let worst = out.iter().map(|f| level_rank(&f.severity)).max().unwrap_or(0);
    let status = LEVELS[level_rank(&status).max(worst)].to_string();
    Ok((status, summary, out))
}

/// The schedule an Ask was fired for, if it was fired by an AI schedule.
pub fn schedule_of(i: &crate::ask::Ask) -> Option<String> {
    if !i.source.starts_with("schedule:") {
        return None;
    }
    i.payload.get("schedule_id").and_then(Value::as_str).filter(|x| !x.is_empty()).map(String::from)
}

/// Stores a run's observation (one per run: a second report replaces the first).
pub fn record(s: &State, schedule_id: &str, ask_id: i64, a: &Value) -> ApiResult<Observation> {
    let (status, summary, findings) = parse(a)?;
    let fp = fingerprint(&findings);
    let now = now_ms();
    let db = s.store.db.lock().unwrap();
    db.execute(
        "INSERT INTO schedule_observation (schedule_id, ask_id, at_ms, status, summary, findings, fingerprint)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT(ask_id) DO UPDATE SET at_ms=?3, status=?4, summary=?5, findings=?6, fingerprint=?7",
        params![schedule_id, ask_id, now, status, summary, serde_json::to_string(&findings).unwrap_or_default(), fp],
    )
    .map_err(anyhow::Error::from)?;
    db.execute(
        "DELETE FROM schedule_observation WHERE schedule_id=?1 AND id NOT IN
           (SELECT id FROM schedule_observation WHERE schedule_id=?1 ORDER BY id DESC LIMIT ?2)",
        params![schedule_id, KEEP_PER_SCHEDULE],
    )
    .map_err(anyhow::Error::from)?;
    let id = db
        .query_row("SELECT id FROM schedule_observation WHERE ask_id=?1", [ask_id], |r| r.get(0))
        .map_err(anyhow::Error::from)?;
    Ok(Observation {
        id,
        schedule_id: schedule_id.into(),
        ask_id,
        at_ms: now,
        status,
        summary,
        findings,
        fingerprint: fp,
    })
}

/// The newest observations of a schedule, newest first; `before_ask` leaves out that run and later.
pub fn recent(s: &State, schedule_id: &str, limit: i64) -> anyhow::Result<Vec<Observation>> {
    let db = s.store.db.lock().unwrap();
    let mut st = db.prepare(
        "SELECT id, schedule_id, ask_id, at_ms, status, summary, findings, fingerprint
         FROM schedule_observation WHERE schedule_id=?1 ORDER BY id DESC LIMIT ?2",
    )?;
    let rows = st.query_map(params![schedule_id, limit], |r| {
        Ok(Observation {
            id: r.get(0)?,
            schedule_id: r.get(1)?,
            ask_id: r.get(2)?,
            at_ms: r.get(3)?,
            status: r.get(4)?,
            summary: r.get(5)?,
            findings: serde_json::from_str(&r.get::<_, String>(6)?).unwrap_or_default(),
            fingerprint: r.get(7)?,
        })
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// Observations a new run of the schedule is given (newest first), within about 4 KB: summaries and
/// finding texts are shortened before older observations are dropped.
pub const PREVIOUS: i64 = 3;
const PREVIOUS_MAX_BYTES: usize = 4_096;

pub fn previous_for_run(s: &State, schedule_id: &str) -> Value {
    let obs = recent(s, schedule_id, PREVIOUS).unwrap_or_default();
    let view = |o: &Observation, sum: usize, text: usize| {
        json!({
            "at_ms": o.at_ms,
            "status": o.status,
            "summary": cut(&o.summary, sum),
            "findings": o.findings.iter().map(|f| json!({"key": f.key, "severity": f.severity, "host": f.host, "text": cut(&f.text, text)})).collect::<Vec<_>>(),
        })
    };
    for (sum, text) in [(MAX_SUMMARY, MAX_TEXT), (300, 120), (120, 0)] {
        for n in (0..=obs.len()).rev() {
            let v = Value::Array(obs[..n].iter().map(|o| view(o, sum, text)).collect());
            if v.to_string().len() <= PREVIOUS_MAX_BYTES {
                return v;
            }
        }
    }
    json!([])
}

pub fn tool() -> Value {
    let s = json!({"type": "string"});
    let level = json!({"type": "string", "enum": LEVELS});
    json!({
        "name": "report_observation",
        "description": "AI schedule runs only: record what this run saw, once, before complete_ask. status: overall ok|notice|warning|critical. findings: one per problem with a stable key kind:target:host (reuse the key from previous observations for the same problem), severity notice|warning|critical, host, short text. Leave findings empty when all is well.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "status": level,
                "summary": s,
                "findings": {"type": "array", "items": {"type": "object", "properties": {
                    "key": s, "severity": {"type": "string", "enum": ["notice", "warning", "critical"]}, "host": s, "text": s
                }, "required": ["key", "severity"]}}
            },
            "required": ["status", "summary"]
        }
    })
}

/// `report_observation` with an Ask request token of an AI schedule run.
pub fn mcp_call(s: &State, p: &crate::api_ops::Principal, a: &Value) -> ApiResult<Value> {
    let Some(id) = p.ask else {
        return Err(err(StatusCode::FORBIDDEN, "report_observation works only in an AI schedule run"));
    };
    let i = crate::ask::load(s, id)?.ok_or_else(|| err(StatusCode::NOT_FOUND, "no such request"))?;
    let Some(schedule_id) = schedule_of(&i) else {
        return Err(err(StatusCode::FORBIDDEN, "report_observation works only in an AI schedule run"));
    };
    let o = record(s, &schedule_id, id, a)?;
    Ok(json!({"recorded": true, "status": o.status, "findings": o.findings.len()}))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f(key: &str, sev: &str) -> Value {
        json!({"key": key, "severity": sev, "host": "web-1", "text": "x"})
    }

    #[test]
    fn parse_raises_status_to_worst_finding_and_keeps_most_severe_per_key() {
        let (st, _, fs) = parse(&json!({"status": "ok", "summary": "s", "findings": [
            f("disk:/var:web-1", "notice"), f("disk:/var:web-1", "critical"), f("mem::web-1", "warning")
        ]}))
        .unwrap();
        assert_eq!(st, "critical");
        assert_eq!(fs.len(), 2);
        assert_eq!(fs[0].severity, "critical");
    }

    #[test]
    fn parse_refuses_bad_input() {
        for a in [
            json!({"status": "bad", "summary": "s"}),
            json!({"status": "ok", "summary": " "}),
            json!({"status": "ok", "summary": "s", "findings": {}}),
            json!({"status": "ok", "summary": "s", "findings": [{"key": "", "severity": "warning"}]}),
            json!({"status": "ok", "summary": "s", "findings": [{"key": "k", "severity": "ok"}]}),
            json!({"status": "ok", "summary": "s", "findings": (0..51).map(|n| f(&format!("k{n}"), "notice")).collect::<Vec<_>>()}),
        ] {
            assert!(parse(&a).is_err(), "{a}");
        }
    }

    #[test]
    fn fingerprint_ignores_order_and_text() {
        let a = vec![
            Finding { key: "a".into(), severity: "warning".into(), host: "".into(), text: "one".into() },
            Finding { key: "b".into(), severity: "notice".into(), host: "".into(), text: "".into() },
        ];
        let mut b = a.clone();
        b.reverse();
        b[0].text = "other".into();
        assert_eq!(fingerprint(&a), fingerprint(&b));
        b[0].severity = "critical".into();
        assert_ne!(fingerprint(&a), fingerprint(&b));
        assert_eq!(fingerprint(&[]), fingerprint(&[]));
    }
}
