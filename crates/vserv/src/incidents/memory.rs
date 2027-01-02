// SPDX-License-Identifier: AGPL-3.0-only

//! The incident agent's memory, in its own file `<data.dir>/incidents_agent_mem.db` (apart from
//! `incidents.db`: it grows and is kept differently, and its index can be rebuilt from the cases).
//!
//! - `incident_case`: one retrospective per incident (signals, hypothesis, what was done, outcome,
//!   lessons), written by the agent's retrospective run (`record_case`).
//! - `playbook`: an ActionBook or ActionFlow seen to act on a symptom signature, with its success and
//!   failure counts (draft only for now).
//! - `incident_feedback`: what people said or did about the agent's work.
//! - `incident_case_fts`: an FTS5 index over case summaries, signals and lessons.
//!
//! Search goes through [`CaseIndex`], so a vector index can be added later behind the same trait.
//! Rows refer to incidents by id only (no foreign keys across files).

use std::path::Path as FsPath;

use super::*;

pub(crate) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS incident_case (
  id           INTEGER PRIMARY KEY,
  incident_id  INTEGER NOT NULL UNIQUE,
  signals      TEXT NOT NULL DEFAULT '{}',     -- {alerts, groups, services, labels, hosts}: what the incident looked like
  signals_text TEXT NOT NULL DEFAULT '',       -- the same, as words for the index
  hypothesis   TEXT NOT NULL DEFAULT '',
  actions      TEXT NOT NULL DEFAULT '[]',     -- [{kind, name, host, ref}]
  outcome      TEXT NOT NULL DEFAULT '',       -- recovered | unchanged | unknown | not_acted
  verified     INTEGER NOT NULL DEFAULT 0,
  summary      TEXT NOT NULL DEFAULT '',
  lessons      TEXT NOT NULL DEFAULT '',       -- what to do next time
  created_ms   INTEGER NOT NULL,
  updated_ms   INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS playbook (
  id            INTEGER PRIMARY KEY,
  kind          TEXT NOT NULL,                 -- book | flow
  name          TEXT NOT NULL,
  version       INTEGER NOT NULL DEFAULT 0,
  signature     TEXT NOT NULL,                 -- the symptom: sorted alert names
  success_count INTEGER NOT NULL DEFAULT 0,
  fail_count    INTEGER NOT NULL DEFAULT 0,
  state         TEXT NOT NULL DEFAULT 'draft', -- draft | validated | trusted | retired
  last_used_ms  INTEGER NOT NULL DEFAULT 0,
  confirmed_by  TEXT NOT NULL DEFAULT '',      -- the person who made it trusted
  confirmed_ms  INTEGER NOT NULL DEFAULT 0,
  state_note    TEXT NOT NULL DEFAULT '',      -- why it is in its state (validated, retired)
  UNIQUE (kind, name, signature)
);
CREATE TABLE IF NOT EXISTS incident_feedback (
  id           INTEGER PRIMARY KEY,
  incident_id  INTEGER NOT NULL,
  kind         TEXT NOT NULL,                  -- rating | approval | rejection | correction | reopen | human_fix
  value        TEXT NOT NULL DEFAULT '',
  note         TEXT NOT NULL DEFAULT '',
  by           TEXT NOT NULL DEFAULT '',
  created_ms   INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS incident_feedback_inc ON incident_feedback(incident_id);
CREATE VIRTUAL TABLE IF NOT EXISTS incident_case_fts USING fts5(
  summary, signals_text, lessons, hypothesis, content='incident_case', content_rowid='id'
);
CREATE TRIGGER IF NOT EXISTS incident_case_ai AFTER INSERT ON incident_case BEGIN
  INSERT INTO incident_case_fts(rowid, summary, signals_text, lessons, hypothesis)
  VALUES (new.id, new.summary, new.signals_text, new.lessons, new.hypothesis);
END;
CREATE TRIGGER IF NOT EXISTS incident_case_ad AFTER DELETE ON incident_case BEGIN
  INSERT INTO incident_case_fts(incident_case_fts, rowid, summary, signals_text, lessons, hypothesis)
  VALUES ('delete', old.id, old.summary, old.signals_text, old.lessons, old.hypothesis);
END;
CREATE TRIGGER IF NOT EXISTS incident_case_au AFTER UPDATE ON incident_case BEGIN
  INSERT INTO incident_case_fts(incident_case_fts, rowid, summary, signals_text, lessons, hypothesis)
  VALUES ('delete', old.id, old.summary, old.signals_text, old.lessons, old.hypothesis);
  INSERT INTO incident_case_fts(rowid, summary, signals_text, lessons, hypothesis)
  VALUES (new.id, new.summary, new.signals_text, new.lessons, new.hypothesis);
END;
";

pub const FEEDBACK_KINDS: &[&str] = &["rating", "approval", "rejection", "correction", "reopen", "human_fix"];
pub const OUTCOMES: &[&str] = &["recovered", "unchanged", "unknown", "not_acted"];

pub(crate) struct Mem {
    pub db: Mutex<Connection>,
}

static MEM: OnceLock<Mem> = OnceLock::new();

pub(crate) fn open_db(path: &FsPath) -> anyhow::Result<Connection> {
    let db = Connection::open(path)?;
    db.pragma_update(None, "journal_mode", "WAL")?;
    db.pragma_update(None, "synchronous", "NORMAL")?;
    db.execute_batch(SCHEMA)?;
    db.execute_batch(super::outcome::SCHEMA)?;
    Ok(db)
}

/// Opens `<dir>/incidents_agent_mem.db`. Call once at start, after `incidents.db`.
pub(super) fn init(dir: &FsPath) -> anyhow::Result<()> {
    let db = open_db(&dir.join("incidents_agent_mem.db"))?;
    let _ = MEM.set(Mem { db: Mutex::new(db) });
    Ok(())
}

pub(crate) fn mem() -> ApiResult<&'static Mem> {
    MEM.get().ok_or_else(|| err(StatusCode::SERVICE_UNAVAILABLE, "the incident agent memory is not open"))
}

// ---- signals -----------------------------------------------------------------------------------

/// What an incident looked like, from VIRCA's records (never from the model): its alert names,
/// action groups, services, labels and hosts.
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, Deserialize)]
pub struct Signals {
    pub alerts: Vec<String>,
    pub groups: Vec<String>,
    pub services: Vec<String>,
    pub labels: Vec<String>,
    pub hosts: Vec<String>,
}

impl Signals {
    pub fn of(members: &[Member]) -> Self {
        let set = |f: &dyn Fn(&Member) -> Vec<String>| -> Vec<String> {
            let mut v: Vec<String> = members.iter().flat_map(f).filter(|x| !x.is_empty()).collect();
            v.sort();
            v.dedup();
            v
        };
        Signals {
            alerts: set(&|m| vec![m.alert.name.clone()]),
            groups: set(&|m| vec![m.alert.action_group.clone()]),
            services: set(&|m| vec![m.alert.service.clone()]),
            labels: set(&|m| m.alert.labels.iter().map(|(k, v)| format!("{k}={v}")).collect()),
            hosts: set(&|m| vec![m.alert.host.to_lowercase()]),
        }
    }

    pub fn text(&self) -> String {
        [&self.alerts, &self.groups, &self.services, &self.labels, &self.hosts]
            .iter()
            .flat_map(|v| v.iter().cloned())
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// The symptom a playbook is filed under: the sorted alert names.
    pub fn signature(&self) -> String {
        self.alerts.join(" | ")
    }
}

// ---- cases -------------------------------------------------------------------------------------

/// A retrospective as the agent reports it (`record_case`).
#[derive(Debug, Clone, Default)]
pub struct CaseInput {
    pub hypothesis: String,
    pub actions: Value,
    pub outcome: String,
    pub verified: bool,
    pub summary: String,
    pub lessons: String,
}

fn text(v: &Value, k: &str, n: usize) -> String {
    super::agent_loop::trim(v.get(k).and_then(Value::as_str).unwrap_or(""), n)
}

impl CaseInput {
    pub fn from_args(a: &Value) -> Result<Self, String> {
        let outcome = text(a, "outcome", 20);
        if !OUTCOMES.contains(&outcome.as_str()) {
            return Err(format!("outcome is one of {}", OUTCOMES.join(", ")));
        }
        let summary = text(a, "summary", 4000);
        if summary.is_empty() {
            return Err("summary required".into());
        }
        let actions: Vec<Value> = a
            .get("actions")
            .and_then(Value::as_array)
            .map(|l| {
                l.iter()
                    .take(30)
                    .map(|x| json!({"kind": text(x, "kind", 16), "name": text(x, "name", 200), "host": text(x, "host", 200), "ref": text(x, "ref", 100)}))
                    .collect()
            })
            .unwrap_or_default();
        Ok(CaseInput {
            hypothesis: text(a, "hypothesis", 4000),
            actions: Value::Array(actions),
            outcome,
            verified: a.get("verified").and_then(Value::as_bool).unwrap_or(false),
            summary,
            lessons: text(a, "lessons", 4000),
        })
    }
}

/// Writes (or replaces) the incident's case and counts its ActionBooks and ActionFlows against the
/// symptom: a verified recovery is a success, an unchanged outcome a failure.
/// Successes a validated playbook needs (with no failure) before a person may make it trusted (D6).
pub const TRUST_SUCCESSES: i64 = 3;

pub fn record_case(
    db: &Connection,
    iid: i64,
    sig: &Signals,
    c: &CaseInput,
    valid: &dyn Fn(&str, &str) -> bool,
    now: i64,
) -> anyhow::Result<i64> {
    db.execute(
        "INSERT INTO incident_case (incident_id, signals, signals_text, hypothesis, actions, outcome, verified, summary, lessons, created_ms, updated_ms)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?10)
         ON CONFLICT(incident_id) DO UPDATE SET signals=?2, signals_text=?3, hypothesis=?4, actions=?5, outcome=?6, verified=?7,
           summary=?8, lessons=?9, updated_ms=?10",
        params![iid, json!(sig).to_string(), sig.text(), c.hypothesis, c.actions.to_string(), c.outcome, c.verified as i64, c.summary, c.lessons, now],
    )?;
    let id: i64 = db.query_row("SELECT id FROM incident_case WHERE incident_id=?1", [iid], |r| r.get(0))?;
    let signature = sig.signature();
    let (ok, bad) = match (c.outcome.as_str(), c.verified) {
        ("recovered", true) => (1, 0),
        ("unchanged", _) => (0, 1),
        _ => (0, 0),
    };
    for a in c.actions.as_array().into_iter().flatten() {
        let kind = a["kind"].as_str().unwrap_or("");
        let name = a["name"].as_str().unwrap_or("");
        if !matches!(kind, "book" | "flow") || name.is_empty() || signature.is_empty() {
            continue;
        }
        db.execute(
            "INSERT INTO playbook (kind, name, signature, success_count, fail_count, last_used_ms) VALUES (?1,?2,?3,?4,?5,?6)
             ON CONFLICT(kind, name, signature) DO UPDATE SET success_count=success_count+?4, fail_count=fail_count+?5, last_used_ms=?6",
            params![kind, name, signature, ok, bad, now],
        )?;
        // The lifecycle: a draft that passes validation and worked once is validated; a trusted one
        // that fails is retired (a person confirms it again after it is validated again).
        if bad > 0 {
            db.execute(
                "UPDATE playbook SET state='retired', state_note=?4 WHERE kind=?1 AND name=?2 AND signature=?3 AND state='trusted'",
                params![kind, name, signature, format!("failed on incident #{iid} after it was trusted")],
            )?;
        } else if ok > 0 && valid(kind, name) {
            db.execute(
                "UPDATE playbook SET state='validated', state_note=?4 WHERE kind=?1 AND name=?2 AND signature=?3 AND state IN ('draft','retired')",
                params![kind, name, signature, format!("it validates and worked on incident #{iid}")],
            )?;
        }
    }
    Ok(id)
}

/// A person makes a validated playbook trusted (D6): it needs TRUST_SUCCESSES successes and no
/// failure. In stage autonomous the agent may then run it without approval.
pub fn confirm_playbook(db: &Connection, id: i64, by: &str, now: i64) -> Result<(), String> {
    let (state, ok, bad): (String, i64, i64) = db
        .query_row("SELECT state, success_count, fail_count FROM playbook WHERE id=?1", [id], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .map_err(|_| format!("no playbook {id}"))?;
    if state != "validated" {
        return Err(format!("only a validated playbook can be made trusted (this one is {state})"));
    }
    if ok < TRUST_SUCCESSES || bad > 0 {
        return Err(format!("it needs {TRUST_SUCCESSES} successes and no failure (it has {ok} and {bad})"));
    }
    db.execute(
        "UPDATE playbook SET state='trusted', confirmed_by=?2, confirmed_ms=?3, state_note='confirmed by a person' WHERE id=?1",
        params![id, by, now],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

/// A person retires a playbook (the agent no longer runs it without approval).
pub fn retire_playbook(db: &Connection, id: i64, by: &str, note: &str) -> Result<(), String> {
    let n = db
        .execute(
            "UPDATE playbook SET state='retired', state_note=?2 WHERE id=?1 AND state<>'retired'",
            params![
                id,
                format!("retired by {by}{}", if note.is_empty() { String::new() } else { format!(": {note}") })
            ],
        )
        .map_err(|e| e.to_string())?;
    if n == 0 {
        return Err(format!("no playbook {id} to retire"));
    }
    Ok(())
}

/// Every playbook, best record first, with whether a person may make it trusted now.
pub fn playbooks(db: &Connection) -> Vec<Value> {
    db.prepare(
        "SELECT id, kind, name, signature, success_count, fail_count, state, last_used_ms, confirmed_by, confirmed_ms, state_note FROM playbook
         ORDER BY CASE state WHEN 'trusted' THEN 0 WHEN 'validated' THEN 1 WHEN 'draft' THEN 2 ELSE 3 END, success_count - fail_count DESC LIMIT 200",
    )
    .and_then(|mut q| {
        q.query_map([], |r| {
            let (ok, bad, state): (i64, i64, String) = (r.get(4)?, r.get(5)?, r.get(6)?);
            Ok(json!({"id": r.get::<_, i64>(0)?, "kind": r.get::<_, String>(1)?, "name": r.get::<_, String>(2)?,
                      "signature": r.get::<_, String>(3)?, "success_count": ok, "fail_count": bad,
                      "can_confirm": state == "validated" && ok >= TRUST_SUCCESSES && bad == 0, "state": state,
                      "last_used_ms": r.get::<_, i64>(7)?, "confirmed_by": r.get::<_, String>(8)?,
                      "confirmed_ms": r.get::<_, i64>(9)?, "state_note": r.get::<_, String>(10)?}))
        })
        .map(|it| it.flatten().collect())
    })
    .unwrap_or_default()
}

// ---- search ------------------------------------------------------------------------------------

/// What to look for: words (full text) and structured matches; at least one should be given.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct CaseQuery {
    #[serde(default)]
    pub text: String,
    #[serde(default)]
    pub alert: String,
    #[serde(default)]
    pub group: String,
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub limit: Option<usize>,
}

/// A case found, with why it matched.
#[derive(Debug, Clone, serde::Serialize)]
pub struct CaseHit {
    pub incident_id: i64,
    pub summary: String,
    pub hypothesis: String,
    pub outcome: String,
    pub verified: bool,
    pub lessons: String,
    pub actions: Value,
    /// It acted and the problem stayed: do not repeat it blindly.
    pub failed_fix: bool,
    pub score: f64,
    pub updated_ms: i64,
}

/// Finds past cases like the one at hand. The structured + full-text index today; a vector index
/// can implement the same trait later.
pub trait CaseIndex {
    fn search(&self, db: &Connection, q: &CaseQuery) -> Vec<CaseHit>;
}

pub struct StructuredFts;

/// FTS5 query words: letters and digits only, each quoted, joined with OR.
fn fts_query(text: &str) -> String {
    text.split(|c: char| !c.is_alphanumeric())
        .filter(|w| w.chars().count() >= 2)
        .take(12)
        .map(|w| format!("\"{w}\""))
        .collect::<Vec<_>>()
        .join(" OR ")
}

impl CaseIndex for StructuredFts {
    fn search(&self, db: &Connection, q: &CaseQuery) -> Vec<CaseHit> {
        let limit = q.limit.unwrap_or(5).clamp(1, 20);
        let mut scored: BTreeMap<i64, f64> = BTreeMap::new();
        let words = fts_query(&format!("{} {}", q.text, q.alert));
        if !words.is_empty() {
            if let Ok(mut st) = db.prepare("SELECT rowid, bm25(incident_case_fts) FROM incident_case_fts WHERE incident_case_fts MATCH ?1 ORDER BY 2 LIMIT 50") {
                let rows = st.query_map([&words], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, f64>(1)?)));
                for (id, bm) in rows.into_iter().flatten().flatten() {
                    // bm25 is lower-is-better and negative; turn it into a positive score.
                    *scored.entry(id).or_default() += -bm;
                }
            }
        }
        // Structured matches weigh more than words: the same alert, group or host.
        for (field, value, weight) in [("alerts", &q.alert, 5.0), ("groups", &q.group, 2.0), ("hosts", &q.host, 3.0)] {
            let v = value.trim();
            if v.is_empty() {
                continue;
            }
            let sql = format!(
                "SELECT id FROM incident_case WHERE EXISTS (SELECT 1 FROM json_each(signals, '$.{field}') WHERE lower(value)=lower(?1)) LIMIT 200"
            );
            if let Ok(mut st) = db.prepare(&sql) {
                for id in st.query_map([v], |r| r.get::<_, i64>(0)).into_iter().flatten().flatten() {
                    *scored.entry(id).or_default() += weight;
                }
            }
        }
        let mut ids: Vec<(i64, f64)> = scored.into_iter().collect();
        ids.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
        ids.into_iter()
            .take(limit)
            .filter_map(|(id, score)| {
                db.query_row(
                    "SELECT incident_id, summary, hypothesis, outcome, verified, lessons, actions, updated_ms FROM incident_case WHERE id=?1",
                    [id],
                    |r| {
                        let outcome: String = r.get(3)?;
                        let actions: Value = serde_json::from_str(&r.get::<_, String>(6)?).unwrap_or(json!([]));
                        let acted = actions.as_array().is_some_and(|l| !l.is_empty());
                        Ok(CaseHit {
                            incident_id: r.get(0)?,
                            summary: r.get(1)?,
                            hypothesis: r.get(2)?,
                            failed_fix: acted && outcome == "unchanged",
                            outcome,
                            verified: r.get::<_, i64>(4)? == 1,
                            lessons: r.get(5)?,
                            actions,
                            score,
                            updated_ms: r.get(7)?,
                        })
                    },
                )
                .ok()
            })
            .collect()
    }
}

/// Playbooks filed under any of these alert names, best record first.
pub fn candidate_playbooks(db: &Connection, alerts: &[String]) -> Vec<Value> {
    let mut out = Vec::new();
    let Ok(mut st) = db.prepare(
        "SELECT kind, name, version, signature, success_count, fail_count, state, last_used_ms FROM playbook
         ORDER BY success_count - fail_count DESC, last_used_ms DESC LIMIT 200",
    ) else {
        return out;
    };
    let rows = st.query_map([], |r| {
        Ok(json!({"kind": r.get::<_, String>(0)?, "name": r.get::<_, String>(1)?, "version": r.get::<_, i64>(2)?,
                  "signature": r.get::<_, String>(3)?, "success_count": r.get::<_, i64>(4)?, "fail_count": r.get::<_, i64>(5)?,
                  "state": r.get::<_, String>(6)?, "last_used_ms": r.get::<_, i64>(7)?}))
    });
    for v in rows.into_iter().flatten().flatten() {
        let sig = v["signature"].as_str().unwrap_or("");
        if alerts.iter().any(|a| sig.split(" | ").any(|s| s == a)) {
            out.push(v);
        }
        if out.len() >= 10 {
            break;
        }
    }
    out
}

// ---- feedback ----------------------------------------------------------------------------------

pub fn add_feedback(
    db: &Connection,
    iid: i64,
    kind: &str,
    value: &str,
    note: &str,
    by: &str,
    now: i64,
) -> anyhow::Result<()> {
    anyhow::ensure!(FEEDBACK_KINDS.contains(&kind), "unknown feedback kind {kind}");
    db.execute(
        "INSERT INTO incident_feedback (incident_id, kind, value, note, by, created_ms) VALUES (?1,?2,?3,?4,?5,?6)",
        params![iid, kind, value, note, by, now],
    )?;
    Ok(())
}

pub fn feedback_of(db: &Connection, iid: i64) -> Vec<Value> {
    db.prepare("SELECT kind, value, note, by, created_ms FROM incident_feedback WHERE incident_id=?1 ORDER BY id DESC LIMIT 50")
        .and_then(|mut q| {
            q.query_map([iid], |r| {
                Ok(json!({"kind": r.get::<_, String>(0)?, "value": r.get::<_, String>(1)?, "note": r.get::<_, String>(2)?,
                          "by": r.get::<_, String>(3)?, "created_ms": r.get::<_, i64>(4)?}))
            })
            .map(|it| it.flatten().collect())
        })
        .unwrap_or_default()
}

/// Counts for the tracking screen.
pub fn stats(db: &Connection, since: i64) -> Value {
    let n = |sql: &str| db.query_row(sql, [since], |r| r.get::<_, i64>(0)).unwrap_or(0);
    let mut feedback = serde_json::Map::new();
    for k in FEEDBACK_KINDS {
        let c = db
            .query_row(
                "SELECT COUNT(*) FROM incident_feedback WHERE kind=?1 AND created_ms>=?2",
                params![k, since],
                |r| r.get::<_, i64>(0),
            )
            .unwrap_or(0);
        feedback.insert((*k).to_string(), json!(c));
    }
    json!({
        "cases": db.query_row("SELECT COUNT(*) FROM incident_case", [], |r| r.get::<_, i64>(0)).unwrap_or(0),
        "cases_period": n("SELECT COUNT(*) FROM incident_case WHERE updated_ms>=?1"),
        "verified": db.query_row("SELECT COUNT(*) FROM incident_case WHERE verified=1", [], |r| r.get::<_, i64>(0)).unwrap_or(0),
        "playbooks": db.query_row("SELECT COUNT(*) FROM playbook", [], |r| r.get::<_, i64>(0)).unwrap_or(0),
        "feedback": feedback,
    })
}

/// The incident's case, if one was written.
/// Cases recorded since `since` (newest first, at most `limit`): what a reflection reads.
pub fn cases_since(db: &Connection, since: i64, limit: i64) -> Vec<Value> {
    db.prepare(
        "SELECT incident_id, signals, hypothesis, actions, outcome, verified, summary, lessons FROM incident_case
         WHERE created_ms > ?1 ORDER BY created_ms DESC LIMIT ?2",
    )
    .and_then(|mut q| {
        q.query_map(params![since, limit], |r| {
            let js = |i: usize| -> rusqlite::Result<Value> {
                Ok(serde_json::from_str(&r.get::<_, String>(i)?).unwrap_or(json!({})))
            };
            Ok(json!({"incident_id": r.get::<_, i64>(0)?, "signals": js(1)?, "hypothesis": r.get::<_, String>(2)?,
                      "actions": js(3)?, "outcome": r.get::<_, String>(4)?, "verified": r.get::<_, i64>(5)? == 1,
                      "summary": r.get::<_, String>(6)?, "lessons": r.get::<_, String>(7)?}))
        })
        .map(|it| it.flatten().collect())
    })
    .unwrap_or_default()
}

pub fn case_of(db: &Connection, iid: i64) -> Option<Value> {
    db.query_row(
        "SELECT hypothesis, actions, outcome, verified, summary, lessons, updated_ms FROM incident_case WHERE incident_id=?1",
        [iid],
        |r| {
            Ok(json!({"hypothesis": r.get::<_, String>(0)?, "actions": serde_json::from_str::<Value>(&r.get::<_, String>(1)?).unwrap_or(json!([])),
                      "outcome": r.get::<_, String>(2)?, "verified": r.get::<_, i64>(3)? == 1, "summary": r.get::<_, String>(4)?,
                      "lessons": r.get::<_, String>(5)?, "updated_ms": r.get::<_, i64>(6)?}))
        },
    )
    .optional()
    .ok()
    .flatten()
}

#[cfg(test)]
pub(crate) fn open_for_test() -> Connection {
    let db = Connection::open_in_memory().unwrap();
    db.execute_batch(SCHEMA).unwrap();
    db.execute_batch(super::outcome::SCHEMA).unwrap();
    db
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sig(alerts: &[&str], host: &str) -> Signals {
        Signals {
            alerts: alerts.iter().map(|s| s.to_string()).collect(),
            groups: vec!["web".into()],
            hosts: vec![host.into()],
            ..Default::default()
        }
    }

    fn case(outcome: &str, verified: bool, actions: Value, summary: &str, lessons: &str) -> CaseInput {
        CaseInput {
            hypothesis: "h".into(),
            actions,
            outcome: outcome.into(),
            verified,
            summary: summary.into(),
            lessons: lessons.into(),
        }
    }

    #[test]
    fn cases_are_one_per_incident_and_count_their_playbooks() {
        let db = open_for_test();
        let disk = sig(&["DiskFull"], "web-1");
        let clean = json!([{"kind": "book", "name": "disk-clean", "host": "web-1"}, {"kind": "check", "name": "df"}]);
        record_case(
            &db,
            7,
            &disk,
            &case("recovered", true, clean.clone(), "old logs filled /var", "clean logs first"),
            &|_, _| true,
            1,
        )
        .unwrap();
        record_case(
            &db,
            8,
            &disk,
            &case("unchanged", false, clean.clone(), "cleaning did not help", "look for a runaway writer"),
            &|_, _| true,
            2,
        )
        .unwrap();
        record_case(&db, 7, &disk, &case("recovered", true, json!([]), "rewritten", "x"), &|_, _| true, 3).unwrap();
        let n: i64 = db.query_row("SELECT COUNT(*) FROM incident_case", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 2, "one case per incident");
        let (ok, bad, state): (i64, i64, String) = db
            .query_row("SELECT success_count, fail_count, state FROM playbook WHERE name='disk-clean'", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .unwrap();
        assert_eq!(
            (ok, bad, state.as_str()),
            (1, 1, "validated"),
            "checks are not playbooks; it validated and worked once"
        );
        assert_eq!(candidate_playbooks(&db, &["DiskFull".into()]).len(), 1);
        assert!(candidate_playbooks(&db, &["CpuHigh".into()]).is_empty());
    }

    #[test]
    fn search_finds_cases_by_words_and_structure_and_marks_failed_fixes() {
        let db = open_for_test();
        let clean = json!([{"kind": "book", "name": "disk-clean"}]);
        record_case(
            &db,
            1,
            &sig(&["DiskFull"], "web-1"),
            &case("unchanged", false, clean.clone(), "cleaning logs did not free space", "check for a runaway writer"),
            &|_, _| true,
            1,
        )
        .unwrap();
        record_case(
            &db,
            2,
            &sig(&["ReplicationLag"], "db-1"),
            &case(
                "recovered",
                true,
                json!([]),
                "replica caught up after the backup ended",
                "wait for the backup window",
            ),
            &|_, _| true,
            2,
        )
        .unwrap();
        let hits = StructuredFts.search(&db, &CaseQuery { text: "runaway writer".into(), ..Default::default() });
        assert_eq!(hits.iter().map(|h| h.incident_id).collect::<Vec<_>>(), [1]);
        assert!(hits[0].failed_fix, "it acted and nothing changed");
        let hits = StructuredFts.search(&db, &CaseQuery { alert: "replicationlag".into(), ..Default::default() });
        assert_eq!(hits[0].incident_id, 2, "the same alert name (any case)");
        assert!(!hits[0].failed_fix);
        let hits =
            StructuredFts.search(&db, &CaseQuery { host: "web-1".into(), text: "backup".into(), ..Default::default() });
        assert_eq!(hits.len(), 2, "either matches");
        assert!(StructuredFts
            .search(&db, &CaseQuery { text: "\"); DROP TABLE x; --".into(), ..Default::default() })
            .is_empty());
    }

    #[test]
    fn a_playbook_goes_draft_validated_trusted_by_a_person_and_retires_when_it_fails() {
        let db = open_for_test();
        let disk = sig(&["DiskFull"], "web-1");
        let clean = json!([{"kind": "book", "name": "disk-clean"}]);
        let state = |db: &Connection| -> (i64, String) {
            db.query_row("SELECT id, state FROM playbook WHERE name='disk-clean'", [], |r| Ok((r.get(0)?, r.get(1)?)))
                .unwrap()
        };
        record_case(&db, 1, &disk, &case("recovered", true, clean.clone(), "s", ""), &|_, _| false, 1).unwrap();
        assert_eq!(state(&db).1, "draft", "it does not validate yet");
        record_case(&db, 2, &disk, &case("recovered", true, clean.clone(), "s", ""), &|_, _| true, 2).unwrap();
        let (id, st) = state(&db);
        assert_eq!(st, "validated");
        assert!(confirm_playbook(&db, id, "kim", 3).unwrap_err().contains("needs 3 successes"));
        record_case(&db, 3, &disk, &case("recovered", true, clean.clone(), "s", ""), &|_, _| true, 4).unwrap();
        assert!(playbooks(&db)[0]["can_confirm"] == json!(true));
        confirm_playbook(&db, id, "kim", 5).unwrap();
        assert_eq!(state(&db).1, "trusted");
        assert!(confirm_playbook(&db, id, "kim", 6).is_err(), "already trusted");
        record_case(&db, 4, &disk, &case("unchanged", false, clean.clone(), "s", ""), &|_, _| true, 7).unwrap();
        assert_eq!(state(&db).1, "retired", "a trusted playbook that fails retires");
        assert!(playbooks(&db)[0]["state_note"].as_str().unwrap().contains("#4"));
        assert!(retire_playbook(&db, id, "kim", "").is_err(), "already retired");
    }

    #[test]
    fn feedback_is_checked_and_counted() {
        let db = open_for_test();
        add_feedback(&db, 3, "rating", "good", "nice", "kim", 5).unwrap();
        add_feedback(&db, 3, "reopen", "", "", "source:x", 6).unwrap();
        assert!(add_feedback(&db, 3, "like", "", "", "kim", 7).is_err());
        assert_eq!(feedback_of(&db, 3).len(), 2);
        let s = stats(&db, 0);
        assert_eq!((s["feedback"]["rating"].clone(), s["feedback"]["reopen"].clone()), (json!(1), json!(1)));
    }
}
