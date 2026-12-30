// SPDX-License-Identifier: AGPL-3.0-only

//! Incidents (https://virca.ai/docs/incidents/):
//! Event -> adapter -> Alert -> grouping -> Incident -> rules -> Action.
//!
//! - Intake ([`intake`]): a channel (today the webhook, `POST /api/hook/event/<source>`) turns what
//!   it receives into an Event and queues it in `data/incidents.db`; nothing is parsed there.
//! - The incident processor runs every `incident.tick.sec`: it runs each queued event through its
//!   source's adapter (a mapping definition) into alerts, and once a time window has ended, bundles
//!   the window's alerts by group key into incidents, runs the incident rules and sends notification
//!   `incident.opened`. Incidents have no state. Actions (flow, ai) are in [`actions`].
//! - Decisions (adapters, bundling, rules) live in the `virca-incident` crate; it knows no channel.

use std::collections::{BTreeMap, HashMap};
use std::path::Path as FsPath;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

use axum::extract::{Path, Query, State as AxState};
use axum::http::StatusCode;
use axum::routing::{get, post, put};
use axum::{Json, Router};
use rusqlite::{params, Connection, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};
use virca_incident::adapter::{self, Keys, Overrides};
use virca_incident::incident::{bundle, OpenRule};
use virca_incident::{rules, Alert, Severity};
use virca_proto::now_ms;

pub(crate) mod actions;
pub(crate) mod health;
pub(crate) mod intake;
pub(crate) mod lifecycle;
pub(crate) mod pipeline;
pub(crate) mod run_as;
pub(crate) mod views;
pub use actions::{incident_call, incident_tools, link_run, INCIDENT_TOOLS};
pub use intake::book::{send as book_event, BookLog};

/// Whether an ActionBook log level becomes an event (info, warn, fatal).
pub fn intake_level(level: &str) -> bool {
    intake::book::severity(level).is_some()
}

use crate::api::{err, ApiError, ApiResult, Auth};
use crate::api_ops::Principal;
use crate::registry::State;

pub const SOURCE_TOKEN_PREFIX: &str = "vevt_";
const PROCESSOR_SETTING: &str = "incident.processor";
const RESERVED_SOURCES: &[&str] = &["native", intake::book::SOURCE, intake::watcher::SOURCE];

/// Built-in adapter definitions, shipped with vserv (library/adapters, Apache-2.0).
const BUILTIN_ADAPTERS: &[(&str, &str)] = &[
    ("alertmanager", include_str!("../../../library/adapters/alertmanager.yaml")),
    ("grafana", include_str!("../../../library/adapters/grafana.yaml")),
    ("whatap", include_str!("../../../library/adapters/whatap.yaml")),
    ("generic", include_str!("../../../library/adapters/generic.yaml")),
];

/// The embedded built-in adapters, for tests that compare them with `library/adapters/` on disk.
#[cfg(test)]
pub(crate) fn builtin_adapters_for_test() -> &'static [(&'static str, &'static str)] {
    BUILTIN_ADAPTERS
}

pub(crate) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS event_source (
  name        TEXT PRIMARY KEY,
  channel     TEXT NOT NULL,
  adapter     TEXT NOT NULL,
  overrides   TEXT NOT NULL DEFAULT '{}',
  created_by  TEXT NOT NULL DEFAULT '',
  created_ms  INTEGER NOT NULL DEFAULT 0,
  last_ms     INTEGER NOT NULL DEFAULT 0,
  revoked     INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS event_channel_webhook (
  source      TEXT PRIMARY KEY,
  token_hash  TEXT NOT NULL,
  secret      TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS event_in (
  id           INTEGER PRIMARY KEY,
  source       TEXT NOT NULL,
  channel      TEXT NOT NULL,
  received_ms  INTEGER NOT NULL,
  content_type TEXT NOT NULL DEFAULT '',
  meta         TEXT NOT NULL DEFAULT '{}',
  raw          BLOB NOT NULL,
  tries        INTEGER NOT NULL DEFAULT 0,
  error        TEXT NOT NULL DEFAULT '',
  dead         INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS event_in_dead ON event_in(dead, id);
-- Watcher events already queued: the outbox delivers one again when VSERV stopped before clearing it.
CREATE TABLE IF NOT EXISTS watcher_seen (
  key    TEXT PRIMARY KEY,   -- obs_id|starts_ms|fingerprint|status
  at_ms  INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS alert_item (
  id          INTEGER PRIMARY KEY,
  window_ms   INTEGER NOT NULL,
  received_ms INTEGER NOT NULL,
  alert       TEXT NOT NULL,
  done        INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS alert_item_open ON alert_item(done, window_ms);
CREATE TABLE IF NOT EXISTS event_adapter (
  name        TEXT NOT NULL,
  version     INTEGER NOT NULL,
  yaml        TEXT NOT NULL,
  builtin     INTEGER NOT NULL DEFAULT 0,
  by          TEXT NOT NULL DEFAULT '',
  ms          INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (name, version)
);
CREATE TABLE IF NOT EXISTS incident_rules (
  version     INTEGER PRIMARY KEY AUTOINCREMENT,
  yaml        TEXT NOT NULL,
  by          TEXT NOT NULL DEFAULT '',
  ms          INTEGER NOT NULL DEFAULT 0,
  note        TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS incident (
  id           INTEGER PRIMARY KEY,
  window_ms    INTEGER NOT NULL,
  group_key    TEXT NOT NULL,
  title        TEXT NOT NULL,
  max_severity TEXT NOT NULL,
  count        INTEGER NOT NULL,
  opened       INTEGER NOT NULL,
  root_id      INTEGER NOT NULL,
  prev_id      INTEGER NOT NULL DEFAULT 0,
  rules        TEXT NOT NULL DEFAULT '[]',
  members      TEXT NOT NULL DEFAULT '[]',
  created_ms   INTEGER NOT NULL,
  state            TEXT NOT NULL DEFAULT 'open',   -- open | resolved (only for opened incidents)
  resolved_ms      INTEGER NOT NULL DEFAULT 0,
  resolved_by      TEXT NOT NULL DEFAULT '',       -- a person, source:<name>, an AI run or a flow run
  resolved_note    TEXT NOT NULL DEFAULT '',
  resolved_members TEXT NOT NULL DEFAULT '[]'      -- source|fingerprint of members their sender resolved
);
CREATE INDEX IF NOT EXISTS incident_key ON incident(group_key, created_ms);
CREATE TABLE IF NOT EXISTS incident_log (
  id           INTEGER PRIMARY KEY,
  incident_id  INTEGER NOT NULL,
  ms           INTEGER NOT NULL,
  kind         TEXT NOT NULL,
  text         TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS incident_log_by ON incident_log(incident_id);
CREATE TABLE IF NOT EXISTS incident_action (
  id           INTEGER PRIMARY KEY,
  incident_id  INTEGER NOT NULL,
  rule         TEXT NOT NULL,
  idx          INTEGER NOT NULL,
  kind         TEXT NOT NULL,
  spec         TEXT NOT NULL,
  group_key    TEXT NOT NULL,
  status       TEXT NOT NULL,
  ref          TEXT NOT NULL DEFAULT '',
  result       TEXT NOT NULL DEFAULT '',
  created_ms   INTEGER NOT NULL,
  started_ms   INTEGER NOT NULL DEFAULT 0,
  ended_ms     INTEGER NOT NULL DEFAULT 0,
  UNIQUE (incident_id, rule, idx)
);
CREATE INDEX IF NOT EXISTS incident_action_open ON incident_action(status, kind);
CREATE INDEX IF NOT EXISTS incident_action_key ON incident_action(group_key, rule, kind, created_ms);
CREATE TABLE IF NOT EXISTS event_raw (
  id           INTEGER PRIMARY KEY,
  source       TEXT NOT NULL,
  channel      TEXT NOT NULL DEFAULT '',
  received_ms  INTEGER NOT NULL,
  content_type TEXT NOT NULL DEFAULT '',
  raw          BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS event_raw_ms ON event_raw(received_ms);
CREATE TABLE IF NOT EXISTS alert_trace (
  item_id     INTEGER PRIMARY KEY,
  raw_id      INTEGER NOT NULL DEFAULT 0,
  incident_id INTEGER NOT NULL DEFAULT 0,
  note        TEXT NOT NULL DEFAULT ''   -- why this alert did not open or join an opened incident
);
CREATE INDEX IF NOT EXISTS alert_trace_incident ON alert_trace(incident_id);
CREATE TABLE IF NOT EXISTS incident_state (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
";

// ---- settings (vserv.conf, read once at start) -----------------------------------------------

#[derive(Debug, Clone)]
pub struct Conf {
    pub rate_per_sec: f64,
    pub rate_burst: f64,
    pub queue_max: i64,
    pub body_max_kb: usize,
    pub commit_ms: u64,
    pub retry_max: i64,
    pub tick_sec: u64,
    pub tick_max: i64,
    pub window_min: i64,
    pub keys: Keys,
    pub open_level: Severity,
    pub min_count: u64,
    pub rerun_min: i64,
    pub raw_keep_days: i64,
    pub incident_keep_days: i64,
    /// Rule actions: ActionFlows started from alerts at the same time.
    pub flow_max: usize,
    /// The built-in AI agent (rule action `ai`): how many at once, time limit, and when a group
    /// key's conversation starts over.
    pub ai_max: usize,
    pub ai_timeout_sec: u64,
    pub ai_session_hours: i64,
}

impl Default for Conf {
    fn default() -> Self {
        Conf {
            rate_per_sec: 100.0,
            rate_burst: 1000.0,
            queue_max: 100_000,
            body_max_kb: 1024,
            commit_ms: 20,
            retry_max: 3,
            tick_sec: 60,
            tick_max: 50_000,
            window_min: 1,
            keys: Keys::default(),
            open_level: Severity::Warning,
            min_count: 1,
            rerun_min: 30,
            raw_keep_days: 7,
            incident_keep_days: 90,
            flow_max: 4,
            ai_max: 2,
            ai_timeout_sec: 900,
            ai_session_hours: 24,
        }
    }
}

impl Conf {
    pub fn load(c: &virca_conf::Conf) -> anyhow::Result<Self> {
        let d = Conf::default();
        let list = |k: &str, def: &[String]| -> Vec<String> {
            match c.get(k) {
                Some(v) => v.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect(),
                None => def.to_vec(),
            }
        };
        let level = c.get_or("incident.open_level", "warning").to_string();
        Ok(Conf {
            rate_per_sec: c.get_u64("event.rate.per_sec", 100)?.max(1) as f64,
            rate_burst: c.get_u64("event.rate.burst", 1000)?.max(1) as f64,
            queue_max: c.get_u64("event.queue.max", 100_000)?.max(1) as i64,
            body_max_kb: c.get_u64("event.body.max_kb", 1024)?.max(1) as usize,
            commit_ms: c.get_u64("event.commit.ms", 20)?.clamp(1, 1000),
            retry_max: c.get_u64("event.retry.max", 3)?.max(1) as i64,
            tick_sec: c.get_u64("incident.tick.sec", 60)?.max(10),
            tick_max: c.get_u64("incident.tick.max", 50_000)?.max(1) as i64,
            window_min: c.get_u64("incident.window.min", 1)?.max(1) as i64,
            keys: Keys {
                fingerprint_by: list("incident.fingerprint.by", &d.keys.fingerprint_by),
                group_by: list("incident.group.by", &d.keys.group_by),
            },
            open_level: Severity::parse(&level)
                .ok_or_else(|| anyhow::anyhow!("incident.open_level: {level} is not a VIRCA level"))?,
            min_count: c.get_u64("incident.min_count", 1)?.max(1),
            rerun_min: c.get_u64("action.rerun.min", 30)? as i64,
            raw_keep_days: c.get_u64("event.raw.keep.days", 7)? as i64,
            incident_keep_days: c.get_u64("incident.keep.days", 90)? as i64,
            flow_max: (c.get_u64("action.flow.max", 4)? as usize).clamp(1, 32),
            ai_max: (c.get_u64("action.ai.max", 2)? as usize).clamp(1, 16),
            ai_timeout_sec: c.get_u64("action.ai.timeout", 900)?.max(30),
            ai_session_hours: c.get_u64("action.ai.session.hours", 24)? as i64,
        })
    }

    /// Never shorter than one processor tick.
    fn window_ms(&self) -> i64 {
        (self.window_min * 60_000).max(self.tick_sec as i64 * 1000)
    }
}

// ---- store -------------------------------------------------------------------------------------

struct Store {
    db: Mutex<Connection>,
    conf: Conf,
}

static STORE: OnceLock<Store> = OnceLock::new();

/// Opens `<data.dir>/incidents.db` (separate from the main DB so alert storms never hold its lock)
/// and loads the built-in adapters. Call once at start.
pub fn init(dir: &FsPath, conf: &virca_conf::Conf) -> anyhow::Result<()> {
    std::fs::create_dir_all(dir)?;
    open_at(&dir.join("incidents.db"), Conf::load(conf)?)
}

fn open_at(path: &FsPath, conf: Conf) -> anyhow::Result<()> {
    let db = open_db(path)?;
    load_builtin_adapters(&db)?;
    // Built-in sources for ActionBook info/warn/fatal and AI schedule findings; an admin may revoke
    // one to stop those events.
    for src in [intake::book::SOURCE, intake::watcher::SOURCE] {
        db.execute(
            "INSERT OR IGNORE INTO event_source (name, channel, adapter, created_by, created_ms) VALUES (?1,?1,'native','vserv',?2)",
            params![src, now_ms()],
        )?;
    }
    let _ = STORE.set(Store { db: Mutex::new(db), conf });
    Ok(())
}

/// Opens the file and brings its tables to the current columns.
fn open_db(path: &FsPath) -> anyhow::Result<Connection> {
    let db = Connection::open(path)?;
    db.pragma_update(None, "journal_mode", "WAL")?;
    db.pragma_update(None, "synchronous", "NORMAL")?;
    db.execute_batch(SCHEMA)?;
    // Columns added after the first release; ignore "duplicate column" on files that already have
    // them. Incidents opened before `state` existed stay open (its default).
    for sql in [
        "ALTER TABLE incident ADD COLUMN state TEXT NOT NULL DEFAULT 'open'",
        "ALTER TABLE incident ADD COLUMN resolved_ms INTEGER NOT NULL DEFAULT 0",
        "ALTER TABLE incident ADD COLUMN resolved_by TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE incident ADD COLUMN resolved_note TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE incident ADD COLUMN resolved_members TEXT NOT NULL DEFAULT '[]'",
        "ALTER TABLE alert_trace ADD COLUMN note TEXT NOT NULL DEFAULT ''",
    ] {
        if let Err(e) = db.execute(sql, []) {
            if !e.to_string().contains("duplicate column") {
                return Err(e.into());
            }
        }
    }
    Ok(db)
}

/// The incidents database connection, for the admin Database tool (None before `init`).
pub(crate) fn admin_db() -> Option<&'static Mutex<Connection>> {
    STORE.get().map(|s| &s.db)
}

/// Opens a throwaway incidents store for tests that need `/api/hook/event` past its
/// "not initialized" answer. Shares the tests' lock while opening; never held across an await.
#[cfg(test)]
pub(crate) fn init_for_test() {
    let _g = tests::SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    if STORE.get().is_some() {
        return;
    }
    let dir = std::env::temp_dir().join(format!("vserv-incidents-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    crate::secrets::init_for_test();
    let _ = open_at(&dir.join("incidents.db"), Conf { tick_sec: 10, window_min: 1, ..Default::default() });
}

/// Opened incidents since `since_ms` with an alert on one of `hosts` (newest first, at most 20):
/// `(id, title, max_severity, created_ms, state)`. Used by the AI approver as facts about the targets.
pub fn recent_on_hosts(hosts: &[String], since_ms: i64) -> Vec<(i64, String, String, i64, String)> {
    let Some(st) = STORE.get() else { return vec![] };
    let db = st.db.lock().unwrap();
    let Ok(mut q) = db.prepare(
        "SELECT id, title, max_severity, created_ms, members, state FROM incident WHERE opened=1 AND created_ms >= ?1 ORDER BY id DESC LIMIT 500",
    ) else {
        return vec![];
    };
    let rows = q.query_map([since_ms], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, i64>(3)?,
            r.get::<_, String>(4)?,
            r.get::<_, String>(5)?,
        ))
    });
    let Ok(rows) = rows else { return vec![] };
    rows.flatten()
        .filter(|(_, _, _, _, members, _)| {
            serde_json::from_str::<Vec<Value>>(members)
                .unwrap_or_default()
                .iter()
                .any(|m| m["alert"]["host"].as_str().is_some_and(|h| hosts.iter().any(|x| x.eq_ignore_ascii_case(h))))
        })
        .take(20)
        .map(|(id, t, sev, ms, _, state)| (id, t, sev, ms, state))
        .collect()
}

fn store() -> ApiResult<&'static Store> {
    STORE.get().ok_or_else(|| err(StatusCode::SERVICE_UNAVAILABLE, "alerts are not initialized"))
}

fn db_err(e: impl std::fmt::Display) -> ApiError {
    err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
}

/// A library update comes in as a new builtin version; a definition someone edited is left alone.
fn load_builtin_adapters(db: &Connection) -> anyhow::Result<()> {
    for (name, yaml) in BUILTIN_ADAPTERS {
        adapter::parse(yaml).map_err(|e| anyhow::anyhow!("built-in adapter {name}: {e}"))?;
        let latest: Option<(i64, String, bool)> = db
            .query_row(
                "SELECT version, yaml, builtin FROM event_adapter WHERE name=?1 ORDER BY version DESC LIMIT 1",
                [name],
                |r| Ok((r.get(0)?, r.get(1)?, r.get::<_, i64>(2)? == 1)),
            )
            .optional()?;
        let next = match latest {
            None => 1,
            Some((v, y, true)) if y != *yaml => v + 1,
            _ => continue,
        };
        db.execute(
            "INSERT INTO event_adapter (name, version, yaml, builtin, by, ms) VALUES (?1,?2,?3,1,'library',?4)",
            params![name, next, yaml, now_ms()],
        )?;
    }
    Ok(())
}

fn state_get(db: &Connection, k: &str) -> Option<String> {
    db.query_row("SELECT value FROM incident_state WHERE key=?1", [k], |r| r.get(0)).optional().ok().flatten()
}

fn state_set(db: &Connection, k: &str, v: &str) {
    let _ = db.execute(
        "INSERT INTO incident_state (key, value) VALUES (?1,?2) ON CONFLICT(key) DO UPDATE SET value=?2",
        params![k, v],
    );
}

// ---- sources -----------------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Deserialize, serde::Serialize)]
pub struct SourceOverrides {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_per_sec: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_burst: Option<f64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub group_by: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fingerprint_by: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub open_level: Option<Severity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_count: Option<u64>,
}

#[derive(Debug, Clone)]
struct Source {
    channel: String,
    adapter: String,
    overrides: SourceOverrides,
}

/// A source that is not revoked. A failed lookup is an error, never "no such source".
fn source(db: &Connection, name: &str) -> rusqlite::Result<Option<Source>> {
    db.query_row("SELECT channel, adapter, overrides FROM event_source WHERE name=?1 AND revoked=0", [name], |r| {
        Ok(Source {
            channel: r.get(0)?,
            adapter: r.get(1)?,
            overrides: serde_json::from_str(&r.get::<_, String>(2)?).unwrap_or_default(),
        })
    })
    .optional()
}

fn list_sources() -> ApiResult<Value> {
    let st = store()?;
    let db = st.db.lock().unwrap();
    let rows: Vec<(String, String, String, String, String, i64, i64)> = {
        let mut q = db
            .prepare("SELECT name, channel, adapter, overrides, created_by, created_ms, last_ms FROM event_source WHERE revoked=0 ORDER BY name")
            .map_err(db_err)?;
        let v = q
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)))
            .map_err(db_err)?
            .flatten()
            .collect();
        v
    };
    let out: Vec<Value> = rows
        .into_iter()
        .map(|(name, channel, adapter, ov, by, created, last)| {
            json!({"name": name, "channel": channel, "adapter": adapter,
                "overrides": serde_json::from_str::<Value>(&ov).unwrap_or(json!({})),
                "config": intake::describe_channel(&db, &channel, &name),
                "created_by": by, "created_ms": created, "last_ms": last})
        })
        .collect();
    Ok(json!({"sources": out}))
}

/// A new event source: what it is called, which adapter reads its events, overrides, and the
/// channel it comes in through with that channel's config (webhook: `{secret?}`).
#[derive(Deserialize)]
struct NewSource {
    name: String,
    adapter: String,
    #[serde(default = "webhook")]
    channel: String,
    #[serde(default)]
    config: Value,
    #[serde(default)]
    overrides: SourceOverrides,
}

fn webhook() -> String {
    "webhook".into()
}

fn create_source(s: &State, p: &Principal, b: &NewSource) -> ApiResult<Value> {
    p.need("event.manage")?;
    let name = b.name.trim();
    if name.is_empty()
        || name.len() > 64
        || !name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
    {
        return Err(err(StatusCode::BAD_REQUEST, "name: 1-64 chars of a-z 0-9 _"));
    }
    if RESERVED_SOURCES.contains(&name) {
        return Err(err(StatusCode::BAD_REQUEST, format!("{name} is reserved")));
    }
    if !intake::CHANNELS.contains(&b.channel.as_str()) {
        return Err(err(
            StatusCode::BAD_REQUEST,
            format!("channel {} is not available yet (channels: {})", b.channel, intake::CHANNELS.join(", ")),
        ));
    }
    let st = store()?;
    let mut db = st.db.lock().unwrap();
    if b.adapter != "native" && current_adapter(&db, &b.adapter).is_none() {
        return Err(err(StatusCode::BAD_REQUEST, format!("no adapter {}", b.adapter)));
    }
    let tx = db.transaction().map_err(db_err)?;
    let revoked: bool =
        tx.query_row("SELECT revoked=1 FROM event_source WHERE name=?1", [name], |r| r.get(0)).unwrap_or(false);
    if revoked {
        tx.execute("DELETE FROM event_source WHERE name=?1", [name]).map_err(db_err)?;
        intake::drop_channel(&tx, name);
    }
    let n = tx
        .execute(
            "INSERT OR IGNORE INTO event_source (name, channel, adapter, overrides, created_by, created_ms) VALUES (?1,?2,?3,?4,?5,?6)",
            params![name, b.channel, b.adapter, serde_json::to_string(&b.overrides).unwrap_or_default(), p.who(), now_ms()],
        )
        .map_err(db_err)?;
    if n == 0 {
        return Err(err(StatusCode::CONFLICT, "a source with that name exists"));
    }
    let shown =
        intake::create_channel(&tx, &b.channel, name, &b.config).map_err(|e| err(StatusCode::BAD_REQUEST, e))?;
    tx.commit().map_err(db_err)?;
    drop(db);
    s.store.audit(&p.who(), "event.source.create", name, &format!("{} via {}", b.adapter, b.channel), now_ms());
    // The channel's one-time values (webhook: URL and token) are shown once; only hashes are kept.
    let mut v = json!({"name": name, "channel": b.channel, "adapter": b.adapter});
    if let (Some(o), Some(extra)) = (v.as_object_mut(), shown.as_object()) {
        o.extend(extra.clone());
    }
    Ok(v)
}

fn revoke_source(s: &State, p: &Principal, name: &str) -> ApiResult<Value> {
    p.need("event.manage")?;
    let st = store()?;
    let n = st
        .db
        .lock()
        .unwrap()
        .execute("UPDATE event_source SET revoked=1 WHERE name=?1 AND revoked=0", [name])
        .map_err(db_err)?;
    if n == 0 {
        return Err(err(StatusCode::NOT_FOUND, "no such source"));
    }
    s.store.audit(&p.who(), "event.source.revoke", name, "", now_ms());
    Ok(json!({"revoked": true}))
}

// ---- adapters ----------------------------------------------------------------------------------

fn current_adapter(db: &Connection, name: &str) -> Option<(i64, String, bool)> {
    db.query_row(
        "SELECT version, yaml, builtin FROM event_adapter WHERE name=?1 ORDER BY version DESC LIMIT 1",
        [name],
        |r| Ok((r.get(0)?, r.get(1)?, r.get::<_, i64>(2)? == 1)),
    )
    .optional()
    .ok()
    .flatten()
}

fn list_adapters() -> ApiResult<Value> {
    let st = store()?;
    let db = st.db.lock().unwrap();
    let mut q = db
        .prepare(
            "SELECT a.name, a.version, a.yaml, a.builtin, a.by, a.ms FROM event_adapter a
             WHERE a.version = (SELECT MAX(version) FROM event_adapter b WHERE b.name=a.name) ORDER BY a.name",
        )
        .map_err(db_err)?;
    let rows = q
        .query_map([], |r| {
            let yaml: String = r.get(2)?;
            let desc = adapter::parse(&yaml).map(|d| d.description).unwrap_or_default();
            Ok(json!({"name": r.get::<_, String>(0)?, "version": r.get::<_, i64>(1)?, "description": desc,
                "builtin": r.get::<_, i64>(3)? == 1, "by": r.get::<_, String>(4)?, "ms": r.get::<_, i64>(5)?}))
        })
        .map_err(db_err)?
        .flatten()
        .collect::<Vec<_>>();
    Ok(json!({"adapters": rows, "native": "the common form, for external connectors"}))
}

fn get_adapter(name: &str) -> ApiResult<Value> {
    let st = store()?;
    let db = st.db.lock().unwrap();
    let mut q = db
        .prepare("SELECT version, yaml, builtin, by, ms FROM event_adapter WHERE name=?1 ORDER BY version DESC")
        .map_err(db_err)?;
    let versions = q
        .query_map([name], |r| {
            Ok(json!({"version": r.get::<_, i64>(0)?, "yaml": r.get::<_, String>(1)?, "builtin": r.get::<_, i64>(2)? == 1,
                "by": r.get::<_, String>(3)?, "ms": r.get::<_, i64>(4)?}))
        })
        .map_err(db_err)?
        .flatten()
        .collect::<Vec<_>>();
    if versions.is_empty() {
        return Err(err(StatusCode::NOT_FOUND, format!("no adapter {name}")));
    }
    Ok(json!({"name": name, "current": versions[0], "versions": versions}))
}

/// Saves a new version. The definition's `name` must match.
fn put_adapter(s: &State, p: &Principal, name: &str, yaml: &str) -> ApiResult<Value> {
    p.need("event.manage")?;
    let d = adapter::parse(yaml).map_err(|e| err(StatusCode::BAD_REQUEST, e))?;
    if d.name != name {
        return Err(err(StatusCode::BAD_REQUEST, format!("the definition says name: {}, not {name}", d.name)));
    }
    let st = store()?;
    let db = st.db.lock().unwrap();
    let v = current_adapter(&db, name).map(|x| x.0).unwrap_or(0) + 1;
    db.execute(
        "INSERT INTO event_adapter (name, version, yaml, builtin, by, ms) VALUES (?1,?2,?3,0,?4,?5)",
        params![name, v, yaml, p.who(), now_ms()],
    )
    .map_err(db_err)?;
    s.store.audit(&p.who(), "event.adapter.save", name, &format!("v{v}"), now_ms());
    Ok(json!({"name": name, "version": v}))
}

/// Runs a body through a source's adapter (with its overrides) or a named adapter / definition.
/// An event through its source's adapter. The adapter sees the body (JSON) and nothing of the
/// channel; the alerts get the channel only as the `channel` label.
fn adapt(db: &Connection, ev: &intake::Event, src: &Source, c: &Conf) -> Result<Vec<Alert>, String> {
    let body: Value = serde_json::from_slice(&ev.body).map_err(|e| {
        format!("not JSON ({}): {e}", if ev.content_type.is_empty() { "no content type" } else { &ev.content_type })
    })?;
    let mut alerts = run_adapter(db, &ev.source, &src.adapter, &overrides_of(&src.overrides), &body, c)?;
    for a in &mut alerts {
        a.labels.insert("channel".into(), ev.channel.clone());
    }
    Ok(alerts)
}

fn run_adapter(
    db: &Connection,
    source_name: &str,
    adapter_name: &str,
    ov: &Overrides,
    body: &Value,
    c: &Conf,
) -> Result<Vec<Alert>, String> {
    if adapter_name == "native" {
        return adapter::native(source_name, body, ov, &c.keys);
    }
    let (_, yaml, _) = current_adapter(db, adapter_name).ok_or_else(|| format!("no adapter {adapter_name}"))?;
    let d = adapter::parse(&yaml)?;
    adapter::apply(&d, source_name, body, ov, &c.keys)
}

#[derive(Deserialize)]
struct TestBody {
    #[serde(default)]
    source: String,
    #[serde(default)]
    adapter: String,
    /// A definition to try without saving it.
    #[serde(default)]
    yaml: String,
    body: Value,
}

fn test_adapter(s: &State, p: &Principal, b: &TestBody) -> ApiResult<Value> {
    p.need("incident.view")?;
    let st = store()?;
    let c = st.conf.clone();
    let db = st.db.lock().unwrap();
    let (src_name, ov) = match source(&db, &b.source).map_err(anyhow::Error::from)? {
        Some(src) if !b.source.is_empty() => (b.source.clone(), (src.adapter, overrides_of(&src.overrides))),
        _ => (
            if b.source.is_empty() { "test".to_string() } else { b.source.clone() },
            (b.adapter.clone(), Overrides::default()),
        ),
    };
    let (adapter_name, ov) = ov;
    let res = if !b.yaml.trim().is_empty() {
        adapter::parse(&b.yaml).and_then(|d| adapter::apply(&d, &src_name, &b.body, &ov, &c.keys))
    } else if adapter_name.is_empty() {
        Err("give a source, an adapter or a definition".to_string())
    } else {
        run_adapter(&db, &src_name, &adapter_name, &ov, &b.body, &c)
    };
    drop(db);
    let alerts = res.map_err(|e| err(StatusCode::BAD_REQUEST, e))?;
    let out: Vec<Value> = alerts
        .iter()
        .map(|a| {
            let host = host_match(s, &a.host);
            json!({"alert": a, "fingerprint": a.fingerprint, "group_key": a.group_key, "matched_host": host})
        })
        .collect();
    Ok(json!({"alerts": out}))
}

fn overrides_of(o: &SourceOverrides) -> Overrides {
    Overrides { fingerprint_by: o.fingerprint_by.clone(), group_by: o.group_by.clone() }
}

/// A VIRCA host whose hostname or vid is `name` (case-insensitive), as {vid, hostname, group}.
fn host_match(s: &State, name: &str) -> Value {
    if name.is_empty() {
        return Value::Null;
    }
    let hosts = s.store.list().unwrap_or_default();
    hosts
        .iter()
        .find(|h| {
            h.virca_id == name
                || h.hostname.eq_ignore_ascii_case(name)
                || h.hostname.split('.').next().is_some_and(|x| x.eq_ignore_ascii_case(name))
        })
        .map(|h| json!({"vid": h.virca_id, "hostname": h.hostname, "group": h.action_group}))
        .unwrap_or(Value::Null)
}

// ---- rules -------------------------------------------------------------------------------------

const DEFAULT_RULES: &str = "- name: everything\n  when: {}\n  do:\n    - notify: {}\n";

fn current_rules(db: &Connection) -> (i64, String) {
    db.query_row("SELECT version, yaml FROM incident_rules ORDER BY version DESC LIMIT 1", [], |r| {
        Ok((r.get(0)?, r.get(1)?))
    })
    .optional()
    .ok()
    .flatten()
    .unwrap_or((0, DEFAULT_RULES.to_string()))
}

/// For the setup checklist: (active sources, sources that ever posted, processor on, rules version).
pub fn setup_facts(s: &State) -> (i64, i64, bool, i64) {
    let Ok(st) = store() else { return (0, 0, false, 0) };
    let db = st.db.lock().unwrap();
    let (n, used): (i64, i64) = db
        .query_row("SELECT COUNT(*), COALESCE(SUM(last_ms > 0), 0) FROM event_source WHERE revoked=0", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .unwrap_or((0, 0));
    let version = current_rules(&db).0;
    drop(db);
    let pr = processor(s);
    (n, used, pr.enabled, version)
}

/// Names of the current incident rules whose flow or AI action runs as MCP token `token`.
pub fn rules_running_as(token: &str) -> Vec<String> {
    let Ok(st) = store() else { return vec![] };
    let (_, yaml) = current_rules(&st.db.lock().unwrap());
    let is = |r: &str| r.trim_start_matches("mcp:") == token;
    rules::parse_stored(&yaml)
        .map(|(r, _)| r)
        .unwrap_or_default()
        .into_iter()
        .filter(|r| {
            r.actions
                .iter()
                .any(|a| a.flow_action().is_some_and(|f| is(&f.run_as)) || a.ai_action().is_some_and(|x| is(&x.run_as)))
        })
        .map(|r| r.name)
        .collect()
}

/// Moves every incident rule action that runs as token `from` to token `to`, saved as a new rules
/// version by `p` (so each action is approved again by the registration rule). Returns the save result.
pub fn move_run_as(s: &State, p: &Principal, from: &str, to: &str) -> ApiResult<Value> {
    let st = store()?;
    let (_, yaml) = current_rules(&st.db.lock().unwrap());
    let from = regex::escape(from.trim_start_matches("mcp:"));
    let re = regex::Regex::new(&format!(r#"(run_as:\s*)(["']?)(?:mcp:)?{from}(["']?)(\s*[,}}\n]|$)"#))
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let to = to.trim_start_matches("mcp:").to_string();
    let moved = re.replace_all(&yaml, |c: &regex::Captures| format!("{}{}{}{}{}", &c[1], &c[2], to, &c[3], &c[4]));
    if moved == yaml {
        return Ok(json!({"changed": false}));
    }
    let mut v = put_rules(s, p, &moved, &format!("run_as moved to {to}"))?;
    v["changed"] = json!(true);
    Ok(v)
}

/// Names of the current incident rules that start this ActionFlow.
pub fn rules_using_flow(flow: &str) -> Vec<String> {
    let Ok(st) = store() else { return vec![] };
    let (_, yaml) = current_rules(&st.db.lock().unwrap());
    rules::parse_stored(&yaml)
        .map(|(r, _)| r)
        .unwrap_or_default()
        .into_iter()
        .filter(|r| r.actions.iter().any(|a| a.flow_action().is_some_and(|f| f.name == flow)))
        .map(|r| r.name)
        .collect()
}

fn get_rules(s: &State, p: &Principal) -> ApiResult<Value> {
    p.need("incident.view")?;
    let st = store()?;
    let (version, yaml) = current_rules(&st.db.lock().unwrap());
    Ok(json!({"version": version, "yaml": yaml, "processor": processor(s)}))
}

/// `POST /api/incident-rules/validate` (and MCP `validate_incident_rules`): checks with the save
/// parser and returns the rules in the fixed format with what changed; never saves. Needs the edit
/// permission.
fn validate_rules(p: &Principal, yaml: &str) -> ApiResult<Value> {
    p.need("incident.rules")?;
    Ok(json!(virca_incident::rules_fix::check(yaml)))
}

fn put_rules(s: &State, p: &Principal, yaml: &str, note: &str) -> ApiResult<Value> {
    p.need("incident.rules")?;
    let parsed = rules::parse(yaml).map_err(|e| err(StatusCode::BAD_REQUEST, e))?;
    // Choosing destinations or levels is notification routing: it needs notify.manage as well.
    for r in &parsed {
        for n in r.actions.iter().filter_map(|a| a.notify_action()) {
            if n.to.is_empty() && n.level.is_none() {
                continue;
            }
            if !p.has("notify.manage") {
                return Err(err(
                    StatusCode::FORBIDDEN,
                    format!("{}: notify to/level needs permission notify.manage", r.name),
                ));
            }
            let mut to: Vec<crate::notify::Dest> =
                n.dests().into_iter().map(|(kind, target)| crate::notify::Dest { kind, target }).collect();
            crate::notify::check_dests(s, &mut to)
                .map_err(|e| err(StatusCode::BAD_REQUEST, format!("{}: notify.to: {}", r.name, e.1)))?;
        }
    }
    // Run as: a token the editor may choose, within the editor's own level on its targets.
    let st = store()?;
    let before = rules::parse_stored(&current_rules(&st.db.lock().unwrap()).1).map(|(r, _)| r).unwrap_or_default();
    run_as::check_actions(s, p, &parsed, &before)?;
    let db = st.db.lock().unwrap();
    db.execute(
        "INSERT INTO incident_rules (yaml, by, ms, note) VALUES (?1,?2,?3,?4)",
        params![yaml, p.who(), now_ms(), note],
    )
    .map_err(db_err)?;
    let v = db.last_insert_rowid();
    drop(db);
    run_as::audit_changes(s, p, &parsed, &before);
    s.store.audit(&p.who(), "incident.rules.save", &format!("v{v}"), note, now_ms());
    Ok(json!({"version": v}))
}

fn rules_history(p: &Principal) -> ApiResult<Value> {
    p.need("incident.view")?;
    let st = store()?;
    let db = st.db.lock().unwrap();
    let mut q = db
        .prepare("SELECT version, yaml, by, ms, note FROM incident_rules ORDER BY version DESC LIMIT 50")
        .map_err(db_err)?;
    let rows = q
        .query_map([], |r| {
            Ok(json!({"version": r.get::<_, i64>(0)?, "yaml": r.get::<_, String>(1)?, "by": r.get::<_, String>(2)?,
                "ms": r.get::<_, i64>(3)?, "note": r.get::<_, String>(4)?}))
        })
        .map_err(db_err)?
        .flatten()
        .collect::<Vec<_>>();
    Ok(json!({"history": rows}))
}

fn revert_rules(s: &State, p: &Principal, version: i64) -> ApiResult<Value> {
    let yaml: String = {
        let st = store()?;
        let db = st.db.lock().unwrap();
        db.query_row("SELECT yaml FROM incident_rules WHERE version=?1", [version], |r| r.get(0))
            .optional()
            .map_err(db_err)?
            .ok_or_else(|| err(StatusCode::NOT_FOUND, "no such version"))?
    };
    put_rules(s, p, &yaml, &format!("revert to v{version}"))
}

// ---- processor setting -------------------------------------------------------------------------

/// Whether queued events are processed. Rule actions act as their own Run-as tokens, never as the
/// processor.
#[derive(Debug, Clone, Default, Deserialize, serde::Serialize)]
struct ProcessorSetting {
    #[serde(default)]
    enabled: bool,
}

fn processor(s: &State) -> ProcessorSetting {
    s.store.setting(PROCESSOR_SETTING).ok().flatten().and_then(|v| serde_json::from_str(&v).ok()).unwrap_or_default()
}

/// Whether queued events are being processed; intake channels tell their sender when they are not.
pub(crate) fn processor_on(s: &State) -> bool {
    processor(s).enabled
}

fn set_processor(s: &State, p: &Principal, b: &ProcessorSetting) -> ApiResult<Value> {
    p.need("incident.rules")?;
    let v = ProcessorSetting { enabled: b.enabled };
    s.store
        .set_setting(PROCESSOR_SETTING, &serde_json::to_string(&v).unwrap_or_default(), &p.who(), now_ms())
        .map_err(db_err)?;
    Ok(json!(v))
}

// ---- status ------------------------------------------------------------------------------------

#[derive(Default)]
struct Stats {
    last_tick_ms: AtomicU64,
    took_ms: AtomicU64,
    parsed: AtomicU64,
    incidents: AtomicU64,
    rejected_rate: AtomicU64,
    rejected_full: AtomicU64,
}

static STATS: OnceLock<Stats> = OnceLock::new();

fn stats() -> &'static Stats {
    STATS.get_or_init(Stats::default)
}

fn status(s: &State, p: &Principal) -> ApiResult<Value> {
    p.need("incident.view")?;
    let st = store()?;
    let c = &st.conf;
    let db = st.db.lock().unwrap();
    let count = |q: &str| db.query_row(q, [], |r| r.get::<_, i64>(0)).unwrap_or(0);
    let queued = count("SELECT COUNT(*) FROM event_in WHERE dead=0");
    let waiting = count("SELECT COUNT(*) FROM alert_item WHERE done=0");
    let mut q = db
        .prepare("SELECT id, source, received_ms, tries, error FROM event_in WHERE dead=1 ORDER BY id DESC LIMIT 50")
        .map_err(db_err)?;
    let dead = q
        .query_map([], |r| {
            Ok(json!({"id": r.get::<_, i64>(0)?, "source": r.get::<_, String>(1)?, "received_ms": r.get::<_, i64>(2)?,
                "tries": r.get::<_, i64>(3)?, "error": r.get::<_, String>(4)?}))
        })
        .map_err(db_err)?
        .flatten()
        .collect::<Vec<_>>();
    let x = stats();
    let mut v = json!({
        "processor": processor(s),
        "queued": queued, "in_open_windows": waiting, "dead": dead,
        "last_tick_ms": x.last_tick_ms.load(Ordering::Relaxed), "last_tick_took_ms": x.took_ms.load(Ordering::Relaxed),
        "parsed_total": x.parsed.load(Ordering::Relaxed), "incidents_total": x.incidents.load(Ordering::Relaxed),
        "rejected_rate_total": x.rejected_rate.load(Ordering::Relaxed), "rejected_full_total": x.rejected_full.load(Ordering::Relaxed),
        "settings": {"tick_sec": c.tick_sec, "window_ms": c.window_ms(), "group_by": c.keys.group_by, "fingerprint_by": c.keys.fingerprint_by,
            "open_level": c.open_level.as_str(), "min_count": c.min_count, "rerun_min": c.rerun_min,
            "rate_per_sec": c.rate_per_sec, "rate_burst": c.rate_burst, "queue_max": c.queue_max, "body_max_kb": c.body_max_kb},
    });
    drop(q);
    drop(db);
    v["health"] = health::snapshot();
    let db = st.db.lock().unwrap();
    let mut q = db
        .prepare("SELECT id, incident_id, rule, kind, status, ref, started_ms FROM incident_action WHERE status IN ('running','approval','queued') ORDER BY id")
        .map_err(db_err)?;
    v["in_flight"] = json!(q
        .query_map([], |r| Ok(json!({"id": r.get::<_, i64>(0)?, "incident_id": r.get::<_, i64>(1)?, "rule": r.get::<_, String>(2)?,
            "kind": r.get::<_, String>(3)?, "status": r.get::<_, String>(4)?, "ref": r.get::<_, String>(5)?, "started_ms": r.get::<_, i64>(6)?})))
        .map_err(db_err)?
        .flatten()
        .collect::<Vec<_>>());
    v["settings"]["flow_max"] = json!(c.flow_max);
    v["settings"]["ai_max"] = json!(c.ai_max);
    v["settings"]["ai_timeout_sec"] = json!(c.ai_timeout_sec);
    v["settings"]["ai_session_hours"] = json!(c.ai_session_hours);
    Ok(v)
}

fn reprocess(s: &State, p: &Principal, id: Option<i64>) -> ApiResult<Value> {
    p.need("event.manage")?;
    let st = store()?;
    let db = st.db.lock().unwrap();
    let n = match id {
        Some(i) => db.execute("UPDATE event_in SET dead=0, tries=0, error='' WHERE id=?1 AND dead=1", [i]),
        None => db.execute("UPDATE event_in SET dead=0, tries=0, error='' WHERE dead=1", []),
    }
    .map_err(db_err)?;
    s.store.audit(
        &p.who(),
        "event.reprocess",
        &id.map(|i| i.to_string()).unwrap_or_else(|| "all".into()),
        &format!("{n}"),
        now_ms(),
    );
    Ok(json!({"requeued": n}))
}

fn incident_row(r: &rusqlite::Row) -> rusqlite::Result<Value> {
    Ok(json!({"id": r.get::<_, i64>(0)?, "window_ms": r.get::<_, i64>(1)?, "group_key": r.get::<_, String>(2)?,
        "title": r.get::<_, String>(3)?, "max_severity": r.get::<_, String>(4)?, "count": r.get::<_, i64>(5)?,
        "opened": r.get::<_, i64>(6)? == 1, "root_id": r.get::<_, i64>(7)?, "prev_id": r.get::<_, i64>(8)?,
        "rules": serde_json::from_str::<Value>(&r.get::<_, String>(9)?).unwrap_or(json!([])),
        "members": serde_json::from_str::<Value>(&r.get::<_, String>(10)?).unwrap_or(json!([])),
        "created_ms": r.get::<_, i64>(11)?, "state": r.get::<_, String>(12)?, "resolved_ms": r.get::<_, i64>(13)?,
        "resolved_by": r.get::<_, String>(14)?, "resolved_note": r.get::<_, String>(15)?}))
}

/// Incidents created in `[from, to)` for ActionPage `query("incidents")`, newest first, at most
/// `cap` rows, each with the actions its rules started. Empty when incidents are not initialized.
pub fn page_rows(from: i64, to: i64, cap: usize) -> Result<Vec<Value>, String> {
    let Some(st) = STORE.get() else { return Ok(vec![]) };
    let db = st.db.lock().unwrap();
    let mut q = db
        .prepare(
            "SELECT id, title, max_severity, count, opened, rules, group_key, created_ms FROM incident
             WHERE created_ms >= ?1 AND created_ms < ?2 ORDER BY id DESC LIMIT ?3",
        )
        .map_err(|e| e.to_string())?;
    let mut rows: Vec<Value> = q
        .query_map(params![from, to, cap as i64], |r| {
            Ok(json!({"id": r.get::<_, i64>(0)?, "title": r.get::<_, String>(1)?, "severity": r.get::<_, String>(2)?,
                "count": r.get::<_, i64>(3)?, "opened": r.get::<_, i64>(4)? == 1,
                "rules": serde_json::from_str::<Value>(&r.get::<_, String>(5)?).unwrap_or(json!([])),
                "group_key": r.get::<_, String>(6)?, "created": r.get::<_, i64>(7)?, "actions": []}))
        })
        .map_err(|e| e.to_string())?
        .collect::<Result<_, _>>()
        .map_err(|e| e.to_string())?;
    let mut a = db
        .prepare(
            "SELECT incident_id, rule, kind, status, ref FROM incident_action WHERE incident_id IN
             (SELECT id FROM incident WHERE created_ms >= ?1 AND created_ms < ?2) ORDER BY id",
        )
        .map_err(|e| e.to_string())?;
    let acts = a
        .query_map(params![from, to], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                json!({"rule": r.get::<_, String>(1)?, "kind": r.get::<_, String>(2)?,
                "status": r.get::<_, String>(3)?, "ref": r.get::<_, String>(4)?}),
            ))
        })
        .map_err(|e| e.to_string())?;
    let mut by_id: std::collections::HashMap<i64, Vec<Value>> = std::collections::HashMap::new();
    for x in acts.flatten() {
        by_id.entry(x.0).or_default().push(x.1);
    }
    for r in &mut rows {
        if let Some(v) = r["id"].as_i64().and_then(|id| by_id.remove(&id)) {
            r["actions"] = Value::Array(v);
        }
    }
    Ok(rows)
}

/// A person (or token) closes or reopens an incident.
fn set_state(s: &State, p: &Principal, id: i64, resolve: bool, note: &str) -> ApiResult<Value> {
    p.need("incident.resolve")?;
    let st = store()?;
    let note: String = note.trim().chars().take(1000).collect();
    let who = p.mcp_audit_actor();
    let changed =
        if resolve { lifecycle::resolve(s, st, id, &who, &note)? } else { lifecycle::reopen(s, st, id, &who, &note)? };
    if !changed {
        let db = st.db.lock().unwrap();
        let cur = lifecycle::state_of(&db, id);
        let opened: Option<i64> =
            db.query_row("SELECT opened FROM incident WHERE id=?1", [id], |r| r.get(0)).optional().map_err(db_err)?;
        return Err(match opened {
            None => err(StatusCode::NOT_FOUND, "no such incident"),
            Some(0) => err(StatusCode::CONFLICT, "this group of alerts did not open an incident"),
            _ => err(StatusCode::CONFLICT, format!("the incident is already {}", cur["state"].as_str().unwrap_or(""))),
        });
    }
    s.store.audit(
        &p.who(),
        if resolve { "incident.resolve" } else { "incident.reopen" },
        &id.to_string(),
        &note,
        now_ms(),
    );
    incident_one(s, p, id)
}

fn incident_one(s: &State, p: &Principal, id: i64) -> ApiResult<Value> {
    p.need("incident.view")?;
    let st = store()?;
    let db = st.db.lock().unwrap();
    let mut v = db
        .query_row(
            "SELECT id, window_ms, group_key, title, max_severity, count, opened, root_id, prev_id, rules, members, created_ms, state, resolved_ms, resolved_by, resolved_note FROM incident WHERE id=?1",
            [id],
            incident_row,
        )
        .optional()
        .map_err(db_err)?
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "no such incident"))?;
    let mut q =
        db.prepare("SELECT ms, kind, text FROM incident_log WHERE incident_id=?1 ORDER BY id").map_err(db_err)?;
    let log = q
        .query_map([id], |r| {
            Ok(json!({"ms": r.get::<_, i64>(0)?, "kind": r.get::<_, String>(1)?, "text": r.get::<_, String>(2)?}))
        })
        .map_err(db_err)?
        .flatten()
        .collect::<Vec<_>>();
    v["timeline"] = json!(log);
    v["actions"] = json!(actions::actions_of(&db, id));
    v["runs"] = json!(actions::runs_of(s, &db, id));
    views::detail_extra(&db, &mut v);
    Ok(v)
}

// ---- processor ---------------------------------------------------------------------------------

/// Starts the queue writer and the processor. Call once from the runtime.
pub fn spawn(s: Arc<State>) {
    let Some(st) = STORE.get() else { return };
    intake::spawn_writer();
    actions::spawn(s.clone());
    intake::watcher::spawn(s.clone());
    health::spawn_watchdog(s.clone());
    let tick = std::time::Duration::from_secs(st.conf.tick_sec);
    health::supervise("processor", move || {
        let s = s.clone();
        async move {
            let mut t = tokio::time::interval(tick);
            t.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                t.tick().await;
                let st2 = s.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    let now = now_ms();
                    let started = Instant::now();
                    if let Err(e) = tick_once(&st2, now) {
                        health::record("processor", now, started.elapsed().as_millis() as u64, 0, Some(&e.to_string()));
                        tracing::warn!(target: "incident", error = %e, "processor tick failed");
                    }
                })
                .await;
            }
        }
    });
}

/// With the processor off, events still come in and wait. Say so in the log, at most every ten
/// minutes, so a 202 with no incident has a visible reason.
fn warn_waiting(st: &Store, now: i64) {
    static LAST: AtomicU64 = AtomicU64::new(0);
    let last = LAST.load(Ordering::Relaxed) as i64;
    if last != 0 && now - last < 600_000 {
        return;
    }
    let queued: i64 =
        st.db.lock().unwrap().query_row("SELECT COUNT(*) FROM event_in WHERE dead=0", [], |r| r.get(0)).unwrap_or(0);
    if queued > 0 {
        LAST.store(now as u64, Ordering::Relaxed);
        tracing::warn!(target: "incident", queued, "the incident processor is off: queued events wait until it is turned on");
    }
}

/// One processor pass. Public for tests.
pub fn tick_once(s: &State, now: i64) -> anyhow::Result<()> {
    let Some(st) = STORE.get() else { return Ok(()) };
    let setting = processor(s);
    if !setting.enabled {
        warn_waiting(st, now);
        health::record("processor", now, 0, 0, None);
        return Ok(());
    }
    let started = Instant::now();
    let c = st.conf.clone();
    let parsed = parse_queue(st, &c)?;
    let made = close_windows(s, st, &c, now)?;
    purge(st, &c, now);
    let x = stats();
    x.last_tick_ms.store(now as u64, Ordering::Relaxed);
    x.took_ms.store(started.elapsed().as_millis() as u64, Ordering::Relaxed);
    x.parsed.fetch_add(parsed, Ordering::Relaxed);
    x.incidents.fetch_add(made, Ordering::Relaxed);
    health::record("processor", now, started.elapsed().as_millis() as u64, parsed + made, None);
    actions::wake();
    if started.elapsed().as_secs() >= c.tick_sec {
        tracing::warn!(target: "incident", took_ms = started.elapsed().as_millis() as u64, "processor tick took longer than incident.tick.sec");
    }
    Ok(())
}

fn window_of(ms: i64, c: &Conf) -> i64 {
    let w = c.window_ms();
    ms - ms.rem_euclid(w)
}

/// Queue -> adapter -> alert items. Bodies that fail `event.retry.max` times become dead letters.
fn parse_queue(st: &Store, c: &Conf) -> anyhow::Result<u64> {
    let mut db = st.db.lock().unwrap();
    let jobs: Vec<(i64, intake::Event, i64)> = {
        let mut q = db.prepare(
            "SELECT id, source, channel, received_ms, content_type, meta, raw, tries FROM event_in WHERE dead=0 ORDER BY id LIMIT ?1",
        )?;
        let rows = q
            .query_map([c.tick_max], |r| {
                let ev = intake::Event {
                    source: r.get(1)?,
                    channel: r.get(2)?,
                    received_ms: r.get(3)?,
                    content_type: r.get(4)?,
                    meta: serde_json::from_str(&r.get::<_, String>(5)?).unwrap_or(Value::Null),
                    body: r.get(6)?,
                };
                Ok((r.get(0)?, ev, r.get(7)?))
            })?
            .flatten()
            .collect();
        rows
    };
    let mut sources: BTreeMap<String, Option<Source>> = BTreeMap::new();
    let mut n = 0u64;
    let tx = db.transaction()?;
    for (id, ev, tries) in jobs {
        let name = ev.source.clone();
        let src = match sources.get(&name) {
            Some(src) => src.clone(),
            // A failed lookup ends the round with nothing changed; the events are read again.
            None => sources.entry(name.clone()).or_insert(source(&tx, &name)?).clone(),
        };
        let res = match src {
            None => Err(format!("source {name} no longer exists")),
            Some(src) => adapt(&tx, &ev, &src, c),
        };
        match res {
            Ok(alerts) => {
                // The body stays for event.raw.keep.days so the Incidents view can show it.
                let raw_id = if c.raw_keep_days > 0 {
                    tx.execute(
                        "INSERT INTO event_raw (source, channel, received_ms, content_type, raw) VALUES (?1,?2,?3,?4,?5)",
                        params![name, ev.channel, ev.received_ms, ev.content_type, ev.body],
                    )?;
                    tx.last_insert_rowid()
                } else {
                    0
                };
                let received = ev.received_ms;
                for mut a in alerts {
                    if a.starts_ms == 0 {
                        a.starts_ms = received;
                    }
                    tx.execute(
                        "INSERT INTO alert_item (window_ms, received_ms, alert) VALUES (?1,?2,?3)",
                        params![window_of(received, c), received, serde_json::to_string(&a)?],
                    )?;
                    tx.execute(
                        "INSERT OR REPLACE INTO alert_trace (item_id, raw_id) VALUES (?1,?2)",
                        params![tx.last_insert_rowid(), raw_id],
                    )?;
                    n += 1;
                }
                tx.execute("DELETE FROM event_in WHERE id=?1", [id])?;
            }
            Err(e) => {
                let dead = tries + 1 >= c.retry_max;
                tx.execute(
                    "UPDATE event_in SET tries=tries+1, error=?2, dead=?3 WHERE id=?1",
                    params![id, e, dead as i64],
                )?;
            }
        }
    }
    tx.commit()?;
    Ok(n)
}

/// Bundles every ended window into incidents and runs the rules on them.
/// A received alert: item id, the alert, received ms.
type Item = (i64, Alert, i64);

fn close_windows(s: &State, st: &Store, c: &Conf, now: i64) -> anyhow::Result<u64> {
    let w = c.window_ms();
    let windows: Vec<i64> = {
        let db = st.db.lock().unwrap();
        let mut q = db.prepare(
            "SELECT DISTINCT window_ms FROM alert_item WHERE done=0 AND window_ms + ?1 <= ?2 ORDER BY window_ms",
        )?;
        let v = q.query_map(params![w, now], |r| r.get(0))?.flatten().collect();
        v
    };
    let mut made = 0;
    for win in windows {
        let (items, overrides, rules_yaml) = {
            let db = st.db.lock().unwrap();
            let mut q = db.prepare("SELECT id, received_ms, alert FROM alert_item WHERE done=0 AND window_ms=?1")?;
            let items: Vec<(i64, Alert, i64)> = q
                .query_map([win], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?, r.get::<_, String>(2)?)))?
                .flatten()
                .filter_map(|(id, ms, j)| serde_json::from_str::<Alert>(&j).ok().map(|a| (id, a, ms)))
                .collect();
            let mut ov: BTreeMap<String, SourceOverrides> = BTreeMap::new();
            for (_, a, _) in &items {
                if !ov.contains_key(&a.source) {
                    ov.insert(a.source.clone(), source(&db, &a.source)?.map(|x| x.overrides).unwrap_or_default());
                }
            }
            (items, ov, current_rules(&db).1)
        };
        let rules = match rules::parse_stored(&rules_yaml) {
            Ok((rules, problems)) => {
                // Actions saved before run_as was required stay and fail when they run.
                for p in problems {
                    tracing::warn!(target: "incident", problem = %p, "saved incident rule action will fail");
                }
                rules
            }
            Err(e) => {
                tracing::warn!(target: "incident", error = %e, "saved incident rules do not parse; notifying every incident");
                rules::parse(DEFAULT_RULES).unwrap_or_default()
            }
        };
        let rule_for = |src: &str| {
            let o = overrides.get(src);
            OpenRule {
                open_level: o.and_then(|x| x.open_level).unwrap_or(c.open_level),
                min_count: o.and_then(|x| x.min_count).unwrap_or(c.min_count),
            }
        };
        let minute = {
            use chrono::Timelike;
            let t = chrono::Local::now();
            t.hour() * 60 + t.minute()
        };
        // A sender's resolved events close what they resolve; they do not open incidents.
        let (resolved, mut items): (Vec<Item>, Vec<Item>) =
            items.into_iter().partition(|(_, a, _)| a.status == "resolved");
        intake::watcher::carry_newest_report(items.iter_mut().map(|(_, a, _)| a));
        // Which bundle each received alert went into (same key rule as `bundle`).
        let item_keys: Vec<(i64, String)> = items
            .iter()
            .map(|(id, a, _)| {
                (*id, if a.group_key.is_empty() { format!("solo:{}", a.fingerprint) } else { a.group_key.clone() })
            })
            .collect();
        // A repeat of an alert (same fingerprint) in the same window is counted, not a new member.
        let mut seen_fp: std::collections::HashSet<(String, String)> = Default::default();
        let repeats: Vec<i64> = items
            .iter()
            .filter(|(_, a, _)| !seen_fp.insert((a.group_key.clone(), a.fingerprint.clone())))
            .map(|(id, _, _)| *id)
            .collect();
        let mut made_for: HashMap<String, i64> = HashMap::new();
        let mut not_opened: HashMap<String, String> = HashMap::new();
        for b in bundle(items.into_iter().map(|(_, a, ms)| (a, ms)).collect()) {
            let opens = b.opens(rule_for);
            if !opens {
                not_opened.insert(b.group_key.clone(), why_not_opened(&b, rule_for));
            }
            let hit: Vec<&rules::Rule> = if opens { rules::matching(&rules, &b, minute) } else { Vec::new() };
            let notify = opens && (hit.is_empty() || hit.iter().any(|r| r.actions.iter().any(|a| a.notify.is_some())));
            let id = save_incident(st, c, &b, win, opens, &hit, now)?;
            made_for.insert(b.group_key.clone(), id);
            if opens {
                let hosts: Vec<String> =
                    b.members.iter().map(|m| m.alert.host.clone()).filter(|h| !h.is_empty()).collect();
                crate::ai_approver::note_incident(s, &hosts, id, now);
            }
            if opens {
                made += 1;
                let db = st.db.lock().unwrap();
                for r in &hit {
                    for (i, a) in r.actions.iter().enumerate() {
                        actions::queue(&db, c, id, &b, &r.name, i, a, now);
                    }
                }
            }
            if notify {
                emit_opened(s, st, id, &b, &hit);
            }
        }
        {
            let db = st.db.lock().unwrap();
            for (item, key) in &item_keys {
                if let Some(iid) = made_for.get(key) {
                    let note = match (not_opened.get(key), repeats.contains(item)) {
                        (Some(why), _) => why.clone(),
                        (None, true) => "repeat: the same alert again in this window, counted in the incident".into(),
                        (None, false) => String::new(),
                    };
                    db.execute(
                        "UPDATE alert_trace SET incident_id=?2, note=?3 WHERE item_id=?1",
                        params![item, iid, note],
                    )?;
                }
            }
        }
        // After this window's incidents exist: a firing and its resolve in one window close it too.
        let refs: Vec<(usize, &Alert)> = resolved.iter().enumerate().map(|(i, (_, a, _))| (i, a)).collect();
        let matched = lifecycle::apply_resolved(s, st, &refs)?;
        {
            let db = st.db.lock().unwrap();
            for (i, (item, _, _)) in resolved.iter().enumerate() {
                let hit = matched.iter().find(|(m, _)| *m == i).map(|(_, iid)| *iid);
                let note = match hit {
                    Some(iid) => format!("resolved: closes its alert in incident #{iid}"),
                    None => {
                        "resolved: no open incident has this alert (or it fired again since), nothing to close".into()
                    }
                };
                db.execute(
                    "UPDATE alert_trace SET incident_id=?2, note=?3 WHERE item_id=?1",
                    params![item, hit.unwrap_or(0), note],
                )?;
            }
            db.execute("UPDATE alert_item SET done=1 WHERE done=0 AND window_ms=?1", [win])?;
        }
    }
    Ok(made)
}

/// Why a bundle did not open an incident: its severity or its count.
fn why_not_opened(b: &virca_incident::incident::Bundle, rule_for: impl Fn(&str) -> OpenRule) -> String {
    let m = b.members.iter().max_by_key(|m| m.alert.severity);
    let Some(m) = m else { return "below: no alerts".into() };
    let r = rule_for(&m.alert.source);
    if m.alert.severity < r.open_level {
        format!("below the open level: {} < {}", m.alert.severity.as_str(), r.open_level.as_str())
    } else {
        format!("below min_count: {} alert(s) < {}", b.count, r.min_count)
    }
}

#[allow(clippy::too_many_arguments)]
fn save_incident(
    st: &Store,
    c: &Conf,
    b: &virca_incident::incident::Bundle,
    win: i64,
    opened: bool,
    hit: &[&rules::Rule],
    now: i64,
) -> anyhow::Result<i64> {
    let db = st.db.lock().unwrap();
    // The same group key again within action.rerun.min continues the earlier chain (one Slack thread).
    let prev: Option<(i64, i64)> = db
        .query_row(
            "SELECT id, root_id FROM incident WHERE group_key=?1 AND opened=1 AND created_ms >= ?2 ORDER BY id DESC LIMIT 1",
            params![b.group_key, now - c.rerun_min * 60_000],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?
        .filter(|_| opened);
    let names: Vec<&str> = hit.iter().map(|r| r.name.as_str()).collect();
    db.execute(
        "INSERT INTO incident (window_ms, group_key, title, max_severity, count, opened, root_id, prev_id, rules, members, created_ms)
         VALUES (?1,?2,?3,?4,?5,?6,0,?7,?8,?9,?10)",
        params![
            win,
            b.group_key,
            b.title(),
            b.max_severity.as_str(),
            b.count as i64,
            opened as i64,
            prev.map(|p| p.0).unwrap_or(0),
            serde_json::to_string(&names)?,
            serde_json::to_string(&b.members)?,
            now
        ],
    )?;
    let id = db.last_insert_rowid();
    let root = prev.map(|p| p.1).unwrap_or(id);
    db.execute("UPDATE incident SET root_id=?2 WHERE id=?1", params![id, root])?;
    let log = |kind: &str, text: String| {
        let _ = db.execute(
            "INSERT INTO incident_log (incident_id, ms, kind, text) VALUES (?1,?2,?3,?4)",
            params![id, now, kind, text],
        );
    };
    for m in &b.members {
        log(
            "alert",
            format!(
                "{} {} {} from {}{}{}",
                m.alert.severity.as_str(),
                m.alert.name,
                if m.alert.host.is_empty() { String::new() } else { format!("on {}", m.alert.host) },
                m.alert.source,
                if m.count > 1 { format!(" ×{}", m.count) } else { String::new() },
                if m.alert.status == "resolved" { " (sender says resolved)" } else { "" }
            ),
        );
    }
    if let Some((p, _)) = prev {
        log("continued", format!("continues incident #{p} (same group key within {} min)", c.rerun_min));
    }
    if opened {
        if hit.is_empty() {
            log("rule", "no rule matched: default notify".into());
        }
        for r in hit {
            // Flows and AI actions run as their own Run-as tokens.
            let acts: Vec<String> = r
                .actions
                .iter()
                .map(|a| match (a.ai_action(), a.flow_action()) {
                    (Some(ai), _) => format!("ai (as {})", ai.run_as()),
                    (_, Some(f)) => format!("flow {} (as {})", f.name, f.run_as()),
                    _ => a.kind().to_string(),
                })
                .collect();
            log("rule", format!("{} -> {}", r.name, acts.join(", ")));
        }
    } else {
        log("below", "below the open level or count: recorded only".into());
    }
    Ok(id)
}

/// Notification attributes of an incident: hosts, the rules that hit, sources, severity, alert labels.
fn incident_attrs(
    members: &[virca_incident::incident::Member],
    rules: Vec<String>,
    severity: &str,
) -> crate::notify::Attrs {
    let set = |f: &dyn Fn(&virca_incident::incident::Member) -> Vec<String>| -> Vec<String> {
        let mut v: Vec<String> = members.iter().flat_map(f).filter(|x| !x.is_empty()).collect();
        v.sort();
        v.dedup();
        v
    };
    crate::notify::Attrs {
        hosts: set(&|m| vec![m.alert.host.clone()]),
        rules,
        sources: set(&|m| vec![m.alert.source.clone()]),
        severity: severity.to_string(),
        alert_labels: set(&|m| m.alert.labels.iter().map(|(k, v)| format!("{k}={v}")).collect()),
        ..Default::default()
    }
}

/// `to` destinations and the highest `level` of the hit rules' notify actions.
fn notify_options(hit: &[&rules::Rule]) -> (Vec<crate::notify::Dest>, Option<&'static str>) {
    let mut to: Vec<crate::notify::Dest> = Vec::new();
    let mut level: Option<&'static str> = None;
    for n in hit.iter().flat_map(|r| r.actions.iter()).filter_map(|a| a.notify_action()) {
        for (kind, target) in n.dests() {
            let d = crate::notify::Dest { kind, target };
            if !to.contains(&d) {
                to.push(d);
            }
        }
        if let Some(l) = n.level.as_deref().and_then(|l| rules::NOTIFY_LEVELS.iter().find(|x| **x == l)) {
            let rank = |x: &str| rules::NOTIFY_LEVELS.iter().position(|y| *y == x);
            if level.is_none_or(|cur| rank(l) > rank(cur)) {
                level = Some(l);
            }
        }
    }
    (to, level)
}

/// The level of incident.opened: from the incident's severity, raised (never lowered) by a rule's
/// `notify: {level}`, so a rule cannot quietly drop an incident below a notification rule's min_level.
fn opened_level(severity: Severity, set: Option<&'static str>) -> &'static str {
    let from_severity = match severity {
        Severity::Critical => "critical",
        Severity::Major | Severity::Warning => "warning",
        _ => "info",
    };
    let rank = |x: &str| rules::NOTIFY_LEVELS.iter().position(|y| *y == x);
    match set {
        Some(l) if rank(l) > rank(from_severity) => l,
        _ => from_severity,
    }
}

fn emit_opened(s: &State, st: &Store, id: i64, b: &virca_incident::incident::Bundle, hit: &[&rules::Rule]) {
    let root: i64 =
        st.db.lock().unwrap().query_row("SELECT root_id FROM incident WHERE id=?1", [id], |r| r.get(0)).unwrap_or(id);
    let (to, set_level) = notify_options(hit);
    let level = opened_level(b.max_severity, set_level);
    let mut lines: Vec<String> = b
        .members
        .iter()
        .take(10)
        .map(|m| {
            format!(
                "{} {}{} ({}{})",
                m.alert.severity.as_str(),
                m.alert.name,
                if m.alert.host.is_empty() { String::new() } else { format!(" on {}", m.alert.host) },
                m.alert.source,
                if m.count > 1 { format!(", ×{}", m.count) } else { String::new() }
            )
        })
        .collect();
    if b.members.len() > 10 {
        lines.push(format!("… and {} more", b.members.len() - 10));
    }
    let attrs = incident_attrs(&b.members, hit.iter().map(|r| r.name.clone()).collect(), b.max_severity.as_str());
    let title = if root == id {
        format!("Incident #{id}: {}", b.title())
    } else {
        format!("Incident #{id} (continues #{root}): {}", b.title())
    };
    let _ = crate::notify::emit(
        s,
        crate::notify::Event {
            kind: "incident.opened".into(),
            level: level.into(),
            title,
            text: lines.join("\n"),
            link: "settings/alert".into(),
            attrs,
            people: Vec::new(),
            key: format!("incident:{root}:{id}"),
            chat_card_posted: false,
            to,
        },
    );
}

fn purge(st: &Store, c: &Conf, now: i64) {
    let db = st.db.lock().unwrap();
    let day = 86_400_000;
    if c.raw_keep_days > 0 {
        let cut = now - c.raw_keep_days * day;
        let _ = db.execute(
            "DELETE FROM alert_trace WHERE item_id IN (SELECT id FROM alert_item WHERE done=1 AND received_ms < ?1)",
            [cut],
        );
        let _ = db.execute("DELETE FROM event_raw WHERE received_ms < ?1", [cut]);
        let _ = db.execute("DELETE FROM alert_item WHERE done=1 AND received_ms < ?1", [now - c.raw_keep_days * day]);
        let _ = db.execute("DELETE FROM event_in WHERE dead=1 AND received_ms < ?1", [now - c.raw_keep_days * day]);
    }
    if c.incident_keep_days > 0 {
        let cut = now - c.incident_keep_days * day;
        let _ = db.execute(
            "DELETE FROM incident_log WHERE incident_id IN (SELECT id FROM incident WHERE created_ms < ?1)",
            [cut],
        );
        let _ = db.execute("DELETE FROM incident WHERE created_ms < ?1", [cut]);
    }
    // Only the newest delivery can come again; a generous tail is kept by write order, not by clock.
    let _ = db.execute("DELETE FROM watcher_seen WHERE rowid <= (SELECT MAX(rowid) FROM watcher_seen) - 10000", []);
}

// ---- MCP ---------------------------------------------------------------------------------------

pub const MCP_TOOLS: &[&str] = &[
    "list_event_sources",
    "preview_incident_rules",
    "validate_incident_rules",
    "create_event_source",
    "revoke_event_source",
    "set_incident_processor",
    "list_event_adapters",
    "get_event_adapter",
    "put_event_adapter",
    "test_event_adapter",
    "get_incident_rules",
    "put_incident_rules",
    "incident_rules_history",
    "revert_incident_rules",
    "get_incident_status",
    "list_incidents",
    "list_alerts",
    "get_incident_record",
    "resolve_incident",
    "reopen_incident",
    "reprocess_dead_events",
];

pub fn mcp_tools() -> Vec<Value> {
    let s = json!({"type": "string"});
    let n = json!({"type": "integer"});
    let t = |name: &str, d: &str, props: Value, req: &[&str]| json!({"name": name, "description": d, "inputSchema": {"type": "object", "properties": props, "required": req}});
    vec![
        t("list_event_sources", "Event sources (monitoring systems that send events): channel and its config without secrets (webhook: URL /api/hook/event/<source>, signed), adapter, overrides, last event.", json!({}), &[]),
        t("list_event_adapters", "Adapter definitions (YAML mappings from a product's event body to alerts in the common form): name, version, built-in or edited. 'native' takes the common form as is.", json!({}), &[]),
        t("get_event_adapter", "One adapter definition with its YAML and versions.", json!({"name": s}), &["name"]),
        t("put_event_adapter", "Save a new version of an adapter definition (YAML; its name must match). Needs event.manage. Try it first with test_event_adapter.", json!({"name": s, "yaml": s}), &["name", "yaml"]),
        t("test_event_adapter", "Run a sample event body through a source's adapter (with its overrides), a named adapter, or an unsaved definition: the normalized alerts, fingerprint, group key and the VIRCA host it matches. Nothing is stored.", json!({"source": s, "adapter": s, "yaml": s, "body": {"type": "object"}}), &["body"]),
        t("get_incident_rules", "The incident rules (YAML: conditions + actions, first match wins unless continue: true) and the processor setting (on/off).", json!({}), &[]),
        t("put_incident_rules", "Save the incident rules (the whole YAML list). Needs incident.rules. Actions: notify: {to?: [{slack|slack_dm|email|webhook|mcp: target}], level?: info|warning|critical} (notification incident.opened, sent by the notification rules plus the to destinations, level only raises the level from the incident severity, never lowers it; to or level also needs notify.manage), record, flow: {name, run_as, params?} (a reviewed ActionFlow; it gets params incident (JSON, alerts as data), incident_id, host, hosts) and ai: {guide, run_as} (the AI agent handles the incident with this guide). flow and ai run as their run_as MCP token (required; your own or an admin-issued one): its role decides, its level caps what they start (above it refused), and a role with a level needs one approval (saving the rule is it when the Run-as level is within your own level); at most once per group key and rule within action.rerun.min. Check with preview_incident_rules first.", json!({"yaml": s, "note": s}), &["yaml"]),
        t("validate_incident_rules", "Check incident rules (YAML) with the same parser as put_incident_rules, without saving: {ok, errors: [{line, msg}], warnings (rules that can never match after a catch-all when: {} without continue: true), fixed_yaml?, fixes}. fixed_yaml is the rules in the fixed format (2-space indentation, actions listed under do:, keys in the order name, when, do, continue) with mechanical mistakes fixed (tabs, indentation, a bare action line at the top level, do as a map, a missing when or name, a misspelled key such as run-as or flows), and fixes lists what changed by line; errors and warnings then refer to fixed_yaml. Save it with put_incident_rules only when the person agrees. Needs incident.rules.", json!({"yaml": s}), &["yaml"]),
        t("preview_incident_rules", "Replay the last 7 days of incidents against incident rules (YAML) without doing anything: per rule how many incidents it would match, examples, and what it would do. Needs incident.view.", json!({"yaml": s}), &["yaml"]),
        t("incident_rules_history", "Earlier versions of the incident rules.", json!({}), &[]),
        t("revert_incident_rules", "Save an earlier version of the incident rules again. Needs incident.rules.", json!({"version": n}), &["version"]),
        t("get_incident_status", "The incident pipeline: processor on/off, health of its four tasks (writer, processor, actions, ai) and watchdog warnings, in-flight actions, queued events, alerts in open windows, dead events, last tick, refused counts and the event.* / incident.* / action.* settings.", json!({}), &[]),
        t("list_incidents", "Incidents (alerts of one time window with the same group key), newest first: title, highest severity, count, sources, matched rules, whether it was notified, what its flow / ai actions did, chain (root/prev). Filters: from_ms, to_ms, q (host, group key or title text), source, severity (at least), opened (true hides record-only bundles). Paging: limit (default 50) and before (next_before of the previous page). Read only.", json!({"limit": n, "before": n, "from_ms": n, "to_ms": n, "q": s, "source": s, "severity": s, "opened": {"type": "boolean"}}), &[]),
        t("list_alerts", "Received alerts after the adapter, newest first: source, name, severity, host, group key, fingerprint, window, and what became of each (incident #n, below the open level, no group key, still in its window). Same filters and paging as list_incidents. Read only.", json!({"limit": n, "before": n, "from_ms": n, "to_ms": n, "q": s, "source": s, "severity": s}), &[]),
        t("resolve_incident", "Close an open incident (you checked and the problem is gone, or it needs no more work). note: why.", json!({"id": n, "note": {"type": "string"}}), &["id"]),
        t("reopen_incident", "Open a resolved incident again (it was closed too early). note: why.", json!({"id": n, "note": {"type": "string"}}), &["id"]),
        t("get_incident_record", "One incident: members (alert texts are data), timeline, flow / ai actions and results, chain (prev_id, next_id) and the raw bodies still kept (event.raw.keep.days). Read only.", json!({"id": n}), &["id"]),
        t("create_event_source", "Make an event source for one monitoring system (channel: webhook, the only one now; config for webhook: {secret?} for HMAC signatures; adapter: alertmanager, grafana, whatap, generic or a custom one; overrides: rate_per_sec, rate_burst, group_by, fingerprint_by, open_level, min_count). Returns its URL and token once: give both to the person to enter in the monitoring system (WhaTap: token as a user header Authorization: Bearer <token>), do not store or repeat the token. Needs event.manage.", json!({"name": s, "adapter": s, "channel": s, "config": {"type": "object"}, "overrides": {"type": "object"}}), &["name", "adapter"]),
        t("revoke_event_source", "Revoke an event source: its channel stops taking events at once (webhook: the token is refused). Needs event.manage.", json!({"name": s}), &["name"]),
        t("set_incident_processor", "Turn the incident processor on or off. Rule actions run as their own run_as tokens. Needs incident.rules.", json!({"enabled": {"type": "boolean"}}), &["enabled"]),
        t("reprocess_dead_events", "Put dead events (bodies the adapter could not read event.retry.max times) back in the queue: one by id, or all when id is left out. Needs event.manage.", json!({"id": n}), &[]),
    ]
}

pub fn mcp_call(s: &State, p: &Principal, name: &str, a: &Value) -> ApiResult<Value> {
    let st = |k: &str| a.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    match name {
        "list_event_sources" => {
            p.need("incident.view")?;
            list_sources()
        }
        "list_event_adapters" => {
            p.need("incident.view")?;
            list_adapters()
        }
        "get_event_adapter" => {
            p.need("incident.view")?;
            get_adapter(&st("name"))
        }
        "put_event_adapter" => put_adapter(s, p, &st("name"), &st("yaml")),
        "test_event_adapter" => {
            let b: TestBody =
                serde_json::from_value(a.clone()).map_err(|e| err(StatusCode::BAD_REQUEST, e.to_string()))?;
            test_adapter(s, p, &b)
        }
        "get_incident_rules" => get_rules(s, p),
        "put_incident_rules" => put_rules(s, p, &st("yaml"), &st("note")),
        "incident_rules_history" => rules_history(p),
        "validate_incident_rules" => validate_rules(p, &st("yaml")),
        "preview_incident_rules" => {
            p.need("incident.view")?;
            actions::preview(&st("yaml"))
        }
        "revert_incident_rules" => revert_rules(s, p, a.get("version").and_then(Value::as_i64).unwrap_or(0)),
        "get_incident_status" => status(s, p),
        "list_incidents" => views::list_incidents(s, p, &views::ViewQuery::from_args(a)),
        "list_alerts" => views::list_alerts(p, &views::ViewQuery::from_args(a)),
        "get_incident_record" => incident_one(s, p, a.get("id").and_then(Value::as_i64).unwrap_or(0)),
        "resolve_incident" | "reopen_incident" => {
            set_state(s, p, a.get("id").and_then(Value::as_i64).unwrap_or(0), name == "resolve_incident", &st("note"))
        }
        "create_event_source" => {
            let b: NewSource =
                serde_json::from_value(a.clone()).map_err(|e| err(StatusCode::BAD_REQUEST, e.to_string()))?;
            create_source(s, p, &b)
        }
        "revoke_event_source" => revoke_source(s, p, &st("name")),
        "set_incident_processor" => {
            let b: ProcessorSetting =
                serde_json::from_value(a.clone()).map_err(|e| err(StatusCode::BAD_REQUEST, e.to_string()))?;
            set_processor(s, p, &b)
        }
        "reprocess_dead_events" => reprocess(s, p, a.get("id").and_then(Value::as_i64)),
        _ => Err(err(StatusCode::NOT_FOUND, format!("unknown tool {name}"))),
    }
}

// ---- routes ------------------------------------------------------------------------------------

type S = AxState<Arc<State>>;

#[derive(Deserialize)]
struct YamlBody {
    yaml: String,
    #[serde(default)]
    note: String,
}

pub fn routes() -> Router<Arc<State>> {
    Router::new()
        .route("/api/hook/event/:source", post(intake::webhook::hook))
        .route(
            "/api/event-sources",
            get(|a: Auth| async move {
                let p: Principal = (&a).into();
                p.need("incident.view")?;
                list_sources().map(Json)
            })
            .post(|AxState(s): S, a: Auth, Json(b): Json<NewSource>| async move { create_source(&s, &(&a).into(), &b).map(Json) }),
        )
        .route(
            "/api/event-sources/:name/revoke",
            post(|AxState(s): S, a: Auth, Path(name): Path<String>| async move { revoke_source(&s, &(&a).into(), &name).map(Json) }),
        )
        .route(
            "/api/event-adapters",
            get(|a: Auth| async move {
                let p: Principal = (&a).into();
                p.need("incident.view")?;
                list_adapters().map(Json)
            }),
        )
        .route(
            "/api/event-adapters/test",
            post(|AxState(s): S, a: Auth, Json(b): Json<TestBody>| async move { test_adapter(&s, &(&a).into(), &b).map(Json) }),
        )
        .route(
            "/api/event-adapters/:name",
            get(|a: Auth, Path(name): Path<String>| async move {
                let p: Principal = (&a).into();
                p.need("incident.view")?;
                get_adapter(&name).map(Json)
            })
            .put(|AxState(s): S, a: Auth, Path(name): Path<String>, Json(b): Json<YamlBody>| async move {
                put_adapter(&s, &(&a).into(), &name, &b.yaml).map(Json)
            }),
        )
        .route(
            "/api/incident-rules",
            get(|AxState(s): S, a: Auth| async move { get_rules(&s, &(&a).into()).map(Json) })
                .put(|AxState(s): S, a: Auth, Json(b): Json<YamlBody>| async move { put_rules(&s, &(&a).into(), &b.yaml, &b.note).map(Json) }),
        )
        .route(
            "/api/incident-rules/validate",
            post(|a: Auth, Json(b): Json<YamlBody>| async move { validate_rules(&(&a).into(), &b.yaml).map(Json) }),
        )
        .route(
            "/api/incident-rules/preview",
            post(|a: Auth, Json(b): Json<YamlBody>| async move {
                let p: Principal = (&a).into();
                p.need("incident.view")?;
                actions::preview(&b.yaml).map(Json)
            }),
        )
        .route("/api/incident-rules/history", get(|a: Auth| async move { rules_history(&(&a).into()).map(Json) }))
        .route(
            "/api/incident-rules/revert/:version",
            post(|AxState(s): S, a: Auth, Path(v): Path<i64>| async move { revert_rules(&s, &(&a).into(), v).map(Json) }),
        )
        .route(
            "/api/incident-processor",
            put(|AxState(s): S, a: Auth, Json(b): Json<ProcessorSetting>| async move { set_processor(&s, &(&a).into(), &b).map(Json) }),
        )
        .route("/api/incident-status", get(|AxState(s): S, a: Auth| async move { status(&s, &(&a).into()).map(Json) }))
        .route(
            "/api/incident-pipeline/harness",
            get(|AxState(s): S, a: Auth| async move { pipeline::harness(&s, &(&a).into()).map(Json) }),
        )
        .route(
            "/api/incident-pipeline/trace",
            get(|AxState(s): S, a: Auth, Query(q): Query<pipeline::TraceQuery>| async move {
                pipeline::trace(&s, &(&a).into(), &q).map(Json)
            }),
        )
        .route(
            "/api/event-dead/reprocess",
            post(|AxState(s): S, a: Auth| async move { reprocess(&s, &(&a).into(), None).map(Json) }),
        )
        .route(
            "/api/event-dead/:id/reprocess",
            post(|AxState(s): S, a: Auth, Path(id): Path<i64>| async move { reprocess(&s, &(&a).into(), Some(id)).map(Json) }),
        )
        .route(
            "/api/incidents",
            get(|AxState(s): S, a: Auth, Query(q): Query<views::ViewQuery>| async move { views::list_incidents(&s, &(&a).into(), &q).map(Json) }),
        )
        .route("/api/alerts", get(|a: Auth, Query(q): Query<views::ViewQuery>| async move { views::list_alerts(&(&a).into(), &q).map(Json) }))
        .route("/api/incidents/:id", get(|AxState(s): S, a: Auth, Path(id): Path<i64>| async move { incident_one(&s, &(&a).into(), id).map(Json) }))
        .route(
            "/api/incidents/:id/resolve",
            post(|AxState(s): S, a: Auth, Path(id): Path<i64>, b: Option<Json<Value>>| async move {
                let note = b.as_ref().and_then(|j| j.0.get("note")).and_then(Value::as_str).unwrap_or("").to_string();
                set_state(&s, &(&a).into(), id, true, &note).map(Json)
            }),
        )
        .route(
            "/api/incidents/:id/reopen",
            post(|AxState(s): S, a: Auth, Path(id): Path<i64>, b: Option<Json<Value>>| async move {
                let note = b.as_ref().and_then(|j| j.0.get("note")).and_then(Value::as_str).unwrap_or("").to_string();
                set_state(&s, &(&a).into(), id, false, &note).map(Json)
            }),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(super) static SERIAL: Mutex<()> = Mutex::new(());

    fn setup() -> Arc<State> {
        let dir = std::env::temp_dir().join(format!("vserv-incidents-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        crate::secrets::init_for_test();
        let c = Conf { tick_sec: 10, window_min: 1, ..Default::default() };
        let _ = open_at(&dir.join("incidents.db"), c);
        Arc::new(State::for_test())
    }

    #[test]
    fn validate_returns_the_fixed_format_never_saves_and_needs_the_edit_permission() {
        let s = State::for_test();
        let admin = Principal::for_test(&s, "boss", "admin", false);
        let viewer = Principal::for_test(&s, "v", "viewer", false);
        let yaml = "- name: a\n  when: {}\n  do:\n    - notify: {}\n- ai: {guide: look, run_as: ops}\n";
        let v = validate_rules(&admin, yaml).unwrap();
        assert_eq!(v["ok"], false);
        assert!(rules::parse(v["fixed_yaml"].as_str().unwrap()).is_ok(), "{v}");
        assert_eq!(v["fixes"][0]["line"], 5, "{v}");
        assert!(v["fixes"][0]["msg"].as_str().unwrap().contains("moved into the do of rule a"), "{v}");
        assert_eq!(validate_rules(&viewer, yaml).unwrap_err().0, StatusCode::FORBIDDEN);
        assert!(MCP_TOOLS.contains(&"validate_incident_rules"));
    }

    #[test]
    fn two_sources_same_host_one_window_make_one_incident() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let s = setup();
        let admin = Principal::for_test(&s, "boss", "admin", false);
        s.store.create_user("boss", "x", "admin", 0).unwrap();
        let st = STORE.get().unwrap();
        for t in [
            "incident",
            "incident_log",
            "incident_action",
            "alert_item",
            "event_in",
            "event_source",
            "incident_rules",
            "alert_trace",
            "event_raw",
        ] {
            st.db.lock().unwrap().execute(&format!("DELETE FROM {t}"), []).unwrap();
        }
        create_source(
            &s,
            &admin,
            &NewSource {
                name: "wt".into(),
                adapter: "whatap".into(),
                channel: "webhook".into(),
                config: Value::Null,
                overrides: SourceOverrides { group_by: vec!["host".into()], ..Default::default() },
            },
        )
        .unwrap();
        create_source(
            &s,
            &admin,
            &NewSource {
                name: "am".into(),
                adapter: "alertmanager".into(),
                channel: "webhook".into(),
                config: Value::Null,
                overrides: SourceOverrides { group_by: vec!["host".into()], ..Default::default() },
            },
        )
        .unwrap();
        set_processor(&s, &admin, &ProcessorSetting { enabled: true }).unwrap();
        let t0 = 1_800_000_000_000i64;
        let wt = json!({"pcode": "1", "oid": "9", "oname": "web1", "title": "CPU high", "level": "Critical", "status": "on", "metricName": "cpu"});
        let am = json!({"groupKey": "g", "commonLabels": {}, "alerts": [{"status": "firing", "labels": {"alertname": "HostDiskFull", "instance": "web1:9100"}, "annotations": {}, "startsAt": "2026-12-09T17:29:59Z", "fingerprint": "f"}]});
        intake::write_batch(
            st,
            &[
                intake::webhook::event("wt", wt.to_string().as_bytes(), t0 + 1000),
                intake::webhook::event("am", am.to_string().as_bytes(), t0 + 2000),
                intake::webhook::event("wt", wt.to_string().as_bytes(), t0 + 3000),
            ],
        )
        .unwrap();
        intake::write_batch(st, &[intake::webhook::event("am", b"not json", t0 + 4000)]).unwrap();
        // Window still open: alerts are parsed but no incident yet.
        tick_once(&s, t0 + 30_000).unwrap();
        assert_eq!(
            views::list_incidents(&s, &admin, &views::ViewQuery::default()).unwrap()["incidents"]
                .as_array()
                .unwrap()
                .len(),
            0
        );
        tick_once(&s, t0 + 61_000).unwrap();
        tick_once(&s, t0 + 62_000).unwrap();
        let v = views::list_incidents(&s, &admin, &views::ViewQuery::default()).unwrap();
        let list = v["incidents"].as_array().unwrap();
        assert_eq!(list.len(), 1, "{v}");
        assert_eq!(list[0]["count"], json!(3));
        assert_eq!(list[0]["sources"], json!(["am", "wt"]));
        let one = incident_one(&s, &admin, list[0]["id"].as_i64().unwrap()).unwrap();
        assert_eq!(one["members"].as_array().unwrap().len(), 2);
        assert_eq!(one["raw"].as_array().unwrap().len(), 3, "the three bodies are kept and linked");
        // Every received alert says where it went.
        let al = views::list_alerts(&admin, &views::ViewQuery::default()).unwrap();
        assert!(al["alerts"].as_array().unwrap().iter().all(|x| x["incident_id"] == list[0]["id"]), "{al}");
        assert_eq!(list[0]["rules"], json!(["everything"]));
        let dead = status(&s, &admin).unwrap()["dead"].as_array().unwrap().len();
        assert_eq!(dead, 1, "bad body is a dead letter after 3 tries");
        assert_eq!(reprocess(&s, &admin, None).unwrap()["requeued"], json!(1));
        // The notification was emitted with a thread key.
        let key: String = s
            .store
            .db
            .lock()
            .unwrap()
            .query_row("SELECT dedupe_key FROM notify_event WHERE kind='incident.opened'", [], |r| r.get(0))
            .unwrap();
        assert!(key.starts_with("incident:"));
    }

    /// incidents.db as the first release created it (before incident.state and alert_trace.note).
    const FIRST_RELEASE_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS event_source (
  name        TEXT PRIMARY KEY,
  channel     TEXT NOT NULL,
  adapter     TEXT NOT NULL,
  overrides   TEXT NOT NULL DEFAULT '{}',
  created_by  TEXT NOT NULL DEFAULT '',
  created_ms  INTEGER NOT NULL DEFAULT 0,
  last_ms     INTEGER NOT NULL DEFAULT 0,
  revoked     INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS event_channel_webhook (
  source      TEXT PRIMARY KEY,
  token_hash  TEXT NOT NULL,
  secret      TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS event_in (
  id           INTEGER PRIMARY KEY,
  source       TEXT NOT NULL,
  channel      TEXT NOT NULL,
  received_ms  INTEGER NOT NULL,
  content_type TEXT NOT NULL DEFAULT '',
  meta         TEXT NOT NULL DEFAULT '{}',
  raw          BLOB NOT NULL,
  tries        INTEGER NOT NULL DEFAULT 0,
  error        TEXT NOT NULL DEFAULT '',
  dead         INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS event_in_dead ON event_in(dead, id);
CREATE TABLE IF NOT EXISTS alert_item (
  id          INTEGER PRIMARY KEY,
  window_ms   INTEGER NOT NULL,
  received_ms INTEGER NOT NULL,
  alert       TEXT NOT NULL,
  done        INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS alert_item_open ON alert_item(done, window_ms);
CREATE TABLE IF NOT EXISTS event_adapter (
  name        TEXT NOT NULL,
  version     INTEGER NOT NULL,
  yaml        TEXT NOT NULL,
  builtin     INTEGER NOT NULL DEFAULT 0,
  by          TEXT NOT NULL DEFAULT '',
  ms          INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (name, version)
);
CREATE TABLE IF NOT EXISTS incident_rules (
  version     INTEGER PRIMARY KEY AUTOINCREMENT,
  yaml        TEXT NOT NULL,
  by          TEXT NOT NULL DEFAULT '',
  ms          INTEGER NOT NULL DEFAULT 0,
  note        TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS incident (
  id           INTEGER PRIMARY KEY,
  window_ms    INTEGER NOT NULL,
  group_key    TEXT NOT NULL,
  title        TEXT NOT NULL,
  max_severity TEXT NOT NULL,
  count        INTEGER NOT NULL,
  opened       INTEGER NOT NULL,
  root_id      INTEGER NOT NULL,
  prev_id      INTEGER NOT NULL DEFAULT 0,
  rules        TEXT NOT NULL DEFAULT '[]',
  members      TEXT NOT NULL DEFAULT '[]',
  created_ms   INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS incident_key ON incident(group_key, created_ms);
CREATE TABLE IF NOT EXISTS incident_log (
  id           INTEGER PRIMARY KEY,
  incident_id  INTEGER NOT NULL,
  ms           INTEGER NOT NULL,
  kind         TEXT NOT NULL,
  text         TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS incident_log_by ON incident_log(incident_id);
CREATE TABLE IF NOT EXISTS incident_action (
  id           INTEGER PRIMARY KEY,
  incident_id  INTEGER NOT NULL,
  rule         TEXT NOT NULL,
  idx          INTEGER NOT NULL,
  kind         TEXT NOT NULL,
  spec         TEXT NOT NULL,
  group_key    TEXT NOT NULL,
  status       TEXT NOT NULL,
  ref          TEXT NOT NULL DEFAULT '',
  result       TEXT NOT NULL DEFAULT '',
  created_ms   INTEGER NOT NULL,
  started_ms   INTEGER NOT NULL DEFAULT 0,
  ended_ms     INTEGER NOT NULL DEFAULT 0,
  UNIQUE (incident_id, rule, idx)
);
CREATE INDEX IF NOT EXISTS incident_action_open ON incident_action(status, kind);
CREATE INDEX IF NOT EXISTS incident_action_key ON incident_action(group_key, rule, kind, created_ms);
CREATE TABLE IF NOT EXISTS event_raw (
  id           INTEGER PRIMARY KEY,
  source       TEXT NOT NULL,
  channel      TEXT NOT NULL DEFAULT '',
  received_ms  INTEGER NOT NULL,
  content_type TEXT NOT NULL DEFAULT '',
  raw          BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS event_raw_ms ON event_raw(received_ms);
CREATE TABLE IF NOT EXISTS alert_trace (
  item_id     INTEGER PRIMARY KEY,
  raw_id      INTEGER NOT NULL DEFAULT 0,
  incident_id INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS alert_trace_incident ON alert_trace(incident_id);
CREATE TABLE IF NOT EXISTS incident_state (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
";

    #[test]
    fn first_release_file_gets_the_new_columns_and_closes_a_window_once() {
        // Its own store, but notifications and incident ids still meet the other tests'.
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!("vserv-incidents-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("incidents.db");
        let t0 = 1_800_000_000_000i64;
        {
            let old = Connection::open(&path).unwrap();
            old.execute_batch(FIRST_RELEASE_SCHEMA).unwrap();
            old.execute(
                "INSERT INTO incident (window_ms, group_key, title, max_severity, count, opened, root_id, created_ms)
                 VALUES (0, 'old', 'old one', 'critical', 1, 1, 1, 0)",
                [],
            )
            .unwrap();
            let a = virca_incident::Alert {
                source: "s".into(),
                name: "disk full".into(),
                status: "firing".into(),
                severity: Severity::Critical,
                host: "web1".into(),
                fingerprint: "f".into(),
                group_key: "web1".into(),
                ..Default::default()
            };
            old.execute(
                "INSERT INTO alert_item (window_ms, received_ms, alert) VALUES (?1, ?1, ?2)",
                params![t0, serde_json::to_string(&a).unwrap()],
            )
            .unwrap();
            old.execute("INSERT INTO alert_trace (item_id) VALUES (1)", []).unwrap();
        }
        crate::secrets::init_for_test();
        let c = Conf { tick_sec: 10, window_min: 1, ..Default::default() };
        let st = Store { db: Mutex::new(open_db(&path).unwrap()), conf: c.clone() };
        // A second open finds the columns already there.
        drop(open_db(&path).unwrap());
        {
            let db = st.db.lock().unwrap();
            let has = |t: &str, col: &str| -> bool {
                db.query_row("SELECT COUNT(*) FROM pragma_table_info(?1) WHERE name=?2", params![t, col], |r| {
                    r.get::<_, i64>(0)
                })
                .unwrap()
                    == 1
            };
            for col in ["state", "resolved_ms", "resolved_by", "resolved_note", "resolved_members"] {
                assert!(has("incident", col), "incident.{col}");
            }
            assert!(has("alert_trace", "note"));
            let state: String = db.query_row("SELECT state FROM incident WHERE id=1", [], |r| r.get(0)).unwrap();
            assert_eq!(state, "open", "an incident opened before the column existed stays open");
        }
        let s = State::for_test();
        assert_eq!(close_windows(&s, &st, &c, t0 + 120_000).unwrap(), 1);
        assert_eq!(close_windows(&s, &st, &c, t0 + 130_000).unwrap(), 0, "the window is not processed again");
        let db = st.db.lock().unwrap();
        let done: i64 = db.query_row("SELECT done FROM alert_item WHERE id=1", [], |r| r.get(0)).unwrap();
        assert_eq!(done, 1);
        let n: i64 = db.query_row("SELECT COUNT(*) FROM incident WHERE group_key='web1'", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 1);
    }

    #[test]
    fn rules_and_adapters_are_versioned_and_checked() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let s = setup();
        let admin = Principal::for_test(&s, "boss", "admin", false);
        let viewer = Principal::for_test(&s, "v", "viewer", false);
        assert!(put_rules(&s, &viewer, DEFAULT_RULES, "").is_err());
        assert!(put_rules(&s, &admin, "- name: x\n  do: [{ai: {guide: ''}}]\n", "").unwrap_err().1.contains("guide"));
        let v1 = put_rules(&s, &admin, DEFAULT_RULES, "first").unwrap()["version"].as_i64().unwrap();
        put_rules(&s, &admin, "- name: quiet\n  do: [{record: {}}]\n", "").unwrap();
        revert_rules(&s, &admin, v1).unwrap();
        assert_eq!(get_rules(&s, &admin).unwrap()["yaml"], json!(DEFAULT_RULES));
        assert!(put_adapter(&s, &admin, "custom", "name: other\nfields: {name: a}\n")
            .unwrap_err()
            .1
            .contains("not custom"));
        let v1 = put_adapter(&s, &admin, "custom", "name: custom\nfields: {name: title}\n").unwrap()["version"]
            .as_i64()
            .unwrap();
        let v2 = put_adapter(&s, &admin, "custom", "name: custom\nfields: {name: name}\n").unwrap()["version"]
            .as_i64()
            .unwrap();
        assert_eq!(v2, v1 + 1, "each save is a new version");
        let t = test_adapter(
            &s,
            &admin,
            &TestBody {
                source: String::new(),
                adapter: "generic".into(),
                yaml: String::new(),
                body: json!({"title": "x", "host": "h"}),
            },
        )
        .unwrap();
        assert_eq!(t["alerts"][0]["alert"]["name"], json!("x"));
    }

    #[test]
    fn channel_is_set_up_apart_and_only_labels_the_alerts() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let s = setup();
        let admin = Principal::for_test(&s, "boss", "admin", false);
        let st = STORE.get().unwrap();
        for t in ["event_source", "event_channel_webhook", "event_in", "alert_item"] {
            st.db.lock().unwrap().execute(&format!("DELETE FROM {t}"), []).unwrap();
        }
        let poll = NewSource {
            name: "p1".into(),
            adapter: "generic".into(),
            channel: "poll".into(),
            config: Value::Null,
            overrides: Default::default(),
        };
        assert!(create_source(&s, &admin, &poll).unwrap_err().1.contains("not available yet"));
        let v = create_source(
            &s,
            &admin,
            &NewSource {
                name: "g1".into(),
                adapter: "generic".into(),
                channel: "webhook".into(),
                config: json!({"secret": "k"}),
                overrides: Default::default(),
            },
        )
        .unwrap();
        assert!(
            v["token"].as_str().unwrap().starts_with(SOURCE_TOKEN_PREFIX)
                && v["url"] == json!("/api/hook/event/g1")
                && v["signed"] == json!(true)
        );
        // The webhook's token and secret live in its own table, not in the source.
        let cols: Vec<String> = st
            .db
            .lock()
            .unwrap()
            .prepare("PRAGMA table_info(event_source)")
            .unwrap()
            .query_map([], |r| r.get(1))
            .unwrap()
            .flatten()
            .collect();
        assert!(!cols.iter().any(|c| c == "token_hash" || c == "secret"), "{cols:?}");
        let listed = list_sources().unwrap();
        assert_eq!(listed["sources"][0]["config"], json!({"url": "/api/hook/event/g1", "signed": true}));
        // After the queue the channel is only a label.
        intake::write_batch(
            st,
            &[intake::webhook::event("g1", br#"{"title": "x", "host": "h1", "severity": "warning"}"#, 1_000)],
        )
        .unwrap();
        parse_queue(st, &st.conf).unwrap();
        let a: String = st.db.lock().unwrap().query_row("SELECT alert FROM alert_item", [], |r| r.get(0)).unwrap();
        let a: Value = serde_json::from_str(&a).unwrap();
        assert_eq!(a["labels"]["channel"], json!("webhook"));
    }

    #[test]
    fn every_incident_tool_is_routed() {
        let defined: Vec<String> = mcp_tools().iter().map(|t| t["name"].as_str().unwrap().to_string()).collect();
        for n in &defined {
            assert!(MCP_TOOLS.contains(&n.as_str()), "{n} is defined but not routed");
        }
        assert_eq!(defined.len(), MCP_TOOLS.len(), "a routed tool has no definition");
    }

    /// One WhaTap alert for web1 in the window starting at `w`, then the ticks that close it.
    fn incident_at(s: &State, w: i64, level: &str) {
        let st = STORE.get().unwrap();
        let wt = json!({"pcode": "1", "oid": "9", "oname": "web1", "title": "CPU high", "level": level, "status": "on", "metricName": "cpu"});
        intake::write_batch(st, &[intake::webhook::event("wt", wt.to_string().as_bytes(), w + 1000)]).unwrap();
        tick_once(s, w + 61_000).unwrap();
        tick_once(s, w + 62_000).unwrap();
    }

    fn fresh(s: &State, rules_yaml: &str) -> (Principal, i64) {
        let st = STORE.get().unwrap();
        for t in [
            "incident",
            "incident_log",
            "incident_action",
            "alert_item",
            "event_in",
            "event_source",
            "incident_state",
            "alert_trace",
            "event_raw",
        ] {
            st.db.lock().unwrap().execute(&format!("DELETE FROM {t}"), []).unwrap();
        }
        let admin = Principal::for_test(s, "boss", "admin", false);
        let _ = s.store.create_user("boss", "x", "admin", 0);
        create_source(
            s,
            &admin,
            &NewSource {
                name: "wt".into(),
                adapter: "whatap".into(),
                channel: "webhook".into(),
                config: Value::Null,
                overrides: SourceOverrides { group_by: vec!["host".into()], ..Default::default() },
            },
        )
        .unwrap();
        set_processor(s, &admin, &ProcessorSetting { enabled: true }).unwrap();
        // The token AI actions in the test rules act as (run_as: boss_ai), owned by boss.
        // Its role has admin's permissions but runs only up to normal.
        s.store
            .db
            .lock()
            .unwrap()
            .execute(
                "INSERT OR IGNORE INTO role_def (name, description, permissions, run_max, builtin)
                 SELECT 'boss-ai', 'tests', permissions, 'normal', 0 FROM role_def WHERE name='admin'",
                [],
            )
            .unwrap();
        if !s.store.mcp_tokens().unwrap().iter().any(|t| t.name == "boss_ai") {
            assert!(s.store.add_mcp_token("boss_ai", "h_boss_ai", "boss-ai", "boss", now_ms()).unwrap());
            let id = s.store.mcp_tokens().unwrap().into_iter().find(|t| t.name == "boss_ai").unwrap().id;
            s.store.set_token_owner(id, "boss").unwrap();
        }
        s.store.db.lock().unwrap().execute("UPDATE role_def SET run_max='normal' WHERE name='boss-ai'", []).unwrap();
        put_rules(s, &admin, rules_yaml, "").unwrap();
        (admin, 1_800_000_000_000i64)
    }

    /// Watcher events carry the order of the reports (`obs_id`): a resolve of an earlier report never
    /// closes what fired after it.
    #[test]
    fn a_late_watcher_resolve_leaves_a_newer_firing_open() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let s = setup();
        let (_, t0) = fresh(&s, "[]\n");
        let st = STORE.get().unwrap();
        st.db
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO event_source (name, channel, adapter, created_by, created_ms)
                 VALUES ('watcher', 'watcher', 'native', 'vserv', 0)",
                [],
            )
            .unwrap();
        let finding = crate::watch::Finding {
            key: "disk".into(),
            severity: "critical".into(),
            host: "web1".into(),
            text: "disk full".into(),
        };
        let report = |status: &str, obs_id: i64, at: i64| {
            let mut body = intake::watcher::body("w", "sid", 1, &finding, status, at);
            body["labels"]["obs_id"] = json!(obs_id.to_string());
            let event = intake::Event {
                source: intake::watcher::SOURCE.into(),
                channel: intake::watcher::SOURCE.into(),
                received_ms: at,
                content_type: "application/json".into(),
                meta: json!({}),
                body: body.to_string().into_bytes(),
            };
            intake::write_batch(st, &[event]).unwrap();
        };
        let open = || -> i64 {
            let db = st.db.lock().unwrap();
            db.query_row("SELECT COUNT(*) FROM incident WHERE opened=1 AND state='open'", [], |r| r.get(0)).unwrap()
        };
        let minute = |n: i64| t0 + n * 60_000;
        report("firing", 1, minute(0) + 1000);
        report("resolved", 2, minute(0) + 2000);
        report("firing", 3, minute(0) + 3000);
        tick_once(&s, minute(1) + 1000).unwrap();
        assert_eq!(open(), 1, "resolved and fired again within one window");
        report("resolved", 2, minute(2) + 1000);
        tick_once(&s, minute(3) + 1000).unwrap();
        assert_eq!(open(), 1, "a resolve delivered late");
        report("resolved", 4, minute(4) + 1000);
        tick_once(&s, minute(5) + 1000).unwrap();
        assert_eq!(open(), 0);
    }

    /// One window keeps one member per alert: it carries the newest report's `obs_id` whatever the
    /// arrival clocks say, and a resolve from before reports were numbered closes no numbered firing.
    #[test]
    fn a_window_keeps_the_newest_watcher_report_and_an_unnumbered_resolve_leaves_it_open() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let s = setup();
        let (_, t0) = fresh(&s, "[]\n");
        let st = STORE.get().unwrap();
        st.db
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO event_source (name, channel, adapter, created_by, created_ms)
                 VALUES ('watcher', 'watcher', 'native', 'vserv', 0)",
                [],
            )
            .unwrap();
        let finding = crate::watch::Finding {
            key: "disk".into(),
            severity: "critical".into(),
            host: "web1".into(),
            text: "disk full".into(),
        };
        let report = |status: &str, obs_id: Option<i64>, at: i64| {
            let mut body = intake::watcher::body("w", "sid", 1, &finding, status, at);
            if let Some(id) = obs_id {
                body["labels"]["obs_id"] = json!(id.to_string());
            }
            let event = intake::Event {
                source: intake::watcher::SOURCE.into(),
                channel: intake::watcher::SOURCE.into(),
                received_ms: at,
                content_type: "application/json".into(),
                meta: json!({}),
                body: body.to_string().into_bytes(),
            };
            intake::write_batch(st, &[event]).unwrap();
        };
        let open = || -> i64 {
            let db = st.db.lock().unwrap();
            db.query_row("SELECT COUNT(*) FROM incident WHERE opened=1 AND state='open'", [], |r| r.get(0)).unwrap()
        };
        let minute = |n: i64| t0 + n * 60_000;
        // The first report is received last: the sender's clock went back between them.
        report("firing", Some(3), minute(0) + 1000);
        report("firing", Some(1), minute(0) + 2000);
        tick_once(&s, minute(1) + 1000).unwrap();
        assert_eq!(open(), 1);
        report("resolved", Some(2), minute(2) + 1000);
        tick_once(&s, minute(3) + 1000).unwrap();
        assert_eq!(open(), 1, "it resolves report 1, not report 3");
        report("resolved", None, minute(4) + 1000);
        tick_once(&s, minute(5) + 1000).unwrap();
        assert_eq!(open(), 1, "a resolve from before reports were numbered");
        report("resolved", Some(4), minute(6) + 1000);
        tick_once(&s, minute(7) + 1000).unwrap();
        assert_eq!(open(), 0);
    }

    /// One finding key that moves from a host to another has one fingerprint but two incidents: the
    /// second host's newer report number is not the first host's, so its resolve still closes it.
    #[test]
    fn a_newer_report_of_another_host_does_not_keep_a_resolved_one_open() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let s = setup();
        let (_, t0) = fresh(&s, "[]\n");
        let st = STORE.get().unwrap();
        st.db
            .lock()
            .unwrap()
            .execute_batch(
                "INSERT INTO event_source (name, channel, adapter, created_by, created_ms)
                 VALUES ('watcher', 'watcher', 'native', 'vserv', 0);
                 DELETE FROM watcher_seen;",
            )
            .unwrap();
        let report = |host: &str, status: &str, obs_id: i64| {
            let finding = crate::watch::Finding {
                key: "disk".into(),
                severity: "critical".into(),
                host: host.into(),
                text: "disk full".into(),
            };
            let mut body = intake::watcher::body("w", "sid", 1, &finding, status, t0);
            body["labels"]["obs_id"] = json!(obs_id.to_string());
            let event = intake::Event {
                source: intake::watcher::SOURCE.into(),
                channel: intake::watcher::SOURCE.into(),
                received_ms: t0 + obs_id * 1000,
                content_type: "application/json".into(),
                meta: json!({}),
                body: body.to_string().into_bytes(),
            };
            intake::write_batch(st, &[event]).unwrap();
        };
        report("web-a", "firing", 1);
        report("web-a", "resolved", 2);
        report("web-b", "firing", 3);
        tick_once(&s, t0 + 61_000).unwrap();
        let db = st.db.lock().unwrap();
        let states: Vec<(bool, String)> = db
            .prepare("SELECT members LIKE '%web-a%', state FROM incident WHERE opened=1 ORDER BY 1 DESC")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(states.len(), 2, "{states:?}");
        assert_eq!((states[0].0, states[0].1.as_str() == "open"), (true, false), "web-a is resolved: {states:?}");
        assert_eq!((states[1].0, states[1].1.as_str()), (false, "open"), "web-b still fires");
    }

    /// An outbox event delivered again (VSERV stopped before clearing it) is queued once, also after
    /// the first delivery was processed and its incident opened.
    #[test]
    fn a_redelivered_watcher_event_is_queued_once() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let s = setup();
        let (_, t0) = fresh(&s, "[]\n");
        let st = STORE.get().unwrap();
        st.db
            .lock()
            .unwrap()
            .execute_batch(
                "INSERT INTO event_source (name, channel, adapter, created_by, created_ms)
                 VALUES ('watcher', 'watcher', 'native', 'vserv', 0);
                 DELETE FROM watcher_seen;",
            )
            .unwrap();
        let finding = crate::watch::Finding {
            key: "disk".into(),
            severity: "critical".into(),
            host: "web1".into(),
            text: "disk full".into(),
        };
        let delivery = |obs_id: &str, at: i64| {
            let mut body = intake::watcher::body("w", "sid", 1, &finding, "firing", t0);
            body["labels"]["obs_id"] = json!(obs_id);
            intake::Event {
                source: intake::watcher::SOURCE.into(),
                channel: intake::watcher::SOURCE.into(),
                received_ms: at,
                content_type: "application/json".into(),
                meta: json!({}),
                body: body.to_string().into_bytes(),
            }
        };
        let count = |table: &str| -> i64 {
            let db = st.db.lock().unwrap();
            db.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0)).unwrap()
        };
        intake::write_batch(st, &[delivery("7", t0 + 1000), delivery("7", t0 + 1500)]).unwrap();
        assert_eq!(count("event_in"), 1, "twice in one batch");
        tick_once(&s, t0 + 61_000).unwrap();
        assert_eq!((count("event_in"), count("incident")), (0, 1));
        intake::write_batch(st, &[delivery("7", t0 + 120_000)]).unwrap();
        assert_eq!(count("event_in"), 0, "after it was processed, in a later window");
        intake::write_batch(st, &[delivery("8", t0 + 121_000)]).unwrap();
        assert_eq!(count("event_in"), 1, "the next report's event is new");
    }

    #[test]
    fn a_source_lookup_that_fails_is_not_an_unknown_source() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(SCHEMA).unwrap();
        assert!(source(&db, "watcher").unwrap().is_none());
        db.execute_batch("DROP TABLE event_source").unwrap();
        assert!(source(&db, "watcher").is_err(), "the outbox keeps the event and tries again");
    }

    #[test]
    fn a_flow_action_on_a_host_outside_any_group_is_judged_with_the_defaults_too() {
        let s = State::for_test();
        s.store.create_user("boss", "x", "admin", 0).unwrap();
        let r = crate::perms::Role {
            name: "ai-x".into(),
            description: String::new(),
            permissions: vec!["view".into(), "run.execute".into()],
            run_max: "minor".into(),
            builtin: false,
        };
        s.store.put_role(&r, "boss", 0).unwrap();
        s.store.add_mcp_token("tx", "h-tx", "ai-x", "boss", 0).unwrap();
        {
            let db = s.store.db.lock().unwrap();
            db.execute("INSERT INTO role_group_limit (role, action_group, level, updated_by, updated_ms) VALUES ('ai-x','web','critical','boss',0)", []).unwrap();
            for (id, g) in [("h-web", "web"), ("h-free", "")] {
                db.execute(
                    "INSERT INTO host (virca_id, hostname, os_type, os_name, os_version, os_arch, version, action_group, state, created_ms, lib_state)
                     VALUES (?1, ?1, 'linux', '', '', '', '', ?2, 'accepted', 0, 'ok')",
                    rusqlite::params![id, g],
                )
                .unwrap();
            }
        }
        let flow = "/**\n * @description = test\n * @param = hosts: hosts, required, \"Hosts\"\n */\nACTION \"F\" {\n  STEP \"s\" {\n    ok();\n  }\n}\n";
        let nb = crate::repo::NewBook {
            kind: "flow",
            name: "fx",
            content: flow,
            sha256: "fx",
            title: "fx",
            description: "",
            severity: "normal",
            valid: true,
            last_error: "",
            by: "boss",
        };
        s.store.add_book(&nb, 0).unwrap();
        let act = run_as::Act {
            kind: "flow",
            subject: "fx".into(),
            run_as: "mcp:tx".into(),
            params: [("hosts".to_string(), "h-web,h-free".to_string())].into_iter().collect(),
        };
        // The ungrouped host counts: the strictest of web (critical) and the default (minor).
        assert_eq!(run_as::groups(&s, &act), vec!["".to_string(), "web".to_string()]);
        assert_eq!(run_as::run_max(&s, &act), Some(actionbook::Severity::Minor));
    }

    /// A token runs up to minor by default and critical on web; a flow with a hosts param.
    fn hosts_flow_env() -> State {
        let s = State::for_test();
        s.store.create_user("boss", "x", "admin", 0).unwrap();
        let boss = Principal::for_test(&s, "boss", "admin", false);
        let g = crate::groups::GroupBody {
            name: "web".into(),
            os: "linux".into(),
            description: String::new(),
            tags: vec![],
        };
        crate::groups::create(&s, &boss, &g).unwrap();
        let r = crate::perms::Role {
            name: "ai-x".into(),
            description: String::new(),
            permissions: vec!["view".into(), "run.execute".into()],
            run_max: "minor".into(),
            builtin: false,
        };
        s.store.put_role(&r, "boss", 0).unwrap();
        s.store.add_mcp_token("tx", "h-tx", "ai-x", "boss", 0).unwrap();
        {
            let db = s.store.db.lock().unwrap();
            db.execute("INSERT INTO role_group_limit (role, action_group, level, updated_by, updated_ms) VALUES ('ai-x','web','critical','boss',0)", []).unwrap();
            db.execute(
                "INSERT INTO host (virca_id, hostname, os_type, os_name, os_version, os_arch, version, action_group, state, created_ms, lib_state)
                 VALUES ('h-web', 'h-web', 'linux', '', '', '', '', 'web', 'accepted', 0, 'ok')",
                [],
            )
            .unwrap();
        }
        let flow = "/**\n * @description = test\n * @param = hosts: hosts, \"Hosts\"\n */\nACTION \"F\" {\n  STEP \"s\" {\n    ok();\n  }\n}\n";
        let nb = crate::repo::NewBook {
            kind: "flow",
            name: "fy",
            content: flow,
            sha256: "fy",
            title: "fy",
            description: "",
            severity: "normal",
            valid: true,
            last_error: "",
            by: "boss",
        };
        s.store.add_book(&nb, 0).unwrap();
        s
    }

    fn flow_act(hosts: Option<&str>) -> run_as::Act {
        run_as::Act {
            kind: "flow",
            subject: "fy".into(),
            run_as: "mcp:tx".into(),
            params: hosts.map(|h| ("hosts".to_string(), h.to_string())).into_iter().collect(),
        }
    }

    #[test]
    fn a_flow_action_whose_hosts_come_from_the_incident_is_checked_everywhere() {
        let s = hosts_flow_env();
        let act = flow_act(None);
        assert!(matches!(run_as::scope(&s, &act), crate::limits::Scope::Everywhere));
        // Any host may come: the strictest of every group and the default.
        assert_eq!(run_as::run_max(&s, &act), Some(actionbook::Severity::Minor));
        // A person whose level is critical by default but only major on web cannot set this Run as,
        // though the token's default (minor) is below theirs.
        let r = crate::perms::Role {
            name: "ed".into(),
            description: String::new(),
            permissions: vec!["view".into(), "run.execute".into(), "incident.rules".into()],
            run_max: "critical".into(),
            builtin: false,
        };
        s.store.put_role(&r, "boss", 0).unwrap();
        s.store.db.lock().unwrap().execute("INSERT INTO role_group_limit (role, action_group, level, updated_by, updated_ms) VALUES ('ed','web','major','boss',0)", []).unwrap();
        let ed = Principal::for_test(&s, "boss", "ed", false);
        let e = crate::schedules::check_level_covers(&s, &ed, "mcp:tx", &run_as::scope(&s, &act)).unwrap_err();
        assert!(e.1.contains("on web"), "{}", e.1);
        // A declared default does not fix `hosts` left out of the rule: the incident fills it when
        // the action fires.
        let flow = "/**\n * @description = test\n * @param = hosts: hosts = h-web, \"Hosts\"\n */\nACTION \"F\" {\n  STEP \"s\" {\n    ok();\n  }\n}\n";
        let nb = crate::repo::NewBook {
            kind: "flow",
            name: "fz",
            content: flow,
            sha256: "fz",
            title: "fz",
            description: "",
            severity: "normal",
            valid: true,
            last_error: "",
            by: "boss",
        };
        s.store.add_book(&nb, 0).unwrap();
        let defaulted = run_as::Act { subject: "fz".into(), ..flow_act(None) };
        assert!(matches!(run_as::scope(&s, &defaulted), crate::limits::Scope::Everywhere));
        let set = run_as::Act { subject: "fz".into(), ..flow_act(Some("h-web")) };
        assert!(matches!(run_as::scope(&s, &set), crate::limits::Scope::Targets(ref g) if g == &["web".to_string()]));
    }

    #[test]
    fn a_flow_action_s_host_selectors_are_resolved_like_a_schedule_s() {
        let s = hosts_flow_env();
        let act = flow_act(Some("group:web"));
        assert_eq!(run_as::groups(&s, &act), vec!["web".to_string()]);
        assert_eq!(run_as::run_max(&s, &act), Some(actionbook::Severity::Critical));
    }

    #[test]
    fn a_flow_action_s_run_as_is_checked_where_its_hosts_are_or_everywhere_when_the_incident_names_them() {
        let s = State::for_test();
        s.store.create_user("boss", "x", "admin", 0).unwrap();
        let role = |name: &str| {
            let r = crate::perms::Role {
                name: name.into(),
                description: String::new(),
                permissions: vec!["view".into(), "run.execute".into()],
                run_max: "minor".into(),
                builtin: false,
            };
            s.store.put_role(&r, "boss", 0).unwrap();
        };
        role("ai-x");
        role("setter");
        s.store.add_mcp_token("tx", "h-tx", "ai-x", "boss", 0).unwrap();
        let id = s.store.mcp_tokens().unwrap()[0].id;
        s.store.set_token_owner(id, "boss").unwrap();
        {
            let db = s.store.db.lock().unwrap();
            // Same defaults; on web the Run as is above the setter.
            db.execute("INSERT INTO role_group_limit (role, action_group, level, updated_by, updated_ms) VALUES ('ai-x','web','critical','boss',0)", []).unwrap();
            for g in ["web", "db"] {
                db.execute(
                    "INSERT INTO action_group (name, os, created_by, created_ms, updated_ms) VALUES (?1,'linux','boss',0,0)",
                    [g],
                )
                .unwrap();
                db.execute(
                    "INSERT INTO host (virca_id, hostname, os_type, os_name, os_version, os_arch, version, action_group, state, created_ms, lib_state)
                     VALUES ('h-' || ?1, 'h-' || ?1, 'linux', '', '', '', '', ?1, 'accepted', 0, 'ok')",
                    [g],
                )
                .unwrap();
            }
        }
        for (name, param) in [("by_hosts", "hosts"), ("by_host", "host")] {
            let src = format!("/**\n * @description = test\n * @param = {param}: hosts, required, \"Hosts\"\n */\nACTION \"F\" {{\n  STEP \"s\" {{\n    ok();\n  }}\n}}\n");
            crate::content::save_script(&s, "flow", name, &src, "boss").unwrap();
        }
        let setter = Principal::for_test(&s, "boss", "setter", false);
        let check = |flow: &str, params: &str| {
            let yaml = format!(
                "- name: r\n  when: {{}}\n  do:\n    - flow: {{name: {flow}, run_as: tx, params: {{{params}}}}}\n"
            );
            run_as::check_actions(&s, &setter, &rules::parse(&yaml).unwrap(), &[])
        };
        // Explicit hosts and selectors: compared on the groups they resolve to.
        check("by_hosts", "hosts: h-db").unwrap();
        check("by_hosts", "hosts: \"group:db\"").unwrap();
        for p in ["hosts: h-web", "hosts: \"group:web\""] {
            assert!(check("by_hosts", p).unwrap_err().1.contains("on web"), "{p}");
        }
        // Unset, not resolvable now, or a `host` the incident replaces: any group may be the target.
        for (f, p) in [("by_hosts", ""), ("by_hosts", "hosts: \"group:none\""), ("by_host", "host: h-db")] {
            assert!(check(f, p).unwrap_err().1.contains("on web"), "{f} {p}");
        }
    }

    /// A rule editor with every admin permission but level normal: it cannot set a Run as above that.
    fn editor(s: &State) -> Principal {
        s.store
            .db
            .lock()
            .unwrap()
            .execute(
                "INSERT OR IGNORE INTO role_def (name, description, permissions, run_max, builtin)
                 SELECT 'rules-ed', 'tests', permissions, 'normal', 0 FROM role_def WHERE name='admin'",
                [],
            )
            .unwrap();
        // The test tokens are boss's own, so the editor acts as boss with the lower role.
        Principal::for_test(s, "boss", "rules-ed", false)
    }

    #[test]
    fn an_ai_action_runs_as_its_run_as_token_and_only_within_its_level() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let s = setup();
        let (admin, _) = fresh(&s, "[]\n");
        let tok = |name: &str, owner: &str| {
            assert!(s.store.add_mcp_token(name, &format!("h_{name}"), "ai-operator", "boss", now_ms()).unwrap());
            let id = s.store.mcp_tokens().unwrap().into_iter().find(|t| t.name == name).unwrap().id;
            s.store.set_token_owner(id, owner).unwrap();
        };
        tok("inc_ai", "boss");
        let _ = s.store.create_user("someone", "x", "operator", 0);
        tok("not_mine", "someone");
        let rule = |run_as: &str| {
            format!("- name: disk\n  when: {{}}\n  do:\n    - ai: {{guide: \"fix disk\", run_as: {run_as}}}\n")
        };
        let set_run_max = |role: &str, max: &str| {
            s.store.db.lock().unwrap().execute("UPDATE role_def SET run_max=?2 WHERE name=?1", [role, max]).unwrap();
        };
        // Run-as follows the schedule rules: your own token, or an admin-issued one with tokens.manage.
        let e = put_rules(&s, &admin, &rule("not_mine"), "").unwrap_err();
        assert!(e.1.contains("disk") && e.1.contains("your own MCP tokens"), "{}", e.1);
        // No per-rule severity: the field is refused.
        let old = "- name: d\n  when: {}\n  do:\n    - ai: {guide: g, run_as: inc_ai, ai_max_severity: minor}\n";
        assert!(put_rules(&s, &admin, old, "").unwrap_err().1.contains("ai_max_severity"));

        // No escalation: an editor at normal cannot set a Run as that runs up to warning.
        set_run_max("ai-operator", "warning");
        let e = put_rules(&s, &editor(&s), &rule("inc_ai"), "").unwrap_err();
        assert!(e.1.contains("above your own level"), "{}", e.1);
        // An admin can; nothing waits for approval, and the change is audited.
        put_rules(&s, &admin, &rule("inc_ai"), "").unwrap();
        assert!(s
            .store
            .audit_recent(5)
            .unwrap()
            .iter()
            .any(|a| a.action == "incident.run_as" && a.detail.contains("inc_ai")));
        // Saved as it was, the rule is not checked again; changing what it does is, like a new one.
        put_rules(&s, &editor(&s), &rule("inc_ai"), "").unwrap();
        let other = rule("inc_ai").replace("fix disk", "wipe disk");
        let e = put_rules(&s, &editor(&s), &other, "").unwrap_err();
        assert!(e.1.contains("above your own level"), "{}", e.1);
        let st = STORE.get().unwrap();
        let spec = r#"{"guide":"fix disk","run_as":"inc_ai"}"#;
        st.db
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO incident_action (incident_id, rule, idx, kind, spec, group_key, status, created_ms) VALUES (9,'disk',0,'ai',?1,'g','running',0)",
                [spec],
            )
            .unwrap();
        let aid = st.db.lock().unwrap().last_insert_rowid();
        let p = actions::incident_run_principal(&s, aid, "mcp:inc_ai", 9).unwrap();
        assert_eq!(p.mcp_audit_actor(), "mcp:inc_ai (incident #9, ai agent)");
        assert_eq!(p.role, "ai-operator", "the token's role");
        let sev = |x| crate::content::LiveSeverity::for_test(x);
        let gate = |p: &Principal, x| p.run_gate(&s, "b", sev(x), &[]);
        match gate(&p, actionbook::Severity::Warning).unwrap() {
            crate::api_ops::RunGate::Start(Some(rule)) => assert!(rule.contains("incident rule disk"), "{rule}"),
            other => panic!("{other:?}"),
        }
        // What it starts names the rule and the action's own Run as; a handoff from it stays unattended.
        assert_eq!(p.run_requester(), "rule:disk as mcp:inc_ai");
        let handoff = Principal::load(&s, &p.run_requester()).unwrap();
        assert!(gate(&handoff, actionbook::Severity::Major).is_err(), "a handoff above the level is refused");
        // Above the Run-as level: refused, never sent for approval.
        let e = gate(&p, actionbook::Severity::Major).unwrap_err();
        assert!(e.1.contains("above the run limit of role ai-operator (warning)"), "{}", e.1);
        assert!(actions::incident_run_principal(&s, aid, "boss", 9).err().unwrap().contains("principal changed"));
        // The level is read live: lowered, it shrinks; raised, it grows. Nothing to approve again.
        set_run_max("ai-operator", "minor");
        let p = actions::incident_run_principal(&s, aid, "mcp:inc_ai", 9).unwrap();
        assert!(gate(&p, actionbook::Severity::Warning).is_err());
        set_run_max("ai-operator", "major");
        let p = actions::incident_run_principal(&s, aid, "mcp:inc_ai", 9).unwrap();
        assert!(gate(&p, actionbook::Severity::Major).is_ok());
        set_run_max("ai-operator", "minor");
        // A look-only token is accepted: its runs only inspect.
        assert!(s.store.add_mcp_token("look_ai", "h_look", "viewer", "boss", now_ms()).unwrap());
        let id = s.store.mcp_tokens().unwrap().into_iter().find(|t| t.name == "look_ai").unwrap().id;
        s.store.set_token_owner(id, "boss").unwrap();
        put_rules(&s, &admin, &rule("look_ai"), "").unwrap();
        // An AI action names the token it acts as: no silent fallback to the processor.
        let e = put_rules(&s, &admin, "- name: d\n  when: {}\n  do:\n    - ai: {guide: \"look\"}\n", "").unwrap_err();
        assert!(e.1.contains("run_as"), "{}", e.1);
    }

    #[test]
    fn the_builtin_agent_rechecks_action_processor_and_principal_before_each_tool() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let s = setup();
        let (admin, _) = fresh(&s, "[]\n");
        let st = STORE.get().unwrap();
        st.db
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO incident_action (incident_id, rule, idx, kind, spec, group_key, status, created_ms) VALUES (7,'r',0,'ai','{\"guide\":\"g\",\"run_as\":\"boss_ai\"}','g','running',0)",
                [],
            )
            .unwrap();
        let aid = st.db.lock().unwrap().last_insert_rowid();
        let check = || actions::incident_run_principal(&s, aid, "mcp:boss_ai", 7);
        assert!(check().is_ok(), "{:?}", check().err());

        set_processor(&s, &admin, &ProcessorSetting { enabled: false }).unwrap();
        assert!(check().err().is_some_and(|e| e.contains("processor is off")));
        set_processor(&s, &admin, &ProcessorSetting { enabled: true }).unwrap();

        // The token's owner disabled: a token is its own account and still acts.
        s.store.update_user("boss", None, None, Some(true)).unwrap();
        assert!(check().is_ok(), "a token does not stop with its owner");
        s.store.update_user("boss", None, None, Some(false)).unwrap();

        // A run started as boss_ai never acts as anyone else.
        assert!(actions::incident_run_principal(&s, aid, "boss", 7)
            .err()
            .is_some_and(|e| e.contains("principal changed")));

        st.db.lock().unwrap().execute("UPDATE incident_action SET status='done' WHERE id=?1", [aid]).unwrap();
        assert!(check().err().is_some_and(|e| e.contains("no longer running")));
    }

    fn action_rows() -> Vec<(i64, String, String)> {
        let st = STORE.get().unwrap();
        let db = st.db.lock().unwrap();
        let mut q = db.prepare("SELECT incident_id, status, result FROM incident_action ORDER BY id").unwrap();
        let v = q.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap().flatten().collect();
        v
    }

    #[test]
    fn flow_action_runs_once_per_rerun_window_and_reports_failure() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let s = setup();
        let (admin, t0) =
            fresh(&s, "- name: fix\n  when: {}\n  do:\n    - flow: {name: no_such_flow, run_as: boss_ai}\n");
        incident_at(&s, t0, "Critical");
        incident_at(&s, t0 + 120_000, "Critical");
        let rows = action_rows();
        assert_eq!(rows.len(), 2, "{rows:?}");
        assert_eq!(rows[0].1, "queued");
        assert_eq!(rows[1].1, "skipped");
        assert!(rows[1].2.contains("rerun window"), "{rows:?}");
        // The action loop starts the flow as its Run-as token; a missing flow fails and says so.
        actions::pass(&s, now_ms()).unwrap();
        let rows = action_rows();
        assert_eq!(rows[0].1, "failed");
        assert!(rows[0].2.contains("no_such_flow"), "{rows:?}");
        let handled: i64 = s
            .store
            .db
            .lock()
            .unwrap()
            .query_row("SELECT COUNT(*) FROM notify_event WHERE kind='incident.handled'", [], |r| r.get(0))
            .unwrap();
        assert!(handled >= 1, "the failure goes to the incident thread");
        let rec = incident_one(&s, &admin, rows[0].0).unwrap();
        assert_eq!(rec["actions"][0]["status"], json!("failed"));
        assert!(rec["timeline"].to_string().contains("flow no_such_flow queued"));
        // The list has the shape of the generated IncidentList; a failed action has no outcome (null).
        let list = views::list_incidents(&s, &admin, &views::ViewQuery::default()).unwrap();
        crate::ts_bindings::assert_shape(&list, "IncidentList");
        let mut outcomes = Vec::new();
        for inc in list["incidents"].as_array().unwrap() {
            crate::ts_bindings::assert_shape(inc, "IncidentSummary");
            for a in inc["actions"].as_array().unwrap() {
                crate::ts_bindings::assert_shape(a, "IncidentAction");
                outcomes.push((a["status"].clone(), a["outcome"].clone()));
            }
            for r in inc["runs"].as_array().unwrap() {
                crate::ts_bindings::assert_shape(r, "IncidentRun");
            }
        }
        assert!(outcomes.contains(&(json!("failed"), Value::Null)), "{outcomes:?}");
    }

    #[test]
    fn a_flow_action_keeps_waiting_while_its_approval_is_starting() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let s = Arc::new(setup());
        let (_, t0) = fresh(&s, "[]\n");
        incident_at(&s, t0, "Critical");
        let sql = |q: &str| s.store.db.lock().unwrap().execute(q, []).unwrap();
        sql("INSERT INTO approval (id, kind, name, version, severity, requester, via, status, created_ms)
             VALUES ('ap-starting', 'flow', 'f', 1, 'major', 'mcp:boss_ai', 'mcp', 'approved_starting', 1)");
        STORE
            .get()
            .unwrap()
            .db
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO incident_action (incident_id, rule, idx, kind, spec, group_key, status, ref, created_ms)
                 SELECT MAX(id), 'r', 0, 'flow', '{}', 'g', 'approval', 'approval:ap-starting', 0 FROM incident",
                [],
            )
            .unwrap();
        actions::pass(&s, now_ms()).unwrap();
        assert_eq!(action_rows()[0].1, "approval");
        sql("UPDATE approval SET status='approved', target='fw-1' WHERE id='ap-starting'");
        actions::pass(&s, now_ms()).unwrap();
        assert_eq!(action_rows()[0].1, "running");
    }

    #[test]
    fn an_approved_flow_that_already_ended_is_handled_in_the_same_pass() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let s = Arc::new(setup());
        let (_, t0) = fresh(&s, "[]\n");
        incident_at(&s, t0, "Critical");
        for (idx, (run, status)) in [("fw-done", "completed"), ("fw-slow", "timeout")].into_iter().enumerate() {
            let ap = format!("ap-{run}");
            let db = s.store.db.lock().unwrap();
            db.execute(
                "INSERT INTO flow_run (fw_exid, name, version, status, requester, created_ms) VALUES (?1,'f',1,?2,'u',1)",
                [run, status],
            )
            .unwrap();
            db.execute(
                "INSERT INTO approval (id, kind, name, version, severity, requester, via, status, created_ms, target)
                 VALUES (?1, 'flow', 'f', 1, 'major', 'mcp:boss_ai', 'mcp', 'approved', 1, ?2)",
                [ap.as_str(), run],
            )
            .unwrap();
            drop(db);
            STORE
                .get()
                .unwrap()
                .db
                .lock()
                .unwrap()
                .execute(
                    "INSERT INTO incident_action (incident_id, rule, idx, kind, spec, group_key, status, ref, created_ms)
                     SELECT MAX(id), 'r', ?1, 'flow', '{}', 'g', 'approval', 'approval:' || ?2, 0 FROM incident",
                    rusqlite::params![idx as i64, ap],
                )
                .unwrap();
        }
        // One pass: approval to running to the flow's end, a timeout included.
        actions::pass(&s, now_ms()).unwrap();
        let status: Vec<String> = action_rows().into_iter().map(|r| r.1).collect();
        assert_eq!(status, ["done", "failed"]);
    }

    /// Rules saved before run_as was required keep working: every rule applies, and only the
    /// actions without run_as fail, saying why.
    #[test]
    fn stored_rules_without_run_as_keep_every_rule_and_fail_only_those_actions() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let s = Arc::new(setup());
        let (admin, t0) = fresh(&s, "[]\n");
        let yaml = "- name: look\n  when: {}\n  do: [{ai: {guide: x}}]\n  continue: true\n\
                    - name: fix\n  when: {}\n  do: [{flow: {name: f}}]\n  continue: true\n\
                    - name: keep\n  when: {}\n  do: [{record: {}}]\n  continue: true\n\
                    - name: tell\n  when: {}\n  do: [{notify: {}}]\n";
        assert!(put_rules(&s, &admin, yaml, "").is_err(), "saving stays strict");
        STORE
            .get()
            .unwrap()
            .db
            .lock()
            .unwrap()
            .execute("INSERT INTO incident_rules (yaml, by, ms) VALUES (?1, 'old', 0)", [yaml])
            .unwrap();
        assert_eq!(rules_using_flow("f"), ["fix"]);
        incident_at(&s, t0, "Critical");
        let list = views::list_incidents(&s, &admin, &views::ViewQuery::default()).unwrap();
        assert_eq!(list["incidents"][0]["rules"], json!(["look", "fix", "keep", "tell"]), "{list}");
        let rows = action_rows();
        assert_eq!(rows.len(), 2, "{rows:?}");
        let rt = tokio::runtime::Runtime::new().unwrap();
        let _in_rt = rt.enter();
        actions::pass(&s, now_ms()).unwrap();
        assert!(actions::claim_ai(&s, &Conf::default(), now_ms()).is_none());
        let rows = action_rows();
        assert!(rows.iter().all(|r| r.1 == "failed"), "{rows:?}");
        assert!(rows.iter().any(|r| r.2.contains("flow f names no run_as token")), "{rows:?}");
        assert!(rows.iter().any(|r| r.2.contains("the AI action names no run_as token")), "{rows:?}");
    }

    /// A flow action runs as its Run-as token, within the token's level; its start is audited as the
    /// token for the incident.
    #[test]
    fn a_flow_action_runs_as_its_run_as_token_within_its_role_s_run_ceiling() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let s = Arc::new(setup());
        let (admin, t0) = fresh(&s, "[]\n");
        let src = "/**\n * @description = Triage\n */\nACTION \"Go\" { STEP \"s\" { ok(\"ok\"); } }\n";
        crate::content::save_script(&s, "flow", "triage", src, "boss").unwrap();
        let f = s.store.book("flow", "triage", None).unwrap().unwrap();
        crate::api_ops::review_flow(&s, &admin, "triage", &f.sha256, "ok").unwrap();
        let yaml = "- name: tri\n  when: {}\n  do:\n    - flow: {name: triage, run_as: boss_ai}\n";
        put_rules(&s, &admin, yaml, "").unwrap();
        incident_at(&s, t0, "Critical");
        let rt = tokio::runtime::Runtime::new().unwrap();
        let _in_rt = rt.enter();
        actions::pass(&s, now_ms()).unwrap();
        let rows = action_rows();
        // The tiny flow may already have finished by the time the same pass follows it.
        assert!(matches!(rows[0].1.as_str(), "running" | "done"), "{rows:?}");
        let rec = incident_one(&s, &admin, rows[0].0).unwrap();
        assert!(rec["timeline"].to_string().contains("flow triage (as mcp:boss_ai)"), "{}", rec["timeline"]);
        assert!(rec["timeline"].to_string().contains("started as mcp:boss_ai"), "{}", rec["timeline"]);
        let actor: String = s
            .store
            .db
            .lock()
            .unwrap()
            .query_row("SELECT actor FROM audit_log WHERE action='incident.flow' ORDER BY id DESC LIMIT 1", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(actor, format!("mcp:boss_ai (incident #{}, flow)", rows[0].0));

        // No escalation: an editor at normal cannot move the action to a Run as at major.
        s.store.db.lock().unwrap().execute("UPDATE role_def SET run_max='major' WHERE name='boss-ai'", []).unwrap();
        let moved = "- name: tri2\n  when: {}\n  do:\n    - flow: {name: triage, run_as: boss_ai}\n";
        assert!(put_rules(&s, &editor(&s), moved, "").unwrap_err().1.contains("above your own level"));
        s.store.db.lock().unwrap().execute("UPDATE role_def SET run_max='normal' WHERE name='boss-ai'", []).unwrap();
    }

    fn pipeline_notices(s: &State) -> Vec<(String, String)> {
        let db = s.store.db.lock().unwrap();
        let mut q =
            db.prepare("SELECT level, title FROM notify_event WHERE kind='incident.pipeline' ORDER BY id").unwrap();
        q.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap().flatten().collect()
    }

    #[test]
    fn the_watchdog_warns_once_about_a_stalled_processor_and_says_when_it_recovered() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let s = setup();
        let _ = fresh(&s, "[]\n");
        health::reset_for_test();
        let now = now_ms();
        let tick = STORE.get().unwrap().conf.tick_sec as i64 * 1000;
        health::record("actions", now, 1, 0, None);
        health::record("processor", now - 4 * tick, 3, 0, None);
        let before = pipeline_notices(&s).len();
        assert_eq!(health::check(&s, now), vec!["processor_stalled".to_string()]);
        assert_eq!(health::check(&s, now + 1), vec!["processor_stalled".to_string()], "still active");
        let n = pipeline_notices(&s);
        assert_eq!(n.len(), before + 1, "warned once: {n:?}");
        assert_eq!(n.last().unwrap().0, "warning");
        assert!(n.last().unwrap().1.contains("has not ticked"), "{n:?}");
        let snap = health::snapshot();
        assert_eq!(snap["warnings"][0]["key"], "processor_stalled");
        // It ticks again: the warning clears with a recovered notice.
        health::record("processor", now + 2, 3, 5, None);
        assert!(health::check(&s, now + 3).is_empty());
        let n = pipeline_notices(&s);
        assert_eq!(n.len(), before + 2);
        assert_eq!(n.last().unwrap(), &("info".to_string(), "Incident pipeline recovered".to_string()));
        let p =
            health::snapshot()["tasks"].as_array().unwrap().iter().find(|t| t["task"] == "processor").cloned().unwrap();
        assert_eq!(
            (p["runs"].clone(), p["processed"].clone(), p["history"].as_array().unwrap().len()),
            (json!(2), json!(5), 2)
        );
        // The processor turned off is not a stall.
        health::record("processor", now - 10 * tick, 0, 0, None);
        set_processor(&s, &Principal::for_test(&s, "boss", "admin", false), &ProcessorSetting { enabled: false })
            .unwrap();
        assert!(!health::problems(&s, now).iter().any(|p| p.0 == "processor_stalled"));
    }

    #[test]
    fn the_watchdog_reports_a_full_queue_a_full_writer_late_ai_and_new_dead_events() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let s = setup();
        let _ = fresh(&s, "[]\n");
        health::reset_for_test();
        let now = now_ms();
        health::record("actions", now, 1, 0, None);
        health::record("processor", now, 1, 0, None);
        let st = STORE.get().unwrap();
        let fill = st.conf.queue_max * 8 / 10;
        st.db
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO event_in (source, channel, received_ms, raw) WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c WHERE x < ?1) SELECT 'wt', 'webhook', 0, x'' FROM c",
                [fill],
            )
            .unwrap();
        health::writer_fill(3500, 4096);
        st.db
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO incident_action (incident_id, rule, idx, kind, spec, group_key, status, created_ms, started_ms) VALUES (5,'r',0,'ai','{}','g','running',0,1)",
                [],
            )
            .unwrap();
        let keys: Vec<String> = health::problems(&s, now).into_iter().map(|p| p.0).collect();
        assert!(keys.contains(&"queue_full".to_string()), "{keys:?}");
        assert!(keys.contains(&"writer_full".to_string()), "{keys:?}");
        assert!(keys.iter().any(|k| k.starts_with("ai_late:")), "{keys:?}");
        st.db.lock().unwrap().execute("DELETE FROM event_in", []).unwrap();
        health::writer_fill(0, 4096);
        st.db.lock().unwrap().execute("DELETE FROM incident_action", []).unwrap();
        assert!(health::problems(&s, now).is_empty());

        // New dead events are reported once.
        let before = pipeline_notices(&s).len();
        st.db
            .lock()
            .unwrap()
            .execute("INSERT INTO event_in (source, channel, received_ms, raw, tries, error, dead) VALUES ('wt','webhook',1,x'',5,'bad json',1)", [])
            .unwrap();
        health::check(&s, now);
        health::check(&s, now + 1);
        let n = pipeline_notices(&s);
        assert_eq!(n.len(), before + 1, "{n:?}");
        assert!(n.last().unwrap().1.contains("1 new dead event"), "{n:?}");
        st.db.lock().unwrap().execute("DELETE FROM event_in", []).unwrap();
    }

    #[test]
    fn the_pipeline_trace_follows_an_event_to_its_incident_and_says_why_one_did_not_open() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let s = setup();
        let (admin, t0) = fresh(&s, "- name: crit\n  when: {}\n  do: [{record: {}}]\n");
        incident_at(&s, t0, "Critical");
        let st = STORE.get().unwrap();
        let (raw, iid): (i64, i64) = st
            .db
            .lock()
            .unwrap()
            .query_row("SELECT raw_id, incident_id FROM alert_trace ORDER BY item_id DESC LIMIT 1", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .unwrap();
        let by_event =
            pipeline::trace(&s, &admin, &pipeline::TraceQuery { event: Some(raw), ..Default::default() }).unwrap();
        let names: Vec<&str> =
            by_event["stages"].as_array().unwrap().iter().map(|x| x["stage"].as_str().unwrap()).collect();
        assert_eq!(names, ["received", "adapter", "grouping", "incident", "rules", "actions"], "{by_event}");
        let st_of =
            |v: &Value, n: &str| v["stages"].as_array().unwrap().iter().find(|x| x["stage"] == n).cloned().unwrap();
        assert!(st_of(&by_event, "incident")["text"].as_str().unwrap().contains(&format!("incident #{iid} opened")));
        assert!(st_of(&by_event, "rules")["text"].as_str().unwrap().contains("crit"));
        let by_incident =
            pipeline::trace(&s, &admin, &pipeline::TraceQuery { incident: Some(iid), ..Default::default() }).unwrap();
        assert_eq!(st_of(&by_incident, "received")["data"]["events"], json!([raw]));

        // A minor alert stays below the open level: the trace says so.
        incident_at(&s, t0 + 600_000, "Info");
        let (raw2, item2): (i64, i64) = st
            .db
            .lock()
            .unwrap()
            .query_row("SELECT raw_id, item_id FROM alert_trace ORDER BY item_id DESC LIMIT 1", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .unwrap();
        let below =
            pipeline::trace(&s, &admin, &pipeline::TraceQuery { alert: Some(item2), ..Default::default() }).unwrap();
        let inc = st_of(&below, "incident");
        assert_eq!(inc["ok"], json!(false));
        assert!(inc["text"].as_str().unwrap().contains("below"), "{below}");
        assert!(st_of(&below, "adapter")["text"].as_str().unwrap().contains("below the open level"), "{below}");
        assert_eq!(st_of(&below, "received")["data"]["id"], json!(raw2));
        // Unknown ids and no id at all are told apart.
        assert_eq!(
            pipeline::trace(&s, &admin, &pipeline::TraceQuery { event: Some(99_999), ..Default::default() })
                .unwrap_err()
                .0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            pipeline::trace(&s, &admin, &pipeline::TraceQuery::default()).unwrap_err().0,
            StatusCode::BAD_REQUEST
        );
        let viewer = Principal::for_test(&s, "vee", "viewer", false);
        assert_eq!(
            pipeline::trace(&s, &viewer, &pipeline::TraceQuery { incident: Some(iid), ..Default::default() })
                .unwrap_err()
                .0,
            StatusCode::FORBIDDEN
        );
    }

    #[test]
    fn the_pipeline_harness_shows_each_rule_action_s_run_as_ceiling_and_approval() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let s = setup();
        let (admin, _) = fresh(
            &s,
            "- name: fix\n  when: {}\n  do:\n    - flow: {name: triage, run_as: boss_ai}\n    - notify: {}\n",
        );
        let h = pipeline::harness(&s, &admin).unwrap();
        assert_eq!(h["intake"]["sources"][0]["name"], "wt");
        assert!(h["grouping"]["open_level"].is_string() && h["actions"]["ai_max"].is_number());
        let a = &h["rules"]["rules"][0]["actions"];
        assert_eq!(
            a[0],
            json!({"kind": "flow", "subject": "triage", "run_as": "mcp:boss_ai", "role": "boss-ai", "run_max": "normal"})
        );
        assert_eq!(a[1], json!({"kind": "notify"}));
    }

    /// A group key's AI session moving to another VPILOT carries the incident's timeline.
    #[test]
    fn a_moved_incident_session_hands_over_the_timeline() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let s = setup();
        let (_admin, t0) = fresh(&s, "- name: r\n  when: {}\n  do: [{record: {}}]\n");
        incident_at(&s, t0, "Critical");
        let st = STORE.get().unwrap();
        let iid: i64 = st.db.lock().unwrap().query_row("SELECT MAX(id) FROM incident", [], |r| r.get(0)).unwrap();
        let t = actions::incident_handover(st, iid);
        assert!(t.contains("continues on another VPILOT") && t.contains("CPU high") && t.contains("- rule: r"), "{t}");
    }

    /// Configures a local model (no call is made unless a test runs the job).
    fn builtin_on(s: &State) {
        s.store.set_pilot_setting("llm.provider", "openai", "boss", now_ms()).unwrap();
        s.store.set_pilot_setting("llm.base_url", "http://127.0.0.1:9", "boss", now_ms()).unwrap();
    }

    #[test]
    fn incident_tools_work_only_while_the_incident_is_handled() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let s = setup();
        let (admin, t0) =
            fresh(&s, "- name: look\n  when: {}\n  do:\n    - ai: {guide: \"Check the CPU; restart nothing.\", run_as: boss_ai}\n");
        builtin_on(&s);
        incident_at(&s, t0, "Critical");
        let job = actions::claim_ai(&s, &Conf::default(), now_ms()).expect("an AI action to claim");
        let p = actions::incident_run_principal(&s, job.aid, "mcp:boss_ai", job.incident_id).unwrap();
        assert_eq!(p.incident, Some(job.incident_id));
        assert_eq!(p.who(), "mcp:boss_ai", "it acts as the rule's run_as token");
        let card = crate::ai::context::card_for(&s, &p);
        assert!(card.contains("Scope: incident (rule=look)"), "the card is scoped to this incident: {card}");
        let g = incident_call(&s, &p, "get_incident", &json!({})).unwrap();
        assert_eq!(g["guide"], json!("Check the CPU; restart nothing."));
        assert_eq!(g["alerts"][0]["name"], json!("CPU high"));
        assert!(incident_call(&s, &admin, "get_incident", &json!({})).is_err(), "only for the incident agent");
        incident_call(&s, &p, "note_incident", &json!({"text": "looking at top"})).unwrap();
        assert!(incident_call(&s, &p, "complete_incident", &json!({"summary": "x", "outcome": "fixed?"})).is_err());
        let done = incident_call(
            &s,
            &p,
            "complete_incident",
            &json!({"summary": "CPU back to normal", "outcome": "recovered", "actions": [{"what": "looked"}]}),
        )
        .unwrap();
        assert_eq!(done["outcome"], json!("recovered"));
        assert!(
            actions::incident_run_principal(&s, job.aid, "mcp:boss_ai", job.incident_id).is_err(),
            "the agent stops acting with the handling"
        );
        assert_eq!(action_rows()[0].1, "done");
        assert!(actions::claim_ai(&s, &Conf::default(), now_ms()).is_none(), "nothing left to claim");
    }

    #[test]
    fn the_builtin_agent_handles_an_incident_end_to_end() {
        use crate::llm::Provider;
        use crate::test_llm::{provider_tool_calls_resp, spawn_mock_llm};
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let s = setup();
        let (admin, t0) =
            fresh(&s, "- name: look\n  when: {}\n  do:\n    - ai: {guide: \"Check the CPU; restart nothing.\", run_as: boss_ai}\n");
        let (base, mock) = spawn_mock_llm(2, |turn, _head, _body| match turn {
            0 => (
                200,
                provider_tool_calls_resp(
                    Provider::OpenAi,
                    &[("t1", "get_incident", json!({})), ("t2", "note_incident", json!({"text": "looking at top"}))],
                    100,
                    20,
                ),
            ),
            _ => (
                200,
                provider_tool_calls_resp(
                    Provider::OpenAi,
                    &[(
                        "t3",
                        "complete_incident",
                        json!({"summary": "CPU back to normal", "outcome": "recovered", "actions": [{"what": "looked"}]}),
                    )],
                    120,
                    30,
                ),
            ),
        });
        s.store.set_pilot_setting("llm.provider", "openai", "boss", now_ms()).unwrap();
        s.store.set_pilot_setting("llm.base_url", &base, "boss", now_ms()).unwrap();
        incident_at(&s, t0, "Critical");
        let job = actions::claim_ai(&s, &Conf::default(), now_ms()).expect("an AI action to claim");
        let iid = job.incident_id;
        tokio::runtime::Runtime::new().unwrap().block_on(actions::run_ai(&s, job));

        let wire = mock.join().unwrap();
        assert_eq!(wire.len(), 2, "two model calls");
        let rows = action_rows();
        assert_eq!(rows[0].1, "done", "{rows:?}");
        assert!(rows[0].2.contains("recovered"), "{rows:?}");
        let rec = incident_one(&s, &admin, iid).unwrap();
        assert!(rec["timeline"].to_string().contains("looking at top"), "the note is on the timeline");
        // Every tool call and model call is audited as the run_as token acting for this incident.
        let actor = format!("mcp:boss_ai (incident #{iid}, ai agent)");
        let audit = s.store.audit_recent(200).unwrap();
        for tool in ["note_incident", "complete_incident"] {
            assert!(
                audit.iter().any(|e| e.action == "mcp.call" && e.target == tool && e.actor == actor),
                "{tool} audited as {actor}: {:?}",
                audit.iter().map(|e| (&e.actor, &e.action, &e.target)).collect::<Vec<_>>()
            );
        }
        assert_eq!(audit.iter().filter(|e| e.action == "ai.call" && e.actor == actor).count(), 2);
        // VPILOT ran it: the trace and the group key's conversation are VPILOT's (VSERV keeps no trace).
        let pilot = s.store.test_pilot.store.db.lock().unwrap();
        let count = |db: &rusqlite::Connection, sql: &str| -> i64 { db.query_row(sql, [], |r| r.get(0)).unwrap() };
        assert_eq!(count(&pilot, "SELECT COUNT(*) FROM ai_turn WHERE consumer='incident'"), 2);
        assert_eq!(count(&pilot, "SELECT COUNT(*) FROM run_checkpoint WHERE key LIKE 'inc:%'"), 1);
        drop(pilot);
        // The agent checked and found it recovered: the incident is closed by that run.
        let rec = incident_one(&s, &admin, iid).unwrap();
        assert_eq!(rec["state"], "resolved", "{rec}");
        assert_eq!(rec["resolved_by"], actor);
    }

    #[test]
    fn the_sender_closes_an_incident_and_a_person_reopens_and_closes_it() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let s = setup();
        let (admin, t0) = fresh(&s, "- name: n\n  when: {}\n  do:\n    - notify: {}\n");
        incident_at(&s, t0, "Critical");
        let st = STORE.get().unwrap();
        let iid: i64 =
            st.db.lock().unwrap().query_row("SELECT MAX(id) FROM incident WHERE opened=1", [], |r| r.get(0)).unwrap();
        assert_eq!(incident_one(&s, &admin, iid).unwrap()["state"], "open");

        // The same alert, now resolved by its sender, in a later window: it closes the incident and
        // opens nothing new.
        let w = t0 + 120_000;
        let off = json!({"pcode": "1", "oid": "9", "oname": "web1", "title": "CPU high", "level": "Critical", "status": "off", "metricName": "cpu"});
        intake::write_batch(st, &[intake::webhook::event("wt", off.to_string().as_bytes(), w + 1000)]).unwrap();
        tick_once(&s, w + 61_000).unwrap();
        tick_once(&s, w + 62_000).unwrap();
        let rec = incident_one(&s, &admin, iid).unwrap();
        assert_eq!(rec["state"], "resolved", "{rec}");
        assert_eq!(rec["resolved_by"], "source:wt");
        let opened: i64 =
            st.db.lock().unwrap().query_row("SELECT COUNT(*) FROM incident WHERE opened=1", [], |r| r.get(0)).unwrap();
        assert_eq!(opened, 1, "a resolved event opens no incident");

        // A person reopens it and closes it again; doing either twice is refused.
        let rec = set_state(&s, &admin, iid, false, "still slow").unwrap();
        assert_eq!(rec["state"], "open");
        assert_eq!(set_state(&s, &admin, iid, false, "").unwrap_err().0, StatusCode::CONFLICT);
        // The notification key carries the millisecond: a second close in the same millisecond as
        // the sender's would be taken as a repeat, which only a test is fast enough to do.
        std::thread::sleep(std::time::Duration::from_millis(2));
        let rec = set_state(&s, &admin, iid, true, "checked by hand").unwrap();
        assert_eq!((rec["state"].as_str(), rec["resolved_by"].as_str()), (Some("resolved"), Some("boss")));
        assert!(rec["timeline"].to_string().contains("reopened by boss: still slow"));
        // Without incident.resolve: refused.
        let viewer = Principal::for_test(&s, "vic", "viewer", false);
        assert_eq!(set_state(&s, &viewer, iid, false, "").unwrap_err().0, StatusCode::FORBIDDEN);
        let kinds: Vec<String> = s
            .store
            .db
            .lock()
            .unwrap()
            .prepare("SELECT kind FROM notify_event WHERE kind LIKE 'incident.re%' ORDER BY id")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .flatten()
            .collect();
        assert_eq!(kinds, ["incident.resolved", "incident.reopened", "incident.resolved"]);
    }

    #[test]
    fn an_ai_action_fails_with_a_reason_without_an_ai_profile() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let s = setup();
        let (admin, t0) = fresh(&s, "- name: look\n  when: {}\n  do:\n    - ai: {guide: \"Look.\", run_as: boss_ai}\n");
        incident_at(&s, t0, "Critical");
        assert!(actions::claim_ai(&s, &Conf::default(), now_ms()).is_none(), "nothing runs without an AI profile");
        let rows = action_rows();
        assert_eq!(rows[0].1, "failed");
        let tl = incident_one(&s, &admin, rows[0].0).unwrap()["timeline"].to_string();
        assert!(tl.contains("ai not configured"), "the timeline says why: {tl}");
    }

    #[test]
    fn an_ai_action_fails_with_the_off_reason_while_an_admin_turned_ai_off() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let s = setup();
        let (admin, t0) = fresh(&s, "- name: look\n  when: {}\n  do:\n    - ai: {guide: \"Look.\", run_as: boss_ai}\n");
        builtin_on(&s);
        s.store.set_setting("ai.enabled", "false", "boss", now_ms()).unwrap();
        incident_at(&s, t0, "Critical");
        assert!(actions::claim_ai(&s, &Conf::default(), now_ms()).is_none());
        let rows = action_rows();
        assert_eq!(rows[0].1, "failed");
        let tl = incident_one(&s, &admin, rows[0].0).unwrap()["timeline"].to_string();
        assert!(tl.contains("ai disabled"), "the timeline says AI is off: {tl}");
    }

    #[test]
    fn preview_counts_matches_without_side_effects() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let s = setup();
        let (_admin, t0) = fresh(&s, "- name: quiet\n  when: {}\n  do:\n    - record: {}\n");
        incident_at(&s, t0, "Critical");
        incident_at(&s, t0 + 120_000, "Warning");
        let before = action_rows().len();
        let v = actions::preview("- name: crit\n  when: {severity: {at_least: critical}}\n  do: [{flow: {name: x, run_as: boss_ai}}]\n- name: rest\n  when: {}\n  do: [{record: {}}]\n").unwrap();
        assert_eq!(v["incidents_checked"], json!(2));
        assert_eq!(v["rules"][0]["incidents"], json!(1));
        assert_eq!(v["rules"][0]["would"], json!(["flow x"]));
        assert_eq!(v["rules"][1]["incidents"], json!(1));
        assert_eq!(action_rows().len(), before, "preview does nothing");
    }

    #[test]
    fn views_filter_and_page() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let s = setup();
        let (admin, t0) = fresh(&s, "- name: quiet\n  when: {}\n  do:\n    - record: {}\n");
        incident_at(&s, t0, "Critical");
        incident_at(&s, t0 + 120_000, "Warning");
        incident_at(&s, t0 + 240_000, "Info");
        let q = |f: views::ViewQuery| views::list_incidents(&s, &admin, &f).unwrap();
        let all = q(views::ViewQuery::default());
        assert_eq!(all["incidents"].as_array().unwrap().len(), 3, "the Info bundle is recorded too");
        assert_eq!(
            q(views::ViewQuery { opened: true, ..Default::default() })["incidents"].as_array().unwrap().len(),
            2
        );
        let crit = q(views::ViewQuery { severity: "critical".into(), ..Default::default() });
        assert_eq!(crit["incidents"].as_array().unwrap().len(), 1);
        let p1 = q(views::ViewQuery { limit: 2, ..Default::default() });
        let next = p1["next_before"].as_i64().expect("a second page");
        let p2 = q(views::ViewQuery { limit: 2, before: next, ..Default::default() });
        assert_eq!(p2["incidents"].as_array().unwrap().len(), 1);
        assert!(p2["next_before"].is_null());
        assert_eq!(
            q(views::ViewQuery { source: "nope".into(), ..Default::default() })["incidents"].as_array().unwrap().len(),
            0
        );
        assert_eq!(
            q(views::ViewQuery { q: "web1".into(), ..Default::default() })["incidents"].as_array().unwrap().len(),
            3
        );
        assert!(views::list_incidents(&s, &admin, &views::ViewQuery { severity: "loud".into(), ..Default::default() })
            .is_err());
        let al = views::list_alerts(&admin, &views::ViewQuery { source: "wt".into(), ..Default::default() }).unwrap();
        let al = al["alerts"].as_array().unwrap();
        assert_eq!(al.len(), 3);
        assert!(al.iter().any(|a| a["outcome"].as_str().unwrap().starts_with("below the open level")), "{al:?}");
        let viewer = Principal::for_test(&s, "v", "viewer", false);
        assert!(views::list_alerts(&viewer, &views::ViewQuery::default()).is_err(), "needs incident.view");
    }

    #[test]
    fn notify_level_only_raises() {
        assert_eq!(opened_level(Severity::Critical, Some("info")), "critical");
        assert_eq!(opened_level(Severity::Warning, Some("critical")), "critical");
        assert_eq!(opened_level(Severity::Warning, None), "warning");
    }

    #[test]
    fn notify_to_level_and_rule_attrs() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let s = setup();
        let yaml = "- name: page-ops\n  when: {}\n  do:\n    - notify:\n        to: [{email: ops@example.com}, {mcp: boss}]\n        level: critical\n  continue: true\n- name: also\n  when: {}\n  do:\n    - notify: {level: info}\n";
        let (admin, t0) = fresh(&s, yaml);
        incident_at(&s, t0, "Warning");
        let (id, level, attrs): (i64, String, String) = s
            .store
            .db
            .lock()
            .unwrap()
            .query_row(
                "SELECT id, level, attrs FROM notify_event WHERE kind='incident.opened' ORDER BY id DESC LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(level, "critical", "the highest level of the hit rules wins over the severity");
        let a: crate::notify::Attrs = serde_json::from_str(&attrs).unwrap();
        assert_eq!(a.rules, ["page-ops", "also"]);
        assert_eq!(a.sources, ["wt"]);
        assert_eq!(a.severity, "warning");
        assert!(a.alert_labels.iter().any(|l| l == "metricName=cpu"), "{:?}", a.alert_labels);
        assert!(a.labels.is_empty(), "alert labels stay apart from book labels");
        let n: i64 = s
            .store
            .db
            .lock()
            .unwrap()
            .query_row("SELECT COUNT(*) FROM notify_delivery WHERE event_id=?1 AND ((kind='email' AND target='ops@example.com') OR (kind='mcp' AND target='boss'))", [id], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 2);

        // Destinations and levels need notify.manage too, for any principal; destinations must exist.
        let mut p = Principal::for_test(&s, "boss", "admin", false);
        p.perms.set.remove("notify.manage");
        let e = put_rules(&s, &p, yaml, "").unwrap_err();
        assert!(e.0 == StatusCode::FORBIDDEN && e.1.contains("notify.manage"), "{}", e.1);
        put_rules(&s, &p, "- name: plain\n  when: {}\n  do: [{notify: {}}]\n", "").unwrap();
        let e = put_rules(&s, &admin, "- name: hook\n  when: {}\n  do: [{notify: {to: [{webhook: nope}]}}]\n", "")
            .unwrap_err();
        assert!(e.1.starts_with("hook: notify.to: webhook: no webhook named nope"), "{}", e.1);
        assert!(put_rules(&s, &admin, "- name: who\n  when: {}\n  do: [{notify: {to: [{slack_dm: ghost}]}}]\n", "")
            .is_err());
    }

    /// Incident rule destinations keep the existence check: a disabled, expired or
    /// owner-inactive principal is accepted (it may be renewed), a revoked or unknown one is refused.
    #[test]
    fn incident_destinations_only_need_an_existing_principal() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let s = setup();
        let admin = Principal::for_test(&s, "boss", "admin", false);
        let _ = s.store.create_user("boss", "x", "admin", 0);
        let past = now_ms() - 60_000;
        for u in ["off", "gone", "own"] {
            s.store.create_user(u, "x", "operator", 0).unwrap();
        }
        s.store.update_user("off", None, None, Some(true)).unwrap();
        s.store.set_user_expiry("gone", past).unwrap();
        for t in ["exp", "rev", "of_off", "of_ghost"] {
            s.store.add_mcp_token(t, &format!("h-{t}"), "operator", "boss", 0).unwrap();
        }
        let id = |n: &str| s.store.mcp_tokens().unwrap().into_iter().find(|t| t.name == n).unwrap().id;
        s.store.set_token_expiry(id("exp"), past).unwrap();
        s.store.revoke_mcp_token(id("rev")).unwrap();
        s.store.set_token_owner(id("of_off"), "off").unwrap();
        s.store.set_token_owner(id("of_ghost"), "ghost").unwrap();
        let yaml = |kind: &str, who: &str| {
            format!("- name: r\n  when: {{}}\n  do: [{{notify: {{to: [{{{kind}: '{who}'}}]}}}}]\n")
        };
        let mut ok_versions = Vec::new();
        for (kind, who) in [
            ("slack_dm", "off"),
            ("email", "gone"),
            ("mcp", "mcp:exp"),
            ("mcp", "mcp:of_off"),
            ("slack_dm", "mcp:of_ghost"),
        ] {
            let v = put_rules(&s, &admin, &yaml(kind, who), "").unwrap_or_else(|e| panic!("{who}: {}", e.1));
            ok_versions.push(v["version"].as_i64().unwrap());
        }
        for (kind, who) in [("mcp", "mcp:rev"), ("slack_dm", "ghost"), ("mcp", "mcp:nobody")] {
            let e = put_rules(&s, &admin, &yaml(kind, who), "").unwrap_err();
            assert!(e.0 == StatusCode::BAD_REQUEST && e.1.contains("no user or token"), "{who}: {}", e.1);
        }
        // Reverting to a saved version runs the same check: still accepted for an inactive principal,
        // refused once the token it names is revoked.
        for v in &ok_versions {
            revert_rules(&s, &admin, *v).unwrap_or_else(|e| panic!("revert v{v}: {}", e.1));
        }
        s.store.revoke_mcp_token(id("exp")).unwrap();
        let e = revert_rules(&s, &admin, ok_versions[2]).unwrap_err();
        assert!(e.1.contains("no user or token mcp:exp"), "{}", e.1);
        put_rules(&s, &admin, DEFAULT_RULES, "").unwrap();
    }

    #[test]
    fn rate_limit_buckets() {
        assert!(intake::take("rl-test", 1.0, 2.0).is_ok());
        assert!(intake::take("rl-test", 1.0, 2.0).is_ok());
        assert!(intake::take("rl-test", 1.0, 2.0).is_err());
    }

    #[test]
    fn builtin_incident_agent_handles_links_run_and_continues_group_session() {
        use std::io::{Read, Write};

        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let rt = tokio::runtime::Runtime::new().unwrap();
        crate::secrets::init_for_test();
        let s = setup();
        let (admin, t0) = fresh(&s, "[]\n");
        // The Run-as role runs up to major here; an admin sets it (its level covers major).
        s.store.db.lock().unwrap().execute("UPDATE role_def SET run_max='major' WHERE name='boss-ai'", []).unwrap();
        put_rules(
            &s,
            &admin,
            "- name: ai_fix\n  when: {}\n  do:\n    - ai: {guide: \"Inspect web1 and run check_cpu if needed.\", run_as: boss_ai}\n",
            "",
        )
        .unwrap();

        // Register a host + an actionbook of severity major (above the default no-approval level):
        // within the rule's cap it starts without a per-run approval, and `link_run` records it.
        let _ = s.store.put_group(
            &crate::groups::ActionGroup {
                name: "web".into(),
                os: "linux".into(),
                description: String::new(),
                tags: Vec::new(),
                created_by: "boss".into(),
                created_ms: now_ms(),
                updated_ms: now_ms(),
            },
            true,
        );
        s.store
            .upsert_hello(
                &virca_proto::msg::Hello {
                    virca_id: "h-web1".into(),
                    hostname: "web1".into(),
                    version: "0.1.0".into(),
                    os_type: "linux".into(),
                    os_name: "ubuntu".into(),
                    os_version: "24.04".into(),
                    os_arch: "amd64".into(),
                    action_group: "web".into(),
                    tags: Vec::new(),
                    cores: 4,
                    heartbeat_interval_sec: 15,
                    started_ms: now_ms(),
                    fingerprint: String::new(),
                    run_user: String::new(),
                },
                "accepted",
                now_ms(),
            )
            .unwrap();
        let fn_yaml = "restart_app:\n  description: \"restart app\"\n  type: shell\n  severity: major\n  command: echo ok\n  parser: single_value\n";
        crate::content::save_function_file(&s, "ops", "linux", fn_yaml, "init", "boss").unwrap();
        s.store.set_function_state("ops", "linux", 1, &["draft"], "approved", "boss", "", now_ms()).unwrap();
        s.store.deploy("web", "ops", "linux", 1, "boss", now_ms()).unwrap();
        let book_src =
            "import ops;\nACTION \"check cpu\" {\n  STEP \"run\" {\n    restart_app();\n    ok(\"run\");\n  }\n}\n";
        crate::api_ops::save_book(&s, &admin, "book", "check_cpu", book_src).unwrap();

        let responses = vec![
            r#"{"model":"gpt-4o","choices":[{"finish_reason":"tool_calls","message":{"role":"assistant","content":null,"tool_calls":[{"id":"c1","type":"function","function":{"name":"get_incident","arguments":"{}"}},{"id":"c2","type":"function","function":{"name":"execute","arguments":"{\"book\":\"check_cpu\",\"host\":\"web1\",\"purpose\":\"incident check\"}"}}]}}],"usage":{"prompt_tokens":100,"completion_tokens":30}}"#,
            r#"{"model":"gpt-4o","choices":[{"finish_reason":"tool_calls","message":{"role":"assistant","content":null,"tool_calls":[{"id":"c3","type":"function","function":{"name":"complete_incident","arguments":"{\"summary\":\"Requested approval for check_cpu\",\"outcome\":\"unchanged\"}"}}]}}],"usage":{"prompt_tokens":120,"completion_tokens":20}}"#,
            r#"{"model":"gpt-4o","choices":[{"finish_reason":"tool_calls","message":{"role":"assistant","content":null,"tool_calls":[{"id":"c4","type":"function","function":{"name":"complete_incident","arguments":"{\"summary\":\"Continued group session handled\",\"outcome\":\"recovered\"}"}}]}}],"usage":{"prompt_tokens":150,"completion_tokens":20}}"#,
        ];

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let srv = std::thread::spawn(move || {
            let mut captured = Vec::new();
            for body in responses {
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
                                l.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .map(|v| v.trim().parse().unwrap())
                            })
                            .unwrap_or(0);
                        if req.len() >= i + 4 + len {
                            break;
                        }
                    }
                }
                let json_body: Value = serde_json::from_str(req.split("\r\n\r\n").nth(1).unwrap()).unwrap();
                captured.push(json_body);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
                    body.len()
                );
                c.write_all(resp.as_bytes()).unwrap();
            }
            captured
        });

        s.store.set_pilot_setting("llm.provider", "openai", "boss", now_ms()).unwrap();
        s.store.set_pilot_setting("llm.base_url", &base, "boss", now_ms()).unwrap();

        // Incident #1
        incident_at(&s, t0, "Critical");
        let job1 = actions::claim_ai(&s, &Conf::default(), now_ms()).expect("claim builtin job 1");
        rt.block_on(actions::run_ai(&s, job1));

        let rows = action_rows();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].1, "done");
        let rec1 = incident_one(&s, &admin, rows[0].0).unwrap();
        let tl1 = rec1["timeline"].to_string();
        assert!(tl1.contains("ai agent started as mcp:boss_ai"), "expected start log: {tl1}");
        assert!(tl1.contains("execute by the ai agent: web1 not started"), "expected link_run in timeline: {tl1}");
        let no_approval: i64 = s
            .store
            .db
            .lock()
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM audit_log WHERE action='run.no_approval' AND detail LIKE '%incident rule ai_fix as mcp:boss_ai within its Run-as level major%'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(no_approval, 1, "the cap's rule is recorded");

        // Incident #2 for the same group_key (bypass rerun window by advancing created_ms of action 1)
        STORE.get().unwrap().db.lock().unwrap().execute("UPDATE incident_action SET created_ms=0", []).unwrap();
        incident_at(&s, t0 + 120_000, "Critical");
        let job2 = actions::claim_ai(&s, &Conf::default(), now_ms()).expect("claim builtin job 2");
        rt.block_on(actions::run_ai(&s, job2));

        let rows2 = action_rows();
        assert_eq!(rows2.len(), 2);
        assert_eq!(rows2[1].1, "done");

        let reqs = srv.join().unwrap();
        assert_eq!(reqs.len(), 3);
        let tools0: Vec<&str> =
            reqs[0]["tools"].as_array().unwrap().iter().filter_map(|t| t["function"]["name"].as_str()).collect();
        assert!(tools0.contains(&"get_incident"));
        assert!(tools0.contains(&"execute"));
        assert!(tools0.contains(&"complete_incident"));
        // The acting principal's role decides the rest: boss is an admin, so authoring tools are offered too.
        assert!(tools0.contains(&"create_function"), "the role's tools, no hidden policy");
        assert!(!tools0.contains(&"get_ask"), "Ask tools need an Ask run");
        assert!(tools0.contains(&"approve_run"), "the admin role's decisions too: the same rules as people");

        let msgs2 = reqs[2]["messages"].as_array().unwrap();
        assert!(msgs2.len() >= 6, "expected continued group_key history in Incident #2, got {} msgs", msgs2.len());
        assert!(msgs2.last().unwrap()["content"].as_str().unwrap().contains("same group key"));

        // Each incident AI model call is audited once for the incident processor.
        let calls: Vec<_> = s.store.audit_recent(500).unwrap().into_iter().filter(|a| a.action == "ai.call").collect();
        assert_eq!(calls.len(), 3, "{calls:?}");
        assert!(calls.iter().all(|a| a.actor.contains("(incident #") && a.actor.ends_with(", ai agent)")), "{calls:?}");
        assert!(
            calls.iter().all(|a| a.detail.starts_with("consumer=incident provider=openai model=gpt-4o")),
            "{calls:?}"
        );
        assert!(calls.iter().any(|a| a.detail.contains("in=100 out=30")), "{calls:?}");
    }
}
