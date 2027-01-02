// SPDX-License-Identifier: AGPL-3.0-only

//! Incidents (https://virca.ai/docs/incidents/): Event -> adapter -> Alert -> cluster -> Incident
//! (formed by the incident agent, or opened by the fixed key) -> the agent's plan -> runs.
//!
//! - Intake ([`intake`]): a channel (today the webhook, `POST /api/hook/event/<source>`) turns what
//!   it receives into an Event and queues it in `data/incidents.db`; nothing is parsed there.
//! - The incident processor runs every `incident.tick.sec`: it runs each queued event through its
//!   source's adapter (a mapping definition) into alerts, adds the matched VIRCA host's action group,
//!   and places each alert by its source's receiving mode ([`Receive`]: the source's own settings,
//!   else its adapter's). In incidents mode the sender's own incident (its id) is one VIRCA incident
//!   and nothing is clustered ([`sender`]). In alerts mode every alert joins the cluster of its action
//!   group and host ([`virca_incident::cluster`]); `close: manual` keeps the sender's resolves from
//!   closing anything. Where the group's stage is investigate or above, the incident agent forms
//!   incidents from the clusters ([`formation`], [`agent`]); otherwise, or when it cannot judge, a
//!   cluster that reaches its open level opens an incident by itself (named `cluster`). Opening sends
//!   `incident.opened` ([`events`]) and, at stage propose or above, the agent plans the response
//!   ([`respond`], [`agent_loop`]) within the execution rules and the incident guide ([`policy`]). An
//!   incident stays open until a person, its sender, the agent or its alerts clearing closes it; one
//!   closed automatically reopens when its key comes back within `incident.reopen.min`.
//! - Decisions (adapters, the cluster key, incident members, templates) live in the `virca-incident` crate;
//!   it knows no channel and no database.

use std::collections::{BTreeMap, HashMap};
use std::path::Path as FsPath;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

use axum::extract::{Path, Query, State as AxState};
use axum::http::StatusCode;
use axum::routing::{get, patch, post, put};
use axum::{Json, Router};
use rusqlite::{params, Connection, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};
use virca_incident::adapter::{self, Keys, Overrides};
use virca_incident::incident::Member;
use virca_incident::{Alert, Severity};
use virca_proto::now_ms;

pub(crate) mod agent;
pub(crate) mod agent_loop;
pub(crate) mod events;
pub(crate) mod formation;
pub(crate) mod health;
pub(crate) mod intake;
pub(crate) mod lifecycle;
pub(crate) mod memory;
pub(crate) mod outcome;
pub(crate) mod pipeline;
pub(crate) mod policy;
pub(crate) mod replay;
pub(crate) mod respond;
pub(crate) mod sender;
pub(crate) mod strategy;
pub(crate) mod views;
pub use agent_loop::{incident_tools, link_run};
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
    ("incident-webhook", include_str!("../../../library/adapters/incident-webhook.yaml")),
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
  token_hint  TEXT NOT NULL DEFAULT '',    -- vevt_… and the last 4 characters, to tell tokens apart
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
  received_ms INTEGER NOT NULL,
  alert       TEXT NOT NULL,
  done        INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS alert_item_open ON alert_item(done, id);
CREATE TABLE IF NOT EXISTS event_adapter (
  name        TEXT NOT NULL,
  version     INTEGER NOT NULL,
  yaml        TEXT NOT NULL,
  builtin     INTEGER NOT NULL DEFAULT 0,
  by          TEXT NOT NULL DEFAULT '',
  ms          INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (name, version)
);
CREATE TABLE IF NOT EXISTS incident (
  id           INTEGER PRIMARY KEY,
  name         TEXT NOT NULL,                 -- cluster (fixed key), agent (formed by the agent) or the sender's name
  group_key    TEXT NOT NULL,                 -- cluster key: hash of the name and by values (the sender's key in incidents mode)
  by_values    TEXT NOT NULL DEFAULT '{}',    -- {field: value} it was clustered by (action_group, host)
  attrs        TEXT NOT NULL DEFAULT '{}',    -- fixed attributes (a sender incident's)
  title        TEXT NOT NULL,
  max_severity TEXT NOT NULL,
  count        INTEGER NOT NULL,
  opened       INTEGER NOT NULL,
  opened_ms    INTEGER NOT NULL DEFAULT 0,
  root_id      INTEGER NOT NULL,
  prev_id      INTEGER NOT NULL DEFAULT 0,
  members      TEXT NOT NULL DEFAULT '[]',
  created_ms   INTEGER NOT NULL,
  last_alert_ms    INTEGER NOT NULL DEFAULT 0,
  session_start_ms INTEGER NOT NULL DEFAULT 0,    -- when its current session began (made, or reopened)
  session_open     INTEGER NOT NULL DEFAULT 1,    -- 1 while new alerts of its key join it
  session_until_ms INTEGER NOT NULL DEFAULT 0,    -- a later alert starts a new incident (the cluster gap or incident.session.max.hours)
  recurred         INTEGER NOT NULL DEFAULT 0,    -- times it came back after closing automatically
  state            TEXT NOT NULL DEFAULT 'open',   -- open | resolved (only for opened incidents)
  resolved_ms      INTEGER NOT NULL DEFAULT 0,
  resolved_by      TEXT NOT NULL DEFAULT '',       -- a person, source:<name> or the incident agent
  resolved_auto    INTEGER NOT NULL DEFAULT 0,     -- 1 when its sender, its alerts clearing or the agent closed it (may reopen)
  resolved_note    TEXT NOT NULL DEFAULT '',
  resolved_members TEXT NOT NULL DEFAULT '[]',     -- source|fingerprint of members their sender resolved
  mode             TEXT NOT NULL DEFAULT 'alerts', -- alerts | incidents: how its source sends
  source           TEXT NOT NULL DEFAULT '',       -- incidents mode: the source it came from
  sender_key       TEXT NOT NULL DEFAULT '',       -- incidents mode: the sender's incident id
  sender_url       TEXT NOT NULL DEFAULT '',       -- incidents mode: its page at the sender
  sender_state     TEXT NOT NULL DEFAULT '',       -- incidents mode: open | ack | resolved as the sender last said
  ack_ms           INTEGER NOT NULL DEFAULT 0,     -- acknowledged at the sender (shown only)
  ack_by           TEXT NOT NULL DEFAULT '',
  held             INTEGER NOT NULL DEFAULT 0,     -- 1: its sender reopened it after we closed it; the agent does not act on it again
  priority         INTEGER NOT NULL DEFAULT 0      -- set by the incident agent when it formed the incident: 1 (highest) .. 5
);
CREATE INDEX IF NOT EXISTS incident_key ON incident(name, group_key, created_ms);
CREATE INDEX IF NOT EXISTS incident_sender ON incident(source, sender_key) WHERE sender_key <> '';
CREATE UNIQUE INDEX IF NOT EXISTS incident_session ON incident(name, group_key) WHERE session_open=1;
CREATE TABLE IF NOT EXISTS incident_log (
  id           INTEGER PRIMARY KEY,
  incident_id  INTEGER NOT NULL,
  ms           INTEGER NOT NULL,
  kind         TEXT NOT NULL,
  text         TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS incident_log_by ON incident_log(incident_id);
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
    /// A cluster's session takes new alerts while its last alert is at most
    /// [`strategy::CLUSTER_GAP_MS`] old, and while it is at most this old.
    pub session_max_hours: i64,
    /// An incident closed automatically (its sender, its alerts clearing or the agent) opens again, instead of a new one, when
    /// its name and key come back within this many minutes.
    pub reopen_min: i64,
    pub keys: Keys,
    pub raw_keep_days: i64,
    pub incident_keep_days: i64,
    /// Incident agent runs: how many at once, when one is late, and when a group's plan
    /// conversation starts over.
    pub agent_max_running: usize,
    pub agent_timeout_sec: u64,
    pub agent_session_hours: i64,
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
            session_max_hours: 24,
            reopen_min: 60,
            keys: Keys::default(),
            raw_keep_days: 7,
            incident_keep_days: 90,
            agent_max_running: 2,
            agent_timeout_sec: 900,
            agent_session_hours: 24,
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
        Ok(Conf {
            rate_per_sec: c.get_u64("event.rate.per_sec", 100)?.max(1) as f64,
            rate_burst: c.get_u64("event.rate.burst", 1000)?.max(1) as f64,
            queue_max: c.get_u64("event.queue.max", 100_000)?.max(1) as i64,
            body_max_kb: c.get_u64("event.body.max_kb", 1024)?.max(1) as usize,
            commit_ms: c.get_u64("event.commit.ms", 20)?.clamp(1, 1000),
            retry_max: c.get_u64("event.retry.max", 3)?.max(1) as i64,
            tick_sec: c.get_u64("incident.tick.sec", 60)?.max(10),
            tick_max: c.get_u64("incident.tick.max", 50_000)?.max(1) as i64,
            session_max_hours: c.get_u64("incident.session.max.hours", 24)?.clamp(1, 168) as i64,
            reopen_min: c.get_u64("incident.reopen.min", 60)? as i64,
            keys: Keys { fingerprint_by: list("incident.fingerprint.by", &d.keys.fingerprint_by) },
            raw_keep_days: c.get_u64("event.raw.keep.days", 7)? as i64,
            incident_keep_days: c.get_u64("incident.keep.days", 90)? as i64,
            agent_max_running: (c.get_u64("incident.agent.max_running", 2)? as usize).clamp(1, 16),
            agent_timeout_sec: c.get_u64("incident.agent.timeout_sec", 900)?.max(30),
            agent_session_hours: c.get_u64("incident.agent.session_hours", 24)? as i64,
        })
    }

    fn max_ms(&self) -> i64 {
        self.session_max_hours * 3_600_000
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
    open_at(&dir.join("incidents.db"), Conf::load(conf)?)?;
    memory::init(dir)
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
    db.execute_batch(agent::SCHEMA)?;
    db.execute_batch(strategy::SCHEMA)?;
    db.execute_batch(policy::SCHEMA)?;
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
    let _ = open_at(&dir.join("incidents.db"), Conf { tick_sec: 10, ..Default::default() });
    let _ = memory::init(&dir);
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

/// A source's own settings. How its alerts become incidents is the clusters' and the agent's business.
#[derive(Debug, Clone, Default, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct SourceOverrides {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_per_sec: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_burst: Option<f64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fingerprint_by: Vec<String>,
    /// How the source's events become incidents; absent: the adapter's, else alerts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<adapter::Mode>,
    /// Who closes them; absent: the adapter's, else sender.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub close: Option<adapter::Close>,
    /// Where the sender puts its signature (with a secret); absent: the adapter's, else the default
    /// headers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<adapter::Signature>,
}

/// The signature config a webhook source is checked with: its own, else its adapter's; `None`: the
/// default headers.
pub(crate) fn signature_of(db: &Connection, adapter_name: &str, ov: &SourceOverrides) -> Option<adapter::Signature> {
    ov.signature.clone().or_else(|| adapter_receive(db, adapter_name).and_then(|d| d.signature))
}

/// How a source's events become incidents and who closes them: the source's own settings, else its
/// adapter's, else alerts mode closed by the sender.
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize)]
pub(crate) struct Receive {
    pub mode: adapter::Mode,
    pub close: adapter::Close,
}

/// The receiving defaults an adapter gives (none for `native`).
fn adapter_receive(db: &Connection, adapter_name: &str) -> Option<adapter::Definition> {
    if adapter_name == "native" {
        return None;
    }
    current_adapter(db, adapter_name).and_then(|(_, y, _)| adapter::parse(&y).ok())
}

fn receive_of(db: &Connection, adapter_name: &str, ov: &SourceOverrides) -> Receive {
    let d = adapter_receive(db, adapter_name);
    Receive {
        mode: ov.mode.or(d.as_ref().and_then(|d| d.mode)).unwrap_or_default(),
        close: ov.close.or(d.as_ref().and_then(|d| d.close)).unwrap_or_default(),
    }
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

/// The names of the event sources that are in use (for the incident agent's guide scopes).
pub(crate) fn source_names() -> Vec<String> {
    let Some(st) = STORE.get() else { return Vec::new() };
    let db = st.db.lock().unwrap();
    db.prepare("SELECT name FROM event_source WHERE revoked=0 ORDER BY name")
        .and_then(|mut q| q.query_map([], |r| r.get(0)).map(|it| it.flatten().collect()))
        .unwrap_or_default()
}

fn list_sources() -> ApiResult<Value> {
    let st = store()?;
    let db = st.db.lock().unwrap();
    /// name, channel, adapter, overrides, created_by, created_ms, last_ms, revoked
    type Row = (String, String, String, String, String, i64, i64, i64);
    let rows: Vec<Row> = {
        let mut q = db
            // Revoked webhook sources are gone; a built-in one stays listed, disabled.
            .prepare("SELECT name, channel, adapter, overrides, created_by, created_ms, last_ms, revoked FROM event_source WHERE revoked=0 OR channel<>'webhook' ORDER BY name")
            .map_err(db_err)?;
        let v = q
            .query_map([], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?))
            })
            .map_err(db_err)?
            .flatten()
            .collect();
        v
    };
    let out: Vec<Value> = rows
        .into_iter()
        .map(|(name, channel, adapter, ov, by, created, last, revoked)| {
            let ov: SourceOverrides = serde_json::from_str(&ov).unwrap_or_default();
            json!({"name": name, "channel": channel, "adapter": adapter,
                // A VIRCA channel (book events, AI schedule findings), not a monitoring tool's webhook:
                // switched on and off rather than revoked.
                "builtin": channel != "webhook",
                "enabled": revoked == 0,
                "receive": receive_of(&db, &adapter, &ov),
                "overrides": ov,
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
    let rcv = check_source(&db, &b.adapter, &b.overrides)?;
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
    s.store.audit(
        &p.who(),
        "event.source.create",
        name,
        &format!("{} via {}, mode {}, close {}", b.adapter, b.channel, rcv.mode.as_str(), rcv.close.as_str()),
        now_ms(),
    );
    // The channel's one-time values (webhook: URL and token) are shown once; only hashes are kept.
    let mut v = json!({"name": name, "channel": b.channel, "adapter": b.adapter, "receive": rcv});
    if let (Some(o), Some(extra)) = (v.as_object_mut(), shown.as_object()) {
        o.extend(extra.clone());
    }
    Ok(v)
}

/// Checks a source's adapter and overrides (at create and edit) and returns what it receives with.
fn check_source(db: &Connection, adapter_name: &str, ov: &SourceOverrides) -> ApiResult<Receive> {
    let bad = |m: String| err(StatusCode::BAD_REQUEST, m);
    if adapter_name != "native" && current_adapter(db, adapter_name).is_none() {
        return Err(bad(format!("no adapter {adapter_name}")));
    }
    let rcv = receive_of(db, adapter_name, ov);
    if rcv.mode == adapter::Mode::Incidents && adapter_receive(db, adapter_name).and_then(|d| d.incident).is_none() {
        return Err(bad(format!(
            "mode incidents: adapter {adapter_name} does not say where the sender's incident is (incident: {{key, ...}})"
        )));
    }
    if let Some(sig) = &ov.signature {
        adapter::check_signature(sig).map_err(bad)?;
    }
    for (what, v, min) in [("rate_per_sec", ov.rate_per_sec, 0.001), ("rate_burst", ov.rate_burst, 1.0)] {
        if let Some(v) = v {
            if !v.is_finite() || v < min || v > 1_000_000.0 {
                return Err(bad(format!("{what}: a number from {min} to 1000000")));
            }
        }
    }
    for f in &ov.fingerprint_by {
        if f.is_empty() || f.len() > 64 || !f.chars().all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c)) {
            return Err(bad(format!("fingerprint_by: {f:?} is not an alert field (name, host, labels.<key>, ...)")));
        }
    }
    Ok(rcv)
}

/// What can change on a source after it was made: everything but its name, channel and token.
/// The overrides are replaced as a whole: an absent value goes back to the adapter's (or the
/// global default). `adapter` absent keeps it. `secret` absent keeps it, "" clears it, a value
/// replaces it; it is write-only.
#[derive(Debug, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct SourceEdit {
    adapter: Option<String>,
    secret: Option<String>,
    mode: Option<adapter::Mode>,
    close: Option<adapter::Close>,
    signature: Option<adapter::Signature>,
    rate_per_sec: Option<f64>,
    rate_burst: Option<f64>,
    fingerprint_by: Vec<String>,
}

/// `PATCH /api/event-sources/:name`: replaces the source's adapter, overrides and secret (audited old
/// -> new; the secret only as set or cleared). The token stays.
fn update_source(s: &State, p: &Principal, name: &str, b: &SourceEdit) -> ApiResult<Value> {
    p.need("event.manage")?;
    let st = store()?;
    let mut db = st.db.lock().unwrap();
    let Some(src) = source(&db, name).map_err(db_err)? else {
        return Err(err(StatusCode::NOT_FOUND, "no such source"));
    };
    if src.channel != "webhook" {
        return Err(err(StatusCode::BAD_REQUEST, format!("{name} is a built-in source: its settings are fixed")));
    }
    let adapter_name =
        b.adapter.as_deref().map(str::trim).filter(|a| !a.is_empty()).unwrap_or(&src.adapter).to_string();
    let ov = SourceOverrides {
        rate_per_sec: b.rate_per_sec,
        rate_burst: b.rate_burst,
        fingerprint_by: b.fingerprint_by.iter().map(|f| f.trim().to_string()).filter(|f| !f.is_empty()).collect(),
        mode: b.mode,
        close: b.close,
        signature: b.signature.clone(),
    };
    let rcv = check_source(&db, &adapter_name, &ov)?;
    let was_signed: bool = db
        .query_row("SELECT secret != '' FROM event_channel_webhook WHERE source=?1", [name], |r| r.get(0))
        .unwrap_or(false);
    let secret_change = match b.secret.as_deref().map(str::trim) {
        None => None,
        Some("") => Some(None),
        Some(v) => Some(Some(v.to_string())),
    };
    let signed = match &secret_change {
        None => was_signed,
        Some(v) => v.is_some(),
    };
    let tx = db.transaction().map_err(db_err)?;
    tx.execute(
        "UPDATE event_source SET adapter=?2, overrides=?3 WHERE name=?1 AND revoked=0",
        params![name, adapter_name, serde_json::to_string(&ov).unwrap_or_default()],
    )
    .map_err(db_err)?;
    if let Some(v) = &secret_change {
        intake::set_channel_secret(&tx, &src.channel, name, v.as_deref())
            .map_err(|e| err(StatusCode::BAD_REQUEST, e))?;
    }
    tx.commit().map_err(db_err)?;
    drop(db);
    // The audit shows whether a secret is set, never its value.
    let state = |adapter: &str, ov: &SourceOverrides, signed: bool| {
        json!({"adapter": adapter, "overrides": ov, "secret": if signed { "set" } else { "none" }}).to_string()
    };
    let detail = match &secret_change {
        None => String::new(),
        Some(None) => "secret cleared".into(),
        Some(Some(_)) if was_signed => "secret replaced".into(),
        Some(Some(_)) => "secret set".into(),
    };
    s.store.audit_change(
        &p.who(),
        "event.source.update",
        name,
        &detail,
        Some(&state(&src.adapter, &src.overrides, was_signed)),
        &state(&adapter_name, &ov, signed),
        false,
        now_ms(),
    );
    Ok(json!({"name": name, "adapter": adapter_name, "receive": rcv, "overrides": ov, "signed": signed}))
}

/// Revokes a webhook source: its token stops working at once. A built-in source is switched off instead.
fn revoke_source(s: &State, p: &Principal, name: &str) -> ApiResult<Value> {
    p.need("event.manage")?;
    let st = store()?;
    let who = p.who();
    let now = now_ms();
    {
        let db = st.db.lock().unwrap();
        let src = source(&db, name).map_err(db_err)?.ok_or_else(|| err(StatusCode::NOT_FOUND, "no such source"))?;
        if src.channel != "webhook" {
            return Err(err(StatusCode::BAD_REQUEST, format!("{name} is a built-in source: disable it instead")));
        }
        db.execute("UPDATE event_source SET revoked=1 WHERE name=?1 AND revoked=0", [name]).map_err(db_err)?;
    }
    s.store.audit(&who, "event.source.revoke", name, "", now);
    Ok(json!({"revoked": true}))
}

/// `GET /api/event-sources/:name/recent`: how many alerts the source brought in the last 7 days
/// (asked by a source's detail, not the list: it reads the alerts kept).
fn source_recent(p: &Principal, name: &str) -> ApiResult<Value> {
    p.need("incident.view")?;
    let st = store()?;
    let since = now_ms() - 7 * 86_400_000;
    let n: i64 = st
        .db
        .lock()
        .unwrap()
        .query_row(
            "SELECT COUNT(*) FROM alert_item WHERE received_ms >= ?1 AND json_extract(alert, '$.source') = ?2",
            params![since, name],
            |r| r.get(0),
        )
        .map_err(db_err)?;
    Ok(json!({"name": name, "alerts_7d": n}))
}

/// Switches a built-in source on or off: off, its events are dropped at intake (as a revoked
/// source's are); the row and its settings stay.
fn set_builtin_enabled(s: &State, p: &Principal, name: &str, on: bool) -> ApiResult<Value> {
    p.need("event.manage")?;
    let st = store()?;
    let n = st
        .db
        .lock()
        .unwrap()
        .execute("UPDATE event_source SET revoked=?2 WHERE name=?1 AND channel<>'webhook'", params![name, (!on) as i64])
        .map_err(db_err)?;
    if n == 0 {
        let webhook = source(&st.db.lock().unwrap(), name).map_err(db_err)?.is_some();
        return Err(if webhook {
            err(
                StatusCode::BAD_REQUEST,
                format!("{name} is a webhook source: it is not switched on or off (revoke_event_source removes it)"),
            )
        } else {
            err(StatusCode::NOT_FOUND, format!("{name} is not a built-in source"))
        });
    }
    s.store.audit(&p.who(), if on { "event.source.enable" } else { "event.source.disable" }, name, "", now_ms());
    Ok(json!({"name": name, "enabled": on}))
}

/// Issues a new token for a webhook source (shown once); the old token is refused from now on.
fn reissue_token(s: &State, p: &Principal, name: &str) -> ApiResult<Value> {
    p.need("event.manage")?;
    let st = store()?;
    let v = {
        let db = st.db.lock().unwrap();
        let src = source(&db, name).map_err(db_err)?.ok_or_else(|| err(StatusCode::NOT_FOUND, "no such source"))?;
        if src.channel != "webhook" {
            return Err(err(StatusCode::BAD_REQUEST, format!("{name} is a built-in source: it has no token")));
        }
        intake::reissue_channel(&db, &src.channel, name).map_err(|e| err(StatusCode::BAD_REQUEST, e))?
    };
    s.store.audit(&p.who(), "event.source.token", name, v["token_hint"].as_str().unwrap_or(""), now_ms());
    Ok(json!({"name": name, "token": v["token"], "url": v["url"], "token_hint": v["token_hint"],
              "note": "shown once: give it to the person to enter in the tool; the old token no longer works"}))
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
            let d = adapter::parse(&yaml).ok();
            let desc = d.as_ref().map(|d| d.description.clone()).unwrap_or_default();
            // What a source using it gets unless it says otherwise (the source form fills these in).
            let defaults = d.as_ref().map(|d| json!({"mode": d.mode.unwrap_or_default(), "close": d.close.unwrap_or_default(),
                "incidents": d.incident.is_some()}));
            Ok(json!({"name": r.get::<_, String>(0)?, "version": r.get::<_, i64>(1)?, "description": desc, "defaults": defaults,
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
    let (src_name, ov, rcv) = match source(&db, &b.source).map_err(anyhow::Error::from)? {
        Some(src) if !b.source.is_empty() => {
            let rcv = receive_of(&db, &src.adapter, &src.overrides);
            (b.source.clone(), (src.adapter, overrides_of(&src.overrides)), rcv)
        }
        _ => {
            let rcv = match adapter::parse(&b.yaml) {
                Ok(d) => Receive { mode: d.mode.unwrap_or_default(), close: d.close.unwrap_or_default() },
                Err(_) => receive_of(&db, &b.adapter, &SourceOverrides::default()),
            };
            (
                if b.source.is_empty() { "test".to_string() } else { b.source.clone() },
                (b.adapter.clone(), Overrides::default()),
                rcv,
            )
        }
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
        .into_iter()
        .map(|mut a| {
            let host = host_match(s, &a.host);
            a.action_group = host["group"].as_str().unwrap_or("").to_string();
            if rcv.mode == adapter::Mode::Incidents {
                // One VIRCA incident per sender incident: nothing is clustered.
                let incident = json!({"key": a.sender.key, "state": a.sender.state, "url": a.sender.url, "actor": a.sender.actor,
                    "name": sender::incident_name(&a.sender.name, &a.source), "attrs": a.sender.attrs});
                return json!({"alert": a, "fingerprint": a.fingerprint, "cluster": Value::Null, "incident": incident,
                    "note": "incidents mode: no clustering; one VIRCA incident per sender incident id",
                    "matched_host": host});
            }
            // The cluster it would join: its action group and host.
            let cluster = json!({"by": virca_incident::cluster::by_values(&a)});
            json!({"alert": a, "fingerprint": a.fingerprint, "cluster": cluster, "matched_host": host})
        })
        .collect();
    Ok(json!({"alerts": out, "receive": rcv}))
}

fn overrides_of(o: &SourceOverrides) -> Overrides {
    Overrides { fingerprint_by: o.fingerprint_by.clone() }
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

/// What the setup checklist reads about incidents.
#[derive(Debug, Default)]
pub struct SetupFacts {
    /// Active webhook sources (the built-in ones always exist and do not count).
    pub sources: i64,
    /// Webhook sources that ever posted.
    pub used: i64,
    pub processor_on: bool,
    /// Action groups with execution rules (the default row included).
    pub rules: i64,
    /// Built-in sources and whether each is on.
    pub builtins: Vec<(String, bool)>,
}

/// For the setup checklist.
pub fn setup_facts(s: &State) -> SetupFacts {
    let Ok(st) = store() else { return SetupFacts::default() };
    let db = st.db.lock().unwrap();
    let (sources, used): (i64, i64) = db
        .query_row(
            "SELECT COUNT(*), COALESCE(SUM(last_ms > 0), 0) FROM event_source WHERE revoked=0 AND channel='webhook'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap_or((0, 0));
    let builtins: Vec<(String, bool)> = db
        .prepare("SELECT name, revoked=0 FROM event_source WHERE channel<>'webhook' ORDER BY name")
        .and_then(|mut q| q.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect())
        .unwrap_or_default();
    // Groups with execution rules of their own (or the default row).
    let rules: i64 = db.query_row("SELECT COUNT(*) FROM incident_policy", [], |r| r.get(0)).unwrap_or(0);
    drop(db);
    SetupFacts { sources, used, processor_on: processor(s).enabled, rules, builtins }
}

/// The action groups whose execution rules act as MCP token `token` ("*": the default row).
pub fn rules_running_as(token: &str) -> Vec<String> {
    policy::running_as(token)
}

/// Moves every group's execution rules that act as token `from` to token `to`, each saved as a new
/// version by `p` with the usual checks.
pub fn move_run_as(s: &State, p: &Principal, from: &str, to: &str) -> ApiResult<Value> {
    policy::move_run_as(s, p, from, to)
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
    p.need("incident.processor")?;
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
        "queued": queued, "waiting_alerts": waiting, "dead": dead,
        "last_tick_ms": x.last_tick_ms.load(Ordering::Relaxed), "last_tick_took_ms": x.took_ms.load(Ordering::Relaxed),
        "parsed_total": x.parsed.load(Ordering::Relaxed), "incidents_total": x.incidents.load(Ordering::Relaxed),
        "rejected_rate_total": x.rejected_rate.load(Ordering::Relaxed), "rejected_full_total": x.rejected_full.load(Ordering::Relaxed),
        "settings": {"tick_sec": c.tick_sec, "session_gap_min": strategy::CLUSTER_GAP_MS / 60_000, "session_max_hours": c.session_max_hours,
            "reopen_min": c.reopen_min, "fingerprint_by": c.keys.fingerprint_by,
            "rate_per_sec": c.rate_per_sec, "rate_burst": c.rate_burst, "queue_max": c.queue_max, "body_max_kb": c.body_max_kb},
    });
    drop(q);
    drop(db);
    v["health"] = health::snapshot();
    let db = st.db.lock().unwrap();
    let mut q = db
        .prepare("SELECT id, incident_id, stage, status, started_ms FROM incident_agent_run WHERE status IN ('running','queued') ORDER BY id")
        .map_err(db_err)?;
    v["in_flight"] = json!(q
        .query_map([], |r| Ok(
            json!({"id": r.get::<_, i64>(0)?, "incident_id": r.get::<_, i64>(1)?, "stage": r.get::<_, String>(2)?,
            "status": r.get::<_, String>(3)?, "started_ms": r.get::<_, i64>(4)?})
        ))
        .map_err(db_err)?
        .flatten()
        .collect::<Vec<_>>());
    v["settings"]["agent_max_running"] = json!(c.agent_max_running);
    v["settings"]["agent_timeout_sec"] = json!(c.agent_timeout_sec);
    v["settings"]["agent_session_hours"] = json!(c.agent_session_hours);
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

/// The incident columns [`incident_row`] reads, in order.
pub(crate) const INCIDENT_COLS: &str = "id, name, group_key, by_values, attrs, title, max_severity, count, \
     opened, opened_ms, root_id, prev_id, members, created_ms, last_alert_ms, session_open, session_until_ms, recurred, \
     state, resolved_ms, resolved_by, resolved_note, mode, sender_key, sender_url, sender_state, ack_ms, ack_by, held, priority";

pub(crate) fn incident_row(r: &rusqlite::Row) -> rusqlite::Result<Value> {
    let js = |i: usize, def: Value| -> rusqlite::Result<Value> {
        Ok(serde_json::from_str::<Value>(&r.get::<_, String>(i)?).unwrap_or(def))
    };
    Ok(json!({"id": r.get::<_, i64>(0)?, "name": r.get::<_, String>(1)?, "group_key": r.get::<_, String>(2)?,
        "by": js(3, json!({}))?, "attrs": js(4, json!({}))?,
        "title": r.get::<_, String>(5)?, "max_severity": r.get::<_, String>(6)?, "count": r.get::<_, i64>(7)?,
        "opened": r.get::<_, i64>(8)? == 1, "opened_ms": r.get::<_, i64>(9)?, "root_id": r.get::<_, i64>(10)?, "prev_id": r.get::<_, i64>(11)?,
        "members": js(12, json!([]))?, "created_ms": r.get::<_, i64>(13)?,
        "last_alert_ms": r.get::<_, i64>(14)?, "session_open": r.get::<_, i64>(15)? == 1, "session_until_ms": r.get::<_, i64>(16)?,
        "recurred": r.get::<_, i64>(17)?, "state": r.get::<_, String>(18)?, "resolved_ms": r.get::<_, i64>(19)?,
        "resolved_by": r.get::<_, String>(20)?, "resolved_note": r.get::<_, String>(21)?,
        "mode": r.get::<_, String>(22)?, "sender_key": r.get::<_, String>(23)?, "sender_url": r.get::<_, String>(24)?,
        "sender_state": r.get::<_, String>(25)?, "ack_ms": r.get::<_, i64>(26)?, "ack_by": r.get::<_, String>(27)?,
        "held": r.get::<_, i64>(28)? == 1, "priority": r.get::<_, i64>(29)?}))
}

/// Incidents created in `[from, to)` for ActionPage `query("incidents")`, newest first, at most
/// `cap` rows, each with its name, attributes and the runs linked to it. Empty when incidents
/// are not initialized.
pub fn page_rows(from: i64, to: i64, cap: usize) -> Result<Vec<Value>, String> {
    let Some(st) = STORE.get() else { return Ok(vec![]) };
    let db = st.db.lock().unwrap();
    let mut q = db
        .prepare(
            "SELECT id, title, max_severity, count, opened, group_key, created_ms, name, attrs, by_values, recurred, state FROM incident
             WHERE created_ms >= ?1 AND created_ms < ?2 ORDER BY id DESC LIMIT ?3",
        )
        .map_err(|e| e.to_string())?;
    let mut rows: Vec<Value> = q
        .query_map(params![from, to, cap as i64], |r| {
            let js = |i: usize, def: Value| -> rusqlite::Result<Value> {
                Ok(serde_json::from_str::<Value>(&r.get::<_, String>(i)?).unwrap_or(def))
            };
            Ok(json!({"id": r.get::<_, i64>(0)?, "title": r.get::<_, String>(1)?, "severity": r.get::<_, String>(2)?,
                "count": r.get::<_, i64>(3)?, "opened": r.get::<_, i64>(4)? == 1,
                "group_key": r.get::<_, String>(5)?, "created": r.get::<_, i64>(6)?, "name": r.get::<_, String>(7)?,
                "attrs": js(8, json!({}))?, "by": js(9, json!({}))?, "recurred": r.get::<_, i64>(10)? > 0,
                "state": r.get::<_, String>(11)?, "actions": []}))
        })
        .map_err(|e| e.to_string())?
        .collect::<Result<_, _>>()
        .map_err(|e| e.to_string())?;
    for r in &mut rows {
        if let Some(id) = r["id"].as_i64() {
            r["actions"] = json!(agent_loop::run_ids_of(&db, id)
                .into_iter()
                .map(|(run, by)| json!({"run": run, "by": by}))
                .collect::<Vec<_>>());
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
    let changed = if resolve {
        lifecycle::resolve(s, st, id, &who, &note, false)?
    } else {
        lifecycle::reopen(s, st, id, &who, &note)?
    };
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
        .query_row(&format!("SELECT {INCIDENT_COLS} FROM incident WHERE id=?1"), [id], incident_row)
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
    v["runs"] = json!(agent_loop::runs_of(s, &db, id));
    views::detail_extra(&db, &mut v);
    Ok(v)
}

// ---- processor ---------------------------------------------------------------------------------

/// Starts the queue writer and the processor. Call once from the runtime.
pub fn spawn(s: Arc<State>) {
    let Some(st) = STORE.get() else { return };
    intake::spawn_writer();
    agent_loop::spawn(s.clone());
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
    let parsed = parse_queue(s, st, &c)?;
    let made = group_alerts(s, st, &c, now)?;
    purge(st, &c, now);
    let x = stats();
    x.last_tick_ms.store(now as u64, Ordering::Relaxed);
    x.took_ms.store(started.elapsed().as_millis() as u64, Ordering::Relaxed);
    x.parsed.fetch_add(parsed, Ordering::Relaxed);
    x.incidents.fetch_add(made, Ordering::Relaxed);
    health::record("processor", now, started.elapsed().as_millis() as u64, parsed + made, None);
    agent_loop::wake();
    if started.elapsed().as_secs() >= c.tick_sec {
        tracing::warn!(target: "incident", took_ms = started.elapsed().as_millis() as u64, "processor tick took longer than incident.tick.sec");
    }
    Ok(())
}

/// The VIRCA action group of each host name or id an alert may name (hostname, its short name, or
/// the host id), read once per pass.
struct HostGroups(HashMap<String, String>);

impl HostGroups {
    fn load(s: &State) -> Self {
        let mut m = HashMap::new();
        for h in s.store.list().unwrap_or_default() {
            m.insert(h.virca_id.to_lowercase(), h.action_group.clone());
            m.insert(h.hostname.to_lowercase(), h.action_group.clone());
            if let Some(short) = h.hostname.split('.').next() {
                m.entry(short.to_lowercase()).or_insert_with(|| h.action_group.clone());
            }
        }
        HostGroups(m)
    }

    /// Empty when no VIRCA host matches.
    fn of(&self, host: &str) -> String {
        if host.is_empty() {
            return String::new();
        }
        self.0.get(&host.to_lowercase()).cloned().unwrap_or_default()
    }
}

/// Queue -> adapter -> alert items, each with the action group of the VIRCA host it names. Bodies
/// that fail `event.retry.max` times become dead letters.
fn parse_queue(s: &State, st: &Store, c: &Conf) -> anyhow::Result<u64> {
    let groups = HostGroups::load(s);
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
                    a.action_group = groups.of(&a.host);
                    tx.execute(
                        "INSERT INTO alert_item (received_ms, alert) VALUES (?1,?2)",
                        params![received, serde_json::to_string(&a)?],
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

/// What an incident opened by the fixed key is named. Alerts cluster by their action group and host
/// ([`virca_incident::cluster`]) in a session that ends after [`strategy::CLUSTER_GAP_MS`] without
/// alerts (at most incident.max). The agent forms incidents from these clusters; where it does not, a
/// cluster opens as an incident by itself.
pub(crate) const FIXED_NAME: &str = "cluster";

/// When a cluster opens by itself: the hard guide's `open` for the alert's group and source
/// (default warning, one alert).
fn open_rule(db: &Connection, a: &Alert) -> (Severity, u64) {
    let o = policy::guide_for(db, &a.action_group, &a.source).open.unwrap_or_default();
    (o.at_least.unwrap_or(Severity::Warning), o.count.unwrap_or(1).max(1))
}

/// When a cluster opens by itself, per alert (read before the store is locked).
type OpenFor<'a> = &'a dyn Fn(&Alert) -> (Severity, u64);

fn opens(members: &[Member], open_for: OpenFor) -> bool {
    let count = virca_incident::incident::count(members);
    members.iter().any(|m| {
        let (level, min) = open_for(&m.alert);
        m.alert.severity >= level && count >= min
    })
}

/// Why a session has not opened yet: its severity or its count.
fn why_not_opened(members: &[Member], open_for: OpenFor) -> String {
    let top = virca_incident::incident::max_severity(members);
    let count = virca_incident::incident::count(members);
    let (level, min) = members.first().map(|m| open_for(&m.alert)).unwrap_or((Severity::Warning, 1));
    if top < level {
        format!("below the open level: {} < {}", top.as_str(), level.as_str())
    } else {
        format!("below the open count: {count} alert(s) < {min}")
    }
}

/// Until when a cluster's session takes new alerts after one at `last_ms`.
fn session_until(c: &Conf, start_ms: i64, last_ms: i64) -> i64 {
    virca_incident::cluster::session_until(strategy::CLUSTER_GAP_MS, c.max_ms(), start_ms, last_ms)
}

fn alert_line(m: &Member) -> String {
    format!(
        "{} {} {} from {}{}",
        m.alert.severity.as_str(),
        m.alert.name,
        if m.alert.host.is_empty() { String::new() } else { format!("on {}", m.alert.host) },
        m.alert.source,
        if m.alert.status == "resolved" { " (sender says resolved)" } else { "" }
    )
}

fn log_at(db: &Connection, iid: i64, kind: &str, text: &str, now: i64) {
    let _ = db.execute(
        "INSERT INTO incident_log (incident_id, ms, kind, text) VALUES (?1,?2,?3,?4)",
        params![iid, now, kind, text],
    );
}

/// What happened to one alert: the incident it went into (0: none) and a note for its trace.
#[derive(Default)]
struct Placed {
    incident: i64,
    note: String,
    /// The incident opened with this alert (notify and choose a response).
    opened: bool,
    /// Its highest severity rose while open (choose again).
    rose: bool,
    /// It came back after closing automatically.
    recurred: bool,
    /// Incidents mode: its sender reopened it after we closed it (no automatic response).
    reopened_held: bool,
    /// The incident agent forms incidents for its group: it is held for the agent's judgment.
    held: bool,
    /// The incident agent's path took it (held, dropped by the guide, or joined an agent incident):
    /// not one for the shadow formation.
    agent: bool,
}

/// What follows once an alert is placed: notify and respond to an incident that opened, choose again
/// when its severity rose, reopen one that came back.
fn after_placed(s: &State, st: &Store, placed: &Placed, now: i64) -> u64 {
    if placed.opened {
        let hosts = agent_loop::hosts_of_incident(st, placed.incident);
        crate::ai_approver::note_incident(s, &hosts, placed.incident, now);
        events::on_opened(s, st, placed.incident, now);
        return 1;
    }
    if placed.rose {
        events::on_severity_rise(s, st, placed.incident, now);
    } else if placed.recurred {
        lifecycle::emit_recurred(s, st, placed.incident);
        events::on_recurred(s, st, placed.incident, now);
    } else if placed.reopened_held {
        sender::emit_reopened(s, st, placed.incident);
    }
    0
}

/// Opens (or joins) the alert's fixed-key cluster as an incident by itself: the incident agent could
/// not judge a cluster it held (`why`). Returns how many incidents opened.
fn place_fixed(s: &State, st: &Store, item: i64, ms: i64, a: &Alert, why: &str, now: i64) -> anyhow::Result<u64> {
    let c = st.conf.clone();
    let open = open_rule(&st.db.lock().unwrap(), a);
    let placed = place(st, &c, a, ms, &|_| open, now)?;
    {
        let db = st.db.lock().unwrap();
        let note = format!(
            "the incident agent could not judge it ({why}); {}",
            if placed.note.is_empty() { "its cluster opened by itself".to_string() } else { placed.note.clone() }
        );
        db.execute(
            "UPDATE alert_trace SET incident_id=?2, note=?3 WHERE item_id=?1",
            params![item, placed.incident, note],
        )?;
    }
    Ok(after_placed(s, st, &placed, now))
}

/// Puts one alert into its cluster's incident: joins the open session of its key while
/// its time holds, reopens one closed automatically within incident.reopen.min, or starts a new one.
fn place(st: &Store, c: &Conf, a: &Alert, ms: i64, open_for: OpenFor, now: i64) -> anyhow::Result<Placed> {
    use virca_incident::incident as inc;
    let key = virca_incident::cluster::key(FIXED_NAME, a);
    let by = virca_incident::cluster::by_values(a);
    let db = st.db.lock().unwrap();
    let open: Option<(i64, String, i64, i64, String, i64)> = db
        .query_row(
            "SELECT id, members, opened, session_until_ms, max_severity, session_start_ms FROM incident WHERE name=?1 AND group_key=?2 AND session_open=1",
            params![FIXED_NAME, key],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
        )
        .optional()?;
    if let Some((iid, members, opened, until, sev, start)) = open {
        if ms < until {
            let mut m: Vec<Member> = serde_json::from_str(&members).unwrap_or_default();
            let before = m.len();
            let was = Severity::parse(&sev).unwrap_or_default();
            inc::merge(&mut m, a.clone(), ms);
            let top = inc::max_severity(&m);
            let now_opens = opened == 0 && opens(&m, open_for);
            let title = inc::title(&m);
            db.execute(
                "UPDATE incident SET members=?2, count=?3, max_severity=?4, last_alert_ms=?5, session_until_ms=?6,
                   title=COALESCE(?7, title), opened=MAX(opened, ?8), opened_ms=CASE WHEN ?8=1 AND opened=0 THEN ?9 ELSE opened_ms END
                 WHERE id=?1",
                params![
                    iid,
                    serde_json::to_string(&m)?,
                    inc::count(&m) as i64,
                    top.as_str(),
                    ms,
                    session_until(c, start, ms),
                    title,
                    now_opens as i64,
                    now
                ],
            )?;
            if m.len() > before {
                log_at(&db, iid, "alert", &alert_line(m.last().expect("added")), now);
            }
            if now_opens {
                log_at(&db, iid, "opened", &format!("opened: {} reached the open level", top.as_str()), now);
            }
            let note = match (opened != 0 || now_opens, m.len() > before) {
                (false, _) => why_not_opened(&m, open_for),
                (true, false) => "repeat: the same alert again, counted in the incident".into(),
                (true, true) => String::new(),
            };
            return Ok(Placed {
                incident: iid,
                note,
                opened: now_opens,
                rose: opened != 0 && top > was,
                recurred: false,
                ..Default::default()
            });
        }
        // Its time ran out: that session ends, this alert starts another.
        db.execute("UPDATE incident SET session_open=0 WHERE id=?1", [iid])?;
    }
    // Closed automatically a moment ago: the same problem again, so open that incident again.
    if c.reopen_min > 0 {
        let back: Option<(i64, String)> = db
            .query_row(
                "SELECT id, members FROM incident WHERE name=?1 AND group_key=?2 AND state='resolved' AND resolved_auto=1
                 AND resolved_ms >= ?3 ORDER BY id DESC LIMIT 1",
                params![FIXED_NAME, key, ms - c.reopen_min * 60_000],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if let Some((iid, members)) = back {
            let mut m: Vec<Member> = serde_json::from_str(&members).unwrap_or_default();
            inc::merge(&mut m, a.clone(), ms);
            db.execute(
                "UPDATE incident SET members=?2, count=?3, max_severity=?4, last_alert_ms=?5, session_start_ms=?5, session_until_ms=?6,
                   session_open=1, recurred=recurred+1, state='open', resolved_ms=0, resolved_by='', resolved_auto=0, resolved_note='',
                   resolved_members='[]'
                 WHERE id=?1",
                params![iid, serde_json::to_string(&m)?, inc::count(&m) as i64, inc::max_severity(&m).as_str(), ms, session_until(c, ms, ms)],
            )?;
            log_at(
                &db,
                iid,
                "recurred",
                &format!("came back within {} min of closing: {}", c.reopen_min, alert_line(m.last().expect("member"))),
                now,
            );
            return Ok(Placed {
                incident: iid,
                note: "recurred: reopened the incident it came back to".into(),
                opened: false,
                rose: false,
                recurred: true,
                ..Default::default()
            });
        }
    }
    // A new incident, linked to the previous one with the same name and values.
    let by_json = serde_json::to_string(&by)?;
    let prev: Option<(i64, i64, i64)> = db
        .query_row(
            "SELECT id, root_id, created_ms FROM incident WHERE name=?1 AND by_values=?2 ORDER BY id DESC LIMIT 1",
            params![FIXED_NAME, by_json],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let mut m: Vec<Member> = Vec::new();
    inc::merge(&mut m, a.clone(), ms);
    let opened = opens(&m, open_for);
    let title = inc::title(&m);
    db.execute(
        "INSERT INTO incident (name, group_key, by_values, attrs, title, max_severity, count, opened, opened_ms,
                               root_id, prev_id, members, created_ms, last_alert_ms, session_start_ms, session_open, session_until_ms)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,0,?10,?11,?12,?13,?13,1,?14)",
        params![
            FIXED_NAME,
            key,
            by_json,
            "{}",
            title,
            inc::max_severity(&m).as_str(),
            inc::count(&m) as i64,
            opened as i64,
            if opened { now } else { 0 },
            prev.map(|p| p.0).unwrap_or(0),
            serde_json::to_string(&m)?,
            now,
            ms,
            session_until(c, ms, ms)
        ],
    )?;
    let iid = db.last_insert_rowid();
    // One chain (one Slack thread) while the same name and values keep coming back within a day.
    let root = prev.filter(|p| now - p.2 < c.max_ms()).map(|p| p.1).unwrap_or(iid);
    db.execute("UPDATE incident SET root_id=?2 WHERE id=?1", params![iid, root])?;
    log_at(&db, iid, "alert", &alert_line(&m[0]), now);
    log_at(&db, iid, "cluster", "clustered by its action group and host (fixed key)", now);
    if let Some((p, _, _)) = prev {
        log_at(&db, iid, "continued", &format!("follows incident #{p} (same name and values)"), now);
    }
    if opened {
        log_at(&db, iid, "opened", &format!("opened: {} reached the open level", inc::max_severity(&m).as_str()), now);
    }
    let note = if opened { String::new() } else { why_not_opened(&m, open_for) };
    Ok(Placed { incident: iid, note, opened, ..Default::default() })
}

/// Clusters the waiting alerts into incidents (the agent's held alerts aside), ends sessions whose
/// time ran out, applies senders' resolved events, and hands newly opened incidents to the incident
/// agent. Returns how many incidents opened.
fn group_alerts(s: &State, st: &Store, c: &Conf, now: i64) -> anyhow::Result<u64> {
    let (items, opens_at, receive) = {
        let db = st.db.lock().unwrap();
        let mut q = db.prepare("SELECT id, received_ms, alert FROM alert_item WHERE done=0 ORDER BY id LIMIT ?1")?;
        let items: Vec<(i64, i64, Alert)> = q
            .query_map([c.tick_max], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?, r.get::<_, String>(2)?)))?
            .flatten()
            .filter_map(|(id, ms, j)| serde_json::from_str::<Alert>(&j).ok().map(|a| (id, ms, a)))
            .collect();
        let mut opens_at: BTreeMap<(String, String), (Severity, u64)> = BTreeMap::new();
        let mut rcv: BTreeMap<String, Receive> = BTreeMap::new();
        for (_, _, a) in &items {
            if !rcv.contains_key(&a.source) {
                let src = source(&db, &a.source)?;
                rcv.insert(
                    a.source.clone(),
                    src.map(|x| receive_of(&db, &x.adapter, &x.overrides)).unwrap_or_default(),
                );
            }
            opens_at.entry((a.action_group.clone(), a.source.clone())).or_insert_with(|| open_rule(&db, a));
        }
        (items, opens_at, rcv)
    };
    let receive_for = |src: &str| receive.get(src).cloned().unwrap_or_default();
    let mut items = items;
    intake::watcher::carry_newest_report(
        items.iter_mut().filter(|(_, _, a)| a.status != "resolved").map(|(_, _, a)| a),
    );
    let open_for = |a: &Alert| {
        opens_at.get(&(a.action_group.clone(), a.source.clone())).copied().unwrap_or((Severity::Warning, 1))
    };
    let mut made = 0u64;
    let mut resolved: Vec<(i64, Alert)> = Vec::new();
    // What this pass did with each firing alert, for the incident agent's formation shadow.
    let mut tick: Vec<strategy::TickAlert> = Vec::new();
    // Alerts of groups where the incident agent forms incidents, held for its judgment.
    let mut held: Vec<formation::Held> = Vec::new();
    let agent_on = agent::conf(s).shadow;
    for (item, ms, a) in items {
        let rcv = receive_for(&a.source);
        let placed = if rcv.mode == adapter::Mode::Incidents {
            // The sender's own incident, one to one: nothing is clustered.
            sender::place(s, st, rcv.close, &a, ms, now)?
        } else if a.status == "resolved" {
            // A sender's resolved event closes what it resolves; it opens nothing.
            formation::note_resolved(st, &a, ms);
            resolved.push((item, a));
            continue;
        } else if agent_on && formation::agent_forms(st, &a.action_group) {
            // The incident agent forms incidents for this group: drop, join or hold, no rules.
            formation::take(st, &a, ms, now)?
        } else {
            // The agent is off or only shadows this group: the fixed-key cluster opens by itself.
            place(st, c, &a, ms, &open_for, now)?
        };
        {
            let db = st.db.lock().unwrap();
            db.execute(
                "UPDATE alert_trace SET incident_id=?2, note=?3 WHERE item_id=?1",
                params![item, placed.incident, placed.note],
            )?;
            db.execute("UPDATE alert_item SET done=1 WHERE id=?1", [item])?;
        }
        if placed.held {
            held.push(formation::Held { item, ms, alert: a.clone() });
        } else if !placed.agent {
            tick.push(strategy::TickAlert { alert: a.clone(), incident: placed.incident, opened_now: placed.opened });
        }
        made += after_placed(s, st, &placed, now);
    }
    // Quiet long enough, or past its max or window: the session ends; the incident stays as it is.
    st.db
        .lock()
        .unwrap()
        .execute("UPDATE incident SET session_open=0 WHERE session_open=1 AND session_until_ms <= ?1", [now])?;
    agent::after_tick(s, st, &tick, now);
    formation::queue_held(s, st, held, now);
    let refs: Vec<(usize, &Alert)> = resolved.iter().enumerate().map(|(i, (_, a))| (i, a)).collect();
    let manual = |src: &str| receive_for(src).close == adapter::Close::Manual;
    let matched = lifecycle::apply_resolved(s, st, &refs, &manual)?;
    let db = st.db.lock().unwrap();
    for (i, (item, _)) in resolved.iter().enumerate() {
        let hit = matched.iter().find(|(m, _)| *m == i).map(|(_, iid)| *iid);
        let note = match hit {
            Some(iid) => format!("resolved: closes its alert in incident #{iid}"),
            None => "resolved: no open incident has this alert (or it fired again since), nothing to close".into(),
        };
        db.execute(
            "UPDATE alert_trace SET incident_id=?2, note=?3 WHERE item_id=?1",
            params![item, hit.unwrap_or(0), note],
        )?;
        db.execute("UPDATE alert_item SET done=1 WHERE id=?1", [item])?;
    }
    Ok(made)
}

/// Notification attributes of an incident: hosts, sources, severity,
/// alert labels.
pub(crate) fn incident_attrs(members: &[Member], severity: &str) -> crate::notify::Attrs {
    let set = |f: &dyn Fn(&Member) -> Vec<String>| -> Vec<String> {
        let mut v: Vec<String> = members.iter().flat_map(f).filter(|x| !x.is_empty()).collect();
        v.sort();
        v.dedup();
        v
    };
    crate::notify::Attrs {
        hosts: set(&|m| vec![m.alert.host.clone()]),
        sources: set(&|m| vec![m.alert.source.clone()]),
        severity: severity.to_string(),
        alert_labels: set(&|m| m.alert.labels.iter().map(|(k, v)| format!("{k}={v}")).collect()),
        ..Default::default()
    }
}

/// The level of incident.opened: from the incident's severity, raised (never lowered) by the hard
/// guide's must-notify level, so nothing quietly drops an incident below a notification rule's
/// min_level.
fn opened_level(severity: Severity, set: Option<&str>) -> &'static str {
    const NOTIFY_LEVELS: &[&str] = &["info", "warning", "critical"];
    let from_severity = match severity {
        Severity::Critical => "critical",
        Severity::Major | Severity::Warning => "warning",
        _ => "info",
    };
    let rank = |x: &str| NOTIFY_LEVELS.iter().position(|y| *y == x);
    match set.and_then(|l| NOTIFY_LEVELS.iter().find(|x| **x == l)) {
        Some(l) if rank(l) > rank(from_severity) => l,
        _ => from_severity,
    }
}

/// Notification `incident.opened`: always sent (the notification rules decide who gets it), plus the
/// destinations and level the chosen response's notify steps add.
fn emit_opened(s: &State, st: &Store, iid: i64, to: Vec<crate::notify::Dest>, level: Option<&str>) {
    let row: Option<(i64, String, String, String, String)> = st
        .db
        .lock()
        .unwrap()
        .query_row("SELECT root_id, title, max_severity, members, name FROM incident WHERE id=?1", [iid], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
        })
        .optional()
        .ok()
        .flatten();
    let Some((root, title, sev, members, name)) = row else { return };
    let members: Vec<Member> = serde_json::from_str(&members).unwrap_or_default();
    let sev = Severity::parse(&sev).unwrap_or_default();
    let mut lines: Vec<String> = members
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
    if members.len() > 10 {
        lines.push(format!("… and {} more", members.len() - 10));
    }
    let attrs = incident_attrs(&members, sev.as_str());
    let head = if root == iid {
        format!("Incident #{iid} {name}")
    } else {
        format!("Incident #{iid} {name} (continues #{root})")
    };
    let _ = crate::notify::emit(
        s,
        crate::notify::Event {
            kind: "incident.opened".into(),
            level: opened_level(sev, level).into(),
            title: format!("{head}: {title}"),
            text: lines.join("\n"),
            link: format!("incidents/{iid}"),
            attrs,
            people: Vec::new(),
            key: format!("incident:{root}:{iid}"),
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
            "DELETE FROM incident_log WHERE incident_id IN (SELECT id FROM incident WHERE created_ms < ?1 AND session_open=0)",
            [cut],
        );
        let _ = db.execute("DELETE FROM incident WHERE created_ms < ?1 AND session_open=0", [cut]);
    }
    // Only the newest delivery can come again; a generous tail is kept by write order, not by clock.
    let _ = db.execute("DELETE FROM watcher_seen WHERE rowid <= (SELECT MAX(rowid) FROM watcher_seen) - 10000", []);
}

// ---- MCP ---------------------------------------------------------------------------------------

pub const MCP_TOOLS: &[&str] = &[
    "list_event_sources",
    "create_event_source",
    "revoke_event_source",
    "update_event_source",
    "reissue_event_source_token",
    "set_event_source_enabled",
    "set_incident_processor",
    "list_event_adapters",
    "get_event_adapter",
    "put_event_adapter",
    "test_event_adapter",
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
    let out = vec![
        t("list_event_sources", "Event sources: builtin ones (VIRCA's own events; enabled = switched on, never revoked) and webhook sources (one per tool) with their channel config without secrets (URL /api/hook/event/<source>, signed, token_hint), adapter, overrides, receive (mode alerts|incidents, close sender|manual in effect), last event.", json!({}), &[]),
        t("list_event_adapters", "Adapter definitions (YAML mappings from a product's event body to alerts in the common form): name, version, built-in or edited, and defaults (mode, close; incidents: true when it can read a sender's incidents). 'native' takes the common form as is. incident-webhook takes incidents with state changes from any tool (id, title, status, severity, service, host, labels, url).", json!({}), &[]),
        t("get_event_adapter", "One adapter definition with its YAML and versions.", json!({"name": s}), &["name"]),
        t("put_event_adapter", "Save a new version of an adapter definition (YAML; its name must match). Needs event.manage. Try it first with test_event_adapter.", json!({"name": s, "yaml": s}), &["name", "yaml"]),
        t("test_event_adapter", "Run a sample event body through a source's adapter (with its overrides), a named adapter, or an unsaved definition: the normalized alerts, fingerprint, the VIRCA host and action group it matches, and the cluster it would join (its action group and host). Nothing is stored.", json!({"source": s, "adapter": s, "yaml": s, "body": {"type": "object"}}), &["body"]),
        t("get_incident_status", "The incident pipeline: processor on/off, health of its three tasks (writer, processor, ai: the incident agent loop) and watchdog warnings, agent runs in flight, queued events, alerts waiting, dead events, last tick, refused counts and the event.* / incident.* / action.* settings.", json!({}), &[]),
        t("list_incidents", "Incidents, newest first: name (cluster: opened by the fixed key; agent: formed by the incident agent; or the sender's name), by values (action_group, host), attrs, title, highest severity, count, sources, whether it was notified, the runs linked to it, chain (root/prev). Filters: from_ms, to_ms, q (host, name, title or alert text), source, severity (at least), opened (true hides record-only ones), name (glob), attr (key=value on by values or attrs), state (open|resolved). Paging: limit (default 50) and before (next_before of the previous page). Read only.", json!({"limit": n, "before": n, "from_ms": n, "to_ms": n, "q": s, "source": s, "severity": s, "opened": {"type": "boolean"}, "name": s, "attr": s, "state": s}), &[]),
        t("list_alerts", "Received alerts after the adapter, newest first: source, name, severity, host, action group, fingerprint, and what became of each (incident name #n, below the open level, held for the agent, still waiting). Same filters and paging as list_incidents. Read only.", json!({"limit": n, "before": n, "from_ms": n, "to_ms": n, "q": s, "source": s, "severity": s}), &[]),
        t("resolve_incident", "Close an open incident (you checked and the problem is gone, or it needs no more work). note: why.", json!({"id": n, "note": {"type": "string"}}), &["id"]),
        t("reopen_incident", "Open a resolved incident again (it was closed too early). note: why.", json!({"id": n, "note": {"type": "string"}}), &["id"]),
        t("get_incident_record", "One incident: members (alert texts are data), timeline, the ActionBook and ActionFlow runs linked to it, chain (prev_id, next_id) and the raw bodies still kept (event.raw.keep.days). Read only.", json!({"id": n}), &["id"]),
        t("create_event_source", "Make an event source for one monitoring tool (channel: webhook, the only one now; config for webhook: {secret?} for HMAC signatures; adapter: a built-in one (list_event_adapters) or your own; overrides: mode alerts|incidents (alerts: clustered by action group and host, the incident agent forms incidents; incidents: one VIRCA incident per sender incident, the adapter needs an incident: mapping), close sender|manual (manual for tools that never send a resolve), signature {header, format with <hex>, list} (where the tool puts its HMAC-SHA256 signature when there is a secret), rate_per_sec, rate_burst, fingerprint_by; absent values come from the adapter; when a source's alerts open an incident without the agent is the source-scope incident guide's open setting). Returns its URL and token once: give both to the person to enter in the tool (the token as a header Authorization: Bearer <token>), do not store or repeat the token. Needs event.manage.", json!({"name": s, "adapter": s, "channel": s, "config": {"type": "object"}, "overrides": {"type": "object"}}), &["name", "adapter"]),
        t("update_event_source", "Re-configure a webhook source (everything but its name and token): adapter (left out: kept; another adapter changes how events map and their fingerprints; mode incidents needs one with an incident: mapping), clear_secret: true removes the HMAC secret (a secret is never sent through MCP: setting or replacing one is done by the person on the Web UI's Event page, Receiving tab), and the overrides, which are replaced as a whole (each one left out goes back to the adapter's or the global default): mode alerts|incidents, close sender|manual, signature {header, format with <hex>, list}, rate_per_sec, rate_burst, fingerprint_by. Read list_event_sources first and pass the overrides you keep. The token stays (reissue_event_source_token). Same checks as create_event_source; audited. Needs event.manage.", json!({"name": s, "adapter": s, "clear_secret": {"type": "boolean"}, "mode": s, "close": s, "signature": {"type": "object"}, "rate_per_sec": {"type": "number"}, "rate_burst": {"type": "number"}, "fingerprint_by": {"type": "array", "items": s}}), &["name"]),
        t("reissue_event_source_token", "Issue a new token for a webhook source: the old token stops working at once. Returns the new token once: give it to the person to enter in the tool (Authorization: Bearer <token>); never store, log or repeat it. Needs event.manage.", json!({"name": s}), &["name"]),
        t("revoke_event_source", "Revoke an event source: its channel stops taking events at once (webhook: the token is refused). Needs event.manage.", json!({"name": s}), &["name"]),
        t("set_event_source_enabled", "Switch a built-in event source (actionbook: info/warn/fatal from books; watcher: AI schedule findings) on or off. Off, its events are dropped at intake (not queued, no alerts, no incidents) until it is switched on again; its settings stay. Webhook sources are not switched: revoke_event_source removes one. Audited. Needs event.manage.", json!({"name": s, "enabled": {"type": "boolean"}}), &["name", "enabled"]),
        t("set_incident_processor", "Turn the incident processor on or off. The incident agent acts as each group's Run as from the execution rules. Needs incident.processor.", json!({"enabled": {"type": "boolean"}}), &["enabled"]),
        t("reprocess_dead_events", "Put dead events (bodies the adapter could not read event.retry.max times) back in the queue: one by id, or all when id is left out. Needs event.manage.", json!({"id": n}), &[]),
    ];
    out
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
        "reissue_event_source_token" => reissue_token(s, p, &st("name")),
        "set_event_source_enabled" => {
            let on = a
                .get("enabled")
                .and_then(Value::as_bool)
                .ok_or_else(|| err(StatusCode::BAD_REQUEST, "enabled: true or false"))?;
            set_builtin_enabled(s, p, &st("name"), on)
        }
        "update_event_source" => {
            let mut b = a.clone();
            if let Some(o) = b.as_object_mut() {
                o.remove("name");
                // MCP never carries a secret value: it can only remove one.
                if o.contains_key("secret") {
                    return Err(err(
                        StatusCode::BAD_REQUEST,
                        "a secret is not sent through MCP: the person sets it on the Event page (Receiving tab)",
                    ));
                }
                if o.remove("clear_secret").and_then(|v| v.as_bool()) == Some(true) {
                    o.insert("secret".into(), json!(""));
                }
            }
            let edit: SourceEdit =
                serde_json::from_value(b).map_err(|e| err(StatusCode::BAD_REQUEST, e.to_string()))?;
            update_source(s, p, &st("name"), &edit)
        }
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
}

pub fn routes() -> Router<Arc<State>> {
    Router::new()
        .merge(agent::routes())
        .merge(policy::routes())
        .merge(respond::routes())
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
            "/api/event-sources/:name",
            patch(|AxState(s): S, a: Auth, Path(name): Path<String>, Json(b): Json<SourceEdit>| async move {
                update_source(&s, &(&a).into(), &name, &b).map(Json)
            }),
        )
        .route(
            "/api/event-sources/:name/recent",
            get(|a: Auth, Path(name): Path<String>| async move { source_recent(&(&a).into(), &name).map(Json) }),
        )
        .route(
            "/api/event-sources/:name/token",
            post(|AxState(s): S, a: Auth, Path(name): Path<String>| async move { reissue_token(&s, &(&a).into(), &name).map(Json) }),
        )
        .route(
            "/api/event-sources/:name/enable",
            post(|AxState(s): S, a: Auth, Path(name): Path<String>| async move {
                set_builtin_enabled(&s, &(&a).into(), &name, true).map(Json)
            }),
        )
        .route(
            "/api/event-sources/:name/disable",
            post(|AxState(s): S, a: Auth, Path(name): Path<String>| async move {
                set_builtin_enabled(&s, &(&a).into(), &name, false).map(Json)
            }),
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
        let c = Conf { tick_sec: 10, ..Default::default() };
        let _ = open_at(&dir.join("incidents.db"), c);
        Arc::new(State::for_test())
    }

    #[test]
    fn two_sources_same_host_in_one_session_make_one_incident() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let s = setup();
        let admin = Principal::for_test(&s, "boss", "admin", false);
        s.store.create_user("boss", "x", "admin", 0).unwrap();
        let st = STORE.get().unwrap();
        for t in [
            "incident",
            "incident_log",
            "alert_item",
            "event_in",
            "event_source",
            "incident_policy",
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
                overrides: SourceOverrides::default(),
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
                overrides: SourceOverrides::default(),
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
        // No window to wait for: the session incident exists at once and takes alerts while they come.
        tick_once(&s, t0 + 30_000).unwrap();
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
        assert_eq!((list[0]["name"].as_str(), list[0]["by"]["host"].as_str()), (Some(FIXED_NAME), Some("web1")));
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

    #[test]
    fn adapters_are_versioned_and_checked() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let s = setup();
        let admin = Principal::for_test(&s, "boss", "admin", false);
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
        // The cluster it would join.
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
        assert_eq!(t["alerts"][0]["cluster"]["by"]["host"], json!("h"), "{t}");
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
        let g1 = listed["sources"].as_array().unwrap().iter().find(|x| x["name"] == "g1").cloned().unwrap();
        assert_eq!(
            (g1["config"]["url"].as_str(), g1["config"]["signed"].as_bool()),
            (Some("/api/hook/event/g1"), Some(true))
        );
        assert!(g1["config"]["token_hint"].as_str().unwrap().starts_with("vevt_…"), "a hint, never the token");
        // After the queue the channel is only a label.
        intake::write_batch(
            st,
            &[intake::webhook::event("g1", br#"{"title": "x", "host": "h1", "severity": "warning"}"#, 1_000)],
        )
        .unwrap();
        parse_queue(&s, st, &st.conf).unwrap();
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

    /// One WhaTap alert for web1 received at `w + 1s`, then the tick that groups it. Alerts more than
    /// more than the cluster gap apart make separate incidents.
    fn incident_at(s: &State, w: i64, level: &str) {
        let st = STORE.get().unwrap();
        let wt = json!({"pcode": "1", "oid": "9", "oname": "web1", "title": "CPU high", "level": level, "status": "on", "metricName": "cpu"});
        intake::write_batch(st, &[intake::webhook::event("wt", wt.to_string().as_bytes(), w + 1000)]).unwrap();
        tick_once(s, w + 2_000).unwrap();
    }

    /// Eleven minutes: longer than the default session gap.
    const APART: i64 = 11 * 60_000;

    /// A clean incident store with source wt.
    fn fresh(s: &State) -> (Principal, i64) {
        let st = STORE.get().unwrap();
        for t in [
            "incident",
            "incident_log",
            "alert_item",
            "event_in",
            "event_source",
            "incident_state",
            "incident_policy",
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
                overrides: SourceOverrides::default(),
            },
        )
        .unwrap();
        set_processor(s, &admin, &ProcessorSetting { enabled: true }).unwrap();
        // The token the incident agent acts as in these tests (run_as: boss_ai), owned by boss.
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
        (admin, 1_800_000_000_000i64)
    }

    /// Watcher events carry the order of the reports (`obs_id`): a resolve of an earlier report never
    /// closes what fired after it.
    #[test]
    fn a_late_watcher_resolve_leaves_a_newer_firing_open() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let s = setup();
        let (_, t0) = fresh(&s);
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
        let (_, t0) = fresh(&s);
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
        let (_, t0) = fresh(&s);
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
        let (_, t0) = fresh(&s);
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
        let _ = fresh(&s);
        health::reset_for_test();
        let now = now_ms();
        let tick = STORE.get().unwrap().conf.tick_sec as i64 * 1000;
        health::record("ai", now, 1, 0, None);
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
        let _ = fresh(&s);
        health::reset_for_test();
        let now = now_ms();
        health::record("ai", now, 1, 0, None);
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
            .execute("INSERT INTO incident_agent_run (stage, incident_id, trigger, status, day, created_ms, started_ms) VALUES ('plan',5,'opened','running','d',0,1)", [])
            .unwrap();
        let keys: Vec<String> = health::problems(&s, now).into_iter().map(|p| p.0).collect();
        assert!(keys.contains(&"queue_full".to_string()), "{keys:?}");
        assert!(keys.contains(&"writer_full".to_string()), "{keys:?}");
        assert!(keys.iter().any(|k| k.starts_with("ai_late:")), "{keys:?}");
        st.db.lock().unwrap().execute("DELETE FROM event_in", []).unwrap();
        health::writer_fill(0, 4096);
        st.db.lock().unwrap().execute("DELETE FROM incident_agent_run", []).unwrap();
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
        let (admin, t0) = fresh(&s);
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
        assert_eq!(names, ["received", "adapter", "cluster", "formation", "incident", "plan", "actions"], "{by_event}");
        let st_of =
            |v: &Value, n: &str| v["stages"].as_array().unwrap().iter().find(|x| x["stage"] == n).cloned().unwrap();
        assert!(st_of(&by_event, "incident")["text"].as_str().unwrap().contains(&format!("incident #{iid} opened")));
        assert!(st_of(&by_event, "formation")["text"].as_str().unwrap().contains("fixed key"));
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
    fn the_pipeline_harness_shows_the_cluster_key_and_each_group_s_stage() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let s = setup();
        let (admin, _) = fresh(&s);
        let h = pipeline::harness(&s, &admin).unwrap();
        assert_eq!(h["intake"]["sources"][0]["name"], "wt");
        assert_eq!(h["cluster"]["by"], json!(["action_group", "host"]));
        assert!(h["cluster"]["open"]["at_least"] == "warning" && h["runs"]["max_running"].is_number());
        let groups = h["agent"]["groups"].as_array().unwrap();
        let default = groups.iter().find(|g| g["group"] == "*").unwrap();
        assert_eq!((default["stage"].as_str(), default["plan_scope"].as_str()), (Some("propose"), Some("verify_only")));
    }

    #[test]
    fn the_sender_closes_an_incident_and_a_person_reopens_and_closes_it() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let s = setup();
        let (admin, t0) = fresh(&s);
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
    fn views_filter_and_page() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let s = setup();
        let (admin, t0) = fresh(&s);
        incident_at(&s, t0, "Critical");
        incident_at(&s, t0 + APART, "Warning");
        incident_at(&s, t0 + 2 * APART, "Info");
        let q = |f: views::ViewQuery| views::list_incidents(&s, &admin, &f).unwrap();
        let all = q(views::ViewQuery::default());
        assert_eq!(all["incidents"].as_array().unwrap().len(), 3, "the Info session is recorded too");
        let n = |f: views::ViewQuery| q(f)["incidents"].as_array().unwrap().len();
        assert_eq!(n(views::ViewQuery { name: "clus*".into(), ..Default::default() }), 3);
        assert_eq!(n(views::ViewQuery { name: "disk".into(), ..Default::default() }), 0);
        assert_eq!(n(views::ViewQuery { attr: "host=web1".into(), ..Default::default() }), 3);
        assert_eq!(n(views::ViewQuery { attr: "host=web2".into(), ..Default::default() }), 0);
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
        assert!(
            al.iter().any(|a| a["outcome"].as_str().unwrap().contains("not opened: below the open level")),
            "{al:?}"
        );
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
    fn a_rise_to_critical_is_told_once_and_a_recurrence_only_reopens() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let s = setup();
        let (admin, t0) = fresh(&s);
        native_source(&s, &admin);
        let kinds = || -> Vec<String> {
            s.store
                .db
                .lock()
                .unwrap()
                .prepare("SELECT kind FROM notify_event WHERE kind LIKE 'incident.%' ORDER BY id")
                .unwrap()
                .query_map([], |r| r.get(0))
                .unwrap()
                .flatten()
                .collect()
        };
        s.store.db.lock().unwrap().execute("DELETE FROM notify_event", []).unwrap();
        send(&s, t0, json!([alert("Disk", "web1", "warning")]));
        send(&s, t0 + MIN, json!([alert("Disk", "web1", "major")]));
        assert_eq!(kinds(), ["incident.opened"], "a rise below critical tells no one again");
        send(&s, t0 + 2 * MIN, json!([alert("Disk", "web1", "critical")]));
        assert_eq!(kinds(), ["incident.opened", "incident.escalated"]);
        let _ = admin;
    }

    #[test]
    fn an_opened_incident_goes_to_the_must_notify_destinations_at_their_level() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let s = setup();
        let (admin, t0) = fresh(&s);
        let st = STORE.get().unwrap();
        st.db.lock().unwrap().execute("DELETE FROM incident_guide", []).unwrap();
        // Nothing written: incident.opened goes to the notification rules at the severity's level.
        incident_at(&s, t0, "Warning");
        let last = || -> (i64, String, String) {
            s.store
                .db
                .lock()
                .unwrap()
                .query_row(
                    "SELECT id, level, attrs FROM notify_event WHERE kind='incident.opened' ORDER BY id DESC LIMIT 1",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .unwrap()
        };
        assert_eq!(last().1, "warning");
        // The source's must-notify: its destinations and level.
        let must = policy::HardGuide {
            must_notify: Some(vec![policy::NotifyRule {
                targets: vec!["email:ops@example.com".into(), "mcp:boss".into()],
                level: "critical".into(),
            }]),
            ..Default::default()
        };
        let put = |g: &policy::HardGuide, v: i64| {
            policy::put_guide(&s, &admin, "source:wt", &policy::GuideBody { guide: g.clone(), version: v })
        };
        put(&must, 0).unwrap();
        incident_at(&s, t0 + 60 * MIN, "Warning");
        let (id, level, attrs) = last();
        assert_eq!(level, "critical", "the must-notify level raises it");
        let a: crate::notify::Attrs = serde_json::from_str(&attrs).unwrap();
        assert_eq!((a.sources.clone(), a.severity.as_str()), (vec!["wt".to_string()], "warning"));
        let n: i64 = s
            .store
            .db
            .lock()
            .unwrap()
            .query_row("SELECT COUNT(*) FROM notify_delivery WHERE event_id=?1 AND ((kind='email' AND target='ops@example.com') OR (kind='mcp' AND target='boss'))", [id], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 2);
        // Destinations are kind:target and must exist.
        let bad = |target: &str| policy::HardGuide {
            must_notify: Some(vec![policy::NotifyRule { targets: vec![target.into()], level: String::new() }]),
            ..Default::default()
        };
        assert!(put(&bad("ops"), 1).unwrap_err().1.contains("kind:target"));
        assert!(put(&bad("webhook:nope"), 1).unwrap_err().1.contains("no webhook named nope"));
    }

    #[test]
    fn rate_limit_buckets() {
        assert!(intake::take("rl-test", 1.0, 2.0).is_ok());
        assert!(intake::take("rl-test", 1.0, 2.0).is_ok());
        assert!(intake::take("rl-test", 1.0, 2.0).is_err());
    }

    // ---- clusters, sessions and reopening ------------------------------------------------------

    /// A source `nat` that takes the common form as it is (adapter native).
    fn native_source(s: &State, admin: &Principal) {
        let src = NewSource {
            name: "nat".into(),
            adapter: "native".into(),
            channel: "webhook".into(),
            config: Value::Null,
            overrides: SourceOverrides::default(),
        };
        create_source(s, admin, &src).unwrap();
    }

    /// Alerts in the common form received at `ms`, then the tick that groups them.
    fn send(s: &State, ms: i64, alerts: Value) {
        let st = STORE.get().unwrap();
        intake::write_batch(st, &[intake::webhook::event("nat", alerts.to_string().as_bytes(), ms)]).unwrap();
        tick_once(s, ms + 1000).unwrap();
    }

    fn alert(name: &str, host: &str, sev: &str) -> Value {
        json!({"name": name, "host": host, "severity": sev})
    }

    fn vhost(s: &State, name: &str, group: &str) {
        s.store
            .db
            .lock()
            .unwrap()
            .execute(
                "INSERT OR REPLACE INTO host (virca_id, hostname, os_type, os_name, os_version, os_arch, version, action_group, state, created_ms, lib_state)
                 VALUES ('v-' || ?1, ?1, 'linux', '', '', '', '', ?2, 'accepted', 0, 'ok')",
                params![name, group],
            )
            .unwrap();
    }

    /// Every incident, oldest first.
    fn incidents_now(s: &State, admin: &Principal) -> Vec<Value> {
        let mut v = views::list_incidents(s, admin, &views::ViewQuery { limit: 500, ..Default::default() }).unwrap()
            ["incidents"]
            .as_array()
            .unwrap()
            .clone();
        v.reverse();
        v
    }

    const MIN: i64 = 60_000;

    /// Without the agent, alerts cluster by their action group and host in a 10-minute session: two
    /// hosts of one group are two incidents, a quiet gap starts a new one, and the source-scope hard
    /// guide's `open` decides when a cluster opens by itself.
    #[test]
    fn the_fixed_key_clusters_by_action_group_and_host_in_a_ten_minute_session() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let s = setup();
        let (admin, t0) = fresh(&s);
        native_source(&s, &admin);
        vhost(&s, "web-01", "web");
        vhost(&s, "web-02", "web");
        send(
            &s,
            t0,
            json!([
                alert("CPU high", "web-01", "critical"),
                alert("Disk full", "web-01", "critical"),
                alert("CPU high", "web-02", "critical")
            ]),
        );
        let v = incidents_now(&s, &admin);
        assert_eq!(v.len(), 2, "one incident per action group and host: {v:?}");
        assert!(v.iter().all(|i| i["name"] == FIXED_NAME && i["by"]["action_group"] == "web"));
        assert_eq!(v[0]["count"].as_i64(), Some(2));
        // Within the 10-minute gap: the same incident; after a quiet gap: a new one.
        send(&s, t0 + 9 * MIN, json!([alert("Memory", "web-01", "critical")]));
        assert_eq!(incidents_now(&s, &admin).len(), 2);
        send(&s, t0 + 25 * MIN, json!([alert("Memory", "web-01", "critical")]));
        assert_eq!(incidents_now(&s, &admin).len(), 3);
        // The source's hard guide: this source's alerts open only at critical.
        let st = STORE.get().unwrap();
        st.db
            .lock()
            .unwrap()
            .execute(
                "INSERT OR REPLACE INTO incident_guide (scope, spec, version, updated_by, updated_ms) VALUES ('source:nat', ?1, 1, 't', 0)",
                [json!({"open": {"at_least": "critical"}}).to_string()],
            )
            .unwrap();
        send(&s, t0 + 60 * MIN, json!([alert("Slow", "web-02", "major")]));
        let last = incidents_now(&s, &admin).last().cloned().unwrap();
        assert_eq!((last["opened"].as_bool(), last["max_severity"].as_str()), (Some(false), Some("major")), "{last}");
    }

    #[test]
    fn an_incident_closed_automatically_reopens_when_it_recurs() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let s = setup();
        let (admin, t0) = fresh(&s);
        native_source(&s, &admin);
        send(&s, t0, json!([alert("CPU", "web1", "critical")]));
        let st = STORE.get().unwrap();
        let a = incidents_now(&s, &admin)[0]["id"].as_i64().unwrap();
        lifecycle::resolve(&s, st, a, "source:nat", "every alert resolved", true).unwrap();
        // On the test clock it closed a minute after it opened.
        st.db.lock().unwrap().execute("UPDATE incident SET resolved_ms=?2 WHERE id=?1", params![a, t0 + MIN]).unwrap();
        // Thirty minutes later the same cluster: the same incident opens again.
        send(&s, t0 + 30 * MIN, json!([alert("CPU", "web1", "critical")]));
        let v = incidents_now(&s, &admin);
        assert_eq!(v.len(), 1, "{v:?}");
        assert_eq!(
            (v[0]["id"].as_i64(), v[0]["state"].as_str(), v[0]["recurred"].as_i64()),
            (Some(a), Some("open"), Some(1))
        );
        assert!(incident_one(&s, &admin, a).unwrap()["timeline"].to_string().contains("came back within 60 min"));
        // Closed by a person, it stays closed: the next alert is a new incident.
        set_state(&s, &admin, a, true, "done").unwrap();
        send(&s, t0 + 40 * MIN, json!([alert("CPU", "web1", "critical")]));
        let v = incidents_now(&s, &admin);
        assert_eq!(v.len(), 2);
        assert_ne!(v[1]["id"].as_i64(), Some(a));
    }

    // ---- receiving modes: alerts | incidents, close sender | manual ----------------------------

    fn make_source(s: &State, admin: &Principal, name: &str, adapter: &str, overrides: SourceOverrides) {
        let src = NewSource {
            name: name.into(),
            adapter: adapter.into(),
            channel: "webhook".into(),
            config: Value::Null,
            overrides,
        };
        create_source(s, admin, &src).unwrap();
    }

    /// One event from `source` at `ms`, then a tick.
    fn send_to(s: &State, source: &str, ms: i64, body: Value) {
        let st = STORE.get().unwrap();
        intake::write_batch(st, &[intake::webhook::event(source, body.to_string().as_bytes(), ms)]).unwrap();
        tick_once(s, ms + 1000).unwrap();
    }

    fn timeline_of(s: &State, admin: &Principal, id: i64) -> String {
        incident_one(s, admin, id).unwrap()["timeline"].to_string()
    }

    #[test]
    fn an_incidents_source_makes_one_incident_per_sender_id_and_updates_it() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let s = setup();
        let (admin, t0) = fresh(&s);
        make_source(&s, &admin, "inc", "incident-webhook", SourceOverrides::default());
        let msg = |id: &str, status: &str, title: &str| {
            json!({"id": id, "title": title, "status": status, "severity": "warning", "service": "Checkout",
                   "team": "shop", "url": format!("https://tool.example/{id}"), "actor": "kim"})
        };
        send_to(&s, "inc", t0, msg("A-1", "open", "Checkout errors"));
        let v = incidents_now(&s, &admin);
        assert_eq!(v.len(), 1, "{v:?}");
        let a = v[0].clone();
        assert_eq!(
            (a["name"].as_str(), a["mode"].as_str(), a["sender_key"].as_str(), a["attrs"]["team"].as_str()),
            (Some("checkout"), Some("incidents"), Some("A-1"), Some("shop"))
        );
        let id = a["id"].as_i64().unwrap();
        // An update and an acknowledgement: the same incident, shown only.
        send_to(&s, "inc", t0 + MIN, msg("A-1", "acknowledged", "Checkout errors at 50%"));
        let v = incidents_now(&s, &admin);
        assert_eq!(v.len(), 1);
        assert_eq!((v[0]["title"].as_str(), v[0]["ack_by"].as_str()), (Some("Checkout errors at 50%"), Some("kim")));
        assert!(v[0]["ack_ms"].as_i64().unwrap() > 0);
        assert!(timeline_of(&s, &admin, id).contains("acknowledged at inc by kim"));
        // A new sender id is a new incident.
        send_to(&s, "inc", t0 + 2 * MIN, msg("B-7", "open", "Payments slow"));
        assert_eq!(incidents_now(&s, &admin).len(), 2);
        // Resolved at the sender closes it; a resolve again is only recorded.
        send_to(&s, "inc", t0 + 3 * MIN, msg("A-1", "resolved", "Checkout errors at 50%"));
        let one = incident_one(&s, &admin, id).unwrap();
        assert_eq!((one["state"].as_str(), one["resolved_by"].as_str()), (Some("resolved"), Some("source:inc")));
        send_to(&s, "inc", t0 + 4 * MIN, msg("A-1", "resolved", "Checkout errors at 50%"));
        let al = views::list_alerts(&admin, &views::ViewQuery::default()).unwrap();
        assert!(al["alerts"][0]["outcome"].to_string().contains("recorded only"), "{}", al["alerts"][0]);
        assert_eq!(incidents_now(&s, &admin).len(), 2, "no new incident from the second resolve");
    }

    #[test]
    fn a_sender_update_after_we_closed_it_reopens_it_with_the_automatic_handling_held() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let s = setup();
        let (admin, t0) = fresh(&s);
        make_source(&s, &admin, "inc", "incident-webhook", SourceOverrides::default());
        let msg = |status: &str, sev: &str| json!({"id": "X", "title": "Disk full", "status": status, "severity": sev, "service": "db"});
        send_to(&s, "inc", t0, msg("open", "warning"));
        let id = incidents_now(&s, &admin)[0]["id"].as_i64().unwrap();
        // We close it; the sender still has it open and sends an update.
        set_state(&s, &admin, id, true, "fixed by hand").unwrap();
        send_to(&s, "inc", t0 + MIN, msg("open", "warning"));
        let one = incident_one(&s, &admin, id).unwrap();
        assert_eq!((one["state"].as_str(), one["held"].as_bool()), (Some("open"), Some(true)));
        assert!(one["timeline"].to_string().contains("reopened by sender"), "{}", one["timeline"]);
        let kinds: Vec<String> = s
            .store
            .db
            .lock()
            .unwrap()
            .prepare("SELECT kind FROM notify_event WHERE kind LIKE 'incident.%' ORDER BY id")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .flatten()
            .collect();
        assert!(kinds.contains(&"incident.reopened".to_string()), "{kinds:?}");
        // Even a rise to critical starts nothing on its own.
        send_to(&s, "inc", t0 + 2 * MIN, msg("open", "critical"));
        let one = incident_one(&s, &admin, id).unwrap();
        assert!(one["timeline"].to_string().contains("automatic handling held"), "{}", one["timeline"]);
        // People still can: a person may resolve it, and it stays held.
        set_state(&s, &admin, id, true, "done").unwrap();
        assert_eq!(incident_one(&s, &admin, id).unwrap()["held"], json!(true));
    }

    #[test]
    fn a_manual_alerts_source_is_never_closed_by_its_resolves() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let s = setup();
        let (admin, t0) = fresh(&s);
        let manual = SourceOverrides { close: Some(adapter::Close::Manual), ..Default::default() };
        make_source(&s, &admin, "cron", "native", manual);
        send_to(&s, "cron", t0, json!({"name": "Backup failed", "host": "db1", "severity": "major"}));
        let id = incidents_now(&s, &admin)[0]["id"].as_i64().unwrap();
        send_to(
            &s,
            "cron",
            t0 + MIN,
            json!({"name": "Backup failed", "host": "db1", "severity": "major", "status": "resolved"}),
        );
        let one = incident_one(&s, &admin, id).unwrap();
        assert_eq!(one["state"], json!("open"));
        assert!(one["timeline"].to_string().contains("closes manually"), "{}", one["timeline"]);
        // A person closes it.
        set_state(&s, &admin, id, true, "checked").unwrap();
        assert_eq!(incident_one(&s, &admin, id).unwrap()["state"], json!("resolved"));
    }

    /// A webhook source gets a new token at once; a built-in source is switched off and on instead
    /// of revoked.
    #[test]
    fn a_source_token_is_reissued_and_a_built_in_source_is_disabled_not_revoked() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let s = setup();
        let (admin, _) = fresh(&s);
        let st = STORE.get().unwrap();
        let src = NewSource {
            name: "tool".into(),
            adapter: "generic".into(),
            channel: "webhook".into(),
            config: Value::Null,
            overrides: SourceOverrides::default(),
        };
        let old = create_source(&s, &admin, &src).unwrap()["token"].as_str().unwrap().to_string();
        let valid = |tok: &str| -> bool {
            st.db
                .lock()
                .unwrap()
                .query_row(
                    "SELECT COUNT(*) FROM event_channel_webhook WHERE source='tool' AND token_hash=?1",
                    [crate::auth::token_hash(tok)],
                    |r| r.get::<_, i64>(0),
                )
                .unwrap()
                == 1
        };
        assert!(valid(&old));
        let v = reissue_token(&s, &admin, "tool").unwrap();
        let new = v["token"].as_str().unwrap().to_string();
        assert!(valid(&new) && !valid(&old), "the old token stops working at once");
        assert!(v["token_hint"].as_str().unwrap().ends_with(&new[new.len() - 4..]));
        let listed = list_sources().unwrap()["sources"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["name"] == "tool")
            .cloned()
            .unwrap();
        assert_eq!(listed["config"]["token_hint"], v["token_hint"]);
        let viewer = Principal::for_test(&s, "vi", "viewer", false);
        assert_eq!(reissue_token(&s, &viewer, "tool").unwrap_err().0, StatusCode::FORBIDDEN);
        assert!(
            mcp_call(&s, &admin, "reissue_event_source_token", &json!({"name": "tool"})).unwrap()["token"].is_string()
        );
        // The audit names the hint, never the token.
        let audit = s.store.audit_recent(10).unwrap();
        let line = audit.iter().find(|a| a.action == "event.source.token").unwrap();
        assert!(!line.detail.contains(&new), "the audit line holds the token");
        assert!(line.detail.starts_with("vevt_…"), "the audit line holds the hint");
        // Built-in sources: no token, no revoke; disabled, their events are dropped at intake.
        STORE.get().unwrap().db.lock().unwrap().execute("INSERT OR IGNORE INTO event_source (name, channel, adapter, created_by, created_ms) VALUES ('watcher','watcher','native','vserv',0)", []).unwrap();
        assert!(reissue_token(&s, &admin, "watcher").unwrap_err().1.contains("built-in"));
        assert!(revoke_source(&s, &admin, "watcher").unwrap_err().1.contains("disable it instead"));
        set_builtin_enabled(&s, &admin, "watcher", false).unwrap();
        let w = list_sources().unwrap()["sources"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["name"] == "watcher")
            .cloned()
            .unwrap();
        assert_eq!(
            (w["builtin"].as_bool(), w["enabled"].as_bool()),
            (Some(true), Some(false)),
            "still listed, switched off"
        );
        assert!(source(&st.db.lock().unwrap(), "watcher").unwrap().is_none(), "intake drops its events");
        set_builtin_enabled(&s, &admin, "watcher", true).unwrap();
        assert!(source(&st.db.lock().unwrap(), "watcher").unwrap().is_some());
        assert_eq!(set_builtin_enabled(&s, &admin, "tool", false).unwrap_err().0, StatusCode::BAD_REQUEST);
    }

    /// An adapter of your own for a tool that wraps each change in an envelope: `only:` keeps the
    /// messages that are about the incident itself and skips the rest.
    const ENVELOPE_ADAPTER: &str = r#"
name: envelope
mode: incidents
only: {path: event.data.kind, in: [incident]}
fields:
  name:     {path: event.data.title}
  severity: {path: event.data.urgency, map: {high: critical, low: warning}, default: warning}
incident:
  key:    {path: event.data.id}
  name:   {path: event.data.service}
  attrs:  {priority: {path: event.data.priority}}
  state:  {path: event.data.status}
  states: {open: [triggered], ack: [acknowledged], resolved: [resolved]}
  url:    {path: event.data.link}
  actor:  {path: event.by}
"#;

    #[test]
    fn an_incident_adapter_reads_state_changes_and_only_skips_other_messages() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let s = setup();
        let (admin, _) = fresh(&s);
        let msg = |kind: &str, status: &str, by: Value| {
            json!({"event": {"type": format!("incident.{status}"), "by": by,
                "data": {"id": "INC-2", "kind": kind, "status": status, "title": "Checkout errors",
                    "service": "Checkout API", "priority": "P1", "urgency": "high",
                    "link": "https://tool.example/incidents/INC-2"}}})
        };
        let run = |body: Value| {
            test_adapter(
                &s,
                &admin,
                &TestBody { source: String::new(), adapter: String::new(), yaml: ENVELOPE_ADAPTER.into(), body },
            )
            .unwrap()
        };
        let t = run(msg("incident", "triggered", Value::Null));
        assert_eq!(t["receive"]["mode"], json!("incidents"));
        let a = &t["alerts"][0];
        assert_eq!(
            (a["incident"]["key"].as_str(), a["incident"]["state"].as_str(), a["incident"]["name"].as_str()),
            (Some("INC-2"), Some("open"), Some("checkout-api"))
        );
        assert_eq!(
            (a["alert"]["name"].as_str(), a["alert"]["severity"].as_str()),
            (Some("Checkout errors"), Some("critical"))
        );
        assert_eq!(a["incident"]["attrs"], json!({"priority": "P1"}));
        assert_eq!(a["incident"]["url"], json!("https://tool.example/incidents/INC-2"));
        assert!(a["cluster"].is_null() && a["note"].as_str().unwrap().contains("no clustering"));
        let ack = run(msg("incident", "acknowledged", json!("kim")));
        assert_eq!(
            (ack["alerts"][0]["incident"]["state"].as_str(), ack["alerts"][0]["incident"]["actor"].as_str()),
            (Some("ack"), Some("kim"))
        );
        // A state the adapter does not list is an update: no state change.
        assert_eq!(run(msg("incident", "escalated", Value::Null))["alerts"][0]["incident"]["state"], json!(""));
        assert_eq!(run(msg("incident", "resolved", Value::Null))["alerts"][0]["incident"]["state"], json!("resolved"));
        // A note about the incident is not the incident: nothing to update.
        assert_eq!(run(msg("note", "triggered", Value::Null))["alerts"], json!([]));
    }

    #[test]
    fn the_incident_webhook_preset_takes_the_documented_shape() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let s = setup();
        let (admin, _) = fresh(&s);
        let run = |body: Value| {
            test_adapter(
                &s,
                &admin,
                &TestBody { source: String::new(), adapter: "incident-webhook".into(), yaml: String::new(), body },
            )
            .unwrap()["alerts"][0]
                .clone()
        };
        let a = run(
            json!({"id": "INC-42", "title": "Checkout errors", "status": "acknowledged", "severity": "critical",
            "service": "checkout", "host": "web-01", "labels": {"team": "shop"}, "url": "https://tool.example/incidents/42", "actor": "kim"}),
        );
        assert_eq!(
            (
                a["incident"]["key"].as_str(),
                a["incident"]["state"].as_str(),
                a["incident"]["name"].as_str(),
                a["incident"]["actor"].as_str()
            ),
            (Some("INC-42"), Some("ack"), Some("checkout"), Some("kim"))
        );
        assert_eq!(
            (
                a["alert"]["host"].as_str(),
                a["alert"]["labels"]["team"].as_str(),
                a["incident"]["attrs"]["team"].as_str()
            ),
            (Some("web-01"), Some("shop"), Some("shop"))
        );
        // Common words for states and priorities work as well.
        let state = |status: &str, sev: &str| {
            let v =
                run(json!({"id": "7", "title": "Host is down", "status": status, "severity": sev, "service": "api"}));
            (
                v["incident"]["state"].as_str().unwrap_or("").to_string(),
                v["alert"]["severity"].as_str().unwrap_or("").to_string(),
            )
        };
        assert_eq!(state("Triggered", "P2"), ("open".to_string(), "major".to_string()));
        assert_eq!(state("ALERT", "high"), ("open".to_string(), "critical".to_string()));
        assert_eq!(state("ok", "low"), ("resolved".to_string(), "minor".to_string()));
        assert_eq!(state("closed", "p5"), ("resolved".to_string(), "normal".to_string()));
    }

    #[test]
    fn a_source_cannot_use_incidents_mode_with_an_adapter_that_has_no_incident_map() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let s = setup();
        let (admin, _) = fresh(&s);
        let src = NewSource {
            name: "bad".into(),
            adapter: "alertmanager".into(),
            channel: "webhook".into(),
            config: Value::Null,
            overrides: SourceOverrides { mode: Some(adapter::Mode::Incidents), ..Default::default() },
        };
        let e = create_source(&s, &admin, &src).unwrap_err();
        assert!(e.1.contains("does not say where the sender's incident is"), "{}", e.1);
    }

    /// The built-in ai-setup role sets up incidents itself: a source and the processor.
    #[test]
    fn an_ai_setup_token_creates_a_source_and_turns_the_processor_on() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let s = setup();
        let _ = fresh(&s);
        let p = Principal::for_test(&s, "mcp:setup_ai", "ai-setup", false);
        let src = mcp_call(
            &s,
            &p,
            "create_event_source",
            &json!({"name": "tool", "adapter": "incident-webhook", "overrides": {"close": "manual"}}),
        )
        .unwrap();
        assert_eq!(src["receive"], json!({"mode": "incidents", "close": "manual"}), "{src}");
        assert!(src["token"].as_str().unwrap().starts_with(SOURCE_TOKEN_PREFIX));
        mcp_call(&s, &p, "set_incident_processor", &json!({"enabled": true})).unwrap();
        // A plain viewer still cannot.
        let v = Principal::for_test(&s, "vi", "viewer", false);
        assert!(mcp_call(&s, &v, "create_event_source", &json!({"name": "x", "adapter": "generic"})).is_err());
    }

    /// A source's receiving and signature settings change later; the token stays and it is audited.
    #[test]
    fn a_source_s_receiving_and_signature_settings_can_be_edited() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let s = setup();
        let (admin, _) = fresh(&s);
        make_source(&s, &admin, "tool", "generic", SourceOverrides::default());
        let edit = SourceEdit {
            close: Some(adapter::Close::Manual),
            signature: Some(adapter::Signature {
                header: "X-Tool-Signature".into(),
                format: "v1=<hex>".into(),
                list: true,
            }),
            ..Default::default()
        };
        let v = update_source(&s, &admin, "tool", &edit).unwrap();
        assert_eq!(v["receive"], json!({"mode": "alerts", "close": "manual"}));
        let listed = list_sources().unwrap()["sources"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["name"] == "tool")
            .cloned()
            .unwrap();
        assert_eq!(
            (listed["builtin"].as_bool(), listed["overrides"]["signature"]["header"].as_str()),
            (Some(false), Some("X-Tool-Signature"))
        );
        // Back to the adapter's settings: nothing given.
        let v = update_source(&s, &admin, "tool", &SourceEdit::default()).unwrap();
        assert_eq!(v["receive"], json!({"mode": "alerts", "close": "sender"}));
        // The same checks as creating one.
        let e = update_source(
            &s,
            &admin,
            "tool",
            &SourceEdit { mode: Some(adapter::Mode::Incidents), ..Default::default() },
        )
        .unwrap_err();
        assert!(e.1.contains("does not say where the sender's incident is"), "{}", e.1);
        let viewer = Principal::for_test(&s, "vi", "viewer", false);
        assert_eq!(update_source(&s, &viewer, "tool", &SourceEdit::default()).unwrap_err().0, StatusCode::FORBIDDEN);
        assert_eq!(update_source(&s, &admin, "nope", &SourceEdit::default()).unwrap_err().0, StatusCode::NOT_FOUND);
        let audit: Vec<String> = s.store.audit_recent(20).unwrap().into_iter().map(|a| a.action).collect();
        assert!(audit.iter().any(|a| a == "event.source.update"), "{audit:?}");
        // The MCP tool takes the same path.
        let v = mcp_call(&s, &admin, "update_event_source", &json!({"name": "tool", "close": "manual"})).unwrap();
        assert_eq!(v["receive"]["close"], json!("manual"));
        assert!(mcp_call(&s, &viewer, "update_event_source", &json!({"name": "tool"})).is_err());
    }

    /// ai-setup switches built-in sources over MCP, with the same checks
    /// as the Web UI.
    #[test]
    fn ai_setup_switches_built_in_sources_over_mcp() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let s = setup();
        let (admin, _) = fresh(&s);
        let st = STORE.get().unwrap();
        let ai = Principal::for_test(&s, "mcp:setup_ai", "ai-setup", true);
        let viewer = Principal::for_test(&s, "vi", "viewer", false);
        st.db.lock().unwrap().execute("INSERT OR IGNORE INTO event_source (name, channel, adapter, created_by, created_ms) VALUES ('watcher','watcher','native','vserv',0)", []).unwrap();
        make_source(&s, &admin, "tool", "generic", SourceOverrides::default());
        // set_event_source_enabled: off drops events at intake, on brings them back.
        let off = mcp_call(&s, &ai, "set_event_source_enabled", &json!({"name": "watcher", "enabled": false})).unwrap();
        assert_eq!(off["enabled"], json!(false));
        assert!(source(&st.db.lock().unwrap(), "watcher").unwrap().is_none(), "intake drops its events");
        mcp_call(&s, &ai, "set_event_source_enabled", &json!({"name": "watcher", "enabled": true})).unwrap();
        assert!(source(&st.db.lock().unwrap(), "watcher").unwrap().is_some());
        let audit: Vec<String> = s.store.audit_recent(10).unwrap().into_iter().map(|a| a.action).collect();
        assert!(
            audit.contains(&"event.source.disable".to_string()) && audit.contains(&"event.source.enable".to_string())
        );
        let e = mcp_call(&s, &ai, "set_event_source_enabled", &json!({"name": "tool", "enabled": false})).unwrap_err();
        assert!(
            e.0 == StatusCode::BAD_REQUEST && e.1.contains("revoke_event_source"),
            "a webhook source is revoked, not switched: {}",
            e.1
        );
        assert_eq!(
            mcp_call(&s, &ai, "set_event_source_enabled", &json!({"name": "nope", "enabled": false})).unwrap_err().0,
            StatusCode::NOT_FOUND
        );
        assert!(
            mcp_call(&s, &ai, "set_event_source_enabled", &json!({"name": "watcher"})).is_err(),
            "enabled is required"
        );
        assert_eq!(
            mcp_call(&s, &viewer, "set_event_source_enabled", &json!({"name": "watcher", "enabled": false}))
                .unwrap_err()
                .0,
            StatusCode::FORBIDDEN
        );
    }

    /// The setup checklist counts webhook sources only: the built-in ones always exist.
    #[test]
    fn the_incidents_setup_step_counts_webhook_sources_not_the_built_in_ones() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let s = setup();
        let (admin, t0) = fresh(&s);
        let st = STORE.get().unwrap();
        let step = || crate::setup::step_state(&s, "incidents");
        // Only the built-in sources, which have sent events: still todo.
        st.db
            .lock()
            .unwrap()
            .execute_batch(
                "INSERT OR IGNORE INTO event_source (name, channel, adapter, created_by, created_ms, last_ms) VALUES
                   ('actionbook','actionbook','native','vserv',0,0), ('watcher','watcher','native','vserv',0,5);
                 UPDATE event_source SET revoked=1 WHERE name='actionbook';
                 DELETE FROM event_source WHERE channel='webhook';",
            )
            .unwrap();
        set_processor(&s, &admin, &ProcessorSetting { enabled: false }).unwrap();
        let f = setup_facts(&s);
        assert_eq!((f.sources, f.used, f.rules), (0, 0, 0));
        assert_eq!(f.builtins, vec![("actionbook".to_string(), false), ("watcher".to_string(), true)]);
        let (state, facts) = step();
        assert_eq!(state, "todo", "{facts}");
        assert!(facts.contains("built-in: actionbook off, watcher on"), "{facts}");
        // A webhook source that has sent, the processor on and execution rules: done.
        make_source(&s, &admin, "tool", "generic", SourceOverrides::default());
        send_to(&s, "tool", t0, json!([{"name": "x", "host": "h1"}]));
        st.db
            .lock()
            .unwrap()
            .execute("INSERT INTO incident_policy (action_group, spec) VALUES ('*', '{}')", [])
            .unwrap();
        set_processor(&s, &admin, &ProcessorSetting { enabled: true }).unwrap();
        let (state, facts) = step();
        assert_eq!(state, "done", "{facts}");
        let f = setup_facts(&s);
        assert_eq!((f.sources, f.used, f.processor_on), (1, 1, true));
        assert!(f.rules >= 1, "the execution rules count");
        assert!(facts.starts_with("1 webhook source(s), 1 have sent events"), "{facts}");
    }

    /// A webhook source is re-configured whole: adapter, secret (write-only) and every override.
    /// No response, list, audit line or MCP result carries the secret.
    #[test]
    fn a_source_is_reconfigured_whole_and_its_secret_never_comes_back() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let s = setup();
        let (admin, _) = fresh(&s);
        let st = STORE.get().unwrap();
        const OLD: &str = "old-aaaa-1111";
        const NEW: &str = "new-secret-77c0de";
        let src = NewSource {
            name: "tool".into(),
            adapter: "generic".into(),
            channel: "webhook".into(),
            config: json!({"secret": OLD}),
            overrides: SourceOverrides::default(),
        };
        let mut seen = vec![create_source(&s, &admin, &src).unwrap()];
        let sealed = || -> String {
            let v: String = st
                .db
                .lock()
                .unwrap()
                .query_row("SELECT secret FROM event_channel_webhook WHERE source='tool'", [], |r| r.get(0))
                .unwrap();
            if v.is_empty() {
                v
            } else {
                crate::secrets::open(&v).unwrap()
            }
        };
        assert_eq!(sealed(), OLD);
        // Everything at once: another adapter, a new secret and each override.
        let edit = SourceEdit {
            adapter: Some("native".into()),
            secret: Some(NEW.into()),
            rate_per_sec: Some(5.0),
            rate_burst: Some(20.0),
            fingerprint_by: vec!["name".into(), "labels.job".into()],
            ..Default::default()
        };
        let v = update_source(&s, &admin, "tool", &edit).unwrap();
        seen.push(v.clone());
        assert_eq!((v["adapter"].as_str(), v["signed"].as_bool()), (Some("native"), Some(true)));
        assert_eq!(sealed(), NEW, "the new secret is what signatures are checked with");
        let got = source(&st.db.lock().unwrap(), "tool").unwrap().unwrap();
        assert_eq!(got.adapter, "native");
        assert_eq!((got.overrides.rate_per_sec, got.overrides.rate_burst), (Some(5.0), Some(20.0)));
        assert_eq!(got.overrides.fingerprint_by, vec!["name".to_string(), "labels.job".to_string()]);
        // Left out: the secret and adapter stay; the overrides go back to the defaults.
        let v = update_source(&s, &admin, "tool", &SourceEdit::default()).unwrap();
        seen.push(v.clone());
        assert_eq!((v["adapter"].as_str(), v["signed"].as_bool()), (Some("native"), Some(true)));
        assert_eq!(v["overrides"], json!({}));
        assert_eq!(sealed(), NEW);
        // "" removes it.
        let v = update_source(&s, &admin, "tool", &SourceEdit { secret: Some(String::new()), ..Default::default() })
            .unwrap();
        assert_eq!(v["signed"], json!(false));
        assert_eq!(sealed(), "");
        // Checked like create.
        for bad in [
            SourceEdit { adapter: Some("nope".into()), ..Default::default() },
            SourceEdit { rate_per_sec: Some(0.0), ..Default::default() },
            SourceEdit { rate_burst: Some(f64::INFINITY), ..Default::default() },
            SourceEdit { fingerprint_by: vec!["a b".into()], ..Default::default() },
        ] {
            assert_eq!(update_source(&s, &admin, "tool", &bad).unwrap_err().0, StatusCode::BAD_REQUEST, "{bad:?}");
        }
        st.db.lock().unwrap().execute("INSERT OR IGNORE INTO event_source (name, channel, adapter, created_by, created_ms) VALUES ('watcher','watcher','native','vserv',0)", []).unwrap();
        assert!(update_source(&s, &admin, "watcher", &SourceEdit::default()).unwrap_err().1.contains("built-in"));
        // The audit says set / replaced / cleared, never the value.
        let audit: Vec<_> =
            s.store.audit_recent(50).unwrap().into_iter().filter(|a| a.action == "event.source.update").collect();
        let details: Vec<&str> = audit.iter().map(|a| a.detail.as_str()).collect();
        assert!(details.contains(&"secret replaced") && details.contains(&"secret cleared"), "{details:?}");
        assert!(audit.iter().any(|a| a.new_value.as_deref().unwrap_or("").contains("\"adapter\":\"native\"")));
        seen.push(serde_json::to_value(&audit).unwrap());
        seen.push(list_sources().unwrap());
        seen.push(mcp_call(&s, &admin, "list_event_sources", &json!({})).unwrap());
        seen.push(source_recent(&admin, "tool").unwrap());
        // MCP removes a secret but never takes one.
        assert!(mcp_call(&s, &admin, "update_event_source", &json!({"name": "tool", "secret": "x"})).is_err());
        update_source(&s, &admin, "tool", &SourceEdit { secret: Some(OLD.into()), ..Default::default() }).unwrap();
        let v = mcp_call(&s, &admin, "update_event_source", &json!({"name": "tool", "clear_secret": true})).unwrap();
        assert_eq!((v["signed"].as_bool(), sealed()), (Some(false), String::new()));
        seen.push(v);
        let all = serde_json::to_string(&seen).unwrap();
        assert!(!all.contains(OLD), "the old secret leaked into a response");
        assert!(!all.contains(NEW), "the new secret leaked into a response");
    }

    fn queue_alert(st: &Store, host: &str, group: &str, name: &str, ms: i64) -> i64 {
        let a = Alert {
            source: "wt".into(),
            name: name.into(),
            status: "firing".into(),
            severity: Severity::Critical,
            host: host.into(),
            action_group: group.into(),
            fingerprint: format!("fp-{host}-{name}"),
            starts_ms: ms,
            ..Default::default()
        };
        let db = st.db.lock().unwrap();
        db.execute(
            "INSERT INTO alert_item (received_ms, alert) VALUES (?1,?2)",
            params![ms, serde_json::to_string(&a).unwrap()],
        )
        .unwrap();
        let item = db.last_insert_rowid();
        db.execute("INSERT OR REPLACE INTO alert_trace (item_id, raw_id) VALUES (?1, 0)", [item]).unwrap();
        item
    }

    /// A group at investigate or above: its alerts wait for the incident agent (no rule incident),
    /// other groups open by the fixed key, the agent's decision opens the incident, and when the
    /// agent cannot judge, the fixed key places the held alerts.
    #[test]
    fn an_agent_group_holds_its_alerts_for_the_agent_and_other_groups_open_by_the_fixed_key() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let s = setup();
        let (_, t0) = fresh(&s);
        let st = STORE.get().unwrap();
        for t in ["incident_agent_run", "incident_decision", "incident_policy", "incident_guide"] {
            st.db.lock().unwrap().execute(&format!("DELETE FROM {t}"), []).unwrap();
        }
        // Groups without their own rows only shadow here (the code default is propose).
        st.db
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO incident_policy (action_group, spec) VALUES ('*', ?1)",
                [serde_json::to_string(&policy::Policy {
                    stage: policy::Stage::Shadow,
                    run_as: "mcp:boss_ai".into(),
                    ..Default::default()
                })
                .unwrap()],
            )
            .unwrap();
        s.store.set_settings(&[(agent::ENABLED_KEY, "true".into())], "boss", 0).unwrap();
        let web = policy::Policy { stage: policy::Stage::Investigate, ..Default::default() };
        st.db
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO incident_policy (action_group, spec) VALUES ('web', ?1)",
                [serde_json::to_string(&web).unwrap()],
            )
            .unwrap();
        // No flap hold in this test.
        st.db
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO incident_guide (scope, spec) VALUES ('global', ?1)",
                [json!({"drop": {"flap_min": 0}}).to_string()],
            )
            .unwrap();
        let held_item = queue_alert(st, "web-1", "web", "disk full", t0);
        let ruled_item = queue_alert(st, "db-1", "db", "disk full", t0);
        tick_once(&s, t0).unwrap();
        let names: Vec<(String, String)> = st
            .db
            .lock()
            .unwrap()
            .prepare("SELECT name, members FROM incident")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .flatten()
            .collect();
        assert_eq!(names.len(), 1, "only the db group's alert opened by the fixed key");
        assert!(names[0].1.contains("db-1") && names[0].0 != "agent");
        let note = |item: i64| -> (i64, String) {
            st.db
                .lock()
                .unwrap()
                .query_row("SELECT incident_id, note FROM alert_trace WHERE item_id=?1", [item], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })
                .unwrap()
        };
        assert_eq!(note(held_item), (0, "held for the incident agent's judgment".into()));
        assert!(note(ruled_item).0 > 0);
        let (run_id, input): (i64, String) = st
            .db
            .lock()
            .unwrap()
            .query_row("SELECT id, input FROM incident_agent_run WHERE stage='form' AND status='queued' AND json_extract(input, '$.active')=1", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .unwrap();
        let v: Value = serde_json::from_str(&input).unwrap();
        assert_eq!((v["active"].clone(), v["held"][0]["item"].clone()), (json!(true), json!(held_item)));
        let rules_would: String = st
            .db
            .lock()
            .unwrap()
            .query_row(
                "SELECT output FROM incident_decision WHERE strategy='fixed_key_open' AND mode='shadow'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(rules_would.contains("open"), "{rules_would}");
        // The agent's decision: open, with its title and priority.
        let held: Vec<formation::Held> = serde_json::from_value(v["held"].clone()).unwrap();
        let after =
            formation::apply(&st.db.lock().unwrap(), &held, "open", 0, "Web disk full", 1, "the disk", t0).unwrap();
        let formation::After::Opened(iid) = after else { panic!() };
        formation::follow_up(&s, st, formation::After::Opened(iid), t0);
        let (name, prio, opened): (String, i64, i64) = st
            .db
            .lock()
            .unwrap()
            .query_row("SELECT name, priority, opened FROM incident WHERE id=?1", [iid], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .unwrap();
        assert_eq!((name.as_str(), prio, opened), ("agent", 1, 1));
        assert_eq!(note(held_item).0, iid);
        st.db.lock().unwrap().execute("UPDATE incident_agent_run SET status='done' WHERE id=?1", [run_id]).unwrap();
        // The next alert of that cluster joins the agent's incident at once.
        let joined = queue_alert(st, "web-1", "web", "inode full", t0 + 1_000);
        tick_once(&s, t0 + 1_000).unwrap();
        assert_eq!(note(joined).0, iid);
        // Another cluster, and the agent is turned off before it judges: the fixed key places it.
        let later = queue_alert(st, "web-2", "web", "disk full", t0 + 2_000);
        tick_once(&s, t0 + 2_000).unwrap();
        assert_eq!(note(later).0, 0);
        s.store.set_setting(agent::ENABLED_KEY, "false", "boss", 1).unwrap();
        // Each claim takes the oldest queued run; with the agent off, every one gives up.
        for _ in 0..10 {
            assert!(agent::claim(&s, &st.conf, t0 + 3_000).is_none());
        }
        let (iid2, why) = note(later);
        assert!(iid2 > 0 && why.contains("could not judge"), "{why}");
        let rule_named: String =
            st.db.lock().unwrap().query_row("SELECT name FROM incident WHERE id=?1", [iid2], |r| r.get(0)).unwrap();
        assert_ne!(rule_named, "agent");
        s.store.set_setting(agent::ENABLED_KEY, "false", "boss", 2).unwrap();
    }

    /// A group at propose: the agent's plan run is queued as the group's Run as; a shadow group's
    /// plan is recorded only. The agent's execute runs only an auto step of
    /// its plan; request_approval makes an ask from the Run as; stopping the plan ends its token.
    #[test]
    fn a_propose_group_gets_an_active_plan_and_the_agent_acts_only_within_it() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let s = setup();
        let (admin, t0) = fresh(&s);
        let st = STORE.get().unwrap();
        for t in ["incident_agent_run", "incident_decision", "incident_policy", "incident_guide", "incident_plan"] {
            st.db.lock().unwrap().execute(&format!("DELETE FROM {t}"), []).unwrap();
        }
        // Groups without their own rows only shadow here (the code default is propose).
        st.db
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO incident_policy (action_group, spec) VALUES ('*', ?1)",
                [serde_json::to_string(&policy::Policy {
                    stage: policy::Stage::Shadow,
                    run_as: "mcp:boss_ai".into(),
                    ..Default::default()
                })
                .unwrap()],
            )
            .unwrap();
        s.store.set_settings(&[(agent::ENABLED_KEY, "true".into())], "boss", 0).unwrap();
        let web = policy::Policy { stage: policy::Stage::Propose, run_as: "mcp:boss_ai".into(), ..Default::default() };
        st.db
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO incident_policy (action_group, spec) VALUES ('web', ?1)",
                [serde_json::to_string(&web).unwrap()],
            )
            .unwrap();
        let mk = |host: &str, group: &str| -> i64 {
            let a = Alert {
                source: "wt".into(),
                name: "disk".into(),
                status: "firing".into(),
                severity: Severity::Critical,
                host: host.into(),
                action_group: group.into(),
                fingerprint: format!("f-{host}"),
                ..Default::default()
            };
            let h = vec![formation::Held { item: 0, ms: t0, alert: a }];
            let formation::After::Opened(iid) =
                formation::apply(&st.db.lock().unwrap(), &h, "open", 0, "disk", 2, "r", t0).unwrap()
            else {
                panic!()
            };
            iid
        };
        let agent_inc = mk("web-1", "web");
        let shadow_inc = mk("db-1", "db");
        events::on_opened(&s, st, agent_inc, t0);
        events::on_opened(&s, st, shadow_inc, t0);
        let active = |iid: i64| -> String {
            st.db
                .lock()
                .unwrap()
                .query_row("SELECT input FROM incident_agent_run WHERE stage='plan' AND incident_id=?1", [iid], |r| {
                    r.get(0)
                })
                .unwrap()
        };
        assert!(active(shadow_inc).contains("\"active\":false"), "a shadow group's plan is recorded only");
        let (run_id, who, input): (i64, String, String) = st
            .db
            .lock()
            .unwrap()
            .query_row(
                "SELECT id, who, input FROM incident_agent_run WHERE stage='plan' AND incident_id=?1",
                [agent_inc],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(who, "mcp:boss_ai");
        assert!(input.contains("\"active\":true"), "{input}");
        // The agent acting for real: the group's Run as, unattended, the active profile.
        st.db.lock().unwrap().execute("UPDATE incident_agent_run SET status='running' WHERE id=?1", [run_id]).unwrap();
        let p = agent::agent_principal(&s, run_id, "mcp:boss_ai", agent_inc).unwrap();
        assert_eq!(p.tool_profile, Some(crate::mcp::INCIDENT_RESPOND_ACTIVE_PROFILE));
        assert!(p.unattended.is_some() && p.has("run.execute"));
        // A plan with an approval step (a question) and nothing else.
        let meta_plan = json!({"hypothesis": "disk", "steps": [{"kind": "ask", "purpose": "may we clean logs?"}]});
        let v = agent::call(&s, &p, "set_incident_plan", &meta_plan).unwrap();
        assert_eq!(v["steps"][0]["judgment"]["verdict"], "approval");
        let e = respond::guard_execute(&s, &p, &json!({"book": "clean", "host": "web-1"})).unwrap_err();
        assert!(format!("{e:?}").contains("not in your plan"), "{e:?}");
        let asked = respond::request_approval(&s, &p, &json!({"step": 1, "note": "logs are 40 GB"})).unwrap();
        let ask_id = asked["ask_id"].as_i64().unwrap();
        let ask = crate::ask::load(&s, ask_id).unwrap().unwrap();
        assert_eq!(ask.requester, "mcp:boss_ai");
        assert!(respond::request_approval(&s, &p, &json!({"step": 1})).unwrap()["note"] == "already asked");
        // Stopped by a person: the token's principal is refused from now on.
        respond::stop(&s, &admin, agent_inc).unwrap();
        assert!(agent::agent_principal(&s, run_id, "mcp:boss_ai", agent_inc).is_err());
        s.store.set_setting(agent::ENABLED_KEY, "false", "boss", 1).unwrap();
    }
}
