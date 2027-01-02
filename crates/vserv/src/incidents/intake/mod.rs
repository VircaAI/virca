// SPDX-License-Identifier: AGPL-3.0-only

//! Intake: how events get in, and nothing else.
//!
//! A channel turns whatever it receives into an [`Event`] (source, channel, time, content type,
//! meta, body bytes) and hands it to [`enqueue`]: one path for size, rate and queue limits and the
//! queue in `event_in` (group commit). Everything after the queue - adapter -> alert -> incident ->
//! rules -> actions - never sees the channel, only the `channel` label on the alerts.
//!
//! Channels: the webhook ([`webhook`]) and the built-in `actionbook` source ([`book`]), which turns
//! info/warn/fatal lines of books running on hosts into events. A new channel (polling an API, a message
//! queue, syslog, mail, an agent push) adds a module here that authenticates and builds Events,
//! keeps its own config in `event_channel_<name>`, and answers [`create_channel`] /
//! [`describe_channel`] for the source API. Adapters, clusters and the incident agent do not change.

pub mod book;
pub mod watcher;
pub mod webhook;

use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

use rusqlite::{params, Connection};
use serde_json::Value;

use super::{source, stats, store, Store, STORE};

/// Channels this build can take events from.
pub const CHANNELS: &[&str] = &["webhook"];

/// One received event, as a channel hands it over. `meta` is channel information worth keeping
/// for display (never secrets such as tokens or signatures).
#[derive(Debug, Clone)]
pub struct Event {
    pub source: String,
    pub channel: String,
    pub received_ms: i64,
    pub content_type: String,
    pub meta: Value,
    pub body: Vec<u8>,
}

/// Why an event was not queued; each channel answers its sender in its own way.
#[derive(Debug)]
pub enum Refused {
    /// The source does not exist, is revoked, or is not set up for this channel.
    UnknownSource,
    TooLarge {
        max_kb: usize,
    },
    /// Over the source's rate; retry after this many seconds.
    Rate {
        retry_after: u64,
    },
    /// The queue holds event.queue.max events waiting.
    QueueFull,
    Store(String),
}

/// Checks the generic limits and queues the event. The channel has already authenticated it.
pub async fn enqueue(ev: Event) -> Result<(), Refused> {
    let st = store().map_err(|_| Refused::Store("incidents are not initialized".into()))?;
    let c = &st.conf;
    if ev.body.len() > c.body_max_kb * 1024 {
        return Err(Refused::TooLarge { max_kb: c.body_max_kb });
    }
    let src = {
        let db = st.db.lock().unwrap();
        source(&db, &ev.source).map_err(|e| Refused::Store(e.to_string()))?
    };
    let Some(src) = src.filter(|s| s.channel == ev.channel) else { return Err(Refused::UnknownSource) };
    let ov = &src.overrides;
    if let Err(wait) =
        take(&ev.source, ov.rate_per_sec.unwrap_or(c.rate_per_sec), ov.rate_burst.unwrap_or(c.rate_burst))
    {
        stats().rejected_rate.fetch_add(1, Ordering::Relaxed);
        return Err(Refused::Rate { retry_after: wait });
    }
    let queued: i64 =
        st.db.lock().unwrap().query_row("SELECT COUNT(*) FROM event_in WHERE dead=0", [], |r| r.get(0)).unwrap_or(0);
    if queued >= c.queue_max {
        stats().rejected_full.fetch_add(1, Ordering::Relaxed);
        return Err(Refused::QueueFull);
    }
    let res = match writer() {
        Some(tx) => {
            let (done, wait) = tokio::sync::oneshot::channel();
            if tx.send(Job { ev, done }).await.is_err() {
                Err("writer stopped".to_string())
            } else {
                wait.await.unwrap_or_else(|_| Err("writer stopped".into()))
            }
        }
        None => write_batch(st, std::slice::from_ref(&ev)),
    };
    res.map_err(Refused::Store)
}

// ---- rate ----------------------------------------------------------------------------------------

struct Bucket {
    tokens: f64,
    at: Instant,
}

static BUCKETS: OnceLock<Mutex<HashMap<String, Bucket>>> = OnceLock::new();

/// Token bucket per source. Err(seconds to wait) when empty.
pub(super) fn take(name: &str, per_sec: f64, burst: f64) -> Result<(), u64> {
    let mut m = BUCKETS.get_or_init(Default::default).lock().unwrap();
    let now = Instant::now();
    let b = m.entry(name.to_string()).or_insert(Bucket { tokens: burst, at: now });
    b.tokens = (b.tokens + now.duration_since(b.at).as_secs_f64() * per_sec).min(burst);
    b.at = now;
    if b.tokens >= 1.0 {
        b.tokens -= 1.0;
        Ok(())
    } else {
        Err(((1.0 - b.tokens) / per_sec).ceil().max(1.0) as u64)
    }
}

// ---- queue writer (group commit) ---------------------------------------------------------------

struct Job {
    ev: Event,
    done: tokio::sync::oneshot::Sender<Result<(), String>>,
}

/// The writer's channel; replaced when the writer is restarted.
static WRITER: OnceLock<Mutex<Option<tokio::sync::mpsc::Sender<Job>>>> = OnceLock::new();
const WRITER_CAP: usize = 4096;

fn writer() -> Option<tokio::sync::mpsc::Sender<Job>> {
    WRITER.get().and_then(|w| w.lock().unwrap().clone())
}

/// Starts the writer that commits queued events together every `event.commit.ms`, under the
/// pipeline supervisor: a writer that stops is started again with a fresh channel.
pub(super) fn spawn_writer() {
    let Some(st) = STORE.get() else { return };
    let commit = std::time::Duration::from_millis(st.conf.commit_ms);
    super::health::supervise("writer", move || {
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Job>(WRITER_CAP);
        *WRITER.get_or_init(Default::default).lock().unwrap() = Some(tx);
        async move {
            while let Some(first) = rx.recv().await {
                let started = Instant::now();
                let at = virca_proto::now_ms();
                let mut jobs = vec![first];
                let until = tokio::time::Instant::now() + commit;
                while let Ok(Some(j)) = tokio::time::timeout_at(until, rx.recv()).await {
                    jobs.push(j);
                }
                super::health::writer_fill(rx.len(), WRITER_CAP);
                let events: Vec<Event> = jobs.iter().map(|j| j.ev.clone()).collect();
                let n = events.len() as u64;
                let res =
                    tokio::task::spawn_blocking(move || write_batch(STORE.get().expect("incidents store"), &events))
                        .await
                        .unwrap_or_else(|e| Err(e.to_string()));
                super::health::record(
                    "writer",
                    at,
                    started.elapsed().as_millis() as u64,
                    n,
                    res.as_ref().err().map(String::as_str),
                );
                for j in jobs {
                    let _ = j.done.send(res.clone());
                }
            }
        }
    });
}

/// One transaction for a batch of events.
pub(super) fn write_batch(st: &Store, events: &[Event]) -> Result<(), String> {
    let mut db = st.db.lock().unwrap();
    let tx = db.transaction().map_err(|e| e.to_string())?;
    for e in events {
        // One delivered before counts as queued, whether or not it was processed meanwhile.
        if let Some(key) = watcher::delivery_key(e) {
            let new = tx
                .execute("INSERT OR IGNORE INTO watcher_seen (key, at_ms) VALUES (?1,?2)", params![key, e.received_ms])
                .map_err(|e| e.to_string())?;
            if new == 0 {
                continue;
            }
        }
        tx.execute(
            "INSERT INTO event_in (source, channel, received_ms, content_type, meta, raw) VALUES (?1,?2,?3,?4,?5,?6)",
            params![e.source, e.channel, e.received_ms, e.content_type, e.meta.to_string(), e.body],
        )
        .map_err(|e| e.to_string())?;
        tx.execute("UPDATE event_source SET last_ms=?2 WHERE name=?1", params![e.source, e.received_ms])
            .map_err(|e| e.to_string())?;
    }
    tx.commit().map_err(|e| e.to_string())
}

// ---- channel config, for the source API ---------------------------------------------------------

/// Sets up a new source's channel from its `config` object; returns what to show the person once
/// (for the webhook: URL and token).
pub(super) fn create_channel(db: &Connection, channel: &str, source: &str, config: &Value) -> Result<Value, String> {
    match channel {
        "webhook" => webhook::create(db, source, config),
        other => Err(format!("channel {other} is not available yet (channels: {})", CHANNELS.join(", "))),
    }
}

/// A new token for a source's channel (shown once); the old one stops working at once.
pub(super) fn reissue_channel(db: &Connection, channel: &str, source: &str) -> Result<Value, String> {
    match channel {
        "webhook" => webhook::reissue(db, source),
        other => Err(format!("{other} has no token to issue")),
    }
}

/// What a source's channel looks like now, without secrets (for source lists).
pub(super) fn describe_channel(db: &Connection, channel: &str, source: &str) -> Value {
    match channel {
        "webhook" => webhook::describe(db, source),
        book::SOURCE => serde_json::json!({"built_in": "info(), warn() and fatal() in ActionBooks running on hosts"}),
        watcher::SOURCE => serde_json::json!({"built_in": "warning and critical findings of AI schedules (watchers)"}),
        _ => Value::Null,
    }
}

/// Removes a source's channel config (before a revoked name is used again).
/// Sets (`Some`) or clears (`None`) a source channel's HMAC secret; it is never read back.
pub(super) fn set_channel_secret(
    db: &Connection,
    channel: &str,
    source: &str,
    secret: Option<&str>,
) -> Result<(), String> {
    match channel {
        "webhook" => webhook::set_secret(db, source, secret),
        other => Err(format!("{other} has no secret")),
    }
}

pub(super) fn drop_channel(db: &Connection, source: &str) {
    let _ = webhook::drop(db, source);
}
