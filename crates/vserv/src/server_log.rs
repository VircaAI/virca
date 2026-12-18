// SPDX-License-Identifier: AGPL-3.0-only

//! Server Log: the program logs of VSERV (`vserv.log.<date>` in log.dir, read here) and of one
//! VGENT (`vgent.log.<date>` on its host, read there through `log.request` / `log.response`).
//! Newest line first; Older pages walk back into earlier days. Admins (`log.read`) only.

use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Path, Query, State as AxState};
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use virca_log::reader::{self, LogQuery};
use virca_proto::{kind, msg, now_ms};

use crate::api::{err, ApiResult, Auth};
use crate::registry::State;

const WAIT: Duration = Duration::from_secs(15);

/// One person's host log reads: one runs at a time, one more may wait for it, the rest are refused.
/// Different people do not limit each other.
#[derive(Default)]
struct UserReads {
    running: tokio::sync::Mutex<()>,
    /// Reads running or waiting.
    queued: std::sync::atomic::AtomicUsize,
}

fn user_reads(who: &str) -> Arc<UserReads> {
    static USERS: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<String, Arc<UserReads>>>> =
        std::sync::OnceLock::new();
    let mut m = USERS.get_or_init(Default::default).lock().unwrap();
    // Drop people with nothing running or waiting, so the table stays small.
    m.retain(|_, r| Arc::strong_count(r) > 1);
    m.entry(who.to_string()).or_default().clone()
}

/// Leaves the per-person count when the read ends, however it ends.
struct Queued(Arc<UserReads>);

impl Drop for Queued {
    fn drop(&mut self) {
        self.0.queued.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// `GET /api/server-log` and `GET /api/hosts/:id/log`: log lines, newest first.
#[derive(Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct ServerLogPage {
    pub lines: Vec<ServerLogLine>,
    /// An older page exists: fetch it with `cursor` = `next_cursor`.
    pub has_more: bool,
    pub next_cursor: Option<String>,
    /// The size or time limit of one request stopped the scan; `next_cursor` continues it.
    pub partial: bool,
    /// Daily files present, newest first.
    pub files: Vec<String>,
}

#[derive(Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct ServerLogLine {
    /// The day file the line is in (YYYY-MM-DD).
    pub file: String,
    /// Epoch ms, whether the file was written in UTC or local time; null for a continuation line.
    pub time_ms: Option<i64>,
    /// ERROR | WARN | INFO | DEBUG | TRACE, or "" for a continuation line.
    pub level: String,
    pub target: String,
    pub text: String,
}

fn page(v: serde_json::Value) -> ApiResult<ServerLogPage> {
    serde_json::from_value(v).map_err(|e| err(StatusCode::BAD_GATEWAY, format!("unreadable log page: {e}")))
}

/// VSERV's own log.
pub fn own(s: &State, q: &LogQuery) -> ApiResult<ServerLogPage> {
    let p = reader::read(&s.settings.log_dir, "vserv", q).map_err(|e| err(StatusCode::BAD_REQUEST, e.to_string()))?;
    page(serde_json::to_value(p).unwrap_or_default())
}

/// One VGENT's log, asked from its host and waited for.
pub async fn of_host(s: &State, who: &str, host: &str, q: &LogQuery) -> ApiResult<ServerLogPage> {
    let mine = user_reads(who);
    if mine.queued.fetch_add(1, std::sync::atomic::Ordering::SeqCst) >= 2 {
        mine.queued.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        return Err(err(
            StatusCode::TOO_MANY_REQUESTS,
            "your previous log reads are still running; try again when they finish",
        ));
    }
    let _queued = Queued(mine.clone());
    let _running = tokio::time::timeout(WAIT, mine.running.lock())
        .await
        .map_err(|_| err(StatusCode::TOO_MANY_REQUESTS, "your previous log read is still running"))?;
    let h = crate::exec::resolve_host(s, host)?.ok_or_else(|| err(StatusCode::NOT_FOUND, format!("no host {host}")))?;
    if h.state != "accepted" {
        return Err(err(StatusCode::CONFLICT, "host is not accepted"));
    }
    let tx =
        s.sender(&h.virca_id).ok_or_else(|| err(StatusCode::CONFLICT, format!("{} is not connected", h.hostname)))?;
    struct Pending<'a>(&'a State, String);
    impl Drop for Pending<'_> {
        fn drop(&mut self) {
            self.0.log_reads.lock().unwrap().remove(&self.1);
        }
    }
    let id = uuid::Uuid::new_v4().to_string();
    let (done, wait) = tokio::sync::oneshot::channel();
    s.log_reads.lock().unwrap().insert(id.clone(), (h.virca_id.clone(), done));
    let _pending = Pending(s, id.clone());
    let req = msg::LogRequest { q: q.q.clone(), level: q.level.clone(), limit: q.limit, cursor: q.cursor.clone() };
    let env = virca_proto::envelope(kind::LOG_REQUEST, id, String::new(), &req)
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    if tx.send(Ok(env)).await.is_err() {
        return Err(err(StatusCode::CONFLICT, "host disconnected"));
    }
    if q.cursor.is_empty() {
        s.store.audit(who, "host.log.read", &h.virca_id, &h.hostname, now_ms());
    }
    let r = match tokio::time::timeout(WAIT, wait).await {
        Ok(Ok(r)) => r,
        _ => {
            return Err(err(
                StatusCode::GATEWAY_TIMEOUT,
                format!("{} did not answer within {}s", h.hostname, WAIT.as_secs()),
            ))
        }
    };
    if !r.ok {
        return Err(err(StatusCode::BAD_GATEWAY, format!("{}: {}", h.hostname, r.error)));
    }
    page(r.page)
}

type S = AxState<Arc<State>>;

pub fn routes() -> Router<Arc<State>> {
    Router::new()
        .route(
            "/api/server-log",
            get(|AxState(s): S, a: Auth, Query(q): Query<LogQuery>| async move {
                a.need("log.read")?;
                own(&s, &q).map(Json)
            }),
        )
        .route(
            "/api/hosts/:id/log",
            get(|AxState(s): S, a: Auth, Path(id): Path<String>, Query(q): Query<LogQuery>| async move {
                a.need("log.read")?;
                of_host(&s, &a.user.username, &id, &q).await.map(Json)
            }),
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn one_person_runs_one_read_and_queues_one_more() {
        let a = user_reads("limit-test-a");
        let held = a.running.lock().await;
        a.queued.fetch_add(1, std::sync::atomic::Ordering::SeqCst); // the read that holds it
        let st = State::for_test();
        let q = LogQuery::default();
        // A second read from the same person waits; a third is refused at once.
        let second = of_host(&st, "limit-test-a", "nohost", &q);
        tokio::pin!(second);
        assert!(tokio::time::timeout(Duration::from_millis(50), &mut second).await.is_err(), "second waits");
        let third = of_host(&st, "limit-test-a", "nohost", &q).await;
        assert_eq!(third.err().map(|e| e.0), Some(StatusCode::TOO_MANY_REQUESTS));
        // Someone else is not held up by it (they get as far as the host lookup).
        let other = of_host(&st, "limit-test-b", "nohost", &q).await;
        assert_eq!(other.err().map(|e| e.0), Some(StatusCode::NOT_FOUND));
        drop(held);
        a.queued.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(second.await.err().map(|e| e.0), Some(StatusCode::NOT_FOUND));
        assert_eq!(a.queued.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[test]
    fn reads_own_log_into_the_api_shape() {
        let dir = std::env::temp_dir().join(format!("vserv-serverlog-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("vserv.log.2026-12-17"), "2026-12-17T00:00:00Z  WARN conn: slow\n").unwrap();
        let mut st = State::for_test();
        st.settings.log_dir = dir.clone();
        let p = own(&st, &LogQuery::default()).unwrap();
        assert_eq!((p.lines.len(), p.lines[0].level.as_str(), p.files.len()), (1, "WARN", 1));
        crate::ts_bindings::assert_shape(&json!(p), "ServerLogPage");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
