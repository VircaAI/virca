// SPDX-License-Identifier: AGPL-3.0-only
//! Conversation affinity: with two or more VPILOTs, one conversation always goes to the same
//! VPILOT, because each keeps its own conversations (Web chat threads and runs, an Ask's
//! checkpoint, an incident group key's session).
//!
//! Keys: `thread:<id>` (a Web chat thread; `run:<id>` follows its runs), `ask:<id>` (an Ask's runs,
//! waits and resumes) and `incident:<group key>` (the incident AI session). The first call picks a
//! VPILOT round robin and records it; later calls with the key go there. When the recorded VPILOT
//! is disabled, removed, unreachable or busy, another one is picked and recorded, the move is
//! logged and audited (`vpilot.affinity.moved`), and the caller hands over what VSERV knows.
//! Entries expire with their session ([`purge`]); an Ask's goes when the Ask closes.

use rusqlite::params;
use virca_proto::now_ms;
use vpilot::client::CallError;

use crate::registry::State;

pub const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS vpilot_affinity (
  key         TEXT PRIMARY KEY,           -- thread:<id> | run:<id> | ask:<id> | incident:<group key>
  vpilot      TEXT NOT NULL,              -- the VPILOT's name (vpilot_node)
  alias       TEXT NOT NULL DEFAULT '',   -- a moved chat thread's id on the new VPILOT
  last_ms     INTEGER NOT NULL,
  expires_ms  INTEGER NOT NULL            -- 0: until removed (an Ask until it closes)
);
CREATE INDEX IF NOT EXISTS vpilot_affinity_vpilot ON vpilot_affinity(vpilot);
";

/// How long a chat thread and its runs stay with their VPILOT after the last call.
pub const THREAD_TTL_MS: i64 = 30 * 86_400_000;

/// The recorded VPILOT (and alias) of a key, when it has not expired.
pub fn get(s: &State, key: &str) -> Option<(String, String)> {
    let now = now_ms();
    s.store
        .db
        .lock()
        .unwrap()
        .query_row(
            "SELECT vpilot, alias FROM vpilot_affinity WHERE key=?1 AND (expires_ms=0 OR expires_ms>?2)",
            params![key, now],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .ok()
}

/// Records (or renews) where a key's conversation lives. `ttl_ms` 0 keeps it until [`forget`].
pub fn record(s: &State, key: &str, vpilot: &str, alias: &str, ttl_ms: i64) {
    let now = now_ms();
    let expires = if ttl_ms > 0 { now + ttl_ms } else { 0 };
    let _ = s.store.db.lock().unwrap().execute(
        "INSERT INTO vpilot_affinity (key, vpilot, alias, last_ms, expires_ms) VALUES (?1,?2,?3,?4,?5)
         ON CONFLICT(key) DO UPDATE SET vpilot=?2, alias=?3, last_ms=?4, expires_ms=?5",
        params![key, vpilot, alias, now, expires],
    );
}

#[cfg_attr(not(test), allow(dead_code))]
pub fn forget(s: &State, key: &str) {
    let _ = s.store.db.lock().unwrap().execute("DELETE FROM vpilot_affinity WHERE key=?1", [key]);
}

/// Drops expired entries, and those of Asks closed for a week (a reopened Ask within that time
/// goes back to the VPILOT that keeps its conversation).
pub fn purge(s: &State, now: i64) -> usize {
    let db = s.store.db.lock().unwrap();
    let a = db.execute("DELETE FROM vpilot_affinity WHERE expires_ms>0 AND expires_ms<=?1", [now]).unwrap_or(0);
    let b = db
        .execute(
            "DELETE FROM vpilot_affinity WHERE key LIKE 'ask:%' AND CAST(substr(key, 5) AS INTEGER) IN
               (SELECT id FROM ask WHERE status IN ('done','failed','rejected') AND last_ms < ?1)",
            [now - 7 * 86_400_000],
        )
        .unwrap_or(0);
    a + b
}

/// Starts the hourly purge.
pub fn spawn(s: std::sync::Arc<State>) {
    tokio::spawn(async move {
        let mut t = tokio::time::interval(std::time::Duration::from_secs(3600));
        loop {
            t.tick().await;
            purge(&s, now_ms());
        }
    });
}

/// Sticky sessions per VPILOT (live entries, run keys left out: they follow their thread).
pub fn counts(s: &State) -> std::collections::BTreeMap<String, i64> {
    let now = now_ms();
    let db = s.store.db.lock().unwrap();
    let Ok(mut q) = db.prepare(
        "SELECT vpilot, COUNT(*) FROM vpilot_affinity WHERE key NOT LIKE 'run:%' AND (expires_ms=0 OR expires_ms>?1) GROUP BY vpilot",
    ) else {
        return Default::default();
    };
    q.query_map([now], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))
        .map(|it| it.flatten().collect())
        .unwrap_or_default()
}

/// Where one keyed call went.
pub struct Routed {
    pub answer: Result<String, CallError>,
    /// The VPILOT that answered (or was last tried).
    pub vpilot: String,
    /// Set when the conversation moved: the VPILOT it was on.
    #[cfg_attr(not(test), allow(dead_code))]
    pub moved_from: Option<String>,
}

fn unavailable(r: &Result<String, CallError>) -> bool {
    matches!(r, Err(CallError::Unavailable(_) | CallError::Busy))
}

/// Logs and audits a conversation that moved to another VPILOT.
pub fn moved(s: &State, key: &str, from: &str, to: &str) {
    tracing::warn!(target: "pilot", %key, %from, %to, "conversation moved to another VPILOT");
    s.store.audit("system", "vpilot.affinity.moved", key, &format!("{from} -> {to}"), now_ms());
}

/// One call for `key`: to its recorded VPILOT, else (none yet, or it is gone, down or busy) to the
/// next one round robin, which is then recorded. `ttl_ms` as in [`record`].
pub async fn call(
    s: &State,
    key: &str,
    ttl_ms: i64,
    method: &str,
    body: String,
    timeout: Option<std::time::Duration>,
) -> Routed {
    call_or_hand_over(s, key, ttl_ms, method, body, None, timeout).await
}

/// As [`call`], with the body to send instead when the conversation moves from a VPILOT that is
/// gone: the same request plus what VSERV knows of the conversation so far.
pub async fn call_or_hand_over(
    s: &State,
    key: &str,
    ttl_ms: i64,
    method: &str,
    body: String,
    handover: Option<String>,
    timeout: Option<std::time::Duration>,
) -> Routed {
    let pool = match crate::pilot_host::pool(s) {
        Ok(p) => p.clone(),
        Err(e) => return Routed { answer: Err(CallError::Unavailable(e)), vpilot: String::new(), moved_from: None },
    };
    let had = get(s, key);
    let mut exclude = None;
    if let Some((owner, alias)) = &had {
        match pool.call_on(owner, method, body.clone(), timeout).await {
            Some(r) if !unavailable(&r) => {
                record(s, key, owner, alias, ttl_ms);
                return Routed { answer: r, vpilot: owner.clone(), moved_from: None };
            }
            Some(_) => exclude = Some(owner.clone()),
            None => {}
        }
    }
    let body = match (&had, handover) {
        (Some(_), Some(h)) => h,
        _ => body,
    };
    let (answer, name) = pool.call_pick(exclude.as_deref(), method, body, timeout).await;
    if answer.is_ok() || !unavailable(&answer) {
        record(s, key, &name, "", ttl_ms);
    }
    let moved_from = had.map(|(o, _)| o).filter(|o| *o != name && !name.is_empty());
    if let Some(from) = &moved_from {
        if !unavailable(&answer) {
            moved(s, key, from, &name);
        }
    }
    Routed { answer, vpilot: name, moved_from }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    /// A pool of two VPILOTs in this process, named a and b.
    pub(crate) fn two(s: &State) {
        let pool = s.pilot.get().unwrap();
        let app = || Arc::new(vpilot::app::App::new(Arc::new(vpilot::state::State::for_test()), 8));
        pool.replace(vec![
            ("a".into(), crate::pilot_host::Node::Local(app())),
            ("b".into(), crate::pilot_host::Node::Local(app())),
        ]);
    }

    async fn health(s: &State, key: &str) -> Routed {
        call(s, key, 60_000, virca_proto::pilot::method::HEALTH, "{}".into(), None).await
    }

    #[tokio::test]
    async fn one_key_stays_on_one_vpilot_and_another_key_can_go_to_the_other() {
        let s = State::for_test();
        two(&s);
        let first = health(&s, "thread:t1").await;
        assert!(first.answer.is_ok());
        for _ in 0..4 {
            assert_eq!(health(&s, "thread:t1").await.vpilot, first.vpilot, "sticky");
        }
        let other = health(&s, "thread:t2").await;
        assert_ne!(other.vpilot, first.vpilot, "round robin for a new key");
        let c = counts(&s);
        assert_eq!((c.get("a"), c.get("b")), (Some(&1), Some(&1)));
    }

    #[tokio::test]
    async fn a_conversation_moves_when_its_vpilot_is_gone_and_the_move_is_audited() {
        let s = State::for_test();
        two(&s);
        let first = health(&s, "ask:7").await.vpilot;
        // Its VPILOT disabled (left out of the pool): the next call goes to the other and records it.
        let pool = s.pilot.get().unwrap();
        let keep: Vec<(String, crate::pilot_host::Node)> = vec![(
            if first == "a" { "b" } else { "a" }.into(),
            crate::pilot_host::Node::Local(Arc::new(vpilot::app::App::new(
                Arc::new(vpilot::state::State::for_test()),
                8,
            ))),
        )];
        pool.replace(keep);
        let r = health(&s, "ask:7").await;
        assert_eq!(r.moved_from.as_deref(), Some(first.as_str()));
        assert_ne!(r.vpilot, first);
        assert_eq!(get(&s, "ask:7").unwrap().0, r.vpilot, "re-recorded");
        let audited: String = s
            .store
            .db
            .lock()
            .unwrap()
            .query_row("SELECT detail FROM audit_log WHERE action='vpilot.affinity.moved'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(audited, format!("{first} -> {}", r.vpilot));
    }

    #[test]
    fn entries_expire_and_closed_asks_are_forgotten() {
        let s = State::for_test();
        record(&s, "incident:web1", "a", "", 1);
        record(&s, "ask:3", "b", "", 0);
        std::thread::sleep(std::time::Duration::from_millis(5));
        assert!(get(&s, "incident:web1").is_none(), "expired with its session");
        assert_eq!(purge(&s, now_ms()), 1);
        assert!(get(&s, "ask:3").is_some(), "an Ask's stays until it closes");
        forget(&s, "ask:3");
        assert!(get(&s, "ask:3").is_none());
    }

    /// A chat thread: its posts go to the VPILOT that made it; with that one gone, the next post
    /// starts the conversation again on the other under the same id, says so, and is audited.
    #[tokio::test]
    async fn a_chat_thread_stays_on_its_vpilot_and_moves_with_a_note() {
        crate::secrets::init_for_test();
        let s = Arc::new(State::for_test());
        s.store.create_user("kim", "x", "operator", 0).unwrap();
        let kim = crate::api_ops::Principal::for_test(&s, "kim", "operator", false);
        two(&s);
        let m = virca_proto::pilot::method::THREAD_CREATE;
        let t = crate::ai::threads::forward(&s, &kim, m, "", serde_json::json!({"title": "disk"})).await.unwrap();
        let id = t["thread"]["id"].as_str().unwrap().to_string();
        let owner = get(&s, &format!("thread:{id}")).unwrap().0;
        // Posts wait for the thread's previous run to end (no model here: it ends at once).
        let post = |text: &'static str| {
            let s = s.clone();
            let kim = kim.clone();
            let id = id.clone();
            async move {
                for _ in 0..50 {
                    match crate::ai::threads::post_message(&s, &kim, &id, serde_json::json!({"text": text})).await {
                        Err(e) if e.0 == axum::http::StatusCode::CONFLICT => {
                            tokio::time::sleep(std::time::Duration::from_millis(50)).await
                        }
                        r => return r,
                    }
                }
                panic!("the previous run never ended")
            }
        };
        for _ in 0..2 {
            let r = post("hi").await;
            assert!(r.is_ok(), "{r:?}");
            assert_eq!(get(&s, &format!("thread:{id}")).unwrap().0, owner, "the same VPILOT");
        }
        let runs: Vec<String> = {
            let db = s.store.db.lock().unwrap();
            let mut q = db.prepare("SELECT vpilot FROM vpilot_affinity WHERE key LIKE 'run:%'").unwrap();
            q.query_map([], |r| r.get(0)).unwrap().flatten().collect()
        };
        assert_eq!(runs.len(), 2);
        assert!(runs.iter().all(|r| *r == owner), "its runs follow the thread");
        // A second thread can land on the other VPILOT; the list shows both.
        let t2 = crate::ai::threads::forward(&s, &kim, m, "", serde_json::json!({"title": "cpu"})).await.unwrap();
        let id2 = t2["thread"]["id"].as_str().unwrap().to_string();
        assert_ne!(get(&s, &format!("thread:{id2}")).unwrap().0, owner);
        let list =
            crate::ai::threads::forward(&s, &kim, virca_proto::pilot::method::THREAD_LIST, "", serde_json::Value::Null)
                .await
                .unwrap();
        let ids: Vec<&str> = list["threads"].as_array().unwrap().iter().filter_map(|t| t["id"].as_str()).collect();
        assert!(ids.contains(&id.as_str()) && ids.contains(&id2.as_str()), "{ids:?}");
        // The owner disabled: the next post moves, with the note, kept under the same id.
        let pool = s.pilot.get().unwrap();
        let rest: Vec<(String, crate::pilot_host::Node)> = pool
            .snapshot()
            .iter()
            .filter(|n| n.name != owner)
            .map(|n| match &n.node {
                crate::pilot_host::Node::Local(app) => (n.name.clone(), crate::pilot_host::Node::Local(app.clone())),
                crate::pilot_host::Node::Remote(_) => unreachable!(),
            })
            .collect();
        pool.replace(rest);
        let r = post("again").await.unwrap();
        assert_eq!(r["moved"], serde_json::json!(true));
        let (now_on, alias) = get(&s, &format!("thread:{id}")).unwrap();
        assert_ne!(now_on, owner);
        assert!(!alias.is_empty());
        let g =
            crate::ai::threads::forward(&s, &kim, virca_proto::pilot::method::THREAD_GET, &id, serde_json::Value::Null)
                .await
                .unwrap();
        assert_eq!(g["thread"]["id"], serde_json::json!(id), "the person keeps the id");
        assert!(g.to_string().contains("Continued on another VPILOT"), "{g}");
        let moved: i64 = s
            .store
            .db
            .lock()
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM audit_log WHERE action='vpilot.affinity.moved' AND target=?1",
                [format!("thread:{id}")],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(moved, 1);
        assert_eq!(counts(&s).get(&now_on).copied(), Some(2));
    }
}
