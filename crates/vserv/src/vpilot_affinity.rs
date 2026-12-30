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
    record_for(s, key, vpilot, alias, ttl_ms, None);
}

/// An Ask run and the conversation generation it started in.
#[derive(Debug, Clone, Copy)]
pub struct AskRun {
    pub ask_id: i64,
    pub run_id: i64,
    pub checkpoint_gen: i64,
}

/// [`record`], for an Ask run's answer only while that run is still the request's newest and the
/// conversation has not started over: a late answer of a superseded run moves nothing back. False
/// when nothing was written.
fn record_for(s: &State, key: &str, vpilot: &str, alias: &str, ttl_ms: i64, run: Option<AskRun>) -> bool {
    let now = now_ms();
    let expires = if ttl_ms > 0 { now + ttl_ms } else { 0 };
    let (ask_id, run_id, checkpoint_gen) =
        run.map_or((None, None, None), |r| (Some(r.ask_id), Some(r.run_id), Some(r.checkpoint_gen)));
    let n = s.store.db.lock().unwrap().execute(
        "INSERT INTO vpilot_affinity (key, vpilot, alias, last_ms, expires_ms)
         SELECT ?1,?2,?3,?4,?5 WHERE ?6 IS NULL
            OR (?7 = (SELECT MAX(id) FROM ask_run WHERE ask_id=?6)
                AND EXISTS (SELECT 1 FROM ask WHERE id=?6 AND checkpoint_gen=?8))
         ON CONFLICT(key) DO UPDATE SET vpilot=?2, alias=?3, last_ms=?4, expires_ms=?5",
        params![key, vpilot, alias, now, expires, ask_id, run_id, checkpoint_gen],
    );
    n.is_ok_and(|n| n > 0)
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

/// Whether that VPILOT did not take the call: down, busy, or too old to know the method.
fn unavailable(r: &Result<String, CallError>) -> bool {
    matches!(
        r,
        Err(CallError::Unavailable(_) | CallError::Busy | CallError::Failed { code: tonic::Code::Unimplemented, .. })
    )
}

fn too_old(r: &Result<String, CallError>) -> bool {
    matches!(r, Err(CallError::Failed { code: tonic::Code::Unimplemented, .. }))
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
    route(s, key, ttl_ms, method, body, handover, timeout, None).await
}

/// [`call_or_hand_over`] for one run of an Ask (key `ask:<id>`, kept until the Ask closes). The run
/// lasts as long as the call, so what it answers is recorded only if nothing superseded it.
pub async fn call_for_ask_run(s: &State, run: AskRun, method: &str, body: String, handover: Option<String>) -> Routed {
    route(s, &format!("ask:{}", run.ask_id), 0, method, body, handover, None, Some(run)).await
}

#[allow(clippy::too_many_arguments)]
async fn route(
    s: &State,
    key: &str,
    ttl_ms: i64,
    method: &str,
    body: String,
    handover: Option<String>,
    timeout: Option<std::time::Duration>,
    run: Option<AskRun>,
) -> Routed {
    let pool = match crate::pilot_host::pool(s) {
        Ok(p) => p.clone(),
        Err(e) => return Routed { answer: Err(CallError::Unavailable(e)), vpilot: String::new(), moved_from: None },
    };
    let had = get(s, key);
    let mut exclude = None;
    // What its own VPILOT answered when it did not take the call.
    let mut owner_answer = None;
    if let Some((owner, alias)) = &had {
        match pool.call_on(owner, method, body.clone(), timeout).await {
            Some(r) if !unavailable(&r) => {
                record_for(s, key, owner, alias, ttl_ms, run);
                return Routed { answer: r, vpilot: owner.clone(), moved_from: None };
            }
            Some(r) => {
                exclude = Some(owner.clone());
                owner_answer = Some(r);
            }
            None => {}
        }
    }
    let body = match (&had, handover) {
        (Some(_), Some(h)) => h,
        _ => body,
    };
    let (mut answer, mut name) = pool.call_pick(exclude.as_deref(), method, body, timeout).await;
    match (owner_answer, exclude) {
        // There is no other VPILOT: what its own one answered stands.
        (Some(r), Some(owner)) if name.is_empty() => (answer, name) = (r, owner),
        // The others are too old for this and its own one is only down or busy: it may take it later.
        (Some(r), _) if too_old(&answer) && !too_old(&r) => answer = r,
        _ => {}
    }
    let recorded = !unavailable(&answer) && record_for(s, key, &name, "", ttl_ms, run);
    let moved_from = had.map(|(o, _)| o).filter(|o| *o != name && !name.is_empty());
    if let Some(from) = moved_from.as_ref().filter(|_| recorded) {
        moved(s, key, from, &name);
    }
    Routed { answer, vpilot: name, moved_from }
}

#[cfg(test)]
pub(crate) mod tests {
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

    /// A VPILOT whose first call answers only when released, and that is full for the rest.
    struct Slow {
        started: tokio::sync::mpsc::UnboundedSender<()>,
        release: std::sync::Mutex<Option<tokio::sync::oneshot::Receiver<()>>>,
    }

    impl vpilot::server::Handler for Slow {
        fn call<'a>(
            &'a self,
            _: &'a str,
            _: &'a str,
        ) -> futures_util::future::BoxFuture<'a, Result<String, tonic::Status>> {
            Box::pin(async move {
                let release = self.release.lock().unwrap().take();
                let release = release.ok_or_else(|| tonic::Status::resource_exhausted("full"))?;
                self.started.send(()).unwrap();
                release.await.unwrap();
                Ok("{}".into())
            })
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_late_answer_of_a_superseded_ask_run_does_not_move_the_request_back() {
        use crate::pilot_host::tests::serve_fake;
        use virca_proto::pilot::method::RUN_ASK;
        let s = Arc::new(State::for_test());
        let sql = |q: &str| s.store.db.lock().unwrap().execute_batch(q).unwrap();
        sql("INSERT INTO ask (id, source, requester, text, payload, reply_to, dedup_key, status, created_ms, last_ms)
             VALUES (7, 'web', 'a', 't', 'null', '{}', '', 'claimed', 1, 1);
             INSERT INTO ask_run (id, ask_id, runner, started_ms) VALUES (1, 7, 'builtin', 1);");
        let (started, mut has_started) = tokio::sync::mpsc::unbounded_channel();
        let (release, held) = tokio::sync::oneshot::channel();
        let (a, _stop_a) = serve_fake(Arc::new(Slow { started, release: Some(held).into() })).await;
        // b has a release nobody waits for: it answers at once.
        let (now, at_once) = tokio::sync::oneshot::channel();
        now.send(()).unwrap();
        let (b_started, _b_log) = tokio::sync::mpsc::unbounded_channel();
        let (b, _stop_b) = serve_fake(Arc::new(Slow { started: b_started, release: Some(at_once).into() })).await;
        s.pilot.get().unwrap().replace(vec![("a".into(), a), ("b".into(), b)]);
        record(&s, "ask:7", "a", "", 0);
        let run = |run_id| AskRun { ask_id: 7, run_id, checkpoint_gen: 0 };

        let first = tokio::spawn({
            let s = s.clone();
            async move { call_for_ask_run(&s, run(1), RUN_ASK, "{}".into(), None).await }
        });
        has_started.recv().await.unwrap();
        // Its claim timed out: the next run takes the request and, a being full, goes to b.
        sql("INSERT INTO ask_run (id, ask_id, runner, started_ms) VALUES (2, 7, 'builtin', 2)");
        let second = call_for_ask_run(&s, run(2), RUN_ASK, "{}".into(), None).await;
        assert_eq!((second.vpilot.as_str(), get(&s, "ask:7").unwrap().0.as_str()), ("b", "b"));
        release.send(()).unwrap();
        let first = first.await.unwrap();
        assert!(first.answer.is_ok() && first.vpilot == "a", "{:?}", first.answer);
        assert_eq!(get(&s, "ask:7").unwrap().0, "b", "the superseded run answered last");

        // Nor does the newest run once the conversation started over.
        sql("UPDATE ask SET checkpoint_gen=1 WHERE id=7");
        record(&s, "ask:7", "gone", "", 0);
        call_for_ask_run(&s, run(2), RUN_ASK, "{}".into(), None).await;
        assert_eq!(get(&s, "ask:7").unwrap().0, "gone");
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
