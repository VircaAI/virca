// SPDX-License-Identifier: AGPL-3.0-only

//! The `watcher` channel: warning and critical findings of AI schedules (watchers) become events of
//! the built-in source `watcher` (native adapter), so they group with other alerts of the same host
//! into incidents and incident rules act on them. Only changes are sent: a new or worse finding
//! fires; one that was warning or worse and no longer is (gone, or down to a notice) is sent as
//! resolved. An admin may revoke the source to stop them.
//!
//! The events of a report are written to `watcher_outbox` with the report itself and delivered to
//! the queue from there, oldest first, so a full queue or a restart delays them and drops none. The
//! outbox row's id is the event's `obs_id` label: a resolve never closes a later firing.

use std::future::Future;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use rusqlite::params;
use serde_json::{json, Value};
use tokio::sync::{Mutex, Notify};
use virca_proto::now_ms;

use super::{enqueue, Event, Refused};
use crate::registry::State;
use crate::watch::{level_rank, Finding};

/// Built-in source and channel name; reserved, created at start.
pub const SOURCE: &str = "watcher";

/// How long a delivery the queue refused waits before it is tried again.
const RETRY: Duration = Duration::from_secs(5);

/// A finding becomes an alert from this level up.
fn alerts(f: &Finding) -> bool {
    level_rank(&f.severity) >= level_rank("warning")
}

/// The event body in the common (native) form.
pub fn body(schedule: &str, schedule_id: &str, ask_id: i64, f: &Finding, status: &str, at_ms: i64) -> Value {
    let summary: String = f.text.chars().take(1000).collect();
    json!({
        "name": format!("{schedule}: {}", f.key),
        "status": status,
        "severity": f.severity,
        "host": f.host,
        "service": schedule,
        "summary": summary,
        "starts_ms": at_ms,
        // The same problem seen by the same watcher is one alert.
        "fingerprint": format!("watcher|{schedule_id}|{}", f.key),
        "labels": {"schedule": schedule, "schedule_id": schedule_id, "key": f.key, "ask_id": ask_id.to_string()},
    })
}

/// What makes a delivery of one outbox event the same when it comes again: its `obs_id`, time,
/// finding and status. None for other sources and for events not from the outbox.
pub(super) fn delivery_key(e: &Event) -> Option<String> {
    if e.source != SOURCE {
        return None;
    }
    let body: Value = serde_json::from_slice(&e.body).ok()?;
    let obs_id = body["labels"]["obs_id"].as_str()?;
    let fingerprint = body["fingerprint"].as_str()?;
    let status = body["status"].as_str()?;
    Some(format!("{obs_id}|{}|{fingerprint}|{status}", body["starts_ms"].as_i64().unwrap_or(0)))
}

/// Gives every watcher alert of one window the newest `obs_id` among those that become the same
/// incident member (same group and fingerprint; the fingerprint alone does not tell hosts apart):
/// the window keeps one of them, whichever arrived last, and a later resolve is compared with its
/// label.
pub fn carry_newest_report<'a>(alerts: impl Iterator<Item = &'a mut virca_incident::Alert>) {
    let obs_id = |a: &virca_incident::Alert| a.labels.get("obs_id").and_then(|v| v.parse::<i64>().ok());
    let alerts: Vec<_> = alerts.filter(|a| a.source == SOURCE).collect();
    let member = |a: &virca_incident::Alert| (a.group_key.clone(), a.fingerprint.clone());
    let mut newest: std::collections::HashMap<(String, String), i64> = Default::default();
    for a in &alerts {
        if let Some(id) = obs_id(a) {
            let e = newest.entry(member(a)).or_insert(id);
            *e = (*e).max(id);
        }
    }
    for a in alerts {
        if let Some(id) = newest.get(&member(a)) {
            a.labels.insert("obs_id".into(), id.to_string());
        }
    }
}

/// The events between what a watcher reported before and what it reports now.
pub fn bodies(
    schedule: &str,
    schedule_id: &str,
    ask_id: i64,
    before: &[Finding],
    after: &[Finding],
    at_ms: i64,
) -> Vec<Value> {
    let was = |key: &str| before.iter().find(|f| f.key == key);
    let is_alerting = |key: &str| after.iter().any(|f| f.key == key && alerts(f));
    let fired = after
        .iter()
        .filter(|f| alerts(f) && was(&f.key).is_none_or(|b| level_rank(&f.severity) > level_rank(&b.severity)))
        .map(|f| body(schedule, schedule_id, ask_id, f, "firing", at_ms));
    let resolved = before
        .iter()
        .filter(|f| alerts(f) && !is_alerting(&f.key))
        .map(|f| body(schedule, schedule_id, ask_id, f, "resolved", at_ms));
    fired.chain(resolved).collect()
}

fn notify() -> &'static Notify {
    static NOTIFY: OnceLock<Notify> = OnceLock::new();
    NOTIFY.get_or_init(Notify::new)
}

/// Tells the delivery loop that the outbox has new events.
pub fn wake() {
    notify().notify_one();
}

/// Delivers the outbox from now on: when woken, and again after a while for refused events.
pub fn spawn(s: Arc<State>) {
    tokio::spawn(async move {
        loop {
            drain_with(&s, enqueue).await;
            tokio::select! {
                _ = notify().notified() => {}
                _ = tokio::time::sleep(RETRY) => {}
            }
        }
    });
}

/// Hands the outbox to `queue`, oldest first. An event leaves it once queued, or when it never can
/// be (the source was revoked, the event is over the size limit). Any other refusal stops here, so
/// later events never overtake it.
pub(crate) async fn drain_with<F, Fut>(s: &State, queue: F)
where
    F: Fn(Event) -> Fut,
    Fut: Future<Output = Result<(), Refused>>,
{
    static ONE_AT_A_TIME: Mutex<()> = Mutex::const_new(());
    let _one = ONE_AT_A_TIME.lock().await;
    loop {
        let rows = match pending(s) {
            Ok(rows) => rows,
            Err(e) => {
                tracing::warn!(target: "incident", error = %e, "could not read the watcher outbox");
                return;
            }
        };
        if rows.is_empty() {
            return;
        }
        for (id, mut body) in rows {
            body["labels"]["obs_id"] = json!(id.to_string());
            let event = Event {
                source: SOURCE.into(),
                channel: SOURCE.into(),
                received_ms: now_ms(),
                content_type: "application/json".into(),
                meta: json!({}),
                body: body.to_string().into_bytes(),
            };
            match queue(event).await {
                Ok(()) | Err(Refused::UnknownSource) => {}
                Err(e @ Refused::TooLarge { .. }) => {
                    tracing::warn!(target: "incident", ?e, id, "watcher event dropped");
                }
                Err(e) => {
                    tracing::debug!(target: "incident", ?e, "watcher events wait in the outbox");
                    return;
                }
            }
            if let Err(e) = s.store.db.lock().unwrap().execute("DELETE FROM watcher_outbox WHERE id=?1", params![id]) {
                tracing::warn!(target: "incident", error = %e, "could not clear a delivered watcher event");
                return;
            }
        }
    }
}

/// The oldest events still to deliver.
fn pending(s: &State) -> rusqlite::Result<Vec<(i64, Value)>> {
    let db = s.store.db.lock().unwrap();
    let mut q = db.prepare("SELECT id, body FROM watcher_outbox ORDER BY id LIMIT 100")?;
    let rows = q.query_map([], |r| {
        let body: String = r.get(1)?;
        Ok((r.get(0)?, serde_json::from_str(&body).unwrap_or_else(|_| json!({}))))
    })?;
    rows.collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f(key: &str, sev: &str) -> Finding {
        Finding { key: key.into(), severity: sev.into(), host: "web-1".into(), text: "t".into() }
    }

    fn told(before: &[Finding], after: &[Finding]) -> Vec<(String, String)> {
        bodies("disk_watch", "sid", 7, before, after, 1)
            .iter()
            .map(|v| (v["labels"]["key"].as_str().unwrap().into(), v["status"].as_str().unwrap().into()))
            .collect()
    }

    fn pairs(v: &[(&str, &str)]) -> Vec<(String, String)> {
        v.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect()
    }

    #[test]
    fn only_warning_and_up_become_alerts_and_gone_ones_resolve() {
        let before = [f("mem", "notice"), f("cpu", "warning"), f("old", "notice"), f("swap", "critical")];
        let after = [f("disk", "critical"), f("note", "notice"), f("mem", "warning"), f("swap", "warning")];
        assert_eq!(
            told(&before, &after),
            pairs(&[("disk", "firing"), ("mem", "firing"), ("cpu", "resolved")]),
            "swap is less severe and still alerting"
        );
        assert!(told(&after, &after).is_empty());
        let b = bodies("disk_watch", "sid", 7, &[], &after[..1], 1);
        assert_eq!((b[0]["fingerprint"].as_str(), b[0]["host"].as_str()), (Some("watcher|sid|disk"), Some("web-1")));
    }

    #[tokio::test]
    async fn a_refused_event_stays_in_the_outbox_and_goes_out_in_order() {
        let s = State::for_test();
        let add = |key: &str| {
            let b = body("w", "sid", 1, &f(key, "warning"), "firing", 1);
            let db = s.store.db.lock().unwrap();
            db.execute("INSERT INTO watcher_outbox (at_ms, body) VALUES (1, ?1)", params![b.to_string()]).unwrap();
        };
        add("a");
        add("b");
        let full = std::sync::atomic::AtomicBool::new(true);
        let sent = std::sync::Mutex::new(Vec::new());
        let queue = |ev: Event| {
            let answer = if full.load(std::sync::atomic::Ordering::SeqCst) {
                Err(Refused::QueueFull)
            } else {
                let v: Value = serde_json::from_slice(&ev.body).unwrap();
                sent.lock().unwrap().push(format!("{} {}", v["labels"]["key"], v["labels"]["obs_id"]));
                Ok(())
            };
            std::future::ready(answer)
        };
        drain_with(&s, &queue).await;
        assert_eq!(pending(&s).unwrap().len(), 2);
        full.store(false, std::sync::atomic::Ordering::SeqCst);
        drain_with(&s, &queue).await;
        assert_eq!(*sent.lock().unwrap(), [r#""a" "1""#, r#""b" "2""#]);
        assert!(pending(&s).unwrap().is_empty());
        // A revoked source will never take it.
        add("c");
        drain_with(&s, |_| std::future::ready(Err(Refused::UnknownSource))).await;
        assert!(pending(&s).unwrap().is_empty());
    }

    #[test]
    fn a_finding_down_to_a_notice_resolves_once() {
        let (warning, notice) = ([f("disk", "warning")], [f("disk", "notice")]);
        assert_eq!(told(&warning, &notice), pairs(&[("disk", "resolved")]));
        assert!(told(&notice, &notice).is_empty());
        assert!(told(&notice, &[]).is_empty(), "no second resolve when the notice goes");
        assert_eq!(told(&notice, &warning), pairs(&[("disk", "firing")]));
    }
}
