// SPDX-License-Identifier: AGPL-3.0-only

//! The `watcher` channel: warning and critical findings of AI schedules (watchers) become events of
//! the built-in source `watcher` (native adapter), so they group with other alerts of the same host
//! into incidents and incident rules act on them. Only changes are sent: a new or worse finding
//! fires, a finding that is gone is sent as resolved. An admin may revoke the source to stop them.

use serde_json::{json, Value};

use super::{enqueue, Event};
use crate::watch::{level_rank, Finding};

/// Built-in source and channel name; reserved, created at start.
pub const SOURCE: &str = "watcher";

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

/// The events for a change: new or worse findings fire, gone ones resolve (warning and up only).
pub fn bodies(schedule: &str, schedule_id: &str, ask_id: i64, change: &crate::watch::Change, at_ms: i64) -> Vec<Value> {
    use crate::watch::Change;
    let (fire, gone): (Vec<&Finding>, &[Finding]) = match change {
        Change::Same => return vec![],
        Change::Changed { new, worse, gone } => (new.iter().chain(worse.iter()).collect(), gone),
        Change::Improved { gone } | Change::Recovered { gone } => (vec![], gone),
    };
    fire.into_iter()
        .filter(|f| alerts(f))
        .map(|f| body(schedule, schedule_id, ask_id, f, "firing", at_ms))
        .chain(gone.iter().filter(|f| alerts(f)).map(|f| body(schedule, schedule_id, ask_id, f, "resolved", at_ms)))
        .collect()
}

/// Queues the events in the background; a full queue or rate limit drops them (the observation
/// keeps what was seen).
pub fn send(bodies: Vec<Value>, at_ms: i64) {
    if bodies.is_empty() {
        return;
    }
    let Ok(rt) = tokio::runtime::Handle::try_current() else { return };
    rt.spawn(async move {
        for b in bodies {
            let ev = Event {
                source: SOURCE.into(),
                channel: SOURCE.into(),
                received_ms: at_ms,
                content_type: "application/json".into(),
                meta: json!({}),
                body: b.to_string().into_bytes(),
            };
            if let Err(e) = enqueue(ev).await {
                tracing::debug!(target: "incident", ?e, "watcher event not queued");
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::watch::Change;

    fn f(key: &str, sev: &str) -> Finding {
        Finding { key: key.into(), severity: sev.into(), host: "web-1".into(), text: "t".into() }
    }

    #[test]
    fn only_warning_and_up_become_alerts_and_gone_ones_resolve() {
        let c = Change::Changed {
            new: vec![f("disk", "critical"), f("note", "notice")],
            worse: vec![f("mem", "warning")],
            gone: vec![f("cpu", "warning"), f("old", "notice")],
        };
        let b = bodies("disk_watch", "sid", 7, &c, 1);
        let got: Vec<(String, String)> = b
            .iter()
            .map(|v| (v["labels"]["key"].as_str().unwrap().into(), v["status"].as_str().unwrap().into()))
            .collect();
        assert_eq!(
            got,
            vec![("disk".into(), "firing".into()), ("mem".into(), "firing".into()), ("cpu".into(), "resolved".into())]
        );
        assert_eq!(b[0]["fingerprint"], "watcher|sid|disk");
        assert_eq!(b[0]["host"], "web-1");
        assert!(bodies("w", "sid", 1, &Change::Same, 1).is_empty());
    }
}
