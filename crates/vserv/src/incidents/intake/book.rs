// SPDX-License-Identifier: AGPL-3.0-only

//! The `actionbook` channel: `info()`, `warn()` and `fatal()` in an ActionBook running on a host
//! become events of the built-in source `actionbook` (native adapter; the first call of each level
//! per run, sent by vgent apart from the log), so they cluster and reach the
//! incident agent like any other alert. The book keeps running; this only reports.

use serde_json::{json, Value};

use super::{enqueue, Event};

/// Built-in source and channel name; reserved, created at start.
pub const SOURCE: &str = "actionbook";

/// What a book's log line says about where it came from.
pub struct BookLog<'a> {
    pub level: &'a str,
    pub text: &'a str,
    pub step: &'a str,
    pub book: &'a str,
    pub version: i64,
    pub br_exid: &'a str,
    pub vid: &'a str,
    pub hostname: &'a str,
    pub group: &'a str,
    pub time_ms: i64,
}

/// The alert severity for a log level, or None for levels that are not events (plain `log`).
pub fn severity(level: &str) -> Option<&'static str> {
    match level {
        "info" => Some("minor"),
        "warn" => Some("warning"),
        "fatal" => Some("critical"),
        _ => None,
    }
}

/// The event body in the common (native) form.
pub fn body(l: &BookLog) -> Option<Value> {
    let sev = severity(l.level)?;
    let summary: String = l.text.chars().take(1000).collect();
    Some(json!({
        "name": format!("{} {}", l.book, l.level),
        "status": "firing",
        "severity": sev,
        "host": l.hostname,
        "service": l.book,
        "group": l.group,
        "summary": summary,
        "starts_ms": l.time_ms,
        // Same book, host, step and level repeating inside one window is one alert.
        "fingerprint": format!("{}|{}|{}|{}", l.book, l.vid, l.step, l.level),
        "labels": {
            "level": l.level, "book": l.book, "version": l.version.to_string(), "step": l.step,
            "br_exid": l.br_exid, "vid": l.vid, "action_group": l.group,
        },
    }))
}

/// Queues the event in the background; a full queue or rate limit drops it (the run log keeps the line).
pub fn send(l: &BookLog) {
    let Some(b) = body(l) else { return };
    let ev = Event {
        source: SOURCE.into(),
        channel: SOURCE.into(),
        received_ms: l.time_ms,
        content_type: "application/json".into(),
        meta: json!({"br_exid": l.br_exid, "vid": l.vid}),
        body: b.to_string().into_bytes(),
    };
    let Ok(rt) = tokio::runtime::Handle::try_current() else { return };
    rt.spawn(async move {
        if let Err(e) = enqueue(ev).await {
            tracing::debug!(target: "incident", ?e, "actionbook event not queued");
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn levels_map_to_alerts() {
        let l = BookLog {
            level: "fatal",
            text: "disk full",
            step: "check",
            book: "disk_check",
            version: 2,
            br_exid: "e1",
            vid: "v1",
            hostname: "h1",
            group: "order-linux",
            time_ms: 5,
        };
        let b = body(&l).unwrap();
        assert_eq!(b["severity"], "critical");
        assert_eq!(b["host"], "h1");
        assert_eq!(b["labels"]["action_group"], "order-linux");
        assert!(body(&BookLog { level: "log", ..l }).is_none());
    }
}
