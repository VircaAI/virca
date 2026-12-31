// SPDX-License-Identifier: AGPL-3.0-only

//! Open and resolved incidents. An incident that opened stays open, also after its session went
//! quiet, until one of these closes it:
//!
//! - **A person** (or a token) with `incident.resolve`, from the Web UI or the MCP tool
//!   `resolve_incident`; `reopen_incident` opens it again.
//! - **The AI agent** finishing a response step with outcome `recovered`.
//! - **A response**: its steps ended `resolved` (a book or flow said `resolved: true`) and its
//!   `on: resolved` closes it (`close`), or it has no `on: resolved` at all.
//! - **The sender:** a `resolved` event from the source that sent the alert (same source and
//!   fingerprint: a webhook, Alertmanager, a watcher). Each such event marks its alert resolved; when
//!   every alert of the incident is resolved, the incident is, unless a source of its alerts closes
//!   manually (`close: manual`). In incidents mode the sender's resolved state closes its incident
//!   ([`super::sender`]).
//!
//! The last three close it automatically: when the same name and key come back within
//! incident.reopen.min, the incident opens again (`recurred`) instead of a new one. Who or what
//! closed it is kept with it and in its timeline. Nothing running is stopped by it.

use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};
use virca_incident::Alert;
use virca_proto::now_ms;

use super::Store;
use crate::registry::State;

/// The member identity a resolved event is matched on.
pub(super) fn member_key(source: &str, fingerprint: &str) -> String {
    format!("{source}|{fingerprint}")
}

fn log(db: &Connection, iid: i64, kind: &str, text: &str, now: i64) {
    let _ = db.execute(
        "INSERT INTO incident_log (incident_id, ms, kind, text) VALUES (?1,?2,?3,?4)",
        params![iid, now, kind, text],
    );
}

fn title_of(db: &Connection, iid: i64) -> String {
    db.query_row("SELECT title FROM incident WHERE id=?1", [iid], |r| r.get(0)).unwrap_or_default()
}

fn emit(s: &State, iid: i64, kind: &str, title: &str, text: String) {
    crate::notify::emit(
        s,
        crate::notify::Event {
            kind: kind.into(),
            title: format!("Incident #{iid}: {title}"),
            text,
            link: format!("incidents/{iid}"),
            attrs: crate::notify::Attrs { origin: "incident".into(), ..Default::default() },
            key: format!("{kind}:{iid}:{}", now_ms()),
            ..Default::default()
        },
    );
}

/// Closes an open incident. `by` says who or what (`kim`, `source:alertmanager`,
/// `admin (incident #3, ai agent)`, `response disk-clean`); `auto` when it was not a person (such an
/// incident may reopen when it recurs). False when it was not open.
pub(super) fn resolve(s: &State, st: &Store, iid: i64, by: &str, note: &str, auto: bool) -> anyhow::Result<bool> {
    let now = now_ms();
    let title = {
        let db = st.db.lock().unwrap();
        let n = db.execute(
            "UPDATE incident SET state='resolved', resolved_ms=?2, resolved_by=?3, resolved_note=?4, resolved_auto=?5
             WHERE id=?1 AND opened=1 AND state='open'",
            params![iid, now, by, note, auto as i64],
        )?;
        if n == 0 {
            return Ok(false);
        }
        log(
            &db,
            iid,
            "resolved",
            &format!("resolved by {by}{}", if note.is_empty() { String::new() } else { format!(": {note}") }),
            now,
        );
        title_of(&db, iid)
    };
    emit(s, iid, "incident.resolved", &format!("resolved by {by}"), format!("{title}\n{note}").trim().to_string());
    Ok(true)
}

/// Notification `incident.reopened` for an incident its sender reopened after we closed it.
pub(super) fn emit_reopened_by_sender(s: &State, st: &Store, iid: i64) {
    let title = title_of(&st.db.lock().unwrap(), iid);
    emit(s, iid, "incident.reopened", "reopened by sender", format!("{title}\nautomatic response held"));
}

/// Notification `incident.reopened` for an incident that came back by itself (the grouping pass
/// already opened it again).
pub(super) fn emit_recurred(s: &State, st: &Store, iid: i64) {
    let title = title_of(&st.db.lock().unwrap(), iid);
    emit(s, iid, "incident.reopened", "came back", title);
}

/// Opens a resolved incident again (a person who disagrees). False when it was not resolved.
pub(super) fn reopen(s: &State, st: &Store, iid: i64, by: &str, note: &str) -> anyhow::Result<bool> {
    let now = now_ms();
    let title = {
        let db = st.db.lock().unwrap();
        let n = db.execute(
            "UPDATE incident SET state='open', resolved_ms=0, resolved_by='', resolved_auto=0, resolved_note='', resolved_members='[]'
             WHERE id=?1 AND opened=1 AND state='resolved'",
            params![iid],
        )?;
        if n == 0 {
            return Ok(false);
        }
        log(
            &db,
            iid,
            "reopened",
            &format!("reopened by {by}{}", if note.is_empty() { String::new() } else { format!(": {note}") }),
            now,
        );
        title_of(&db, iid)
    };
    emit(s, iid, "incident.reopened", &format!("reopened by {by}"), format!("{title}\n{note}").trim().to_string());
    Ok(true)
}

/// Whether the incident's alert is from a later watcher report than the one that resolves it (the
/// `obs_id` label): that resolve is of an earlier firing and leaves this one open. A resolve without
/// the label is from before reports were numbered, so it is earlier than any numbered firing.
fn fired_again_since(resolved: &Alert, key: &str, members: &[Value]) -> bool {
    if resolved.source != crate::incidents::intake::watcher::SOURCE {
        return false;
    }
    let at = resolved.labels.get("obs_id").and_then(|v| v.parse::<i64>().ok());
    members.iter().any(|m| {
        let a = &m["alert"];
        member_key(a["source"].as_str().unwrap_or(""), a["fingerprint"].as_str().unwrap_or("")) == key
            && a["labels"]["obs_id"]
                .as_str()
                .and_then(|v| v.parse::<i64>().ok())
                .is_some_and(|fired| at.is_none_or(|at| fired > at))
    })
}

/// Resolved events from senders: each marks its alert resolved in every open incident that has it;
/// an incident whose alerts are all resolved is closed. Returns (alert index, incident id) for the
/// alerts that matched an incident.
pub(super) fn apply_resolved(
    s: &State,
    st: &Store,
    alerts: &[(usize, &Alert)],
    manual: &dyn Fn(&str) -> bool,
) -> anyhow::Result<Vec<(usize, i64)>> {
    let now = now_ms();
    let mut matched = vec![];
    let mut to_close: Vec<(i64, String)> = vec![];
    {
        let db = st.db.lock().unwrap();
        for (idx, a) in alerts {
            let key = member_key(&a.source, &a.fingerprint);
            // Open incidents with a member from this source and fingerprint (the JSON test below is exact).
            let mut q = db.prepare(
                "SELECT id, members, resolved_members FROM incident
                 WHERE opened=1 AND state='open' AND members LIKE ?1 ESCAPE '\\' ORDER BY id DESC LIMIT 20",
            )?;
            let like = format!("%{}%", a.fingerprint.replace('%', "\\%").replace('_', "\\_"));
            let rows: Vec<(i64, String, String)> =
                q.query_map([like], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.flatten().collect();
            for (iid, members, done) in rows {
                let members: Vec<Value> = serde_json::from_str(&members).unwrap_or_default();
                let keys: Vec<String> = members
                    .iter()
                    .map(|m| {
                        member_key(
                            m["alert"]["source"].as_str().unwrap_or(""),
                            m["alert"]["fingerprint"].as_str().unwrap_or(""),
                        )
                    })
                    .collect();
                if !keys.contains(&key) || fired_again_since(a, &key, &members) {
                    continue;
                }
                let mut done: Vec<String> = serde_json::from_str(&done).unwrap_or_default();
                if !done.contains(&key) {
                    done.push(key.clone());
                    db.execute(
                        "UPDATE incident SET resolved_members=?2 WHERE id=?1",
                        params![iid, serde_json::to_string(&done)?],
                    )?;
                    log(&db, iid, "alert", &format!("{} says resolved: {}", a.source, a.name), now);
                }
                matched.push((*idx, iid));
                if keys.iter().all(|k| done.contains(k)) {
                    // A source that closes manually (close: manual) never closes an incident.
                    let kept: Vec<&str> = members
                        .iter()
                        .filter_map(|m| m["alert"]["source"].as_str())
                        .filter(|src| manual(src))
                        .collect();
                    if kept.is_empty() {
                        to_close.push((iid, a.source.clone()));
                    } else {
                        log(
                            &db,
                            iid,
                            "alert",
                            &format!("every alert reported resolved; {} closes manually, so it stays open", kept[0]),
                            now,
                        );
                    }
                }
            }
        }
    }
    for (iid, source) in to_close {
        resolve(s, st, iid, &format!("source:{source}"), "every alert of the incident was reported resolved", true)?;
    }
    Ok(matched)
}

/// The state columns of one incident, for views.
pub(super) fn state_of(db: &Connection, iid: i64) -> Value {
    db.query_row(
        "SELECT state, resolved_ms, resolved_by, resolved_note, resolved_members FROM incident WHERE id=?1",
        [iid],
        |r| {
            Ok(json!({
                "state": r.get::<_, String>(0)?,
                "resolved_ms": r.get::<_, i64>(1)?,
                "resolved_by": r.get::<_, String>(2)?,
                "resolved_note": r.get::<_, String>(3)?,
                "resolved_members": serde_json::from_str::<Value>(&r.get::<_, String>(4)?).unwrap_or(json!([])),
            }))
        },
    )
    .optional()
    .ok()
    .flatten()
    .unwrap_or(json!({"state": "open"}))
}

/// Whether a book's or flow's result says the check found the problem gone: `resolved: true` in its
/// result object, in one of its reports, or in a report's data.
pub(super) fn says_resolved(result: &Value) -> bool {
    match result {
        Value::Object(o) => {
            o.get("resolved").and_then(Value::as_bool) == Some(true) || o.get("data").is_some_and(says_resolved)
        }
        Value::Array(v) => v.iter().any(says_resolved),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_flow_result_says_resolved_only_with_resolved_true() {
        assert!(says_resolved(&json!({"resolved": true})));
        assert!(says_resolved(&json!([{"x": 1}, {"resolved": true}])));
        assert!(!says_resolved(&json!({"resolved": "yes"})));
        assert!(!says_resolved(&json!([])));
    }
}
