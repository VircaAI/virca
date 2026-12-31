// SPDX-License-Identifier: AGPL-3.0-only

//! Incidents mode: a source whose sender sends its own incidents with states (a tool posting
//! incident-webhook JSON, or one with an adapter of its own). Grouping rules are skipped: the
//! sender's incident id (the adapter's `incident.key`) is one VIRCA incident, named by the adapter (`incident.name`, else the
//! source name) with the adapter's attrs. Later messages with the same id update its title,
//! severity, summary and state; a new id makes a new incident.
//!
//! - `open`: the incident opens (as soon as the sender says so: the open level is the sender's).
//! - `ack`: shown only ("acknowledged at the sender", who and when, a timeline line); responses go on.
//! - `resolved`: closes it with `close: sender`; with `close: manual` it is recorded only. A resolve
//!   for an incident already closed is recorded only.
//! - A message for an incident we closed (a person, the AI or a response) while the sender still has
//!   it open reopens it ("reopened by sender") with its automatic response held for the rest of its
//!   life: no book, flow, ai or ask step runs and no response is chosen again, even when the severity
//!   rises. People can still act by hand. One the sender closed and reopens is a recurrence.

use rusqlite::{params, OptionalExtension};
use serde_json::json;
use virca_incident::adapter::Close;
use virca_incident::incident as inc;
use virca_incident::{Alert, Severity};

use super::{lifecycle, log_at, Member, Placed, Store};
use crate::registry::State;

/// The VIRCA name for a sender's incident: the adapter's name made a valid incident name
/// (lowercase, `-` for anything else), else the source name.
pub(super) fn incident_name(given: &str, source: &str) -> String {
    let mut n: String = given
        .trim()
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-' { c } else { '-' })
        .collect();
    while n.contains("--") {
        n = n.replace("--", "-");
    }
    let n: String = n.trim_matches('-').chars().take(64).collect();
    if n.is_empty() {
        source.to_string()
    } else {
        n
    }
}

/// Puts one message of a sender's incident into its VIRCA incident. `close` is the source's.
pub(super) fn place(s: &State, st: &Store, close: Close, a: &Alert, ms: i64, now: i64) -> anyhow::Result<Placed> {
    let none = |note: &str| Placed { incident: 0, note: note.into(), ..Default::default() };
    let key = a.sender.key.trim();
    if key.is_empty() {
        return Ok(none("incidents mode: the adapter found no incident id (incident.key); recorded only"));
    }
    let state = a.sender.state.as_str();
    let db = st.db.lock().unwrap();
    type Row = (i64, String, String, String, String, i64, i64);
    let row: Option<Row> = db
        .query_row(
            "SELECT id, members, state, resolved_by, max_severity, held, ack_ms FROM incident
             WHERE source=?1 AND sender_key=?2 ORDER BY id DESC LIMIT 1",
            params![a.source, key],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)),
        )
        .optional()?;
    let Some((iid, members, inc_state, resolved_by, sev, held, ack_ms)) = row else {
        if state == "resolved" {
            return Ok(none("resolved for an incident VIRCA never had: recorded only"));
        }
        let name = incident_name(&a.sender.name, &a.source);
        let mut m: Vec<Member> = Vec::new();
        inc::merge(&mut m, a.clone(), ms);
        let acked = state == "ack";
        db.execute(
            "INSERT INTO incident (name, group_key, by_values, attrs, title, max_severity, count, opened, opened_ms, root_id,
                                   members, created_ms, last_alert_ms, session_start_ms, session_open, mode, source,
                                   sender_key, sender_url, sender_state, ack_ms, ack_by)
             VALUES (?1,?2,?3,?4,?5,?6,1,1,?7,0,?8,?7,?9,?9,0,'incidents',?10,?11,?12,?13,?14,?15)",
            params![
                name,
                virca_incident::short_hash(&format!("{}\n{key}", a.source)),
                json!({"source": a.source, "key": key}).to_string(),
                serde_json::to_string(&a.sender.attrs)?,
                a.name,
                a.severity.as_str(),
                now,
                serde_json::to_string(&m)?,
                ms,
                a.source,
                key,
                a.sender.url,
                if state.is_empty() { "open" } else { state },
                if acked { now } else { 0 },
                if acked { a.sender.actor.as_str() } else { "" },
            ],
        )?;
        let iid = db.last_insert_rowid();
        db.execute("UPDATE incident SET root_id=?1 WHERE id=?1", [iid])?;
        log_at(
            &db,
            iid,
            "alert",
            &format!("{} {} from {} (its incident {key})", a.severity.as_str(), a.name, a.source),
            now,
        );
        log_at(&db, iid, "opened", &format!("opened: {} opened its incident {key}", a.source), now);
        if acked {
            log_at(&db, iid, "ack", &ack_line(a), now);
        }
        return Ok(Placed { incident: iid, opened: true, ..Default::default() });
    };
    if inc_state == "resolved" {
        if state == "resolved" {
            db.execute("UPDATE incident SET sender_state='resolved' WHERE id=?1", [iid])?;
            return Ok(Placed {
                incident: iid,
                note: "resolved: the incident is closed already, recorded only".into(),
                ..Default::default()
            });
        }
        let by_sender = resolved_by.starts_with("source:");
        update(&db, iid, &members, a, ms, state)?;
        db.execute(
            "UPDATE incident SET state='open', resolved_ms=0, resolved_by='', resolved_auto=0, resolved_note='',
               recurred=recurred+?2, held=MAX(held, ?3) WHERE id=?1",
            params![iid, by_sender as i64, (!by_sender) as i64],
        )?;
        if by_sender {
            log_at(&db, iid, "recurred", &format!("{} opened its incident {key} again", a.source), now);
            return Ok(Placed {
                incident: iid,
                note: "the sender reopened its incident".into(),
                recurred: true,
                ..Default::default()
            });
        }
        log_at(
            &db,
            iid,
            "reopened",
            &format!(
                "reopened by sender: {} still has its incident {key} open (it was closed by {resolved_by}); automatic response held",
                a.source
            ),
            now,
        );
        return Ok(Placed {
            incident: iid,
            note: "reopened by sender; automatic response held".into(),
            reopened_held: true,
            ..Default::default()
        });
    }
    if state == "resolved" {
        db.execute("UPDATE incident SET sender_state='resolved', last_alert_ms=?2 WHERE id=?1", params![iid, ms])?;
        if close == Close::Manual {
            log_at(
                &db,
                iid,
                "alert",
                &format!("{} says resolved; this source closes manually, so it stays open", a.source),
                now,
            );
            return Ok(Placed {
                incident: iid,
                note: "resolved: kept open (close: manual)".into(),
                ..Default::default()
            });
        }
        drop(db);
        lifecycle::resolve(s, st, iid, &format!("source:{}", a.source), "the sender resolved its incident", true)?;
        return Ok(Placed { incident: iid, note: "resolved: closed by its sender".into(), ..Default::default() });
    }
    let was = Severity::parse(&sev).unwrap_or_default();
    update(&db, iid, &members, a, ms, state)?;
    if state == "ack" && ack_ms == 0 {
        db.execute("UPDATE incident SET ack_ms=?2, ack_by=?3 WHERE id=?1", params![iid, now, a.sender.actor])?;
        log_at(&db, iid, "ack", &ack_line(a), now);
    } else if state == "open" && ack_ms > 0 {
        db.execute("UPDATE incident SET ack_ms=0, ack_by='' WHERE id=?1", [iid])?;
        log_at(&db, iid, "ack", &format!("no longer acknowledged at {}", a.source), now);
    }
    let rose = a.severity > was;
    if rose && held == 1 {
        log_at(
            &db,
            iid,
            "response",
            &format!("severity rose to {}: automatic response held", a.severity.as_str()),
            now,
        );
    }
    Ok(Placed { incident: iid, rose: rose && held == 0, ..Default::default() })
}

fn ack_line(a: &Alert) -> String {
    let by = if a.sender.actor.is_empty() { String::new() } else { format!(" by {}", a.sender.actor) };
    format!("acknowledged at {}{by} (shown only; responses go on)", a.source)
}

/// The message's title, severity, summary and state replace the incident's.
fn update(db: &rusqlite::Connection, iid: i64, members: &str, a: &Alert, ms: i64, state: &str) -> anyhow::Result<()> {
    let mut m: Vec<Member> = serde_json::from_str(members).unwrap_or_default();
    inc::merge(&mut m, a.clone(), ms);
    // The sender says what the severity is now; it may go down.
    if let Some(x) = m.iter_mut().find(|x| x.alert.fingerprint == a.fingerprint) {
        x.alert.severity = a.severity;
    }
    db.execute(
        "UPDATE incident SET members=?2, count=?3, title=?4, max_severity=?5, last_alert_ms=?6,
           sender_url=CASE WHEN ?7='' THEN sender_url ELSE ?7 END,
           sender_state=CASE WHEN ?8='' THEN sender_state ELSE ?8 END
         WHERE id=?1",
        params![
            iid,
            serde_json::to_string(&m)?,
            inc::count(&m) as i64,
            a.name,
            inc::max_severity(&m).as_str(),
            ms,
            a.sender.url,
            state
        ],
    )?;
    Ok(())
}

/// Notification `incident.reopened` for an incident its sender reopened after we closed it.
pub(super) fn emit_reopened(s: &State, st: &Store, iid: i64) {
    lifecycle::emit_reopened_by_sender(s, st, iid);
}
