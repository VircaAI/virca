// SPDX-License-Identifier: AGPL-3.0-only

//! The Incident pipeline page's data: the effective configuration of every stage (`harness`) and
//! one event's, alert's or incident's way through the stages (`trace`). Read-only; editing stays on
//! the Event sources and Incident rules pages. Task health is in the status API ([`super::health`]).
//!
//! The trace reads what the pipeline keeps anyway: the raw body (`event_raw`, kept
//! `event.raw.keep.days`), each alert and the incident it went into with the reason when it opened
//! none (`alert_trace`, purged with the queue retention), the incident with its timeline and actions,
//! and events still queued or dead (`event_in`).

use super::*;

/// `GET /api/incident-pipeline/harness`: what each stage does with an event now.
pub(crate) fn harness(s: &State, p: &Principal) -> ApiResult<Value> {
    p.need("incident.view")?;
    let st = store()?;
    let c = &st.conf;
    let sources = list_sources()?["sources"].clone();
    let db = st.db.lock().unwrap();
    let (version, yaml) = current_rules(&db);
    let parsed = rules::parse_stored(&yaml).map(|(r, _)| r).unwrap_or_default();
    let rules_view: Vec<Value> = parsed
        .iter()
        .map(|r| {
            let acts: Vec<Value> = r
                .actions
                .iter()
                .map(|a| {
                    let act = a
                        .ai_action()
                        .map(|x| action_approval::Act::ai(&x))
                        .or_else(|| a.flow_action().map(|f| action_approval::Act::flow(&f)));
                    match act {
                        Some(act) => {
                            let max = action_approval::run_max(s, &act);
                            let role = Principal::load(s, &act.run_as).map(|p| p.role).unwrap_or_default();
                            let approval = match action_approval::missing(s, &db, &r.name, &act) {
                                None if action_approval::needs_approval(s, &act) => "approved".to_string(),
                                None => "not needed".to_string(),
                                Some(why) => why,
                            };
                            json!({"kind": act.kind, "subject": act.subject, "run_as": act.run_as, "role": role,
                                   "run_max": max.map(|m| m.as_str()).unwrap_or(""), "approval": approval})
                        }
                        None => json!({"kind": a.kind()}),
                    }
                })
                .collect();
            json!({"name": r.name, "when": serde_json::to_value(&r.when).unwrap_or(Value::Null),
                   "continue": r.cont, "actions": acts})
        })
        .collect();
    Ok(json!({
        "intake": {"channels": intake::CHANNELS, "sources": sources, "rate_per_sec": c.rate_per_sec,
                   "rate_burst": c.rate_burst, "queue_max": c.queue_max, "body_max_kb": c.body_max_kb,
                   "commit_ms": c.commit_ms, "retry_max": c.retry_max},
        "adapters": {"fingerprint_by": c.keys.fingerprint_by, "group_by": c.keys.group_by},
        "grouping": {"window_min": c.window_min, "tick_sec": c.tick_sec, "group_by": c.keys.group_by,
                     "open_level": c.open_level.as_str(), "min_count": c.min_count, "rerun_min": c.rerun_min},
        "rules": {"version": version, "rules": rules_view, "processor_on": processor_on(s)},
        "actions": {"flow_max": c.flow_max, "ai_max": c.ai_max, "ai_timeout_sec": c.ai_timeout_sec,
                    "ai_session_hours": c.ai_session_hours, "raw_keep_days": c.raw_keep_days,
                    "incident_keep_days": c.incident_keep_days},
    }))
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub(crate) struct TraceQuery {
    pub event: Option<i64>,
    pub alert: Option<i64>,
    pub incident: Option<i64>,
}

fn fmt_ms(ms: i64) -> String {
    chrono::DateTime::from_timestamp_millis(ms)
        .map(|d| d.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M:%S").to_string())
        .unwrap_or_default()
}

fn stage(name: &str, ok: bool, text: impl Into<String>, data: Value) -> Value {
    json!({"stage": name, "ok": ok, "text": text.into(), "data": data})
}

/// Alerts of one raw event (or one alert item), with where each went.
fn alerts_where(db: &Connection, clause: &str, id: i64) -> Vec<Value> {
    let sql = format!(
        "SELECT i.id, i.window_ms, i.alert, t.incident_id, t.note, t.raw_id FROM alert_item i JOIN alert_trace t ON t.item_id = i.id WHERE {clause} ORDER BY i.id LIMIT 200"
    );
    let Ok(mut q) = db.prepare(&sql) else { return vec![] };
    q.query_map([id], |r| {
        let a: Value = serde_json::from_str(&r.get::<_, String>(2)?).unwrap_or(Value::Null);
        Ok(json!({"id": r.get::<_, i64>(0)?, "window_ms": r.get::<_, i64>(1)?, "name": a["name"], "severity": a["severity"],
                  "status": a["status"], "host": a["host"], "fingerprint": a["fingerprint"], "group_key": a["group_key"],
                  "source": a["source"], "incident_id": r.get::<_, i64>(3)?, "note": r.get::<_, String>(4)?,
                  "event_id": r.get::<_, i64>(5)?}))
    })
    .map(|rows| rows.flatten().collect())
    .unwrap_or_default()
}

fn incident_stages(s: &State, db: &Connection, iid: i64, out: &mut Vec<Value>) {
    let row = db
        .query_row(
            "SELECT id, group_key, window_ms, title, max_severity, count, opened, rules, state, resolved_by FROM incident WHERE id=?1",
            [iid],
            |r| {
                Ok(json!({"id": r.get::<_, i64>(0)?, "group_key": r.get::<_, String>(1)?, "window_ms": r.get::<_, i64>(2)?,
                    "title": r.get::<_, String>(3)?, "max_severity": r.get::<_, String>(4)?, "count": r.get::<_, i64>(5)?,
                    "opened": r.get::<_, i64>(6)? != 0, "rules": serde_json::from_str::<Value>(&r.get::<_, String>(7)?).unwrap_or(json!([])),
                    "state": r.get::<_, String>(8)?, "resolved_by": r.get::<_, String>(9)?}))
            },
        )
        .optional()
        .ok()
        .flatten();
    let Some(inc) = row else {
        out.push(stage("incident", false, format!("incident #{iid} is gone (incident.keep.days)"), Value::Null));
        return;
    };
    out.push(stage(
        "grouping",
        true,
        format!(
            "window {} · group key {} · {} alert(s)",
            fmt_ms(inc["window_ms"].as_i64().unwrap_or(0)),
            inc["group_key"].as_str().unwrap_or(""),
            inc["count"]
        ),
        json!({"window_ms": inc["window_ms"], "group_key": inc["group_key"], "count": inc["count"]}),
    ));
    let mut log_q = db.prepare("SELECT ms, kind, text FROM incident_log WHERE incident_id=?1 ORDER BY id").ok();
    let timeline: Vec<Value> = log_q
        .as_mut()
        .and_then(|q| {
            q.query_map([iid], |r| {
                Ok(json!({"ms": r.get::<_, i64>(0)?, "kind": r.get::<_, String>(1)?, "text": r.get::<_, String>(2)?}))
            })
            .ok()
            .map(|rows| rows.flatten().collect())
        })
        .unwrap_or_default();
    let opened = inc["opened"].as_bool().unwrap_or(false);
    if !opened {
        let why = timeline.iter().find(|t| t["kind"] == "below").map(|t| t["text"].as_str().unwrap_or("").to_string());
        out.push(stage("incident", false, why.unwrap_or_else(|| "recorded only: it did not open".into()), inc.clone()));
        return;
    }
    out.push(stage(
        "incident",
        true,
        format!(
            "incident #{iid} opened: {} ({}, {})",
            inc["title"].as_str().unwrap_or(""),
            inc["max_severity"].as_str().unwrap_or(""),
            inc["state"].as_str().unwrap_or("")
        ),
        inc.clone(),
    ));
    let rule_lines: Vec<&Value> = timeline.iter().filter(|t| t["kind"] == "rule").collect();
    out.push(stage(
        "rules",
        !rule_lines.is_empty(),
        rule_lines.iter().map(|t| t["text"].as_str().unwrap_or("")).collect::<Vec<_>>().join("; "),
        json!({"matched": inc["rules"]}),
    ));
    let mut aq = db
        .prepare("SELECT id, rule, kind, spec, status, ref, result, started_ms, ended_ms FROM incident_action WHERE incident_id=?1 ORDER BY id")
        .ok();
    let acts: Vec<Value> = aq
        .as_mut()
        .and_then(|q| {
            q.query_map([iid], |r| {
                let aid: i64 = r.get(0)?;
                let kind: String = r.get(2)?;
                let rf: String = r.get(5)?;
                // Where to look further: the flow run, the approval, or the AI trace in the VPILOT console.
                let link = match kind.as_str() {
                    "flow" if rf.starts_with("approval:") => "#approvals".to_string(),
                    "flow" if !rf.is_empty() => format!("#runs/flow/{rf}"),
                    "ai" => format!("pilot:#traces/inc_{iid}_{aid}"),
                    _ => String::new(),
                };
                Ok(json!({"id": aid, "rule": r.get::<_, String>(1)?, "kind": kind,
                          "spec": serde_json::from_str::<Value>(&r.get::<_, String>(3)?).unwrap_or(Value::Null),
                          "status": r.get::<_, String>(4)?, "ref": rf, "result": r.get::<_, String>(6)?,
                          "started_ms": r.get::<_, i64>(7)?, "ended_ms": r.get::<_, i64>(8)?, "link": link}))
            })
            .ok()
            .map(|rows| rows.flatten().collect())
        })
        .unwrap_or_default();
    let _ = s;
    out.push(stage(
        "actions",
        !acts.iter().any(|a| a["status"] == "failed"),
        if acts.is_empty() { "no flow or AI action".to_string() } else { format!("{} action(s)", acts.len()) },
        json!({"actions": acts, "timeline": timeline}),
    ));
}

/// `GET /api/incident-pipeline/trace?event=|alert=|incident=`: the stages one event, alert or
/// incident went through, each with what happened and why.
pub(crate) fn trace(s: &State, p: &Principal, q: &TraceQuery) -> ApiResult<Value> {
    p.need("incident.view")?;
    let st = store()?;
    let db = st.db.lock().unwrap();
    let mut out = Vec::new();
    let mut incidents: Vec<i64> = Vec::new();
    if let Some(iid) = q.incident {
        incidents.push(iid);
        let alerts = alerts_where(&db, "t.incident_id = ?1", iid);
        let events: std::collections::BTreeSet<i64> =
            alerts.iter().filter_map(|a| a["event_id"].as_i64()).filter(|e| *e > 0).collect();
        out.push(stage(
            "received",
            !events.is_empty(),
            format!(
                "{} event(s): {}",
                events.len(),
                events.iter().map(|e| format!("#{e}")).collect::<Vec<_>>().join(", ")
            ),
            json!({"events": events}),
        ));
        out.push(stage(
            "adapter",
            !alerts.is_empty(),
            format!("{} alert(s) went into it", alerts.len()),
            json!({"alerts": alerts}),
        ));
    } else {
        let (raw_id, focus) = match (q.event, q.alert) {
            (Some(e), _) => (e, None),
            (None, Some(a)) => {
                let raw = db
                    .query_row("SELECT raw_id FROM alert_trace WHERE item_id=?1", [a], |r| r.get::<_, i64>(0))
                    .optional()
                    .map_err(db_err)?;
                match raw {
                    Some(r) => (r, Some(a)),
                    None => {
                        return Err(err(StatusCode::NOT_FOUND, format!("no alert #{a} (kept event.raw.keep.days)")))
                    }
                }
            }
            _ => return Err(err(StatusCode::BAD_REQUEST, "look up by event, alert or incident")),
        };
        let raw = db
            .query_row("SELECT source, channel, received_ms, content_type, length(raw) FROM event_raw WHERE id=?1", [raw_id], |r| {
                Ok(json!({"id": raw_id, "source": r.get::<_, String>(0)?, "channel": r.get::<_, String>(1)?,
                          "received_ms": r.get::<_, i64>(2)?, "content_type": r.get::<_, String>(3)?, "bytes": r.get::<_, i64>(4)?}))
            })
            .optional()
            .map_err(db_err)?;
        match raw {
            Some(ev) => {
                out.push(stage(
                    "received",
                    true,
                    format!(
                        "event #{raw_id} from {} ({}) at {}",
                        ev["source"].as_str().unwrap_or(""),
                        ev["channel"].as_str().unwrap_or(""),
                        fmt_ms(ev["received_ms"].as_i64().unwrap_or(0))
                    ),
                    ev,
                ));
                let mut alerts = alerts_where(&db, "t.raw_id = ?1", raw_id);
                if let Some(a) = focus {
                    alerts.retain(|x| x["id"] == a);
                }
                if alerts.is_empty() {
                    out.push(stage("adapter", false, "the adapter made no alert from this event", Value::Null));
                } else {
                    let texts: Vec<String> = alerts
                        .iter()
                        .map(|a| {
                            let note = a["note"].as_str().unwrap_or("");
                            format!(
                                "alert #{} {} {} on {}{}",
                                a["id"],
                                a["severity"].as_str().unwrap_or(""),
                                a["name"].as_str().unwrap_or(""),
                                a["host"].as_str().unwrap_or(""),
                                if note.is_empty() { String::new() } else { format!(": {note}") }
                            )
                        })
                        .collect();
                    out.push(stage("adapter", true, texts.join("; "), json!({"alerts": alerts})));
                    let mut ids: Vec<i64> =
                        alerts.iter().filter_map(|a| a["incident_id"].as_i64()).filter(|i| *i > 0).collect();
                    ids.dedup();
                    if ids.is_empty() {
                        let pending = alerts.iter().any(|a| a["note"] == "");
                        out.push(stage(
                            "grouping",
                            !pending,
                            if pending {
                                "waiting: its time window has not ended yet".to_string()
                            } else {
                                "no incident".to_string()
                            },
                            Value::Null,
                        ));
                    }
                    incidents.extend(ids);
                }
            }
            None => {
                // Not parsed yet (queued) or dead: the queue still has it under its queue id.
                let queued = db
                    .query_row("SELECT source, received_ms, tries, error, dead FROM event_in WHERE id=?1", [raw_id], |r| {
                        Ok(json!({"id": raw_id, "source": r.get::<_, String>(0)?, "received_ms": r.get::<_, i64>(1)?,
                                  "tries": r.get::<_, i64>(2)?, "error": r.get::<_, String>(3)?, "dead": r.get::<_, i64>(4)? != 0}))
                    })
                    .optional()
                    .map_err(db_err)?;
                match queued {
                    Some(e) if e["dead"] == true => {
                        out.push(stage(
                            "received",
                            true,
                            format!("queued event #{raw_id} from {}", e["source"].as_str().unwrap_or("")),
                            e.clone(),
                        ));
                        out.push(stage(
                            "adapter",
                            false,
                            format!("dead after {} tries: {}", e["tries"], e["error"].as_str().unwrap_or("")),
                            e,
                        ));
                    }
                    Some(e) => {
                        out.push(stage(
                            "received",
                            true,
                            format!("queued event #{raw_id} from {}", e["source"].as_str().unwrap_or("")),
                            e.clone(),
                        ));
                        out.push(stage(
                            "adapter",
                            false,
                            if e["tries"].as_i64().unwrap_or(0) > 0 {
                                format!("waiting to retry: {}", e["error"].as_str().unwrap_or(""))
                            } else {
                                "waiting for the next processor tick".into()
                            },
                            e,
                        ));
                    }
                    None => {
                        return Err(err(
                            StatusCode::NOT_FOUND,
                            format!("no event #{raw_id} (raw bodies are kept event.raw.keep.days)"),
                        ))
                    }
                }
            }
        }
    }
    for iid in incidents {
        incident_stages(s, &db, iid, &mut out);
    }
    Ok(json!({"stages": out}))
}
