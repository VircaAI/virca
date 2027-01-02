// SPDX-License-Identifier: AGPL-3.0-only

//! The Incident pipeline page's data: the effective configuration of every stage (`harness`) and
//! one event's, alert's or incident's way through the stages (`trace`): intake, the adapter, the
//! cluster, the agent's formation, the incident, the agent's plan with its step judgments, and what
//! ran. Read-only; editing stays on the Event sources, Execution rules and Incident guide pages. Task health is in the status API ([`super::health`]).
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
    let agent = agent::conf(s);
    let groups: Vec<Value> = s
        .store
        .groups()
        .unwrap_or_default()
        .into_iter()
        .map(|g| g.name)
        .chain(std::iter::once(policy::DEFAULT_GROUP.to_string()))
        .map(|g| {
            let db = st.db.lock().unwrap();
            let (pol, from) = policy::policy_for(&db, &g);
            let guide = policy::guide_for(&db, &g, "");
            json!({"group": g, "stage": pol.stage.as_str(), "from": from, "run_as": policy::run_as_for(&db, &g),
                   "plan_scope": guide.plan_scope.unwrap_or_default().as_str(), "auto": pol.auto})
        })
        .collect();
    let guide_scopes: i64 =
        st.db.lock().unwrap().query_row("SELECT COUNT(*) FROM incident_guide", [], |r| r.get(0)).unwrap_or(0);
    let open = policy::guide_for(&st.db.lock().unwrap(), "", "").open.unwrap_or_default();
    Ok(json!({
        "intake": {"channels": intake::CHANNELS, "sources": sources, "rate_per_sec": c.rate_per_sec,
                   "rate_burst": c.rate_burst, "queue_max": c.queue_max, "body_max_kb": c.body_max_kb,
                   "commit_ms": c.commit_ms, "retry_max": c.retry_max},
        "adapters": {"fingerprint_by": c.keys.fingerprint_by},
        "cluster": {"tick_sec": c.tick_sec, "by": virca_incident::cluster::BY, "gap_min": strategy::CLUSTER_GAP_MS / 60_000,
                    "session_max_hours": c.session_max_hours, "reopen_min": c.reopen_min,
                    "open": {"at_least": open.at_least.unwrap_or(Severity::Warning).as_str(), "count": open.count.unwrap_or(1)}},
        "agent": {"enabled": agent.shadow, "runs_per_day": agent.max_per_day,
                  "formations_per_day": agent.form_max_per_day, "groups": groups, "guide_scopes": guide_scopes,
                  "processor_on": processor_on(s)},
        "runs": {"max_running": c.agent_max_running, "timeout_sec": c.agent_timeout_sec, "session_hours": c.agent_session_hours,
                 "raw_keep_days": c.raw_keep_days, "incident_keep_days": c.incident_keep_days},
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
        "SELECT i.id, i.received_ms, i.alert, t.incident_id, t.note, t.raw_id FROM alert_item i JOIN alert_trace t ON t.item_id = i.id WHERE {clause} ORDER BY i.id LIMIT 200"
    );
    let Ok(mut q) = db.prepare(&sql) else { return vec![] };
    q.query_map([id], |r| {
        let a: Value = serde_json::from_str(&r.get::<_, String>(2)?).unwrap_or(Value::Null);
        Ok(json!({"id": r.get::<_, i64>(0)?, "received_ms": r.get::<_, i64>(1)?, "name": a["name"], "severity": a["severity"],
                  "status": a["status"], "host": a["host"], "fingerprint": a["fingerprint"], "action_group": a["action_group"],
                  "source": a["source"], "incident_id": r.get::<_, i64>(3)?, "note": r.get::<_, String>(4)?,
                  "event_id": r.get::<_, i64>(5)?}))
    })
    .map(|rows| rows.flatten().collect())
    .unwrap_or_default()
}

fn incident_stages(s: &State, db: &Connection, iid: i64, out: &mut Vec<Value>) {
    let row = db
        .query_row(&format!("SELECT {INCIDENT_COLS} FROM incident WHERE id=?1"), [iid], incident_row)
        .optional()
        .ok()
        .flatten();
    let Some(inc) = row else {
        out.push(stage("incident", false, format!("incident #{iid} is gone (incident.keep.days)"), Value::Null));
        return;
    };
    out.push(stage(
        "cluster",
        true,
        format!(
            "{} · by {} · {} alert(s) · session {} (last alert {})",
            inc["name"].as_str().unwrap_or(""),
            inc["by"],
            inc["count"],
            if inc["session_open"].as_bool() == Some(true) { "open" } else { "ended" },
            fmt_ms(inc["last_alert_ms"].as_i64().unwrap_or(0))
        ),
        json!({"name": inc["name"], "by": inc["by"], "attrs": inc["attrs"], "group_key": inc["group_key"], "count": inc["count"],
               "recurred": inc["recurred"], "priority": inc["priority"]}),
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
    // How it formed: the agent's judgment (it named the incident `agent`), else the fixed key.
    let formed = timeline.iter().find(|t| t["kind"] == "opened").map(|t| t["text"].as_str().unwrap_or("").to_string());
    out.push(stage(
        "formation",
        true,
        if inc["name"] == "agent" {
            formed.clone().unwrap_or_else(|| "formed by the incident agent".into())
        } else {
            "opened by the fixed key (the agent did not form it)".to_string()
        },
        json!({"formed_by": if inc["name"] == "agent" { "agent" } else { "fixed_key" }}),
    ));
    let opened = inc["opened"].as_bool().unwrap_or(false);
    if !opened {
        out.push(stage("incident", false, "recorded only: below the open level, it has not opened", inc.clone()));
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
    // The agent's latest plan with each step's judgment (shadow plans are recorded only).
    let plan: Option<(i64, String, String, String)> = db
        .query_row(
            "SELECT version, mode, hypothesis, steps FROM incident_plan WHERE incident_id=?1 AND mode<>'candidate' ORDER BY version DESC LIMIT 1",
            [iid],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()
        .ok()
        .flatten();
    match plan {
        Some((version, mode, hypothesis, steps)) => {
            let steps: Value = serde_json::from_str(&steps).unwrap_or(json!([]));
            let forbidden =
                steps.as_array().into_iter().flatten().filter(|s| s["judgment"]["verdict"] == "forbidden").count();
            out.push(stage(
                "plan",
                forbidden == 0,
                format!("{mode} plan v{version}: {}", agent_loop::trim(&hypothesis, 200)),
                json!({"version": version, "mode": mode, "steps": steps}),
            ));
        }
        None => out.push(stage("plan", false, "no plan from the incident agent", Value::Null)),
    }
    let runs = agent_loop::runs_of(s, db, iid);
    let asks: Vec<&Value> = timeline.iter().filter(|t| t["kind"] == "ask").collect();
    out.push(stage(
        "actions",
        !runs.iter().any(|r| r["status"].as_str().is_some_and(|x| x == "failed" || x.contains("error"))),
        if runs.is_empty() && asks.is_empty() {
            "nothing ran".to_string()
        } else {
            format!("{} run(s), {} approval request(s)", runs.len(), asks.len())
        },
        json!({"runs": runs, "timeline": timeline}),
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
                            "cluster",
                            !pending,
                            if pending {
                                "waiting: not placed in a cluster yet".to_string()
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
