// SPDX-License-Identifier: AGPL-3.0-only

//! Read-only views behind the Incidents menu: incidents and received alerts with the same filters
//! and paging (newest first, `before` = the last id of the previous page), and one incident with
//! its name and attributes, members, timeline, response steps, chain and the raw bodies still kept
//! (event.raw.keep.days).

use super::*;
use serde::Serialize;

/// Filters shared by incidents and alerts. Empty / zero = no filter.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct ViewQuery {
    pub limit: i64,
    /// Page: only ids below this one.
    pub before: i64,
    pub from_ms: i64,
    pub to_ms: i64,
    /// Text in the host, name, title or alerts.
    pub q: String,
    pub source: String,
    /// The highest severity at least this level.
    pub severity: String,
    /// Incidents only: hide sessions that never opened (below the open level).
    pub opened: bool,
    /// Incidents only: the incident name (its grouping rule), a glob.
    pub name: String,
    /// Incidents only: `key=value` on its by values or fixed attributes.
    pub attr: String,
    /// Incidents only: open or resolved.
    pub state: String,
}

impl ViewQuery {
    pub fn from_args(a: &Value) -> Self {
        serde_json::from_value(a.clone()).unwrap_or_default()
    }

    fn limit(&self) -> i64 {
        if self.limit <= 0 {
            50
        } else {
            self.limit.min(500)
        }
    }

    /// Levels at or above `severity`, for an SQL `IN` list (values come from the enum, never input).
    fn levels(&self) -> ApiResult<Option<Vec<&'static str>>> {
        if self.severity.trim().is_empty() {
            return Ok(None);
        }
        let min = Severity::parse(self.severity.trim())
            .ok_or_else(|| err(StatusCode::BAD_REQUEST, "severity is normal, minor, warning, major or critical"))?;
        Ok(Some(
            [Severity::Normal, Severity::Minor, Severity::Warning, Severity::Major, Severity::Critical]
                .into_iter()
                .filter(|s| *s >= min)
                .map(|s| s.as_str())
                .collect(),
        ))
    }
}

fn like(v: &str) -> String {
    format!("%{}%", v.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_"))
}

/// `"source":"<name>"` as it appears in the stored JSON (serde writes no spaces).
fn source_like(v: &str) -> String {
    like(&format!("\"source\":{}", serde_json::to_string(v.trim()).unwrap_or_default()))
}

pub fn list_incidents(s: &State, p: &Principal, f: &ViewQuery) -> ApiResult<Value> {
    p.need("incident.view")?;
    let st = store()?;
    let db = st.db.lock().unwrap();
    let mut sql = format!("SELECT {INCIDENT_COLS} FROM incident WHERE 1=1");
    let mut args: Vec<rusqlite::types::Value> = Vec::new();
    if f.before > 0 {
        sql.push_str(" AND id < ?");
        args.push(f.before.into());
    }
    if f.from_ms > 0 {
        sql.push_str(" AND created_ms >= ?");
        args.push(f.from_ms.into());
    }
    if f.to_ms > 0 {
        sql.push_str(" AND created_ms <= ?");
        args.push(f.to_ms.into());
    }
    if f.opened {
        sql.push_str(" AND opened = 1");
    }
    if matches!(f.state.trim(), "open" | "resolved") {
        sql.push_str(" AND state = ?");
        args.push(f.state.trim().to_string().into());
    }
    if !f.name.trim().is_empty() {
        // A glob: * matches any run of characters.
        sql.push_str(" AND name LIKE ? ESCAPE '\\'");
        let pat = f.name.trim().replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_").replace('*', "%");
        args.push(pat.into());
    }
    if let Some((k, v)) = f.attr.split_once('=') {
        let (k, v) = (k.trim(), v.trim());
        if !k.is_empty() {
            sql.push_str(" AND (json_extract(attrs, ?) = ? OR json_extract(by_values, ?) = ?)");
            let path = format!("$.\"{}\"", k.replace('"', ""));
            for x in [path.clone(), v.to_string(), path, v.to_string()] {
                args.push(x.into());
            }
        }
    }
    if !f.q.trim().is_empty() {
        sql.push_str(" AND (name LIKE ? ESCAPE '\\' OR title LIKE ? ESCAPE '\\' OR members LIKE ? ESCAPE '\\')");
        for _ in 0..3 {
            args.push(like(f.q.trim()).into());
        }
    }
    if !f.source.trim().is_empty() {
        sql.push_str(" AND members LIKE ? ESCAPE '\\'");
        args.push(source_like(&f.source).into());
    }
    if let Some(levels) = f.levels()? {
        sql.push_str(&format!(
            " AND max_severity IN ({})",
            levels.iter().map(|l| format!("'{l}'")).collect::<Vec<_>>().join(",")
        ));
    }
    sql.push_str(" ORDER BY id DESC LIMIT ?");
    args.push(f.limit().into());
    let mut q = db.prepare(&sql).map_err(db_err)?;
    let rows: Vec<Value> =
        q.query_map(rusqlite::params_from_iter(args), incident_row).map_err(db_err)?.flatten().collect();
    let str_of = |v: &Value| v.as_str().unwrap_or("").to_string();
    let incidents: Vec<IncidentSummary> = rows
        .iter()
        .map(|r| {
            let id = r["id"].as_i64().unwrap_or(0);
            let opened = r["opened"].as_bool() == Some(true);
            let mut sources: Vec<String> = r["members"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|m| m["alert"]["source"].as_str().map(str::to_string))
                .collect();
            sources.sort();
            sources.dedup();
            let map = |v: &Value| -> BTreeMap<String, String> {
                v.as_object().map(|m| m.iter().map(|(k, x)| (k.clone(), str_of(x))).collect()).unwrap_or_default()
            };
            IncidentSummary {
                id,
                name: str_of(&r["name"]),
                by: map(&r["by"]),
                attrs: map(&r["attrs"]),
                group_key: str_of(&r["group_key"]),
                title: str_of(&r["title"]),
                max_severity: str_of(&r["max_severity"]),
                count: r["count"].as_i64().unwrap_or(0),
                opened,
                root_id: r["root_id"].as_i64().unwrap_or(0),
                prev_id: r["prev_id"].as_i64().unwrap_or(0),
                responses: r["responses"].as_array().into_iter().flatten().map(str_of).collect(),
                created_ms: r["created_ms"].as_i64().unwrap_or(0),
                last_alert_ms: r["last_alert_ms"].as_i64().unwrap_or(0),
                session_open: r["session_open"].as_bool() == Some(true),
                recurred: r["recurred"].as_i64().unwrap_or(0),
                sources,
                notified: opened,
                state: str_of(&r["state"]),
                resolved_ms: r["resolved_ms"].as_i64().unwrap_or(0),
                resolved_by: str_of(&r["resolved_by"]),
                resolved_note: str_of(&r["resolved_note"]),
                mode: str_of(&r["mode"]),
                sender_key: str_of(&r["sender_key"]),
                sender_url: str_of(&r["sender_url"]),
                sender_state: str_of(&r["sender_state"]),
                ack_ms: r["ack_ms"].as_i64().unwrap_or(0),
                ack_by: str_of(&r["ack_by"]),
                held: r["held"].as_bool() == Some(true),
                actions: actions::actions_of(&db, id)
                    .into_iter()
                    .map(|a| IncidentAction {
                        response: str_of(&a["response"]),
                        phase: str_of(&a["phase"]),
                        kind: str_of(&a["kind"]),
                        status: str_of(&a["status"]),
                        reference: str_of(&a["ref"]),
                        outcome: Some(str_of(&a["outcome"])).filter(|x| !x.is_empty()),
                    })
                    .collect(),
                runs: actions::runs_of(s, &db, id)
                    .into_iter()
                    .map(|x| IncidentRun {
                        kind: str_of(&x["kind"]),
                        name: str_of(&x["name"]),
                        status: str_of(&x["status"]),
                        link: str_of(&x["link"]),
                    })
                    .collect(),
            }
        })
        .collect();
    let next = if incidents.len() as i64 == f.limit() { incidents.last().map(|r| r.id) } else { None };
    Ok(json!(IncidentList { incidents, next_before: next }))
}

/// `GET /api/incidents`: one page, newest first. Members' labels are left to the detail.
#[derive(Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct IncidentList {
    pub incidents: Vec<IncidentSummary>,
    /// Pass as `before` for the next page; null on the last page.
    pub next_before: Option<i64>,
}

#[derive(Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct IncidentSummary {
    pub id: i64,
    /// The grouping rule that made it.
    pub name: String,
    /// The values it was grouped by.
    pub by: BTreeMap<String, String>,
    /// The grouping rule's fixed attributes.
    pub attrs: BTreeMap<String, String>,
    pub group_key: String,
    pub title: String,
    pub max_severity: String,
    pub count: i64,
    /// False while the session is below the open level (recorded only).
    pub opened: bool,
    pub root_id: i64,
    pub prev_id: i64,
    /// The response rules that ran on it.
    pub responses: Vec<String>,
    pub created_ms: i64,
    pub last_alert_ms: i64,
    /// New alerts of its key still join it.
    pub session_open: bool,
    /// Times it came back after closing automatically.
    pub recurred: i64,
    pub sources: Vec<String>,
    /// Sent as incident.opened (every opened incident is).
    pub notified: bool,
    pub actions: Vec<IncidentAction>,
    pub runs: Vec<IncidentRun>,
    /// `open` or `resolved` (meaningful when `opened`).
    pub state: String,
    pub resolved_ms: i64,
    /// A person, `source:<name>`, an AI run or a flow run.
    pub resolved_by: String,
    pub resolved_note: String,
    /// `alerts` (grouped) or `incidents` (one sender incident, one VIRCA incident).
    pub mode: String,
    /// Incidents mode: the sender's incident id, its page there and its state as the sender last said.
    pub sender_key: String,
    pub sender_url: String,
    pub sender_state: String,
    /// When it was acknowledged at the sender (0: not), and by whom when the sender said; shown only.
    pub ack_ms: i64,
    pub ack_by: String,
    /// Its sender reopened it after we closed it: its automatic response is held.
    pub held: bool,
}

/// A step a response ran.
#[derive(Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct IncidentAction {
    pub response: String,
    /// `do` or `on:<outcome>`.
    pub phase: String,
    pub kind: String,
    pub status: String,
    /// The run or request it started; "" before it starts.
    #[serde(rename = "ref")]
    pub reference: String,
    /// resolved, unchanged, failed or refused; null while it runs.
    pub outcome: Option<String>,
}

/// A run or approval request the incident led to, with its Web UI link.
#[derive(Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct IncidentRun {
    pub kind: String,
    pub name: String,
    pub status: String,
    pub link: String,
}

pub fn list_alerts(p: &Principal, f: &ViewQuery) -> ApiResult<Value> {
    p.need("incident.view")?;
    let st = store()?;
    let db = st.db.lock().unwrap();
    let mut sql = String::from(
        "SELECT i.id, i.received_ms, i.alert, i.done, COALESCE(t.incident_id, 0), COALESCE(t.raw_id, 0),
                COALESCE(n.opened, -1), COALESCE(n.members, '[]'), COALESCE(t.note, ''), COALESCE(n.name, '')
         FROM alert_item i LEFT JOIN alert_trace t ON t.item_id = i.id LEFT JOIN incident n ON n.id = t.incident_id WHERE 1=1",
    );
    let mut args: Vec<rusqlite::types::Value> = Vec::new();
    if f.before > 0 {
        sql.push_str(" AND i.id < ?");
        args.push(f.before.into());
    }
    if f.from_ms > 0 {
        sql.push_str(" AND i.received_ms >= ?");
        args.push(f.from_ms.into());
    }
    if f.to_ms > 0 {
        sql.push_str(" AND i.received_ms <= ?");
        args.push(f.to_ms.into());
    }
    if !f.q.trim().is_empty() {
        sql.push_str(" AND i.alert LIKE ? ESCAPE '\\'");
        args.push(like(f.q.trim()).into());
    }
    if !f.source.trim().is_empty() {
        sql.push_str(" AND i.alert LIKE ? ESCAPE '\\'");
        args.push(source_like(&f.source).into());
    }
    if let Some(levels) = f.levels()? {
        sql.push_str(&format!(
            " AND ({})",
            levels.iter().map(|l| format!("i.alert LIKE '%\"severity\":\"{l}\"%'")).collect::<Vec<_>>().join(" OR ")
        ));
    }
    sql.push_str(" ORDER BY i.id DESC LIMIT ?");
    args.push(f.limit().into());
    let mut q = db.prepare(&sql).map_err(db_err)?;
    let rows: Vec<Value> = q
        .query_map(rusqlite::params_from_iter(args), |r| {
            let a: Alert = serde_json::from_str(&r.get::<_, String>(2)?).unwrap_or_default();
            let (done, incident, raw_id, opened, members, note, name): (bool, i64, i64, i64, String, String, String) =
                (r.get::<_, i64>(3)? == 1, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?, r.get(8)?, r.get(9)?);
            let in_incident = serde_json::from_str::<Vec<Member>>(&members)
                .ok()
                .and_then(|m| m.into_iter().find(|x| x.alert.fingerprint == a.fingerprint).map(|x| x.count))
                .unwrap_or(1);
            let outcome = if !done {
                "waiting for the processor".to_string()
            } else if incident == 0 {
                if note.is_empty() { "not traced".to_string() } else { note }
            } else if opened == 0 {
                format!("{name} #{incident}, not opened: {note}")
            } else if note.is_empty() {
                format!("{name} #{incident}")
            } else {
                format!("{name} #{incident}: {note}")
            };
            Ok(json!({"id": r.get::<_, i64>(0)?, "received_ms": r.get::<_, i64>(1)?,
                "source": a.source, "name": a.name, "status": a.status, "severity": a.severity, "host": a.host,
                "action_group": a.action_group, "fingerprint": a.fingerprint, "count_in_incident": in_incident,
                "incident_id": incident, "incident_name": name, "opened": opened == 1, "outcome": outcome, "raw_kept": raw_id > 0}))
        })
        .map_err(db_err)?
        .flatten()
        .collect();
    let next = if rows.len() as i64 == f.limit() { rows.last().and_then(|r| r["id"].as_i64()) } else { None };
    Ok(json!({"alerts": rows, "next_before": next}))
}

use virca_incident::incident::Member;

/// Extra fields for one incident: chain neighbours, sources and the raw bodies still kept.
pub fn detail_extra(db: &Connection, v: &mut Value) {
    let id = v["id"].as_i64().unwrap_or(0);
    let next: Option<i64> = db
        .query_row("SELECT id FROM incident WHERE prev_id=?1 ORDER BY id LIMIT 1", [id], |r| r.get(0))
        .optional()
        .ok()
        .flatten();
    v["next_id"] = json!(next.unwrap_or(0));
    let mut sources: Vec<String> = v["members"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|m| m["alert"]["source"].as_str().map(str::to_string))
        .collect();
    sources.sort();
    sources.dedup();
    v["sources"] = json!(sources);
    let Ok(mut q) = db.prepare(
        "SELECT DISTINCT r.id, r.source, r.received_ms, r.raw FROM alert_trace t JOIN event_raw r ON r.id = t.raw_id WHERE t.incident_id=?1 ORDER BY r.id LIMIT 20",
    ) else {
        return;
    };
    let raws: Vec<Value> = q
        .query_map([id], |r| {
            let raw: Vec<u8> = r.get(3)?;
            let body = serde_json::from_slice::<Value>(&raw).unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&raw).into_owned()));
            Ok(json!({"id": r.get::<_, i64>(0)?, "source": r.get::<_, String>(1)?, "received_ms": r.get::<_, i64>(2)?, "body": body}))
        })
        .map(|it| it.flatten().collect())
        .unwrap_or_default();
    v["raw"] = json!(raws);
}
