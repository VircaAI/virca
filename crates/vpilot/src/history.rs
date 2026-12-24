// SPDX-License-Identifier: AGPL-3.0-only
//! The console's Settings history: who changed which AI setting, profile or route, newest first,
//! from `pilot_audit`. Keyset pages on the entry id. It shows names only: the changed setting keys
//! (`llm.settings`), never values, key hints or provider details (the audit's other details are
//! left out), and not the per-call `ai.call` entries.

use serde::Deserialize;
use serde_json::{json, Value};

use crate::api::{err, ApiResult, StatusCode};
use crate::caller::Principal;
use crate::state::State;

pub const PAGE_DEFAULT: i64 = 50;
pub const PAGE_MAX: i64 = 200;

/// Actions that are setting changes (and connection tests), shown in the history.
const ACTIONS: &[&str] = &[
    "llm.settings",
    "llm.key_set",
    "llm.key_removed",
    "llm.test",
    "llm.models",
    "ai.enabled",
    "ai.profile.upsert",
    "ai.profile.delete",
    "ai.routes.update",
];

#[derive(Debug, Default, Deserialize)]
pub struct HistoryQuery {
    #[serde(default)]
    pub actor: String,
    #[serde(default)]
    pub action: String,
    /// Text in the target or the changed key names.
    #[serde(default)]
    pub q: String,
    #[serde(default)]
    pub since_ms: Option<i64>,
    #[serde(default)]
    pub until_ms: Option<i64>,
    #[serde(default)]
    pub limit: Option<i64>,
    /// `next` of the previous page: entries older than this id.
    #[serde(default)]
    pub before: Option<i64>,
}

fn like(s: &str) -> String {
    format!("%{}%", s.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_"))
}

/// `GET /pilot/api/history`.
pub fn list(s: &State, p: &Principal, q: &HistoryQuery) -> ApiResult<Value> {
    p.need("view")?;
    if !q.action.is_empty() && !ACTIONS.contains(&q.action.as_str()) {
        return Err(err(StatusCode::BAD_REQUEST, format!("action: one of {}", ACTIONS.join(", "))));
    }
    let limit = q.limit.unwrap_or(PAGE_DEFAULT).clamp(1, PAGE_MAX);
    let list = ACTIONS.iter().map(|a| format!("'{a}'")).collect::<Vec<_>>().join(",");
    let mut sql = format!("SELECT id, at_ms, actor, action, target, detail FROM pilot_audit WHERE action IN ({list})");
    let mut args: Vec<rusqlite::types::Value> = Vec::new();
    fn add(sql: &mut String, args: &mut Vec<rusqlite::types::Value>, cond: &str, v: rusqlite::types::Value) {
        args.push(v);
        sql.push_str(&cond.replace('?', &format!("?{}", args.len())));
    }
    if !q.actor.is_empty() {
        add(&mut sql, &mut args, " AND actor=?", q.actor.clone().into());
    }
    if !q.action.is_empty() {
        add(&mut sql, &mut args, " AND action=?", q.action.clone().into());
    }
    if !q.q.is_empty() {
        // Key names live in the detail of llm.settings only; other details are never searched.
        args.push(like(&q.q).into());
        let n = args.len();
        sql.push_str(&format!(
            " AND (target LIKE ?{n} ESCAPE '\\' OR (action='llm.settings' AND detail LIKE ?{n} ESCAPE '\\'))"
        ));
    }
    if let Some(v) = q.since_ms {
        add(&mut sql, &mut args, " AND at_ms>=?", v.into());
    }
    if let Some(v) = q.until_ms {
        add(&mut sql, &mut args, " AND at_ms<?", v.into());
    }
    if let Some(v) = q.before {
        add(&mut sql, &mut args, " AND id<?", v.into());
    }
    sql.push_str(&format!(" ORDER BY id DESC LIMIT {}", limit + 1));
    let db = s.store.db.lock().unwrap();
    let mut st = db.prepare(&sql).map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let mut rows: Vec<Value> = st
        .query_map(rusqlite::params_from_iter(args.iter()), |r| {
            let action: String = r.get(3)?;
            let detail: String = r.get(5)?;
            let keys: Vec<String> = if action == "llm.settings" {
                detail.split(',').filter(|k| !k.is_empty()).map(str::to_string).collect()
            } else {
                Vec::new()
            };
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "at_ms": r.get::<_, i64>(1)?,
                "actor": r.get::<_, String>(2)?,
                "action": action,
                "target": r.get::<_, String>(4)?,
                "keys": keys,
            }))
        })
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .flatten()
        .collect();
    let next = (rows.len() as i64 > limit).then(|| {
        rows.truncate(limit as usize);
        rows.last().map(|r| r["id"].clone()).unwrap_or(Value::Null)
    });
    Ok(json!({"entries": rows, "next": next, "actions": ACTIONS}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn history_pages_by_id_filters_and_never_shows_values() {
        let s = State::for_test();
        for i in 0..7 {
            s.store.audit("ada", "llm.settings", "llm", "llm.daily.max_tokens,llm.model", 1000 + i);
        }
        s.store.audit("bob", "llm.key_set", "llm", "…9876", 2000);
        s.store.audit("bob", "ai.profile.upsert", "fast", "openai:fast", 2001);
        s.store.audit("system", "ai.call", "ask_1_1", "model=m in=1 out=2", 2002);
        let p = Principal { name: "v".into(), perms: vec!["view".into()] };
        let mut seen = Vec::new();
        let mut before = None;
        loop {
            let v = list(&s, &p, &HistoryQuery { limit: Some(4), before, ..Default::default() }).unwrap();
            let text = v.to_string();
            assert!(!text.contains("9876") && !text.contains("openai:fast") && !text.contains("model=m"), "{text}");
            seen.extend(v["entries"].as_array().unwrap().iter().map(|e| e["id"].as_i64().unwrap()));
            match v["next"].as_i64() {
                Some(n) => before = Some(n),
                None => break,
            }
        }
        assert_eq!(seen.len(), 9, "ai.call is not a setting change");
        assert!(seen.windows(2).all(|w| w[0] > w[1]), "newest first, no repeats");
        let v = list(&s, &p, &HistoryQuery { actor: "bob".into(), ..Default::default() }).unwrap();
        assert_eq!(v["entries"].as_array().unwrap().len(), 2);
        let v = list(&s, &p, &HistoryQuery { q: "max_tokens".into(), ..Default::default() }).unwrap();
        assert_eq!(v["entries"].as_array().unwrap().len(), 7);
        assert_eq!(v["entries"][0]["keys"], json!(["llm.daily.max_tokens", "llm.model"]));
        let v = list(&s, &p, &HistoryQuery { q: "9876".into(), ..Default::default() }).unwrap();
        assert_eq!(v["entries"].as_array().unwrap().len(), 0, "details are not searchable");
        let bad = HistoryQuery { action: "ai.call".into(), ..Default::default() };
        assert_eq!(list(&s, &p, &bad).unwrap_err().0, StatusCode::BAD_REQUEST);
    }
}
