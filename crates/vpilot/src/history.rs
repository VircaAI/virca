// SPDX-License-Identifier: AGPL-3.0-only
//! The console's Audit Log and Settings history, both views of `pilot_audit` (the one record of
//! changes, see `virca_proto::change`). Settings history is the changes only: AI settings, routes,
//! budgets and profiles, old -> new, keys only as changed. Same shape as VSERV's.

use serde::Deserialize;
use serde_json::{json, Value};

use crate::api::{err, ApiResult, StatusCode};
use crate::caller::Principal;
use crate::state::State;
use crate::store::AuditFilter;

pub const PAGE_DEFAULT: i64 = 50;
pub const PAGE_MAX: i64 = 500;

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct HistoryQuery {
    pub prefix: String,
    pub actor: String,
    pub since_ms: i64,
    pub until_ms: i64,
    pub offset: i64,
    pub limit: i64,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct AuditQuery {
    pub offset: i64,
    pub limit: i64,
    pub from_ms: i64,
    pub to_ms: i64,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub q: String,
    pub id: i64,
}

/// The key a change reads as (the Rust side of `store::CHANGE_KEY`).
fn change_key(action: &str, target: &str) -> String {
    if action.starts_with("ai.profile.") {
        format!("profile.{target}")
    } else {
        target.to_string()
    }
}

fn page(limit: i64) -> i64 {
    if limit <= 0 {
        PAGE_DEFAULT
    } else {
        limit.min(PAGE_MAX)
    }
}

fn ise(e: anyhow::Error) -> crate::api::ApiError {
    err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
}

/// `GET /pilot/api/settings/history`: the changes in `pilot_audit`, newest first.
pub fn list(s: &State, p: &Principal, q: &HistoryQuery) -> ApiResult<Value> {
    p.need("view")?;
    let f = AuditFilter {
        actor: q.actor.clone(),
        from_ms: q.since_ms.max(0),
        to_ms: q.until_ms.max(0),
        changes_only: true,
        key_prefix: q.prefix.clone(),
        ..Default::default()
    };
    let (limit, offset) = (page(q.limit), q.offset.max(0));
    let (items, total) = s.store.audit_page(&f, offset, limit).map_err(ise)?;
    let entries: Vec<Value> = items
        .iter()
        .map(|e| {
            json!({"id": e.id, "at_ms": e.at_ms, "actor": e.actor, "action": e.action, "key": change_key(&e.action, &e.target),
                   "detail": e.detail, "old": e.old_value, "new": e.new_value, "secret": e.secret})
        })
        .collect();
    Ok(json!({"entries": entries, "total": total, "offset": offset, "limit": limit, "own_history": []}))
}

/// `GET /pilot/api/audit`: everything in `pilot_audit` (changes and other events), newest first.
pub fn audit(s: &State, p: &Principal, q: &AuditQuery) -> ApiResult<Value> {
    p.need("view")?;
    let f = AuditFilter {
        actor: q.actor.clone(),
        action: q.action.clone(),
        q: if q.target.is_empty() { q.q.clone() } else { q.target.clone() },
        from_ms: q.from_ms.max(0),
        to_ms: q.to_ms.max(0),
        id: q.id.max(0),
        ..Default::default()
    };
    let (limit, offset) = (page(q.limit), q.offset.max(0));
    let (items, total) = s.store.audit_page(&f, offset, limit).map_err(ise)?;
    Ok(json!({"items": items, "total": total, "offset": offset, "limit": limit}))
}

/// `GET /pilot/api/audit/actions`.
pub fn actions(s: &State, p: &Principal) -> ApiResult<Value> {
    p.need("view")?;
    let a: Vec<Value> = s
        .store
        .audit_actions()
        .map_err(ise)?
        .into_iter()
        .map(|(action, count)| json!({"action": action, "count": count}))
        .collect();
    Ok(json!({"actions": a}))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn admin() -> Principal {
        Principal { name: "ada".into(), perms: vec!["view".into(), "settings.manage".into()] }
    }

    #[test]
    fn a_setting_change_is_one_audit_row_old_to_new_and_keys_only_as_changed() {
        crate::secrets::init_for_test();
        let s = State::for_test();
        s.store.set_setting("llm.daily.max_tokens", "1000", "ada", 1).unwrap();
        s.store.set_setting("llm.daily.max_tokens", "1000", "ada", 2).unwrap(); // unchanged: no row
        s.store.set_setting("llm.daily.max_tokens", "2000", "mcp:ops", 3).unwrap();
        s.store.set_setting("llm.api_key", &crate::secrets::seal("sk-secret-9876").unwrap(), "ada", 4).unwrap();
        s.store.set_setting("llm.api_key.hint", "9876", "ada", 4).unwrap();
        s.store.audit("system", "ai.call", "ask_1_1", "model=m in=1 out=2", 5);
        let p = admin();
        let h = list(&s, &p, &HistoryQuery::default()).unwrap();
        let e = h["entries"].as_array().unwrap();
        assert_eq!(h["total"], 4, "changes only, one per change: {h}");
        let max: Vec<&Value> = e.iter().filter(|x| x["key"] == "llm.daily.max_tokens").collect();
        assert_eq!(max.len(), 2);
        assert_eq!(
            (max[0]["old"].as_str(), max[0]["new"].as_str(), max[0]["actor"].as_str()),
            (Some("1000"), Some("2000"), Some("mcp:ops"))
        );
        assert_eq!(max[1]["old"], Value::Null);
        for k in ["llm.api_key", "llm.api_key.hint"] {
            let r = e.iter().find(|x| x["key"] == k).unwrap();
            assert_eq!((r["secret"].as_bool(), r["new"].as_str()), (Some(true), Some("")), "{k}");
        }
        let all = audit(&s, &p, &AuditQuery::default()).unwrap();
        assert_eq!(all["total"], 5, "the Audit Log has the other events too");
        let text = all.to_string();
        assert!(!text.contains("9876") && !text.contains("sk-secret") && !text.contains("v1:"), "{text}");
        let one = audit(&s, &p, &AuditQuery { id: e[0]["id"].as_i64().unwrap(), ..Default::default() }).unwrap();
        assert_eq!(one["total"], 1);
        let pre = list(&s, &p, &HistoryQuery { prefix: "llm.daily".into(), limit: 1, offset: 1, ..Default::default() })
            .unwrap();
        assert_eq!(pre["entries"][0]["new"], "1000");
    }

    /// Every write to the setting and ai_profile tables goes through the store's audit point
    /// (`store::write_setting_in`) or the profile functions that audit their change.
    #[test]
    fn no_setting_write_bypasses_the_audit() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut offenders = vec![];
        let mut stack = vec![dir];
        while let Some(d) = stack.pop() {
            for e in std::fs::read_dir(&d).unwrap().flatten() {
                let path = e.path();
                if path.is_dir() {
                    stack.push(path);
                    continue;
                }
                if path.extension().is_none_or(|x| x != "rs") {
                    continue;
                }
                let full = std::fs::read_to_string(&path).unwrap();
                // Test modules may seed rows directly.
                let text = full.split("#[cfg(test)]").next().unwrap_or("");
                for (n, line) in text.lines().enumerate() {
                    let l = line.to_ascii_uppercase();
                    let setting =
                        ["INTO SETTING ", "UPDATE SETTING ", "DELETE FROM SETTING"].iter().any(|w| l.contains(w));
                    let profile = ["INTO AI_PROFILE", "UPDATE AI_PROFILE", "DELETE FROM AI_PROFILE"]
                        .iter()
                        .any(|w| l.contains(w));
                    let ok_setting = path.ends_with("store.rs");
                    let ok_profile = path.ends_with("profiles.rs");
                    if (setting && !ok_setting) || (profile && !ok_profile) {
                        offenders.push(format!("{}:{}: {}", path.display(), n + 1, line.trim()));
                    }
                }
            }
        }
        assert!(
            offenders.is_empty(),
            "write settings with Store::set_setting(s) / write_setting_in:\n{}",
            offenders.join("\n")
        );
    }
}
