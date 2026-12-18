// SPDX-License-Identifier: AGPL-3.0-only

//! Action groups (docs/concepts.md): the unit hosts belong to, functions are deployed
//! to and runs happen in. Each group has one OS, a free-form description, and tags (often
//! `key=value`) that each site uses to split groups its own way (business, technology, env, site).
//! A host belongs to one group; the server can move it, and vgent then drops the function files it
//! got for the old group before syncing the new group's files.

use std::sync::Arc;

use axum::extract::{Path, State as AxState};
use axum::http::StatusCode;
use axum::routing::{get, put};
use axum::{Json, Router};
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use virca_proto::now_ms;

use crate::api::{err, ApiResult, Auth};
use crate::api_ops::Principal;
use crate::registry::State;
use crate::store::Store;

pub const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS action_group (
  name        TEXT PRIMARY KEY,
  os          TEXT NOT NULL,              -- linux | darwin | windows
  purpose     TEXT NOT NULL DEFAULT '',   -- unused; folded into description on start
  description TEXT NOT NULL DEFAULT '',
  tags        TEXT NOT NULL DEFAULT '',   -- comma separated
  created_by  TEXT NOT NULL,
  created_ms  INTEGER NOT NULL,
  updated_ms  INTEGER NOT NULL
);
";

#[derive(Debug, Clone, Serialize)]
pub struct ActionGroup {
    pub name: String,
    pub os: String,
    pub description: String,
    pub tags: Vec<String>,
    pub created_by: String,
    pub created_ms: i64,
    pub updated_ms: i64,
}

fn row(r: &rusqlite::Row) -> rusqlite::Result<ActionGroup> {
    Ok(ActionGroup {
        name: r.get(0)?,
        os: r.get(1)?,
        description: r.get(2)?,
        tags: r.get::<_, String>(3)?.split(',').map(str::trim).filter(|t| !t.is_empty()).map(String::from).collect(),
        created_by: r.get(4)?,
        created_ms: r.get(5)?,
        updated_ms: r.get(6)?,
    })
}

const COLS: &str = "name, os, description, tags, created_by, created_ms, updated_ms";

impl Store {
    pub fn group(&self, name: &str) -> anyhow::Result<Option<ActionGroup>> {
        let db = self.db.lock().unwrap();
        db.query_row(&format!("SELECT {COLS} FROM action_group WHERE name=?1"), [name], row)
            .optional()
            .map_err(Into::into)
    }

    pub fn groups(&self) -> anyhow::Result<Vec<ActionGroup>> {
        let db = self.db.lock().unwrap();
        let mut st = db.prepare(&format!("SELECT {COLS} FROM action_group ORDER BY name"))?;
        let v = st.query_map([], row)?.collect::<Result<Vec<_>, _>>()?;
        Ok(v)
    }

    /// Inserts or updates a group. Returns false when inserting a name that exists (`create`).
    pub fn put_group(&self, g: &ActionGroup, create: bool) -> anyhow::Result<bool> {
        let db = self.db.lock().unwrap();
        let tags = g.tags.join(",");
        if create {
            let n = db.execute(
                &format!("INSERT OR IGNORE INTO action_group ({COLS}) VALUES (?1,?2,?3,?4,?5,?6,?6)"),
                params![g.name, g.os, g.description, tags, g.created_by, g.created_ms],
            )?;
            return Ok(n > 0);
        }
        let n = db.execute(
            "UPDATE action_group SET os=?2, description=?3, tags=?4, updated_ms=?5 WHERE name=?1",
            params![g.name, g.os, g.description, tags, g.updated_ms],
        )?;
        Ok(n > 0)
    }

    pub fn fold_purpose(&self) -> anyhow::Result<()> {
        let db = self.db.lock().unwrap();
        db.execute(
            "UPDATE action_group SET description = CASE WHEN description='' THEN purpose ELSE description || char(10) || purpose END,
             purpose='' WHERE purpose<>''",
            [],
        )?;
        Ok(())
    }

    pub fn delete_group(&self, name: &str) -> anyhow::Result<bool> {
        let db = self.db.lock().unwrap();
        Ok(db.execute("DELETE FROM action_group WHERE name=?1", [name])? > 0)
    }
}

pub fn valid_group_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// Group name for a vgent that did not set one.
pub fn default_name(os: &str) -> String {
    format!("default-{os}")
}

/// Makes sure the group a host reports exists; a new name becomes a group with the host's OS.
pub fn ensure(s: &Store, name: &str, os: &str, by: &str) -> anyhow::Result<()> {
    if s.group(name)?.is_none() && valid_group_name(name) {
        let now = now_ms();
        let g = ActionGroup {
            name: name.into(),
            os: os.into(),
            description: String::new(),
            tags: vec![],
            created_by: by.into(),
            created_ms: now,
            updated_ms: now,
        };
        if s.put_group(&g, true)? {
            s.audit(by, "group.create", name, &format!("os {os} (first host)"), now);
        }
    }
    Ok(())
}

/// Groups that hosts and deployments already use but the table lacks (databases from before groups).
/// Also folds the old `purpose` column into `description`.
pub fn backfill(s: &Store) -> anyhow::Result<()> {
    s.fold_purpose()?;
    for h in s.list()? {
        if !h.action_group.is_empty() {
            ensure(s, &h.action_group, crate::content::fn_os(&h.os_type), "system")?;
        }
    }
    Ok(())
}

/// True when this host may run things: its OS matches its group's OS.
pub fn host_matches(s: &State, host: &crate::store::Host) -> bool {
    s.store.group(&host.action_group).ok().flatten().is_some_and(|g| g.os == crate::content::fn_os(&host.os_type))
}

fn require_manager(p: &Principal) -> ApiResult<()> {
    p.need("group.manage")?;
    Ok(())
}

/// Every group with its hosts and deployed function files.
pub fn list(s: &State, p: &Principal) -> ApiResult<Value> {
    p.need("view")?;
    let hosts = s.store.list()?;
    let deployed = s.store.deployments(None, None)?;
    let groups: Vec<Value> = s
        .store
        .groups()?
        .into_iter()
        .map(|g| {
            let hs: Vec<Value> = hosts
                .iter()
                .filter(|h| h.action_group == g.name)
                .map(|h| {
                    let os = crate::content::fn_os(&h.os_type);
                    json!({"id": h.virca_id, "hostname": h.hostname, "os": os, "lib_state": h.lib_state,
                        "connected": s.sender(&h.virca_id).is_some(), "tags": h.tags, "os_mismatch": os != g.os})
                })
                .collect();
            let mut v = serde_json::to_value(&g).unwrap_or_default();
            v["hosts"] = json!(hs);
            v["functions"] = json!(deployed.iter().filter(|d| d.action_group == g.name).collect::<Vec<_>>());
            v
        })
        .collect();
    Ok(json!({ "groups": groups }))
}

#[derive(Deserialize)]
pub struct GroupBody {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub os: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub tags: Vec<String>,
}

/// Tags of a group or a host: free text or `key=value`. They are stored and sent to the host as
/// one comma separated line, so what cannot survive that is refused.
pub(crate) fn clean_tags(tags: &[String]) -> ApiResult<Vec<String>> {
    let v: Vec<String> = tags.iter().map(|t| t.trim().to_string()).filter(|t| !t.is_empty()).collect();
    for t in &v {
        let bad = |why: &str| Err(err(StatusCode::BAD_REQUEST, format!("tag {t:?}: {why}")));
        if t.contains(',') {
            return Err(err(StatusCode::BAD_REQUEST, "a tag must not contain ','"));
        }
        if t.chars().any(char::is_control) {
            return bad("no line breaks or control characters");
        }
        if t.chars().count() > 64 {
            return bad("at most 64 characters");
        }
        if let Some((k, val)) = t.split_once('=') {
            if k.trim().is_empty() || val.trim().is_empty() {
                return bad("key=value needs both a key and a value");
            }
        }
    }
    // Identical tags collapse; one key may carry several values (role=web, role=db).
    let mut out: Vec<String> = Vec::new();
    for t in v {
        if !out.contains(&t) {
            out.push(t);
        }
    }
    Ok(out)
}

pub fn create(s: &State, p: &Principal, b: &GroupBody) -> ApiResult<Value> {
    require_manager(p)?;
    if !valid_group_name(&b.name) {
        return Err(err(StatusCode::BAD_REQUEST, "name must be 1-64 chars of a-z 0-9 _ -"));
    }
    if !crate::content::OSES.contains(&b.os.as_str()) {
        return Err(err(StatusCode::BAD_REQUEST, format!("os must be one of {}", crate::content::OSES.join(", "))));
    }
    let now = now_ms();
    let who = p.who();
    let g = ActionGroup {
        name: b.name.clone(),
        os: b.os.clone(),
        description: b.description.trim().into(),
        tags: clean_tags(&b.tags)?,
        created_by: who.clone(),
        created_ms: now,
        updated_ms: now,
    };
    if !s.store.put_group(&g, true)? {
        return Err(err(StatusCode::CONFLICT, format!("group {} exists", g.name)));
    }
    s.store.audit(&who, "group.create", &g.name, &format!("os {}", g.os), now);
    Ok(serde_json::to_value(g).unwrap_or_default())
}

fn in_use(s: &State, name: &str) -> anyhow::Result<(usize, usize)> {
    let hosts = s.store.list()?.iter().filter(|h| h.action_group == name).count();
    let deploys = s.store.deployments(Some(name), None)?.len();
    Ok((hosts, deploys))
}

pub fn update(s: &State, p: &Principal, name: &str, b: &GroupBody) -> ApiResult<Value> {
    require_manager(p)?;
    let mut g = s.store.group(name)?.ok_or_else(|| err(StatusCode::NOT_FOUND, "no such group"))?;
    if !b.os.is_empty() && b.os != g.os {
        if !crate::content::OSES.contains(&b.os.as_str()) {
            return Err(err(StatusCode::BAD_REQUEST, "unknown os"));
        }
        let (hosts, deploys) = in_use(s, name)?;
        if hosts + deploys > 0 {
            return Err(err(
                StatusCode::CONFLICT,
                format!("the OS can change only while the group is empty ({hosts} hosts, {deploys} deployed files)"),
            ));
        }
        g.os = b.os.clone();
    }
    g.description = b.description.trim().into();
    g.tags = clean_tags(&b.tags)?;
    g.updated_ms = now_ms();
    s.store.put_group(&g, false)?;
    s.store.audit(&p.who(), "group.update", name, &format!("os {}; tags {}", g.os, g.tags.join(",")), g.updated_ms);
    Ok(serde_json::to_value(g).unwrap_or_default())
}

pub fn delete(s: &State, p: &Principal, name: &str) -> ApiResult<Value> {
    require_manager(p)?;
    let (hosts, deploys) = in_use(s, name)?;
    if hosts + deploys > 0 {
        return Err(err(StatusCode::CONFLICT, format!("group still has {hosts} hosts and {deploys} deployed files")));
    }
    let policies = crate::lines::policies_using_group(s, name);
    if !policies.is_empty() {
        return Err(err(
            StatusCode::CONFLICT,
            format!("approval lines use this group ({}); remove it there first", policies.join(", ")),
        ));
    }
    if !s.store.delete_group(name)? {
        return Err(err(StatusCode::NOT_FOUND, "no such group"));
    }
    s.store.audit(&p.who(), "group.delete", name, "", now_ms());
    Ok(json!({"deleted": true}))
}

type S = AxState<Arc<State>>;

pub fn routes() -> Router<Arc<State>> {
    Router::new()
        .route(
            "/api/action-groups",
            get(|AxState(s): S, a: Auth| async move { list(&s, &(&a).into()).map(Json) }).post(
                |AxState(s): S, a: Auth, Json(b): Json<GroupBody>| async move {
                    crate::library::create_group(&s, &(&a).into(), &b).map(Json)
                },
            ),
        )
        .route(
            "/api/action-groups/:name",
            put(|AxState(s): S, a: Auth, Path(n): Path<String>, Json(b): Json<GroupBody>| async move {
                update(&s, &(&a).into(), &n, &b).map(Json)
            })
            .delete(|AxState(s): S, a: Auth, Path(n): Path<String>| async move {
                delete(&s, &(&a).into(), &n).map(Json)
            }),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn group_names() {
        assert!(valid_group_name("db-prod_1"));
        assert!(!valid_group_name("DB") && !valid_group_name("") && !valid_group_name("a b"));
        assert_eq!(default_name("linux"), "default-linux");
    }

    #[test]
    fn tags_dedupe_keep_multi_values() {
        let t = |v: &[&str]| clean_tags(&v.iter().map(|x| x.to_string()).collect::<Vec<_>>());
        assert_eq!(t(&["env=dev", "env=dev", "linux"]).unwrap(), vec!["env=dev", "linux"]);
        assert_eq!(t(&["role=web", "role=db"]).unwrap().len(), 2);
        assert_eq!(t(&["role=web", "env=dev"]).unwrap().len(), 2);
        // Free text and any script are fine; what is refused cannot be read back as one tag.
        assert_eq!(t(&["canary", " 팀=주문 "]).unwrap(), vec!["canary", "팀=주문"]);
        for bad in ["a,b", "env=dev\nrole=db", "tab\there", "=prod", "env=", "env= ", &"x".repeat(65)] {
            assert!(t(&[bad]).is_err(), "{bad:?}");
        }
        assert_eq!(t(&[&"x".repeat(64)]).unwrap().len(), 1);
    }
}
