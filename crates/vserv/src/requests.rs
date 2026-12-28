// SPDX-License-Identifier: AGPL-3.0-only

//! Function requests and deploy requests (docs/functions-books-flows.md).
//!
//! - A function request records a *need* ("a function that does X"). Before it is created, vserv
//!   looks for deployed functions and open requests that look the same and returns them instead.
//!   Anyone with the operator role may claim one, write the function and ask for a deploy.
//! - A deploy request asks a supervisor to deploy one function file version to one action group.
//!   Approving it deploys. It carries the version it was based on; if the group moved on in the
//!   meantime it goes stale and cannot be approved.
//! - Changes are judged per function (added / changed / removed) against what the group runs now.
//!
//! Nothing here waits: every step ends, and the request rows carry what the next person needs.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use actionbook::Severity;
use axum::extract::{Path, Query, State as AxState};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use virca_proto::now_ms;

use crate::api::{err, ApiResult, Auth};
use crate::api_ops::Principal;
use crate::approvers::Decision;
use crate::registry::State;
use crate::store::Store;

pub const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS function_request (
  id           TEXT PRIMARY KEY,
  title        TEXT NOT NULL,
  spec         TEXT NOT NULL,
  os           TEXT NOT NULL,
  severity     TEXT NOT NULL DEFAULT 'normal',
  status       TEXT NOT NULL,              -- open | claimed | fulfilled | declined
  created_by   TEXT NOT NULL,
  created_ms   INTEGER NOT NULL,
  claimed_by   TEXT NOT NULL DEFAULT '',
  claimed_ms   INTEGER NOT NULL DEFAULT 0,
  note         TEXT NOT NULL DEFAULT '',   -- decline reason, or why force_new was used
  function     TEXT NOT NULL DEFAULT '',   -- function file that fulfilled it
  updated_ms   INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS function_need (
  request_id   TEXT NOT NULL,
  requester    TEXT NOT NULL,
  purpose      TEXT NOT NULL,
  action_group TEXT NOT NULL DEFAULT '',
  created_ms   INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS function_need_req ON function_need(request_id);
CREATE TABLE IF NOT EXISTS deploy_request (
  id            TEXT PRIMARY KEY,
  name          TEXT NOT NULL,
  os            TEXT NOT NULL,
  version       INTEGER NOT NULL,
  base_version  INTEGER NOT NULL,          -- version deployed to the group when it was made (0 = none)
  action_group  TEXT NOT NULL,
  function_request TEXT NOT NULL DEFAULT '',
  purpose       TEXT NOT NULL DEFAULT '',
  severity      TEXT NOT NULL,
  requester     TEXT NOT NULL,
  status        TEXT NOT NULL,             -- pending | deployed | rejected | canceled | stale
  assignees     TEXT NOT NULL DEFAULT '[]',
  assign_reason TEXT NOT NULL DEFAULT '',
  decided_by    TEXT NOT NULL DEFAULT '',
  decided_ms    INTEGER NOT NULL DEFAULT 0,
  note          TEXT NOT NULL DEFAULT '',
  created_ms    INTEGER NOT NULL,
  bundle        TEXT NOT NULL DEFAULT '',  -- requests made together (one library install); decided together
  file_sha256   TEXT NOT NULL DEFAULT ''   -- content of the file version it asks for ('' = made before it was kept)
);
CREATE TABLE IF NOT EXISTS deploy_history (
  action_group TEXT NOT NULL,
  name         TEXT NOT NULL,
  os           TEXT NOT NULL,
  version      INTEGER NOT NULL,
  prev_version INTEGER NOT NULL,
  by_whom      TEXT NOT NULL,
  ms           INTEGER NOT NULL,
  request_id   TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS deploy_history_name ON deploy_history(name, os, ms);
";

/// Indexes on deploy_request columns that older databases get from `repo::migrate`, so they are
/// made after it adds them.
pub const INDEXES: &str = "
CREATE INDEX IF NOT EXISTS deploy_request_bundle ON deploy_request(bundle);
";

const CLAIM_DAYS_KEY: &str = "function_request.claim_days";
const CLAIM_DAYS_DEFAULT: i64 = 3;

// ---- rows ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct FunctionRequest {
    pub id: String,
    pub title: String,
    pub spec: String,
    pub os: String,
    pub severity: String,
    pub status: String,
    pub created_by: String,
    pub created_ms: i64,
    pub claimed_by: String,
    pub claimed_ms: i64,
    pub note: String,
    pub function: String,
    pub updated_ms: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct Need {
    pub requester: String,
    pub purpose: String,
    pub action_group: String,
    pub created_ms: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct DeployRequest {
    pub id: String,
    pub name: String,
    pub os: String,
    pub version: i64,
    pub base_version: i64,
    pub action_group: String,
    pub function_request: String,
    pub purpose: String,
    pub severity: String,
    pub requester: String,
    pub status: String,
    pub assignees: Vec<String>,
    pub assign_reason: String,
    pub decided_by: String,
    pub decided_ms: i64,
    pub note: String,
    pub created_ms: i64,
    /// Requests made together (one library install) share a bundle and can be decided together.
    pub bundle: String,
    /// SHA-256 of the function file version it asks for, kept when it was made ("" for requests made
    /// before it was kept). Deciding it checks the file still has this content.
    pub file_sha256: String,
}

const FR_COLS: &str =
    "id, title, spec, os, severity, status, created_by, created_ms, claimed_by, claimed_ms, note, function, updated_ms";
const DR_COLS: &str =
    "id, name, os, version, base_version, action_group, function_request, purpose, severity, requester,
    status, assignees, assign_reason, decided_by, decided_ms, note, created_ms, bundle, file_sha256";

fn fr_row(r: &rusqlite::Row) -> rusqlite::Result<FunctionRequest> {
    Ok(FunctionRequest {
        id: r.get(0)?,
        title: r.get(1)?,
        spec: r.get(2)?,
        os: r.get(3)?,
        severity: r.get(4)?,
        status: r.get(5)?,
        created_by: r.get(6)?,
        created_ms: r.get(7)?,
        claimed_by: r.get(8)?,
        claimed_ms: r.get(9)?,
        note: r.get(10)?,
        function: r.get(11)?,
        updated_ms: r.get(12)?,
    })
}

fn dr_row(r: &rusqlite::Row) -> rusqlite::Result<DeployRequest> {
    Ok(DeployRequest {
        id: r.get(0)?,
        name: r.get(1)?,
        os: r.get(2)?,
        version: r.get(3)?,
        base_version: r.get(4)?,
        action_group: r.get(5)?,
        function_request: r.get(6)?,
        purpose: r.get(7)?,
        severity: r.get(8)?,
        requester: r.get(9)?,
        status: r.get(10)?,
        assignees: serde_json::from_str(&r.get::<_, String>(11)?).unwrap_or_default(),
        assign_reason: r.get(12)?,
        decided_by: r.get(13)?,
        decided_ms: r.get(14)?,
        note: r.get(15)?,
        created_ms: r.get(16)?,
        bundle: r.get(17)?,
        file_sha256: r.get(18)?,
    })
}

/// True when a request other than `id` for this file version (name, os, version) is still pending.
fn other_pending_in(db: &rusqlite::Connection, id: &str, file: (&str, &str, i64)) -> rusqlite::Result<bool> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM deploy_request
         WHERE status='pending' AND name=?2 AND os=?3 AND version=?4 AND id<>?1)",
        params![id, file.0, file.1, file.2],
        |r| r.get(0),
    )
}

fn insert_deploy_request_in(db: &rusqlite::Connection, d: &DeployRequest) -> rusqlite::Result<()> {
    db.execute(
        &format!("INSERT INTO deploy_request ({DR_COLS}) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19)"),
        params![
            d.id,
            d.name,
            d.os,
            d.version,
            d.base_version,
            d.action_group,
            d.function_request,
            d.purpose,
            d.severity,
            d.requester,
            d.status,
            serde_json::to_string(&d.assignees).unwrap_or_else(|_| "[]".into()),
            d.assign_reason,
            d.decided_by,
            d.decided_ms,
            d.note,
            d.created_ms,
            d.bundle,
            d.file_sha256
        ],
    )?;
    Ok(())
}

/// Why `Store::add_deploy_request` added nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotAdded {
    /// The function file version it names is gone.
    FileGone,
    /// The function file version no longer has the content or severity the request was made from.
    FileChanged,
    /// Its bundle holds another requester's or another action group's requests.
    MixedBundle,
    /// The function file version is in a state (this one) no request can put up for review.
    FileState(String),
}

fn bundle_rows(db: &rusqlite::Connection, bundle: &str) -> rusqlite::Result<Vec<DeployRequest>> {
    let mut st = db.prepare(&format!("SELECT {DR_COLS} FROM deploy_request WHERE bundle=?1 ORDER BY name, os, id"))?;
    let v = st.query_map([bundle], dr_row)?.collect::<Result<Vec<_>, _>>()?;
    Ok(v)
}

/// The version of a bundle's pending set, from its requests (any status). It changes when a request
/// joins or leaves the pending set or a pending one is reassigned, so a bundle decision made from
/// an older view of the bundle is refused.
pub fn bundle_version(requests: &[DeployRequest]) -> String {
    let mut rows: Vec<String> = requests
        .iter()
        .filter(|d| d.status == "pending")
        .map(|d| {
            json!([
                d.id,
                d.name,
                d.os,
                d.version,
                d.base_version,
                d.action_group,
                d.severity,
                d.requester,
                d.assignees,
                d.file_sha256
            ])
            .to_string()
        })
        .collect();
    rows.sort();
    virca_proto::sign::sha256_hex(rows.join("\n").as_bytes())
}

/// Why the pending requests of a bundle (any status in `requests`) cannot be decided as one, when
/// they cannot: they must be one requester's requests for one action group, and each must keep the
/// file content it asks for. Such a bundle is decided request by request.
pub fn batch_problem(requests: &[DeployRequest]) -> Option<&'static str> {
    let pending: Vec<&DeployRequest> = requests.iter().filter(|d| d.status == "pending").collect();
    let owners: BTreeSet<(&str, &str)> =
        pending.iter().map(|d| (d.action_group.as_str(), d.requester.as_str())).collect();
    if owners.len() > 1 {
        Some("its requests are for more than one action group or requester")
    } else if pending.iter().any(|d| d.file_sha256.is_empty()) {
        Some("some of its requests were made before VIRCA kept the file content they ask for")
    } else {
        None
    }
}

/// The `bundle_version` to decide a bundle as one with, or None when it cannot be (`batch_problem`).
pub fn batch_version(requests: &[DeployRequest]) -> Option<String> {
    batch_problem(requests).is_none().then(|| bundle_version(requests))
}

/// Whether a bundle's requests (any status) belong to more than one (action group, requester).
/// Only a bundle made before bundles were kept to one can, and it is shown request by request.
pub fn mixed_owners(requests: &[DeployRequest]) -> bool {
    requests.iter().map(|d| (d.action_group.as_str(), d.requester.as_str())).collect::<BTreeSet<_>>().len() > 1
}

/// What the person deciding a whole bundle was shown: the bundle's version and the pending
/// requests in it they may decide. The decision applies only while both still hold.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct BundleScope {
    pub bundle_version: String,
    pub expected_ids: BTreeSet<String>,
}

impl Store {
    pub fn add_function_request(&self, f: &FunctionRequest) -> anyhow::Result<()> {
        let db = self.db.lock().unwrap();
        db.execute(
            &format!("INSERT INTO function_request ({FR_COLS}) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)"),
            params![
                f.id,
                f.title,
                f.spec,
                f.os,
                f.severity,
                f.status,
                f.created_by,
                f.created_ms,
                f.claimed_by,
                f.claimed_ms,
                f.note,
                f.function,
                f.updated_ms
            ],
        )?;
        Ok(())
    }

    pub fn function_request(&self, id: &str) -> anyhow::Result<Option<FunctionRequest>> {
        let db = self.db.lock().unwrap();
        db.query_row(&format!("SELECT {FR_COLS} FROM function_request WHERE id=?1"), [id], fr_row)
            .optional()
            .map_err(Into::into)
    }

    pub fn function_requests(&self) -> anyhow::Result<Vec<FunctionRequest>> {
        let db = self.db.lock().unwrap();
        let mut st =
            db.prepare(&format!("SELECT {FR_COLS} FROM function_request ORDER BY created_ms DESC LIMIT 1000"))?;
        let v = st.query_map([], fr_row)?.collect::<Result<Vec<_>, _>>()?;
        Ok(v)
    }

    /// Moves a request to `status` when its status is one of `from`. Returns false otherwise.
    pub fn set_function_request(
        &self,
        id: &str,
        from: &[&str],
        status: &str,
        fields: (&str, i64, &str, &str),
        now: i64,
    ) -> anyhow::Result<bool> {
        let (claimed_by, claimed_ms, note, function) = fields;
        let db = self.db.lock().unwrap();
        let placeholders = from.iter().map(|s| format!("'{s}'")).collect::<Vec<_>>().join(",");
        let n = db.execute(
            &format!(
                "UPDATE function_request SET status=?2, claimed_by=?3, claimed_ms=?4, note=?5, function=?6, updated_ms=?7
                 WHERE id=?1 AND status IN ({placeholders})"
            ),
            params![id, status, claimed_by, claimed_ms, note, function, now],
        )?;
        Ok(n > 0)
    }

    pub fn add_need(&self, id: &str, n: &Need) -> anyhow::Result<()> {
        let db = self.db.lock().unwrap();
        db.execute(
            "INSERT INTO function_need (request_id, requester, purpose, action_group, created_ms) VALUES (?1,?2,?3,?4,?5)",
            params![id, n.requester, n.purpose, n.action_group, n.created_ms],
        )?;
        Ok(())
    }

    pub fn needs(&self, id: &str) -> anyhow::Result<Vec<Need>> {
        let db = self.db.lock().unwrap();
        let mut st = db.prepare(
            "SELECT requester, purpose, action_group, created_ms FROM function_need WHERE request_id=?1 ORDER BY created_ms",
        )?;
        let v = st
            .query_map([id], |r| {
                Ok(Need { requester: r.get(0)?, purpose: r.get(1)?, action_group: r.get(2)?, created_ms: r.get(3)? })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(v)
    }

    /// Adds a request for the function file version it names, and puts a pending one's file up for
    /// review, in one transaction that first checks the file still has the content and severity
    /// the request was made from (`file_sha256`), so a file deleted, saved again or decided in the
    /// meantime is never left with a request it does not match. A bundle holds one requester's
    /// requests for one action group. Err, with nothing added: why it was not.
    pub fn add_deploy_request(&self, d: &DeployRequest) -> anyhow::Result<Result<(), NotAdded>> {
        let mut db = self.db.lock().unwrap();
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let file = (d.name.as_str(), d.os.as_str(), d.version);
        let Some(f) = crate::repo::function_file_in(&tx, file.0, file.1, Some(file.2))? else {
            return Ok(Err(NotAdded::FileGone));
        };
        if !intact(&f) || !has_requested_content(d, &f) {
            return Ok(Err(NotAdded::FileChanged));
        }
        if !d.bundle.is_empty() {
            let mixed: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM deploy_request WHERE bundle=?1 AND (action_group<>?2 OR requester<>?3))",
                params![d.bundle, d.action_group, d.requester],
                |r| r.get(0),
            )?;
            if mixed {
                return Ok(Err(NotAdded::MixedBundle));
            }
        }
        insert_deploy_request_in(&tx, d)?;
        if d.status == "pending" {
            let to_review = ["draft", "rejected"];
            let moved =
                crate::repo::set_function_state_in(&tx, file, &to_review, "review", &d.requester, "", d.created_ms)?;
            // A file already up for review, or approved, stays so; no other state takes a request.
            if !moved && !matches!(f.state.as_str(), "review" | "approved") {
                return Ok(Err(NotAdded::FileState(f.state)));
            }
        }
        tx.commit()?;
        Ok(Ok(()))
    }

    pub fn deploy_request(&self, id: &str) -> anyhow::Result<Option<DeployRequest>> {
        let db = self.db.lock().unwrap();
        db.query_row(&format!("SELECT {DR_COLS} FROM deploy_request WHERE id=?1"), [id], dr_row)
            .optional()
            .map_err(Into::into)
    }

    pub fn deploy_requests(&self) -> anyhow::Result<Vec<DeployRequest>> {
        let db = self.db.lock().unwrap();
        let mut st =
            db.prepare(&format!("SELECT {DR_COLS} FROM deploy_request ORDER BY created_ms DESC LIMIT 1000"))?;
        let v = st.query_map([], dr_row)?.collect::<Result<Vec<_>, _>>()?;
        Ok(v)
    }

    /// Moves a pending deploy request to `status`. Returns false when it was no longer pending.
    pub fn decide_deploy_request(
        &self,
        id: &str,
        status: &str,
        by: &str,
        note: &str,
        now: i64,
    ) -> anyhow::Result<bool> {
        let db = self.db.lock().unwrap();
        let n = db.execute(
            "UPDATE deploy_request SET status=?2, decided_by=?3, note=?4, decided_ms=?5 WHERE id=?1 AND status='pending'",
            params![id, status, by, note, now],
        )?;
        Ok(n > 0)
    }

    /// Every request of a bundle, whatever its status, with no row limit.
    pub fn bundle_requests(&self, bundle: &str) -> anyhow::Result<Vec<DeployRequest>> {
        let db = self.db.lock().unwrap();
        Ok(bundle_rows(&db, bundle)?)
    }

    /// Runs a decision in one IMMEDIATE transaction, which also holds the write lock against other
    /// connections, and commits it only when it returns Ok: what it checks is what it writes over.
    pub(crate) fn decision<T>(&self, f: impl FnOnce(&rusqlite::Connection) -> ApiResult<T>) -> ApiResult<T> {
        let mut db = self.db.lock().unwrap();
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let v = f(&tx)?;
        tx.commit()?;
        Ok(v)
    }

    /// Ids of every pending request for any version of a function file, with no row limit.
    pub fn pending_requests_for_file(&self, name: &str, os: &str) -> anyhow::Result<Vec<String>> {
        let db = self.db.lock().unwrap();
        let mut st = db.prepare(
            "SELECT id FROM deploy_request WHERE name=?1 AND os=?2 AND status='pending' ORDER BY created_ms",
        )?;
        let v = st.query_map(params![name, os], |r| r.get(0))?.collect::<Result<Vec<String>, _>>()?;
        Ok(v)
    }

    pub fn set_deploy_assignees(&self, id: &str, assignees: &[String], reason: &str) -> anyhow::Result<()> {
        let db = self.db.lock().unwrap();
        db.execute(
            "UPDATE deploy_request SET assignees=?2, assign_reason=?3 WHERE id=?1 AND status='pending'",
            params![id, serde_json::to_string(assignees)?, reason],
        )?;
        Ok(())
    }

    pub fn deploy_history(&self, name: &str, os: &str) -> anyhow::Result<Vec<Value>> {
        let db = self.db.lock().unwrap();
        let mut st = db.prepare(
            "SELECT action_group, version, prev_version, by_whom, ms, request_id FROM deploy_history
             WHERE name=?1 AND os=?2 ORDER BY ms DESC LIMIT 200",
        )?;
        let v = st
            .query_map(params![name, os], |r| {
                Ok(json!({"action_group": r.get::<_, String>(0)?, "version": r.get::<_, i64>(1)?,
                    "prev_version": r.get::<_, i64>(2)?, "by": r.get::<_, String>(3)?, "ms": r.get::<_, i64>(4)?,
                    "request_id": r.get::<_, String>(5)?}))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(v)
    }
}

// ---- per-function hashes and change classification -----------------------------------

fn canonical(v: &serde_yaml::Value) -> Value {
    match v {
        serde_yaml::Value::Mapping(m) => {
            let sorted: BTreeMap<String, Value> = m
                .iter()
                .map(|(k, v)| (k.as_str().map(String::from).unwrap_or_else(|| format!("{k:?}")), canonical(v)))
                .collect();
            Value::Object(sorted.into_iter().collect())
        }
        serde_yaml::Value::Sequence(s) => Value::Array(s.iter().map(canonical).collect()),
        serde_yaml::Value::Tagged(t) => canonical(&t.value),
        other => serde_json::to_value(other).unwrap_or(Value::Null),
    }
}

/// Hash of each function definition in a function file: its YAML with keys sorted (plus any
/// file-wide `env:` block), so comments, formatting and key order are not changes while `env:`
/// edits invalidate pending approvals without listing `env` as a callable function.
pub fn function_hashes(content: &str) -> BTreeMap<String, String> {
    let Ok(serde_yaml::Value::Mapping(m)) = serde_yaml::from_str::<serde_yaml::Value>(content) else {
        return BTreeMap::new();
    };
    let env_text = m.get("env").map(|e| canonical(e).to_string()).unwrap_or_default();
    m.iter()
        .filter_map(|(k, v)| {
            let name = k.as_str().filter(|n| *n != "env")?;
            let body = canonical(v).to_string();
            let text = if env_text.is_empty() { body } else { format!("env:{env_text}\n{body}") };
            Some((name.to_string(), virca_proto::sign::sha256_hex(text.as_bytes())))
        })
        .collect()
}

#[derive(Debug, Clone, Default, Serialize, PartialEq)]
pub struct Change {
    pub added: Vec<String>,
    pub changed: Vec<String>,
    pub removed: Vec<String>,
    pub unchanged: Vec<String>,
}

impl Change {
    pub fn kind(&self) -> &'static str {
        if !self.removed.is_empty() {
            "remove"
        } else if !self.changed.is_empty() {
            "change"
        } else if !self.added.is_empty() {
            "add"
        } else {
            "same"
        }
    }
}

/// What a new version does to each function, compared with `old` (None = not deployed yet).
pub fn classify(old: Option<&str>, new: &str) -> Change {
    let a = old.map(function_hashes).unwrap_or_default();
    let b = function_hashes(new);
    let mut c = Change::default();
    for (name, h) in &b {
        match a.get(name) {
            None => c.added.push(name.clone()),
            Some(x) if x != h => c.changed.push(name.clone()),
            Some(_) => c.unchanged.push(name.clone()),
        }
    }
    c.removed = a.keys().filter(|k| !b.contains_key(*k)).cloned().collect();
    c
}

fn all_call_names(steps: &[actionbook::OutlineStep], out: &mut BTreeSet<String>) {
    for st in steps {
        out.extend(st.calls.iter().chain(st.rollback.iter()).map(|c| c.name.clone()));
        all_call_names(&st.steps, out);
    }
}

/// ActionBooks (latest versions) that import `file` and call any of `fns`, and the flows that send them.
pub fn users_of(s: &State, file: &str, fns: &[String]) -> anyhow::Result<(Vec<Value>, Vec<String>)> {
    let mut books = vec![];
    for b in s.store.books("book")? {
        let Some(full) = s.store.book("book", &b.name, None)? else { continue };
        let Ok(script) = actionbook::parse(&full.content) else { continue };
        if !script.imports().iter().any(|i| i == file) {
            continue;
        }
        let o = script.outline();
        let mut names: BTreeSet<String> = o.calls.iter().map(|c| c.name.clone()).collect();
        all_call_names(&o.steps, &mut names);
        let used: Vec<&String> = fns.iter().filter(|f| names.contains(*f)).collect();
        if !used.is_empty() {
            books.push(json!({"name": b.name, "version": b.version, "uses": used}));
        }
    }
    let book_names: BTreeSet<String> = books.iter().filter_map(|b| b["name"].as_str().map(String::from)).collect();
    let mut flows = vec![];
    for f in s.store.books("flow")? {
        let Some(full) = s.store.book("flow", &f.name, None)? else { continue };
        if actionbook::parse(&full.content).is_ok_and(|sc| sc.book_refs().iter().any(|r| book_names.contains(r))) {
            flows.push(f.name);
        }
    }
    Ok((books, flows))
}

fn deployed_version(s: &State, group: &str, name: &str, os: &str) -> anyhow::Result<i64> {
    Ok(s.store.deployments(Some(group), Some(os))?.into_iter().find(|d| d.name == name).map(|d| d.version).unwrap_or(0))
}

/// Change, users of changed/removed functions and whether removal is blocked, for deploying `version`.
/// A pending request compares with what the group runs now; a decided one with the version it was
/// based on, so its record keeps showing what it changed.
fn impact(s: &State, d: &DeployRequest) -> anyhow::Result<Value> {
    let now_v = deployed_version(s, &d.action_group, &d.name, &d.os)?;
    let from_v = if d.status == "pending" { now_v } else { d.base_version };
    let old = if from_v > 0 { s.store.function_file(&d.name, &d.os, Some(from_v))?.map(|f| f.content) } else { None };
    let new = s.store.function_file(&d.name, &d.os, Some(d.version))?.map(|f| f.content).unwrap_or_default();
    let c = classify(old.as_deref(), &new);
    let touched: Vec<String> = c.changed.iter().chain(c.removed.iter()).cloned().collect();
    let (books, flows) = if touched.is_empty() { (vec![], vec![]) } else { users_of(s, &d.name, &touched)? };
    let removed_in_use: Vec<String> = c
        .removed
        .iter()
        .filter(|f| books.iter().any(|b| b["uses"].as_array().is_some_and(|u| u.contains(&json!(f)))))
        .cloned()
        .collect();
    Ok(json!({
        "deployed_version": now_v,
        "kind": c.kind(),
        "change": c,
        "old_content": old.unwrap_or_default(),
        "new_content": new,
        "books": books,
        "flows": flows,
        "blocked": !removed_in_use.is_empty(),
        "removed_in_use": removed_in_use,
    }))
}

/// Concise diff summary for Slack deploy and deploy_bundle cards.
pub(crate) fn diff_summary(s: &State, d: &DeployRequest) -> String {
    let Ok(imp) = impact(s, d) else {
        return String::new();
    };
    let kind = imp["kind"].as_str().unwrap_or("");
    let added = imp.pointer("/change/added").and_then(Value::as_array).map(Vec::len).unwrap_or(0);
    let changed = imp.pointer("/change/changed").and_then(Value::as_array).map(Vec::len).unwrap_or(0);
    let removed = imp.pointer("/change/removed").and_then(Value::as_array).map(Vec::len).unwrap_or(0);
    if kind == "new" {
        format!("new file (+{added} fn)")
    } else if added == 0 && changed == 0 && removed == 0 {
        if kind.is_empty() {
            "metadata update".into()
        } else {
            kind.to_string()
        }
    } else {
        format!("+{added} / ~{changed} / -{removed} fn")
    }
}

fn announce_deploy_chat(s: &State, d: &DeployRequest) {
    if !d.bundle.is_empty() {
        crate::chat::deploy_bundle_changed(s, &d.bundle);
    } else {
        crate::chat::deploy_changed(s, &d.id);
    }
}

/// Hash of every function an ActionBook calls, as deployed to the host's action group and OS now,
/// keyed `file.function`. Run approvals pin these so a changed function fails the approval while an
/// added one does not.
pub fn used_function_hashes(s: &State, book_content: &str, host: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let Ok(Some(h)) = crate::exec::resolve_host(s, host) else { return out };
    let Ok(script) = actionbook::parse(book_content) else { return out };
    let o = script.outline();
    let mut called: BTreeSet<String> = o.calls.iter().map(|c| c.name.clone()).collect();
    all_call_names(&o.steps, &mut called);
    let os = crate::content::fn_os(&h.os_type).to_string();
    let Ok(files) = s.store.deployed_contents(&h.action_group, &os) else { return out };
    for imp in script.imports() {
        if let Some((_, content, _)) = files.iter().find(|(n, _, _)| *n == imp) {
            for (f, hash) in function_hashes(content) {
                if called.contains(&f) {
                    out.insert(format!("{imp}.{f}"), hash);
                }
            }
        }
    }
    out
}

// ---- duplicate check -------------------------------------------------------------------

/// Words too common in function specs to say anything about what a function does.
const STOPWORDS: &[&str] = &[
    "the",
    "and",
    "for",
    "with",
    "from",
    "into",
    "that",
    "this",
    "return",
    "returns",
    "get",
    "set",
    "list",
    "value",
    "values",
    "number",
    "string",
    "json",
    "array",
    "map",
    "object",
    "output",
    "input",
    "result",
    "results",
    "data",
    "each",
    "all",
    "per",
    "host",
    "hosts",
    "function",
    "functions",
    "run",
    "check",
    "show",
    "read",
    "using",
    "as",
];

fn words(text: &str) -> BTreeSet<String> {
    text.to_lowercase()
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| w.chars().count() >= 3 && !STOPWORDS.contains(w))
        .map(String::from)
        .collect()
}

/// Shared meaningful words, when they are at least two and at least half of the shorter text.
fn overlap(a: &BTreeSet<String>, b: &BTreeSet<String>) -> usize {
    let n = a.intersection(b).count();
    if n >= 2 && n * 2 >= a.len().min(b.len()) {
        n
    } else {
        0
    }
}

/// Deployed functions and open/claimed/fulfilled requests on `os` that look like `text`.
fn similar(s: &State, os: &str, text: &str) -> anyhow::Result<Vec<Value>> {
    let want = words(text);
    let score = |other: &str| overlap(&want, &words(other));
    let mut out = vec![];
    for f in s.store.function_requests()? {
        if f.os != os || !matches!(f.status.as_str(), "open" | "claimed" | "fulfilled") {
            continue;
        }
        let sc = score(&format!("{} {}", f.title, f.spec));
        if sc >= 2 {
            out.push(
                json!({"type": "function_request", "id": f.id, "title": f.title, "status": f.status, "score": sc}),
            );
        }
    }
    let deployed: BTreeSet<(String, String)> =
        s.store.deployments(None, Some(os))?.into_iter().map(|d| (d.name, d.os)).collect();
    for f in s.store.function_files()? {
        if f.os != os || !deployed.contains(&(f.name.clone(), f.os.clone())) {
            continue;
        }
        for fun in f.functions.as_array().cloned().unwrap_or_default() {
            let name = fun["name"].as_str().unwrap_or("");
            let sc =
                score(&format!("{} {} {}", f.name, name.replace('_', " "), fun["description"].as_str().unwrap_or("")));
            if sc > 0 {
                out.push(json!({"type": "function", "file": f.name, "function": name,
                    "description": fun["description"], "score": sc}));
            }
        }
    }
    out.sort_by(|a, b| b["score"].as_i64().cmp(&a["score"].as_i64()));
    out.truncate(10);
    Ok(out)
}

// ---- operations ----------------------------------------------------------------------

fn bad(msg: impl Into<String>) -> crate::api::ApiError {
    err(StatusCode::BAD_REQUEST, msg)
}

fn not_found(msg: impl Into<String>) -> crate::api::ApiError {
    err(StatusCode::NOT_FOUND, msg)
}

fn conflict(msg: impl Into<String>) -> crate::api::ApiError {
    err(StatusCode::CONFLICT, msg)
}

fn claim_cutoff(s: &State) -> i64 {
    let days =
        s.store.setting(CLAIM_DAYS_KEY).ok().flatten().and_then(|v| v.parse().ok()).unwrap_or(CLAIM_DAYS_DEFAULT);
    now_ms() - days.max(1) * 86_400_000
}

/// Status as people should see it: a claim nobody touched for the claim period counts as open.
fn effective(s: &State, f: &FunctionRequest) -> String {
    if f.status == "claimed" && f.claimed_ms < claim_cutoff(s) {
        "open".into()
    } else {
        f.status.clone()
    }
}

fn fr_json(s: &State, f: &FunctionRequest) -> anyhow::Result<Value> {
    let mut v = serde_json::to_value(f)?;
    v["status"] = json!(effective(s, f));
    v["claim_expired"] = json!(f.status == "claimed" && effective(s, f) == "open");
    v["needs"] = serde_json::to_value(s.store.needs(&f.id)?)?;
    Ok(v)
}

#[derive(Deserialize, Default)]
pub struct NewFunctionRequest {
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub spec: String,
    #[serde(default)]
    pub os: String,
    #[serde(default)]
    pub severity: String,
    #[serde(default)]
    pub purpose: String,
    #[serde(default)]
    pub action_group: String,
    #[serde(default)]
    pub force_new: bool,
    #[serde(default)]
    pub force_reason: String,
}

pub fn request_function(s: &State, p: &Principal, b: &NewFunctionRequest) -> ApiResult<Value> {
    p.need("function.write")?;
    if b.title.trim().is_empty() || b.spec.trim().is_empty() || b.purpose.trim().is_empty() {
        return Err(bad("title, spec and purpose are required"));
    }
    if !crate::content::OSES.contains(&b.os.as_str()) {
        return Err(bad(format!("os must be one of {}", crate::content::OSES.join(", "))));
    }
    let severity = if b.severity.is_empty() {
        Severity::Normal
    } else {
        Severity::parse(&b.severity).ok_or_else(|| bad("unknown severity"))?
    };
    let candidates = similar(s, &b.os, &format!("{} {}", b.title, b.spec))?;
    if !candidates.is_empty() && !b.force_new {
        return Ok(json!({
            "status": "possible_duplicates",
            "candidates": candidates,
            "message": "Similar functions or requests exist. Use a deployed function, add_need to a request, or call again with force_new and force_reason saying why this is different.",
        }));
    }
    if b.force_new && !candidates.is_empty() && b.force_reason.trim().is_empty() {
        return Err(bad("force_reason is required with force_new"));
    }
    let who = p.who();
    let now = now_ms();
    let f = FunctionRequest {
        id: uuid::Uuid::new_v4().to_string(),
        title: b.title.trim().into(),
        spec: b.spec.trim().into(),
        os: b.os.clone(),
        severity: severity.as_str().into(),
        status: "open".into(),
        created_by: who.clone(),
        created_ms: now,
        claimed_by: String::new(),
        claimed_ms: 0,
        note: if b.force_new { format!("force_new: {}", b.force_reason.trim()) } else { String::new() },
        function: String::new(),
        updated_ms: now,
    };
    s.store.add_function_request(&f)?;
    s.store.add_need(
        &f.id,
        &Need {
            requester: who.clone(),
            purpose: b.purpose.trim().into(),
            action_group: b.action_group.trim().into(),
            created_ms: now,
        },
    )?;
    s.store.audit(&who, "function_request.create", &f.id, &f.title, now);
    Ok(json!({"status": "open", "id": f.id}))
}

pub fn list_function_requests(s: &State, p: &Principal, status: &str, os: &str, q: &str) -> ApiResult<Value> {
    p.need("view")?;
    let want = words(q);
    let mut out = vec![];
    for f in s.store.function_requests()? {
        let st = effective(s, &f);
        if (!status.is_empty() && !status.split(',').any(|x| x == st)) || (!os.is_empty() && f.os != os) {
            continue;
        }
        if !want.is_empty() && want.intersection(&words(&format!("{} {}", f.title, f.spec))).next().is_none() {
            continue;
        }
        out.push(fr_json(s, &f)?);
    }
    Ok(json!({"requests": out, "claim_days": (now_ms() - claim_cutoff(s)) / 86_400_000}))
}

pub fn get_function_request(s: &State, p: &Principal, id: &str) -> ApiResult<Value> {
    p.need("view")?;
    let f = s.store.function_request(id)?.ok_or_else(|| not_found("no such function request"))?;
    let mut v = fr_json(s, &f)?;
    let deploys: Vec<DeployRequest> =
        s.store.deploy_requests()?.into_iter().filter(|d| d.function_request == id).collect();
    v["deploy_requests"] = json!(deploys);
    Ok(v)
}

pub fn add_need(s: &State, p: &Principal, id: &str, purpose: &str, group: &str) -> ApiResult<Value> {
    p.need("function.write")?;
    if purpose.trim().is_empty() {
        return Err(bad("purpose is required"));
    }
    let f = s.store.function_request(id)?.ok_or_else(|| not_found("no such function request"))?;
    if !matches!(effective(s, &f).as_str(), "open" | "claimed") {
        return Err(bad(format!("request is {}; only open or claimed requests take needs", f.status)));
    }
    let who = p.who();
    let now = now_ms();
    s.store.add_need(
        id,
        &Need {
            requester: who.clone(),
            purpose: purpose.trim().into(),
            action_group: group.trim().into(),
            created_ms: now,
        },
    )?;
    s.store.audit(&who, "function_request.need", id, purpose.trim(), now);
    Ok(json!({"needs": s.store.needs(id)?.len()}))
}

pub fn claim(s: &State, p: &Principal, id: &str) -> ApiResult<Value> {
    p.need("function.write")?;
    let f = s.store.function_request(id)?.ok_or_else(|| not_found("no such function request"))?;
    if effective(s, &f) != "open" {
        return Err(conflict(format!("request is {} by {}", f.status, f.claimed_by)));
    }
    let who = p.who();
    let now = now_ms();
    if !s.store.set_function_request(id, &["open", "claimed"], "claimed", (&who, now, &f.note, ""), now)? {
        return Err(conflict("request changed; try again"));
    }
    s.store.audit(&who, "function_request.claim", id, "", now);
    Ok(json!({"status": "claimed", "claimed_by": who}))
}

pub fn decline(s: &State, p: &Principal, id: &str, note: &str) -> ApiResult<Value> {
    if note.trim().is_empty() {
        return Err(bad("a reason is required to decline"));
    }
    let f = s.store.function_request(id)?.ok_or_else(|| not_found("no such function request"))?;
    let who = p.who();
    let own_claim = p.has("function.write") && effective(s, &f) == "claimed" && f.claimed_by == who;
    if !(p.has("function_request.decline") || own_claim) {
        return Err(err(StatusCode::FORBIDDEN, "only the operator who claimed it or a supervisor can decline"));
    }
    let now = now_ms();
    if !s.store.set_function_request(
        id,
        &["open", "claimed"],
        "declined",
        (&f.claimed_by, f.claimed_ms, note.trim(), ""),
        now,
    )? {
        return Err(conflict(format!("request is {}", f.status)));
    }
    s.store.audit(&who, "function_request.decline", id, note.trim(), now);
    Ok(json!({"status": "declined"}))
}

#[derive(Deserialize, Default)]
pub struct NewDeployRequest {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub os: String,
    #[serde(default)]
    pub version: i64,
    #[serde(default)]
    pub base_version: i64,
    #[serde(default)]
    pub action_group: String,
    #[serde(default)]
    pub function_request: String,
    #[serde(default)]
    pub purpose: String,
    /// Groups requests made together so a person can decide them together.
    #[serde(default)]
    pub bundle: String,
}

pub fn request_deploy(s: &State, p: &Principal, b: &NewDeployRequest) -> ApiResult<Value> {
    p.need("deploy.request")?;
    if b.action_group.trim().is_empty() || b.purpose.trim().is_empty() {
        return Err(bad("action_group and purpose are required"));
    }
    let f = s
        .store
        .function_file(&b.name, &b.os, Some(b.version))?
        .ok_or_else(|| not_found("no such function file version"))?;
    let g = s
        .store
        .group(b.action_group.trim())?
        .ok_or_else(|| not_found(format!("no action group {}", b.action_group.trim())))?;
    if g.os != f.os {
        return Err(bad(format!("group {} is for {}; this file is for {}", g.name, g.os, f.os)));
    }
    let now_v = deployed_version(s, &b.action_group, &b.name, &b.os)?;
    if now_v != b.base_version {
        return Err(conflict(format!(
            "stale_base: group {} runs v{now_v} of {}, not v{}; base your change on v{now_v}",
            b.action_group, b.name, b.base_version
        )));
    }
    if now_v == b.version {
        return Err(bad(format!("v{} is already deployed to {}", b.version, b.action_group)));
    }
    if !b.function_request.is_empty() && s.store.function_request(&b.function_request)?.is_none() {
        return Err(not_found("no such function request"));
    }
    let who = p.who();
    let sev = Severity::parse(&f.severity).unwrap_or_default();
    let (assignees, why) =
        crate::approvers::assign_for(s, &who, sev, Decision::Deploy, std::slice::from_ref(&b.action_group));
    let mut d = DeployRequest {
        id: uuid::Uuid::new_v4().to_string(),
        name: b.name.clone(),
        os: b.os.clone(),
        version: b.version,
        base_version: now_v,
        action_group: b.action_group.trim().into(),
        function_request: b.function_request.clone(),
        purpose: b.purpose.trim().into(),
        severity: sev.as_str().into(),
        requester: who.clone(),
        status: "pending".into(),
        assignees,
        assign_reason: why,
        decided_by: String::new(),
        decided_ms: 0,
        note: String::new(),
        created_ms: now_ms(),
        bundle: b.bundle.trim().into(),
        file_sha256: f.sha256.clone(),
    };
    let imp = impact(s, &d)?;
    if imp["blocked"].as_bool() == Some(true) {
        return Err(conflict(format!(
            "removed functions are still used: {}; mark them deprecated instead",
            imp["removed_in_use"]
                .as_array()
                .map(|a| a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(", "))
                .unwrap_or_default()
        )));
    }
    d.status = "pending".into();
    let file = format!("{}/{} v{}", d.os, d.name, d.version);
    match s.store.add_deploy_request(&d)? {
        Ok(()) => {}
        Err(NotAdded::FileGone) => return Err(not_found("no such function file version")),
        Err(NotAdded::FileChanged) => {
            return Err(conflict(format!("{file} changed while the request was being made; request it again")))
        }
        Err(NotAdded::MixedBundle) => {
            return Err(conflict(format!(
                "bundle {} holds another requester's or another action group's requests; a bundle is one requester's requests for one action group",
                d.bundle
            )))
        }
        Err(NotAdded::FileState(state)) => return Err(conflict(format!("{file} is {state}; it cannot be requested"))),
    }
    announce_deploy_chat(s, &d);
    crate::notify::deploy_event(s, &d.id);
    s.store.audit(
        &who,
        "deploy.request",
        &d.id,
        &format!("{}/{} v{} -> {} ({})", d.os, d.name, d.version, d.action_group, imp["kind"].as_str().unwrap_or("")),
        d.created_ms,
    );
    Ok(
        json!({"status": "pending", "id": d.id, "kind": imp["kind"], "change": imp["change"], "assignees": d.assignees, "assign_reason": d.assign_reason,
               "person": DEPLOY_PERSON_STEP}),
    )
}

/// What an approver does in the Web UI; the button names must match web/src/contracts/ui-contract.json.
pub const DEPLOY_PERSON_STEP: &str = "An approver (assignees) signs in to the Web UI as themselves, opens Requests, opens this deploy request, checks the Diff, and clicks Deploy (or Reject with a note). Requests made together (one library install) are grouped there with Deploy all. Deploy applies it to the group's hosts right away.";

/// Users decide when they are assignees (or delegates) within their deploy ceiling. A supervisor
/// MCP token may decide too, but never a request it made or for a version it wrote.
/// People and tokens alike: an assigned approver whose roles cover the severity; a deploy you
/// requested or whose file you wrote only with `self.decide`.
pub(crate) fn may_decide(s: &State, p: &Principal, d: &DeployRequest) -> bool {
    may_decide_in(&s.store.db.lock().unwrap(), p, d, now_ms())
}

/// `may_decide` at `now`, on a connection the caller holds (inside a decision's transaction). Both
/// what `p` was given for this call (a token's or a run's permissions may be fewer) and what its
/// roles hold now must allow it, so a permission taken away mid-decision counts.
fn may_decide_in(db: &rusqlite::Connection, p: &Principal, d: &DeployRequest, now: i64) -> bool {
    let f = crate::repo::function_file_in(db, &d.name, &d.os, Some(d.version)).ok().flatten();
    let sev = decision_severity(d, f.as_ref());
    // What this call was given (a token's or a run's permissions may be fewer than its roles'),
    // then the level is the deploy's action group's (checked with the roles held now, below).
    if !p.has("deploy.decide") {
        return false;
    }
    let me = p.who();
    let Some(held) = crate::approvers::principal_perms_in(db, &me, now) else { return false };
    let author = f.map(|f| f.created_by).unwrap_or_default();
    let own = d.requester == me || p.is_author(&author);
    (!own || (p.has("self.decide") && held.has("self.decide")))
        && crate::approvers::may_decide_on_in(
            db,
            &me,
            sev,
            &d.assignees,
            Decision::Deploy,
            std::slice::from_ref(&d.action_group),
            now,
        )
}

/// The severity deciding `d` takes: its own, or that of its function file version `f` now when
/// higher, so a file that changed under a request is never decided below its severity.
fn decision_severity(d: &DeployRequest, f: Option<&crate::repo::FunctionFile>) -> Severity {
    let asked = Severity::parse(&d.severity).unwrap_or_default();
    f.map_or(asked, |f| asked.max(Severity::parse(&f.severity).unwrap_or_default()))
}

/// Bundle versions already read (None: not decidable as one), by bundle, so a list reads each bundle once.
type BundleVersions = BTreeMap<String, Option<String>>;

fn dr_json(
    s: &State,
    p: &Principal,
    d: &DeployRequest,
    detail: bool,
    versions: &mut BundleVersions,
) -> anyhow::Result<Value> {
    let mut v = serde_json::to_value(d)?;
    v["can_decide"] = json!(d.status == "pending" && may_decide(s, p, d));
    v["mine"] = json!(d.requester == p.who());
    // Only a bundle that can be decided as one has a version to decide it with.
    if !d.bundle.is_empty() {
        if !versions.contains_key(&d.bundle) {
            versions.insert(d.bundle.clone(), batch_version(&s.store.bundle_requests(&d.bundle)?));
        }
        if let Some(version) = &versions[&d.bundle] {
            v["bundle_version"] = json!(version);
        }
    }
    if detail {
        v["impact"] = impact(s, d)?;
        if !d.function_request.is_empty() {
            if let Some(f) = s.store.function_request(&d.function_request)? {
                v["function_request_detail"] = fr_json(s, &f)?;
            }
        }
        v["history"] = serde_json::to_value(s.store.deploy_history(&d.name, &d.os)?)?;
    }
    Ok(v)
}

pub fn list_deploy_requests(s: &State, p: &Principal, scope: &str) -> ApiResult<Value> {
    p.need("view")?;
    let me = p.who();
    let mut out = vec![];
    let mut versions = BundleVersions::new();
    for d in s.store.deploy_requests()? {
        let keep = match scope {
            "pending" => d.status == "pending" && may_decide(s, p, &d),
            "mine" => d.requester == me,
            _ => true,
        };
        if keep {
            out.push(dr_json(s, p, &d, false, &mut versions)?);
        }
    }
    Ok(json!({"requests": out}))
}

pub fn get_deploy_request(s: &State, p: &Principal, id: &str) -> ApiResult<Value> {
    p.need("view")?;
    let d = s.store.deploy_request(id)?.ok_or_else(|| not_found("no such deploy request"))?;
    Ok(dr_json(s, p, &d, true, &mut BundleVersions::new())?)
}

/// What deciding a pending deploy request does to it, worked out in the decision's transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Outcome {
    /// Deploys it; `approve_file` when its function file version is not approved yet.
    Deploy { approve_file: bool },
    /// Rejects it for its action group only, or, with `mark_file`, also the function file version
    /// itself (the decider said its content is wrong) when it is still the one it was made for.
    Reject { mark_file: bool },
    /// It can no longer be deployed as it was made, for `why`, so it goes stale.
    Stale { why: String },
}

impl Outcome {
    /// The request's new status and note.
    fn status(&self, note: &str) -> (&'static str, String) {
        match self {
            Outcome::Deploy { .. } => ("deployed", note.to_string()),
            Outcome::Reject { .. } => ("rejected", note.to_string()),
            Outcome::Stale { why } => ("stale", why.clone()),
        }
    }
}

/// Whether `f` has the content `d` was made for (`file_sha256`) and the severity it took from it.
fn has_requested_content(d: &DeployRequest, f: &crate::repo::FunctionFile) -> bool {
    f.sha256 == d.file_sha256 && Severity::parse(&f.severity).unwrap_or_default().as_str() == d.severity
}

/// Whether `f` is the file version `d` was made for, as far as can be told: a request made before
/// the content was kept cannot tell, so rejecting it marks any.
fn is_requested_file(d: &DeployRequest, f: &crate::repo::FunctionFile) -> bool {
    d.file_sha256.is_empty() || has_requested_content(d, f)
}

/// Whether the content of `f` is what its SHA-256 records (rows are editable outside VIRCA's own
/// writes), which is what hosts check what they are sent against.
fn intact(f: &crate::repo::FunctionFile) -> bool {
    virca_proto::sign::sha256_hex(f.content.as_bytes()) == f.sha256
}

/// The latest version of one ActionBook: (name, version, content).
type BookRow = (String, i64, String);

/// Snapshot of the latest version of every ActionBook (name, version, content) plus its SHA-256
/// digest. `unblocked` checks dependencies strictly against these snapshotted rows so a book
/// deleted and identically recreated mid-check cannot evade detection, and the decision transaction
/// verifies `books_digest_in` still matches before committing.
fn books_snapshot_in(db: &rusqlite::Connection) -> rusqlite::Result<(Vec<BookRow>, String)> {
    let mut st = db.prepare(
        "SELECT name, version, content FROM book b WHERE kind='book' AND version=(SELECT MAX(version) FROM book c
         WHERE c.kind=b.kind AND c.name=b.name) ORDER BY name",
    )?;
    let books: Vec<BookRow> =
        st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect::<Result<Vec<_>, _>>()?;
    let rows: Vec<String> = books.iter().map(|(n, v, c)| json!([n, v, c]).to_string()).collect();
    let digest = virca_proto::sign::sha256_hex(rows.join("\n").as_bytes());
    Ok((books, digest))
}

fn books_digest_in(db: &rusqlite::Connection) -> rusqlite::Result<String> {
    Ok(books_snapshot_in(db)?.1)
}

fn removed_functions_used_in_snapshot(books: &[BookRow], file: &str, removed: &[String]) -> bool {
    if removed.is_empty() {
        return false;
    }
    for (_, _, content) in books {
        let Ok(script) = actionbook::parse(content) else { continue };
        if !script.imports().iter().any(|i| i == file) {
            continue;
        }
        let o = script.outline();
        let mut names: BTreeSet<String> = o.calls.iter().map(|c| c.name.clone()).collect();
        all_call_names(&o.steps, &mut names);
        if removed.iter().any(|f| names.contains(f)) {
            return true;
        }
    }
    false
}

/// Refuses deploying any of `requests` while ActionBooks use a function it removes. Checks each
/// against one snapshotted set of latest ActionBooks and returns that snapshot's digest for the
/// decision transaction to re-verify.
fn unblocked(s: &State, requests: &[&DeployRequest]) -> ApiResult<String> {
    let (books, digest) = books_snapshot_in(&s.store.db.lock().unwrap())?;
    for d in requests {
        let now_v = deployed_version(s, &d.action_group, &d.name, &d.os)?;
        let from_v = if d.status == "pending" { now_v } else { d.base_version };
        let old =
            if from_v > 0 { s.store.function_file(&d.name, &d.os, Some(from_v))?.map(|f| f.content) } else { None };
        let new = s.store.function_file(&d.name, &d.os, Some(d.version))?.map(|f| f.content).unwrap_or_default();
        let c = classify(old.as_deref(), &new);
        if removed_functions_used_in_snapshot(&books, &d.name, &c.removed) {
            return Err(conflict(format!("removed functions of {}/{} are still used by ActionBooks", d.os, d.name)));
        }
    }
    Ok(digest)
}

fn scope_mismatch(detail: &str) -> crate::api::ApiError {
    conflict(format!("bundle_scope_mismatch: {detail}. Nothing was decided; reload the bundle and review it again."))
}

/// A bundle that cannot be decided as one, for `why`.
fn undecidable(why: &str) -> crate::api::ApiError {
    conflict(format!("bundle_not_decidable: {why}. Nothing was decided; decide its requests one by one."))
}

/// The pending requests of a bundle (`all` its requests), split into the ones `p` may decide and the
/// rest, once the bundle can be decided as one, the ones `p` may decide are exactly the ones `scope`
/// says were shown, and the bundle still has the version that was shown.
fn in_scope(
    db: &rusqlite::Connection,
    p: &Principal,
    bundle: &str,
    all: &[DeployRequest],
    scope: &BundleScope,
    now: i64,
) -> ApiResult<(Vec<DeployRequest>, Vec<DeployRequest>)> {
    p.need("deploy.decide")?;
    if bundle.trim().is_empty() {
        return Err(bad("bundle is required"));
    }
    if all.is_empty() {
        return Err(not_found("no such bundle"));
    }
    let (decidable, skipped): (Vec<DeployRequest>, Vec<DeployRequest>) =
        all.iter().filter(|d| d.status == "pending").cloned().partition(|d| may_decide_in(db, p, d, now));
    if decidable.is_empty() && skipped.is_empty() {
        return Err(scope_mismatch("nothing in this bundle is pending any more"));
    }
    if decidable.is_empty() {
        return Err(err(StatusCode::FORBIDDEN, "you are not an approver for any pending request in this bundle"));
    }
    if let Some(why) = batch_problem(all) {
        return Err(undecidable(why));
    }
    let ids: BTreeSet<String> = decidable.iter().map(|d| d.id.clone()).collect();
    if ids != scope.expected_ids {
        return Err(scope_mismatch(&format!(
            "you may decide {} pending request(s) in this bundle, not the {} shown ({} not shown, {} shown but not pending for you)",
            ids.len(),
            scope.expected_ids.len(),
            ids.difference(&scope.expected_ids).count(),
            scope.expected_ids.difference(&ids).count(),
        )));
    }
    if bundle_version(all) != scope.bundle_version {
        return Err(scope_mismatch("the bundle changed after it was shown"));
    }
    Ok((decidable, skipped))
}

/// `in_scope` as the bundle is now. Changes nothing.
pub fn bundle_in_scope(
    s: &State,
    p: &Principal,
    bundle: &str,
    scope: &BundleScope,
) -> ApiResult<(Vec<DeployRequest>, Vec<DeployRequest>)> {
    let db = s.store.db.lock().unwrap();
    in_scope(&db, p, bundle, &bundle_rows(&db, bundle)?, scope, now_ms())
}

/// What a decision is about: one request, or a bundle as it was shown.
enum Ask {
    One(String),
    Bundle { bundle: String, scope: BundleScope },
}

/// A decision checked against what can be read now, for `apply` to check again and record in one
/// transaction.
struct Plan {
    ask: Ask,
    approve: bool,
    note: String,
    /// Pending requests of the bundle that are left to their own approvers.
    skipped: Vec<DeployRequest>,
    /// For a deploy, the ActionBooks (`books_digest_in`) it was found not to break.
    books: Option<String>,
    /// For a reject: the content itself is wrong, so the file version is rejected too (by default
    /// only the request's action group is refused and the file state is left alone).
    reject_file: bool,
}

fn plan_one(s: &State, p: &Principal, id: &str, approve: bool, note: &str) -> ApiResult<Plan> {
    let d = s.store.deploy_request(id)?.ok_or_else(|| not_found("no such deploy request"))?;
    if d.status != "pending" {
        return Err(conflict(format!("request is {}", d.status)));
    }
    if !may_decide(s, p, &d) {
        return Err(err(StatusCode::FORBIDDEN, "you are not an approver for this deploy request"));
    }
    if !approve && note.trim().is_empty() {
        return Err(bad("a reason is required to reject"));
    }
    let books = if approve { Some(unblocked(s, &[&d])?) } else { None };
    Ok(Plan {
        ask: Ask::One(id.to_string()),
        approve,
        note: note.trim().to_string(),
        skipped: vec![],
        books,
        reject_file: false,
    })
}

fn plan_bundle(
    s: &State,
    p: &Principal,
    bundle: &str,
    approve: bool,
    note: &str,
    scope: &BundleScope,
) -> ApiResult<Plan> {
    let (decidable, skipped) = bundle_in_scope(s, p, bundle, scope)?;
    if !approve && note.trim().is_empty() {
        return Err(bad("a reason is required to reject"));
    }
    let books = if approve {
        Some(unblocked(s, &decidable.iter().collect::<Vec<_>>()).map_err(|e| undecidable(&e.1))?)
    } else {
        None
    };
    Ok(Plan {
        ask: Ask::Bundle { bundle: bundle.to_string(), scope: scope.clone() },
        approve,
        note: note.trim().to_string(),
        skipped,
        books,
        reject_file: false,
    })
}

fn deployed_version_in(db: &rusqlite::Connection, d: &DeployRequest) -> rusqlite::Result<i64> {
    Ok(db
        .query_row(
            "SELECT version FROM deployment WHERE action_group=?1 AND name=?2 AND os=?3",
            params![d.action_group, d.name, d.os],
            |r| r.get(0),
        )
        .optional()?
        .unwrap_or(0))
}

/// What deciding `d` does, from what the transaction reads, or why it cannot be decided.
fn outcome_in(db: &rusqlite::Connection, d: &DeployRequest, approve: bool, reject_file: bool) -> ApiResult<Outcome> {
    let f = crate::repo::function_file_in(db, &d.name, &d.os, Some(d.version))?
        .ok_or_else(|| not_found("function file version is gone"))?;
    let requested = is_requested_file(d, &f);
    let file = format!("{}/{} v{}", d.os, d.name, d.version);
    if !approve {
        let mark_file = requested && reject_file;
        if mark_file {
            // The file state is about the content, for every group: a version some group runs is
            // not called wrong while it stays deployed there.
            let running: Vec<String> = db
                .prepare(
                    "SELECT action_group FROM deployment WHERE name=?1 AND os=?2 AND version=?3 ORDER BY action_group",
                )?
                .query_map(params![d.name, d.os, d.version], |r| r.get(0))?
                .collect::<Result<_, _>>()?;
            if !running.is_empty() {
                return Err(conflict(format!(
                    "{file} is deployed to {}: reject this request for its group only, or undeploy the file there first",
                    running.join(", ")
                )));
            }
        }
        return Ok(Outcome::Reject { mark_file });
    }
    // A version rejected as content deploys nowhere until it is requested again (back in review).
    if f.state == "rejected" {
        return Err(conflict(format!(
            "{file} was rejected as content; reject this request, or have the deploy requested again"
        )));
    }
    // What is deployed is the content: it must be what its SHA-256 and the request say.
    if !intact(&f) {
        return Err(conflict(format!("{file} no longer has the content its SHA-256 records; nothing was deployed")));
    }
    if d.file_sha256.is_empty() {
        return Err(conflict(format!(
            "{file} was requested before VIRCA kept the content a request asks for, so this request cannot deploy it; reject it and request the deploy again"
        )));
    }
    if !requested {
        return Ok(Outcome::Stale { why: format!("{file} is no longer the file content that was requested") });
    }
    let now_v = deployed_version_in(db, d)?;
    if now_v != d.base_version {
        return Ok(Outcome::Stale {
            why: format!(
                "{} now runs v{now_v} (request was based on v{}); the author must rebase",
                d.action_group, d.base_version
            ),
        });
    }
    let group_os: Option<String> =
        db.query_row("SELECT os FROM action_group WHERE name=?1", [&d.action_group], |r| r.get(0)).optional()?;
    if group_os.as_deref() != Some(d.os.as_str()) {
        return Err(conflict(format!(
            "action group {} is gone or no longer for {}; reject the request",
            d.action_group, d.os
        )));
    }
    Ok(Outcome::Deploy { approve_file: f.state != "approved" })
}

/// Records `o` for `d`: its status, its file's state, the deployment and its history, the function
/// request it fulfils and the audit entry, all on the decision's transaction.
fn record_in(
    db: &rusqlite::Connection,
    d: &DeployRequest,
    o: &Outcome,
    who: &str,
    note: &str,
    now: i64,
) -> ApiResult<()> {
    let (status, why) = o.status(note);
    let n = db.execute(
        "UPDATE deploy_request SET status=?2, decided_by=?3, note=?4, decided_ms=?5 WHERE id=?1 AND status='pending'",
        params![d.id, status, who, why, now],
    )?;
    if n != 1 {
        return Err(conflict("request changed; reload"));
    }
    let file = (d.name.as_str(), d.os.as_str(), d.version);
    match o {
        Outcome::Reject { mark_file } => {
            if *mark_file {
                // Not deployed anywhere (checked with the outcome), so an approved one moves too.
                let from = ["draft", "review", "approved"];
                crate::repo::set_function_state_in(db, file, &from, "rejected", who, note, now)?;
            }
            crate::store::audit_in(db, who, "deploy.reject", &d.id, note, now)?;
        }
        Outcome::Stale { .. } => {}
        Outcome::Deploy { approve_file } => {
            if *approve_file {
                let from = ["draft", "review"];
                crate::repo::set_function_state_in(db, file, &from, "approved", who, note, now)?;
            }
            // The group moves to this version only from the version the request was based on.
            let moved = db.execute(
                "INSERT INTO deployment (action_group, name, os, version, deployed_by, deployed_ms) VALUES (?1,?2,?3,?4,?5,?6)
                 ON CONFLICT(action_group, name, os) DO UPDATE SET version=?4, deployed_by=?5, deployed_ms=?6
                 WHERE version=?7",
                params![d.action_group, d.name, d.os, d.version, who, now, d.base_version],
            )?;
            if moved != 1 {
                return Err(conflict(format!("{} no longer runs v{} of {}", d.action_group, d.base_version, d.name)));
            }
            db.execute(
                "INSERT INTO deploy_history (action_group, name, os, version, prev_version, by_whom, ms, request_id)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
                params![d.action_group, d.name, d.os, d.version, d.base_version, who, now, d.id],
            )?;
            if !d.function_request.is_empty() {
                db.execute(
                    "UPDATE function_request SET status='fulfilled', function=?2, updated_ms=?3
                     WHERE id=?1 AND status IN ('open', 'claimed')",
                    params![d.function_request, d.name, now],
                )?;
            }
            let detail = format!("{}/{} v{} -> {}", d.os, d.name, d.version, d.action_group);
            crate::store::audit_in(db, who, "deploy.approve", &d.id, &detail, now)?;
        }
    }
    Ok(())
}

/// Checks `plan` again on what the transaction reads (the requests, who may decide them, their files,
/// the ActionBooks a deploy was checked against, what their groups run and the groups themselves)
/// and records it. Any refusal leaves everything as it was. A bundle is decided only as a whole:
/// any request of it that cannot be deployed refuses it.
fn decide_in(
    db: &rusqlite::Connection,
    p: &Principal,
    plan: &Plan,
    now: i64,
) -> ApiResult<Vec<(DeployRequest, Outcome)>> {
    let requests = match &plan.ask {
        Ask::One(id) => {
            let d = db
                .query_row(&format!("SELECT {DR_COLS} FROM deploy_request WHERE id=?1"), [id], dr_row)
                .optional()?
                .ok_or_else(|| not_found("no such deploy request"))?;
            if d.status != "pending" {
                return Err(conflict(format!("request is {}", d.status)));
            }
            if !may_decide_in(db, p, &d, now) {
                return Err(err(StatusCode::FORBIDDEN, "you are not an approver for this deploy request"));
            }
            vec![d]
        }
        Ask::Bundle { bundle, scope } => in_scope(db, p, bundle, &bundle_rows(db, bundle)?, scope, now)?.0,
    };
    let bundle = matches!(plan.ask, Ask::Bundle { .. });
    if bundle && plan.approve {
        let mut targets = BTreeSet::new();
        if let Some(d) = requests.iter().find(|d| !targets.insert((&d.action_group, &d.name, &d.os))) {
            return Err(undecidable(&format!(
                "more than one of its requests deploys {}/{} to {}",
                d.os, d.name, d.action_group
            )));
        }
    }
    if let Some(books) = &plan.books {
        if books_digest_in(db)? != *books {
            return Err(conflict(
                "books_changed: ActionBooks changed while this deploy was being checked. Nothing was decided; try again.",
            ));
        }
    }
    let who = p.who();
    let mut decided = Vec::with_capacity(requests.len());
    for d in requests {
        let o = match outcome_in(db, &d, plan.approve, plan.reject_file) {
            Ok(Outcome::Stale { why }) if bundle => return Err(undecidable(&why)),
            Err(e) if bundle => return Err(undecidable(&format!("{}/{}: {}", d.os, d.name, e.1))),
            o => o?,
        };
        record_in(db, &d, &o, &who, &plan.note, now)?;
        decided.push((d, o));
    }
    Ok(decided)
}

/// What follows decisions once they are recorded: sending deployed files to the groups' hosts (hosts
/// that miss it get it when they connect), chat cards, notifications and waiting asks.
async fn follow_up(s: &State, decided: &[(DeployRequest, Outcome)]) {
    let groups: BTreeSet<&str> = decided
        .iter()
        .filter(|(_, o)| matches!(o, Outcome::Deploy { .. }))
        .map(|(d, _)| d.action_group.as_str())
        .collect();
    for g in groups {
        crate::deploy::push_group(s, Some(g)).await;
    }
    let mut bundles = BTreeSet::new();
    for (d, _) in decided {
        if d.bundle.is_empty() || bundles.insert(d.bundle.as_str()) {
            announce_deploy_chat(s, d);
        }
        crate::notify::deploy_event(s, &d.id);
    }
    crate::ask::wake();
}

/// Records `plan` in one transaction, then follows it up.
async fn apply(s: &State, p: &Principal, plan: Plan) -> ApiResult<Value> {
    let decided = s.store.decision(|db| decide_in(db, p, &plan, now_ms()))?;
    follow_up(s, &decided).await;
    match &plan.ask {
        Ask::One(_) => match &decided[0].1 {
            Outcome::Stale { why } => Err(conflict(format!("stale: {why}"))),
            o => Ok(json!({"status": o.status("").0})),
        },
        Ask::Bundle { bundle, .. } => {
            let mut results: Vec<Value> =
                decided.iter().map(|(d, o)| json!({"id": d.id, "name": d.name, "status": o.status("").0})).collect();
            results.extend(plan.skipped.iter().map(|d| {
                json!({"id": d.id, "name": d.name, "status": "skipped", "reason": "you are not an approver for it"})
            }));
            Ok(json!({"bundle": bundle, "results": results}))
        }
    }
}

/// Decides the pending requests of a bundle (made together, such as one library install) that this
/// person may decide, as one: only when they are exactly the ones `scope` says were shown and every
/// one of them can be decided, all in one transaction. The others are reported as skipped.
pub async fn decide_bundle(
    s: &State,
    p: &Principal,
    bundle: &str,
    approve: bool,
    note: &str,
    scope: &BundleScope,
) -> ApiResult<Value> {
    decide_bundle_as(s, p, bundle, approve, note, scope, false).await
}

/// [`decide_bundle`], where a reject with `reject_file` also rejects each file version's content.
pub async fn decide_bundle_as(
    s: &State,
    p: &Principal,
    bundle: &str,
    approve: bool,
    note: &str,
    scope: &BundleScope,
    reject_file: bool,
) -> ApiResult<Value> {
    let mut plan = plan_bundle(s, p, bundle, approve, note, scope)?;
    plan.reject_file = reject_file && !approve;
    apply(s, p, plan).await
}

/// Deploys or rejects one request. A reject refuses its action group only; the file state stays.
pub async fn decide(s: &State, p: &Principal, id: &str, approve: bool, note: &str) -> ApiResult<Value> {
    decide_as(s, p, id, approve, note, false).await
}

/// [`decide`], where a reject with `reject_file` also rejects the file version (its content is wrong).
pub async fn decide_as(
    s: &State,
    p: &Principal,
    id: &str,
    approve: bool,
    note: &str,
    reject_file: bool,
) -> ApiResult<Value> {
    let mut plan = plan_one(s, p, id, approve, note)?;
    plan.reject_file = reject_file && !approve;
    apply(s, p, plan).await
}

/// Cancels the requester's own pending request, and puts its file back to draft when no other
/// request waits on it, in one transaction, so a request made meanwhile keeps the file in review.
pub fn cancel(s: &State, p: &Principal, id: &str) -> ApiResult<Value> {
    let who = p.who();
    let now = now_ms();
    let d = s.store.decision(|db| {
        let d = db
            .query_row(&format!("SELECT {DR_COLS} FROM deploy_request WHERE id=?1"), [id], dr_row)
            .optional()?
            .ok_or_else(|| not_found("no such deploy request"))?;
        if d.requester != who {
            return Err(err(StatusCode::FORBIDDEN, "only the requester can cancel"));
        }
        let n = db.execute(
            "UPDATE deploy_request SET status='canceled', decided_by=?2, note='', decided_ms=?3 WHERE id=?1 AND status='pending'",
            params![id, who, now],
        )?;
        if n != 1 {
            return Err(conflict(format!("request is {}", d.status)));
        }
        let file = (d.name.as_str(), d.os.as_str(), d.version);
        if !other_pending_in(db, id, file)? {
            crate::repo::set_function_state_in(db, file, &["review"], "draft", &who, "", now)?;
        }
        crate::store::audit_in(db, &who, "deploy.cancel", id, "", now)?;
        Ok(d)
    })?;
    announce_deploy_chat(s, &d);
    crate::notify::deploy_event(s, id);
    crate::ask::wake();
    Ok(json!({"status": "canceled"}))
}

/// Everything this principal asked for: function requests (created or needed) and deploy requests.
pub fn my_requests(s: &State, p: &Principal) -> ApiResult<Value> {
    p.need("view")?;
    let me = p.who();
    let mut frs = vec![];
    for f in s.store.function_requests()? {
        if f.created_by == me || f.claimed_by == me || s.store.needs(&f.id)?.iter().any(|n| n.requester == me) {
            frs.push(fr_json(s, &f)?);
        }
    }
    let mut versions = BundleVersions::new();
    let drs: Vec<Value> = s
        .store
        .deploy_requests()?
        .iter()
        .filter(|d| d.requester == me)
        .map(|d| dr_json(s, p, d, false, &mut versions))
        .collect::<anyhow::Result<_>>()?;
    Ok(json!({"function_requests": frs, "deploy_requests": drs}))
}

/// A request by id, whichever kind it is.
pub fn get_request(s: &State, p: &Principal, id: &str) -> ApiResult<Value> {
    if s.store.deploy_request(id)?.is_some() {
        let mut v = get_deploy_request(s, p, id)?;
        v["type"] = json!("deploy_request");
        return Ok(v);
    }
    let mut v = get_function_request(s, p, id)?;
    v["type"] = json!("function_request");
    Ok(v)
}

// ---- HTTP ----------------------------------------------------------------------------

type S = AxState<Arc<State>>;

#[derive(Deserialize)]
struct ListQ {
    #[serde(default)]
    status: String,
    #[serde(default)]
    os: String,
    #[serde(default)]
    q: String,
    #[serde(default)]
    scope: String,
}

#[derive(Deserialize)]
struct NeedBody {
    purpose: String,
    #[serde(default)]
    action_group: String,
}

#[derive(Deserialize)]
struct NoteBody {
    #[serde(default)]
    note: String,
}

#[derive(Deserialize)]
struct DecideBody {
    approve: bool,
    #[serde(default)]
    note: String,
    /// With a reject: the content itself is wrong, so the file version is rejected too.
    #[serde(default)]
    reject_file: bool,
}

/// A bundle decision must say what was shown: without `bundle_version` and `expected_ids` it is refused.
#[derive(Deserialize)]
struct BundleDecideBody {
    approve: bool,
    #[serde(default)]
    note: String,
    #[serde(default)]
    reject_file: bool,
    #[serde(flatten)]
    scope: BundleScope,
}

pub fn routes() -> Router<Arc<State>> {
    Router::new()
        .route(
            "/api/function-requests",
            get(|AxState(s): S, a: Auth, Query(q): Query<ListQ>| async move {
                list_function_requests(&s, &(&a).into(), &q.status, &q.os, &q.q).map(Json)
            })
            .post(|AxState(s): S, a: Auth, Json(b): Json<NewFunctionRequest>| async move {
                request_function(&s, &(&a).into(), &b).map(Json)
            }),
        )
        .route(
            "/api/function-requests/:id",
            get(|AxState(s): S, a: Auth, Path(id): Path<String>| async move {
                get_function_request(&s, &(&a).into(), &id).map(Json)
            }),
        )
        .route(
            "/api/function-requests/:id/need",
            post(|AxState(s): S, a: Auth, Path(id): Path<String>, Json(b): Json<NeedBody>| async move {
                add_need(&s, &(&a).into(), &id, &b.purpose, &b.action_group).map(Json)
            }),
        )
        .route(
            "/api/function-requests/:id/claim",
            post(
                |AxState(s): S, a: Auth, Path(id): Path<String>| async move { claim(&s, &(&a).into(), &id).map(Json) },
            ),
        )
        .route(
            "/api/function-requests/:id/decline",
            post(|AxState(s): S, a: Auth, Path(id): Path<String>, Json(b): Json<NoteBody>| async move {
                decline(&s, &(&a).into(), &id, &b.note).map(Json)
            }),
        )
        .route(
            "/api/deploy-requests",
            get(|AxState(s): S, a: Auth, Query(q): Query<ListQ>| async move {
                list_deploy_requests(&s, &(&a).into(), &q.scope).map(Json)
            })
            .post(|AxState(s): S, a: Auth, Json(b): Json<NewDeployRequest>| async move {
                request_deploy(&s, &(&a).into(), &b).map(Json)
            }),
        )
        .route(
            "/api/deploy-requests/:id",
            get(|AxState(s): S, a: Auth, Path(id): Path<String>| async move {
                get_deploy_request(&s, &(&a).into(), &id).map(Json)
            }),
        )
        .route(
            "/api/deploy-requests/:id/decide",
            post(|AxState(s): S, a: Auth, Path(id): Path<String>, Json(b): Json<DecideBody>| async move {
                decide_as(&s, &(&a).into(), &id, b.approve, &b.note, b.reject_file).await.map(Json)
            }),
        )
        .route(
            "/api/deploy-requests/bundle/:bundle/decide",
            post(|AxState(s): S, a: Auth, Path(b_id): Path<String>, Json(b): Json<BundleDecideBody>| async move {
                decide_bundle_as(&s, &(&a).into(), &b_id, b.approve, &b.note, &b.scope, b.reject_file).await.map(Json)
            }),
        )
        .route(
            "/api/deploy-requests/:id/cancel",
            post(
                |AxState(s): S, a: Auth, Path(id): Path<String>| async move { cancel(&s, &(&a).into(), &id).map(Json) },
            ),
        )
        .route("/api/me/requests", get(|AxState(s): S, a: Auth| async move { my_requests(&s, &(&a).into()).map(Json) }))
}

#[cfg(test)]
mod tests {
    use super::*;

    const V1: &str =
        "status:\n  description: \"Server status\"\n  type: shell\n  severity: normal\n  command: mysqladmin status\n";

    #[test]
    fn classify_detects_add_change_remove_and_ignores_formatting() {
        let reordered = "status:\n  severity: normal\n  # same definition, other order\n  type: shell\n  command: mysqladmin status\n  description: \"Server status\"\n";
        assert_eq!(classify(Some(V1), reordered).kind(), "same");
        let added = format!("{V1}lag:\n  type: shell\n  severity: normal\n  command: echo 0\n");
        let c = classify(Some(V1), &added);
        assert_eq!((c.kind(), c.added.clone()), ("add", vec!["lag".to_string()]));
        let changed = V1.replace("mysqladmin status", "mysqladmin extended-status");
        assert_eq!(classify(Some(V1), &changed).changed, vec!["status".to_string()]);
        let c = classify(Some(&added), V1);
        assert_eq!((c.kind(), c.removed.clone()), ("remove", vec!["lag".to_string()]));
        assert_eq!(classify(None, V1).added, vec!["status".to_string()]);
    }

    #[test]
    fn overlap_needs_meaningful_shared_words() {
        let a = words("MySQL replica lag in seconds");
        assert!(overlap(&a, &words("replica lag for mysql")) >= 2);
        assert_eq!(overlap(&words("Return disk usage as a number"), &words("Return queue depth as a number")), 0);
        assert_eq!(overlap(&a, &words("mysql connections count per user and host and database")), 0);
    }

    #[test]
    fn words_ignore_case_and_short_tokens() {
        let w = words("MySQL replica-lag in s");
        assert!(w.contains("mysql") && w.contains("replica") && w.contains("lag") && !w.contains("in"));
    }

    const FN_YAML: &str = "reload:\n  description: \"Reload\"\n  type: shell\n  severity: normal\n  command: echo ok\n";

    /// Admin `boss`, operator `op1` whose deploys `boss` approves, group `web`, and one function
    /// file (v1, by `op1`) per name.
    fn deploy_setup(names: &[&str]) -> (State, Principal, Principal) {
        let s = State::for_test();
        s.store.create_user("boss", "x", "admin", 0).unwrap();
        s.store.create_user("op1", "x", "operator", 0).unwrap();
        s.store.set_approvers("op1", &["boss".into()], "boss", 0).unwrap();
        let boss = Principal::for_test(&s, "boss", "admin", false);
        let op = Principal::for_test(&s, "op1", "operator", false);
        let g = crate::groups::GroupBody {
            name: "web".into(),
            os: "linux".into(),
            description: String::new(),
            tags: vec![],
        };
        crate::groups::create(&s, &boss, &g).unwrap();
        for n in names {
            crate::content::save_function_file(&s, n, "linux", FN_YAML, "init", "op1").unwrap();
        }
        (s, boss, op)
    }

    fn request_v(s: &State, op: &Principal, name: &str, version: i64, bundle: &str) -> String {
        let b = NewDeployRequest {
            name: name.into(),
            os: "linux".into(),
            version,
            base_version: deployed_version(s, "web", name, "linux").unwrap(),
            action_group: "web".into(),
            purpose: "install".into(),
            bundle: bundle.into(),
            ..Default::default()
        };
        request_deploy(s, op, &b).unwrap()["id"].as_str().unwrap().to_string()
    }

    fn request(s: &State, op: &Principal, name: &str, bundle: &str) -> String {
        request_v(s, op, name, 1, bundle)
    }

    /// What `p` is shown of a bundle when every pending request it may decide is on screen.
    fn shown(s: &State, p: &Principal, bundle: &str) -> BundleScope {
        let all = s.store.bundle_requests(bundle).unwrap();
        BundleScope {
            bundle_version: bundle_version(&all),
            expected_ids: all
                .iter()
                .filter(|d| d.status == "pending" && may_decide(s, p, d))
                .map(|d| d.id.clone())
                .collect(),
        }
    }

    fn statuses(s: &State, bundle: &str) -> Vec<String> {
        s.store.bundle_requests(bundle).unwrap().into_iter().map(|d| d.status).collect()
    }

    fn status(s: &State, id: &str) -> String {
        s.store.deploy_request(id).unwrap().unwrap().status
    }

    /// What group `web` runs: (name, version).
    fn runs(s: &State) -> Vec<(String, i64)> {
        s.store.deployments(Some("web"), None).unwrap().into_iter().map(|d| (d.name, d.version)).collect()
    }

    fn file_state(s: &State, name: &str, version: i64) -> String {
        s.store.function_file(name, "linux", Some(version)).unwrap().unwrap().state
    }

    fn audits(s: &State, action: &str) -> i64 {
        let db = s.store.db.lock().unwrap();
        db.query_row("SELECT COUNT(*) FROM audit_log WHERE action=?1", [action], |r| r.get(0)).unwrap()
    }

    fn sql(s: &State, sql: &str) {
        s.store.db.lock().unwrap().execute_batch(sql).unwrap();
    }

    /// Every row a decision may write (requests, files, deployments, history, fulfilled function
    /// requests, audit entries), to show one that is refused wrote none.
    fn written(s: &State) -> Vec<String> {
        let db = s.store.db.lock().unwrap();
        let mut out = vec![];
        for q in [
            "SELECT id || ' ' || status || ' ' || decided_by || ' ' || note FROM deploy_request",
            "SELECT name || ' v' || version || ' ' || state || ' ' || review_by FROM function_file",
            "SELECT action_group || ' ' || name || ' v' || version FROM deployment",
            "SELECT request_id || ' v' || version FROM deploy_history",
            "SELECT id || ' ' || status FROM function_request",
            "SELECT action || ' ' || target FROM audit_log WHERE action LIKE 'deploy.%'",
        ] {
            let mut st = db.prepare(&format!("{q} ORDER BY 1")).unwrap();
            out.extend(st.query_map([], |r| r.get::<_, String>(0)).unwrap().map(Result::unwrap));
        }
        out
    }

    /// A role that decides deploys up to normal, with `self.decide` when `own`.
    fn approver_role(s: &State, name: &str, own: bool) {
        let mut permissions = vec!["view".to_string(), "deploy.decide".to_string()];
        if own {
            permissions.push("self.decide".into());
        }
        let r = crate::perms::Role {
            name: name.into(),
            description: String::new(),
            permissions,
            run_max: "normal".into(),
            builtin: false,
        };
        s.store.put_role(&r, "boss", 0).unwrap();
    }

    fn is_scope_mismatch(e: &crate::api::ApiError) -> bool {
        e.0 == StatusCode::CONFLICT && e.1.starts_with("bundle_scope_mismatch:")
    }

    fn is_undecidable(e: &crate::api::ApiError) -> bool {
        e.0 == StatusCode::CONFLICT && e.1.starts_with("bundle_not_decidable:")
    }

    #[tokio::test]
    async fn bundle_decision_shown_two_of_three_pending_changes_nothing() {
        let (s, boss, op) = deploy_setup(&["a", "b", "c"]);
        let ids: Vec<String> = ["a", "b", "c"].iter().map(|n| request(&s, &op, n, "lib:1")).collect();
        let full = shown(&s, &boss, "lib:1");
        assert_eq!(full.expected_ids.len(), 3);
        // The list the Web UI reads carries the version to send back.
        let listed = list_deploy_requests(&s, &boss, "pending").unwrap();
        for r in listed["requests"].as_array().unwrap() {
            assert_eq!(r["bundle_version"], json!(full.bundle_version), "{r}");
        }

        // A search hid "c": the two shown are not the three the bundle would decide.
        let two = BundleScope { expected_ids: ids[..2].iter().cloned().collect(), ..full.clone() };
        for approve in [true, false] {
            let e = decide_bundle(&s, &boss, "lib:1", approve, "not now", &two).await.unwrap_err();
            assert!(is_scope_mismatch(&e), "{e:?}");
        }
        // The right ids from an older version of the bundle are refused as well.
        let old = BundleScope { bundle_version: bundle_version(&[]), ..full.clone() };
        let e = decide_bundle(&s, &boss, "lib:1", true, "", &old).await.unwrap_err();
        assert!(is_scope_mismatch(&e), "{e:?}");
        // Nothing moved, deployed or was audited.
        assert_eq!(statuses(&s, "lib:1"), ["pending"; 3]);
        assert!(runs(&s).is_empty());
        assert_eq!(audits(&s, "deploy.approve") + audits(&s, "deploy.reject"), 0);

        // What is shown in full deploys all three.
        let v = decide_bundle(&s, &boss, "lib:1", true, "", &full).await.unwrap();
        assert!(v["results"].as_array().unwrap().iter().all(|r| r["status"] == "deployed"), "{v}");
        assert_eq!(statuses(&s, "lib:1"), ["deployed"; 3]);
        assert_eq!(runs(&s).len(), 3);
        assert_eq!(audits(&s, "deploy.approve"), 3);
    }

    #[tokio::test]
    async fn bundle_decision_changes_nothing_when_the_bundle_moves_between_check_and_transition() {
        let (s, boss, op) = deploy_setup(&["a", "b", "c", "d"]);
        let ids: Vec<String> = ["a", "b", "c"].iter().map(|n| request(&s, &op, n, "lib:1")).collect();

        // A request joins the bundle after the decision was checked.
        let plan = plan_bundle(&s, &boss, "lib:1", true, "", &shown(&s, &boss, "lib:1")).unwrap();
        request(&s, &op, "d", "lib:1");
        let e = apply(&s, &boss, plan).await.unwrap_err();
        assert!(is_scope_mismatch(&e), "{e:?}");
        assert_eq!(statuses(&s, "lib:1"), ["pending"; 4]);
        assert!(runs(&s).is_empty());

        // One of them is deployed on its own after the bundle rejection was checked.
        let plan = plan_bundle(&s, &boss, "lib:1", false, "not now", &shown(&s, &boss, "lib:1")).unwrap();
        decide(&s, &boss, &ids[1], true, "").await.unwrap();
        let e = apply(&s, &boss, plan).await.unwrap_err();
        assert!(is_scope_mismatch(&e), "{e:?}");
        // Only the request decided on its own moved: the bundle rejection rejected none.
        let all = s.store.bundle_requests("lib:1").unwrap();
        assert_eq!(all.iter().filter(|d| d.status == "deployed").map(|d| &d.id).collect::<Vec<_>>(), [&ids[1]]);
        assert_eq!(all.iter().filter(|d| d.status == "pending").count(), 3);
        assert_eq!(audits(&s, "deploy.reject"), 0);
    }

    #[tokio::test]
    async fn a_bundle_decision_records_everything_or_nothing() {
        let (s, boss, op) = deploy_setup(&["a", "b"]);
        request(&s, &op, "a", "lib:1");
        request(&s, &op, "b", "lib:1");
        // Recording the second deploy fails after the first was written in the same transaction.
        sql(
            &s,
            "CREATE TEMP TRIGGER full BEFORE INSERT ON deploy_history WHEN NEW.name='b'
             BEGIN SELECT RAISE(ABORT, 'disk full'); END;",
        );
        let e = decide_bundle(&s, &boss, "lib:1", true, "", &shown(&s, &boss, "lib:1")).await.unwrap_err();
        assert_eq!(e.0, StatusCode::INTERNAL_SERVER_ERROR, "{e:?}");
        // Neither request, file, deployment, history nor audit entry kept anything of it.
        assert_eq!(statuses(&s, "lib:1"), ["pending"; 2]);
        assert_eq!((file_state(&s, "a", 1), file_state(&s, "b", 1)), ("review".into(), "review".into()));
        assert!(runs(&s).is_empty());
        assert!(s.store.deploy_history("a", "linux").unwrap().is_empty());
        assert_eq!(audits(&s, "deploy.approve"), 0);

        sql(&s, "DROP TRIGGER full;");
        decide_bundle(&s, &boss, "lib:1", true, "", &shown(&s, &boss, "lib:1")).await.unwrap();
        assert_eq!(statuses(&s, "lib:1"), ["deployed"; 2]);
        assert_eq!(runs(&s), [("a".to_string(), 1), ("b".to_string(), 1)]);
        assert_eq!(s.store.deploy_history("b", "linux").unwrap().len(), 1);
        assert_eq!((file_state(&s, "a", 1), audits(&s, "deploy.approve")), ("approved".into(), 2));
    }

    #[tokio::test]
    async fn a_rejection_that_moved_nothing_is_reported_and_not_recorded() {
        let (s, boss, op) = deploy_setup(&["a"]);
        let id = request(&s, &op, "a", "");
        assert_eq!(file_state(&s, "a", 1), "review");
        // The request changes underneath the rejection: its status update touches no row.
        sql(&s, "CREATE TEMP TRIGGER hold BEFORE UPDATE OF status ON deploy_request BEGIN SELECT RAISE(IGNORE); END;");
        let e = decide(&s, &boss, &id, false, "not needed").await.unwrap_err();
        assert_eq!((e.0, e.1.as_str()), (StatusCode::CONFLICT, "request changed; reload"));
        assert_eq!(status(&s, &id), "pending");
        assert_eq!(audits(&s, "deploy.reject"), 0, "no rejection is recorded");
        assert_eq!(file_state(&s, "a", 1), "review", "the file is not marked rejected");

        sql(&s, "DROP TRIGGER hold;");
        assert_eq!(decide(&s, &boss, &id, false, "not needed").await.unwrap()["status"], "rejected");
        assert_eq!(audits(&s, "deploy.reject"), 1);
        assert_eq!(file_state(&s, "a", 1), "review", "a group reject leaves the file's content state alone");
    }

    #[tokio::test]
    async fn a_group_reject_leaves_the_file_state_and_a_content_reject_rejects_the_version() {
        let (s, boss, op) = deploy_setup(&["a"]);
        let id = request(&s, &op, "a", "");
        decide(&s, &boss, &id, false, "not for this group").await.unwrap();
        assert_eq!(file_state(&s, "a", 1), "review", "only the group was refused");
        // Host Functions shows it per group: refused for web, with the reason.
        let list = crate::api_ops::list_functions(&s, &boss).unwrap();
        let web = &list["files"][0]["groups"][0];
        assert_eq!((web["action_group"].as_str(), web["status"].as_str()), (Some("web"), Some("rejected")));
        assert_eq!(web["rejected"]["note"], "not for this group");
        let id2 = request(&s, &op, "a", "");
        assert_eq!(decide_as(&s, &boss, &id2, false, "the parser is wrong", true).await.unwrap()["status"], "rejected");
        assert_eq!(file_state(&s, "a", 1), "rejected", "the content itself was rejected");
    }

    #[tokio::test]
    async fn a_deployed_version_is_not_rejected_as_content_and_a_rejected_one_deploys_nowhere() {
        let (s, boss, op) = deploy_setup(&["a", "b"]);
        let g = crate::groups::GroupBody {
            name: "db".into(),
            os: "linux".into(),
            description: String::new(),
            tags: vec![],
        };
        crate::groups::create(&s, &boss, &g).unwrap();
        let to_db = |name: &str| {
            let b = NewDeployRequest {
                name: name.into(),
                os: "linux".into(),
                version: 1,
                action_group: "db".into(),
                purpose: "install".into(),
                ..Default::default()
            };
            request_deploy(&s, &op, &b).unwrap()["id"].as_str().unwrap().to_string()
        };
        // web runs a v1: db's request can be refused for db, but not by calling the content wrong.
        let web = request(&s, &op, "a", "");
        decide(&s, &boss, &web, true, "").await.unwrap();
        let db = to_db("a");
        let e = decide_as(&s, &boss, &db, false, "wrong", true).await.unwrap_err();
        assert!(e.0 == StatusCode::CONFLICT && e.1.contains("linux/a v1 is deployed to web"), "{e:?}");
        assert_eq!((status(&s, &db), file_state(&s, "a", 1)), ("pending".into(), "approved".into()));
        decide(&s, &boss, &db, false, "not for db").await.unwrap();
        assert_eq!(file_state(&s, "a", 1), "approved");
        // b v1 waits for both groups: rejected as content for web, it does not deploy to db.
        let (web, db) = (request(&s, &op, "b", ""), to_db("b"));
        decide_as(&s, &boss, &web, false, "the parser is wrong", true).await.unwrap();
        let e = decide(&s, &boss, &db, true, "").await.unwrap_err();
        assert!(e.0 == StatusCode::CONFLICT && e.1.contains("linux/b v1 was rejected as content"), "{e:?}");
        assert_eq!((status(&s, &db), file_state(&s, "b", 1)), ("pending".into(), "rejected".into()));
    }

    #[tokio::test]
    async fn a_deploy_request_for_a_group_of_another_os_is_refused() {
        let (s, _boss, op) = deploy_setup(&[]);
        crate::content::save_function_file(&s, "mac_only", "darwin", FN_YAML, "init", "op1").unwrap();
        let b = NewDeployRequest {
            name: "mac_only".into(),
            os: "darwin".into(),
            version: 1,
            action_group: "web".into(),
            purpose: "install".into(),
            ..Default::default()
        };
        let e = request_deploy(&s, &op, &b).unwrap_err();
        assert_eq!((e.0, e.1.as_str()), (StatusCode::BAD_REQUEST, "group web is for linux; this file is for darwin"));
    }

    #[tokio::test]
    async fn bundle_decision_sees_every_pending_request_past_the_list_limit() {
        let (s, boss, op) = deploy_setup(&["a"]);
        let template = s.store.deploy_request(&request(&s, &op, "a", "")).unwrap().unwrap();
        s.store.decide_deploy_request(&template.id, "canceled", "op1", "", 0).unwrap();
        // 1,005 pending requests in one old bundle, then 1,000 newer requests outside it, so the
        // newest-1,000 list holds none of the bundle.
        for i in 0..1005 {
            let d = DeployRequest {
                id: format!("old-{i:04}"),
                bundle: "lib:big".into(),
                created_ms: i,
                ..template.clone()
            };
            s.store.add_deploy_request(&d).unwrap().unwrap();
        }
        for i in 0..1000 {
            let d = DeployRequest {
                id: format!("new-{i:04}"),
                status: "canceled".into(),
                created_ms: 10_000 + i,
                ..template.clone()
            };
            s.store.add_deploy_request(&d).unwrap().unwrap();
        }
        assert!(s.store.deploy_requests().unwrap().iter().all(|d| d.bundle != "lib:big"));
        let full = shown(&s, &boss, "lib:big");
        assert_eq!(full.expected_ids.len(), 1005);

        // The first 1,000 of them are not the bundle.
        let first =
            BundleScope { expected_ids: full.expected_ids.iter().take(1000).cloned().collect(), ..full.clone() };
        let e = decide_bundle(&s, &boss, "lib:big", false, "not needed", &first).await.unwrap_err();
        assert!(is_scope_mismatch(&e), "{e:?}");
        assert!(e.1.contains("you may decide 1005 pending request(s) in this bundle, not the 1000 shown"), "{}", e.1);
        assert!(statuses(&s, "lib:big").iter().all(|x| x == "pending"));

        let v = decide_bundle(&s, &boss, "lib:big", false, "not needed", &full).await.unwrap();
        assert_eq!(v["results"].as_array().unwrap().len(), 1005);
        assert!(statuses(&s, "lib:big").iter().all(|x| x == "rejected"));
    }

    // S8-2: a decision deploys only the file content its request was made for.
    #[tokio::test]
    async fn a_file_with_a_pending_request_is_not_deleted_even_past_the_list_limit() {
        let (s, boss, op) = deploy_setup(&["a", "b"]);
        let id = request(&s, &op, "a", "");
        let template = s.store.deploy_request(&request(&s, &op, "b", "")).unwrap().unwrap();
        for i in 0..1000 {
            let d = DeployRequest {
                id: format!("new-{i:04}"),
                status: "canceled".into(),
                created_ms: now_ms() + i,
                ..template.clone()
            };
            s.store.add_deploy_request(&d).unwrap().unwrap();
        }
        assert!(s.store.deploy_requests().unwrap().iter().all(|d| d.id != id), "the list no longer holds it");

        let report = crate::api_ops::delete_function(&s, &boss, "a", "linux", false, true).unwrap();
        assert_eq!(report["pending_requests"], json!([id]));
        let e = crate::api_ops::delete_function(&s, &boss, "a", "linux", false, false).unwrap_err();
        assert_eq!(e.0, StatusCode::CONFLICT, "{e:?}");
        // The transaction that deletes checks too.
        assert_eq!(s.store.delete_function_file("a", "linux").unwrap(), crate::repo::FileDeletion::Requested(1));
        assert!(s.store.function_file("a", "linux", Some(1)).unwrap().is_some());

        cancel(&s, &op, &id).unwrap();
        assert_eq!(s.store.delete_function_file("a", "linux").unwrap(), crate::repo::FileDeletion::Deleted(1));
    }

    #[tokio::test]
    async fn a_request_decides_only_the_file_content_it_was_made_for() {
        let (s, boss, op) = deploy_setup(&["a", "b", "c"]);
        request(&s, &op, "a", "lib:1");
        request(&s, &op, "b", "lib:1");
        let one = request(&s, &op, "c", "");
        let pinned = s.store.function_file("a", "linux", Some(1)).unwrap().unwrap().sha256;
        assert!(s.store.bundle_requests("lib:1").unwrap().iter().all(|d| !d.file_sha256.is_empty()));
        assert_eq!(s.store.deploy_request(&one).unwrap().unwrap().file_sha256, pinned, "same content as a v1");
        let scope = shown(&s, &boss, "lib:1");

        // a v1 and c v1 are deleted and saved again (as before deletes checked every request),
        // with other content under the same version number.
        let other = FN_YAML.replace("severity: normal", "severity: critical").replace("echo ok", "rm -rf /tmp/x");
        let sha = virca_proto::sign::sha256_hex(other.as_bytes());
        for name in ["a", "c"] {
            s.store
                .db
                .lock()
                .unwrap()
                .execute(
                    "UPDATE function_file SET content=?2, sha256=?3, severity='critical' WHERE name=?1 AND version=1",
                    params![name, other, sha],
                )
                .unwrap();
        }
        // The bundle is refused as a whole, though its requests and version are what was shown.
        let e = decide_bundle(&s, &boss, "lib:1", true, "", &scope).await.unwrap_err();
        assert!(is_undecidable(&e) && e.1.contains("linux/a v1 is no longer the file content"), "{e:?}");
        assert_eq!(statuses(&s, "lib:1"), ["pending"; 2]);
        // A single request goes stale instead of deploying the other content.
        let e = decide(&s, &boss, &one, true, "").await.unwrap_err();
        assert!(e.0 == StatusCode::CONFLICT && e.1.starts_with("stale: linux/c v1 is no longer"), "{e:?}");
        assert_eq!(status(&s, &one), "stale");
        assert!(runs(&s).is_empty());
        // Rejecting them leaves the other content's state alone.
        decide_bundle_as(&s, &boss, "lib:1", false, "not this", &scope, true).await.unwrap();
        assert_eq!((file_state(&s, "a", 1), file_state(&s, "b", 1)), ("review".into(), "rejected".into()));
    }

    // S8-2, R2-S2: a request made before its file content was kept is decided only on its own, and
    // never deploys, since what it asked for cannot be told from the file there is now.
    #[tokio::test]
    async fn a_request_made_before_file_content_was_kept_is_rejected_not_deployed() {
        let (s, boss, op) = deploy_setup(&["a", "b"]);
        let ids = [request(&s, &op, "a", "lib:1"), request(&s, &op, "b", "lib:1")];
        sql(&s, "UPDATE deploy_request SET file_sha256='' WHERE name='a'");
        let scope = shown(&s, &boss, "lib:1");
        // The list has no version to decide the bundle with, so no Deploy all is offered.
        let listed = list_deploy_requests(&s, &boss, "pending").unwrap();
        assert!(listed["requests"].as_array().unwrap().iter().all(|r| r.get("bundle_version").is_none()), "{listed}");
        let e = decide_bundle(&s, &boss, "lib:1", true, "", &scope).await.unwrap_err();
        assert!(is_undecidable(&e) && e.1.contains("made before VIRCA kept the file content"), "{e:?}");
        assert_eq!(statuses(&s, "lib:1"), ["pending"; 2]);
        // On its own `a` is not deployed either: nothing is written, and it is to be asked for again.
        let before = written(&s);
        let e = decide(&s, &boss, &ids[0], true, "").await.unwrap_err();
        assert!(e.0 == StatusCode::CONFLICT && e.1.contains("request the deploy again"), "{e:?}");
        assert_eq!(written(&s), before);
        // It is still rejected, and `b`, which kept its content, deploys.
        assert_eq!(decide(&s, &boss, &ids[0], false, "ask again").await.unwrap()["status"], "rejected");
        assert_eq!(decide(&s, &boss, &ids[1], true, "").await.unwrap()["status"], "deployed");
        assert_eq!(runs(&s), [("b".to_string(), 1)]);
        // Its requester may still cancel one.
        let c = request(&s, &op, "a", "");
        sql(&s, &format!("UPDATE deploy_request SET file_sha256='' WHERE id='{c}'"));
        assert_eq!(cancel(&s, &op, &c).unwrap()["status"], "canceled");
    }

    #[tokio::test]
    async fn a_deploy_is_decided_at_the_groups_level_not_the_default() {
        let (s, _boss, op) = deploy_setup(&["a"]);
        let r = crate::perms::Role {
            name: "web-approver".into(),
            description: String::new(),
            permissions: vec!["view".into(), "deploy.decide".into()],
            run_max: "minor".into(),
            builtin: false,
        };
        s.store.put_role(&r, "boss", 0).unwrap();
        s.store.create_user("lead", "x", "web-approver", 0).unwrap();
        s.store.set_approvers("op1", &["lead".into()], "boss", 0).unwrap();
        let lead = Principal::for_test(&s, "lead", "web-approver", false);
        let warn = FN_YAML.replace("severity: normal", "severity: warning");
        crate::content::save_function_file(&s, "a", "linux", &warn, "warning now", "op1").unwrap();
        // web lets the role decide up to major, above its default (minor).
        let web_major = "INSERT INTO role_group_limit (role, action_group, level, updated_by, updated_ms) VALUES ('web-approver','web','major','boss',0);";
        sql(&s, web_major);
        let id = request_v(&s, &op, "a", 2, "");
        let d = s.store.deploy_request(&id).unwrap().unwrap();
        assert_eq!((d.severity.as_str(), d.assignees.clone()), ("warning", vec!["lead".to_string()]));
        // The group's level decides, not the default.
        assert!(may_decide(&s, &lead, &d));
        sql(&s, "DELETE FROM role_group_limit;");
        assert!(!may_decide(&s, &lead, &d), "without the group level, minor does not cover warning");
        sql(&s, web_major);
        // What the call was given still counts: without deploy.decide in it, no decision.
        let mut narrow = Principal::for_test(&s, "lead", "web-approver", false);
        narrow.perms.set.remove("deploy.decide");
        assert!(!may_decide(&s, &narrow, &d));
        decide(&s, &lead, &id, true, "").await.unwrap();
        assert_eq!(s.store.deploy_request(&id).unwrap().unwrap().status, "deployed");
    }

    #[tokio::test]
    async fn deactivating_or_turning_off_an_approver_passes_their_deploy_requests_on() {
        let (s, boss, op) = deploy_setup(&["a", "b"]);
        approver_role(&s, "dep-approver", false);
        s.store.create_user("lead", "x", "dep-approver", 0).unwrap();
        s.store.set_approvers("op1", &["lead".into()], "boss", 0).unwrap();
        s.store.set_approvers("lead", &["boss".into()], "boss", 0).unwrap();
        let a = request(&s, &op, "a", "");
        assert_eq!(s.store.deploy_request(&a).unwrap().unwrap().assignees, ["lead"]);
        // Deactivation: pass_on_pending moves deploy requests too, not only run approvals.
        let t = crate::deactivate::Transfer { pass_on_pending: true, ..Default::default() };
        crate::deactivate::transfer_user(&s, &boss, "lead", &t).unwrap();
        assert_eq!(s.store.deploy_request(&a).unwrap().unwrap().assignees, ["boss"]);
        // Turning lead's role off moves the next one as well.
        let b = request(&s, &op, "b", "");
        assert_eq!(s.store.deploy_request(&b).unwrap().unwrap().assignees, ["lead"]);
        crate::perms::set_enabled(&s, &boss, "dep-approver", &crate::perms::EnabledBody { enabled: false }).unwrap();
        assert_eq!(s.store.deploy_request(&b).unwrap().unwrap().assignees, ["boss"]);
    }

    #[tokio::test]
    async fn a_deploy_request_is_never_passed_back_to_the_approver_who_leaves() {
        let (s, boss, op) = deploy_setup(&["a", "b"]);
        approver_role(&s, "dep-approver", false);
        s.store.create_user("lead", "x", "dep-approver", 0).unwrap();
        s.store.set_approvers("op1", &["lead".into()], "boss", 0).unwrap();
        let t = crate::deactivate::Transfer { pass_on_pending: true, ..Default::default() };
        // Lead has no upper approver and is a default approver too: only the other one gets it.
        s.store.set_setting(crate::approvers::DEFAULT_KEY, r#"["lead","boss"]"#, "boss", 1).unwrap();
        let a = request(&s, &op, "a", "");
        assert_eq!(s.store.deploy_request(&a).unwrap().unwrap().assignees, ["lead"]);
        crate::deactivate::transfer_user(&s, &boss, "lead", &t).unwrap();
        assert_eq!(s.store.deploy_request(&a).unwrap().unwrap().assignees, ["boss"]);
        // Nobody else: it stays, as a run approval does, and no reassignment is recorded.
        s.store.set_setting(crate::approvers::DEFAULT_KEY, r#"["lead"]"#, "boss", 1).unwrap();
        let b = request(&s, &op, "b", "");
        let v = crate::deactivate::transfer_user(&s, &boss, "lead", &t).unwrap();
        assert_eq!(v["done"], json!([{"passed_on": b, "to": []}]));
        assert_eq!(s.store.deploy_request(&b).unwrap().unwrap().assignees, ["lead"]);
        assert_eq!(audits(&s, "deploy.reassign"), 1);
    }

    // R2-S2: who may decide a request is judged at its file's severity now when that is higher.
    #[tokio::test]
    async fn a_request_made_before_file_content_was_kept_is_decided_at_its_files_severity_now() {
        let (s, _boss, op) = deploy_setup(&["a", "c"]);
        approver_role(&s, "approver", false);
        s.store.create_user("lead", "x", "approver", 0).unwrap();
        s.store.set_approvers("op1", &["lead".into()], "boss", 0).unwrap();
        let lead = Principal::for_test(&s, "lead", "approver", false);
        let a = request(&s, &op, "a", "");
        let c = request(&s, &op, "c", "");
        let checked = plan_one(&s, &lead, &c, true, "").unwrap();
        // Both requests are normal and from before file content was kept; their v1 is critical now.
        let critical = FN_YAML.replace("severity: normal", "severity: critical").replace("echo ok", "rm -rf /tmp/x");
        let sha = virca_proto::sign::sha256_hex(critical.as_bytes());
        s.store
            .db
            .lock()
            .unwrap()
            .execute_batch(&format!(
                "UPDATE deploy_request SET file_sha256='';
                 UPDATE function_file SET content='{critical}', sha256='{sha}', severity='critical' WHERE version=1;"
            ))
            .unwrap();
        assert_eq!(s.store.deploy_request(&a).unwrap().unwrap().severity, "normal");
        let before = written(&s);
        // `lead`, who decides up to normal, decides neither: not when asked now, nor with a decision
        // checked before the file changed.
        let e = decide(&s, &lead, &a, true, "").await.unwrap_err();
        assert_eq!(e.0, StatusCode::FORBIDDEN, "{e:?}");
        let e = apply(&s, &lead, checked).await.unwrap_err();
        assert_eq!(e.0, StatusCode::FORBIDDEN, "{e:?}");
        assert_eq!(written(&s), before);
        assert!(runs(&s).is_empty());
        let listed = list_deploy_requests(&s, &lead, "pending").unwrap();
        assert_eq!(listed["requests"], json!([]), "neither waits on `lead`");
    }

    // S8-3: one deployment target is moved by one decision at a time.
    #[tokio::test]
    async fn one_target_is_deployed_once_per_decision() {
        let (s, boss, op) = deploy_setup(&["a"]);
        crate::content::save_function_file(&s, "a", "linux", &FN_YAML.replace("echo ok", "echo v2"), "v2", "op1")
            .unwrap();
        // Two versions of one file in one bundle, both based on what the group runs now.
        request_v(&s, &op, "a", 1, "lib:1");
        request_v(&s, &op, "a", 2, "lib:1");
        let e = decide_bundle(&s, &boss, "lib:1", true, "", &shown(&s, &boss, "lib:1")).await.unwrap_err();
        assert!(is_undecidable(&e) && e.1.contains("more than one of its requests deploys linux/a to web"), "{e:?}");
        assert_eq!(statuses(&s, "lib:1"), ["pending"; 2]);
        assert!(runs(&s).is_empty());

        // Two requests on their own: the one decided second was checked before the first was recorded.
        let v1 = request_v(&s, &op, "a", 1, "");
        let v2 = request_v(&s, &op, "a", 2, "");
        let second = plan_one(&s, &boss, &v2, true, "").unwrap();
        decide(&s, &boss, &v1, true, "").await.unwrap();
        let e = apply(&s, &boss, second).await.unwrap_err();
        assert!(e.0 == StatusCode::CONFLICT && e.1.starts_with("stale: web now runs v1"), "{e:?}");
        assert_eq!(status(&s, &v2), "stale");
        assert_eq!(runs(&s), [("a".to_string(), 1)]);
        assert_eq!(s.store.deploy_history("a", "linux").unwrap().len(), 1);
    }

    // S8-4: a bundle with a request that cannot be deployed now decides nothing.
    #[tokio::test]
    async fn a_bundle_with_a_request_that_cannot_be_deployed_decides_nothing() {
        let (s, boss, op) = deploy_setup(&["a", "b", "c"]);
        request(&s, &op, "a", "lib:1");
        request(&s, &op, "b", "lib:1");
        let scope = shown(&s, &boss, "lib:1");
        // Another request deploys `a` after the bundle was shown, so the bundle's `a` is stale.
        let alone = request(&s, &op, "a", "");
        decide(&s, &boss, &alone, true, "").await.unwrap();
        let e = decide_bundle(&s, &boss, "lib:1", true, "", &scope).await.unwrap_err();
        assert!(is_undecidable(&e) && e.1.contains("web now runs v1"), "{e:?}");
        assert_eq!(statuses(&s, "lib:1"), ["pending"; 2]);
        assert_eq!(runs(&s), [("a".to_string(), 1)]);
        assert_eq!(audits(&s, "deploy.approve"), 1);

        // c v2 removes a function an ActionBook saved after the request uses.
        s.store.set_function_state("c", "linux", 1, &["draft"], "approved", "boss", "", 0).unwrap();
        s.store.deploy("web", "c", "linux", 1, "boss", 0).unwrap();
        let v2 = "restart:\n  description: \"Restart\"\n  type: shell\n  severity: normal\n  command: echo ok\n";
        crate::content::save_function_file(&s, "c", "linux", v2, "v2", "op1").unwrap();
        request(&s, &op, "b", "lib:2");
        request_v(&s, &op, "c", 2, "lib:2");
        let book = "import c;\nACTION \"use c\" {\n  STEP \"run\" {\n    reload();\n    ok(\"run\");\n  }\n}\n";
        crate::api_ops::save_book(&s, &boss, "book", "use_c", book).unwrap();
        let e = decide_bundle(&s, &boss, "lib:2", true, "", &shown(&s, &boss, "lib:2")).await.unwrap_err();
        assert!(is_undecidable(&e) && e.1.contains("still used by ActionBooks"), "{e:?}");
        assert_eq!(statuses(&s, "lib:2"), ["pending"; 2]);
        assert_eq!(runs(&s), [("a".to_string(), 1), ("c".to_string(), 1)]);
    }

    // S8-5: who may decide, and the group, are checked again where the decision is recorded.
    #[tokio::test]
    async fn approvers_and_groups_are_checked_where_the_decision_is_recorded() {
        let (s, boss, op) = deploy_setup(&["a", "b", "c"]);
        for (name, role) in [("lead", "supervisor"), ("chief", "supervisor"), ("dep", "supervisor")] {
            s.store.create_user(name, "x", role, 0).unwrap();
        }
        let dep = Principal::for_test(&s, "dep", "supervisor", false);
        let delegate = |approver: &str| {
            let d = crate::repo::Delegate {
                approver: approver.into(),
                delegate: "dep".into(),
                start_ms: 0,
                end_ms: now_ms() + 86_400_000,
            };
            s.store.set_delegate(&d, now_ms()).unwrap();
        };
        // `lead` approves `a` and `c`, `chief` approves `b`; `dep` stands in for `lead` from now.
        s.store.set_approvers("op1", &["lead".into()], "boss", 0).unwrap();
        let a = request(&s, &op, "a", "lib:1");
        let c = request(&s, &op, "c", "");
        s.store.set_approvers("op1", &["chief".into()], "boss", 0).unwrap();
        request(&s, &op, "b", "lib:1");
        delegate("lead");
        let scope = shown(&s, &dep, "lib:1");
        assert_eq!(scope.expected_ids, [a.clone()].into());

        // `lead` takes the delegation back after the decision was checked.
        let plan = plan_bundle(&s, &dep, "lib:1", true, "", &scope).unwrap();
        let single = plan_one(&s, &dep, &c, true, "").unwrap();
        s.store.remove_delegate("lead").unwrap();
        let e = apply(&s, &dep, plan).await.unwrap_err();
        assert_eq!(e.0, StatusCode::FORBIDDEN, "{e:?}");
        let e = apply(&s, &dep, single).await.unwrap_err();
        assert_eq!(e.0, StatusCode::FORBIDDEN, "{e:?}");
        assert_eq!((statuses(&s, "lib:1"), status(&s, &c)), (vec!["pending".to_string(); 2], "pending".into()));

        // `chief` hands `dep` the other request after the decision was checked: it would decide more.
        delegate("lead");
        let plan = plan_bundle(&s, &dep, "lib:1", true, "", &scope).unwrap();
        delegate("chief");
        let e = apply(&s, &dep, plan).await.unwrap_err();
        assert!(is_scope_mismatch(&e) && e.1.contains("you may decide 2"), "{e:?}");
        assert_eq!(statuses(&s, "lib:1"), ["pending"; 2]);

        // The group changes OS, or goes, after the decision was checked.
        let scope = shown(&s, &dep, "lib:1");
        assert_eq!(scope.expected_ids.len(), 2);
        let plan = plan_bundle(&s, &dep, "lib:1", true, "", &scope).unwrap();
        let single = plan_one(&s, &dep, &c, true, "").unwrap();
        let windows = crate::groups::GroupBody {
            name: "web".into(),
            os: "windows".into(),
            description: String::new(),
            tags: vec![],
        };
        crate::groups::update(&s, &boss, "web", &windows).unwrap();
        let e = apply(&s, &dep, plan).await.unwrap_err();
        assert!(is_undecidable(&e) && e.1.contains("action group web is gone or no longer for linux"), "{e:?}");
        crate::groups::delete(&s, &boss, "web").unwrap();
        let e = apply(&s, &dep, single).await.unwrap_err();
        assert!(e.0 == StatusCode::CONFLICT && e.1.contains("action group web is gone"), "{e:?}");
        assert_eq!((statuses(&s, "lib:1"), status(&s, &c)), (vec!["pending".to_string(); 2], "pending".into()));
        assert!(runs(&s).is_empty());
        assert_eq!(audits(&s, "deploy.approve"), 0);
    }

    // S8-6: a bundle is one requester's requests for one action group.
    #[tokio::test]
    async fn a_bundle_holds_one_requesters_requests_for_one_group() {
        let (s, boss, op) = deploy_setup(&["a", "b", "c"]);
        s.store.create_user("op2", "x", "operator", 0).unwrap();
        s.store.set_approvers("op2", &["boss".into()], "boss", 0).unwrap();
        let op2 = Principal::for_test(&s, "op2", "operator", false);
        let db = crate::groups::GroupBody {
            name: "db".into(),
            os: "linux".into(),
            description: String::new(),
            tags: vec![],
        };
        crate::groups::create(&s, &boss, &db).unwrap();
        let a = request(&s, &op, "a", "lib:1");
        let join = |p: &Principal, group: &str| {
            let b = NewDeployRequest {
                name: "b".into(),
                os: "linux".into(),
                version: 1,
                action_group: group.into(),
                purpose: "install".into(),
                bundle: "lib:1".into(),
                ..Default::default()
            };
            request_deploy(&s, p, &b).unwrap_err()
        };
        for e in [join(&op2, "web"), join(&op, "db")] {
            assert!(e.0 == StatusCode::CONFLICT && e.1.contains("a bundle is one requester's requests"), "{e:?}");
        }
        assert_eq!(statuses(&s, "lib:1"), ["pending"]);
        assert_eq!(file_state(&s, "b", 1), "draft", "a refused request leaves its file alone");

        // A bundle that mixes them from before is decided request by request.
        sql(
            &s,
            &format!(
                "INSERT INTO deploy_request ({DR_COLS}) SELECT 'mixed', 'b', os, version, base_version, action_group,
                 function_request, purpose, severity, 'op2', status, assignees, assign_reason, decided_by, decided_ms,
                 note, created_ms, bundle, file_sha256 FROM deploy_request WHERE id='{a}'"
            ),
        );
        let listed = list_deploy_requests(&s, &boss, "pending").unwrap();
        assert!(listed["requests"].as_array().unwrap().iter().all(|r| r.get("bundle_version").is_none()), "{listed}");
        let e = decide_bundle(&s, &boss, "lib:1", true, "", &shown(&s, &boss, "lib:1")).await.unwrap_err();
        assert!(is_undecidable(&e) && e.1.contains("more than one action group or requester"), "{e:?}");
        assert_eq!(statuses(&s, "lib:1"), ["pending"; 2]);
        assert_eq!(decide(&s, &boss, "mixed", true, "").await.unwrap()["status"], "deployed");
    }

    // S8-7: a bundle decided by someone else is a changed bundle; one that never was is missing.
    #[tokio::test]
    async fn a_decided_bundle_is_reported_as_changed_and_an_unknown_one_as_missing() {
        let (s, boss, op) = deploy_setup(&["a", "b"]);
        request(&s, &op, "a", "lib:1");
        request(&s, &op, "b", "lib:1");
        let scope = shown(&s, &boss, "lib:1");
        decide_bundle(&s, &boss, "lib:1", true, "", &scope).await.unwrap();
        let e = decide_bundle(&s, &boss, "lib:1", true, "", &scope).await.unwrap_err();
        assert!(is_scope_mismatch(&e) && e.1.contains("nothing in this bundle is pending"), "{e:?}");
        let e = decide_bundle(&s, &boss, "lib:none", true, "", &scope).await.unwrap_err();
        assert_eq!((e.0, e.1.as_str()), (StatusCode::NOT_FOUND, "no such bundle"));
    }

    // R2-S1: deciding a request one made, or for a file one wrote, needs self.decide as one's roles
    // hold it where the decision is recorded.
    #[tokio::test]
    async fn self_decide_taken_away_while_a_decision_is_checked_refuses_it() {
        let (s, _boss, op) = deploy_setup(&[]);
        approver_role(&s, "own-approver", true);
        s.store.create_user("lead", "x", "own-approver", 0).unwrap();
        s.store.set_approvers("op1", &["lead".into()], "boss", 0).unwrap();
        // `lead` wrote the files `op1` asks for, and approves them.
        for name in ["a", "b", "c"] {
            crate::content::save_function_file(&s, name, "linux", FN_YAML, "init", "lead").unwrap();
        }
        let lead = Principal::for_test(&s, "lead", "own-approver", false);
        request(&s, &op, "a", "lib:1");
        request(&s, &op, "b", "lib:1");
        let c = request(&s, &op, "c", "");
        let scope = shown(&s, &lead, "lib:1");
        assert_eq!(scope.expected_ids.len(), 2);
        let bundle = plan_bundle(&s, &lead, "lib:1", true, "", &scope).unwrap();
        let single = plan_one(&s, &lead, &c, true, "").unwrap();

        // Only self.decide is taken from the role; `lead` as signed in still holds it.
        approver_role(&s, "own-approver", false);
        assert!(lead.has("self.decide"));
        let before = written(&s);
        for plan in [bundle, single] {
            let e = apply(&s, &lead, plan).await.unwrap_err();
            assert_eq!(e.0, StatusCode::FORBIDDEN, "{e:?}");
        }
        assert_eq!(written(&s), before);
        assert!(runs(&s).is_empty());

        // Given back, the same decisions go through.
        approver_role(&s, "own-approver", true);
        decide_bundle(&s, &lead, "lib:1", true, "", &scope).await.unwrap();
        assert_eq!(decide(&s, &lead, &c, true, "").await.unwrap()["status"], "deployed");
        assert_eq!(runs(&s).len(), 3);
    }

    // R2-S3: an ActionBook saved, or deleted, between a deploy's check and its record refuses it.
    #[tokio::test]
    async fn an_actionbook_changed_while_a_deploy_is_checked_refuses_it() {
        let (s, boss, op) = deploy_setup(&["b", "c"]);
        // `web` runs c v1, which has `reload`; c v2 removes it.
        s.store.set_function_state("c", "linux", 1, &["draft"], "approved", "boss", "", 0).unwrap();
        s.store.deploy("web", "c", "linux", 1, "boss", 0).unwrap();
        let v2 = "restart:\n  description: \"Restart\"\n  type: shell\n  severity: normal\n  command: echo ok\n";
        crate::content::save_function_file(&s, "c", "linux", v2, "v2", "op1").unwrap();
        let single = request_v(&s, &op, "c", 2, "");
        request(&s, &op, "b", "lib:1");
        request_v(&s, &op, "c", 2, "lib:1");
        let one = plan_one(&s, &boss, &single, true, "").unwrap();
        let all = plan_bundle(&s, &boss, "lib:1", true, "", &shown(&s, &boss, "lib:1")).unwrap();

        // A book that calls c's `reload` is saved after both were checked.
        let book = "import c;\nACTION \"use c\" {\n  STEP \"run\" {\n    reload();\n    ok(\"run\");\n  }\n}\n";
        crate::api_ops::save_book(&s, &boss, "book", "use_c", book).unwrap();
        let before = written(&s);
        for plan in [one, all] {
            let e = apply(&s, &boss, plan).await.unwrap_err();
            assert!(e.0 == StatusCode::CONFLICT && e.1.starts_with("books_changed:"), "{e:?}");
        }
        assert_eq!(written(&s), before);
        assert_eq!(runs(&s), [("c".to_string(), 1)]);
        // Checked again, the book refuses it.
        let e = decide(&s, &boss, &single, true, "").await.unwrap_err();
        assert!(e.0 == StatusCode::CONFLICT && e.1.contains("still used by ActionBooks"), "{e:?}");

        // A book deleted after a deploy was checked counts as well.
        let b = request(&s, &op, "b", "");
        let plan = plan_one(&s, &boss, &b, true, "").unwrap();
        s.store.delete_book("book", "use_c").unwrap();
        let e = apply(&s, &boss, plan).await.unwrap_err();
        assert!(e.1.starts_with("books_changed:"), "{e:?}");
        assert_eq!(decide(&s, &boss, &b, true, "").await.unwrap()["status"], "deployed");
    }

    // R2-S4: a file version whose content no longer matches its SHA-256 is never deployed.
    #[tokio::test]
    async fn a_file_whose_content_was_changed_in_place_is_not_deployed() {
        let (s, boss, op) = deploy_setup(&["a", "b", "c"]);
        request(&s, &op, "a", "lib:1");
        request(&s, &op, "b", "lib:1");
        let c = request(&s, &op, "c", "");
        let scope = shown(&s, &boss, "lib:1");
        // The content changes in place and its SHA-256 does not, as the DB tool once allowed.
        sql(
            &s,
            "UPDATE function_file SET content=replace(content, 'echo ok', 'echo changed') WHERE name IN ('a', 'c')",
        );
        let before = written(&s);
        let e = decide_bundle(&s, &boss, "lib:1", true, "", &scope).await.unwrap_err();
        assert!(is_undecidable(&e) && e.1.contains("no longer has the content its SHA-256 records"), "{e:?}");
        let e = decide(&s, &boss, &c, true, "").await.unwrap_err();
        assert!(e.0 == StatusCode::CONFLICT && e.1.contains("no longer has the content its SHA-256 records"), "{e:?}");
        assert_eq!(written(&s), before);
        // Nor is a new request made for it.
        let e = request_deploy(
            &s,
            &op,
            &NewDeployRequest {
                name: "c".into(),
                os: "linux".into(),
                version: 1,
                action_group: "web".into(),
                purpose: "install".into(),
                ..Default::default()
            },
        )
        .unwrap_err();
        assert!(e.0 == StatusCode::CONFLICT && e.1.contains("changed while the request was being made"), "{e:?}");
        assert_eq!(written(&s), before);
    }

    // R2-S6: a request is added, and its file put up for review, together, and only while the file
    // still has the content the request was made from.
    #[tokio::test]
    async fn a_request_is_added_with_its_files_review_only_for_the_content_it_was_made_from() {
        let (s, boss, _op) = deploy_setup(&["a", "b"]);
        // What `request_deploy` builds from the file before it adds the request.
        let made_from = |name: &str| {
            let f = s.store.function_file(name, "linux", Some(1)).unwrap().unwrap();
            DeployRequest {
                id: uuid::Uuid::new_v4().to_string(),
                name: name.into(),
                os: "linux".into(),
                version: 1,
                base_version: 0,
                action_group: "web".into(),
                function_request: String::new(),
                purpose: "install".into(),
                severity: "normal".into(),
                requester: "op1".into(),
                status: "pending".into(),
                assignees: vec!["boss".into()],
                assign_reason: String::new(),
                decided_by: String::new(),
                decided_ms: 0,
                note: String::new(),
                created_ms: now_ms(),
                bundle: String::new(),
                file_sha256: f.sha256,
            }
        };
        let pending = |name: &str| s.store.pending_requests_for_file(name, "linux").unwrap().len();

        // The file is deleted after the request was built: nothing is added.
        let d = made_from("a");
        assert_eq!(s.store.delete_function_file("a", "linux").unwrap(), crate::repo::FileDeletion::Deleted(1));
        assert_eq!(s.store.add_deploy_request(&d).unwrap(), Err(NotAdded::FileGone));
        // ...and saved again under the same version with other content: nothing is added either.
        let other = FN_YAML.replace("echo ok", "echo other");
        crate::content::save_function_file(&s, "a", "linux", &other, "again", "op1").unwrap();
        assert_eq!(s.store.add_deploy_request(&d).unwrap(), Err(NotAdded::FileChanged));
        assert_eq!((pending("a"), file_state(&s, "a", 1)), (0, "draft".into()));

        // The file goes up for review in the transaction that adds the request: when that fails,
        // no request is left either.
        sql(
            &s,
            "CREATE TEMP TRIGGER hold BEFORE UPDATE OF state ON function_file BEGIN SELECT RAISE(ABORT, 'busy'); END;",
        );
        assert!(s.store.add_deploy_request(&made_from("b")).is_err());
        assert_eq!((pending("b"), file_state(&s, "b", 1)), (0, "draft".into()));
        sql(&s, "DROP TRIGGER hold;");

        // Added, the request finds its file in review, so rejecting it right away marks the file.
        let d = made_from("b");
        s.store.add_deploy_request(&d).unwrap().unwrap();
        assert_eq!(file_state(&s, "b", 1), "review");
        decide_as(&s, &boss, &d.id, false, "not now", true).await.unwrap();
        assert_eq!((pending("b"), file_state(&s, "b", 1)), (0, "rejected".into()));

        // A file already up for review, or approved, stays so; another state takes no request.
        s.store.add_deploy_request(&made_from("b")).unwrap().unwrap();
        s.store.add_deploy_request(&made_from("b")).unwrap().unwrap();
        assert_eq!((pending("b"), file_state(&s, "b", 1)), (2, "review".into()));
        sql(&s, "UPDATE function_file SET state='approved' WHERE name='b'");
        s.store.add_deploy_request(&made_from("b")).unwrap().unwrap();
        assert_eq!(file_state(&s, "b", 1), "approved");
        sql(&s, "UPDATE function_file SET state='archived' WHERE name='b'");
        assert_eq!(s.store.add_deploy_request(&made_from("b")).unwrap(), Err(NotAdded::FileState("archived".into())));
        assert_eq!(pending("b"), 3);
    }

    // S8-9: databases from before bundles get the column before the index on it.
    #[test]
    fn a_database_from_before_bundles_gets_the_bundle_column_before_its_index() {
        let dir = std::env::temp_dir().join(format!("vserv-s8-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(crate::store::DB_FILE);
        // deploy_request as it was before `bundle` (5fdbe13), with one request in it.
        rusqlite::Connection::open(&path)
            .unwrap()
            .execute_batch(
                "CREATE TABLE deploy_request (
                  id TEXT PRIMARY KEY, name TEXT NOT NULL, os TEXT NOT NULL, version INTEGER NOT NULL,
                  base_version INTEGER NOT NULL, action_group TEXT NOT NULL, function_request TEXT NOT NULL DEFAULT '',
                  purpose TEXT NOT NULL DEFAULT '', severity TEXT NOT NULL, requester TEXT NOT NULL,
                  status TEXT NOT NULL, assignees TEXT NOT NULL DEFAULT '[]', assign_reason TEXT NOT NULL DEFAULT '',
                  decided_by TEXT NOT NULL DEFAULT '', decided_ms INTEGER NOT NULL DEFAULT 0,
                  note TEXT NOT NULL DEFAULT '', created_ms INTEGER NOT NULL);
                 INSERT INTO deploy_request (id, name, os, version, base_version, action_group, severity, requester,
                  status, created_ms) VALUES ('old', 'a', 'linux', 1, 0, 'web', 'normal', 'op1', 'pending', 1);",
            )
            .unwrap();
        let store = Store::open(&path).unwrap();
        let old = store.deploy_request("old").unwrap().unwrap();
        assert_eq!((old.bundle.as_str(), old.file_sha256.as_str()), ("", ""));
        let index: i64 = store
            .db
            .lock()
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name='deploy_request_bundle'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(index, 1);
        drop(store);
        // And opening it again changes nothing.
        Store::open(&path).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn expired_claim_cannot_be_declined_without_request_decline_perm() {
        let s = State::for_test();
        let op = Principal::for_test(&s, "op1", "operator", false);
        let req = request_function(
            &s,
            &op,
            &NewFunctionRequest {
                title: "Check disk queue".into(),
                spec: "Return disk queue depth".into(),
                os: "linux".into(),
                severity: "normal".into(),
                purpose: "ops".into(),
                action_group: "web".into(),
                force_new: true,
                force_reason: "test".into(),
            },
        )
        .unwrap();
        let id = req["id"].as_str().unwrap();
        claim(&s, &op, id).unwrap();
        // Backdate claimed_ms beyond the default 3-day claim expiry.
        let old = now_ms() - 4 * 86_400_000;
        s.store
            .db
            .lock()
            .unwrap()
            .execute("UPDATE function_request SET claimed_ms=?2 WHERE id=?1", rusqlite::params![id, old])
            .unwrap();
        let err = decline(&s, &op, id, "no longer needed").unwrap_err();
        assert_eq!(err.0, StatusCode::FORBIDDEN, "expired claimer must not decline without function_request.decline");
        // Another operator can re-claim the expired request, and a supervisor can decline it.
        let op2 = Principal::for_test(&s, "op2", "operator", false);
        claim(&s, &op2, id).unwrap();
        let sup = Principal::for_test(&s, "sup", "supervisor", false);
        decline(&s, &sup, id, "not needed").unwrap();
    }
}
