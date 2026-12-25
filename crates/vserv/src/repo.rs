// SPDX-License-Identifier: AGPL-3.0-only

//! Function files, deployments, ActionBooks, ActionFlows, runs and MCP tokens.
//!
//! A function file is one YAML file (its stem is the import name) for one OS. Every change makes a
//! new version in `draft`; a reviewer moves it to `approved` or `rejected`; only approved versions
//! can be deployed to an action group. Books and flows are versioned the same way; a flow also
//! needs a review bound to its content hash before it can run.

use std::collections::BTreeMap;

use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;

use crate::store::Store;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS function_file (
  name        TEXT NOT NULL,              -- import name (file stem)
  os          TEXT NOT NULL,              -- linux | darwin | windows
  version     INTEGER NOT NULL,
  content     TEXT NOT NULL,
  sha256      TEXT NOT NULL,
  functions   TEXT NOT NULL DEFAULT '[]', -- JSON [{name, severity, description}]
  severity    TEXT NOT NULL DEFAULT 'none',
  state       TEXT NOT NULL,              -- draft | review | approved | rejected
  note        TEXT NOT NULL DEFAULT '',   -- change note from the author
  created_by  TEXT NOT NULL,
  created_ms  INTEGER NOT NULL,
  review_by   TEXT NOT NULL DEFAULT '',
  review_note TEXT NOT NULL DEFAULT '',
  review_ms   INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (name, os, version)
);
CREATE TABLE IF NOT EXISTS deployment (
  action_group TEXT NOT NULL,
  name         TEXT NOT NULL,
  os           TEXT NOT NULL,
  version      INTEGER NOT NULL,
  deployed_by  TEXT NOT NULL,
  deployed_ms  INTEGER NOT NULL,
  PRIMARY KEY (action_group, name, os)
);
CREATE TABLE IF NOT EXISTS book (
  kind        TEXT NOT NULL,              -- book (.book) | flow (.flow) | page (.page)
  name        TEXT NOT NULL,
  version     INTEGER NOT NULL,
  content     TEXT NOT NULL,
  sha256      TEXT NOT NULL,
  title       TEXT NOT NULL DEFAULT '',
  description TEXT NOT NULL DEFAULT '',
  severity    TEXT NOT NULL DEFAULT 'none',
  valid       INTEGER NOT NULL DEFAULT 1,
  last_error  TEXT NOT NULL DEFAULT '',
  created_by  TEXT NOT NULL,
  created_ms  INTEGER NOT NULL,
  PRIMARY KEY (kind, name, version)
);
CREATE TABLE IF NOT EXISTS flow_review (
  name        TEXT NOT NULL,
  sha256      TEXT NOT NULL,
  review_by   TEXT NOT NULL,
  review_ms   INTEGER NOT NULL,
  note        TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (name, sha256)
);
CREATE TABLE IF NOT EXISTS execution (
  br_exid        TEXT PRIMARY KEY,
  book        TEXT NOT NULL,
  version     INTEGER NOT NULL,
  host_id     TEXT NOT NULL,
  hostname    TEXT NOT NULL DEFAULT '',
  fw_exid TEXT NOT NULL DEFAULT '',   -- flow run that started it
  status      TEXT NOT NULL,              -- sent | running | completed | failed | canceled | timeout | rejected
  severity    TEXT NOT NULL DEFAULT 'none',
  params      TEXT NOT NULL DEFAULT '{}',
  requester   TEXT NOT NULL,
  created_ms  INTEGER NOT NULL,
  started_ms  INTEGER NOT NULL DEFAULT 0,
  ended_ms    INTEGER NOT NULL DEFAULT 0,
  err_code    TEXT NOT NULL DEFAULT '',
  err_msg     TEXT NOT NULL DEFAULT '',
  result      TEXT NOT NULL DEFAULT 'null',
  handoff_from TEXT NOT NULL DEFAULT '',  -- run whose handoff() started this one
  event_seq   INTEGER NOT NULL DEFAULT 0,  -- seq after the last incident event taken in (duplicate guard)
  fw_call     INTEGER NOT NULL DEFAULT -1  -- call index in the flow run that started it (-1 = none)
);
CREATE INDEX IF NOT EXISTS execution_created ON execution(created_ms);
CREATE INDEX IF NOT EXISTS execution_flow_run ON execution(fw_exid);
CREATE INDEX IF NOT EXISTS execution_host_status ON execution(host_id, status);
CREATE INDEX IF NOT EXISTS execution_book_created ON execution(book, created_ms);
CREATE TABLE IF NOT EXISTS flow_run (
  fw_exid      TEXT PRIMARY KEY,
  name        TEXT NOT NULL,
  version     INTEGER NOT NULL,
  status      TEXT NOT NULL,              -- running | completed | failed | canceled | timeout
  params      TEXT NOT NULL DEFAULT '{}',
  requester   TEXT NOT NULL,
  created_ms  INTEGER NOT NULL,
  ended_ms    INTEGER NOT NULL DEFAULT 0,
  error       TEXT NOT NULL DEFAULT '',
  result      TEXT NOT NULL DEFAULT 'null',
  summary     TEXT NOT NULL DEFAULT '',
  durable     INTEGER NOT NULL DEFAULT 0, -- @durable: resumed from its journal after a vserv restart
  sha256      TEXT NOT NULL DEFAULT '',   -- flow content the run started with
  pins        TEXT NOT NULL DEFAULT 'null', -- approved ActionBook versions, {name: version} or null
  resumed_ms  INTEGER NOT NULL DEFAULT 0  -- last resume after a vserv restart (0 = never)
);
CREATE INDEX IF NOT EXISTS flow_run_created ON flow_run(created_ms);
CREATE INDEX IF NOT EXISTS flow_run_name_created ON flow_run(name, created_ms);
CREATE TABLE IF NOT EXISTS mcp_token (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  name        TEXT NOT NULL UNIQUE,
  token_hash  TEXT NOT NULL UNIQUE,
  role        TEXT NOT NULL,
  created_by  TEXT NOT NULL,
  created_ms  INTEGER NOT NULL,
  last_used_ms INTEGER NOT NULL DEFAULT 0,
  revoked     INTEGER NOT NULL DEFAULT 0,
  owner       TEXT NOT NULL DEFAULT ''    -- the person who made it for themselves; '' = issued by an admin
);
CREATE TABLE IF NOT EXISTS setting (
  key         TEXT PRIMARY KEY,
  value       TEXT NOT NULL,
  updated_by  TEXT NOT NULL,
  updated_ms  INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS setting_history (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  at_ms       INTEGER NOT NULL,
  actor       TEXT NOT NULL,              -- a person, or mcp:<token>
  key         TEXT NOT NULL,              -- a setting key, or vpilot.<name> for a VPILOT instance
  old_value   TEXT NOT NULL DEFAULT '',   -- '' when secret
  new_value   TEXT NOT NULL DEFAULT '',   -- '' when secret
  secret      INTEGER NOT NULL DEFAULT 0, -- 1: the value is a secret, shown only as changed
  existed     INTEGER NOT NULL DEFAULT 1  -- 0: the setting had no value before
);
CREATE INDEX IF NOT EXISTS setting_history_key ON setting_history(key, id);
CREATE TABLE IF NOT EXISTS approval (
  id          TEXT PRIMARY KEY,
  kind        TEXT NOT NULL,              -- book | flow
  name        TEXT NOT NULL,
  version     INTEGER NOT NULL,
  host        TEXT NOT NULL DEFAULT '',   -- book runs only
  params      TEXT NOT NULL DEFAULT '{}',
  severity    TEXT NOT NULL,
  requester   TEXT NOT NULL,
  via         TEXT NOT NULL,              -- web | mcp
  status      TEXT NOT NULL,              -- pending | approved | rejected | canceled | failed
  created_ms  INTEGER NOT NULL,
  approver    TEXT NOT NULL DEFAULT '',
  self_approved INTEGER NOT NULL DEFAULT 0,
  decided_ms  INTEGER NOT NULL DEFAULT 0,
  note        TEXT NOT NULL DEFAULT '',
  target      TEXT NOT NULL DEFAULT ''    -- br_exid or fw_exid once started
);
CREATE INDEX IF NOT EXISTS approval_status ON approval(status, created_ms);
CREATE TABLE IF NOT EXISTS principal_approver (
  principal   TEXT NOT NULL,              -- username, or mcp:<token name>
  approver    TEXT NOT NULL,              -- username
  set_by      TEXT NOT NULL,
  set_ms      INTEGER NOT NULL,
  PRIMARY KEY (principal, approver)
);
CREATE TABLE IF NOT EXISTS approver_delegate (
  approver    TEXT PRIMARY KEY,
  delegate    TEXT NOT NULL,
  start_ms    INTEGER NOT NULL,
  end_ms      INTEGER NOT NULL,
  created_ms  INTEGER NOT NULL
);
";

/// Largest run result stored as is (bytes of JSON); a larger one is stored as a marker.
pub const RESULT_MAX_BYTES: usize = 256 * 1024;
const RESULT_PREVIEW_BYTES: usize = 4 * 1024;

/// The JSON stored in `execution.result` / `flow_run.result`: the result itself, or
/// `{"truncated": true, "bytes": N, "preview": "<first ~4 KB>"}` when it is over RESULT_MAX_BYTES.
pub fn capped_result(result: &serde_json::Value, run: &str) -> String {
    let s = result.to_string();
    if s.len() <= RESULT_MAX_BYTES {
        return s;
    }
    let mut end = RESULT_PREVIEW_BYTES;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    tracing::warn!(target: "exec", run, bytes = s.len(), max = RESULT_MAX_BYTES, "run result too large: stored a truncated preview");
    serde_json::json!({ "truncated": true, "bytes": s.len(), "preview": &s[..end] }).to_string()
}

pub fn migrate(db: &Connection) -> rusqlite::Result<()> {
    db.execute_batch(SCHEMA)?;
    db.execute_batch(crate::requests::SCHEMA)?;
    db.execute_batch(crate::groups::SCHEMA)?;
    db.execute_batch(crate::schedules::SCHEMA)?;
    db.execute_batch(crate::watch::SCHEMA)?;
    db.execute_batch(crate::lines::SCHEMA)?;
    db.execute_batch(crate::proposals::SCHEMA)?;
    db.execute_batch(crate::chat::SCHEMA)?;
    db.execute_batch(crate::notify::SCHEMA)?;
    db.execute_batch(crate::ask::SCHEMA)?;
    db.execute_batch(crate::run_token::SCHEMA)?;
    db.execute_batch(crate::pages::SCHEMA)?;
    db.execute_batch(crate::ai::prompt_store::SCHEMA)?;
    db.execute_batch(crate::vpilots::SCHEMA)?;
    db.execute_batch(crate::vpilot_affinity::SCHEMA)?;
    db.execute_batch(crate::ai::harness::HASH_SCHEMA)?;
    crate::perms::migrate(db)?;
    // Columns added after M1; ignore "duplicate column" on databases that already have them.
    for sql in [
        "ALTER TABLE host ADD COLUMN lib_digest TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE host ADD COLUMN lib_state TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE host ADD COLUMN fingerprint TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE host ADD COLUMN run_user TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE host ADD COLUMN last_ip TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE approval ADD COLUMN assignees TEXT NOT NULL DEFAULT '[]'",
        "ALTER TABLE approval ADD COLUMN assign_reason TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE approval ADD COLUMN deps TEXT NOT NULL DEFAULT '{}'",
        "ALTER TABLE approval ADD COLUMN purpose TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE approval ADD COLUMN stages TEXT NOT NULL DEFAULT '[]'",
        "ALTER TABLE approval ADD COLUMN stage INTEGER NOT NULL DEFAULT 0",
        "ALTER TABLE schedule ADD COLUMN stages TEXT NOT NULL DEFAULT '[]'",
        "ALTER TABLE schedule ADD COLUMN prompt TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE schedule ADD COLUMN run_as TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE schedule ADD COLUMN ai_limits TEXT NOT NULL DEFAULT '{}'",
        "ALTER TABLE mcp_token ADD COLUMN expires_ms INTEGER NOT NULL DEFAULT 0",
        "ALTER TABLE user ADD COLUMN expires_ms INTEGER NOT NULL DEFAULT 0",
        "ALTER TABLE schedule ADD COLUMN stage INTEGER NOT NULL DEFAULT 0",
        "ALTER TABLE execution ADD COLUMN handoff_from TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE chat_link ADD COLUMN team_id TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE chat_link ADD COLUMN display_name TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE chat_link ADD COLUMN slack_email TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE chat_link ADD COLUMN linked_by TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE execution ADD COLUMN event_seq INTEGER NOT NULL DEFAULT 0",
        "ALTER TABLE execution ADD COLUMN fw_call INTEGER NOT NULL DEFAULT -1",
        "ALTER TABLE flow_run ADD COLUMN durable INTEGER NOT NULL DEFAULT 0",
        "ALTER TABLE flow_run ADD COLUMN sha256 TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE flow_run ADD COLUMN pins TEXT NOT NULL DEFAULT 'null'",
        "ALTER TABLE flow_run ADD COLUMN resumed_ms INTEGER NOT NULL DEFAULT 0",
        "ALTER TABLE schedule ADD COLUMN delegated_by TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE deploy_request ADD COLUMN bundle TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE deploy_request ADD COLUMN file_sha256 TEXT NOT NULL DEFAULT ''",
    ] {
        if let Err(e) = db.execute(sql, []) {
            if !e.to_string().contains("duplicate column") {
                return Err(e);
            }
        }
    }
    // Indexes on the columns above, once older databases have them.
    db.execute_batch(crate::requests::INDEXES)?;
    // Schedules saved before `delegated_by` existed: the last editor (else the creator) is the
    // person whose role bounds run_as, so a later toggle cannot take that role over.
    db.execute(
        "UPDATE schedule SET delegated_by = CASE WHEN updated_by != '' THEN updated_by ELSE created_by END
         WHERE delegated_by = ''",
        [],
    )?;
    // Severity names before the 5-level scale: none/low were Go "normal", high was Go "warning".
    // Gate behind a setting marker so normal boots skip 16 full-table scans.
    let done: Option<String> =
        db.query_row("SELECT value FROM setting WHERE key='migration.severity_5level'", [], |r| r.get(0)).optional()?;
    if done.as_deref() != Some("1") {
        for (old, new) in [("none", "normal"), ("low", "normal"), ("medium", "minor"), ("high", "warning")] {
            for t in ["function_file", "book", "execution"] {
                db.execute(&format!("UPDATE {t} SET severity=?2 WHERE severity=?1"), params![old, new])?;
            }
            db.execute(
                "UPDATE function_file SET functions=REPLACE(functions, ?1, ?2) WHERE functions LIKE ?3",
                params![
                    format!("\"severity\":\"{old}\""),
                    format!("\"severity\":\"{new}\""),
                    format!("%\"severity\":\"{old}\"%")
                ],
            )?;
        }
        db.execute(
            "INSERT OR REPLACE INTO setting (key, value, updated_by, updated_ms) VALUES ('migration.severity_5level', '1', 'system', 0)",
            [],
        )?;
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize)]
pub struct FunctionFile {
    pub name: String,
    pub os: String,
    pub version: i64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub content: String,
    pub sha256: String,
    pub functions: serde_json::Value,
    pub severity: String,
    pub state: String,
    pub note: String,
    pub created_by: String,
    pub created_ms: i64,
    pub review_by: String,
    pub review_note: String,
    pub review_ms: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct Deployment {
    pub action_group: String,
    pub name: String,
    pub os: String,
    pub version: i64,
    pub sha256: String,
    pub deployed_by: String,
    pub deployed_ms: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct Book {
    pub kind: String,
    pub name: String,
    pub version: i64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub content: String,
    pub sha256: String,
    pub title: String,
    pub description: String,
    pub severity: String,
    pub valid: bool,
    pub last_error: String,
    pub created_by: String,
    pub created_ms: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct FlowReview {
    pub name: String,
    pub sha256: String,
    pub review_by: String,
    pub review_ms: i64,
    pub note: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Execution {
    pub br_exid: String,
    pub book: String,
    pub version: i64,
    pub host_id: String,
    pub hostname: String,
    pub fw_exid: String,
    pub status: String,
    pub severity: String,
    pub params: serde_json::Value,
    pub requester: String,
    pub created_ms: i64,
    pub started_ms: i64,
    pub ended_ms: i64,
    pub err_code: String,
    pub err_msg: String,
    pub result: serde_json::Value,
    /// The run whose `handoff()` started this one ("" otherwise).
    pub handoff_from: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct FlowRun {
    pub fw_exid: String,
    pub name: String,
    pub version: i64,
    pub status: String,
    pub params: serde_json::Value,
    pub requester: String,
    pub created_ms: i64,
    pub ended_ms: i64,
    pub error: String,
    pub result: serde_json::Value,
    pub summary: String,
    pub durable: bool,
    pub sha256: String,
    /// Approved ActionBook versions ({name: version}); null when the run needed no approval.
    pub pins: serde_json::Value,
    pub resumed_ms: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct McpToken {
    pub id: i64,
    pub name: String,
    pub role: String,
    pub created_by: String,
    pub created_ms: i64,
    pub last_used_ms: i64,
    revoked: bool,
    /// A temporary token stops working at this time; 0 = no end.
    pub expires_ms: i64,
    /// The person who made it for themselves (Account -> My MCP tokens); empty when an admin issued it.
    pub owner: String,
}

impl McpToken {
    pub fn live(&self, now: i64) -> bool {
        !self.revoked && (self.expires_ms == 0 || now < self.expires_ms)
    }

    /// The stored revoked flag alone, for display, renewal and existence checks. Use
    /// `Store::token_live` to decide whether the token counts as active.
    pub(crate) fn is_revoked_flag(&self) -> bool {
        self.revoked
    }
}

pub struct NewFunctionFile<'a> {
    pub name: &'a str,
    pub os: &'a str,
    pub content: &'a str,
    pub sha256: &'a str,
    pub functions: &'a serde_json::Value,
    pub severity: &'a str,
    pub note: &'a str,
    pub by: &'a str,
}

pub struct NewBook<'a> {
    pub kind: &'a str,
    pub name: &'a str,
    pub content: &'a str,
    pub sha256: &'a str,
    pub title: &'a str,
    pub description: &'a str,
    pub severity: &'a str,
    pub valid: bool,
    pub last_error: &'a str,
    pub by: &'a str,
}

fn json_col(s: String) -> serde_json::Value {
    serde_json::from_str(&s).unwrap_or(serde_json::Value::Null)
}

const FF_COLS: &str = "name, os, version, content, sha256, functions, severity, state, note, created_by, created_ms,
    review_by, review_note, review_ms";

fn ff_row(r: &rusqlite::Row) -> rusqlite::Result<FunctionFile> {
    Ok(FunctionFile {
        name: r.get(0)?,
        os: r.get(1)?,
        version: r.get(2)?,
        content: r.get(3)?,
        sha256: r.get(4)?,
        functions: json_col(r.get(5)?),
        severity: r.get(6)?,
        state: r.get(7)?,
        note: r.get(8)?,
        created_by: r.get(9)?,
        created_ms: r.get(10)?,
        review_by: r.get(11)?,
        review_note: r.get(12)?,
        review_ms: r.get(13)?,
    })
}

/// One function file version (`None` = the latest) on a connection the caller holds.
pub(crate) fn function_file_in(
    db: &Connection,
    name: &str,
    os: &str,
    version: Option<i64>,
) -> rusqlite::Result<Option<FunctionFile>> {
    match version {
        Some(v) => db.query_row(
            &format!("SELECT {FF_COLS} FROM function_file WHERE name=?1 AND os=?2 AND version=?3"),
            params![name, os, v],
            ff_row,
        ),
        None => db.query_row(
            &format!("SELECT {FF_COLS} FROM function_file WHERE name=?1 AND os=?2 ORDER BY version DESC LIMIT 1"),
            params![name, os],
            ff_row,
        ),
    }
    .optional()
}

/// `Store::set_function_state` on a connection the caller holds; `file` is (name, os, version).
#[allow(clippy::too_many_arguments)]
pub(crate) fn set_function_state_in(
    db: &Connection,
    file: (&str, &str, i64),
    from: &[&str],
    to: &str,
    by: &str,
    note: &str,
    now: i64,
) -> rusqlite::Result<bool> {
    let (name, os, version) = file;
    let placeholders = from.iter().map(|s| format!("'{s}'")).collect::<Vec<_>>().join(",");
    let n = if matches!(to, "approved" | "rejected") {
        db.execute(
            &format!(
                "UPDATE function_file SET state=?4, review_by=?5, review_note=?6, review_ms=?7
                 WHERE name=?1 AND os=?2 AND version=?3 AND state IN ({placeholders})"
            ),
            params![name, os, version, to, by, note, now],
        )?
    } else {
        db.execute(
            &format!(
                "UPDATE function_file SET state=?4 WHERE name=?1 AND os=?2 AND version=?3 AND state IN ({placeholders})"
            ),
            params![name, os, version, to],
        )?
    };
    Ok(n > 0)
}

/// What deleting a function file did, or what holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileDeletion {
    /// Deleted this many versions.
    Deleted(usize),
    /// These groups have it deployed.
    Deployed(Vec<String>),
    /// This many deploy requests for it are pending.
    Requested(i64),
}

pub(crate) fn delegate_of_in(db: &Connection, approver: &str) -> rusqlite::Result<Option<Delegate>> {
    db.query_row(
        "SELECT approver, delegate, start_ms, end_ms FROM approver_delegate WHERE approver=?1",
        [approver],
        |r| Ok(Delegate { approver: r.get(0)?, delegate: r.get(1)?, start_ms: r.get(2)?, end_ms: r.get(3)? }),
    )
    .optional()
}

/// The token named `name` when it can act at `now` (see `Store::token_live`), on a connection the caller holds.
pub(crate) fn live_token_in(db: &Connection, name: &str, now: i64) -> rusqlite::Result<Option<McpToken>> {
    let t = db
        .query_row(
            "SELECT id, name, role, created_by, created_ms, last_used_ms, revoked, expires_ms, owner
             FROM mcp_token WHERE name=?1",
            [name],
            |r| {
                Ok(McpToken {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    role: r.get(2)?,
                    created_by: r.get(3)?,
                    created_ms: r.get(4)?,
                    last_used_ms: r.get(5)?,
                    revoked: r.get(6)?,
                    expires_ms: r.get(7)?,
                    owner: r.get(8)?,
                })
            },
        )
        .optional()?;
    Ok(t.filter(|t| token_live_in(db, t, now)))
}

fn token_live_in(db: &Connection, t: &McpToken, now: i64) -> bool {
    t.live(now)
        && (t.owner.is_empty() || crate::store::user_in(db, &t.owner).ok().flatten().is_some_and(|u| u.live(now)))
}

const BOOK_COLS: &str =
    "kind, name, version, content, sha256, title, description, severity, valid, last_error, created_by, created_ms";

fn book_row(r: &rusqlite::Row) -> rusqlite::Result<Book> {
    Ok(Book {
        kind: r.get(0)?,
        name: r.get(1)?,
        version: r.get(2)?,
        content: r.get(3)?,
        sha256: r.get(4)?,
        title: r.get(5)?,
        description: r.get(6)?,
        severity: r.get(7)?,
        valid: r.get(8)?,
        last_error: r.get(9)?,
        created_by: r.get(10)?,
        created_ms: r.get(11)?,
    })
}

const EXEC_COLS: &str = "br_exid, book, version, host_id, hostname, fw_exid, status, severity, params, requester,
    created_ms, started_ms, ended_ms, err_code, err_msg, result, handoff_from";

fn exec_row(r: &rusqlite::Row) -> rusqlite::Result<Execution> {
    Ok(Execution {
        br_exid: r.get(0)?,
        book: r.get(1)?,
        version: r.get(2)?,
        host_id: r.get(3)?,
        hostname: r.get(4)?,
        fw_exid: r.get(5)?,
        status: r.get(6)?,
        severity: r.get(7)?,
        params: json_col(r.get(8)?),
        requester: r.get(9)?,
        created_ms: r.get(10)?,
        started_ms: r.get(11)?,
        ended_ms: r.get(12)?,
        err_code: r.get(13)?,
        err_msg: r.get(14)?,
        result: json_col(r.get(15)?),
        handoff_from: r.get(16)?,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct Approval {
    pub id: String,
    pub kind: String,
    pub name: String,
    pub version: i64,
    pub host: String,
    pub params: serde_json::Value,
    pub severity: String,
    pub requester: String,
    pub via: String,
    pub status: String,
    pub created_ms: i64,
    pub approver: String,
    pub self_approved: bool,
    pub decided_ms: i64,
    pub note: String,
    pub target: String,
    /// Usernames that may decide this request (fixed when it is created).
    pub assignees: Vec<String>,
    pub assign_reason: String,
    /// ActionBook versions a flow request depends on: {"name": version}.
    pub deps: serde_json::Value,
    /// Why the requester wants this run and what it should do, in their own words.
    pub purpose: String,
    /// The approval line: one entry per step, fixed when the request is made.
    pub stages: Vec<crate::lines::Stage>,
    /// Index of the step waiting for a decision.
    pub stage: usize,
}

const APPROVAL_COLS: &str = "id, kind, name, version, host, params, severity, requester, via, status, created_ms,
    approver, self_approved, decided_ms, note, target, assignees, assign_reason, deps, purpose, stages, stage";

fn approval_row(r: &rusqlite::Row) -> rusqlite::Result<Approval> {
    Ok(Approval {
        id: r.get(0)?,
        kind: r.get(1)?,
        name: r.get(2)?,
        version: r.get(3)?,
        host: r.get(4)?,
        params: json_col(r.get(5)?),
        severity: r.get(6)?,
        requester: r.get(7)?,
        via: r.get(8)?,
        status: r.get(9)?,
        created_ms: r.get(10)?,
        approver: r.get(11)?,
        self_approved: r.get::<_, i64>(12)? != 0,
        decided_ms: r.get(13)?,
        note: r.get(14)?,
        target: r.get(15)?,
        assignees: serde_json::from_str(&r.get::<_, String>(16)?).unwrap_or_default(),
        assign_reason: r.get(17)?,
        deps: json_col(r.get(18)?),
        purpose: r.get(19)?,
        stages: serde_json::from_str(&r.get::<_, String>(20)?).unwrap_or_default(),
        stage: r.get::<_, i64>(21)?.max(0) as usize,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct Delegate {
    pub approver: String,
    pub delegate: String,
    pub start_ms: i64,
    pub end_ms: i64,
}

pub struct NewApproval<'a> {
    pub kind: &'a str,
    pub name: &'a str,
    pub version: i64,
    pub host: &'a str,
    pub params: &'a serde_json::Value,
    pub severity: &'a str,
    pub requester: &'a str,
    pub via: &'a str,
    pub deps: &'a serde_json::Value,
    pub purpose: &'a str,
}

const RUN_COLS: &str =
    "fw_exid, name, version, status, params, requester, created_ms, ended_ms, error, result, summary, durable, sha256, pins, resumed_ms";

fn run_row(r: &rusqlite::Row) -> rusqlite::Result<FlowRun> {
    Ok(FlowRun {
        fw_exid: r.get(0)?,
        name: r.get(1)?,
        version: r.get(2)?,
        status: r.get(3)?,
        params: json_col(r.get(4)?),
        requester: r.get(5)?,
        created_ms: r.get(6)?,
        ended_ms: r.get(7)?,
        error: r.get(8)?,
        result: json_col(r.get(9)?),
        summary: r.get(10)?,
        durable: r.get::<_, i64>(11)? != 0,
        sha256: r.get(12)?,
        pins: json_col(r.get(13)?),
        resumed_ms: r.get(14)?,
    })
}

impl Store {
    // ---- function files ------------------------------------------------------

    /// Adds a new draft version. Returns the version number.
    pub fn add_function_file(&self, f: &NewFunctionFile, now: i64) -> anyhow::Result<i64> {
        let db = self.db.lock().unwrap();
        let v: i64 = db.query_row(
            "SELECT COALESCE(MAX(version),0)+1 FROM function_file WHERE name=?1 AND os=?2",
            params![f.name, f.os],
            |r| r.get(0),
        )?;
        db.execute(
            "INSERT INTO function_file (name, os, version, content, sha256, functions, severity, state, note, created_by, created_ms)
             VALUES (?1,?2,?3,?4,?5,?6,?7,'draft',?8,?9,?10)",
            params![f.name, f.os, v, f.content, f.sha256, f.functions.to_string(), f.severity, f.note, f.by, now],
        )?;
        Ok(v)
    }

    /// Latest version of every function file, without content.
    pub fn function_files(&self) -> anyhow::Result<Vec<FunctionFile>> {
        let db = self.db.lock().unwrap();
        let mut st = db.prepare(&format!(
            "SELECT {FF_COLS} FROM function_file f WHERE version=(SELECT MAX(version) FROM function_file g
             WHERE g.name=f.name AND g.os=f.os) ORDER BY os, name"
        ))?;
        let mut v = st.query_map([], ff_row)?.collect::<Result<Vec<_>, _>>()?;
        v.iter_mut().for_each(|f| f.content.clear());
        Ok(v)
    }

    pub fn function_versions(&self, name: &str, os: &str) -> anyhow::Result<Vec<FunctionFile>> {
        let db = self.db.lock().unwrap();
        let mut st =
            db.prepare(&format!("SELECT {FF_COLS} FROM function_file WHERE name=?1 AND os=?2 ORDER BY version DESC"))?;
        let mut v = st.query_map(params![name, os], ff_row)?.collect::<Result<Vec<_>, _>>()?;
        v.iter_mut().for_each(|f| f.content.clear());
        Ok(v)
    }

    /// One version; `None` version means the latest.
    pub fn function_file(&self, name: &str, os: &str, version: Option<i64>) -> anyhow::Result<Option<FunctionFile>> {
        Ok(function_file_in(&self.db.lock().unwrap(), name, os, version)?)
    }

    /// Moves a version from `from` (one of) to `to`. Returns false when it was not in a `from` state.
    #[allow(clippy::too_many_arguments)]
    pub fn set_function_state(
        &self,
        name: &str,
        os: &str,
        version: i64,
        from: &[&str],
        to: &str,
        by: &str,
        note: &str,
        now: i64,
    ) -> anyhow::Result<bool> {
        Ok(set_function_state_in(&self.db.lock().unwrap(), (name, os, version), from, to, by, note, now)?)
    }

    /// Every approved function file (latest approved version per name+os), with content.
    pub fn approved_function_files(&self, os: Option<&str>) -> anyhow::Result<Vec<FunctionFile>> {
        let db = self.db.lock().unwrap();
        let mut st = db.prepare(&format!(
            "SELECT {FF_COLS} FROM function_file f WHERE state='approved' AND (?1 IS NULL OR os=?1)
             AND version=(SELECT MAX(version) FROM function_file g WHERE g.name=f.name AND g.os=f.os AND g.state='approved')
             ORDER BY os, name"
        ))?;
        let v = st.query_map(params![os], ff_row)?.collect::<Result<Vec<_>, _>>()?;
        Ok(v)
    }

    // ---- deployments ---------------------------------------------------------

    /// Sets what a group runs, for tests to start from. A decision moves it in its own transaction.
    #[cfg(test)]
    pub fn deploy(&self, group: &str, name: &str, os: &str, version: i64, by: &str, now: i64) -> anyhow::Result<()> {
        let db = self.db.lock().unwrap();
        db.execute(
            "INSERT INTO deployment (action_group, name, os, version, deployed_by, deployed_ms) VALUES (?1,?2,?3,?4,?5,?6)
             ON CONFLICT(action_group, name, os) DO UPDATE SET version=?4, deployed_by=?5, deployed_ms=?6",
            params![group, name, os, version, by, now],
        )?;
        Ok(())
    }

    /// Removes every version of a function file, unless a group has it or a deploy request for it is
    /// pending. Both are checked in the transaction that deletes, so no request is ever left waiting
    /// on a file that was deleted (and maybe saved again under the same version number).
    pub fn delete_function_file(&self, name: &str, os: &str) -> anyhow::Result<FileDeletion> {
        let mut db = self.db.lock().unwrap();
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let groups: Vec<String> = {
            let mut st =
                tx.prepare("SELECT action_group FROM deployment WHERE name=?1 AND os=?2 ORDER BY action_group")?;
            let v = st.query_map(params![name, os], |r| r.get(0))?.collect::<Result<_, _>>()?;
            v
        };
        if !groups.is_empty() {
            return Ok(FileDeletion::Deployed(groups));
        }
        let pending: i64 = tx.query_row(
            "SELECT COUNT(*) FROM deploy_request WHERE name=?1 AND os=?2 AND status='pending'",
            params![name, os],
            |r| r.get(0),
        )?;
        if pending > 0 {
            return Ok(FileDeletion::Requested(pending));
        }
        let n = tx.execute("DELETE FROM function_file WHERE name=?1 AND os=?2", params![name, os])?;
        tx.commit()?;
        Ok(FileDeletion::Deleted(n))
    }

    pub fn undeploy(&self, group: &str, name: &str, os: &str) -> anyhow::Result<bool> {
        let db = self.db.lock().unwrap();
        Ok(db
            .execute("DELETE FROM deployment WHERE action_group=?1 AND name=?2 AND os=?3", params![group, name, os])?
            > 0)
    }

    /// Deployments, optionally for one group and/or OS, with each file's hash.
    pub fn deployments(&self, group: Option<&str>, os: Option<&str>) -> anyhow::Result<Vec<Deployment>> {
        let db = self.db.lock().unwrap();
        let mut st = db.prepare(
            "SELECT d.action_group, d.name, d.os, d.version, f.sha256, d.deployed_by, d.deployed_ms
             FROM deployment d JOIN function_file f ON f.name=d.name AND f.os=d.os AND f.version=d.version
             WHERE (?1 IS NULL OR d.action_group=?1) AND (?2 IS NULL OR d.os=?2) ORDER BY d.action_group, d.os, d.name",
        )?;
        let v = st
            .query_map(params![group, os], |r| {
                Ok(Deployment {
                    action_group: r.get(0)?,
                    name: r.get(1)?,
                    os: r.get(2)?,
                    version: r.get(3)?,
                    sha256: r.get(4)?,
                    deployed_by: r.get(5)?,
                    deployed_ms: r.get(6)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(v)
    }

    /// Content of every file deployed to (group, os), keyed by import name.
    pub fn deployed_contents(&self, group: &str, os: &str) -> anyhow::Result<Vec<(String, String, String)>> {
        let db = self.db.lock().unwrap();
        let mut st = db.prepare(
            "SELECT d.name, f.content, f.sha256 FROM deployment d
             JOIN function_file f ON f.name=d.name AND f.os=d.os AND f.version=d.version
             WHERE d.action_group=?1 AND d.os=?2 ORDER BY d.name",
        )?;
        let v = st
            .query_map(params![group, os], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(v)
    }

    pub fn set_lib_state(&self, host_id: &str, state: &str, digest: Option<&str>) -> anyhow::Result<()> {
        let db = self.db.lock().unwrap();
        db.execute(
            "UPDATE host SET lib_state=?2, lib_digest=COALESCE(?3, lib_digest) WHERE virca_id=?1",
            params![host_id, state, digest],
        )?;
        Ok(())
    }

    // ---- books and flows -----------------------------------------------------

    pub fn add_book(&self, b: &NewBook, now: i64) -> anyhow::Result<i64> {
        let db = self.db.lock().unwrap();
        let v: i64 = db.query_row(
            "SELECT COALESCE(MAX(version),0)+1 FROM book WHERE kind=?1 AND name=?2",
            params![b.kind, b.name],
            |r| r.get(0),
        )?;
        db.execute(
            "INSERT INTO book (kind, name, version, content, sha256, title, description, severity, valid, last_error,
                               created_by, created_ms) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
            params![
                b.kind,
                b.name,
                v,
                b.content,
                b.sha256,
                b.title,
                b.description,
                b.severity,
                b.valid,
                b.last_error,
                b.by,
                now
            ],
        )?;
        Ok(v)
    }

    /// Latest version of every book of `kind`, without content.
    pub fn books(&self, kind: &str) -> anyhow::Result<Vec<Book>> {
        let db = self.db.lock().unwrap();
        let mut st = db.prepare(&format!(
            "SELECT {BOOK_COLS} FROM book b WHERE kind=?1 AND version=(SELECT MAX(version) FROM book c
             WHERE c.kind=b.kind AND c.name=b.name) ORDER BY name"
        ))?;
        let mut v = st.query_map([kind], book_row)?.collect::<Result<Vec<_>, _>>()?;
        v.iter_mut().for_each(|b| b.content.clear());
        Ok(v)
    }

    pub fn book(&self, kind: &str, name: &str, version: Option<i64>) -> anyhow::Result<Option<Book>> {
        let db = self.db.lock().unwrap();
        let r = match version {
            Some(v) => db.query_row(
                &format!("SELECT {BOOK_COLS} FROM book WHERE kind=?1 AND name=?2 AND version=?3"),
                params![kind, name, v],
                book_row,
            ),
            None => db.query_row(
                &format!("SELECT {BOOK_COLS} FROM book WHERE kind=?1 AND name=?2 ORDER BY version DESC LIMIT 1"),
                params![kind, name],
                book_row,
            ),
        };
        r.optional().map_err(Into::into)
    }

    pub fn book_versions(&self, kind: &str, name: &str) -> anyhow::Result<Vec<Book>> {
        let db = self.db.lock().unwrap();
        let mut st =
            db.prepare(&format!("SELECT {BOOK_COLS} FROM book WHERE kind=?1 AND name=?2 ORDER BY version DESC"))?;
        let mut v = st.query_map(params![kind, name], book_row)?.collect::<Result<Vec<_>, _>>()?;
        v.iter_mut().for_each(|b| b.content.clear());
        Ok(v)
    }

    pub fn delete_book(&self, kind: &str, name: &str) -> anyhow::Result<bool> {
        let db = self.db.lock().unwrap();
        Ok(db.execute("DELETE FROM book WHERE kind=?1 AND name=?2", params![kind, name])? > 0)
    }

    pub fn add_flow_review(&self, name: &str, sha: &str, by: &str, note: &str, now: i64) -> anyhow::Result<()> {
        let db = self.db.lock().unwrap();
        db.execute(
            "INSERT OR REPLACE INTO flow_review (name, sha256, review_by, review_ms, note) VALUES (?1,?2,?3,?4,?5)",
            params![name, sha, by, now, note],
        )?;
        Ok(())
    }

    pub fn flow_review(&self, name: &str, sha: &str) -> anyhow::Result<Option<FlowReview>> {
        let db = self.db.lock().unwrap();
        db.query_row(
            "SELECT name, sha256, review_by, review_ms, note FROM flow_review WHERE name=?1 AND sha256=?2",
            params![name, sha],
            |r| {
                Ok(FlowReview {
                    name: r.get(0)?,
                    sha256: r.get(1)?,
                    review_by: r.get(2)?,
                    review_ms: r.get(3)?,
                    note: r.get(4)?,
                })
            },
        )
        .optional()
        .map_err(Into::into)
    }

    // ---- executions ----------------------------------------------------------

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub fn add_execution(
        &self,
        br_exid: &str,
        book: &Book,
        host_id: &str,
        hostname: &str,
        fw_exid: &str,
        params_json: &serde_json::Value,
        requester: &str,
        status: &str,
        now: i64,
    ) -> anyhow::Result<()> {
        self.add_execution_at(br_exid, book, host_id, hostname, (fw_exid, -1), params_json, requester, status, now)
    }

    /// Like [`Store::add_execution`], with the call index of the flow run that starts it
    /// (`flow.1`, -1 = none) so a resumed durable flow finds the book run it already started.
    #[allow(clippy::too_many_arguments)]
    pub fn add_execution_at(
        &self,
        br_exid: &str,
        book: &Book,
        host_id: &str,
        hostname: &str,
        flow: (&str, i64),
        params_json: &serde_json::Value,
        requester: &str,
        status: &str,
        now: i64,
    ) -> anyhow::Result<()> {
        let (fw_exid, fw_call) = flow;
        let db = self.db.lock().unwrap();
        db.execute(
            "INSERT INTO execution (br_exid, book, version, host_id, hostname, fw_exid, status, severity, params, requester, created_ms, fw_call)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
            params![
                br_exid,
                book.name,
                book.version,
                host_id,
                hostname,
                fw_exid,
                status,
                book.severity,
                params_json.to_string(),
                requester,
                now,
                fw_call
            ],
        )?;
        Ok(())
    }

    pub fn exec_running(&self, br_exid: &str, started_ms: i64) -> anyhow::Result<()> {
        let db = self.db.lock().unwrap();
        db.execute(
            "UPDATE execution SET status='running', started_ms=?2 WHERE br_exid=?1 AND status='sent'",
            params![br_exid, started_ms],
        )?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn exec_done(
        &self,
        br_exid: &str,
        status: &str,
        result: &serde_json::Value,
        err_code: &str,
        err_msg: &str,
        started_ms: i64,
        ended_ms: i64,
    ) -> anyhow::Result<bool> {
        let db = self.db.lock().unwrap();
        let n = db.execute(
            "UPDATE execution SET status=?2, result=?3, err_code=?4, err_msg=?5,
                 started_ms=CASE WHEN ?6>0 THEN ?6 ELSE started_ms END, ended_ms=?7
             WHERE br_exid=?1 AND status IN ('sent','running')",
            params![br_exid, status, capped_result(result, br_exid), err_code, err_msg, started_ms, ended_ms],
        )?;
        Ok(n > 0)
    }

    pub fn open_executions_for_host(&self, host_id: &str) -> anyhow::Result<Vec<String>> {
        let db = self.db.lock().unwrap();
        let mut st = db.prepare("SELECT br_exid FROM execution WHERE host_id=?1 AND status IN ('sent','running')")?;
        let v = st.query_map([host_id], |r| r.get(0))?.collect::<Result<Vec<_>, _>>()?;
        Ok(v)
    }

    pub fn executions_for_book(&self, book: &str, limit: i64) -> anyhow::Result<Vec<Execution>> {
        let db = self.db.lock().unwrap();
        let mut st =
            db.prepare(&format!("SELECT {EXEC_COLS} FROM execution WHERE book=?1 ORDER BY created_ms DESC LIMIT ?2"))?;
        let v = st.query_map(params![book, limit], exec_row)?.collect::<Result<Vec<_>, _>>()?;
        Ok(v)
    }

    /// Links a run to the run whose `handoff()` started it.
    pub fn set_handoff_from(&self, br_exid: &str, parent: &str) -> anyhow::Result<()> {
        let db = self.db.lock().unwrap();
        db.execute("UPDATE execution SET handoff_from=?2 WHERE br_exid=?1", params![br_exid, parent])?;
        Ok(())
    }

    /// Replaces a finished run's result (used to record what its handoff led to).
    pub fn set_execution_result(&self, br_exid: &str, result: &serde_json::Value) -> anyhow::Result<()> {
        let db = self.db.lock().unwrap();
        db.execute(
            "UPDATE execution SET result=?2 WHERE br_exid=?1",
            params![br_exid, capped_result(result, br_exid)],
        )?;
        Ok(())
    }

    pub fn execution(&self, br_exid: &str) -> anyhow::Result<Option<Execution>> {
        let db = self.db.lock().unwrap();
        db.query_row(&format!("SELECT {EXEC_COLS} FROM execution WHERE br_exid=?1"), [br_exid], exec_row)
            .optional()
            .map_err(Into::into)
    }

    pub fn executions(&self, fw_exid: Option<&str>, limit: i64) -> anyhow::Result<Vec<Execution>> {
        let db = self.db.lock().unwrap();
        let mut st = db.prepare(&format!(
            "SELECT {EXEC_COLS} FROM execution WHERE (?1 IS NULL OR fw_exid=?1) ORDER BY created_ms DESC LIMIT ?2"
        ))?;
        let v = st.query_map(params![fw_exid, limit], exec_row)?.collect::<Result<Vec<_>, _>>()?;
        Ok(v)
    }

    /// Runs started since `since`, counted by status.
    pub fn execution_status_counts(&self, since: i64) -> anyhow::Result<Vec<(String, i64)>> {
        let db = self.db.lock().unwrap();
        let mut st = db.prepare("SELECT status, COUNT(*) FROM execution WHERE created_ms > ?1 GROUP BY status")?;
        let v = st.query_map([since], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<Result<Vec<_>, _>>()?;
        Ok(v)
    }

    /// Flow runs started since `since`.
    pub fn flow_run_count(&self, since: i64) -> anyhow::Result<i64> {
        let db = self.db.lock().unwrap();
        Ok(db.query_row("SELECT COUNT(*) FROM flow_run WHERE created_ms > ?1", [since], |r| r.get(0))?)
    }

    /// One page of runs, newest first, and how many there are in all.
    /// `from`/`to` bound `created_ms` (`to` exclusive; 0 = open).
    pub fn executions_page(
        &self,
        offset: i64,
        limit: i64,
        from: i64,
        to: i64,
    ) -> anyhow::Result<(Vec<Execution>, i64)> {
        let db = self.db.lock().unwrap();
        let w = "(?1 = 0 OR created_ms >= ?1) AND (?2 = 0 OR created_ms < ?2)";
        let total: i64 =
            db.query_row(&format!("SELECT COUNT(*) FROM execution WHERE {w}"), params![from, to], |r| r.get(0))?;
        let mut st = db.prepare(&format!(
            "SELECT {EXEC_COLS} FROM execution WHERE {w} ORDER BY created_ms DESC LIMIT ?3 OFFSET ?4"
        ))?;
        let v = st.query_map(params![from, to, limit, offset], exec_row)?.collect::<Result<Vec<_>, _>>()?;
        Ok((v, total))
    }

    /// Flow runs left running by a previous server process cannot be finished any more (they run
    /// inside vserv). Their book runs are not touched: they keep going on their hosts.
    /// Durable flow runs (`@durable`) are left alone: they are resumed from their journal.
    pub fn abandon_open_flow_runs(&self, now: i64) -> anyhow::Result<usize> {
        let db = self.db.lock().unwrap();
        let n = db.execute(
            "UPDATE flow_run SET status='failed', error='server_restart: vserv restarted during the run', ended_ms=?1 WHERE status='running' AND durable=0",
            [now],
        )?;
        Ok(n)
    }

    /// Durable flow runs still open, oldest first.
    pub fn open_durable_flow_runs(&self) -> anyhow::Result<Vec<FlowRun>> {
        let db = self.db.lock().unwrap();
        let mut st = db.prepare(&format!(
            "SELECT {RUN_COLS} FROM flow_run WHERE status='running' AND durable=1 ORDER BY created_ms"
        ))?;
        let v = st.query_map([], run_row)?.collect::<Result<Vec<_>, _>>()?;
        Ok(v)
    }

    pub fn set_flow_run_resumed(&self, fw_exid: &str, now: i64) -> anyhow::Result<()> {
        let db = self.db.lock().unwrap();
        db.execute("UPDATE flow_run SET resumed_ms=?2 WHERE fw_exid=?1", params![fw_exid, now])?;
        Ok(())
    }

    /// The book run a flow run started at call index `fw_call` (durable replay adopts it).
    pub fn execution_by_fw_call(&self, fw_exid: &str, fw_call: i64) -> anyhow::Result<Option<Execution>> {
        let db = self.db.lock().unwrap();
        db.query_row(
            &format!("SELECT {EXEC_COLS} FROM execution WHERE fw_exid=?1 AND fw_call=?2 ORDER BY created_ms LIMIT 1"),
            params![fw_exid, fw_call],
            exec_row,
        )
        .optional()
        .map_err(Into::into)
    }

    /// Every open book run (sent or running).
    pub fn open_executions(&self) -> anyhow::Result<Vec<Execution>> {
        let db = self.db.lock().unwrap();
        let mut st = db.prepare(&format!("SELECT {EXEC_COLS} FROM execution WHERE status IN ('sent','running')"))?;
        let v = st.query_map([], exec_row)?.collect::<Result<Vec<_>, _>>()?;
        Ok(v)
    }

    /// The seq after the last incident event of a run that was taken in (0 = none).
    pub fn event_seq(&self, br_exid: &str) -> anyhow::Result<u64> {
        let db = self.db.lock().unwrap();
        let v: Option<i64> =
            db.query_row("SELECT event_seq FROM execution WHERE br_exid=?1", [br_exid], |r| r.get(0)).optional()?;
        Ok(v.unwrap_or(0).max(0) as u64)
    }

    pub fn set_event_seq(&self, br_exid: &str, next: u64) -> anyhow::Result<()> {
        let db = self.db.lock().unwrap();
        db.execute(
            "UPDATE execution SET event_seq=MAX(event_seq, ?2) WHERE br_exid=?1",
            params![br_exid, next as i64],
        )?;
        Ok(())
    }

    // ---- settings ------------------------------------------------------------

    pub fn setting(&self, key: &str) -> anyhow::Result<Option<String>> {
        let db = self.db.lock().unwrap();
        db.query_row("SELECT value FROM setting WHERE key=?1", [key], |r| r.get(0)).optional().map_err(Into::into)
    }

    /// Every setting write goes through here or [`Self::set_settings`], which record the change in
    /// `setting_history` in the same transaction (see [`record_setting_change`]).
    pub fn set_setting(&self, key: &str, value: &str, by: &str, now: i64) -> anyhow::Result<()> {
        self.set_settings(&[(key, value.to_string())], by, now)
    }

    /// Writes several settings in one transaction: all of them or none.
    pub fn set_settings(&self, entries: &[(&str, String)], by: &str, now: i64) -> anyhow::Result<()> {
        let mut db = self.db.lock().unwrap();
        let tx = db.transaction()?;
        for (key, value) in entries {
            let old: Option<String> =
                tx.query_row("SELECT value FROM setting WHERE key=?1", [key], |r| r.get(0)).optional()?;
            record_setting_change(&tx, key, old.as_deref(), Some(value), by, now)?;
            tx.execute(
                "INSERT INTO setting (key, value, updated_by, updated_ms) VALUES (?1,?2,?3,?4)
                 ON CONFLICT(key) DO UPDATE SET value=?2, updated_by=?3, updated_ms=?4",
                params![key, value, by, now],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Records a change of something that is not a `setting` row (a VPILOT instance), so it shows
    /// in Settings history next to the settings.
    pub fn record_config_change(&self, key: &str, old: Option<&str>, new: Option<&str>, by: &str, now: i64) {
        let db = self.db.lock().unwrap();
        let _ = record_setting_change(&db, key, old, new, by, now);
    }

    /// Settings history, newest first: `(entries, next before-id)`.
    pub fn setting_history(&self, f: &SettingHistoryFilter) -> anyhow::Result<(Vec<SettingChange>, Option<i64>)> {
        let db = self.db.lock().unwrap();
        let limit = f.limit.clamp(1, 200);
        let mut st = db.prepare(
            "SELECT id, at_ms, actor, key, old_value, new_value, secret, existed FROM setting_history
             WHERE (?1='' OR key LIKE ?1 || '%' ESCAPE '\\') AND (?2='' OR actor LIKE '%' || ?2 || '%')
               AND (?3=0 OR at_ms>=?3) AND (?4=0 OR at_ms<?4) AND (?5=0 OR id<?5)
             ORDER BY id DESC LIMIT ?6",
        )?;
        let prefix = f.prefix.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_");
        let mut rows = st
            .query_map(params![prefix, f.actor, f.since_ms, f.until_ms, f.before, limit + 1], |r| {
                Ok(SettingChange {
                    id: r.get(0)?,
                    at_ms: r.get(1)?,
                    actor: r.get(2)?,
                    key: r.get(3)?,
                    old: r.get(4)?,
                    new: r.get(5)?,
                    secret: r.get::<_, i64>(6)? != 0,
                    existed: r.get::<_, i64>(7)? != 0,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let next = if rows.len() as i64 > limit {
            rows.truncate(limit as usize);
            rows.last().map(|r| r.id)
        } else {
            None
        };
        Ok((rows, next))
    }

    // ---- approvals -----------------------------------------------------------

    pub fn add_approval(&self, a: &NewApproval, now: i64) -> anyhow::Result<String> {
        let id = uuid::Uuid::new_v4().to_string();
        let db = self.db.lock().unwrap();
        db.execute(
            "INSERT INTO approval (id, kind, name, version, host, params, severity, requester, via, status, created_ms, deps, purpose)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,'pending',?10,?11,?12)",
            params![
                id,
                a.kind,
                a.name,
                a.version,
                a.host,
                a.params.to_string(),
                a.severity,
                a.requester,
                a.via,
                now,
                a.deps.to_string(),
                a.purpose
            ],
        )?;
        Ok(id)
    }

    pub fn approval(&self, id: &str) -> anyhow::Result<Option<Approval>> {
        let db = self.db.lock().unwrap();
        db.query_row(&format!("SELECT {APPROVAL_COLS} FROM approval WHERE id=?1"), [id], approval_row)
            .optional()
            .map_err(Into::into)
    }

    pub fn approvals(&self, pending_only: bool, limit: i64) -> anyhow::Result<Vec<Approval>> {
        let db = self.db.lock().unwrap();
        let mut st = db.prepare(&format!(
            "SELECT {APPROVAL_COLS} FROM approval WHERE (?1=0 OR status='pending') ORDER BY created_ms DESC LIMIT ?2"
        ))?;
        let v = st.query_map(params![pending_only as i64, limit], approval_row)?.collect::<Result<Vec<_>, _>>()?;
        Ok(v)
    }

    /// Moves a pending request to `status`. Returns false when it was no longer pending.
    pub fn decide_approval(
        &self,
        id: &str,
        status: &str,
        approver: &str,
        self_approved: bool,
        note: &str,
        now: i64,
    ) -> anyhow::Result<bool> {
        let db = self.db.lock().unwrap();
        let n = db.execute(
            "UPDATE approval SET status=?2, approver=?3, self_approved=?4, note=?5, decided_ms=?6
             WHERE id=?1 AND status='pending'",
            params![id, status, approver, self_approved as i64, note, now],
        )?;
        Ok(n == 1)
    }

    pub fn set_assignees(&self, id: &str, assignees: &[String], reason: &str) -> anyhow::Result<()> {
        let db = self.db.lock().unwrap();
        db.execute(
            "UPDATE approval SET assignees=?2, assign_reason=?3 WHERE id=?1",
            params![id, serde_json::to_string(assignees)?, reason],
        )?;
        Ok(())
    }

    /// Stores the line and the current step; `assignees` mirrors the current step's.
    pub fn set_stages(
        &self,
        id: &str,
        stages: &[crate::lines::Stage],
        stage: usize,
        assignees: &[String],
    ) -> anyhow::Result<()> {
        let db = self.db.lock().unwrap();
        db.execute(
            "UPDATE approval SET stages=?2, stage=?3, assignees=?4 WHERE id=?1",
            params![id, serde_json::to_string(stages)?, stage as i64, serde_json::to_string(assignees)?],
        )?;
        Ok(())
    }

    /// Moves a pending request from step `from` to the next one. False when someone else moved it.
    pub fn advance_stage(&self, id: &str, from: usize, stages: &[crate::lines::Stage]) -> anyhow::Result<bool> {
        let next = stages.get(from + 1).map(|s| s.assignees.clone()).unwrap_or_default();
        let db = self.db.lock().unwrap();
        let n = db.execute(
            "UPDATE approval SET stages=?3, stage=?2+1, assignees=?4 WHERE id=?1 AND stage=?2 AND status='pending'",
            params![id, from as i64, serde_json::to_string(stages)?, serde_json::to_string(&next)?],
        )?;
        Ok(n == 1)
    }

    // ---- approvers -----------------------------------------------------------

    pub fn approvers_of(&self, principal: &str) -> anyhow::Result<Vec<String>> {
        let db = self.db.lock().unwrap();
        let mut st = db.prepare("SELECT approver FROM principal_approver WHERE principal=?1 ORDER BY approver")?;
        let v = st.query_map([principal], |r| r.get(0))?.collect::<Result<Vec<String>, _>>()?;
        Ok(v)
    }

    /// Every (principal, approver) pair.
    pub fn approver_pairs(&self) -> anyhow::Result<Vec<(String, String)>> {
        let db = self.db.lock().unwrap();
        let mut st = db.prepare("SELECT principal, approver FROM principal_approver ORDER BY principal, approver")?;
        let v = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<Result<Vec<_>, _>>()?;
        Ok(v)
    }

    pub fn set_approvers(&self, principal: &str, approvers: &[String], by: &str, now: i64) -> anyhow::Result<()> {
        let mut db = self.db.lock().unwrap();
        let tx = db.transaction()?;
        tx.execute("DELETE FROM principal_approver WHERE principal=?1", [principal])?;
        for a in approvers {
            tx.execute(
                "INSERT OR IGNORE INTO principal_approver (principal, approver, set_by, set_ms) VALUES (?1,?2,?3,?4)",
                params![principal, a, by, now],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Replaces `from` with `to` in every approver list (or just removes `from` when `to` is empty).
    /// Returns the principals that changed.
    /// Moves `from`'s approver entries to `to` (or drops them), leaving the principals in `keep` alone.
    pub fn replace_approver(
        &self,
        from: &str,
        to: &str,
        keep: &[String],
        by: &str,
        now: i64,
    ) -> anyhow::Result<Vec<String>> {
        let mut db = self.db.lock().unwrap();
        let tx = db.transaction()?;
        let principals: Vec<String> = {
            let mut st = tx.prepare("SELECT principal FROM principal_approver WHERE approver=?1")?;
            let v = st.query_map([from], |r| r.get(0))?.collect::<Result<Vec<String>, _>>()?;
            v.into_iter().filter(|p| !keep.contains(p)).collect()
        };
        for p in &principals {
            tx.execute("DELETE FROM principal_approver WHERE approver=?1 AND principal=?2", params![from, p])?;
        }
        if !to.is_empty() {
            for p in &principals {
                tx.execute(
                    "INSERT OR IGNORE INTO principal_approver (principal, approver, set_by, set_ms) VALUES (?1,?2,?3,?4)",
                    params![p, to, by, now],
                )?;
            }
        }
        tx.commit()?;
        Ok(principals)
    }

    pub fn delegate_of(&self, approver: &str) -> anyhow::Result<Option<Delegate>> {
        Ok(delegate_of_in(&self.db.lock().unwrap(), approver)?)
    }

    /// Delegations that name `delegate`.
    pub fn delegations_to(&self, delegate: &str) -> anyhow::Result<Vec<Delegate>> {
        let db = self.db.lock().unwrap();
        let mut st =
            db.prepare("SELECT approver, delegate, start_ms, end_ms FROM approver_delegate WHERE delegate=?1")?;
        let v = st
            .query_map([delegate], |r| {
                Ok(Delegate { approver: r.get(0)?, delegate: r.get(1)?, start_ms: r.get(2)?, end_ms: r.get(3)? })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(v)
    }

    pub fn set_delegate(&self, d: &Delegate, now: i64) -> anyhow::Result<()> {
        let db = self.db.lock().unwrap();
        db.execute(
            "INSERT INTO approver_delegate (approver, delegate, start_ms, end_ms, created_ms) VALUES (?1,?2,?3,?4,?5)
             ON CONFLICT(approver) DO UPDATE SET delegate=?2, start_ms=?3, end_ms=?4, created_ms=?5",
            params![d.approver, d.delegate, d.start_ms, d.end_ms, now],
        )?;
        Ok(())
    }

    pub fn remove_delegate(&self, approver: &str) -> anyhow::Result<bool> {
        let db = self.db.lock().unwrap();
        Ok(db.execute("DELETE FROM approver_delegate WHERE approver=?1", [approver])? > 0)
    }

    /// Removes delegations given by or to `user`, and ones that already ended.
    pub fn clear_delegations(&self, user: Option<&str>, now: i64) -> anyhow::Result<usize> {
        let db = self.db.lock().unwrap();
        let n = db.execute(
            "DELETE FROM approver_delegate WHERE end_ms < ?2 OR (?1 IS NOT NULL AND (approver=?1 OR delegate=?1))",
            params![user, now],
        )?;
        Ok(n)
    }

    pub fn set_approval_target(&self, id: &str, status: &str, target: &str, note: &str) -> anyhow::Result<()> {
        let db = self.db.lock().unwrap();
        db.execute(
            "UPDATE approval SET status=?2, target=?3, note=CASE WHEN ?4='' THEN note ELSE ?4 END WHERE id=?1",
            params![id, status, target, note],
        )?;
        Ok(())
    }

    // ---- flow runs -----------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    pub fn add_flow_run(
        &self,
        fw_exid: &str,
        flow: &Book,
        params_json: &serde_json::Value,
        requester: &str,
        durable: bool,
        pins: Option<&BTreeMap<String, i64>>,
        now: i64,
    ) -> anyhow::Result<()> {
        let db = self.db.lock().unwrap();
        let pins = serde_json::to_value(pins).unwrap_or(serde_json::Value::Null);
        db.execute(
            "INSERT INTO flow_run (fw_exid, name, version, status, params, requester, created_ms, durable, sha256, pins)
             VALUES (?1,?2,?3,'running',?4,?5,?6,?7,?8,?9)",
            params![fw_exid, flow.name, flow.version, params_json.to_string(), requester, now, durable as i64, flow.sha256, pins.to_string()],
        )?;
        Ok(())
    }

    pub fn finish_flow_run(
        &self,
        fw_exid: &str,
        status: &str,
        error: &str,
        result: &serde_json::Value,
        summary: &str,
        now: i64,
    ) -> anyhow::Result<()> {
        let db = self.db.lock().unwrap();
        db.execute(
            "UPDATE flow_run SET status=?2, error=?3, result=?4, summary=?5, ended_ms=?6 WHERE fw_exid=?1",
            params![fw_exid, status, error, capped_result(result, fw_exid), summary, now],
        )?;
        Ok(())
    }

    pub fn flow_run(&self, fw_exid: &str) -> anyhow::Result<Option<FlowRun>> {
        let db = self.db.lock().unwrap();
        db.query_row(&format!("SELECT {RUN_COLS} FROM flow_run WHERE fw_exid=?1"), [fw_exid], run_row)
            .optional()
            .map_err(Into::into)
    }

    /// One page of flow runs, newest first, and how many there are in all.
    /// `from`/`to` bound `created_ms` (`to` exclusive; 0 = open).
    pub fn flow_runs_page(&self, offset: i64, limit: i64, from: i64, to: i64) -> anyhow::Result<(Vec<FlowRun>, i64)> {
        let db = self.db.lock().unwrap();
        let w = "(?1 = 0 OR created_ms >= ?1) AND (?2 = 0 OR created_ms < ?2)";
        let total: i64 =
            db.query_row(&format!("SELECT COUNT(*) FROM flow_run WHERE {w}"), params![from, to], |r| r.get(0))?;
        let mut st = db.prepare(&format!(
            "SELECT {RUN_COLS} FROM flow_run WHERE {w} ORDER BY created_ms DESC LIMIT ?3 OFFSET ?4"
        ))?;
        let v = st.query_map(params![from, to, limit, offset], run_row)?.collect::<Result<Vec<_>, _>>()?;
        Ok((v, total))
    }

    pub fn flow_runs_for_flow(&self, name: &str, limit: i64) -> anyhow::Result<Vec<FlowRun>> {
        let db = self.db.lock().unwrap();
        let mut st =
            db.prepare(&format!("SELECT {RUN_COLS} FROM flow_run WHERE name=?1 ORDER BY created_ms DESC LIMIT ?2"))?;
        let v = st.query_map(params![name, limit], run_row)?.collect::<Result<Vec<_>, _>>()?;
        Ok(v)
    }

    // ---- MCP tokens ----------------------------------------------------------

    pub fn add_mcp_token(&self, name: &str, token_hash: &str, role: &str, by: &str, now: i64) -> anyhow::Result<bool> {
        let db = self.db.lock().unwrap();
        db.execute("DELETE FROM mcp_token WHERE name=?1 AND revoked=1", [name])?;
        let n = db.execute(
            "INSERT OR IGNORE INTO mcp_token (name, token_hash, role, created_by, created_ms) VALUES (?1,?2,?3,?4,?5)",
            params![name, token_hash, role, by, now],
        )?;
        Ok(n > 0)
    }

    pub fn mcp_tokens(&self) -> anyhow::Result<Vec<McpToken>> {
        let db = self.db.lock().unwrap();
        let mut st = db.prepare(
            "SELECT id, name, role, created_by, created_ms, last_used_ms, revoked, expires_ms, owner FROM mcp_token ORDER BY id",
        )?;
        let v = st
            .query_map([], |r| {
                Ok(McpToken {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    role: r.get(2)?,
                    created_by: r.get(3)?,
                    created_ms: r.get(4)?,
                    last_used_ms: r.get(5)?,
                    revoked: r.get(6)?,
                    expires_ms: r.get(7)?,
                    owner: r.get(8)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(v)
    }

    /// Whether a token can act at `now`: not revoked or expired, and, for a token a person made for
    /// themselves, that person is still enabled and not expired. Use this wherever a token acts or
    /// is counted as active; `McpToken::live` only knows the token's own row.
    pub fn token_live(&self, t: &McpToken, now: i64) -> bool {
        token_live_in(&self.db.lock().unwrap(), t, now)
    }

    pub fn set_token_expiry(&self, id: i64, expires_ms: i64) -> anyhow::Result<bool> {
        let db = self.db.lock().unwrap();
        Ok(db.execute("UPDATE mcp_token SET expires_ms=?2 WHERE id=?1 AND revoked=0", params![id, expires_ms])? > 0)
    }

    /// The live token with this hash, without marking it used.
    pub fn mcp_token_by_hash(&self, token_hash: &str) -> anyhow::Result<Option<McpToken>> {
        let db = self.db.lock().unwrap();
        db.query_row(
            "SELECT id, name, role, created_by, created_ms, last_used_ms, revoked, expires_ms, owner
             FROM mcp_token WHERE token_hash=?1 AND revoked=0",
            [token_hash],
            |r| {
                Ok(McpToken {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    role: r.get(2)?,
                    created_by: r.get(3)?,
                    created_ms: r.get(4)?,
                    last_used_ms: r.get(5)?,
                    revoked: r.get(6)?,
                    expires_ms: r.get(7)?,
                    owner: r.get(8)?,
                })
            },
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn touch_mcp_token(&self, id: i64, now: i64) -> anyhow::Result<()> {
        let db = self.db.lock().unwrap();
        db.execute("UPDATE mcp_token SET last_used_ms=?2 WHERE id=?1", params![id, now])?;
        Ok(())
    }

    pub fn set_token_owner(&self, id: i64, owner: &str) -> anyhow::Result<()> {
        let db = self.db.lock().unwrap();
        db.execute("UPDATE mcp_token SET owner=?2 WHERE id=?1", params![id, owner])?;
        Ok(())
    }

    pub fn revoke_mcp_token(&self, id: i64) -> anyhow::Result<bool> {
        let db = self.db.lock().unwrap();
        Ok(db.execute("UPDATE mcp_token SET revoked=1 WHERE id=?1 AND revoked=0", [id])? > 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn large_results_are_stored_as_a_truncated_marker() {
        let small = serde_json::json!({"ok": 1});
        assert_eq!(capped_result(&small, "r"), small.to_string());
        let big = serde_json::json!({"text": "é".repeat(RESULT_MAX_BYTES)});
        let v: serde_json::Value = serde_json::from_str(&capped_result(&big, "r")).unwrap();
        assert_eq!(v["truncated"], true);
        assert_eq!(v["bytes"].as_u64().unwrap() as usize, big.to_string().len());
        let p = v["preview"].as_str().unwrap();
        assert!(p.len() <= RESULT_PREVIEW_BYTES && p.starts_with("{\"text\":\"é"));
    }

    fn ff<'a>(content: &'a str, functions: &'a serde_json::Value) -> NewFunctionFile<'a> {
        NewFunctionFile {
            name: "disk",
            os: "linux",
            content,
            sha256: "h1",
            functions,
            severity: "normal",
            note: "",
            by: "alice",
        }
    }

    #[test]
    fn function_versions_review_and_deploy() {
        let s = Store::memory();
        let fns = serde_json::json!([]);
        assert_eq!(s.add_function_file(&ff("a: 1", &fns), 1).unwrap(), 1);
        assert_eq!(s.add_function_file(&ff("a: 2", &fns), 2).unwrap(), 2);
        assert!(s.set_function_state("disk", "linux", 1, &["draft"], "review", "alice", "", 3).unwrap());
        assert!(!s.set_function_state("disk", "linux", 1, &["draft"], "approved", "bob", "", 4).unwrap());
        assert!(s.set_function_state("disk", "linux", 1, &["review"], "approved", "bob", "ok", 4).unwrap());
        let ok = s.approved_function_files(Some("linux")).unwrap();
        assert_eq!((ok.len(), ok[0].version), (1, 1));
        s.deploy("web", "disk", "linux", 1, "bob", 5).unwrap();
        let d = s.deployments(Some("web"), None).unwrap();
        assert_eq!((d.len(), d[0].sha256.as_str()), (1, "h1"));
        assert_eq!(s.deployed_contents("web", "linux").unwrap()[0].1, "a: 1");
        assert_eq!(s.function_files().unwrap()[0].version, 2);
    }

    #[test]
    fn executions_close_once() {
        let s = Store::memory();
        let b = NewBook {
            kind: "book",
            name: "b",
            content: "x",
            sha256: "h",
            title: "",
            description: "",
            severity: "normal",
            valid: true,
            last_error: "",
            by: "a",
        };
        s.add_book(&b, 1).unwrap();
        let book = s.book("book", "b", None).unwrap().unwrap();
        s.add_execution("e1", &book, "h1", "host", "", &serde_json::json!({}), "a", "sent", 1).unwrap();
        s.exec_running("e1", 2).unwrap();
        s.exec_done("e1", "completed", &serde_json::json!({"x":1}), "", "", 0, 3).unwrap();
        s.exec_done("e1", "failed", &serde_json::Value::Null, "", "", 0, 4).unwrap();
        let e = s.execution("e1").unwrap().unwrap();
        assert_eq!((e.status.as_str(), e.started_ms, e.ended_ms), ("completed", 2, 3));
    }
}

/// Filters for [`Store::setting_history`]; 0 / "" means no filter.
#[derive(Debug, Default, Clone)]
pub struct SettingHistoryFilter {
    pub prefix: String,
    pub actor: String,
    pub since_ms: i64,
    pub until_ms: i64,
    pub before: i64,
    pub limit: i64,
}

/// One row of Settings history. A secret's values are always empty.
#[derive(Debug, Clone, serde::Serialize)]
pub struct SettingChange {
    pub id: i64,
    pub at_ms: i64,
    pub actor: String,
    pub key: String,
    pub old: String,
    pub new: String,
    pub secret: bool,
    pub existed: bool,
}

/// Bookkeeping VSERV keeps in the setting table that nobody configures: not listed in history.
pub fn is_state_setting(key: &str) -> bool {
    matches!(
        key,
        "vpilots.seeded"
            | "retention.last_sweep"
            | "chat.slack.team_id"
            | "chat.slack.team_name"
            | "chat.slack.bot_user_id"
            | "chat.slack.bot_id"
            | "chat.slack.bot_name"
    ) || key.starts_with("welcome.seen.")
        || key.starts_with("notify.read.")
        || key.starts_with("migration")
}

/// A secret by its key's name (token, secret, password, api key) or a sealed / hashed value.
pub fn is_secret_setting(key: &str, value: &str) -> bool {
    let k = key.to_ascii_lowercase();
    let words: Vec<&str> = k.split(|c: char| !c.is_ascii_alphanumeric()).filter(|w| !w.is_empty()).collect();
    words.iter().any(|w| matches!(*w, "token" | "secret" | "password" | "passwd" | "apikey" | "sealed"))
        || (words.contains(&"api") && words.contains(&"key"))
        // Webhook URLs carry their own credentials (Slack, Teams), and the list holds sealed secrets.
        || k == "notify.webhooks"
        || contains_sealed(value)
        || value.starts_with("$argon2")
        || value.strip_prefix("v1:").is_some_and(|h| h.len() >= 32 && h.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// A `v1:<hex>` sealed value anywhere in `v` (also inside a JSON value).
fn contains_sealed(v: &str) -> bool {
    v.match_indices("v1:").any(|(i, _)| {
        let rest = &v.as_bytes()[i + 3..];
        rest.len() >= 32 && rest[..32].iter().all(|b| b.is_ascii_hexdigit())
    })
}

/// Writes one history row when `key` really changed; secrets are stored without their values.
pub fn record_setting_change(
    db: &rusqlite::Connection,
    key: &str,
    old: Option<&str>,
    new: Option<&str>,
    by: &str,
    now: i64,
) -> rusqlite::Result<()> {
    if old == new || is_state_setting(key) {
        return Ok(());
    }
    let secret = is_secret_setting(key, old.unwrap_or("")) || is_secret_setting(key, new.unwrap_or(""));
    let (o, n) = if secret { ("", "") } else { (old.unwrap_or(""), new.unwrap_or("")) };
    db.execute(
        "INSERT INTO setting_history (at_ms, actor, key, old_value, new_value, secret, existed) VALUES (?1,?2,?3,?4,?5,?6,?7)",
        params![now, by, key, o, n, secret as i64, old.is_some() as i64],
    )?;
    Ok(())
}
