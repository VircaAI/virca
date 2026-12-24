// SPDX-License-Identifier: AGPL-3.0-only
//! `pilot.db`: VPILOT's own SQLite database: AI settings and encrypted API keys (`setting`,
//! `ai_profile`), usage and budget (`llm_usage`), and VPILOT's own record of settings changes
//! (`pilot_audit`; VSERV's audit log holds the person's change too). Parts add their tables.

use std::path::Path;
use std::sync::Mutex;

use rusqlite::{params, Connection, OptionalExtension};

pub struct Store {
    pub db: Mutex<Connection>,
}

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS pilot_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS setting (
  key         TEXT PRIMARY KEY,
  value       TEXT NOT NULL,
  updated_by  TEXT NOT NULL,
  updated_ms  INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS pilot_audit (
  id      INTEGER PRIMARY KEY AUTOINCREMENT,
  at_ms   INTEGER NOT NULL,
  actor   TEXT NOT NULL,
  action  TEXT NOT NULL,
  target  TEXT NOT NULL,
  detail  TEXT NOT NULL
);
";

#[derive(Debug, Clone)]
pub struct AuditEntry {
    pub id: i64,
    pub at_ms: i64,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub detail: String,
}

impl Store {
    pub fn open(data_dir: &Path) -> anyhow::Result<Self> {
        std::fs::create_dir_all(data_dir)?;
        let c = Connection::open(data_dir.join("pilot.db"))?;
        c.execute_batch("PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000; PRAGMA foreign_keys=ON;")?;
        Self::init(c)
    }

    pub fn in_memory() -> anyhow::Result<Self> {
        Self::init(Connection::open_in_memory()?)
    }

    pub fn memory() -> Self {
        Self::in_memory().expect("in-memory pilot.db")
    }

    fn init(c: Connection) -> anyhow::Result<Self> {
        c.execute_batch(SCHEMA)?;
        c.execute_batch(crate::ai::SCHEMA)?;
        c.execute_batch(crate::ai::profiles::PROFILE_SCHEMA)?;
        c.execute_batch(crate::ai::trace_store::SCHEMA)?;
        c.execute_batch(crate::runs::CHECKPOINT_SCHEMA)?;
        c.execute_batch(crate::threads::SCHEMA)?;
        Ok(Store { db: Mutex::new(c) })
    }

    pub fn setting(&self, key: &str) -> anyhow::Result<Option<String>> {
        let db = self.db.lock().unwrap();
        db.query_row("SELECT value FROM setting WHERE key=?1", [key], |r| r.get(0)).optional().map_err(Into::into)
    }

    pub fn set_setting(&self, key: &str, value: &str, by: &str, now: i64) -> anyhow::Result<()> {
        let db = self.db.lock().unwrap();
        db.execute(
            "INSERT INTO setting (key, value, updated_by, updated_ms) VALUES (?1,?2,?3,?4)
             ON CONFLICT(key) DO UPDATE SET value=?2, updated_by=?3, updated_ms=?4",
            params![key, value, by, now],
        )?;
        Ok(())
    }

    pub fn set_settings(&self, entries: &[(&str, String)], by: &str, now: i64) -> anyhow::Result<()> {
        let mut db = self.db.lock().unwrap();
        let tx = db.transaction()?;
        for (key, value) in entries {
            tx.execute(
                "INSERT INTO setting (key, value, updated_by, updated_ms) VALUES (?1,?2,?3,?4)
                 ON CONFLICT(key) DO UPDATE SET value=?2, updated_by=?3, updated_ms=?4",
                params![key, value, by, now],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn audit(&self, actor: &str, action: &str, target: &str, detail: &str, now: i64) {
        let r = self.db.lock().unwrap().execute(
            "INSERT INTO pilot_audit (at_ms, actor, action, target, detail) VALUES (?1,?2,?3,?4,?5)",
            params![now, actor, action, target, detail],
        );
        if let Err(e) = r {
            tracing::error!(target: "audit", error = %e, action, "failed to write pilot_audit");
        }
    }

    pub fn audit_recent(&self, limit: i64) -> anyhow::Result<Vec<AuditEntry>> {
        let db = self.db.lock().unwrap();
        let mut st =
            db.prepare("SELECT id, at_ms, actor, action, target, detail FROM pilot_audit ORDER BY id DESC LIMIT ?1")?;
        let rows = st
            .query_map([limit], |r| {
                Ok(AuditEntry {
                    id: r.get(0)?,
                    at_ms: r.get(1)?,
                    actor: r.get(2)?,
                    action: r.get(3)?,
                    target: r.get(4)?,
                    detail: r.get(5)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }
}
