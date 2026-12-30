// SPDX-License-Identifier: AGPL-3.0-only
//! `pilot.db`: VPILOT's own SQLite database: AI settings and encrypted API keys (`setting`,
//! `ai_profile`), usage and budget (`llm_usage`), and VPILOT's audit (`pilot_audit`): the one record
//! of changes (old -> new, secrets only as changed, see `virca_proto::change`) and other events.
//! VSERV's audit log holds a `pilot.setting` line, without values, for each change made through
//! the console. Parts add their tables.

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
  detail  TEXT NOT NULL,
  -- A change (virca_proto::change): new_value set; old_value NULL when nothing existed before;
  -- a secret (secret=1) keeps neither value.
  old_value TEXT,
  new_value TEXT,
  secret  INTEGER NOT NULL DEFAULT 0
);
";

#[derive(Debug, Clone, serde::Serialize)]
pub struct AuditEntry {
    pub id: i64,
    pub at_ms: i64,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old_value: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_value: Option<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub secret: bool,
}

/// Filters for [`Store::audit_page`]; empty / 0 means no filter.
#[derive(Debug, Default, Clone)]
pub struct AuditFilter {
    pub actor: String,
    /// Comma list; an item ending in "." or "*" matches by prefix.
    pub action: String,
    /// Contains, over actor, action, target and detail.
    pub q: String,
    pub from_ms: i64,
    pub to_ms: i64,
    pub id: i64,
    /// Changes only (rows with a new value).
    pub changes_only: bool,
    /// Change key prefix (see [`CHANGE_KEY`]).
    pub key_prefix: String,
}

const AUDIT_COLS: &str = "id, at_ms, actor, action, target, detail, old_value, new_value, secret";

/// The key a change reads as in Settings history: a setting's key, or profile.<name>.
pub const CHANGE_KEY: &str =
    "(CASE WHEN action='setting.change' THEN target WHEN action LIKE 'ai.profile.%' THEN 'profile.' || target ELSE target END)";

fn audit_row(r: &rusqlite::Row) -> rusqlite::Result<AuditEntry> {
    Ok(AuditEntry {
        id: r.get(0)?,
        at_ms: r.get(1)?,
        actor: r.get(2)?,
        action: r.get(3)?,
        target: r.get(4)?,
        detail: r.get(5)?,
        old_value: r.get(6)?,
        new_value: r.get(7)?,
        secret: r.get::<_, i64>(8)? != 0,
    })
}

/// The one audit point for a change: old -> new, or only "changed" for a secret.
#[allow(clippy::too_many_arguments)]
pub fn audit_change_in(
    db: &Connection,
    actor: &str,
    action: &str,
    target: &str,
    detail: &str,
    old: Option<&str>,
    new: &str,
    secret: bool,
    now: i64,
) -> rusqlite::Result<()> {
    let (o, n) = virca_proto::change::stored(old, new, secret);
    db.execute(
        "INSERT INTO pilot_audit (at_ms, actor, action, target, detail, old_value, new_value, secret) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
        params![now, actor, action, target, detail, o, n, secret as i64],
    )?;
    Ok(())
}

/// Writes one setting and audits the change (if any) on the same connection: every setting write
/// goes through here, inside the caller's transaction when it has one.
pub fn write_setting_in(db: &Connection, key: &str, value: &str, by: &str, now: i64) -> rusqlite::Result<()> {
    let old: Option<String> = db.query_row("SELECT value FROM setting WHERE key=?1", [key], |r| r.get(0)).optional()?;
    db.execute(
        "INSERT INTO setting (key, value, updated_by, updated_ms) VALUES (?1,?2,?3,?4)
         ON CONFLICT(key) DO UPDATE SET value=?2, updated_by=?3, updated_ms=?4",
        params![key, value, by, now],
    )?;
    if old.as_deref() != Some(value) {
        let secret = virca_proto::change::is_secret(key, old.as_deref().unwrap_or(""))
            || virca_proto::change::is_secret(key, value);
        audit_change_in(db, by, virca_proto::change::SETTING_CHANGE, key, "", old.as_deref(), value, secret, now)?;
    }
    Ok(())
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
        // Columns added after a pilot.db could exist; ignore "duplicate column" where they are there.
        for sql in [
            "ALTER TABLE pilot_audit ADD COLUMN old_value TEXT",
            "ALTER TABLE pilot_audit ADD COLUMN new_value TEXT",
            "ALTER TABLE pilot_audit ADD COLUMN secret INTEGER NOT NULL DEFAULT 0",
        ] {
            if let Err(e) = c.execute(sql, []) {
                if !e.to_string().contains("duplicate column") {
                    return Err(e.into());
                }
            }
        }
        crate::ai::budget::migrate(&c)?;
        c.execute_batch(crate::ai::budget::OUTBOX_SCHEMA)?;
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

    /// This VPILOT's name in a shared budget ledger, made on first use and kept.
    pub fn node_id(&self) -> String {
        let made = uuid::Uuid::new_v4().simple().to_string();
        let db = self.db.lock().unwrap();
        // Not a setting a person changes, so it is kept out of the settings history.
        let _ = db.execute(
            "INSERT OR IGNORE INTO setting (key, value, updated_by, updated_ms) VALUES ('node.id', ?1, 'system', ?2)",
            params![made, virca_proto::now_ms()],
        );
        db.query_row("SELECT value FROM setting WHERE key='node.id'", [], |r| r.get(0)).unwrap_or(made)
    }

    pub fn set_setting(&self, key: &str, value: &str, by: &str, now: i64) -> anyhow::Result<()> {
        self.set_settings(&[(key, value.to_string())], by, now)
    }

    pub fn set_settings(&self, entries: &[(&str, String)], by: &str, now: i64) -> anyhow::Result<()> {
        let mut db = self.db.lock().unwrap();
        let tx = db.transaction()?;
        for (key, value) in entries {
            write_setting_in(&tx, key, value, by, now)?;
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

    /// Audits one change (see [`audit_change_in`]).
    #[allow(clippy::too_many_arguments)]
    pub fn audit_change(
        &self,
        actor: &str,
        action: &str,
        target: &str,
        detail: &str,
        old: Option<&str>,
        new: &str,
        secret: bool,
        now: i64,
    ) {
        if let Err(e) = audit_change_in(&self.db.lock().unwrap(), actor, action, target, detail, old, new, secret, now)
        {
            tracing::error!(target: "audit", error = %e, action, "failed to write pilot_audit");
        }
    }

    pub fn audit_recent(&self, limit: i64) -> anyhow::Result<Vec<AuditEntry>> {
        let db = self.db.lock().unwrap();
        let mut st = db.prepare(&format!("SELECT {AUDIT_COLS} FROM pilot_audit ORDER BY id DESC LIMIT ?1"))?;
        let rows = st.query_map([limit], audit_row)?.collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// One page of the audit, newest first, and the number of matching entries.
    pub fn audit_page(&self, f: &AuditFilter, offset: i64, limit: i64) -> anyhow::Result<(Vec<AuditEntry>, i64)> {
        use rusqlite::types::Value as V;
        let mut conds: Vec<String> = Vec::new();
        let mut args: Vec<V> = Vec::new();
        let mut bind = |v: V| {
            args.push(v);
            format!("?{}", args.len())
        };
        if f.from_ms > 0 {
            conds.push(format!("at_ms >= {}", bind(V::Integer(f.from_ms))));
        }
        if f.to_ms > 0 {
            conds.push(format!("at_ms < {}", bind(V::Integer(f.to_ms))));
        }
        if f.id > 0 {
            conds.push(format!("id = {}", bind(V::Integer(f.id))));
        }
        if !f.actor.trim().is_empty() {
            conds.push(format!("instr(lower(actor), {}) > 0", bind(V::Text(f.actor.trim().to_lowercase()))));
        }
        if !f.q.trim().is_empty() {
            let p = bind(V::Text(f.q.trim().to_lowercase()));
            conds.push(format!(
                "(instr(lower(actor), {p}) > 0 OR instr(lower(action), {p}) > 0 OR instr(lower(target), {p}) > 0 OR instr(lower(detail), {p}) > 0)"
            ));
        }
        let mut alts = Vec::new();
        for item in f.action.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            if item.ends_with('*') || item.ends_with('.') {
                let p = bind(V::Text(item.trim_end_matches('*').to_string()));
                alts.push(format!("substr(action, 1, length({p})) = {p}"));
            } else {
                alts.push(format!("action = {}", bind(V::Text(item.to_string()))));
            }
        }
        if !alts.is_empty() {
            conds.push(format!("({})", alts.join(" OR ")));
        }
        if f.changes_only {
            conds.push("new_value IS NOT NULL".into());
        }
        if !f.key_prefix.trim().is_empty() {
            let p = bind(V::Text(f.key_prefix.trim().to_string()));
            conds.push(format!("substr({CHANGE_KEY}, 1, length({p})) = {p}"));
        }
        let w = if conds.is_empty() { String::new() } else { format!("WHERE {}", conds.join(" AND ")) };
        let db = self.db.lock().unwrap();
        let total: i64 = db.query_row(
            &format!("SELECT COUNT(*) FROM pilot_audit {w}"),
            rusqlite::params_from_iter(args.iter()),
            |r| r.get(0),
        )?;
        let n = args.len();
        args.push(V::Integer(limit));
        args.push(V::Integer(offset));
        let mut st = db.prepare(&format!(
            "SELECT {AUDIT_COLS} FROM pilot_audit {w} ORDER BY id DESC LIMIT ?{} OFFSET ?{}",
            n + 1,
            n + 2
        ))?;
        let rows = st.query_map(rusqlite::params_from_iter(args.iter()), audit_row)?.collect::<Result<Vec<_>, _>>()?;
        Ok((rows, total))
    }

    /// Distinct actions with their counts.
    pub fn audit_actions(&self) -> anyhow::Result<Vec<(String, i64)>> {
        let db = self.db.lock().unwrap();
        let mut st = db.prepare("SELECT action, COUNT(*) FROM pilot_audit GROUP BY action ORDER BY action")?;
        let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pilot_audit_from_before_change_values_gets_the_columns() {
        let dir = std::env::temp_dir().join(format!("vpilot-store-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        Connection::open(dir.join("pilot.db"))
            .unwrap()
            .execute_batch(
                "CREATE TABLE pilot_audit (
                   id      INTEGER PRIMARY KEY AUTOINCREMENT,
                   at_ms   INTEGER NOT NULL,
                   actor   TEXT NOT NULL,
                   action  TEXT NOT NULL,
                   target  TEXT NOT NULL,
                   detail  TEXT NOT NULL
                 );",
            )
            .unwrap();
        let st = Store::open(&dir).unwrap();
        st.set_setting("ai.enabled", "true", "boss", 1).unwrap();
        let (rows, total) = st.audit_page(&AuditFilter::default(), 0, 10).unwrap();
        assert_eq!(total, 1);
        assert_eq!(rows[0].new_value.as_deref(), Some("true"));
        drop(st);
        Store::open(&dir).unwrap();
    }
}
