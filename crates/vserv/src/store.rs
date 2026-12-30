// SPDX-License-Identifier: AGPL-3.0-only

//! sqlite storage. Only small, indexed records live here; bodies go to files.

use std::path::Path;
use std::sync::Mutex;

use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;
use virca_proto::msg::Hello;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS host (
  virca_id        TEXT PRIMARY KEY,
  hostname        TEXT NOT NULL,
  os_type         TEXT NOT NULL,
  os_name         TEXT NOT NULL,
  os_version      TEXT NOT NULL,
  os_arch         TEXT NOT NULL,
  version         TEXT NOT NULL,
  action_group    TEXT NOT NULL,
  tags            TEXT NOT NULL DEFAULT '',
  cores           INTEGER NOT NULL DEFAULT 1,
  state           TEXT NOT NULL,              -- pending | accepted | rejected
  hb_interval_sec INTEGER NOT NULL DEFAULT 5,  -- what vgent reported in its hello
  hb_target_sec   INTEGER NOT NULL DEFAULT 0,  -- server-managed interval; 0 = vgent's own
  started_ms      INTEGER NOT NULL DEFAULT 0,
  last_seen_ms    INTEGER NOT NULL DEFAULT 0,
  system_cpu      REAL NOT NULL DEFAULT 0,
  self_cpu        REAL NOT NULL DEFAULT 0,
  config_version  INTEGER NOT NULL DEFAULT 0, -- server-managed tags/group version
  applied_version INTEGER NOT NULL DEFAULT 0, -- last version vgent confirmed
  created_ms      INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS user (
  username        TEXT PRIMARY KEY,
  password_hash   TEXT NOT NULL,
  role            TEXT NOT NULL,
  disabled        INTEGER NOT NULL DEFAULT 0,
  failed_count    INTEGER NOT NULL DEFAULT 0,
  locked_until_ms INTEGER NOT NULL DEFAULT 0,
  created_ms      INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS user_session (
  token_hash  TEXT PRIMARY KEY,
  username    TEXT NOT NULL REFERENCES user(username) ON DELETE CASCADE,
  csrf        TEXT NOT NULL,
  created_ms  INTEGER NOT NULL,
  last_ms     INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS user_session_user ON user_session(username);
CREATE TABLE IF NOT EXISTS password_invite (
  token_hash  TEXT PRIMARY KEY,
  username    TEXT NOT NULL REFERENCES user(username) ON DELETE CASCADE,
  created_by  TEXT NOT NULL,
  created_ms  INTEGER NOT NULL,
  expires_ms  INTEGER NOT NULL,
  used_ms     INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS password_invite_user ON password_invite(username);
CREATE TABLE IF NOT EXISTS audit_log (
  id      INTEGER PRIMARY KEY AUTOINCREMENT,
  at_ms   INTEGER NOT NULL,
  actor   TEXT NOT NULL,
  action  TEXT NOT NULL,
  target  TEXT NOT NULL DEFAULT '',
  detail  TEXT NOT NULL DEFAULT '',
  -- A configuration change (virca_proto::change): new_value set; old_value NULL when nothing
  -- existed before; a secret (secret=1) keeps neither value.
  old_value TEXT,
  new_value TEXT,
  secret  INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS audit_log_at ON audit_log(at_ms);
";

/// Non-PHC sentinel stored in `user.password_hash` for invited accounts until the user sets a password.
pub const INVITED_PASSWORD_SENTINEL: &str = "!invited";
/// Default validity window for one-time password setup invite links (24 hours).
pub const PASSWORD_INVITE_TTL_MS: i64 = 24 * 3_600_000;

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct User {
    pub username: String,
    #[serde(skip)]
    pub password_hash: String,
    pub role: String,
    disabled: bool,
    pub locked_until_ms: i64,
    pub created_ms: i64,
    /// A temporary account stops working at this time; 0 = no end.
    pub expires_ms: i64,
    /// True while the user has not yet set a password via an invite link or admin reset.
    pub invited: bool,
}

impl User {
    pub fn expired(&self, now: i64) -> bool {
        self.expires_ms != 0 && now >= self.expires_ms
    }

    /// Enabled and not expired at `now`. Use this instead of `!u.disabled` so temporary accounts
    /// are never treated as active after their end date.
    pub fn live(&self, now: i64) -> bool {
        !self.disabled && !self.expired(now)
    }

    /// Enabled, not expired, and not currently locked out at `now`.
    pub fn can_act(&self, now: i64) -> bool {
        self.live(now) && self.locked_until_ms <= now
    }

    /// The stored disabled flag alone, for display and state transitions. Use `User::live` or
    /// `User::can_act` to decide whether the account counts as active.
    pub(crate) fn is_disabled_flag(&self) -> bool {
        self.disabled
    }
}

#[derive(Debug, Clone)]
pub struct Session {
    pub username: String,
    pub csrf: String,
    pub created_ms: i64,
    pub last_ms: i64,
}

/// Filters for one page of the audit log; empty strings and zero times mean "any".
#[derive(Debug, Clone, Default)]
pub struct AuditFilter {
    pub from_ms: i64,
    pub to_ms: i64,
    pub actor: String,
    /// Comma list; an item ending in "." or "*" matches by prefix, otherwise exactly.
    pub action: String,
    pub target: String,
    /// Case-insensitive contains over actor, action, target and detail.
    pub q: String,
    /// One entry by id (0: any).
    pub id: i64,
    /// Configuration changes only (rows with a new value).
    pub config_only: bool,
    /// Configuration key prefix (see [`CONFIG_KEY`]), e.g. `notify.`, `user.kim`, `role.`.
    pub key_prefix: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditEntry {
    pub id: i64,
    pub at_ms: i64,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub detail: String,
    /// Configuration changes: the value before (None: did not exist) and after; secrets keep neither.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old_value: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_value: Option<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub secret: bool,
}

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct Host {
    pub virca_id: String,
    pub hostname: String,
    pub os_type: String,
    pub os_name: String,
    pub os_version: String,
    pub os_arch: String,
    pub version: String,
    pub action_group: String,
    pub tags: Vec<String>,
    pub cores: u32,
    pub state: String,
    pub hb_interval_sec: u64,
    /// Heartbeat interval set from the server; 0 = vgent keeps its own.
    pub hb_target_sec: u64,
    pub started_ms: i64,
    pub last_seen_ms: i64,
    pub system_cpu: f64,
    pub self_cpu: f64,
    pub config_version: i64,
    pub applied_version: i64,
    /// The OS user vgent runs as (from its hello).
    pub run_user: String,
    /// Digest of the lib manifest vgent last confirmed.
    pub lib_digest: String,
    /// '' (nothing deployed) | syncing | ok | mismatch | error
    pub lib_state: String,
}

pub struct Store {
    pub(crate) db: Mutex<Connection>,
    /// Tests: the VPILOT in this process. AI settings a test writes here (`llm.*`, `ai.route.*`,
    /// `ai.enabled`, `ask.wait_timeout_hours`) are written to it too, so the tests that configure a mock model keep working
    /// now that the model settings live in VPILOT.
    #[cfg(test)]
    pub test_pilot: std::sync::Arc<vpilot::state::State>,
}

fn split_tags(s: String) -> Vec<String> {
    s.split(',').map(str::trim).filter(|t| !t.is_empty()).map(String::from).collect()
}

/// The main database file in `data.dir`.
pub const DB_FILE: &str = "main.db";

/// The main database path in `dir`.
pub fn db_path(dir: &Path) -> anyhow::Result<std::path::PathBuf> {
    Ok(dir.join(DB_FILE))
}

impl Store {
    pub fn open(path: &Path) -> anyhow::Result<Self> {
        let db = Connection::open(path)?;
        db.pragma_update(None, "journal_mode", "WAL")?;
        db.pragma_update(None, "foreign_keys", "ON")?;
        db.execute_batch(SCHEMA)?;
        crate::repo::migrate(&db)?;
        Ok(Self::from_db(db))
    }

    #[cfg(test)]
    pub fn memory() -> Self {
        let db = Connection::open_in_memory().unwrap();
        db.pragma_update(None, "foreign_keys", "ON").unwrap();
        db.execute_batch(SCHEMA).unwrap();
        crate::repo::migrate(&db).unwrap();
        Self::from_db(db)
    }

    pub(crate) fn from_db(db: Connection) -> Self {
        #[cfg(test)]
        {
            vpilot::secrets::init_for_test();
            Self { db: Mutex::new(db), test_pilot: std::sync::Arc::new(vpilot::state::State::for_test()) }
        }
        #[cfg(not(test))]
        Self { db: Mutex::new(db) }
    }

    /// Tests: AI settings are VPILOT's; this writes one into the test VPILOT (see `test_pilot`).
    #[cfg(test)]
    pub(crate) fn set_pilot_setting(&self, key: &str, value: &str, by: &str, now: i64) -> anyhow::Result<()> {
        self.test_pilot.store.set_setting(key, value, by, now)
    }

    /// Fingerprint stored for a host ("" when none yet).
    pub fn fingerprint(&self, id: &str) -> anyhow::Result<String> {
        let db = self.db.lock().unwrap();
        Ok(db
            .query_row("SELECT fingerprint FROM host WHERE virca_id=?1", [id], |r| r.get(0))
            .optional()?
            .unwrap_or_default())
    }

    pub fn delete_host(&self, id: &str) -> anyhow::Result<bool> {
        let db = self.db.lock().unwrap();
        Ok(db.execute("DELETE FROM host WHERE virca_id=?1", [id])? > 0)
    }

    /// Client IP vserv saw on the host's last accepted connection ("" when none yet).
    pub fn last_ip(&self, id: &str) -> anyhow::Result<String> {
        let db = self.db.lock().unwrap();
        Ok(db
            .query_row("SELECT last_ip FROM host WHERE virca_id=?1", [id], |r| r.get(0))
            .optional()?
            .unwrap_or_default())
    }

    pub fn set_last_ip(&self, id: &str, ip: &str) -> anyhow::Result<()> {
        let db = self.db.lock().unwrap();
        db.execute("UPDATE host SET last_ip=?2 WHERE virca_id=?1", params![id, ip])?;
        Ok(())
    }

    pub fn set_fingerprint(&self, id: &str, fp: &str) -> anyhow::Result<()> {
        let db = self.db.lock().unwrap();
        db.execute("UPDATE host SET fingerprint=?2 WHERE virca_id=?1", params![id, fp])?;
        Ok(())
    }

    /// Records a hello. A new host gets `initial_state`; group and tags from vgent are used only then
    /// (the server owns them afterwards). Returns the stored host.
    pub fn upsert_hello(&self, h: &Hello, initial_state: &str, now: i64) -> anyhow::Result<Host> {
        let db = self.db.lock().unwrap();
        db.execute(
            "INSERT INTO host (virca_id, hostname, os_type, os_name, os_version, os_arch, version, action_group, tags,
                               cores, state, hb_interval_sec, started_ms, last_seen_ms, created_ms, run_user)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?14,?15)
             ON CONFLICT(virca_id) DO UPDATE SET hostname=?2, os_type=?3, os_name=?4, os_version=?5, os_arch=?6,
                 version=?7, cores=?10, hb_interval_sec=?12, started_ms=?13, last_seen_ms=?14, run_user=?15",
            params![
                h.virca_id,
                h.hostname,
                h.os_type,
                h.os_name,
                h.os_version,
                h.os_arch,
                h.version,
                h.action_group,
                h.tags.join(","),
                h.cores,
                initial_state,
                h.heartbeat_interval_sec,
                h.started_ms,
                now,
                h.run_user
            ],
        )?;
        drop(db);
        Ok(self.get(&h.virca_id)?.expect("just inserted"))
    }

    pub fn heartbeat(
        &self,
        id: &str,
        now: i64,
        system_cpu: f64,
        self_cpu: f64,
        cores: Option<u32>,
    ) -> anyhow::Result<()> {
        let db = self.db.lock().unwrap();
        db.execute(
            "UPDATE host SET last_seen_ms=?2, system_cpu=?3, self_cpu=?4, cores=COALESCE(?5, cores) WHERE virca_id=?1",
            params![id, now, system_cpu, self_cpu, cores],
        )?;
        Ok(())
    }

    pub fn set_state(&self, id: &str, state: &str) -> anyhow::Result<bool> {
        let db = self.db.lock().unwrap();
        Ok(db.execute("UPDATE host SET state=?2 WHERE virca_id=?1", params![id, state])? > 0)
    }

    /// Updates server-managed group and tags and bumps the config version. Returns the new version.
    pub fn set_config(&self, id: &str, group: &str, tags: &[String], hb_target: u64) -> anyhow::Result<Option<i64>> {
        let db = self.db.lock().unwrap();
        db.query_row(
            "UPDATE host SET action_group=?2, tags=?3, hb_target_sec=?4, config_version=config_version+1 WHERE virca_id=?1 RETURNING config_version",
            params![id, group, tags.join(","), hb_target],
            |r| r.get(0),
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn config_applied(&self, id: &str, version: i64) -> anyhow::Result<()> {
        let db = self.db.lock().unwrap();
        db.execute("UPDATE host SET applied_version=MAX(applied_version, ?2) WHERE virca_id=?1", params![id, version])?;
        // vgent now beats at the server's interval; the inactive window follows it.
        db.execute(
            "UPDATE host SET hb_interval_sec=hb_target_sec WHERE virca_id=?1 AND hb_target_sec > 0 AND applied_version >= config_version",
            params![id],
        )?;
        Ok(())
    }

    pub fn get(&self, id: &str) -> anyhow::Result<Option<Host>> {
        let db = self.db.lock().unwrap();
        db.query_row(&format!("{SELECT} WHERE virca_id=?1"), [id], row).optional().map_err(Into::into)
    }

    pub fn get_by_hostname(&self, hostname: &str) -> anyhow::Result<Option<Host>> {
        let db = self.db.lock().unwrap();
        db.query_row(&format!("{SELECT} WHERE hostname=?1 ORDER BY last_seen_ms DESC LIMIT 1"), [hostname], row)
            .optional()
            .map_err(Into::into)
    }

    pub fn list(&self) -> anyhow::Result<Vec<Host>> {
        let db = self.db.lock().unwrap();
        let mut st = db.prepare(&format!("{SELECT} ORDER BY hostname"))?;
        let rows = st.query_map([], row)?.collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    // ---- users -------------------------------------------------------------

    pub fn user_count(&self) -> anyhow::Result<i64> {
        Ok(self.db.lock().unwrap().query_row("SELECT COUNT(*) FROM user", [], |r| r.get(0))?)
    }

    pub fn create_user(&self, username: &str, hash: &str, role: &str, now: i64) -> anyhow::Result<bool> {
        let db = self.db.lock().unwrap();
        let n = db.execute(
            "INSERT OR IGNORE INTO user (username, password_hash, role, created_ms) VALUES (?1,?2,?3,?4)",
            params![username, hash, role, now],
        )?;
        Ok(n > 0)
    }

    /// Creates the first admin only while there are no users, atomically.
    pub fn create_first_user(&self, username: &str, hash: &str, now: i64) -> anyhow::Result<bool> {
        let db = self.db.lock().unwrap();
        let n = db.execute(
            "INSERT INTO user (username, password_hash, role, created_ms)
             SELECT ?1, ?2, 'admin', ?3 WHERE NOT EXISTS (SELECT 1 FROM user)",
            params![username, hash, now],
        )?;
        Ok(n > 0)
    }

    pub fn user(&self, username: &str) -> anyhow::Result<Option<User>> {
        Ok(user_in(&self.db.lock().unwrap(), username)?)
    }

    pub fn users(&self) -> anyhow::Result<Vec<User>> {
        let db = self.db.lock().unwrap();
        let mut st = db.prepare(&format!("{USER_SELECT} ORDER BY username"))?;
        let rows = st.query_map([], user_row)?.collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Counts a failed login. Returns true when this failure locked the account.
    pub fn login_failed(&self, username: &str, max: i64, lock_ms: i64, now: i64) -> anyhow::Result<bool> {
        let db = self.db.lock().unwrap();
        let Some(count): Option<i64> =
            db.query_row("SELECT failed_count FROM user WHERE username=?1", [username], |r| r.get(0)).optional()?
        else {
            return Ok(false);
        };
        if count + 1 >= max {
            db.execute(
                "UPDATE user SET failed_count=0, locked_until_ms=?2 WHERE username=?1",
                params![username, now + lock_ms],
            )?;
            Ok(true)
        } else {
            db.execute("UPDATE user SET failed_count=?2 WHERE username=?1", params![username, count + 1])?;
            Ok(false)
        }
    }

    pub fn login_ok(&self, username: &str) -> anyhow::Result<()> {
        let db = self.db.lock().unwrap();
        db.execute("UPDATE user SET failed_count=0, locked_until_ms=0 WHERE username=?1", [username])?;
        Ok(())
    }

    pub fn set_user_expiry(&self, username: &str, expires_ms: i64) -> anyhow::Result<bool> {
        let db = self.db.lock().unwrap();
        Ok(db.execute("UPDATE user SET expires_ms=?2 WHERE username=?1", params![username, expires_ms])? > 0)
    }

    /// Changes password/role/disabled. Any change drops the user's sessions; a new password, new
    /// roles or turning the account off also revoke its unused invites, which were issued for the
    /// account as it was.
    pub fn update_user(
        &self,
        username: &str,
        hash: Option<&str>,
        role: Option<&str>,
        disabled: Option<bool>,
    ) -> anyhow::Result<bool> {
        let mut db = self.db.lock().unwrap();
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let before = user_in(&tx, username)?;
        let new_roles = role.is_some_and(|r| before.is_some_and(|u| u.role != r));
        let n = tx.execute(
            "UPDATE user SET password_hash=COALESCE(?2,password_hash), role=COALESCE(?3,role),
                 disabled=COALESCE(?4,disabled), failed_count=0, locked_until_ms=0 WHERE username=?1",
            params![username, hash, role, disabled],
        )?;
        tx.execute("DELETE FROM user_session WHERE username=?1", [username])?;
        if hash.is_some() || new_roles || disabled == Some(true) {
            tx.execute("DELETE FROM password_invite WHERE username=?1 AND used_ms=0", [username])?;
        }
        tx.commit()?;
        Ok(n > 0)
    }

    /// Validates an unused, unexpired password setup invite whose account is still live.
    pub fn peek_password_invite(&self, raw_token: &str, now: i64) -> anyhow::Result<Option<(String, i64)>> {
        if raw_token.trim().is_empty() || raw_token.len() > 256 {
            return Ok(None);
        }
        let hash = crate::auth::token_hash(raw_token.trim());
        let db = self.db.lock().unwrap();
        let row: Option<(String, i64, i64, bool, i64)> = db
            .query_row(
                "SELECT i.username, i.expires_ms, i.used_ms, u.disabled, u.expires_ms
                 FROM password_invite i
                 JOIN user u ON u.username = i.username
                 WHERE i.token_hash=?1",
                [hash],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()?;
        let Some((username, inv_exp, used_ms, disabled, user_exp)) = row else {
            return Ok(None);
        };
        if used_ms != 0 || inv_exp <= now || disabled || (user_exp != 0 && now >= user_exp) {
            return Ok(None);
        }
        Ok(Some((username, inv_exp)))
    }

    /// Atomically consumes a valid invite token, sets the user's password hash, unlocks the account,
    /// and clears existing sessions.
    pub fn consume_password_invite(&self, raw_token: &str, new_hash: &str, now: i64) -> anyhow::Result<Option<String>> {
        if raw_token.trim().is_empty() || raw_token.len() > 256 {
            return Ok(None);
        }
        let hash = crate::auth::token_hash(raw_token.trim());
        let db = self.db.lock().unwrap();
        let row: Option<(String, i64, i64, bool, i64)> = db
            .query_row(
                "SELECT i.username, i.expires_ms, i.used_ms, u.disabled, u.expires_ms
                 FROM password_invite i
                 JOIN user u ON u.username = i.username
                 WHERE i.token_hash=?1",
                [&hash],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()?;
        let Some((username, inv_exp, used_ms, disabled, user_exp)) = row else {
            return Ok(None);
        };
        if used_ms != 0 || inv_exp <= now || disabled || (user_exp != 0 && now >= user_exp) {
            return Ok(None);
        }
        let updated =
            db.execute("UPDATE password_invite SET used_ms=?1 WHERE token_hash=?2 AND used_ms=0", params![now, hash])?;
        if updated != 1 {
            return Ok(None);
        }
        db.execute(
            "UPDATE user SET password_hash=?2, failed_count=0, locked_until_ms=0 WHERE username=?1",
            params![&username, new_hash],
        )?;
        db.execute("DELETE FROM user_session WHERE username=?1", [&username])?;
        Ok(Some(username))
    }

    /// Admins who can sign in now: enabled, unexpired, and past the invite (have a password).
    pub fn admin_count(&self) -> anyhow::Result<i64> {
        let now = virca_proto::now_ms();
        let db = self.db.lock().unwrap();
        let mut st = db.prepare(
            "SELECT role FROM user WHERE disabled=0 AND (expires_ms=0 OR expires_ms>?1) AND password_hash<>?2",
        )?;
        let roles = st
            .query_map(params![now, INVITED_PASSWORD_SENTINEL], |r| r.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(roles.iter().filter(|r| crate::perms::split_roles(r).iter().any(|x| x == "admin")).count() as i64)
    }

    // ---- sessions ----------------------------------------------------------

    pub fn create_session(&self, token_hash: &str, username: &str, csrf: &str, now: i64) -> anyhow::Result<()> {
        let db = self.db.lock().unwrap();
        db.execute(
            "INSERT INTO user_session (token_hash, username, csrf, created_ms, last_ms) VALUES (?1,?2,?3,?4,?4)",
            params![token_hash, username, csrf, now],
        )?;
        Ok(())
    }

    pub fn session(&self, token_hash: &str) -> anyhow::Result<Option<Session>> {
        let db = self.db.lock().unwrap();
        db.query_row(
            "SELECT username, csrf, created_ms, last_ms FROM user_session WHERE token_hash=?1",
            [token_hash],
            |r| Ok(Session { username: r.get(0)?, csrf: r.get(1)?, created_ms: r.get(2)?, last_ms: r.get(3)? }),
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn touch_session(&self, token_hash: &str, now: i64) -> anyhow::Result<()> {
        self.db
            .lock()
            .unwrap()
            .execute("UPDATE user_session SET last_ms=?2 WHERE token_hash=?1", params![token_hash, now])?;
        Ok(())
    }

    pub fn delete_session(&self, token_hash: &str) -> anyhow::Result<()> {
        self.db.lock().unwrap().execute("DELETE FROM user_session WHERE token_hash=?1", [token_hash])?;
        Ok(())
    }

    pub fn purge_sessions(&self, idle_before: i64, created_before: i64) -> anyhow::Result<usize> {
        let db = self.db.lock().unwrap();
        Ok(db.execute(
            "DELETE FROM user_session WHERE last_ms < ?1 OR created_ms < ?2",
            params![idle_before, created_before],
        )?)
    }

    // ---- audit -------------------------------------------------------------

    pub fn audit(&self, actor: &str, action: &str, target: &str, detail: &str, now: i64) {
        if let Err(e) = audit_in(&self.db.lock().unwrap(), actor, action, target, detail, now) {
            tracing::error!(target: "audit", error = %e, action, "failed to write audit log");
        }
    }

    /// Audits one configuration change with its old and new value (see [`audit_change_in`]).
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
            tracing::error!(target: "audit", error = %e, action, "failed to write audit log");
        }
    }

    /// One page of the audit log, newest first, plus the total matching count.
    pub fn audit_page(&self, f: &AuditFilter, offset: i64, limit: i64) -> anyhow::Result<(Vec<AuditEntry>, i64)> {
        use rusqlite::types::Value as V;
        let mut conds: Vec<String> = Vec::new();
        let mut args: Vec<V> = Vec::new();
        let bind = |args: &mut Vec<V>, v: V| {
            args.push(v);
            format!("?{}", args.len())
        };
        if f.from_ms > 0 {
            let p = bind(&mut args, V::Integer(f.from_ms));
            conds.push(format!("at_ms >= {p}"));
        }
        if f.to_ms > 0 {
            let p = bind(&mut args, V::Integer(f.to_ms));
            conds.push(format!("at_ms < {p}"));
        }
        for (col, val) in [("actor", &f.actor), ("target", &f.target)] {
            let v = val.trim();
            if !v.is_empty() {
                let p = bind(&mut args, V::Text(v.to_lowercase()));
                conds.push(format!("instr(lower({col}), {p}) > 0"));
            }
        }
        let q = f.q.trim();
        if !q.is_empty() {
            let p = bind(&mut args, V::Text(q.to_lowercase()));
            conds.push(format!(
                "(instr(lower(actor), {p}) > 0 OR instr(lower(action), {p}) > 0 OR instr(lower(target), {p}) > 0 OR instr(lower(detail), {p}) > 0)"
            ));
        }
        let mut alts = Vec::new();
        for item in f.action.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let prefix = item.strip_suffix('*').unwrap_or(item);
            if item.ends_with('*') || item.ends_with('.') {
                let p = bind(&mut args, V::Text(prefix.to_string()));
                alts.push(format!("substr(action, 1, length({p})) = {p}"));
            } else {
                let p = bind(&mut args, V::Text(item.to_string()));
                alts.push(format!("action = {p}"));
            }
        }
        if !alts.is_empty() {
            conds.push(format!("({})", alts.join(" OR ")));
        }
        if f.id > 0 {
            let p = bind(&mut args, V::Integer(f.id));
            conds.push(format!("id = {p}"));
        }
        if f.config_only {
            conds.push("new_value IS NOT NULL".into());
        }
        let key = f.key_prefix.trim();
        if !key.is_empty() {
            let p = bind(&mut args, V::Text(key.to_string()));
            conds.push(format!("substr({CONFIG_KEY}, 1, length({p})) = {p}"));
        }
        let w = if conds.is_empty() { String::new() } else { format!("WHERE {}", conds.join(" AND ")) };
        let db = self.db.lock().unwrap();
        let total: i64 = db.query_row(
            &format!("SELECT COUNT(*) FROM audit_log {w}"),
            rusqlite::params_from_iter(args.iter()),
            |r| r.get(0),
        )?;
        let n = args.len();
        args.push(V::Integer(limit));
        args.push(V::Integer(offset));
        let mut st = db.prepare(&format!(
            "SELECT {AUDIT_COLS} FROM audit_log {w} ORDER BY id DESC LIMIT ?{} OFFSET ?{}",
            n + 1,
            n + 2
        ))?;
        let rows = st.query_map(rusqlite::params_from_iter(args.iter()), audit_row)?.collect::<Result<Vec<_>, _>>()?;
        Ok((rows, total))
    }

    /// Distinct audit actions with how often each occurs, by name.
    pub fn audit_actions(&self) -> anyhow::Result<Vec<(String, i64)>> {
        let db = self.db.lock().unwrap();
        let mut st = db.prepare("SELECT action, COUNT(*) FROM audit_log GROUP BY action ORDER BY action")?;
        let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    // Used by tests; the API pages through audit_page.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn audit_recent(&self, limit: i64) -> anyhow::Result<Vec<AuditEntry>> {
        let db = self.db.lock().unwrap();
        let mut st = db.prepare(&format!("SELECT {AUDIT_COLS} FROM audit_log ORDER BY id DESC LIMIT ?1"))?;
        let rows = st.query_map([limit], audit_row)?.collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }
}

const USER_SELECT: &str =
    "SELECT username, password_hash, role, disabled, locked_until_ms, created_ms, expires_ms FROM user";

/// `Store::user` on a connection the caller holds (inside its transaction).
pub(crate) fn user_in(db: &Connection, username: &str) -> rusqlite::Result<Option<User>> {
    db.query_row(&format!("{USER_SELECT} WHERE username=?1"), [username], user_row).optional()
}

/// Writes a fresh one-time password setup token (32 bytes of entropy, stored hashed) on a
/// connection the caller holds, and revokes the user's unused earlier ones. Returns the token and
/// its expiry. The caller checks who may invite this user in the same transaction.
pub(crate) fn insert_password_invite(
    db: &Connection,
    username: &str,
    created_by: &str,
    ttl_ms: i64,
    now: i64,
) -> rusqlite::Result<(String, i64)> {
    let raw = crate::auth::token(32);
    let hash = crate::auth::token_hash(&raw);
    let expires_ms = now + ttl_ms.max(60_000);
    db.execute("DELETE FROM password_invite WHERE username=?1 AND used_ms=0", [username])?;
    db.execute(
        "INSERT INTO password_invite (token_hash, username, created_by, created_ms, expires_ms, used_ms)
         VALUES (?1,?2,?3,?4,?5,0)",
        params![hash, username, created_by, now, expires_ms],
    )?;
    Ok((raw, expires_ms))
}

/// Drops the unused password invites of every account holding `role`: each was allowed by what the
/// role could do then. Callers run it in the transaction that changes the role.
pub(crate) fn revoke_invites_of_role(db: &Connection, role: &str) -> rusqlite::Result<usize> {
    db.execute(
        "DELETE FROM password_invite WHERE used_ms=0 AND username IN
           (SELECT username FROM user WHERE instr(',' || replace(role, ' ', '') || ',', ',' || ?1 || ',') > 0)",
        [role],
    )
}

/// Writes an audit entry on a connection the caller holds, so a transaction keeps it with what it records.
/// An end time as configuration changes show it: "no end", or local date and time.
pub fn fmt_end(ms: i64) -> String {
    if ms == 0 {
        return "no end".into();
    }
    chrono::DateTime::from_timestamp_millis(ms)
        .map(|d| d.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M").to_string())
        .unwrap_or_default()
}

pub use virca_proto::change::field_diff;

const AUDIT_COLS: &str = "id, at_ms, actor, action, target, detail, old_value, new_value, secret";

/// The key a configuration change reads as in Settings history: a setting's own key, or
/// `<kind>.<name>` (vpilot.second, user.kim, token.ops_ai, role.ai-operator).
pub const CONFIG_KEY: &str = "(CASE WHEN action='setting.change' THEN target
  WHEN action LIKE 'mcp.token.%' THEN 'token.' || target
  ELSE substr(action, 1, instr(action, '.')) || target END)";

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

/// One configuration change as an audit row: old -> new, or only "changed" for a secret, whose
/// values are never stored. `old` None: it did not exist before.
#[allow(clippy::too_many_arguments)]
pub(crate) fn audit_change_in(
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
        "INSERT INTO audit_log (at_ms, actor, action, target, detail, old_value, new_value, secret) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
        params![now, actor, action, target, detail, o, n, secret as i64],
    )?;
    Ok(())
}

pub(crate) fn audit_in(
    db: &Connection,
    actor: &str,
    action: &str,
    target: &str,
    detail: &str,
    now: i64,
) -> rusqlite::Result<()> {
    db.execute(
        "INSERT INTO audit_log (at_ms, actor, action, target, detail) VALUES (?1,?2,?3,?4,?5)",
        params![now, actor, action, target, detail],
    )?;
    Ok(())
}

fn user_row(r: &rusqlite::Row) -> rusqlite::Result<User> {
    let password_hash: String = r.get(1)?;
    let invited = password_hash == INVITED_PASSWORD_SENTINEL;
    Ok(User {
        username: r.get(0)?,
        password_hash,
        role: r.get(2)?,
        disabled: r.get(3)?,
        locked_until_ms: r.get(4)?,
        created_ms: r.get(5)?,
        expires_ms: r.get(6)?,
        invited,
    })
}

const SELECT: &str =
    "SELECT virca_id, hostname, os_type, os_name, os_version, os_arch, version, action_group, tags, cores,
    state, hb_interval_sec, started_ms, last_seen_ms, system_cpu, self_cpu, config_version, applied_version,
    lib_digest, lib_state, hb_target_sec, run_user FROM host";

fn row(r: &rusqlite::Row) -> rusqlite::Result<Host> {
    Ok(Host {
        virca_id: r.get(0)?,
        hostname: r.get(1)?,
        os_type: r.get(2)?,
        os_name: r.get(3)?,
        os_version: r.get(4)?,
        os_arch: r.get(5)?,
        version: r.get(6)?,
        action_group: r.get(7)?,
        tags: split_tags(r.get(8)?),
        cores: r.get(9)?,
        state: r.get(10)?,
        hb_interval_sec: r.get(11)?,
        started_ms: r.get(12)?,
        last_seen_ms: r.get(13)?,
        system_cpu: r.get(14)?,
        self_cpu: r.get(15)?,
        config_version: r.get(16)?,
        applied_version: r.get(17)?,
        lib_digest: r.get(18)?,
        lib_state: r.get(19)?,
        hb_target_sec: r.get(20)?,
        run_user: r.get(21)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hello() -> Hello {
        Hello {
            virca_id: "id-1".into(),
            version: "0.1.0".into(),
            hostname: "db-01".into(),
            os_type: "linux".into(),
            os_name: "ubuntu".into(),
            os_version: "24.04".into(),
            os_arch: "amd64".into(),
            action_group: "linux".into(),
            tags: vec!["env:dev".into()],
            fingerprint: String::new(),
            cores: 4,
            heartbeat_interval_sec: 5,
            started_ms: 1,
            run_user: String::new(),
        }
    }

    #[test]
    fn server_owns_group_and_tags_after_first_hello() {
        let s = Store::memory();
        let h = s.upsert_hello(&hello(), "pending", 10).unwrap();
        assert_eq!(h.state, "pending");
        assert_eq!(h.tags, vec!["env:dev"]);
        assert_eq!(s.set_config("id-1", "mysql", &["env:prod".into()], 0).unwrap(), Some(1));
        let mut again = hello();
        again.action_group = "linux".into();
        let h = s.upsert_hello(&again, "accepted", 20).unwrap();
        assert_eq!(h.action_group, "mysql");
        assert_eq!(h.tags, vec!["env:prod"]);
        assert_eq!(h.state, "pending", "state is not reset by a reconnect");
    }

    #[test]
    fn server_heartbeat_interval_applies_once_vgent_confirms() {
        let s = Store::memory();
        s.upsert_hello(&hello(), "accepted", 10).unwrap();
        let v = s.set_config("id-1", "linux", &[], 30).unwrap().unwrap();
        let h = s.get("id-1").unwrap().unwrap();
        assert_eq!((h.hb_target_sec, h.hb_interval_sec), (30, 5), "reported value until vgent applies it");
        s.config_applied("id-1", v).unwrap();
        assert_eq!(s.get("id-1").unwrap().unwrap().hb_interval_sec, 30);
        // 0 hands the interval back to vgent.conf; the next hello reports it.
        s.set_config("id-1", "linux", &[], 0).unwrap();
        assert_eq!(s.upsert_hello(&hello(), "accepted", 20).unwrap().hb_interval_sec, 5);
    }

    #[test]
    fn first_user_only_once_and_lockout() {
        let s = Store::memory();
        assert!(s.create_first_user("admin", "h", 1).unwrap());
        assert!(!s.create_first_user("other", "h", 1).unwrap());
        assert!(!s.login_failed("admin", 3, 1000, 10).unwrap());
        assert!(!s.login_failed("admin", 3, 1000, 10).unwrap());
        assert!(s.login_failed("admin", 3, 1000, 10).unwrap(), "third failure locks");
        assert_eq!(s.user("admin").unwrap().unwrap().locked_until_ms, 1010);
    }

    #[test]
    fn user_change_drops_sessions() {
        let s = Store::memory();
        s.create_first_user("admin", "h", 1).unwrap();
        s.create_session("t1", "admin", "c", 1).unwrap();
        assert!(s.session("t1").unwrap().is_some());
        s.update_user("admin", Some("h2"), None, None).unwrap();
        assert!(s.session("t1").unwrap().is_none());
    }

    #[test]
    fn heartbeat_updates_cpu() {
        let s = Store::memory();
        s.upsert_hello(&hello(), "accepted", 10).unwrap();
        s.heartbeat("id-1", 20, 1.25, 0.01, Some(8)).unwrap();
        let h = s.get("id-1").unwrap().unwrap();
        assert_eq!((h.last_seen_ms, h.system_cpu, h.self_cpu, h.cores), (20, 1.25, 0.01, 8));
    }
}
