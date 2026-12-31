// SPDX-License-Identifier: AGPL-3.0-only

//! Data retention: one explicit sweep (at startup after a short delay, then once a day) that
//! deletes finished runs older than `run.keep.days` with their files, decided approvals nothing
//! kept refers to, and `audit_log` rows older than `audit.keep.days`. Nothing else deletes these.
//! Both day counts are runtime settings (Settings > General, `setting` table) read at each sweep.
//!
//! Rows go in batches of BATCH per transaction with a short pause between batches so the main.db
//! lock is never held long; files are removed after their rows commit (missing files are fine).
//! A sweep stops after MAX_BATCHES batches per table and the rest waits for the next sweep.

use crate::api::{err, ApiResult};
use crate::api_ops::Principal;
use crate::registry::State;
use axum::http::StatusCode;
use rusqlite::params;
use serde_json::{json, Value};
use std::sync::Arc;

const DAY_MS: i64 = 86_400_000;
const BATCH: usize = 500;
const MAX_BATCHES: usize = 40;
const PAUSE_MS: u64 = 50;
const STARTUP_DELAY_MS: u64 = 60_000;
const EVERY_MS: u64 = DAY_MS as u64;

pub const RUN_KEEP_KEY: &str = "run.keep.days";
pub const AUDIT_KEEP_KEY: &str = "audit.keep.days";
/// Days a revoked MCP token row is kept; unset = the audit keep days (read at sweep time).
pub const TOKEN_KEEP_KEY: &str = "token.revoked.keep.days";
const LAST_SWEEP_KEY: &str = "retention.last_sweep";
const RUN_KEEP_DEFAULT: i64 = 90;
const AUDIT_KEEP_DEFAULT: i64 = 365;
const KEEP_MAX: i64 = 3650;

fn keep_days(s: &State, key: &str, default: i64) -> i64 {
    s.store.setting(key).ok().flatten().and_then(|v| v.parse::<i64>().ok()).unwrap_or(default)
}

/// Days finished runs are kept (0 = keep all).
pub fn run_keep_days(s: &State) -> i64 {
    keep_days(s, RUN_KEEP_KEY, RUN_KEEP_DEFAULT)
}

/// Days audit_log rows are kept (0 = keep all).
pub fn audit_keep_days(s: &State) -> i64 {
    keep_days(s, AUDIT_KEEP_KEY, AUDIT_KEEP_DEFAULT)
}

/// Days revoked MCP tokens are kept (0 = keep all); unset follows `audit.keep.days`.
pub fn token_keep_days(s: &State) -> i64 {
    s.store
        .setting(TOKEN_KEEP_KEY)
        .ok()
        .flatten()
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or_else(|| audit_keep_days(s))
}

/// Whether `token.revoked.keep.days` is set (else it follows the audit keep days).
pub fn token_keep_set(s: &State) -> bool {
    s.store.setting(TOKEN_KEEP_KEY).ok().flatten().is_some_and(|v| v.parse::<i64>().is_ok())
}

/// Sets `token.revoked.keep.days`, or with None follows the audit keep days again (audited).
pub fn set_token_keep_days(s: &State, p: &Principal, d: Option<i64>) -> ApiResult<Value> {
    p.need("settings.manage")?;
    if let Some(d) = d {
        check_keep_days(d)?;
    }
    s.store.set_setting(
        TOKEN_KEEP_KEY,
        &d.map(|d| d.to_string()).unwrap_or_default(),
        &p.who(),
        virca_proto::now_ms(),
    )?;
    Ok(json!(d))
}

/// Deletes revoked MCP tokens revoked more than `token.revoked.keep.days` ago, skipping (and
/// logging) the ones something still refers to. Each deletion is audited `mcp.token.purge`.
pub fn purge_revoked_tokens(s: &State, now: i64) -> (usize, Vec<String>) {
    let days = token_keep_days(s);
    if days <= 0 {
        return (0, vec![]);
    }
    let cut = now - days * DAY_MS;
    let (mut n, mut skipped) = (0, vec![]);
    for t in s
        .store
        .mcp_tokens()
        .unwrap_or_default()
        .into_iter()
        .filter(|t| t.is_revoked() && t.revoked_ms > 0 && t.revoked_ms < cut)
    {
        let refs = crate::mcp::token_refs(s, &t.name);
        if !refs.is_empty() {
            tracing::info!(target: "retention", token = %t.name, refs = %refs.join("; "), "revoked token kept: still referred to");
            skipped.push(t.name);
            continue;
        }
        if s.store.delete_revoked_mcp_token(t.id).unwrap_or(false) {
            s.store.audit("system", "mcp.token.purge", &t.name, &format!("revoked more than {days} days ago"), now);
            n += 1;
        }
    }
    (n, skipped)
}

pub fn check_keep_days(d: i64) -> ApiResult<()> {
    if !(0..=KEEP_MAX).contains(&d) {
        return Err(err(StatusCode::BAD_REQUEST, "days must be 0 (keep forever) to 3650"));
    }
    Ok(())
}

/// The audit log is kept at least this long (or forever, 0), for everyone.
pub const AUDIT_KEEP_MIN: i64 = 30;

pub fn check_audit_keep_days(d: i64) -> ApiResult<()> {
    if d != 0 && d < AUDIT_KEEP_MIN {
        return Err(err(
            StatusCode::BAD_REQUEST,
            format!("the audit log is kept at least {AUDIT_KEEP_MIN} days (or 0, forever)"),
        ));
    }
    Ok(())
}

/// Sets `run.keep.days` or `audit.keep.days` (settings.manage, audited like other General settings).
pub fn set_keep_days(s: &State, p: &Principal, key: &str, d: i64) -> ApiResult<Value> {
    p.need("settings.manage")?;
    check_keep_days(d)?;
    if key == AUDIT_KEEP_KEY {
        check_audit_keep_days(d)?;
        // How long the record of everyone's actions is kept is an admin's decision.
        if !p.perms.is_admin() {
            return Err(err(StatusCode::FORBIDDEN, "how long the audit log is kept is changed only by an admin"));
        }
    }
    let now = virca_proto::now_ms();
    s.store.set_setting(key, &d.to_string(), &p.who(), now)?;
    Ok(json!(d))
}

/// The last sweep's time and counts, or null before the first sweep.
pub fn last_sweep(s: &State) -> Value {
    s.store.setting(LAST_SWEEP_KEY).ok().flatten().and_then(|v| serde_json::from_str(&v).ok()).unwrap_or(Value::Null)
}

/// Statuses after which a run never changes again; every other status is kept.
const BOOK_DONE: &str = "('completed','failed','canceled','timeout','rejected')";
const RUN_DONE: &str = "('completed','failed','canceled','timeout')";

#[derive(Debug, Default, PartialEq)]
pub struct Swept {
    pub book_runs: usize,
    pub flow_runs: usize,
    pub page_runs: usize,
    pub approvals: usize,
    pub audit: usize,
    pub files: usize,
    pub bytes: u64,
    /// Revoked MCP tokens deleted, and the names kept because something still refers to them.
    pub tokens: usize,
    pub tokens_kept: Vec<String>,
}

impl Swept {
    fn any(&self) -> bool {
        self.book_runs + self.flow_runs + self.page_runs + self.approvals + self.audit + self.tokens > 0
    }
}

pub fn spawn(s: Arc<State>) {
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(STARTUP_DELAY_MS)).await;
        loop {
            let st = s.clone();
            let _ = tokio::task::spawn_blocking(move || sweep(&st, virca_proto::now_ms(), BATCH)).await;
            tokio::time::sleep(std::time::Duration::from_millis(EVERY_MS)).await;
        }
    });
}

/// What approvals hold on to, as common table expressions: `refs` pairs each approval with each run
/// it started (its target rows, and the comma separated `target` of older requests); `live` lists
/// approvals that are undecided or starting, have a run still open, or have a request waiting on
/// them; `held` is every run of those, finished ones included, so a wait can report them all.
const APPROVAL_HOLDS: &str = "
    refs(approval_id, run) AS (
        SELECT approval_id, target_id FROM approval_target WHERE target_id<>''
        UNION
        SELECT a.id, j.value FROM approval a, json_each('[\"' || replace(a.target, ',', '\",\"') || '\"]') j
        WHERE a.target<>''),
    live(id) AS (
        SELECT id FROM approval WHERE status IN ('pending','approved_starting')
        UNION SELECT substr(waiting_on, 10) FROM ask WHERE status='waiting' AND waiting_on LIKE 'approval:%'
        UNION SELECT approval_id FROM refs
              WHERE run IN (SELECT br_exid FROM execution WHERE status IN ('sent','running'))
                 OR run IN (SELECT fw_exid FROM flow_run WHERE status='running')),
    held(run) AS (SELECT run FROM refs WHERE approval_id IN (SELECT id FROM live))";

/// One retention sweep. `batch` is the rows per transaction (BATCH outside tests).
pub fn sweep(s: &State, now: i64, batch: usize) -> Swept {
    let mut out = Swept::default();
    let run_days = run_keep_days(s);
    if run_days > 0 {
        let cut = now - run_days * DAY_MS;
        // Flow runs first: their book runs are protected only while the flow run is kept.
        let flow_sql = format!(
            "WITH {APPROVAL_HOLDS}
             SELECT fw_exid FROM flow_run f WHERE status IN {RUN_DONE}
               AND (CASE WHEN ended_ms>0 THEN ended_ms ELSE created_ms END) < ?1
               AND fw_exid NOT IN (SELECT run FROM held)
               AND NOT EXISTS (SELECT 1 FROM execution e WHERE e.fw_exid=f.fw_exid AND e.status NOT IN {BOOK_DONE})
             LIMIT ?2"
        );
        out.flow_runs = delete_rows(
            s,
            &flow_sql,
            "DELETE FROM flow_run WHERE fw_exid=?1",
            cut,
            batch,
            |id| vec![crate::ids::flow_run_journal(&s.data_dir, id), crate::ids::flow_run_vars(&s.data_dir, id)],
            Some(crate::runlog::RunKind::Flow),
            &mut out.files,
            &mut out.bytes,
        );
        let book_sql = format!(
            "WITH {APPROVAL_HOLDS}
             SELECT br_exid FROM execution e WHERE status IN {BOOK_DONE}
               AND (CASE WHEN ended_ms>0 THEN ended_ms ELSE created_ms END) < ?1
               AND (fw_exid='' OR NOT EXISTS (SELECT 1 FROM flow_run f WHERE f.fw_exid=e.fw_exid))
               AND br_exid NOT IN (SELECT run FROM held)
             LIMIT ?2"
        );
        out.book_runs = delete_rows(
            s,
            &book_sql,
            "DELETE FROM execution WHERE br_exid=?1",
            cut,
            batch,
            |_| Vec::new(),
            Some(crate::runlog::RunKind::Book),
            &mut out.files,
            &mut out.bytes,
        );
        let page_sql = format!(
            "SELECT pg_exid FROM page_run WHERE status IN {RUN_DONE}
               AND (CASE WHEN ended_ms>0 THEN ended_ms ELSE created_ms END) < ?1 LIMIT ?2"
        );
        out.page_runs = delete_rows(
            s,
            &page_sql,
            "DELETE FROM page_run WHERE pg_exid=?1",
            cut,
            batch,
            |id| vec![crate::ids::page_run_doc(&s.data_dir, id)],
            Some(crate::runlog::RunKind::Page),
            &mut out.files,
            &mut out.bytes,
        );
        // Decided approvals whose runs are all gone (or never started) and that nothing waits on; one
        // still pointing at a kept run stays so the run keeps its approval record.
        let appr_sql = format!(
            "WITH {APPROVAL_HOLDS}
             SELECT id FROM approval a WHERE id NOT IN (SELECT id FROM live)
               AND (CASE WHEN decided_ms>0 THEN decided_ms ELSE created_ms END) < ?1
               AND id NOT IN (SELECT approval_id FROM refs
                              WHERE run IN (SELECT br_exid FROM execution) OR run IN (SELECT fw_exid FROM flow_run))
             LIMIT ?2"
        );
        out.approvals = delete_rows(
            s,
            &appr_sql,
            "DELETE FROM approval WHERE id=?1",
            cut,
            batch,
            |_| vec![],
            None,
            &mut out.files,
            &mut out.bytes,
        );
    }
    let (tokens, kept) = purge_revoked_tokens(s, now);
    out.tokens = tokens;
    out.tokens_kept = kept;
    let audit_days = audit_keep_days(s);
    let audit_cut = now - audit_days * DAY_MS;
    let audit_due = audit_days > 0 && {
        let db = s.store.db.lock().unwrap();
        db.query_row("SELECT EXISTS (SELECT 1 FROM audit_log WHERE at_ms < ?1)", [audit_cut], |r| r.get::<_, bool>(0))
            .unwrap_or(false)
    };
    if out.any() || audit_due {
        // Written before audit rows are deleted, and dated now, so this sweep never removes it.
        let detail = format!(
            "book_runs={} flow_runs={} page_runs={} approvals={} files={} bytes={}{}",
            out.book_runs,
            out.flow_runs,
            out.page_runs,
            out.approvals,
            out.files,
            out.bytes,
            if audit_due { format!(" audit_before={audit_cut}") } else { String::new() }
        );
        s.store.audit("system", "retention.sweep", "", &detail, now);
    }
    if audit_due {
        let mut ids = 0usize;
        for i in 0..MAX_BATCHES {
            let n = {
                let db = s.store.db.lock().unwrap();
                db.execute(
                    "DELETE FROM audit_log WHERE id IN (SELECT id FROM audit_log WHERE at_ms < ?1 LIMIT ?2)",
                    params![audit_cut, batch as i64],
                )
                .unwrap_or(0)
            };
            ids += n;
            if n < batch {
                break;
            }
            if i + 1 < MAX_BATCHES {
                std::thread::sleep(std::time::Duration::from_millis(PAUSE_MS));
            }
        }
        out.audit = ids;
    }
    if out.any() {
        tracing::info!(
            target: "retention",
            run_keep_days = run_days, audit_keep_days = audit_days,
            book_runs = out.book_runs, flow_runs = out.flow_runs, page_runs = out.page_runs,
            approvals = out.approvals, audit = out.audit, files = out.files, bytes = out.bytes,
            "retention sweep deleted old data"
        );
    } else {
        tracing::info!(target: "retention", run_keep_days = run_days, audit_keep_days = audit_days, "retention sweep: nothing to delete");
    }
    let last = json!({
        "ms": now, "run_keep_days": run_days, "audit_keep_days": audit_days,
        "book_runs": out.book_runs, "flow_runs": out.flow_runs, "page_runs": out.page_runs,
        "approvals": out.approvals, "audit": out.audit, "files": out.files, "bytes": out.bytes,
        "tokens": out.tokens, "tokens_kept": out.tokens_kept,
    });
    let _ = s.store.set_setting(LAST_SWEEP_KEY, &last.to_string(), "system", now);
    out
}

/// Deletes the rows `select` picks (params: cutoff, limit) in batches, then their files.
#[allow(clippy::too_many_arguments)]
fn delete_rows(
    s: &State,
    select: &str,
    delete: &str,
    cut: i64,
    batch: usize,
    files_of: impl Fn(&str) -> Vec<std::path::PathBuf>,
    log: Option<crate::runlog::RunKind>,
    files: &mut usize,
    bytes: &mut u64,
) -> usize {
    let mut total = 0;
    for i in 0..MAX_BATCHES {
        let ids: Vec<String> = {
            let mut db = s.store.db.lock().unwrap();
            let r = (|| -> rusqlite::Result<Vec<String>> {
                let tx = db.transaction()?;
                let ids = {
                    let mut st = tx.prepare(select)?;
                    let v =
                        st.query_map(params![cut, batch as i64], |r| r.get(0))?.collect::<Result<Vec<String>, _>>()?;
                    v
                };
                {
                    let mut del = tx.prepare(delete)?;
                    for id in &ids {
                        del.execute([id])?;
                    }
                }
                tx.commit()?;
                Ok(ids)
            })();
            match r {
                Ok(v) => v,
                Err(e) => {
                    tracing::warn!(target: "retention", error = %e, "retention batch failed");
                    break;
                }
            }
        };
        for id in &ids {
            if let Some(kind) = log {
                if let Err(e) = crate::runlog::delete_run(s, kind, id) {
                    tracing::warn!(target: "retention", run = %id, error = %e, "run log not deleted");
                }
            }
            for p in files_of(id) {
                if let Ok(m) = std::fs::metadata(&p) {
                    if std::fs::remove_file(&p).is_ok() {
                        *files += 1;
                        *bytes += m.len();
                    }
                }
            }
        }
        total += ids.len();
        if ids.len() < batch {
            break;
        }
        if i + 1 < MAX_BATCHES {
            std::thread::sleep(std::time::Duration::from_millis(PAUSE_MS));
        }
    }
    total
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state(run_days: i64, audit_days: i64) -> (State, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("vserv-ret-{}", uuid::Uuid::new_v4()));
        for d in [crate::ids::book_runs_dir(&dir), crate::ids::flow_runs_dir(&dir), crate::ids::page_runs_dir(&dir)] {
            std::fs::create_dir_all(d).unwrap();
        }
        let mut st = State::for_test();
        st.data_dir = dir.clone();
        st.store.set_setting(RUN_KEEP_KEY, &run_days.to_string(), "t", 0).unwrap();
        st.store.set_setting(AUDIT_KEEP_KEY, &audit_days.to_string(), "t", 0).unwrap();
        // Those writes are audited; start each test with an empty audit log.
        st.store.db.lock().unwrap().execute("DELETE FROM audit_log", []).unwrap();
        (st, dir)
    }

    fn sql(s: &State, q: &str, p: impl rusqlite::Params) {
        s.store.db.lock().unwrap().execute(q, p).unwrap();
    }

    fn count(s: &State, q: &str) -> i64 {
        s.store.db.lock().unwrap().query_row(q, [], |r| r.get(0)).unwrap()
    }

    fn book(s: &State, id: &str, status: &str, ended: i64, fw: &str) {
        sql(
            s,
            "INSERT INTO execution (br_exid, book, version, host_id, status, requester, created_ms, ended_ms, fw_exid)
                VALUES (?1,'b',1,'h',?2,'u',?3,?3,?4)",
            params![id, status, ended, fw],
        );
        crate::runlog::append(
            s,
            crate::runlog::RunKind::Book,
            id,
            &serde_json::json!({"time_ms": 1, "kind": "log", "text": "x"}),
        );
    }

    fn flow(s: &State, id: &str, status: &str, ended: i64) {
        sql(
            s,
            "INSERT INTO flow_run (fw_exid, name, version, status, requester, created_ms, ended_ms)
                VALUES (?1,'f',1,?2,'u',?3,?3)",
            params![id, status, ended],
        );
        crate::runlog::append(
            s,
            crate::runlog::RunKind::Flow,
            id,
            &serde_json::json!({"time_ms": 1, "kind": "log", "text": "x"}),
        );
        std::fs::write(crate::ids::flow_run_journal(&s.data_dir, id), "{}\n").unwrap();
    }

    fn page(s: &State, id: &str, status: &str, ended: i64) {
        sql(
            s,
            "INSERT INTO page_run (pg_exid, name, version, sha256, requester, via, status, created_ms, ended_ms)
                VALUES (?1,'p',1,'x','u','web',?2,?3,?3)",
            params![id, status, ended],
        );
        std::fs::write(crate::ids::page_run_doc(&s.data_dir, id), "# r\n").unwrap();
        crate::runlog::append(
            s,
            crate::runlog::RunKind::Page,
            id,
            &serde_json::json!({"time_ms": 1, "kind": "log", "text": "x"}),
        );
    }

    fn approval(s: &State, id: &str, status: &str, at: i64, target: &str) {
        sql(s, "INSERT INTO approval (id, kind, name, version, severity, requester, via, status, created_ms, decided_ms, target)
                VALUES (?1,'book','b',1,'high','u','web',?2,?3,?3,?4)", params![id, status, at, target]);
    }

    #[test]
    fn an_approval_with_a_run_open_or_waited_on_keeps_itself_and_every_run_it_started() {
        let (s, _dir) = state(90, 365);
        let now = 1_000 * DAY_MS;
        let old = now - 100 * DAY_MS;
        let target = |host: &str, run: &str| {
            sql(
                &s,
                "INSERT INTO approval_target (approval_id, host_id, target_id, state) VALUES ('a_two',?1,?2,'started')",
                [host, run],
            )
        };
        // Two hosts: one run ended, one still going.
        approval(&s, "a_two", "approved", old, "b3,b4");
        book(&s, "b3", "completed", old, "");
        book(&s, "b4", "running", old, "");
        target("h3", "b3");
        target("h4", "b4");
        // An older request without target rows.
        approval(&s, "a_old", "approved", old, "b5,b6");
        book(&s, "b5", "completed", old, "");
        book(&s, "b6", "sent", old, "");
        // Everything ended, but a request still waits to hear about it.
        approval(&s, "a_waited", "approved", old, "f7");
        flow(&s, "f7", "completed", old);
        sql(
            &s,
            "INSERT INTO ask (source, requester, text, status, waiting_on, created_ms, last_ms)
                VALUES ('web','u','t','waiting','approval:a_waited',1,1)",
            [],
        );

        let r = sweep(&s, now, BATCH);
        assert_eq!((r.book_runs, r.flow_runs, r.approvals), (0, 0, 0), "{r:?}");
        assert_eq!(count(&s, "SELECT COUNT(*) FROM approval_target"), 2);

        // All ended and nobody waits: all of it goes.
        sql(&s, "UPDATE execution SET status='completed' WHERE br_exid IN ('b4','b6')", []);
        sql(&s, "UPDATE ask SET status='done', waiting_on=''", []);
        let r = sweep(&s, now, BATCH);
        assert_eq!((r.book_runs, r.flow_runs, r.approvals), (4, 1, 3), "{r:?}");
        assert_eq!(count(&s, "SELECT COUNT(*) FROM approval_target"), 0, "deleted with their approval");
    }

    #[test]
    fn sweep_deletes_old_finished_runs_and_keeps_the_rest() {
        let (s, dir) = state(90, 365);
        let now = 1_000 * DAY_MS;
        let old = now - 100 * DAY_MS;
        let recent = now - 10 * DAY_MS;
        book(&s, "b_old", "completed", old, "");
        book(&s, "b_recent", "failed", recent, "");
        book(&s, "b_open", "running", old, "");
        book(&s, "b_pending_appr", "completed", old, "");
        approval(&s, "a_pending", "pending", old, "b_pending_appr");
        flow(&s, "f_old", "completed", old);
        book(&s, "b_of_f_old", "completed", old, "f_old");
        flow(&s, "f_recent", "completed", recent);
        book(&s, "b_of_f_recent", "completed", old, "f_recent");
        flow(&s, "f_running", "running", old);
        book(&s, "b_of_f_running", "completed", old, "f_running");
        page(&s, "p_old", "completed", old);
        page(&s, "p_running", "running", old);
        approval(&s, "a_gone", "approved", old, "b_old");
        approval(&s, "a_kept_target", "approved", old, "b_recent");
        approval(&s, "a_never_started", "rejected", old, "");
        approval(&s, "a_starting", "approved_starting", old, "");
        sql(&s, "INSERT INTO audit_log (at_ms, actor, action) VALUES (?1,'u','x')", [now - 400 * DAY_MS]);
        sql(&s, "INSERT INTO audit_log (at_ms, actor, action) VALUES (?1,'u','y')", [now - DAY_MS]);

        let r = sweep(&s, now, BATCH);
        assert_eq!((r.book_runs, r.flow_runs, r.page_runs, r.approvals, r.audit), (2, 1, 1, 2, 1), "{r:?}");
        let books = count(&s, "SELECT COUNT(*) FROM execution");
        assert_eq!(books, 5);
        assert_eq!(count(&s, "SELECT COUNT(*) FROM execution WHERE br_exid IN ('b_old','b_of_f_old')"), 0);
        assert_eq!(count(&s, "SELECT COUNT(*) FROM flow_run"), 2);
        assert_eq!(count(&s, "SELECT COUNT(*) FROM page_run"), 1);
        assert_eq!(
            count(&s, "SELECT COUNT(*) FROM approval WHERE id IN ('a_pending','a_kept_target','a_starting')"),
            3
        );
        let has_log = |k, id| crate::runlog::count(&s, k, id) > 0;
        assert!(!has_log(crate::runlog::RunKind::Book, "b_old"));
        assert!(!crate::ids::flow_run_journal(&dir, "f_old").exists());
        assert!(!crate::ids::page_run_doc(&dir, "p_old").exists());
        assert!(!has_log(crate::runlog::RunKind::Page, "p_old"));
        assert!(!has_log(crate::runlog::RunKind::Flow, "f_old"));
        assert!(has_log(crate::runlog::RunKind::Book, "b_recent"));
        assert_eq!(r.files, 1 + 1, "flow journal and page document; logs are rows now");
        assert!(r.bytes > 0);
        assert_eq!(count(&s, "SELECT COUNT(*) FROM audit_log WHERE action='retention.sweep'"), 1);
        assert_eq!(count(&s, "SELECT COUNT(*) FROM audit_log WHERE action='x'"), 0);
        // A second sweep finds nothing and writes no audit entry.
        assert_eq!(sweep(&s, now, BATCH), Swept::default());
        assert_eq!(count(&s, "SELECT COUNT(*) FROM audit_log WHERE action='retention.sweep'"), 1);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn zero_keeps_everything() {
        let (s, dir) = state(0, 0);
        let now = 1_000 * DAY_MS;
        book(&s, "b", "completed", 1, "");
        page(&s, "p", "completed", 1);
        sql(&s, "INSERT INTO audit_log (at_ms, actor, action) VALUES (1,'u','x')", []);
        assert_eq!(sweep(&s, now, BATCH), Swept::default());
        assert_eq!(count(&s, "SELECT COUNT(*) FROM execution") + count(&s, "SELECT COUNT(*) FROM page_run"), 2);
        assert_eq!(count(&s, "SELECT COUNT(*) FROM audit_log"), 1);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn batches_cover_more_rows_than_one_batch() {
        let (s, dir) = state(1, 1);
        let now = 1_000 * DAY_MS;
        for i in 0..23 {
            book(&s, &format!("b{i}"), "completed", 1, "");
            sql(&s, "INSERT INTO audit_log (at_ms, actor, action) VALUES (1,'u','x')", []);
        }
        let r = sweep(&s, now, 5);
        assert_eq!((r.book_runs, r.audit, r.files), (23, 23, 0), "run logs are rows, not files");
        assert!((0..23).all(|i| crate::runlog::count(&s, crate::runlog::RunKind::Book, &format!("b{i}")) == 0));
        assert_eq!(count(&s, "SELECT COUNT(*) FROM execution"), 0);
        assert_eq!(count(&s, "SELECT COUNT(*) FROM audit_log"), 1); // the sweep's own entry
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn defaults_apply_without_a_setting() {
        let s = State::for_test();
        assert_eq!((run_keep_days(&s), audit_keep_days(&s)), (90, 365));
        assert!(last_sweep(&s).is_null());
    }

    #[test]
    fn set_keep_days_validates_persists_and_audits() {
        let s = State::for_test();
        let admin = Principal::for_test(&s, "root", "admin", false);
        assert_eq!(set_keep_days(&s, &admin, RUN_KEEP_KEY, 30).unwrap(), json!(30));
        assert_eq!(set_keep_days(&s, &admin, AUDIT_KEEP_KEY, 0).unwrap(), json!(0));
        assert_eq!((run_keep_days(&s), audit_keep_days(&s)), (30, 0));
        for bad in [-1, 3651] {
            assert_eq!(set_keep_days(&s, &admin, RUN_KEEP_KEY, bad).unwrap_err().0, StatusCode::BAD_REQUEST);
        }
        assert_eq!(run_keep_days(&s), 30);
        assert_eq!(
            count(&s, "SELECT COUNT(*) FROM audit_log WHERE action='setting.change' AND target='run.keep.days' AND new_value='30'"),
            1
        );
    }

    #[test]
    fn set_keep_days_needs_settings_manage() {
        let s = State::for_test();
        let op = Principal::for_test(&s, "kim", "operator", false);
        assert_eq!(set_keep_days(&s, &op, RUN_KEEP_KEY, 30).unwrap_err().0, StatusCode::FORBIDDEN);
        assert_eq!(run_keep_days(&s), 90);
    }

    #[test]
    fn sweep_reads_the_current_setting_and_records_the_result() {
        let (s, dir) = state(0, 0);
        let now = 1_000 * DAY_MS;
        book(&s, "b", "completed", now - 20 * DAY_MS, "");
        assert_eq!(sweep(&s, now, BATCH).book_runs, 0);
        s.store.set_setting(RUN_KEEP_KEY, "10", "t", 0).unwrap();
        assert_eq!(sweep(&s, now, BATCH).book_runs, 1);
        let last = last_sweep(&s);
        assert_eq!(
            (last["ms"].as_i64(), last["run_keep_days"].as_i64(), last["book_runs"].as_i64()),
            (Some(now), Some(10), Some(1))
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn revoked_tokens_are_purged_after_the_keep_days_unless_something_refers_to_them() {
        let s = State::for_test();
        let now = virca_proto::now_ms();
        for n in ["old_free", "old_chained", "new_rev", "active"] {
            s.store.add_mcp_token(n, &format!("h-{n}"), "operator", "boss", 1).unwrap();
        }
        let id = |n: &str| s.store.mcp_tokens().unwrap().into_iter().find(|t| t.name == n).unwrap().id;
        for n in ["old_free", "old_chained", "new_rev"] {
            s.store.revoke_mcp_token(id(n)).unwrap();
        }
        // Revoked 400 days ago (the default follows audit.keep.days = 365) except new_rev.
        s.store
            .db
            .lock()
            .unwrap()
            .execute(
                "UPDATE mcp_token SET revoked_ms=?1 WHERE name IN ('old_free','old_chained')",
                [now - 400 * DAY_MS],
            )
            .unwrap();
        s.store.set_approvers("mcp:old_chained", &["boss".to_string()], "boss", 1).unwrap();
        assert_eq!(token_keep_days(&s), 365, "unset follows the audit keep days");
        let (n, kept) = purge_revoked_tokens(&s, now);
        assert_eq!((n, kept), (1, vec!["old_chained".to_string()]));
        let names: Vec<String> = s.store.mcp_tokens().unwrap().into_iter().map(|t| t.name).collect();
        assert!(
            !names.contains(&"old_free".into())
                && names.contains(&"old_chained".into())
                && names.contains(&"new_rev".into())
        );
        assert!(s
            .store
            .audit_recent(10)
            .unwrap()
            .iter()
            .any(|e| e.action == "mcp.token.purge" && e.target == "old_free" && e.actor == "system"));
        // 0 keeps all.
        let admin = Principal::for_test(&s, "boss", "admin", false);
        set_token_keep_days(&s, &admin, Some(0)).unwrap();
        s.store.set_approvers("mcp:old_chained", &[], "boss", 1).unwrap();
        assert_eq!(purge_revoked_tokens(&s, now).0, 0);
        // A manual delete: refused for an active or a referenced token, audited when done.
        let p = s.store.perms_of("admin");
        assert_eq!(crate::mcp::delete_token(&s, "boss", &p, id("active")).unwrap_err().0, StatusCode::CONFLICT);
        s.store.set_approvers("kim", &["mcp:new_rev".to_string()], "boss", 1).unwrap();
        let e = crate::mcp::delete_token(&s, "boss", &p, id("new_rev")).unwrap_err();
        assert!(e.0 == StatusCode::CONFLICT && e.1.contains("upper approver of kim"), "{}", e.1);
        assert!(crate::mcp::delete_token(&s, "boss", &s.store.perms_of("viewer"), id("old_chained")).is_err());
        crate::mcp::delete_token(&s, "boss", &p, id("old_chained")).unwrap();
        assert!(s
            .store
            .audit_recent(10)
            .unwrap()
            .iter()
            .any(|e| e.action == "mcp.token.delete" && e.target == "old_chained"));
        // None follows the audit keep days again.
        set_token_keep_days(&s, &admin, None).unwrap();
        assert_eq!(token_keep_days(&s), 365);
    }
}
