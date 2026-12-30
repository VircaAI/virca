// SPDX-License-Identifier: AGPL-3.0-only

//! The daily LLM budget ledger (`llm_usage`): one state machine over SQLite. VSERV runs it on its
//! main.db for every VPILOT attached to it ([`BudgetLedger`]), so the day's caps hold across all of
//! them; a VPILOT on its own runs it on pilot.db.
//!
//! A call's row goes `pre_send` (reserved) -> `in_flight` (about to be written to the provider's
//! socket) -> `settled` (billed usage known), `confirmed_unbilled` (never sent, or answered with an
//! HTTP error) or `uncertain` (sent, billing unknown). `settled` counts what was billed against the
//! day; `pre_send`, `in_flight` and `uncertain` count what was reserved.
//!
//! On a shared ledger a VPILOT [`attach`]es before its first paid call: what it spent today on its
//! own pilot.db moves over and its limits are brought along. How a call ended is kept in pilot.db
//! until the ledger takes it ([`flush_outbox`]); no answer waits long for that. A paid outcome the
//! ledger has no row for is set aside there rather than dropped.

use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use virca_ai::{micros_to_usd, BoxFuture, LlmError, Provider, Usage};
use virca_proto::now_ms;

use crate::ai::profiles;
use crate::ai::usage::ReportQuery;
use crate::state::State;

/// The shared ledger's HTTP status for a reservation from a VPILOT it does not count as brought
/// over (registered anew, say): it attaches again and asks once more.
pub const ATTACH_AGAIN: u16 = 428;

/// How long a reservation that was never sent holds budget. Sent ones never time out.
pub const RESERVATION_TTL_MS: i64 = 360_000;

const PRE_SEND: &str = "pre_send";
const IN_FLIGHT: &str = "in_flight";
const SETTLED: &str = "settled";
const UNBILLED: &str = "confirmed_unbilled";
const UNCERTAIN: &str = "uncertain";

pub const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS llm_usage (
  id              INTEGER PRIMARY KEY AUTOINCREMENT,
  day             TEXT NOT NULL,
  consumer        TEXT NOT NULL,
  ref_id          TEXT NOT NULL,
  requester       TEXT NOT NULL,
  provider        TEXT NOT NULL,
  model           TEXT NOT NULL,
  status          TEXT NOT NULL,
  reserved_tokens INTEGER NOT NULL DEFAULT 0,
  reserved_micros INTEGER NOT NULL DEFAULT 0,
  input_tokens    INTEGER NOT NULL DEFAULT 0,
  output_tokens   INTEGER NOT NULL DEFAULT 0,
  cache_read      INTEGER NOT NULL DEFAULT 0,
  cache_write     INTEGER NOT NULL DEFAULT 0,
  actual_micros   INTEGER NOT NULL DEFAULT 0,
  created_ms      INTEGER NOT NULL,
  expires_ms      INTEGER NOT NULL,
  idempotency_key TEXT NOT NULL DEFAULT '',
  vpilot_node     TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS llm_usage_day ON llm_usage(day, status);
CREATE INDEX IF NOT EXISTS llm_usage_ref ON llm_usage(consumer, ref_id);
CREATE TABLE IF NOT EXISTS llm_budget_limit (
  name       TEXT PRIMARY KEY,
  value      INTEGER NOT NULL,
  updated_by TEXT NOT NULL,
  updated_ms INTEGER NOT NULL
);
";

/// pilot.db only: call outcomes the shared ledger has not taken yet.
pub const OUTBOX_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS llm_ledger_outbox (
  key        TEXT PRIMARY KEY,
  outcome    TEXT NOT NULL,
  created_ms INTEGER NOT NULL,
  attempts   INTEGER NOT NULL DEFAULT 0,
  held       INTEGER NOT NULL DEFAULT 0
);
";

/// Tokens a settled `llm_usage` row counts against the daily cap: `Usage::billable_tokens`
/// in SQL (Anthropic reports cache reads and writes apart from `input_tokens`).
pub const BILLABLE_TOKENS_SQL: &str =
    "(input_tokens + output_tokens + CASE WHEN provider='anthropic' THEN cache_read + cache_write ELSE 0 END)";

/// Brings `llm_usage`, new or from an older release, to this shape (pilot.db and VSERV's main.db).
pub fn migrate(db: &Connection) -> rusqlite::Result<()> {
    db.execute_batch(SCHEMA)?;
    for column in ["idempotency_key", "vpilot_node"] {
        if let Err(e) = db.execute(&format!("ALTER TABLE llm_usage ADD COLUMN {column} TEXT NOT NULL DEFAULT ''"), []) {
            if !e.to_string().contains("duplicate column") {
                return Err(e);
            }
        }
    }
    db.execute_batch(
        "CREATE UNIQUE INDEX IF NOT EXISTS llm_usage_key ON llm_usage(idempotency_key) WHERE idempotency_key != '';",
    )?;
    // An older release's reservations: whether they reached the provider is unknown.
    db.execute("UPDATE llm_usage SET status='uncertain' WHERE status='reserved'", [])?;
    Ok(())
}

/// One daily limit as a VPILOT holds it; `explicit` when someone set it there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Limit {
    pub value: u64,
    pub explicit: bool,
}

/// The daily limits (0 tokens or cost: unlimited).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Limits {
    pub max_tokens: Limit,
    pub max_cost_micros: Limit,
    pub schedule_share_pct: Limit,
}

impl Default for Limits {
    fn default() -> Self {
        let built_in = |value| Limit { value, explicit: false };
        Limits {
            max_tokens: built_in(profiles::DEFAULT_DAILY_MAX_TOKENS),
            max_cost_micros: built_in(virca_ai::usd_to_micros(profiles::DEFAULT_DAILY_MAX_COST_USD)),
            schedule_share_pct: built_in(profiles::DEFAULT_DAILY_SCHEDULE_SHARE_PCT),
        }
    }
}

/// This VPILOT's daily limits.
pub fn limits(s: &State) -> Limits {
    let limit = |key, value| Limit { value, explicit: profiles::setting(s, key).is_some() };
    Limits {
        max_tokens: limit(profiles::DAILY_MAX_TOKENS, profiles::daily_max_tokens(s)),
        max_cost_micros: limit(profiles::DAILY_MAX_COST_USD, profiles::daily_max_cost_micros(s)),
        schedule_share_pct: limit(profiles::DAILY_SCHEDULE_SHARE_PCT, profiles::daily_schedule_share_pct(s)),
    }
}

/// Limits to store in the central ledger.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct LimitValues {
    pub max_tokens: Option<u64>,
    pub max_cost_micros: Option<u64>,
    pub schedule_share_pct: Option<u64>,
}

/// The rows of `llm_budget_limit`: the limits the central ledger holds every VPILOT to.
const CENTRAL_MAX_TOKENS: &str = "daily_max_tokens";
const CENTRAL_MAX_COST_MICROS: &str = "daily_max_cost_micros";
const CENTRAL_SHARE_PCT: &str = "daily_schedule_share_pct";

/// A reservation asked of the ledger.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Reservation {
    /// `<node id>.<boot id>.<uuid>`: names the call in every later step.
    pub key: String,
    pub node: String,
    pub consumer: String,
    pub ref_id: String,
    pub requester: String,
    pub provider: Provider,
    pub model: String,
    pub tokens: u64,
    pub micros: u64,
    /// The VPILOT's own limits: used by a ledger that holds none.
    pub limits: Limits,
}

/// How a call ended, as far as billing goes.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Outcome {
    Settled { usage: Usage },
    Unbilled,
    Uncertain,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum LedgerOp {
    Reserve(Reservation),
    /// The request is about to be written to the provider's socket.
    Sent {
        key: String,
    },
    Finish {
        key: String,
        outcome: Outcome,
    },
    /// The VPILOT `node` whose pilot.db is `source` restarted as `boot`: what its earlier runs left
    /// open is closed, except the calls in `keep`, whose outcome is still on its way.
    Recover {
        node: String,
        source: String,
        boot: String,
        #[serde(default)]
        keep: Vec<String>,
    },
    SetLimits {
        values: LimitValues,
        by: String,
        only_missing: bool,
    },
    Status {
        limits: Limits,
    },
    Today {
        limits: Limits,
    },
    UsageRef {
        consumer: String,
        ref_id: String,
    },
    Report(ReportQuery),
    /// The ledger's own calendar day, so every VPILOT's screens split days the same way.
    Day,
    /// What VPILOT `node` recorded in the `source` pilot.db before it shared this ledger; only the
    /// ledger's today is taken, and taking it twice adds nothing.
    Import {
        node: String,
        source: String,
        rows: Vec<LegacyRow>,
    },
    /// Which instance VPILOT `node` is registered as now, for [`LedgerOp::Attached`]: one replaced
    /// while it was attaching is not counted for the new one.
    Registration {
        #[serde(default)]
        node: String,
    },
    /// VPILOT `node`, registered as `instance`, has brought everything over and may spend here.
    Attached {
        node: String,
        #[serde(default)]
        instance: String,
    },
    /// The limits the shared ledger holds itself, as [`LimitValues`].
    StoredLimits,
}

/// One `llm_usage` row of a pilot.db.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LegacyRow {
    pub id: i64,
    pub created_ms: i64,
    pub consumer: String,
    pub ref_id: String,
    pub requester: String,
    pub provider: String,
    pub model: String,
    /// Billed usage is known; else only what was reserved is.
    pub settled: bool,
    pub reserved_tokens: i64,
    pub reserved_micros: i64,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cache_read: i64,
    pub cache_write: i64,
    pub actual_micros: i64,
}

/// Whose database the ledger runs on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// VSERV's main.db: it keeps the limits every VPILOT is held to.
    Central,
    /// pilot.db: the limits are the VPILOT's own settings.
    Local,
}

/// A ledger outside this VPILOT: VSERV's, over HTTP ([`crate::ledger_http::HttpLedger`]) or in this
/// process (VSERV's tests).
pub trait BudgetLedger: Send + Sync {
    fn call<'a>(&'a self, op: LedgerOp) -> BoxFuture<'a, Result<Value, LlmError>>;
}

/// The ledger's calendar day now.
pub fn today_day() -> String {
    chrono::Local::now().format("%Y-%m-%d").to_string()
}

fn broken(what: &str) -> impl Fn(rusqlite::Error) -> LlmError + '_ {
    move |e| LlmError::Protocol(format!("llm_usage {what} failed: {e}"))
}

/// Runs one ledger step on `db`.
pub fn apply(db: &Connection, op: &LedgerOp, role: Role) -> Result<Value, LlmError> {
    match op {
        LedgerOp::Reserve(r) => reserve(db, r, role).map(|()| Value::Null),
        LedgerOp::Sent { key } => sent(db, key).map(|()| Value::Null),
        LedgerOp::Finish { key, outcome } => finish(db, key, outcome),
        LedgerOp::Recover { node, source, boot, keep } => recover(db, node, source, boot, keep).map(|()| Value::Null),
        LedgerOp::SetLimits { values, by, only_missing } => {
            if role == Role::Central {
                set_limits(db, values, by, *only_missing)?;
            }
            Ok(Value::Null)
        }
        LedgerOp::Status { limits } => status(db, &effective(db, limits, role)?),
        LedgerOp::Today { limits } => today(db, &effective(db, limits, role)?),
        LedgerOp::UsageRef { consumer, ref_id } => usage_ref(db, consumer, ref_id),
        LedgerOp::Report(q) => {
            let limits = effective(db, &q.limits, role)?;
            crate::ai::usage::summarize(db, q, &limits, &today_day())
        }
        LedgerOp::Day => Ok(json!(today_day())),
        LedgerOp::Import { node, source, rows } => {
            if role == Role::Central {
                import(db, node, source, rows)?;
            }
            Ok(Value::Null)
        }
        // VSERV's ledger records it, beside the VPILOTs table it is checked against.
        LedgerOp::Registration { .. } | LedgerOp::Attached { .. } => Ok(Value::Null),
        LedgerOp::StoredLimits => stored_limits(db),
    }
}

/// [`LimitValues`] as the ledger holds them, unset where it holds none.
fn stored_limits(db: &Connection) -> Result<Value, LlmError> {
    let one = |key: &str| -> Result<Option<u64>, LlmError> {
        let stored: Option<i64> = db
            .query_row("SELECT value FROM llm_budget_limit WHERE name=?1", [key], |r| r.get(0))
            .optional()
            .map_err(broken("limit read"))?;
        Ok(stored.map(|v| v.max(0) as u64))
    };
    let values = LimitValues {
        max_tokens: one(CENTRAL_MAX_TOKENS)?,
        max_cost_micros: one(CENTRAL_MAX_COST_MICROS)?,
        schedule_share_pct: one(CENTRAL_SHARE_PCT)?,
    };
    Ok(json!(values))
}

/// The calendar day of an instant on this machine.
fn day_of(ms: i64) -> Option<String> {
    chrono::DateTime::from_timestamp_millis(ms).map(|t| t.with_timezone(&chrono::Local).format("%Y-%m-%d").to_string())
}

fn import(db: &Connection, node: &str, source: &str, rows: &[LegacyRow]) -> Result<(), LlmError> {
    let today = today_day();
    transaction(db, || {
        for r in rows.iter().filter(|r| day_of(r.created_ms).is_some_and(|day| day == today)) {
            db.execute(
                "INSERT OR IGNORE INTO llm_usage (day, consumer, ref_id, requester, provider, model, status,
                   reserved_tokens, reserved_micros, input_tokens, output_tokens, cache_read, cache_write,
                   actual_micros, created_ms, expires_ms, idempotency_key, vpilot_node)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?15, ?16, ?17)",
                params![
                    today,
                    r.consumer,
                    r.ref_id,
                    r.requester,
                    r.provider,
                    r.model,
                    if r.settled { SETTLED } else { UNCERTAIN },
                    r.reserved_tokens,
                    r.reserved_micros,
                    r.input_tokens,
                    r.output_tokens,
                    r.cache_read,
                    r.cache_write,
                    r.actual_micros,
                    r.created_ms,
                    format!("legacy.{source}.{}.{}", r.id, r.created_ms),
                    node,
                ],
            )
            .map_err(broken("import"))?;
        }
        Ok(())
    })
}

/// The limits that apply: the central ledger's stored ones, else the caller's.
fn effective(db: &Connection, own: &Limits, role: Role) -> Result<Limits, LlmError> {
    if role == Role::Local {
        return Ok(*own);
    }
    let one = |key: &str, own: Limit| -> Result<Limit, LlmError> {
        let stored: Option<i64> = db
            .query_row("SELECT value FROM llm_budget_limit WHERE name=?1", [key], |r| r.get(0))
            .optional()
            .map_err(broken("limit read"))?;
        Ok(stored.map_or(own, |value| Limit { value: value.max(0) as u64, explicit: true }))
    };
    Ok(Limits {
        max_tokens: one(CENTRAL_MAX_TOKENS, own.max_tokens)?,
        max_cost_micros: one(CENTRAL_MAX_COST_MICROS, own.max_cost_micros)?,
        schedule_share_pct: one(CENTRAL_SHARE_PCT, own.schedule_share_pct)?,
    })
}

/// Marks a limit a VPILOT brought with it, which no person has saved on the shared ledger.
const SEEDED_BY: &str = "(seed) ";

/// A person's save replaces what is there. A limit a VPILOT brings (`seed`) fills a gap or tightens
/// another VPILOT's (0 is unlimited, so the loosest), never a person's: the result does not depend
/// on which VPILOT attached first.
fn store_limit(db: &Connection, name: &str, value: u64, by: &str, seed: bool) -> Result<(), LlmError> {
    let (by, only) = if seed {
        let stricter = format!(
            " WHERE substr(llm_budget_limit.updated_by, 1, {}) = '{SEEDED_BY}' AND excluded.value != 0
              AND (llm_budget_limit.value = 0 OR excluded.value < llm_budget_limit.value)",
            SEEDED_BY.len()
        );
        (format!("{SEEDED_BY}{by}"), stricter)
    } else {
        (by.to_string(), String::new())
    };
    db.execute(
        &format!(
            "INSERT INTO llm_budget_limit (name, value, updated_by, updated_ms) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(name) DO UPDATE SET value=excluded.value, updated_by=excluded.updated_by,
               updated_ms=excluded.updated_ms{only}"
        ),
        params![name, i64::try_from(value).unwrap_or(i64::MAX), by, now_ms()],
    )
    .map_err(broken("limit write"))?;
    Ok(())
}

/// All of a save's limits, or none: a half-saved set could be looser than the old or the new one.
fn set_limits(db: &Connection, v: &LimitValues, by: &str, seed: bool) -> Result<(), LlmError> {
    transaction(db, || {
        for (key, value) in [
            (CENTRAL_MAX_TOKENS, v.max_tokens),
            (CENTRAL_MAX_COST_MICROS, v.max_cost_micros),
            (CENTRAL_SHARE_PCT, v.schedule_share_pct.map(|p| p.clamp(1, 100))),
        ] {
            if let Some(value) = value {
                store_limit(db, key, value, by, seed)?;
            }
        }
        Ok(())
    })
}

/// (tokens, micros) counted against `day`: what was billed, plus what open calls reserved.
pub(crate) fn counted(db: &Connection, day: &str, now: i64, consumer: Option<&str>) -> Result<(u64, u64), LlmError> {
    let sql = format!(
        "SELECT
            COALESCE(SUM(CASE WHEN status='{SETTLED}' THEN {BILLABLE_TOKENS_SQL} ELSE reserved_tokens END), 0),
            COALESCE(SUM(CASE WHEN status='{SETTLED}' THEN actual_micros ELSE reserved_micros END), 0)
         FROM llm_usage
         WHERE day=?1 AND (status IN ('{SETTLED}', '{IN_FLIGHT}', '{UNCERTAIN}')
                           OR (status='{PRE_SEND}' AND expires_ms >= ?2))
           AND (?3 IS NULL OR consumer=?3)"
    );
    let (tokens, micros): (i64, i64) =
        db.query_row(&sql, params![day, now, consumer], |r| Ok((r.get(0)?, r.get(1)?))).map_err(broken("sum"))?;
    Ok((tokens.max(0) as u64, micros.max(0) as u64))
}

/// Runs `work` inside one write transaction.
fn transaction<T>(db: &Connection, work: impl FnOnce() -> Result<T, LlmError>) -> Result<T, LlmError> {
    db.execute_batch("BEGIN IMMEDIATE").map_err(broken("begin"))?;
    let out = work().and_then(|v| db.execute_batch("COMMIT").map_err(broken("commit")).map(|()| v));
    if out.is_err() {
        let _ = db.execute_batch("ROLLBACK");
    }
    out
}

fn expire(db: &Connection, now: i64) -> Result<(), LlmError> {
    db.execute(
        &format!("UPDATE llm_usage SET status='{UNBILLED}' WHERE status='{PRE_SEND}' AND expires_ms < ?1"),
        [now],
    )
    .map_err(broken("expire"))?;
    Ok(())
}

fn reserve(db: &Connection, r: &Reservation, role: Role) -> Result<(), LlmError> {
    const OVER: &str = "daily LLM budget exceeded; resets at 00:00";
    const OVER_SHARE: &str = "daily schedule LLM budget share exceeded; resets at 00:00";
    let day = today_day();
    let now = now_ms();
    transaction(db, || {
        let known: bool = db
            .query_row("SELECT EXISTS(SELECT 1 FROM llm_usage WHERE idempotency_key=?1)", [&r.key], |x| x.get(0))
            .map_err(broken("lookup"))?;
        if known {
            return Ok(());
        }
        expire(db, now)?;
        let limits = effective(db, &r.limits, role)?;
        let (max_tokens, max_cost) = (limits.max_tokens.value, limits.max_cost_micros.value);
        let over = |used: u64, more: u64, max: u64| used.saturating_add(more) > max;
        let (tokens, micros) = counted(db, &day, now, None)?;
        if (max_tokens > 0 && over(tokens, r.tokens, max_tokens)) || (max_cost > 0 && over(micros, r.micros, max_cost))
        {
            return Err(LlmError::BudgetExceeded(OVER.into()));
        }
        if r.consumer == "schedule" {
            let share = limits.schedule_share_pct.value.clamp(1, 100);
            let (tokens, micros) = counted(db, &day, now, Some("schedule"))?;
            if (max_tokens > 0 && over(tokens, r.tokens, max_tokens.saturating_mul(share) / 100))
                || (max_cost > 0 && over(micros, r.micros, max_cost.saturating_mul(share) / 100))
            {
                return Err(LlmError::BudgetExceeded(OVER_SHARE.into()));
            }
        }
        db.execute(
            "INSERT INTO llm_usage (day, consumer, ref_id, requester, provider, model, status, reserved_tokens,
               reserved_micros, created_ms, expires_ms, idempotency_key, vpilot_node)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            params![
                day,
                r.consumer,
                r.ref_id,
                r.requester,
                r.provider.as_str(),
                r.model,
                PRE_SEND,
                r.tokens as i64,
                r.micros as i64,
                now,
                now + RESERVATION_TTL_MS,
                r.key,
                r.node,
            ],
        )
        .map_err(broken("insert"))?;
        Ok(())
    })
}

fn sent(db: &Connection, key: &str) -> Result<(), LlmError> {
    let n = db
        .execute(
            &format!(
                "UPDATE llm_usage SET status='{IN_FLIGHT}' WHERE idempotency_key=?1
                 AND (status='{IN_FLIGHT}' OR (status='{PRE_SEND}' AND expires_ms >= ?2))"
            ),
            params![key, now_ms()],
        )
        .map_err(broken("update"))?;
    if n == 0 {
        return Err(LlmError::Protocol("the budget reservation lapsed; the request was not sent".into()));
    }
    Ok(())
}

/// Records how a call ended and answers the row's status (null: no such call). A settled row is
/// final. `uncertain` (a restart closed it, say) gives way to the call's own final word.
fn finish(db: &Connection, key: &str, outcome: &Outcome) -> Result<Value, LlmError> {
    let close = |status: &str, from: &str| {
        db.execute(
            &format!("UPDATE llm_usage SET status='{status}' WHERE idempotency_key=?1 AND status IN ({from})"),
            [key],
        )
    };
    match outcome {
        Outcome::Settled { usage } => db.execute(
            &format!(
                "UPDATE llm_usage
                 SET status='{SETTLED}', input_tokens=?2, output_tokens=?3, cache_read=?4, cache_write=?5,
                     actual_micros=?6
                 WHERE idempotency_key=?1 AND status != '{SETTLED}'"
            ),
            params![
                key,
                usage.input_tokens as i64,
                usage.output_tokens as i64,
                usage.cache_read_tokens as i64,
                usage.cache_write_tokens as i64,
                usage.cost_micros as i64,
            ],
        ),
        Outcome::Unbilled => close(UNBILLED, &format!("'{PRE_SEND}', '{IN_FLIGHT}', '{UNCERTAIN}'")),
        Outcome::Uncertain => close(UNCERTAIN, &format!("'{PRE_SEND}', '{IN_FLIGHT}'")),
    }
    .map_err(broken("finish"))?;
    let status: Option<String> = db
        .query_row("SELECT status FROM llm_usage WHERE idempotency_key=?1", [key], |r| r.get(0))
        .optional()
        .map_err(broken("finish"))?;
    Ok(json!(status))
}

/// What the ledger's answer to a `Finish` says about the call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Answer {
    /// It holds the outcome, or one that outweighs it.
    Taken,
    /// Its row is still open to it: send it again.
    Open,
    /// It has no row, or a status that is none of its own: it cannot account for the call.
    Unknown,
}

fn judge(outcome: &Outcome, status: &Value) -> Answer {
    match (status.as_str(), outcome) {
        // Nothing outweighs a settled row.
        (Some(SETTLED), _)
        | (Some(UNBILLED), Outcome::Unbilled | Outcome::Uncertain)
        | (Some(UNCERTAIN), Outcome::Uncertain) => Answer::Taken,
        (Some(PRE_SEND | IN_FLIGHT | UNBILLED | UNCERTAIN), _) => Answer::Open,
        // Nothing was spent, so nothing needs a row.
        (None, Outcome::Unbilled) if status.is_null() => Answer::Taken,
        _ => Answer::Unknown,
    }
}

fn recover(db: &Connection, node: &str, source: &str, boot: &str, keep: &[String]) -> Result<(), LlmError> {
    let keep = serde_json::to_string(keep).unwrap_or_else(|_| "[]".into());
    let n = db
        .execute(
            &format!(
                "UPDATE llm_usage SET status = CASE status WHEN '{PRE_SEND}' THEN '{UNBILLED}' ELSE '{UNCERTAIN}' END
                 WHERE vpilot_node=?1 AND status IN ('{PRE_SEND}', '{IN_FLIGHT}')
                   AND substr(idempotency_key, 1, length(?2)) = ?2
                   AND substr(idempotency_key, 1, length(?3)) != ?3
                   AND idempotency_key NOT IN (SELECT value FROM json_each(?4))"
            ),
            params![node, format!("{source}."), format!("{source}.{boot}."), keep],
        )
        .map_err(broken("recover"))?;
    if n > 0 {
        tracing::warn!(target: "boot", count = n, node, "closed LLM budget reservations of an earlier VPILOT run");
    }
    Ok(())
}

fn status(db: &Connection, limits: &Limits) -> Result<Value, LlmError> {
    let (max_tokens, max_cost_micros) = (limits.max_tokens.value, limits.max_cost_micros.value);
    let (used_tokens, used_micros) = counted(db, &today_day(), now_ms(), None)?;
    let tokens_exhausted = max_tokens > 0 && used_tokens >= max_tokens;
    let cost_exhausted = max_cost_micros > 0 && used_micros >= max_cost_micros;
    Ok(json!({
        "used_tokens": used_tokens,
        "used_cost_usd": micros_to_usd(used_micros),
        "daily_max_tokens": max_tokens,
        "daily_max_cost_usd": micros_to_usd(max_cost_micros),
        "remaining_tokens": (max_tokens > 0).then(|| max_tokens.saturating_sub(used_tokens)),
        "remaining_cost_usd": (max_cost_micros > 0).then(|| micros_to_usd(max_cost_micros.saturating_sub(used_micros))),
        "tokens_exhausted": tokens_exhausted,
        "cost_exhausted": cost_exhausted,
        "exhausted": tokens_exhausted || cost_exhausted,
        "reset_at": "00:00",
        "timezone": chrono::Local::now().format("%:z").to_string(),
    }))
}

/// Today's settled calls, and the limits that apply.
fn today(db: &Connection, limits: &Limits) -> Result<Value, LlmError> {
    let (tokens, cost_micros, calls, sched_micros): (i64, i64, i64, i64) = db
        .query_row(
            &format!(
                "SELECT
                    COALESCE(SUM({BILLABLE_TOKENS_SQL}), 0),
                    COALESCE(SUM(actual_micros), 0),
                    COUNT(*),
                    COALESCE(SUM(CASE WHEN consumer='schedule' THEN actual_micros ELSE 0 END), 0)
                 FROM llm_usage
                 WHERE day=?1 AND status='{SETTLED}'"
            ),
            [today_day()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .map_err(broken("sum"))?;
    Ok(json!({
        "usage": {
            "tokens": tokens.max(0) as u64,
            "cost_usd": micros_to_usd(cost_micros.max(0) as u64),
            "calls": calls.max(0) as u64,
            "schedule_cost_usd": micros_to_usd(sched_micros.max(0) as u64),
        },
        "daily_max_tokens": limits.max_tokens.value,
        "daily_max_cost_usd": micros_to_usd(limits.max_cost_micros.value),
        "daily_schedule_share_pct": limits.schedule_share_pct.value,
    }))
}

fn usage_ref(db: &Connection, consumer: &str, ref_id: &str) -> Result<Value, LlmError> {
    let (input, output, cache_read, cache_write, cost_micros, calls): (i64, i64, i64, i64, i64, i64) = db
        .query_row(
            &format!(
                "SELECT
                    COALESCE(SUM(input_tokens), 0),
                    COALESCE(SUM(output_tokens), 0),
                    COALESCE(SUM(cache_read), 0),
                    COALESCE(SUM(cache_write), 0),
                    COALESCE(SUM(actual_micros), 0),
                    COUNT(*)
                 FROM llm_usage
                 WHERE consumer=?1 AND ref_id=?2 AND status='{SETTLED}'"
            ),
            params![consumer, ref_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
        )
        .map_err(broken("sum"))?;
    let input = input.max(0) as u64;
    let output = output.max(0) as u64;
    let cost_micros = cost_micros.max(0) as u64;
    Ok(json!({
        "input_tokens": input,
        "output_tokens": output,
        "total_tokens": input + output,
        "cache_read_tokens": cache_read.max(0) as u64,
        "cache_write_tokens": cache_write.max(0) as u64,
        "cost_micros": cost_micros,
        "cost_usd": micros_to_usd(cost_micros),
        "calls": calls.max(0) as u64,
    }))
}

// ---- this VPILOT's side ---------------------------------------------------------------------

/// Runs `op` on the ledger this VPILOT is attached to.
pub async fn ledger_call(s: &State, op: LedgerOp) -> Result<Value, LlmError> {
    match s.ledger() {
        Some(ledger) => ledger.call(op).await,
        None => apply(&s.store.db.lock().unwrap(), &op, Role::Local),
    }
}

/// Waits for `work` from a blocking thread.
pub(crate) fn drive<F: Future>(work: F) -> F::Output {
    match tokio::runtime::Handle::try_current() {
        Ok(handle) => handle.block_on(work),
        Err(_) => tokio::runtime::Builder::new_current_thread().enable_all().build().expect("runtime").block_on(work),
    }
}

/// Joins the shared ledger, before this VPILOT's first paid call: delivers what was still waiting,
/// closes what an earlier run left open, moves today's spend on pilot.db over, and brings the limits
/// set here. Repeating it changes nothing.
pub async fn attach(s: &State) -> Result<(), LlmError> {
    // Also what was set aside: the ledger may have its row again.
    deliver(s, None, true).await;
    let node = s.store.node_id();
    // What the ledger has not taken yet is not for recovery to guess at.
    let keep = queued(s, None, true)?.into_iter().map(|(key, _)| key).collect();
    let recover = LedgerOp::Recover { node: node.clone(), source: node.clone(), boot: s.boot_id.clone(), keep };
    ledger_call(s, recover).await?;
    // Asked before anything is brought over: that counts for the registration it began under.
    let registration = ledger_call(s, LedgerOp::Registration { node: node.clone() }).await?;
    let instance = registration.as_str().unwrap_or_default().to_string();
    for rows in legacy_rows(s)?.chunks(IMPORT_BATCH) {
        let op = LedgerOp::Import { node: node.clone(), source: node.clone(), rows: rows.to_vec() };
        ledger_call(s, op).await?;
    }
    let own = limits(s);
    let set = |l: Limit| l.explicit.then_some(l.value);
    let values = LimitValues {
        max_tokens: set(own.max_tokens),
        max_cost_micros: set(own.max_cost_micros),
        schedule_share_pct: set(own.schedule_share_pct),
    };
    ledger_call(s, LedgerOp::SetLimits { values, by: "vpilot".into(), only_missing: true }).await?;
    ledger_call(s, LedgerOp::Attached { node, instance }).await?;
    s.mark_attached();
    Ok(())
}

/// [`attach`] unless this VPILOT already has; callers at the same moment do it once.
pub async fn ensure_attached(s: &State) -> Result<(), LlmError> {
    if s.is_attached() {
        return Ok(());
    }
    let _one = s.attaching.lock().await;
    if s.is_attached() {
        return Ok(());
    }
    attach(s).await
}

/// How often [`keep_ledger`] delivers what the ledger has not taken yet.
const FLUSH_EVERY: Duration = Duration::from_secs(10);
/// The longest [`keep_ledger`] waits between two tries to attach.
const ATTACH_BACKOFF: Duration = Duration::from_secs(60);

/// Keeps this VPILOT on the shared ledger as long as the process runs: attaches, attaches again
/// whenever the ledger asks for it (whatever became of the request that was told, and its
/// deadline), and delivers what the ledger has not taken yet.
pub async fn keep_ledger(s: &State) {
    let first = Duration::from_secs(1);
    let mut wait = first;
    loop {
        let pause = match ensure_attached(s).await {
            Ok(()) => {
                flush_outbox(s).await;
                wait = first;
                FLUSH_EVERY
            }
            Err(e) => {
                tracing::warn!(target: "budget", error = %e, "cannot attach to VSERV's budget ledger yet");
                let pause = wait;
                wait = (wait * 2).min(ATTACH_BACKOFF);
                pause
            }
        };
        tokio::select! {
            () = tokio::time::sleep(pause) => {}
            () = s.detached.notified() => wait = first,
        }
    }
}

/// Rows of one `Import` step, well under the ledger's request size limit.
const IMPORT_BATCH: usize = 500;

/// What this pilot.db counted in the last two days; the ledger keeps the rows of its own today.
fn legacy_rows(s: &State) -> Result<Vec<LegacyRow>, LlmError> {
    let db = s.store.db.lock().unwrap();
    let mut q = db
        .prepare(&format!(
            "SELECT id, created_ms, consumer, ref_id, requester, provider, model, status='{SETTLED}',
                    reserved_tokens, reserved_micros, input_tokens, output_tokens, cache_read, cache_write,
                    actual_micros
             FROM llm_usage
             WHERE status IN ('{SETTLED}', '{IN_FLIGHT}', '{UNCERTAIN}') AND created_ms >= ?1
             ORDER BY id"
        ))
        .map_err(broken("legacy read"))?;
    let rows = q
        .query_map([now_ms() - 2 * 86_400_000], |r| {
            Ok(LegacyRow {
                id: r.get(0)?,
                created_ms: r.get(1)?,
                consumer: r.get(2)?,
                ref_id: r.get(3)?,
                requester: r.get(4)?,
                provider: r.get(5)?,
                model: r.get(6)?,
                settled: r.get(7)?,
                reserved_tokens: r.get(8)?,
                reserved_micros: r.get(9)?,
                input_tokens: r.get(10)?,
                output_tokens: r.get(11)?,
                cache_read: r.get(12)?,
                cache_write: r.get(13)?,
                actual_micros: r.get(14)?,
            })
        })
        .and_then(Iterator::collect::<rusqlite::Result<Vec<_>>>)
        .map_err(broken("legacy read"));
    rows
}

/// Keeps how a call ended until the shared ledger has taken it. When pilot.db cannot, this process
/// keeps it instead: delivered the same way, and lost if VPILOT stops first.
fn outbox_put(s: &State, key: &str, outcome: &Outcome) -> Result<(), LlmError> {
    let body = serde_json::to_string(outcome).unwrap_or_default();
    let written = s.store.db.lock().unwrap().execute(
        "INSERT OR REPLACE INTO llm_ledger_outbox (key, outcome, created_ms) VALUES (?1, ?2, ?3)",
        params![key, body, now_ms()],
    );
    written.map(|_| ()).map_err(|e| {
        tracing::error!(target: "ai", error = %e, key, "pilot.db did not take how an LLM call ended");
        s.unwritten.lock().unwrap().insert(key.to_string(), body);
        broken("outbox write")(e)
    })
}

fn outbox_remove(s: &State, key: &str) {
    s.unwritten.lock().unwrap().remove(key);
    let _ = s.store.db.lock().unwrap().execute("DELETE FROM llm_ledger_outbox WHERE key=?1", [key]);
}

/// Sets aside a call the ledger cannot account for (its main.db restored from before the call,
/// say): dropping it would lose the spend, and sending it again at once cannot help. The next
/// [`attach`] tries it again.
fn hold(s: &State, key: &str, why: &str) {
    let held = s.store.db.lock().unwrap().execute("UPDATE llm_ledger_outbox SET held=1 WHERE key=?1 AND held=0", [key]);
    if !matches!(held, Ok(0)) {
        tracing::error!(target: "ai", key, why, "the shared budget ledger cannot account for a paid LLM call: \
             its outcome stays in pilot.db (llm_ledger_outbox, held = 1) to be reconciled");
    }
}

/// The outcomes waiting for the ledger, least tried first; at most `limit` of those in pilot.db.
/// The ones set aside ([`hold`]) only when `held` ones are asked for.
fn queued(s: &State, limit: Option<usize>, held: bool) -> Result<Vec<(String, String)>, LlmError> {
    // What pilot.db could not take goes first: only this process has it.
    let mut waiting: Vec<(String, String)> = s.unwritten.lock().unwrap().clone().into_iter().collect();
    let db = s.store.db.lock().unwrap();
    // SQLite reads a negative limit as none.
    let limit = limit.map_or(-1, |n| n as i64);
    let mut q = db
        .prepare("SELECT key, outcome FROM llm_ledger_outbox WHERE held <= ?2 ORDER BY attempts, created_ms LIMIT ?1")
        .map_err(broken("outbox read"))?;
    let rows = q
        .query_map(params![limit, held], |r| Ok((r.get(0)?, r.get(1)?)))
        .and_then(Iterator::collect::<rusqlite::Result<Vec<_>>>)
        .map_err(broken("outbox read"))?;
    waiting.extend(rows);
    Ok(waiting)
}

/// Delivers every call outcome the shared ledger has not taken yet, giving up after a few
/// failures. Only the ledger step is sent again, never the model call; applying one twice changes
/// nothing.
pub async fn flush_outbox(s: &State) {
    deliver(s, None, false).await;
}

async fn deliver(s: &State, limit: Option<usize>, held: bool) {
    let Some(ledger) = s.ledger() else { return };
    let Ok(waiting) = queued(s, limit, held) else { return };
    let mut failed = 0;
    for (key, outcome) in waiting {
        let Ok(outcome) = serde_json::from_str::<Outcome>(&outcome) else {
            hold(s, &key, "its stored outcome cannot be read");
            continue;
        };
        let answer = ledger.call(LedgerOp::Finish { key: key.clone(), outcome: outcome.clone() }).await;
        match &answer {
            Ok(status) => match judge(&outcome, status) {
                Answer::Taken => {
                    outbox_remove(s, &key);
                    continue;
                }
                Answer::Open => {}
                Answer::Unknown => hold(s, &key, &format!("it answered {status}")),
            },
            Err(_) => failed += 1,
        }
        tracing::debug!(target: "ai", ?answer, "the budget ledger has not taken an LLM call's outcome yet");
        let _ =
            s.store.db.lock().unwrap().execute("UPDATE llm_ledger_outbox SET attempts=attempts+1 WHERE key=?1", [&key]);
        if failed >= 3 {
            return;
        }
    }
}

/// How long a call waits on the ledger for an outcome, its own or an earlier one: past it the
/// answer goes on, and the outbox delivers the outcome later.
const FINISH_WAIT: Duration = Duration::from_secs(1);

/// Outcomes delivered ahead of one reservation.
const FLUSH_AHEAD: usize = 100;

/// Waits for `work` no longer than to `deadline`.
async fn bounded<T>(deadline: Option<Instant>, work: impl Future<Output = Result<T, LlmError>>) -> Result<T, LlmError> {
    let Some(deadline) = deadline else { return work.await };
    let left = deadline.saturating_duration_since(Instant::now());
    tokio::time::timeout(left, work).await.unwrap_or_else(|_| {
        Err(LlmError::DeadlineExceeded("VSERV's budget ledger did not answer before the request's deadline".into()))
    })
}

/// Closes this VPILOT's own reservations that were never sent and are older than the TTL.
pub fn expire_stale_reservations(s: &State, now: i64) {
    if let Err(e) = expire(&s.store.db.lock().unwrap(), now) {
        tracing::warn!(target: "ai", error = %e, "failed to expire LLM budget reservations");
    }
}

/// Today's usage against the daily budget.
pub async fn daily_budget_status(s: &State) -> Value {
    ledger_call(s, LedgerOp::Status { limits: limits(s) }).await.unwrap_or(Value::Null)
}

/// Settled calls made for one request (`consumer`, `ask:<id>` and the like).
pub async fn usage_for_ref(s: &State, consumer: &str, ref_id: &str) -> Value {
    let op = LedgerOp::UsageRef { consumer: consumer.into(), ref_id: ref_id.into() };
    ledger_call(s, op).await.unwrap_or_else(|_| json!({"calls": 0}))
}

/// Today's settled usage in pilot.db (the settings view; a central ledger's replaces it).
pub fn today_usage(s: &State) -> Value {
    // Read before the database is locked: the limits are settings in the same database.
    let own = limits(s);
    let db = s.store.db.lock().unwrap();
    today(&db, &own).map(|v| v["usage"].clone()).unwrap_or(Value::Null)
}

/// What a paid call reserves before it is sent.
pub struct PaidCall<'a> {
    pub consumer: &'a str,
    pub ref_id: &'a str,
    pub requester: &'a str,
    pub provider: Provider,
    pub model: &'a str,
    pub tokens: u64,
    pub micros: u64,
}

/// One paid call on the ledger, from its reservation to its outcome. Dropped unfinished, it records
/// `uncertain` if a request that may be billed was sent, else `confirmed_unbilled`.
pub struct Charge<'a> {
    s: &'a State,
    ledger: Option<Arc<dyn BudgetLedger>>,
    key: String,
    /// The caller's: the steps before the answer wait no longer. The outcome is recorded anyway.
    deadline: Option<Instant>,
    in_flight: AtomicBool,
    /// Requests sent that the provider may bill.
    open: AtomicU32,
    /// The provider gave its final counts of the answer.
    reported: AtomicBool,
    finished: bool,
}

impl<'a> Charge<'a> {
    pub async fn reserve(s: &'a State, call: PaidCall<'_>) -> Result<Charge<'a>, LlmError> {
        Charge::reserve_by(s, call, None).await
    }

    /// [`Charge::reserve`] under the caller's deadline. On a shared ledger nothing is reserved, and
    /// so nothing sent, until this VPILOT has [`attach`]ed to it.
    pub async fn reserve_by(
        s: &'a State,
        call: PaidCall<'_>,
        deadline: Option<Instant>,
    ) -> Result<Charge<'a>, LlmError> {
        let ledger = s.ledger();
        if ledger.is_some() {
            bounded(deadline, async {
                ensure_attached(s).await.map_err(|e| {
                    LlmError::Transport(format!("not attached to VSERV's budget ledger yet, so no paid call: {e}"))
                })?;
                // What earlier calls really cost first, so the cap sees it.
                let _ = tokio::time::timeout(FINISH_WAIT, deliver(s, Some(FLUSH_AHEAD), false)).await;
                Ok(())
            })
            .await?;
        }
        let node = s.store.node_id();
        let mut charge = Charge {
            s,
            ledger,
            key: format!("{node}.{}.{}", s.boot_id, uuid::Uuid::new_v4().simple()),
            deadline,
            in_flight: AtomicBool::new(false),
            open: AtomicU32::new(0),
            reported: AtomicBool::new(false),
            finished: false,
        };
        let reservation = Reservation {
            key: charge.key.clone(),
            node,
            consumer: call.consumer.into(),
            ref_id: call.ref_id.into(),
            requester: call.requester.into(),
            provider: call.provider,
            model: call.model.into(),
            tokens: call.tokens,
            micros: call.micros,
            limits: limits(s),
        };
        let mut answer = charge.run(LedgerOp::Reserve(reservation.clone())).await;
        // The ledger no longer counts this VPILOT as brought over: attach and ask once more.
        if matches!(answer, Err(LlmError::Http { status: ATTACH_AGAIN, .. })) {
            s.unmark_attached();
            answer = match bounded(deadline, ensure_attached(s)).await {
                Ok(()) => charge.run(LedgerOp::Reserve(reservation)).await,
                Err(e) => Err(e),
            };
        }
        match answer {
            Ok(_) => Ok(charge),
            Err(e) => {
                let e = match e {
                    LlmError::Http { status: ATTACH_AGAIN, message } => LlmError::Transport(message),
                    e => e,
                };
                // A refusal recorded nothing. An unanswered step may have: dropping releases it.
                charge.finished = matches!(e, LlmError::BudgetExceeded(_));
                Err(e)
            }
        }
    }

    async fn run(&self, op: LedgerOp) -> Result<Value, LlmError> {
        match &self.ledger {
            Some(ledger) => bounded(self.deadline, ledger.call(op)).await,
            None => apply(&self.s.store.db.lock().unwrap(), &op, Role::Local),
        }
    }

    /// A request is about to be written: the reservation is `in_flight` before this returns.
    pub async fn sending(&self) -> Result<(), LlmError> {
        if !self.in_flight.load(Ordering::SeqCst) {
            self.run(LedgerOp::Sent { key: self.key.clone() }).await?;
            self.in_flight.store(true, Ordering::SeqCst);
        }
        self.open.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    /// The request just sent was not billed. Follows its [`Charge::sending`].
    pub fn not_billed(&self) {
        self.open.fetch_sub(1, Ordering::SeqCst);
    }

    /// Whether the provider's final counts account for this call, so its usage may replace the
    /// reservation.
    pub fn usage_reported(&self, complete: bool) {
        self.reported.store(complete, Ordering::SeqCst);
    }

    pub fn has_usage_report(&self) -> bool {
        self.reported.load(Ordering::SeqCst)
    }

    fn outcome(&self, usage: Option<&Usage>) -> Outcome {
        match usage {
            Some(usage) => Outcome::Settled { usage: usage.clone() },
            None if self.open.load(Ordering::SeqCst) > 0 => Outcome::Uncertain,
            None => Outcome::Unbilled,
        }
    }

    /// Ends the call with the usage the provider billed, if it reported any. A shared ledger that
    /// does not take it within [`FINISH_WAIT`] gets it later ([`flush_outbox`]). An error means
    /// that neither the ledger nor pilot.db has how the call ended.
    pub async fn settle(mut self, usage: Option<&Usage>) -> Result<(), LlmError> {
        let outcome = self.outcome(usage);
        self.finished = true;
        let op = LedgerOp::Finish { key: self.key.clone(), outcome: outcome.clone() };
        let Some(ledger) = &self.ledger else {
            return apply(&self.s.store.db.lock().unwrap(), &op, Role::Local).map(|_| ());
        };
        // Written first, so it survives a ledger that does not answer and a stopped VPILOT.
        let kept = outbox_put(self.s, &self.key, &outcome);
        let not_taken = match tokio::time::timeout(FINISH_WAIT, ledger.call(op)).await {
            Ok(Ok(status)) => match judge(&outcome, &status) {
                Answer::Taken => {
                    outbox_remove(self.s, &self.key);
                    return Ok(());
                }
                Answer::Open => format!("the ledger still holds the call as {status}"),
                Answer::Unknown => {
                    hold(self.s, &self.key, &format!("it answered {status}"));
                    return kept;
                }
            },
            Ok(Err(e)) => e.to_string(),
            Err(_) => "the budget ledger is slow to answer".into(),
        };
        // Until then the row stays open, so it keeps counting what was reserved.
        tracing::warn!(target: "ai", error = %not_taken, "could not record how an LLM call ended yet");
        kept
    }
}

impl Drop for Charge<'_> {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        let outcome = self.outcome(None);
        let op = LedgerOp::Finish { key: self.key.clone(), outcome: outcome.clone() };
        match self.ledger.clone() {
            None => {
                let _ = apply(&self.s.store.db.lock().unwrap(), &op, Role::Local);
            }
            Some(ledger) => {
                // The next flush removes it, delivering it again if this attempt did not. A failed
                // write is logged where it happens.
                let _ = outbox_put(self.s, &self.key, &outcome);
                match tokio::runtime::Handle::try_current() {
                    Ok(handle) => {
                        handle.spawn(async move { ledger.call(op).await });
                    }
                    Err(_) => {
                        let _ = drive(ledger.call(op));
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ai::profiles::{DAILY_MAX_COST_USD, DAILY_MAX_TOKENS};

    fn state(max_tokens: &str, max_cost_usd: &str) -> State {
        let s = State::for_test();
        s.store.set_setting(DAILY_MAX_TOKENS, max_tokens, "t", 1).unwrap();
        s.store.set_setting(DAILY_MAX_COST_USD, max_cost_usd, "t", 1).unwrap();
        s
    }

    fn paid<'a>(provider: Provider, ref_id: &'a str, tokens: u64, micros: u64) -> PaidCall<'a> {
        PaidCall { consumer: "ask", ref_id, requester: "alice", provider, model: "m", tokens, micros }
    }

    fn charge<'a>(s: &'a State, ref_id: &str, tokens: u64, micros: u64) -> Result<Charge<'a>, LlmError> {
        drive(Charge::reserve(s, paid(Provider::Anthropic, ref_id, tokens, micros)))
    }

    fn settled(s: &State, provider: Provider, ref_id: &str, usage: &Usage) {
        let c = drive(Charge::reserve(s, paid(provider, ref_id, 0, 0))).unwrap();
        drive(c.settle(Some(usage))).unwrap();
    }

    fn used(s: &State, input: u64, output: u64, micros: u64) {
        let usage = Usage { input_tokens: input, output_tokens: output, cost_micros: micros, ..Default::default() };
        settled(s, Provider::Anthropic, "ask:1", &usage);
    }

    fn statuses(s: &State) -> Vec<String> {
        let db = s.store.db.lock().unwrap();
        let mut q = db.prepare("SELECT status FROM llm_usage ORDER BY id").unwrap();
        let rows = q.query_map([], |r| r.get(0)).unwrap().flatten().collect();
        rows
    }

    fn status_of(s: &State) -> Value {
        drive(daily_budget_status(s))
    }

    #[test]
    fn anthropic_cache_tokens_count_against_the_daily_token_cap() {
        let s = state("10000", "0");
        let usage = Usage {
            input_tokens: 100,
            output_tokens: 50,
            cache_read_tokens: 6000,
            cache_write_tokens: 2000,
            cost_micros: 1,
        };
        settled(&s, Provider::Anthropic, "ask:1", &usage);
        let openai = Usage { input_tokens: 1000, output_tokens: 10, cache_read_tokens: 900, ..Default::default() };
        settled(&s, Provider::OpenAi, "ask:2", &openai);
        let expected = usage.billable_tokens(Provider::Anthropic) + openai.billable_tokens(Provider::OpenAi);
        assert_eq!(expected, 8150 + 1010);
        assert_eq!(status_of(&s)["used_tokens"], expected);
        assert_eq!(today_usage(&s)["tokens"], expected);
        let err = charge(&s, "ask:3", 1000, 0).err().unwrap();
        assert!(matches!(err, LlmError::BudgetExceeded(_)), "{err:?}");
    }

    #[test]
    fn unlimited_budget_has_no_remaining_and_never_exhausts() {
        let s = state("0", "0");
        used(&s, 900_000, 100_000, 50_000_000);
        let v = status_of(&s);
        assert_eq!(v["used_tokens"], 1_000_000);
        assert_eq!(v["used_cost_usd"], 50.0);
        assert_eq!(v["daily_max_tokens"], 0);
        assert_eq!(v["daily_max_cost_usd"], 0.0);
        assert!(v["remaining_tokens"].is_null() && v["remaining_cost_usd"].is_null(), "{v}");
        assert_eq!((v["tokens_exhausted"].as_bool(), v["cost_exhausted"].as_bool()), (Some(false), Some(false)));
        assert_eq!(v["exhausted"], false);
        assert_eq!(v["reset_at"], "00:00");
        let tz = v["timezone"].as_str().unwrap();
        assert!(tz.len() == 6 && (tz.starts_with('+') || tz.starts_with('-')) && &tz[3..4] == ":", "{tz}");
    }

    #[test]
    fn within_limits_reports_remaining() {
        let s = state("10000", "1.00");
        used(&s, 3000, 1000, 250_000);
        let v = status_of(&s);
        assert_eq!(v["used_tokens"], 4000);
        assert_eq!(v["used_cost_usd"], 0.25);
        assert_eq!(v["daily_max_tokens"], 10000);
        assert_eq!(v["daily_max_cost_usd"], 1.0);
        assert_eq!(v["remaining_tokens"], 6000);
        assert_eq!(v["remaining_cost_usd"], 0.75);
        assert_eq!(v["exhausted"], false, "{v}");
    }

    #[test]
    fn cost_cap_reached_exhausts() {
        let s = state("0", "0.50");
        used(&s, 10, 10, 600_000);
        let v = status_of(&s);
        assert_eq!(v["cost_exhausted"], true);
        assert_eq!(v["tokens_exhausted"], false);
        assert_eq!(v["exhausted"], true);
        assert_eq!(v["remaining_cost_usd"], 0.0);
        assert!(v["remaining_tokens"].is_null(), "{v}");
    }

    #[test]
    fn token_cap_reached_exhausts() {
        let s = state("5000", "0");
        used(&s, 4000, 1000, 1);
        let v = status_of(&s);
        assert_eq!(v["tokens_exhausted"], true);
        assert_eq!(v["cost_exhausted"], false);
        assert_eq!(v["exhausted"], true);
        assert_eq!(v["remaining_tokens"], 0);
        assert!(v["remaining_cost_usd"].is_null(), "{v}");
    }

    #[test]
    fn open_reservations_count_and_unbilled_or_lapsed_ones_do_not() {
        let s = state("10000", "1.00");
        let _live = charge(&s, "ask:live", 2000, 300_000).unwrap();
        drop(charge(&s, "ask:dropped", 1000, 100_000).unwrap());
        let _stale = charge(&s, "ask:stale", 5000, 500_000).unwrap();
        // Never sent and past its expiry, not yet swept.
        s.store
            .db
            .lock()
            .unwrap()
            .execute("UPDATE llm_usage SET expires_ms=?1 WHERE ref_id='ask:stale'", [now_ms() - 60_000])
            .unwrap();
        let v = status_of(&s);
        assert_eq!(v["used_tokens"], 2000, "{v}");
        assert_eq!(v["used_cost_usd"], 0.3);
        assert_eq!(v["remaining_tokens"], 8000);
        assert_eq!(v["remaining_cost_usd"], 0.7);
        assert_eq!(v["exhausted"], false);
        assert_eq!(statuses(&s), ["pre_send", "confirmed_unbilled", "pre_send"], "the status read changes nothing");
        assert!(drive(_stale.sending()).is_err(), "a lapsed reservation must not reach the wire");
    }

    /// INV-06: a restart closes what the dead process left open, and nothing it may have sent frees
    /// budget by waiting.
    #[test]
    fn a_restart_keeps_sent_reservations_counted_as_uncertain() {
        let mut s = state("0", "1.00");
        let never_sent = charge(&s, "ask:queued", 100, 300_000).unwrap();
        let sent = charge(&s, "ask:sent", 100, 600_000).unwrap();
        drive(sent.sending()).unwrap();
        // The process dies: no drop runs.
        std::mem::forget(never_sent);
        std::mem::forget(sent);
        s.boot_id = "next-boot".into();
        drive(attach(&s)).unwrap();
        assert_eq!(statuses(&s), ["confirmed_unbilled", "uncertain"]);
        assert_eq!(status_of(&s)["used_cost_usd"], 0.6);

        // Long past the reservation TTL, even once swept and recovered again, it still counts.
        let later = now_ms() + 10 * RESERVATION_TTL_MS;
        expire_stale_reservations(&s, later);
        drive(attach(&s)).unwrap();
        assert_eq!(statuses(&s), ["confirmed_unbilled", "uncertain"]);
        let (_, micros) = counted(&s.store.db.lock().unwrap(), &today_day(), later, None).unwrap();
        assert_eq!(micros, 600_000);
        assert!(matches!(charge(&s, "ask:next", 0, 500_000), Err(LlmError::BudgetExceeded(_))));
    }

    #[test]
    fn a_dropped_charge_is_uncertain_only_when_a_billable_request_was_sent() {
        let s = state("0", "0");
        let refused = charge(&s, "ask:refused", 0, 0).unwrap();
        drive(refused.sending()).unwrap();
        refused.not_billed();
        drop(refused);
        let lost = charge(&s, "ask:lost", 0, 0).unwrap();
        drive(lost.sending()).unwrap();
        drop(lost);
        assert_eq!(statuses(&s), ["confirmed_unbilled", "uncertain"]);
    }

    #[test]
    fn an_older_releases_table_is_migrated_and_its_reservations_count() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE llm_usage (id INTEGER PRIMARY KEY AUTOINCREMENT, day TEXT NOT NULL, consumer TEXT NOT NULL,
               ref_id TEXT NOT NULL, requester TEXT NOT NULL, provider TEXT NOT NULL, model TEXT NOT NULL,
               status TEXT NOT NULL, reserved_tokens INTEGER NOT NULL DEFAULT 0,
               reserved_micros INTEGER NOT NULL DEFAULT 0, input_tokens INTEGER NOT NULL DEFAULT 0,
               output_tokens INTEGER NOT NULL DEFAULT 0, cache_read INTEGER NOT NULL DEFAULT 0,
               cache_write INTEGER NOT NULL DEFAULT 0, actual_micros INTEGER NOT NULL DEFAULT 0,
               created_ms INTEGER NOT NULL, expires_ms INTEGER NOT NULL);
             INSERT INTO llm_usage (day, consumer, ref_id, requester, provider, model, status, reserved_micros,
               created_ms, expires_ms) VALUES ('2026-01-01', 'ask', 'a', 'u', 'openai', 'm', 'reserved', 7, 0, 0);",
        )
        .unwrap();
        migrate(&db).unwrap();
        migrate(&db).unwrap();
        assert_eq!(counted(&db, "2026-01-01", now_ms(), None).unwrap().1, 7);
    }

    /// A shared ledger that answers only the steps before the one named, then nothing.
    struct Stalls(&'static str);

    impl BudgetLedger for Stalls {
        fn call<'a>(&'a self, op: LedgerOp) -> BoxFuture<'a, Result<Value, LlmError>> {
            let hang = serde_json::to_value(&op).unwrap()["op"] == self.0;
            Box::pin(async move {
                if hang {
                    std::future::pending::<()>().await;
                }
                Ok(Value::Null)
            })
        }
    }

    /// INV-05: a ledger that does not answer holds no call past its caller's deadline.
    #[tokio::test]
    async fn the_ledger_steps_before_a_call_end_at_its_deadline() {
        let soon = || Some(Instant::now() + std::time::Duration::from_millis(200));
        let deadline = |e: LlmError| assert!(matches!(e, LlmError::DeadlineExceeded(_)), "{e:?}");
        for step in ["recover", "reserve"] {
            let s = State::for_test();
            s.set_ledger(Arc::new(Stalls(step)));
            let started = Instant::now();
            let call = paid(Provider::Anthropic, "ask:slow", 1, 1);
            deadline(Charge::reserve_by(&s, call, soon()).await.err().expect(step));
            assert!(started.elapsed() < std::time::Duration::from_secs(5), "{step}");
        }
        let s = State::for_test();
        s.set_ledger(Arc::new(Stalls("sent")));
        let call = paid(Provider::Anthropic, "ask:slow", 1, 1);
        let charge = Charge::reserve_by(&s, call, soon()).await.unwrap();
        deadline(charge.sending().await.unwrap_err());
    }
}
