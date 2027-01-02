// SPDX-License-Identifier: AGPL-3.0-only

//! SQLite atomic LLM budget reservation, settlement, expiration, and usage reporting.

use rusqlite::params;
use serde_json::{json, Value};
use virca_ai::{micros_to_usd, LlmError, Provider, Usage};
use virca_proto::now_ms;

use crate::ai::profiles::{daily_max_cost_micros, daily_max_cost_usd, daily_max_tokens, daily_schedule_share_pct};
use crate::state::State;

pub const RESERVATION_TTL_MS: i64 = 360_000;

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
  expires_ms      INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS llm_usage_day ON llm_usage(day, status);
CREATE INDEX IF NOT EXISTS llm_usage_ref ON llm_usage(consumer, ref_id);
";

/// Tokens a settled `llm_usage` row counts against the daily cap: `Usage::billable_tokens`
/// in SQL (Anthropic reports cache reads and writes apart from `input_tokens`).
pub const BILLABLE_TOKENS_SQL: &str =
    "(input_tokens + output_tokens + CASE WHEN provider='anthropic' THEN cache_read + cache_write ELSE 0 END)";

fn today_day() -> String {
    chrono::Local::now().format("%Y-%m-%d").to_string()
}

/// Marks all still-reserved rows from a previous process as expired on boot.
pub fn abandon_stale_reservations(s: &State) {
    let db = s.store.db.lock().unwrap();
    match db.execute("UPDATE llm_usage SET status='expired' WHERE status='reserved'", []) {
        Ok(0) => {}
        Ok(n) => {
            tracing::warn!(target: "boot", count = n, "expired stale LLM budget reservations from previous process");
        }
        Err(e) => {
            tracing::warn!(target: "boot", error = %e, "failed to expire stale LLM budget reservations");
        }
    }
}

/// Marks timed-out `reserved` rows as `expired` (called periodically by `ask::sweep`).
pub fn expire_stale_reservations(s: &State, now: i64) {
    let db = s.store.db.lock().unwrap();
    let _ =
        db.execute("UPDATE llm_usage SET status='expired' WHERE status='reserved' AND expires_ms < ?1", params![now]);
}

#[allow(clippy::too_many_arguments)]
pub fn reserve_budget(
    s: &State,
    prov: Provider,
    model_id: &str,
    consumer: &str,
    ref_id: &str,
    requester: &str,
    reserved_tokens: u64,
    reserved_micros: u64,
) -> Result<i64, LlmError> {
    let day = today_day();
    let now = now_ms();
    let expires_ms = now + RESERVATION_TTL_MS;
    let max_tokens = daily_max_tokens(s);
    let max_cost = daily_max_cost_micros(s);
    let share_pct = daily_schedule_share_pct(s);
    let eval_pct = eval_share_pct(s);

    let db = s.store.db.lock().unwrap();
    db.execute_batch("BEGIN IMMEDIATE").map_err(|e| LlmError::Protocol(format!("llm_usage begin failed: {e}")))?;

    let outcome = (|| -> Result<i64, LlmError> {
        db.execute("UPDATE llm_usage SET status='expired' WHERE status='reserved' AND expires_ms < ?1", params![now])
            .map_err(|e| LlmError::Protocol(format!("llm_usage expire failed: {e}")))?;

        let (used_tokens, used_micros): (i64, i64) = db
            .query_row(
                &format!(
                    "SELECT
                    COALESCE(SUM(CASE WHEN status='reserved' THEN reserved_tokens ELSE {BILLABLE_TOKENS_SQL} END), 0),
                    COALESCE(SUM(CASE WHEN status='reserved' THEN reserved_micros ELSE actual_micros END), 0)
                 FROM llm_usage
                 WHERE day=?1 AND status IN ('reserved', 'settled')"
                ),
                params![&day],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(|e| LlmError::Protocol(format!("llm_usage sum failed: {e}")))?;

        let used_tokens = used_tokens.max(0) as u64;
        let used_micros = used_micros.max(0) as u64;

        if max_tokens > 0 && used_tokens.saturating_add(reserved_tokens) > max_tokens {
            return Err(LlmError::BudgetExceeded("daily LLM budget exceeded; resets at 00:00".into()));
        }
        if max_cost > 0 && used_micros.saturating_add(reserved_micros) > max_cost {
            return Err(LlmError::BudgetExceeded("daily LLM budget exceeded; resets at 00:00".into()));
        }

        if consumer == "schedule" {
            let (sched_tokens, sched_micros): (i64, i64) = db
                .query_row(
                    &format!("SELECT
                        COALESCE(SUM(CASE WHEN status='reserved' THEN reserved_tokens ELSE {BILLABLE_TOKENS_SQL} END), 0),
                        COALESCE(SUM(CASE WHEN status='reserved' THEN reserved_micros ELSE actual_micros END), 0)
                     FROM llm_usage
                     WHERE day=?1 AND status IN ('reserved', 'settled') AND consumer='schedule'"),
                    params![&day],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .map_err(|e| LlmError::Protocol(format!("llm_usage schedule sum failed: {e}")))?;

            let sched_tokens = sched_tokens.max(0) as u64;
            let sched_micros = sched_micros.max(0) as u64;
            let sched_max_tokens = max_tokens.saturating_mul(share_pct) / 100;
            let sched_max_cost = max_cost.saturating_mul(share_pct) / 100;

            if max_tokens > 0 && sched_tokens.saturating_add(reserved_tokens) > sched_max_tokens {
                return Err(LlmError::BudgetExceeded(
                    "daily schedule LLM budget share exceeded; resets at 00:00".into(),
                ));
            }
            if max_cost > 0 && sched_micros.saturating_add(reserved_micros) > sched_max_cost {
                return Err(LlmError::BudgetExceeded(
                    "daily schedule LLM budget share exceeded; resets at 00:00".into(),
                ));
            }
        }

        // Harness evals run on their own share of the daily budget, so they never crowd out real work.
        if consumer == EVAL_CONSUMER {
            let (eval_tokens, eval_micros): (i64, i64) = db
                .query_row(
                    &format!("SELECT
                        COALESCE(SUM(CASE WHEN status='reserved' THEN reserved_tokens ELSE {BILLABLE_TOKENS_SQL} END), 0),
                        COALESCE(SUM(CASE WHEN status='reserved' THEN reserved_micros ELSE actual_micros END), 0)
                     FROM llm_usage
                     WHERE day=?1 AND status IN ('reserved', 'settled') AND consumer=?2"),
                    params![&day, EVAL_CONSUMER],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .map_err(|e| LlmError::Protocol(format!("llm_usage eval sum failed: {e}")))?;
            let pct = eval_pct;
            if max_tokens > 0
                && (eval_tokens.max(0) as u64).saturating_add(reserved_tokens) > max_tokens.saturating_mul(pct) / 100
            {
                return Err(LlmError::BudgetExceeded(
                    "daily harness eval LLM budget share exceeded; resets at 00:00".into(),
                ));
            }
            if max_cost > 0
                && (eval_micros.max(0) as u64).saturating_add(reserved_micros) > max_cost.saturating_mul(pct) / 100
            {
                return Err(LlmError::BudgetExceeded(
                    "daily harness eval LLM budget share exceeded; resets at 00:00".into(),
                ));
            }
        }

        db.execute(
            "INSERT INTO llm_usage (day, consumer, ref_id, requester, provider, model, status, reserved_tokens, reserved_micros, created_ms, expires_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'reserved', ?7, ?8, ?9, ?10)",
            params![
                &day,
                consumer,
                ref_id,
                requester,
                prov.as_str(),
                model_id,
                reserved_tokens as i64,
                reserved_micros as i64,
                now,
                expires_ms,
            ],
        )
        .map_err(|e| LlmError::Protocol(format!("llm_usage insert failed: {e}")))?;
        Ok(db.last_insert_rowid())
    })();

    match outcome {
        Ok(id) => {
            if let Err(e) = db.execute_batch("COMMIT") {
                let _ = db.execute_batch("ROLLBACK");
                return Err(LlmError::Protocol(format!("llm_usage commit failed: {e}")));
            }
            Ok(id)
        }
        Err(e) => {
            let _ = db.execute_batch("ROLLBACK");
            Err(e)
        }
    }
}

/// The consumer name harness evals are billed under.
pub const EVAL_CONSUMER: &str = "harness_eval";
/// The setting for the eval share of the daily budget (percent), and its default.
pub const EVAL_SHARE_PCT: &str = "llm.daily.eval_share_pct";
const DEFAULT_EVAL_SHARE_PCT: u64 = 10;

pub fn eval_share_pct(s: &State) -> u64 {
    crate::ai::profiles::setting(s, EVAL_SHARE_PCT)
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(DEFAULT_EVAL_SHARE_PCT)
        .clamp(1, 100)
}

/// What one eval may reserve: `want`, at most the eval share of the daily cost cap (no cap: `want`).
pub fn eval_reserve(s: &State, want: u64) -> u64 {
    let max_cost = daily_max_cost_micros(s);
    if max_cost == 0 {
        return want;
    }
    want.min(max_cost.saturating_mul(eval_share_pct(s)) / 100)
}

pub fn settle_budget(s: &State, id: i64, usage: &Usage) {
    let db = s.store.db.lock().unwrap();
    let _ = db.execute(
        "UPDATE llm_usage
         SET status='settled', input_tokens=?2, output_tokens=?3, cache_read=?4, cache_write=?5, actual_micros=?6
         WHERE id=?1",
        params![
            id,
            usage.input_tokens as i64,
            usage.output_tokens as i64,
            usage.cache_read_tokens as i64,
            usage.cache_write_tokens as i64,
            usage.cost_micros as i64,
        ],
    );
}

pub fn release_budget(s: &State, id: i64) {
    let db = s.store.db.lock().unwrap();
    let _ = db.execute("UPDATE llm_usage SET status='expired' WHERE id=?1 AND status='reserved'", params![id]);
}

pub fn today_usage(s: &State) -> Value {
    let day = today_day();
    let db = s.store.db.lock().unwrap();
    let (tokens, cost_micros, calls, sched_micros): (i64, i64, i64, i64) = db
        .query_row(
            &format!(
                "SELECT
                COALESCE(SUM({BILLABLE_TOKENS_SQL}), 0),
                COALESCE(SUM(actual_micros), 0),
                COUNT(*),
                COALESCE(SUM(CASE WHEN consumer='schedule' THEN actual_micros ELSE 0 END), 0)
             FROM llm_usage
             WHERE day=?1 AND status='settled'"
            ),
            params![&day],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap_or((0, 0, 0, 0));
    json!({
        "tokens": tokens.max(0) as u64,
        "cost_usd": micros_to_usd(cost_micros.max(0) as u64),
        "calls": calls.max(0) as u64,
        "schedule_cost_usd": micros_to_usd(sched_micros.max(0) as u64),
    })
}

/// Read-only view of today's daily budget, counted the way `reserve_budget` counts it: settled
/// rows plus reservations that have not expired yet.
pub fn daily_budget_status(s: &State) -> Value {
    let day = today_day();
    let now = now_ms();
    let max_tokens = daily_max_tokens(s);
    let max_cost_micros = daily_max_cost_micros(s);
    let max_cost_usd = daily_max_cost_usd(s);
    let (used_tokens, used_micros): (i64, i64) = s
        .store
        .db
        .lock()
        .unwrap()
        .query_row(
            &format!(
                "SELECT
                COALESCE(SUM(CASE WHEN status='reserved' THEN reserved_tokens ELSE {BILLABLE_TOKENS_SQL} END), 0),
                COALESCE(SUM(CASE WHEN status='reserved' THEN reserved_micros ELSE actual_micros END), 0)
             FROM llm_usage
             WHERE day=?1 AND (status='settled' OR (status='reserved' AND expires_ms >= ?2))"
            ),
            params![&day, now],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap_or((0, 0));
    let used_tokens = used_tokens.max(0) as u64;
    let used_micros = used_micros.max(0) as u64;
    let tokens_exhausted = max_tokens > 0 && used_tokens >= max_tokens;
    let cost_exhausted = max_cost_micros > 0 && used_micros >= max_cost_micros;
    json!({
        "used_tokens": used_tokens,
        "used_cost_usd": micros_to_usd(used_micros),
        "daily_max_tokens": max_tokens,
        "daily_max_cost_usd": max_cost_usd,
        "remaining_tokens": (max_tokens > 0).then(|| max_tokens.saturating_sub(used_tokens)),
        "remaining_cost_usd": (max_cost_micros > 0).then(|| micros_to_usd(max_cost_micros.saturating_sub(used_micros))),
        "tokens_exhausted": tokens_exhausted,
        "cost_exhausted": cost_exhausted,
        "exhausted": tokens_exhausted || cost_exhausted,
        "reset_at": "00:00",
        "timezone": chrono::Local::now().format("%:z").to_string(),
    })
}

pub fn usage_for_ref(s: &State, consumer: &str, ref_id: &str) -> Value {
    let db = s.store.db.lock().unwrap();
    let (input, output, cache_read, cache_write, cost_micros, calls): (i64, i64, i64, i64, i64, i64) = db
        .query_row(
            "SELECT
                COALESCE(SUM(input_tokens), 0),
                COALESCE(SUM(output_tokens), 0),
                COALESCE(SUM(cache_read), 0),
                COALESCE(SUM(cache_write), 0),
                COALESCE(SUM(actual_micros), 0),
                COUNT(*)
             FROM llm_usage
             WHERE consumer=?1 AND ref_id=?2 AND status='settled'",
            params![consumer, ref_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
        )
        .unwrap_or((0, 0, 0, 0, 0, 0));
    let input = input.max(0) as u64;
    let output = output.max(0) as u64;
    let cache_read = cache_read.max(0) as u64;
    let cache_write = cache_write.max(0) as u64;
    let cost_micros = cost_micros.max(0) as u64;
    let calls = calls.max(0) as u64;
    json!({
        "input_tokens": input,
        "output_tokens": output,
        "total_tokens": input + output,
        "cache_read_tokens": cache_read,
        "cache_write_tokens": cache_write,
        "cost_micros": cost_micros,
        "cost_usd": micros_to_usd(cost_micros),
        "calls": calls,
    })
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

    fn settled(s: &State, input: u64, output: u64, micros: u64) {
        let id = reserve_budget(s, Provider::Anthropic, "m", "ask", "ask:1", "alice", 0, 0).unwrap();
        settle_budget(
            s,
            id,
            &Usage { input_tokens: input, output_tokens: output, cost_micros: micros, ..Default::default() },
        );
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
        let id = reserve_budget(&s, Provider::Anthropic, "m", "ask", "ask:1", "alice", 0, 0).unwrap();
        settle_budget(&s, id, &usage);
        let openai = Usage { input_tokens: 1000, output_tokens: 10, cache_read_tokens: 900, ..Default::default() };
        let id = reserve_budget(&s, Provider::OpenAi, "m", "ask", "ask:2", "alice", 0, 0).unwrap();
        settle_budget(&s, id, &openai);
        let expected = usage.billable_tokens(Provider::Anthropic) + openai.billable_tokens(Provider::OpenAi);
        assert_eq!(expected, 8150 + 1010);
        assert_eq!(daily_budget_status(&s)["used_tokens"], expected);
        assert_eq!(today_usage(&s)["tokens"], expected);
        let err = reserve_budget(&s, Provider::Anthropic, "m", "ask", "ask:3", "alice", 1000, 0).unwrap_err();
        assert!(matches!(err, LlmError::BudgetExceeded(_)), "{err:?}");
    }

    #[test]
    fn harness_evals_stay_within_their_share_of_the_daily_cost_budget() {
        let s = state("0", "10");
        // 10% of $10: $1 for evals; other work still has the rest.
        let id = reserve_budget(&s, Provider::Anthropic, "m", EVAL_CONSUMER, "g@v2", "vserv", 0, 900_000).unwrap();
        let err = reserve_budget(&s, Provider::Anthropic, "m", EVAL_CONSUMER, "g@v3", "vserv", 0, 200_000).unwrap_err();
        assert!(matches!(&err, LlmError::BudgetExceeded(m) if m.contains("harness eval")), "{err:?}");
        assert!(reserve_budget(&s, Provider::Anthropic, "m", "ask", "ask:1", "alice", 0, 2_000_000).is_ok());
        release_budget(&s, id);
        assert!(reserve_budget(&s, Provider::Anthropic, "m", EVAL_CONSUMER, "g@v3", "vserv", 0, 200_000).is_ok());
        assert_eq!(eval_reserve(&s, 2_000_000), 1_000_000, "a reservation fits the share");
    }

    #[test]
    fn unlimited_budget_has_no_remaining_and_never_exhausts() {
        let s = state("0", "0");
        settled(&s, 900_000, 100_000, 50_000_000);
        let v = daily_budget_status(&s);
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
        settled(&s, 3000, 1000, 250_000);
        let v = daily_budget_status(&s);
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
        settled(&s, 10, 10, 600_000);
        let v = daily_budget_status(&s);
        assert_eq!(v["cost_exhausted"], true);
        assert_eq!(v["tokens_exhausted"], false);
        assert_eq!(v["exhausted"], true);
        assert_eq!(v["remaining_cost_usd"], 0.0);
        assert!(v["remaining_tokens"].is_null(), "{v}");
    }

    #[test]
    fn token_cap_reached_exhausts() {
        let s = state("5000", "0");
        settled(&s, 4000, 1000, 1);
        let v = daily_budget_status(&s);
        assert_eq!(v["tokens_exhausted"], true);
        assert_eq!(v["cost_exhausted"], false);
        assert_eq!(v["exhausted"], true);
        assert_eq!(v["remaining_tokens"], 0);
        assert!(v["remaining_cost_usd"].is_null(), "{v}");
    }

    #[test]
    fn live_reservations_count_and_expired_ones_do_not() {
        let s = state("10000", "1.00");
        reserve_budget(&s, Provider::Anthropic, "m", "ask", "ask:live", "alice", 2000, 300_000).unwrap();
        let swept = reserve_budget(&s, Provider::Anthropic, "m", "ask", "ask:swept", "alice", 1000, 100_000).unwrap();
        release_budget(&s, swept);
        let stale = reserve_budget(&s, Provider::Anthropic, "m", "ask", "ask:stale", "alice", 5000, 500_000).unwrap();
        // Timed out but not yet swept: still `reserved`, with an expiry in the past.
        s.store
            .db
            .lock()
            .unwrap()
            .execute("UPDATE llm_usage SET expires_ms=?2 WHERE id=?1", params![stale, now_ms() - 60_000])
            .unwrap();
        let v = daily_budget_status(&s);
        assert_eq!(v["used_tokens"], 2000, "{v}");
        assert_eq!(v["used_cost_usd"], 0.3);
        assert_eq!(v["remaining_tokens"], 8000);
        assert_eq!(v["remaining_cost_usd"], 0.7);
        assert_eq!(v["exhausted"], false);
        let status: String = s
            .store
            .db
            .lock()
            .unwrap()
            .query_row("SELECT status FROM llm_usage WHERE id=?1", params![stale], |r| r.get(0))
            .unwrap();
        assert_eq!(status, "reserved", "the status read changes nothing");
    }
}
