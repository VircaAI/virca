// SPDX-License-Identifier: AGPL-3.0-only
//! LLM usage for the console's Usage screen: settled model calls (`llm_usage`) summed per day, per
//! model, per consumer and per requester over a period, and today's usage against every budget,
//! counted the way [`crate::ai::budget::reserve_budget`] counts it (settled calls plus live
//! reservations), so a budget that refuses calls shows as exhausted here.

use rusqlite::params;
use serde::Deserialize;
use serde_json::{json, Value};
use virca_ai::micros_to_usd;
use virca_proto::now_ms;

use crate::ai::budget::BILLABLE_TOKENS_SQL;
use crate::ai::profiles::{
    ask_max_cost_micros, ask_max_tokens, daily_max_cost_micros, daily_max_tokens, daily_schedule_share_pct,
};
use crate::api::{err, ApiResult, StatusCode};
use crate::caller::Principal;
use crate::state::State;

/// Longest period summed at once.
pub const MAX_DAYS: i64 = 366;
/// Rows per breakdown (the rest are summed into "other").
const TOP: usize = 20;
/// A budget at or above this share is a warning.
pub const WARN_PCT: f64 = 80.0;

#[derive(Debug, Default, Deserialize)]
pub struct UsageQuery {
    /// First and last day (`YYYY-MM-DD`, local time); default: the last 14 days.
    #[serde(default)]
    pub from: String,
    #[serde(default)]
    pub to: String,
}

fn day(d: &str) -> ApiResult<chrono::NaiveDate> {
    chrono::NaiveDate::parse_from_str(d, "%Y-%m-%d").map_err(|_| err(StatusCode::BAD_REQUEST, format!("bad day {d}")))
}

/// One budget: used against its limit (0 = unlimited), and whether it warns or refuses.
fn budget(name: &str, label: &str, unit: &str, used: f64, limit: f64, refusal: &str) -> Value {
    let pct = if limit > 0.0 { used / limit * 100.0 } else { 0.0 };
    let state = if limit <= 0.0 {
        "unlimited"
    } else if used >= limit {
        "exhausted"
    } else if pct >= WARN_PCT {
        "warning"
    } else {
        "ok"
    };
    json!({
        "name": name, "label": label, "unit": unit, "used": used, "limit": limit,
        "pct": (pct * 10.0).round() / 10.0, "state": state,
        "message": if state == "exhausted" { refusal } else { "" },
    })
}

/// (tokens, micros) of today's settled calls plus live reservations, optionally one consumer only.
fn counted_today(s: &State, today: &str, consumer: Option<&str>) -> (u64, u64) {
    let now = now_ms();
    let db = s.store.db.lock().unwrap();
    let sql = format!(
        "SELECT
            COALESCE(SUM(CASE WHEN status='reserved' THEN reserved_tokens ELSE {BILLABLE_TOKENS_SQL} END), 0),
            COALESCE(SUM(CASE WHEN status='reserved' THEN reserved_micros ELSE actual_micros END), 0)
         FROM llm_usage
         WHERE day=?1 AND (status='settled' OR (status='reserved' AND expires_ms >= ?2))
           AND (?3 IS NULL OR consumer=?3)"
    );
    let (t, m): (i64, i64) =
        db.query_row(&sql, params![today, now, consumer], |r| Ok((r.get(0)?, r.get(1)?))).unwrap_or((0, 0));
    (t.max(0) as u64, m.max(0) as u64)
}

/// Today's usage against every budget (daily tokens and cost, the schedule share of both, the
/// largest single Ask against the per-Ask limits).
pub fn budgets(s: &State, today: &str) -> Vec<Value> {
    const DAILY: &str = "daily LLM budget exceeded; resets at 00:00";
    const SHARE: &str = "daily schedule LLM budget share exceeded; resets at 00:00";
    const ASK: &str = "an Ask reached its per-Ask limit and was stopped";
    let (tokens, micros) = counted_today(s, today, None);
    let (st, sm) = counted_today(s, today, Some("schedule"));
    let max_t = daily_max_tokens(s);
    let max_m = daily_max_cost_micros(s);
    let share = daily_schedule_share_pct(s);
    let (ask_t, ask_m): (i64, i64) = s
        .store
        .db
        .lock()
        .unwrap()
        .query_row(
            &format!(
                "SELECT COALESCE(MAX(t), 0), COALESCE(MAX(m), 0) FROM (
                   SELECT SUM({BILLABLE_TOKENS_SQL}) AS t, SUM(actual_micros) AS m FROM llm_usage
                   WHERE day=?1 AND status='settled' AND consumer='ask' GROUP BY ref_id)"
            ),
            params![today],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap_or((0, 0));
    let usd = |m: u64| micros_to_usd(m);
    let share_of = |max: u64| if max == 0 { 0 } else { max.saturating_mul(share) / 100 };
    vec![
        budget("daily_tokens", "Daily tokens", "tokens", tokens as f64, max_t as f64, DAILY),
        budget("daily_cost", "Daily cost", "usd", usd(micros), usd(max_m), DAILY),
        budget(
            "schedule_tokens",
            &format!("AI schedules: {share}% of daily tokens"),
            "tokens",
            st as f64,
            share_of(max_t) as f64,
            SHARE,
        ),
        budget(
            "schedule_cost",
            &format!("AI schedules: {share}% of daily cost"),
            "usd",
            usd(sm),
            usd(share_of(max_m)),
            SHARE,
        ),
        budget("ask_tokens", "Largest Ask today: tokens", "tokens", ask_t.max(0) as f64, ask_max_tokens(s) as f64, ASK),
        budget(
            "ask_cost",
            "Largest Ask today: cost",
            "usd",
            usd(ask_m.max(0) as u64),
            usd(ask_max_cost_micros(s)),
            ASK,
        ),
    ]
}

fn breakdown(s: &State, by: &str, from: &str, to: &str) -> ApiResult<Vec<Value>> {
    let col = match by {
        "model" => "model",
        "consumer" => "consumer",
        "requester" => "requester",
        _ => return Err(err(StatusCode::BAD_REQUEST, "bad breakdown")),
    };
    let db = s.store.db.lock().unwrap();
    let mut st = db
        .prepare(&format!(
            "SELECT {col}, COUNT(*), SUM(input_tokens), SUM(output_tokens), SUM(cache_read), SUM(cache_write),
                    SUM({BILLABLE_TOKENS_SQL}), SUM(actual_micros)
             FROM llm_usage WHERE status='settled' AND day BETWEEN ?1 AND ?2
             GROUP BY {col} ORDER BY SUM(actual_micros) DESC, SUM({BILLABLE_TOKENS_SQL}) DESC"
        ))
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let rows: Vec<(String, [i64; 7])> = st
        .query_map(params![from, to], |r| {
            Ok((r.get(0)?, [r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?]))
        })
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .flatten()
        .collect();
    let row = |name: &str, v: [i64; 7]| {
        json!({
            "name": name, "calls": v[0], "input_tokens": v[1], "output_tokens": v[2], "cache_read": v[3],
            "cache_write": v[4], "tokens": v[5], "cost_usd": micros_to_usd(v[6].max(0) as u64),
        })
    };
    let mut out: Vec<Value> = rows.iter().take(TOP).map(|(n, v)| row(n, *v)).collect();
    if rows.len() > TOP {
        let mut rest = [0i64; 7];
        for (_, v) in &rows[TOP..] {
            for k in 0..7 {
                rest[k] += v[k];
            }
        }
        out.push(row(&format!("{} others", rows.len() - TOP), rest));
    }
    Ok(out)
}

/// The Usage screen: daily totals over a period, breakdowns, and today's budgets.
pub fn report(s: &State, p: &Principal, q: &UsageQuery) -> ApiResult<Value> {
    p.need("view")?;
    let today = chrono::Local::now().date_naive();
    let to = if q.to.is_empty() { today } else { day(&q.to)? };
    let from = if q.from.is_empty() { to - chrono::Duration::days(13) } else { day(&q.from)? };
    if from > to {
        return Err(err(StatusCode::BAD_REQUEST, "from is after to"));
    }
    if (to - from).num_days() >= MAX_DAYS {
        return Err(err(StatusCode::BAD_REQUEST, format!("a period of at most {MAX_DAYS} days")));
    }
    let (f, t) = (from.format("%Y-%m-%d").to_string(), to.format("%Y-%m-%d").to_string());
    let daily: Vec<Value> = {
        let db = s.store.db.lock().unwrap();
        let mut st = db
            .prepare(&format!(
                "SELECT day, COUNT(*), SUM(input_tokens), SUM(output_tokens), SUM(cache_read), SUM(cache_write),
                        SUM({BILLABLE_TOKENS_SQL}), SUM(actual_micros)
                 FROM llm_usage WHERE status='settled' AND day BETWEEN ?1 AND ?2 GROUP BY day"
            ))
            .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        let found: std::collections::HashMap<String, [i64; 7]> = st
            .query_map(params![f, t], |r| {
                Ok((r.get(0)?, [r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?]))
            })
            .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
            .flatten()
            .collect();
        // Every day of the period, quiet days as zero, so charts have no holes.
        from.iter_days()
            .take_while(|d| *d <= to)
            .map(|d| {
                let k = d.format("%Y-%m-%d").to_string();
                let v = found.get(&k).copied().unwrap_or_default();
                json!({
                    "day": k, "calls": v[0], "input_tokens": v[1], "output_tokens": v[2], "cache_read": v[3],
                    "cache_write": v[4], "tokens": v[5], "cost_usd": micros_to_usd(v[6].max(0) as u64),
                })
            })
            .collect()
    };
    let today_s = today.format("%Y-%m-%d").to_string();
    Ok(json!({
        "from": f,
        "to": t,
        "today": today_s,
        "timezone": chrono::Local::now().format("%:z").to_string(),
        "daily": daily,
        "by_model": breakdown(s, "model", &f, &t)?,
        "by_consumer": breakdown(s, "consumer", &f, &t)?,
        "by_requester": breakdown(s, "requester", &f, &t)?,
        "budgets": budgets(s, &today_s),
        "warn_pct": WARN_PCT,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn viewer() -> Principal {
        Principal { name: "v".into(), perms: vec!["view".into()] }
    }

    #[allow(clippy::too_many_arguments)]
    fn call(s: &State, day: &str, consumer: &str, ref_id: &str, who: &str, model: &str, tokens: i64, micros: i64) {
        s.store
            .db
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO llm_usage (day, consumer, ref_id, requester, provider, model, status, input_tokens,
                   output_tokens, cache_read, actual_micros, created_ms, expires_ms)
                 VALUES (?1, ?2, ?3, ?4, 'openai', ?5, 'settled', ?6, 0, 7, ?7, 0, 0)",
                params![day, consumer, ref_id, who, model, tokens, micros],
            )
            .unwrap();
    }

    #[test]
    fn sums_days_breakdowns_and_flags_an_exhausted_schedule_share() {
        let s = State::for_test();
        let today = chrono::Local::now().format("%Y-%m-%d").to_string();
        let old = (chrono::Local::now().date_naive() - chrono::Duration::days(3)).format("%Y-%m-%d").to_string();
        s.store.set_setting("llm.daily.max_tokens", "10000", "t", 1).unwrap();
        s.store.set_setting("llm.daily.schedule_share_pct", "10", "t", 1).unwrap();
        s.store.set_setting("llm.ask.max_tokens", "5000", "t", 1).unwrap();
        s.store.set_setting("llm.daily.max_cost_usd", "0", "t", 1).unwrap();
        call(&s, &today, "schedule", "sched:1", "mem_watch", "m1", 1000, 100);
        call(&s, &today, "ask", "ask:1", "kim", "m2", 4200, 300);
        call(&s, &today, "ask", "ask:2", "lee", "m2", 300, 30);
        call(&s, &old, "ask", "ask:0", "kim", "m1", 50, 5);
        // A reservation of the same day counts against the budget, as reserve_budget counts it.
        s.store
            .db
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO llm_usage (day, consumer, ref_id, requester, provider, model, status, reserved_tokens,
                   created_ms, expires_ms) VALUES (?1, 'ask', 'ask:3', 'kim', 'openai', 'm2', 'reserved', 3000, 0, ?2)",
                params![today, now_ms() + 60_000],
            )
            .unwrap();
        let r = report(&s, &viewer(), &UsageQuery::default()).unwrap();
        let daily = r["daily"].as_array().unwrap();
        assert_eq!(daily.len(), 14, "every day of the period");
        let t = daily.iter().find(|d| d["day"] == today.as_str()).unwrap();
        assert_eq!((t["calls"].clone(), t["input_tokens"].clone()), (json!(3), json!(5500)));
        assert_eq!(daily.iter().find(|d| d["day"] == old.as_str()).unwrap()["calls"], 1);
        assert_eq!(r["by_model"][0]["name"], "m2", "most costly first");
        assert_eq!(r["by_consumer"].as_array().unwrap().len(), 2);
        assert!(r["by_requester"].as_array().unwrap().iter().any(|x| x["name"] == "mem_watch"));

        let b = |name: &str| r["budgets"].as_array().unwrap().iter().find(|b| b["name"] == name).unwrap().clone();
        // 5500 settled + 3000 reserved of 10000: a warning.
        assert_eq!(
            (b("daily_tokens")["used"].clone(), b("daily_tokens")["state"].clone()),
            (json!(8500.0), json!("warning"))
        );
        // 1000 of a 10% share of 10000: exhausted, with the refusal VSERV saw.
        let share = b("schedule_tokens");
        assert_eq!((share["limit"].clone(), share["state"].clone()), (json!(1000.0), json!("exhausted")));
        assert!(share["message"].as_str().unwrap().contains("schedule LLM budget share exceeded"));
        assert_eq!(b("daily_cost")["state"], "unlimited");
        assert_eq!(
            (b("ask_tokens")["used"].clone(), b("ask_tokens")["state"].clone()),
            (json!(4200.0), json!("warning"))
        );

        let q = UsageQuery { from: "2026-01-02".into(), to: "2026-01-01".into() };
        assert_eq!(report(&s, &viewer(), &q).unwrap_err().0, StatusCode::BAD_REQUEST);
        let q = UsageQuery { from: "2024-01-01".into(), to: "2026-01-01".into() };
        assert_eq!(report(&s, &viewer(), &q).unwrap_err().0, StatusCode::BAD_REQUEST);
        assert_eq!(report(&s, &Principal::default(), &UsageQuery::default()).unwrap_err().0, StatusCode::FORBIDDEN);
    }
}
