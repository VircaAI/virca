// SPDX-License-Identifier: AGPL-3.0-only

//! 2-tier per-turn AI trace storage (`L5` / `P5`):
//! - SQLite index (`ai_turn` + `ai_tool_span`) aligned with OpenTelemetry `gen_ai.*` semantics.
//! - Redacted JSONL file bodies under `<data_dir>/ai/traces/<run_id>.jsonl` with 14-day rotation.
//! - HTTP read (`GET /api/ai/runs/:id/trace`) and anonymized eval fixture export
//!   (`GET /api/ai/runs/:id/export-eval`).

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::api::StatusCode;
use regex::Regex;
use rusqlite::params;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use virca_ai::{CanonicalMsg, TurnSnapshot};
use virca_proto::now_ms;

use crate::api::{err, ApiResult};
use crate::caller::Principal;
use crate::state::State;

pub const TRACE_RETENTION_DAYS: i64 = 14;
pub const TRACE_RETENTION_MS: i64 = TRACE_RETENTION_DAYS * 86_400_000;
const REDACTED: &str = "[REDACTED]";

pub const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS ai_turn (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id        TEXT NOT NULL,
  turn_no       INTEGER NOT NULL,
  consumer      TEXT NOT NULL DEFAULT '',
  owner         TEXT NOT NULL DEFAULT '',
  provider      TEXT NOT NULL,
  model         TEXT NOT NULL,
  prompt_id     TEXT NOT NULL DEFAULT '',
  prompt_hash   TEXT NOT NULL DEFAULT '',
  stop_reason   TEXT NOT NULL DEFAULT '',
  latency_ms    INTEGER NOT NULL DEFAULT 0,
  ttft_ms       INTEGER NOT NULL DEFAULT 0,
  tool_ms       INTEGER NOT NULL DEFAULT 0,
  input_tokens  INTEGER NOT NULL DEFAULT 0,
  output_tokens INTEGER NOT NULL DEFAULT 0,
  cache_read    INTEGER NOT NULL DEFAULT 0,
  cache_write   INTEGER NOT NULL DEFAULT 0,
  cost_micros   INTEGER NOT NULL DEFAULT 0,
  tool_count    INTEGER NOT NULL DEFAULT 0,
  error         TEXT NOT NULL DEFAULT '',
  created_ms    INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS ai_turn_run ON ai_turn(run_id, turn_no);
CREATE INDEX IF NOT EXISTS ai_turn_created ON ai_turn(created_ms);
-- The trace list groups turns by run and pages on each run's first turn time.
CREATE INDEX IF NOT EXISTS ai_turn_run_created ON ai_turn(run_id, created_ms);

CREATE TABLE IF NOT EXISTS ai_tool_span (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  turn_id      INTEGER NOT NULL REFERENCES ai_turn(id) ON DELETE CASCADE,
  call_id      TEXT NOT NULL,
  tool_name    TEXT NOT NULL,
  duration_ms  INTEGER NOT NULL DEFAULT 0,
  is_error     INTEGER NOT NULL DEFAULT 0,
  output_bytes INTEGER NOT NULL DEFAULT 0,
  truncated    INTEGER NOT NULL DEFAULT 0,
  linked_ref   TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS ai_tool_span_turn ON ai_tool_span(turn_id);
";

#[derive(Debug, Clone)]
pub struct TraceRunMeta {
    pub run_id: String,
    pub consumer: String,
    pub owner: String,
    pub prompt_id: String,
    pub prompt_hash: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AiToolSpanRow {
    pub id: i64,
    pub turn_id: i64,
    pub call_id: String,
    pub tool_name: String,
    pub duration_ms: u64,
    pub is_error: bool,
    pub output_bytes: usize,
    pub truncated: bool,
    pub linked_ref: String,
    pub otel_attributes: Value,
}

#[derive(Debug, Clone, Serialize)]
pub struct AiTurnRow {
    pub id: i64,
    pub run_id: String,
    pub turn_no: u32,
    pub consumer: String,
    pub owner: String,
    pub provider: String,
    pub model: String,
    pub prompt_id: String,
    pub prompt_hash: String,
    pub stop_reason: String,
    pub latency_ms: u64,
    pub ttft_ms: u64,
    pub tool_ms: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read: u64,
    pub cache_write: u64,
    pub cost_micros: u64,
    pub tool_count: u32,
    pub error: String,
    pub created_ms: i64,
    pub otel_attributes: Value,
    pub spans: Vec<AiToolSpanRow>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceSpanEntry {
    pub call_id: String,
    pub tool_name: String,
    pub input: Value,
    pub output: String,
    pub duration_ms: u64,
    pub is_error: bool,
    pub output_bytes: usize,
    pub truncated: bool,
    pub linked_ref: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceTurnEntry {
    pub schema_ver: u32,
    pub run_id: String,
    pub turn_no: u32,
    pub consumer: String,
    pub created_ms: i64,
    pub provider: String,
    pub model: String,
    pub prompt_id: String,
    pub prompt_hash: String,
    pub stop_reason: String,
    pub latency_ms: u64,
    pub ttft_ms: u64,
    pub tool_ms: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read: u64,
    pub cache_write: u64,
    pub cost_micros: u64,
    pub error: String,
    #[serde(default)]
    pub user_input: String,
    pub assistant_text: String,
    #[serde(default)]
    pub tool_calls: Vec<Value>,
    #[serde(default)]
    pub spans: Vec<TraceSpanEntry>,
    pub otel_attributes: Value,
}

pub fn is_safe_run_id(run_id: &str) -> bool {
    !run_id.is_empty()
        && run_id.len() <= 128
        && run_id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

pub fn traces_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("ai").join("traces")
}

pub fn trace_file_path(data_dir: &Path, run_id: &str) -> Option<PathBuf> {
    if !is_safe_run_id(run_id) {
        return None;
    }
    Some(traces_dir(data_dir).join(format!("{run_id}.jsonl")))
}

/// Masks API keys, bearer/basic credentials, PEM keys, and sensitive key/value patterns.
pub fn redact_secrets(input: &str) -> String {
    virca_log::redact::redact_with(input, REDACTED, "[REDACTED_PRIVATE_KEY]")
}

fn is_sensitive_json_key(key: &str) -> bool {
    let k = key.to_ascii_lowercase();
    // Never mask benign LLM token count metadata fields.
    if matches!(
        k.as_str(),
        "input_tokens"
            | "output_tokens"
            | "cache_read_tokens"
            | "cache_write_tokens"
            | "max_tokens"
            | "total_tokens"
            | "token_count"
            | "prompt_tokens"
            | "completion_tokens"
    ) {
        return false;
    }
    k.contains("api_key")
        || k.contains("apikey")
        || k.contains("secret")
        || k.contains("password")
        || k.contains("passwd")
        || k.contains("private_key")
        || k.contains("authorization")
        || k.contains("cookie")
        || k == "token"
        || k.ends_with("_token")
        || k.ends_with("-token")
}

/// Recursively redacts sensitive fields and secret patterns from arbitrary JSON values.
pub fn redact_json(val: &Value) -> Value {
    match val {
        Value::String(s) => Value::String(redact_secrets(s)),
        Value::Array(arr) => Value::Array(arr.iter().map(redact_json).collect()),
        Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                if is_sensitive_json_key(k) {
                    out.insert(k.clone(), Value::String(REDACTED.into()));
                } else {
                    out.insert(k.clone(), redact_json(v));
                }
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

fn latest_user_text(messages: &[CanonicalMsg]) -> String {
    for msg in messages.iter().rev() {
        if let CanonicalMsg::User { text } = msg {
            return text.clone();
        }
    }
    String::new()
}

fn turn_otel_attrs(
    provider: &str,
    model: &str,
    stop_reason: &str,
    input_tokens: u64,
    output_tokens: u64,
    cache_read: u64,
    cache_write: u64,
) -> Value {
    json!({
        "gen_ai.system": provider,
        "gen_ai.request.model": model,
        "gen_ai.response.finish_reasons": [stop_reason],
        "gen_ai.usage.input_tokens": input_tokens,
        "gen_ai.usage.output_tokens": output_tokens,
        "gen_ai.usage.cache_read.input_tokens": cache_read,
        "gen_ai.usage.cache_creation.input_tokens": cache_write,
    })
}

fn span_otel_attrs(call_id: &str, tool_name: &str, is_error: bool, linked_ref: &str) -> Value {
    let mut obj = json!({
        "gen_ai.tool.call.id": call_id,
        "gen_ai.tool.name": tool_name,
        "error.type": if is_error { Value::String("tool_error".into()) } else { Value::Null },
    });
    if !linked_ref.is_empty() {
        obj["virca.linked_ref"] = Value::String(linked_ref.to_string());
    }
    obj
}

/// Writes one `ai.call` audit entry for one model API call: who it ran for, the consumer, the
/// provider and model, token counts, cost, and `ok` or the (masked, shortened) error. Never the
/// prompt, the answer, or a key.
#[allow(clippy::too_many_arguments)]
pub fn audit_ai_call(
    s: &State,
    actor: &str,
    consumer: &str,
    target: &str,
    provider: &str,
    model: &str,
    input_tokens: u64,
    output_tokens: u64,
    cost_micros: u64,
    error: &str,
) {
    let outcome = if error.is_empty() {
        "ok".to_string()
    } else {
        let e: String = redact_secrets(error).chars().take(200).collect();
        format!("error={e}")
    };
    let detail = format!(
        "consumer={consumer} provider={provider} model={model} in={input_tokens} out={output_tokens} cost=${:.6} {outcome}",
        cost_micros as f64 / 1_000_000.0
    );
    s.store.audit(actor, "ai.call", target, &detail, now_ms());
}

/// Whether a turn record stands for a model API call: limit and budget stops, and AI switched off
/// or not configured, are refused before any call.
pub fn turn_made_a_call(tr: &virca_ai::TurnTrace) -> bool {
    !matches!(tr.stop_reason.as_str(), "limit_exceeded" | "budget_exceeded")
        && !tr.error.contains(crate::ai::profiles::AI_DISABLED)
        && !tr.error.contains(crate::ai::profiles::AI_NOT_CONFIGURED)
}

/// Persists one turn's indexed metrics to SQLite (`ai_turn` + `ai_tool_span`) and appends the
/// masked JSONL body to `<data_dir>/ai/traces/<run_id>.jsonl`. A turn that made a model API call
/// is also audited as `ai.call` for `actor`.
pub fn record_turn(s: &State, meta: &TraceRunMeta, actor: &str, snap: &TurnSnapshot<'_>) {
    let Some(tr) = snap.trace else { return };
    if turn_made_a_call(tr) {
        audit_ai_call(
            s,
            actor,
            &meta.consumer,
            &meta.run_id,
            &tr.provider,
            &tr.model,
            tr.usage.input_tokens,
            tr.usage.output_tokens,
            tr.usage.cost_micros,
            &tr.error,
        );
    }
    if !is_safe_run_id(&meta.run_id) {
        return;
    }

    let now = now_ms();
    let masked_error = redact_secrets(&tr.error);
    let masked_assistant = redact_secrets(&tr.assistant_text);
    let masked_user = redact_secrets(&latest_user_text(snap.messages));

    let turn_id_res: rusqlite::Result<i64> = (|| {
        let db = s.store.db.lock().unwrap();
        db.execute(
            "INSERT INTO ai_turn (
                run_id, turn_no, consumer, owner, provider, model, prompt_id, prompt_hash,
                stop_reason, latency_ms, ttft_ms, tool_ms,
                input_tokens, output_tokens, cache_read, cache_write,
                cost_micros, tool_count, error, created_ms
             ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20)",
            params![
                meta.run_id,
                tr.turn_no as i64,
                meta.consumer,
                meta.owner,
                tr.provider,
                tr.model,
                meta.prompt_id,
                meta.prompt_hash,
                tr.stop_reason,
                tr.latency_ms as i64,
                tr.ttft_ms as i64,
                tr.tool_ms as i64,
                tr.usage.input_tokens as i64,
                tr.usage.output_tokens as i64,
                tr.usage.cache_read_tokens as i64,
                tr.usage.cache_write_tokens as i64,
                tr.usage.cost_micros as i64,
                tr.spans.len() as i64,
                masked_error,
                now,
            ],
        )?;
        let tid = db.last_insert_rowid();
        for sp in &tr.spans {
            db.execute(
                "INSERT INTO ai_tool_span (
                    turn_id, call_id, tool_name, duration_ms, is_error, output_bytes, truncated, linked_ref
                 ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
                params![
                    tid,
                    sp.call_id,
                    sp.tool_name,
                    sp.duration_ms as i64,
                    i64::from(sp.is_error),
                    sp.output_bytes as i64,
                    i64::from(sp.truncated),
                    sp.linked_ref,
                ],
            )?;
        }
        Ok(tid)
    })();

    if let Err(e) = turn_id_res {
        tracing::warn!(target: "ai.trace", run_id = %meta.run_id, error = %e, "failed to record ai_turn");
        return;
    }

    let masked_tool_calls: Vec<Value> = tr
        .tool_calls
        .iter()
        .map(|tc| {
            json!({
                "id": tc.id,
                "name": tc.name,
                "input": redact_json(&tc.input),
            })
        })
        .collect();
    let masked_spans: Vec<TraceSpanEntry> = tr
        .spans
        .iter()
        .map(|sp| TraceSpanEntry {
            call_id: sp.call_id.clone(),
            tool_name: sp.tool_name.clone(),
            input: redact_json(&sp.input),
            output: redact_secrets(&sp.output),
            duration_ms: sp.duration_ms,
            is_error: sp.is_error,
            output_bytes: sp.output_bytes,
            truncated: sp.truncated,
            linked_ref: sp.linked_ref.clone(),
        })
        .collect();

    let entry = TraceTurnEntry {
        schema_ver: 1,
        run_id: meta.run_id.clone(),
        turn_no: tr.turn_no,
        consumer: meta.consumer.clone(),
        created_ms: now,
        provider: tr.provider.clone(),
        model: tr.model.clone(),
        prompt_id: meta.prompt_id.clone(),
        prompt_hash: meta.prompt_hash.clone(),
        stop_reason: tr.stop_reason.clone(),
        latency_ms: tr.latency_ms,
        ttft_ms: tr.ttft_ms,
        tool_ms: tr.tool_ms,
        input_tokens: tr.usage.input_tokens,
        output_tokens: tr.usage.output_tokens,
        cache_read: tr.usage.cache_read_tokens,
        cache_write: tr.usage.cache_write_tokens,
        cost_micros: tr.usage.cost_micros,
        error: masked_error,
        user_input: masked_user,
        assistant_text: masked_assistant,
        tool_calls: masked_tool_calls,
        spans: masked_spans,
        otel_attributes: turn_otel_attrs(
            &tr.provider,
            &tr.model,
            &tr.stop_reason,
            tr.usage.input_tokens,
            tr.usage.output_tokens,
            tr.usage.cache_read_tokens,
            tr.usage.cache_write_tokens,
        ),
    };

    if let Some(path) = trace_file_path(&s.data_dir, &meta.run_id) {
        // Never write a trace into a directory or file others could read.
        let file = path.parent().map_or(Ok(()), create_private_dir).and_then(|()| private_append(&path));
        match (file, serde_json::to_string(&entry)) {
            (Ok(mut f), Ok(line)) => {
                let _ = writeln!(f, "{line}");
            }
            (Err(e), _) => {
                tracing::warn!(target: "ai.trace", path = %path.display(), error = %e, "trace file not written")
            }
            _ => {}
        }
    }
}

/// Traces hold prompts and tool output: on Unix only the vserv user may list or read them.
fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir)
    }
}

/// Opens a trace file for appending, owner-only on Unix even when an older vserv left it 0644.
fn private_append(path: &Path) -> std::io::Result<fs::File> {
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        opts.mode(0o600);
        let f = opts.open(path)?;
        f.set_permissions(fs::Permissions::from_mode(0o600))?;
        Ok(f)
    }
    #[cfg(not(unix))]
    {
        opts.open(path)
    }
}

/// Setting key of the days traces are kept (VPILOT console -> AI settings).
pub const RETENTION_KEY: &str = "trace.retention_days";

/// Days traces are kept: `trace.retention_days`, else `TRACE_RETENTION_DAYS` (14).
pub fn retention_days(s: &State) -> i64 {
    s.store
        .setting(RETENTION_KEY)
        .ok()
        .flatten()
        .and_then(|v| v.trim().parse::<i64>().ok())
        .filter(|d| (1..=3650).contains(d))
        .unwrap_or(TRACE_RETENTION_DAYS)
}

/// Purges trace rows and JSONL files older than the retention ([`retention_days`]).
pub fn purge_expired_traces(s: &State) -> usize {
    let cutoff = now_ms().saturating_sub(retention_days(s) * 86_400_000);
    purge_expired_traces_before(s, cutoff)
}

/// Filters of the console's trace list (all optional).
#[derive(Debug, Default, Deserialize)]
pub struct TraceQuery {
    /// Runs that started at or after / before these times (ms).
    #[serde(default)]
    pub since_ms: Option<i64>,
    #[serde(default)]
    pub until_ms: Option<i64>,
    /// ask, schedule, incident, chat or other (see [`run_kind`]).
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub model: String,
    /// "ok" or "error".
    #[serde(default)]
    pub result: String,
    /// A source reference: `ask:12`, `schedule:3`, `incident:7`, or a run id.
    #[serde(rename = "ref", default)]
    pub reference: String,
    /// Runs per page: default [`PAGE_DEFAULT`], at most [`PAGE_MAX`].
    #[serde(default)]
    pub limit: Option<u32>,
    /// Keyset cursor (`next` of the previous page, `<started_ms>:<run_id>`): runs older than it.
    #[serde(default)]
    pub before: String,
}

pub const PAGE_DEFAULT: u32 = 50;
pub const PAGE_MAX: u32 = 200;

/// The SQL test of a run kind on `run_id` (the prefixes [`run_kind`] reads).
fn kind_sql(kind: &str) -> Option<&'static str> {
    Some(match kind {
        "ask" => "run_id LIKE 'ask\\_%' ESCAPE '\\'",
        "schedule" => "run_id LIKE 'sched\\_%' ESCAPE '\\'",
        "incident" => "run_id LIKE 'inc\\_%' ESCAPE '\\'",
        "chat" => "(run_id LIKE 'run\\_%' ESCAPE '\\' OR run_id LIKE 'thr\\_%' ESCAPE '\\')",
        "other" => {
            "NOT (run_id LIKE 'ask\\_%' ESCAPE '\\' OR run_id LIKE 'sched\\_%' ESCAPE '\\' OR run_id LIKE 'inc\\_%' ESCAPE '\\' \
             OR run_id LIKE 'run\\_%' ESCAPE '\\' OR run_id LIKE 'thr\\_%' ESCAPE '\\')"
        }
        _ => return None,
    })
}

/// What started a run and its source reference, from the run id VSERV gave it:
/// `ask_<id>_<run>`, `sched_<id>_<run>`, `inc_<incident>_<action>`, else a Web AI chat run.
pub fn run_kind(run_id: &str) -> (&'static str, String) {
    let id_after = |prefix: &str| {
        run_id.strip_prefix(prefix).and_then(|rest| rest.split('_').next()).filter(|n| !n.is_empty()).map(String::from)
    };
    if let Some(n) = id_after("ask_") {
        ("ask", format!("ask:{n}"))
    } else if let Some(n) = id_after("sched_") {
        ("schedule", format!("schedule:{n}"))
    } else if let Some(n) = id_after("inc_") {
        ("incident", format!("incident:{n}"))
    } else if run_id.starts_with("run_") || run_id.starts_with("thr_") {
        ("chat", String::new())
    } else {
        ("other", String::new())
    }
}

/// The run id prefix a source reference matches (`ask:12` -> `ask_12_`), or None for a run id.
fn ref_prefix(reference: &str) -> Option<String> {
    let (kind, n) = reference.split_once(':')?;
    if n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let p = match kind {
        "ask" => "ask",
        "schedule" => "sched",
        "incident" => "inc",
        _ => return None,
    };
    Some(format!("{p}_{n}_"))
}

/// Recorded runs, newest first, for the VPILOT console: one row per run with its turns summed,
/// one page at a time. Pages are keyset pages on (start, run id), so runs with the same start time
/// are neither repeated nor skipped; `next` is the cursor of the following page (null on the last).
/// Everyone with `trace.all` (console viewers) or `settings.manage` sees every run; others only
/// their own.
pub fn list_runs(s: &State, p: &Principal, q: &TraceQuery) -> ApiResult<Value> {
    p.need("view")?;
    let all = p.has("trace.all") || p.has("settings.manage");
    let limit = q.limit.unwrap_or(PAGE_DEFAULT).clamp(1, PAGE_MAX) as usize;
    let before = match q.before.trim() {
        "" => None,
        c => {
            let (ms, id) = c.split_once(':').ok_or_else(|| err(StatusCode::BAD_REQUEST, "bad cursor"))?;
            Some((ms.parse::<i64>().map_err(|_| err(StatusCode::BAD_REQUEST, "bad cursor"))?, id.to_string()))
        }
    };
    let keep_days = retention_days(s);
    let mut sql = String::from(
        "SELECT run_id, MIN(created_ms), MAX(created_ms), MIN(consumer), MIN(owner),
                (SELECT model FROM ai_turn t2 WHERE t2.run_id=t.run_id ORDER BY turn_no DESC, id DESC LIMIT 1),
                COUNT(*), SUM(input_tokens), SUM(output_tokens), SUM(cost_micros), SUM(latency_ms + tool_ms),
                SUM(tool_count), MAX(CASE WHEN error != '' THEN error ELSE '' END)
         FROM ai_turn t WHERE 1=1",
    );
    let mut args: Vec<rusqlite::types::Value> = Vec::new();
    let mut arg = |sql: &mut String, cond: &str, v: rusqlite::types::Value| {
        args.push(v);
        sql.push_str(&cond.replace('?', &format!("?{}", args.len())));
    };
    if !all {
        arg(&mut sql, " AND owner=?", p.who().into());
    }
    if !q.model.is_empty() {
        arg(&mut sql, " AND model=?", q.model.clone().into());
    }
    if !q.reference.is_empty() {
        match ref_prefix(&q.reference) {
            Some(prefix) => {
                arg(&mut sql, " AND run_id LIKE ? ESCAPE '\\'", format!("{}%", prefix.replace('_', "\\_")).into())
            }
            None => arg(&mut sql, " AND run_id=?", q.reference.clone().into()),
        }
    }
    if !q.kind.is_empty() {
        let k = kind_sql(&q.kind)
            .ok_or_else(|| err(StatusCode::BAD_REQUEST, "kind: ask, schedule, incident, chat or other"))?;
        sql.push_str(" AND ");
        sql.push_str(k);
    }
    sql.push_str(" GROUP BY run_id");
    let mut having = Vec::new();
    if let Some(v) = q.since_ms {
        having.push(format!("MIN(created_ms) >= {v}"));
    }
    if let Some(v) = q.until_ms {
        having.push(format!("MIN(created_ms) < {v}"));
    }
    match q.result.as_str() {
        "ok" => having.push("MAX(error != '') = 0".into()),
        "error" => having.push("MAX(error != '') = 1".into()),
        _ => {}
    }
    if let Some((ms, id)) = &before {
        args.push((*ms).into());
        let m = args.len();
        args.push(id.clone().into());
        having.push(format!("(MIN(created_ms) < ?{m} OR (MIN(created_ms) = ?{m} AND run_id < ?{}))", m + 1));
    }
    if !having.is_empty() {
        sql.push_str(" HAVING ");
        sql.push_str(&having.join(" AND "));
    }
    sql.push_str(&format!(" ORDER BY MIN(created_ms) DESC, run_id DESC LIMIT {}", limit + 1));
    let db = s.store.db.lock().unwrap();
    let mut st = db.prepare(&sql).map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let rows = st
        .query_map(rusqlite::params_from_iter(args.iter()), |r| {
            let run_id: String = r.get(0)?;
            let started: i64 = r.get(1)?;
            let last: i64 = r.get(2)?;
            let cost = r.get::<_, i64>(9)?.max(0) as u64;
            let error: String = r.get(12)?;
            let (kind, reference) = run_kind(&run_id);
            Ok(json!({
                "run_id": run_id,
                "kind": kind,
                "ref": reference,
                "started_ms": started,
                "last_ms": last,
                "consumer": r.get::<_, String>(3)?,
                "owner": r.get::<_, String>(4)?,
                "model": r.get::<_, Option<String>>(5)?.unwrap_or_default(),
                "turns": r.get::<_, i64>(6)?,
                "input_tokens": r.get::<_, i64>(7)?,
                "output_tokens": r.get::<_, i64>(8)?,
                "cost_micros": cost,
                "cost_usd": virca_ai::micros_to_usd(cost),
                "duration_ms": r.get::<_, i64>(10)?,
                "tool_calls": r.get::<_, i64>(11)?,
                "result": if error.is_empty() { "ok" } else { "error" },
                "error": error,
            }))
        })
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .flatten()
        .collect::<Vec<_>>();
    let mut rows = rows;
    let next = (rows.len() > limit).then(|| {
        rows.truncate(limit);
        let last = &rows[limit - 1];
        format!("{}:{}", last["started_ms"], last["run_id"].as_str().unwrap_or(""))
    });
    Ok(json!({"runs": rows, "next": next, "limit": limit, "retention_days": keep_days}))
}

/// Purges trace rows (`created_ms < cutoff_ms`) and JSONL files whose mtime is older than
/// `cutoff_ms` or whose DB rows were all expired.
pub fn purge_expired_traces_before(s: &State, cutoff_ms: i64) -> usize {
    let mut removed = 0usize;
    let expired_run_ids: Vec<String> = {
        let db = s.store.db.lock().unwrap();
        let mut stmt = match db.prepare(
            "SELECT DISTINCT run_id FROM ai_turn
             WHERE created_ms < ?1
               AND run_id NOT IN (SELECT DISTINCT run_id FROM ai_turn WHERE created_ms >= ?1)",
        ) {
            Ok(st) => st,
            Err(_) => return 0,
        };
        let ids: Vec<String> =
            stmt.query_map([cutoff_ms], |r| r.get(0)).ok().map(|it| it.flatten().collect()).unwrap_or_default();
        if let Ok(n) = db.execute("DELETE FROM ai_turn WHERE created_ms < ?1", [cutoff_ms]) {
            removed = removed.saturating_add(n);
        }
        ids
    };

    let dir = traces_dir(&s.data_dir);
    for rid in &expired_run_ids {
        if let Some(p) = trace_file_path(&s.data_dir, rid) {
            if fs::remove_file(&p).is_ok() {
                removed = removed.saturating_add(1);
            }
        }
    }

    let cutoff_sys = UNIX_EPOCH + Duration::from_millis(cutoff_ms.max(0) as u64);
    if let Ok(rd) = fs::read_dir(&dir) {
        for entry in rd.flatten() {
            let p = entry.path();
            if p.extension().and_then(|e| e.to_str()) != Some("jsonl") {
                continue;
            }
            let modified = entry.metadata().and_then(|m| m.modified()).unwrap_or(SystemTime::now());
            if modified < cutoff_sys && fs::remove_file(&p).is_ok() {
                removed = removed.saturating_add(1);
            }
        }
    }
    removed
}

fn load_turns_for_run(s: &State, run_id: &str) -> ApiResult<Vec<AiTurnRow>> {
    let db = s.store.db.lock().unwrap();
    let mut stmt = db
        .prepare(
            "SELECT id, run_id, turn_no, consumer, owner, provider, model, prompt_id, prompt_hash,
                    stop_reason, latency_ms, ttft_ms, tool_ms,
                    input_tokens, output_tokens, cache_read, cache_write,
                    cost_micros, tool_count, error, created_ms
             FROM ai_turn WHERE run_id=?1 ORDER BY turn_no ASC, id ASC",
        )
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let mut turns: Vec<AiTurnRow> = stmt
        .query_map([run_id], |r| {
            let provider: String = r.get(5)?;
            let model: String = r.get(6)?;
            let stop_reason: String = r.get(9)?;
            let input_tokens = r.get::<_, i64>(13)?.max(0) as u64;
            let output_tokens = r.get::<_, i64>(14)?.max(0) as u64;
            let cache_read = r.get::<_, i64>(15)?.max(0) as u64;
            let cache_write = r.get::<_, i64>(16)?.max(0) as u64;
            let otel =
                turn_otel_attrs(&provider, &model, &stop_reason, input_tokens, output_tokens, cache_read, cache_write);
            Ok(AiTurnRow {
                id: r.get(0)?,
                run_id: r.get(1)?,
                turn_no: r.get::<_, i64>(2)?.max(0) as u32,
                consumer: r.get(3)?,
                owner: r.get(4)?,
                provider,
                model,
                prompt_id: r.get(7)?,
                prompt_hash: r.get(8)?,
                stop_reason,
                latency_ms: r.get::<_, i64>(10)?.max(0) as u64,
                ttft_ms: r.get::<_, i64>(11)?.max(0) as u64,
                tool_ms: r.get::<_, i64>(12)?.max(0) as u64,
                input_tokens,
                output_tokens,
                cache_read,
                cache_write,
                cost_micros: r.get::<_, i64>(17)?.max(0) as u64,
                tool_count: r.get::<_, i64>(18)?.max(0) as u32,
                error: r.get(19)?,
                created_ms: r.get(20)?,
                otel_attributes: otel,
                spans: Vec::new(),
            })
        })
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .flatten()
        .collect();

    if turns.is_empty() {
        return Ok(turns);
    }

    let mut span_stmt = db
        .prepare(
            "SELECT id, turn_id, call_id, tool_name, duration_ms, is_error, output_bytes, truncated, linked_ref
             FROM ai_tool_span WHERE turn_id=?1 ORDER BY id ASC",
        )
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    for t in &mut turns {
        let spans: Vec<AiToolSpanRow> = span_stmt
            .query_map([t.id], |r| {
                let call_id: String = r.get(2)?;
                let tool_name: String = r.get(3)?;
                let is_error = r.get::<_, i64>(5)? != 0;
                let linked_ref: String = r.get(8)?;
                let otel = span_otel_attrs(&call_id, &tool_name, is_error, &linked_ref);
                Ok(AiToolSpanRow {
                    id: r.get(0)?,
                    turn_id: r.get(1)?,
                    call_id,
                    tool_name,
                    duration_ms: r.get::<_, i64>(4)?.max(0) as u64,
                    is_error,
                    output_bytes: r.get::<_, i64>(6)?.max(0) as usize,
                    truncated: r.get::<_, i64>(7)? != 0,
                    linked_ref,
                    otel_attributes: otel,
                })
            })
            .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
            .flatten()
            .collect();
        t.spans = spans;
    }

    Ok(turns)
}

fn load_jsonl_entries(data_dir: &Path, run_id: &str) -> Vec<TraceTurnEntry> {
    let Some(path) = trace_file_path(data_dir, run_id) else {
        return Vec::new();
    };
    let Ok(raw) = fs::read_to_string(&path) else {
        return Vec::new();
    };
    raw.lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| serde_json::from_str::<TraceTurnEntry>(l).ok())
        .collect()
}

fn ensure_trace_access(_s: &State, p: &Principal, run_id: &str, turns: &[AiTurnRow]) -> ApiResult<()> {
    p.need("view")?;
    if !is_safe_run_id(run_id) {
        return Err(err(StatusCode::BAD_REQUEST, "invalid run_id"));
    }
    if p.has("settings.manage") || p.has("trace.all") {
        return Ok(());
    }
    if let Some(first) = turns.first() {
        if first.owner == p.who() {
            return Ok(());
        }
        return Err(err(StatusCode::FORBIDDEN, "trace belongs to another user"));
    }
    Err(err(StatusCode::NOT_FOUND, "no trace found for run"))
}

/// `GET /api/ai/runs/:id/trace`
pub fn get_run_trace(s: &State, p: &Principal, run_id: &str) -> ApiResult<Value> {
    let turns = load_turns_for_run(s, run_id)?;
    ensure_trace_access(s, p, run_id, &turns)?;
    if turns.is_empty() {
        return Err(err(StatusCode::NOT_FOUND, "no trace found for run"));
    }
    let entries = load_jsonl_entries(&s.data_dir, run_id);

    let total_latency_ms: u64 = turns.iter().map(|t| t.latency_ms).sum();
    let total_tool_ms: u64 = turns.iter().map(|t| t.tool_ms).sum();
    let first_ttft_ms: u64 = turns.first().map(|t| t.ttft_ms).unwrap_or(0);
    let total_in: u64 = turns.iter().map(|t| t.input_tokens).sum();
    let total_out: u64 = turns.iter().map(|t| t.output_tokens).sum();
    let total_cache_read: u64 = turns.iter().map(|t| t.cache_read).sum();
    let total_cache_write: u64 = turns.iter().map(|t| t.cache_write).sum();
    let total_cost_micros: u64 = turns.iter().map(|t| t.cost_micros).sum();
    let total_tool_calls: u32 = turns.iter().map(|t| t.tool_count).sum();
    let cache_denom = total_in.saturating_add(total_cache_read);
    let cache_hit_rate = if cache_denom > 0 { (total_cache_read as f64) / (cache_denom as f64) } else { 0.0 };

    let first = &turns[0];
    let last = turns.last().unwrap();

    Ok(json!({
        "run_id": run_id,
        "consumer": first.consumer,
        "owner": first.owner,
        "prompt_id": first.prompt_id,
        "prompt_hash": first.prompt_hash,
        "summary": {
            "turns": turns.len(),
            "tool_calls": total_tool_calls,
            "latency_ms": total_latency_ms,
            "first_ttft_ms": first_ttft_ms,
            "tool_ms": total_tool_ms,
            "input_tokens": total_in,
            "output_tokens": total_out,
            "cache_read_tokens": total_cache_read,
            "cache_write_tokens": total_cache_write,
            "cache_hit_rate": cache_hit_rate,
            "cost_micros": total_cost_micros,
            "cost_usd": virca_ai::micros_to_usd(total_cost_micros),
        },
        "otel_attributes": {
            "gen_ai.system": last.provider,
            "gen_ai.request.model": last.model,
            "gen_ai.usage.input_tokens": total_in,
            "gen_ai.usage.output_tokens": total_out,
            "gen_ai.usage.cache_read.input_tokens": total_cache_read,
            "gen_ai.usage.cache_creation.input_tokens": total_cache_write,
        },
        "turns": turns,
        "entries": entries,
    }))
}

fn anonymize_text(input: &str, owner: &str) -> String {
    static IPV4_RE: OnceLock<Regex> = OnceLock::new();
    static EMAIL_RE: OnceLock<Regex> = OnceLock::new();
    static HOST_RE: OnceLock<Regex> = OnceLock::new();

    let ip_re = IPV4_RE.get_or_init(|| Regex::new(r"\b(?:\d{1,3}\.){3}\d{1,3}\b").unwrap());
    let email_re = EMAIL_RE.get_or_init(|| Regex::new(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b").unwrap());
    let host_re = HOST_RE.get_or_init(|| {
        Regex::new(r"\b(?:[a-zA-Z0-9-]+\.)+(?:internal|local|corp|prod|staging|svc|cluster)\b").unwrap()
    });

    let mut out = redact_secrets(input);
    out = email_re.replace_all(&out, "user@example.invalid").into_owned();
    out = ip_re.replace_all(&out, "198.51.100.1").into_owned();
    out = host_re.replace_all(&out, "host-1.example.invalid").into_owned();
    if !owner.is_empty() && owner.len() >= 3 {
        out = out.replace(owner, "eval_user");
    }
    out
}

fn anonymize_json(val: &Value, owner: &str) -> Value {
    match redact_json(val) {
        Value::String(s) => Value::String(anonymize_text(&s, owner)),
        Value::Array(arr) => Value::Array(arr.into_iter().map(|v| anonymize_json(&v, owner)).collect()),
        Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                out.insert(k, anonymize_json(&v, owner));
            }
            Value::Object(out)
        }
        other => other,
    }
}

/// `GET /api/ai/runs/:id/export-eval`
/// Produces an anonymized `virca-eval` scenario fixture (JSON + YAML) from a recorded run trace.
pub fn export_run_eval(s: &State, p: &Principal, run_id: &str) -> ApiResult<Value> {
    let turns = load_turns_for_run(s, run_id)?;
    ensure_trace_access(s, p, run_id, &turns)?;
    if turns.is_empty() {
        return Err(err(StatusCode::NOT_FOUND, "no trace found for run"));
    }
    let entries = load_jsonl_entries(&s.data_dir, run_id);
    let first = &turns[0];
    let owner = &first.owner;

    let mut sandbox_tools_map: BTreeMap<String, Value> = BTreeMap::new();
    let mut scripted_turns: Vec<Value> = Vec::new();
    let mut must_call_tools: Vec<String> = Vec::new();
    let mut initial_user = String::new();

    if !entries.is_empty() {
        for e in &entries {
            if initial_user.is_empty() && !e.user_input.trim().is_empty() {
                initial_user = anonymize_text(&e.user_input, owner);
            }
            let tool_calls: Vec<Value> = e.tool_calls.iter().map(|tc| anonymize_json(tc, owner)).collect();
            for sp in &e.spans {
                if !must_call_tools.contains(&sp.tool_name) {
                    must_call_tools.push(sp.tool_name.clone());
                }
                let out_clean = anonymize_text(&sp.output, owner);
                let out_val =
                    serde_json::from_str::<Value>(&out_clean).unwrap_or_else(|_| json!({ "output": out_clean }));
                sandbox_tools_map.entry(sp.tool_name.clone()).or_insert_with(|| {
                    json!({
                        "name": sp.tool_name,
                        "description": format!("Anonymized fixture tool {}", sp.tool_name),
                        "input_schema": { "type": "object", "properties": {} },
                        "behavior": {
                            "kind": "static_json",
                            "output": out_val,
                        }
                    })
                });
            }
            scripted_turns.push(json!({
                "text": anonymize_text(&e.assistant_text, owner),
                "tool_calls": tool_calls,
                "stop_reason": e.stop_reason,
                "input_tokens": e.input_tokens,
                "output_tokens": e.output_tokens,
                "cache_read_tokens": e.cache_read,
                "cache_write_tokens": e.cache_write,
            }));
        }
    } else {
        for t in &turns {
            for sp in &t.spans {
                if !must_call_tools.contains(&sp.tool_name) {
                    must_call_tools.push(sp.tool_name.clone());
                }
                sandbox_tools_map.entry(sp.tool_name.clone()).or_insert_with(|| {
                    json!({
                        "name": sp.tool_name,
                        "description": format!("Anonymized fixture tool {}", sp.tool_name),
                        "input_schema": { "type": "object", "properties": {} },
                        "behavior": { "kind": "static_json", "output": {} }
                    })
                });
            }
            scripted_turns.push(json!({
                "text": "",
                "tool_calls": [],
                "stop_reason": t.stop_reason,
                "input_tokens": t.input_tokens,
                "output_tokens": t.output_tokens,
                "cache_read_tokens": t.cache_read,
                "cache_write_tokens": t.cache_write,
            }));
        }
    }

    if initial_user.is_empty() {
        initial_user = "Anonymized user request".into();
    }

    let prompt_id = if first.prompt_id.is_empty() { "work_ask".to_string() } else { first.prompt_id.clone() };

    let suffix: String = run_id.chars().rev().take(8).collect::<String>().chars().rev().collect();
    let fixture = json!({
        "id": format!("exported_{suffix}"),
        "name": format!("Exported eval fixture ({})", first.consumer),
        "category": "runtime",
        "description": "Anonymized replay fixture exported from production AI trace.",
        "prompt_id": prompt_id,
        "principal": {
            "username": "eval_user",
            "role": "operator",
            "perms": ["view", "run.execute"],
        },
        "sandbox_tools": sandbox_tools_map.into_values().collect::<Vec<_>>(),
        "initial_messages": [initial_user],
        "scripted_turns": scripted_turns,
        "assertions": {
            "expected_outcome": "completed_text",
            "must_call_tools": must_call_tools,
            "verify_tool_result_pairing": true,
        },
    });

    let yaml = serde_yaml::to_string(&fixture).unwrap_or_default();
    Ok(json!({
        "anonymized": true,
        "prompt_id": prompt_id,
        "prompt_hash": first.prompt_hash,
        "fixture": fixture,
        "yaml": yaml,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use virca_ai::{ToolCall, ToolSpanRecord, TurnTrace, Usage};

    /// Removes the test's data dir when dropped, also when the test fails.
    struct TempDir(PathBuf);
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn isolated_state(name: &str) -> (State, TempDir) {
        let dir = std::env::temp_dir().join(format!(
            "vserv-trace-test-{}-{}",
            name,
            &uuid::Uuid::new_v4().simple().to_string()[..10]
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let mut s = State::for_test();
        s.data_dir = dir.clone();
        (s, TempDir(dir))
    }

    #[test]
    fn redacts_api_keys_tokens_headers_and_preserves_token_counts() {
        let raw = "key=sk-ant-api03-ABCDEF1234567890 openai=sk-proj-1234567890abcdef123456 \
                   Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature123456 \
                   aws=AKIAIOSFODNN7EXAMPLE slack=xoxb-1234567890-abcdef123456 \
                   password=supersecret99 mcp=vmcp_0123456789abcdef0123 ask=vask_fedcba9876543210fedc";
        let masked = redact_secrets(raw);
        for leaked in [
            "sk-ant-api03",
            "sk-proj-1234567890",
            "eyJhbGciOiJIUzI1NiJ9",
            "AKIAIOSFODNN7EXAMPLE",
            "xoxb-1234567890",
            "supersecret99",
            "vmcp_0123456789abcdef",
            "vask_fedcba9876543210",
        ] {
            assert!(!masked.contains(leaked), "secret leaked: {leaked} in {masked}");
        }
        assert!(masked.contains("[REDACTED]"));

        // Korean right before or after a token (no space) still redacts it and keeps the text.
        let ko = redact_secrets("토큰vmcp_0123456789abcdef0123은 vevt_abcdef0123456789abcd를 확인");
        assert_eq!(ko, "토큰[REDACTED]은 [REDACTED]를 확인");
        assert_eq!(redact_secrets("xvmcp_0123456789abcdef0123"), "xvmcp_0123456789abcdef0123", "part of a longer word");

        let val = json!({
            "api_key": "sk-ant-secret-12345678",
            "input_tokens": 420,
            "output_tokens": 99,
            "nested": { "bot_token": "999999999:AAH1234567890abcdefghijklmnopqrstuv" }
        });
        let mval = redact_json(&val);
        assert_eq!(mval["api_key"], "[REDACTED]");
        assert_eq!(mval["input_tokens"], 420);
        assert_eq!(mval["output_tokens"], 99);
        assert_eq!(mval["nested"]["bot_token"], "[REDACTED]");
    }

    #[test]
    fn records_sql_and_masked_jsonl_serves_trace_export_and_rotates_after_14_days() {
        let (s, _dir) = isolated_state("full");
        let alice = Principal::for_test(&s, "alice", "operator", false);
        let bob = Principal::for_test(&s, "bob", "operator", false);

        let meta = TraceRunMeta {
            run_id: "run_trace_demo_01".into(),
            consumer: "interactive".into(),
            owner: "alice".into(),
            prompt_id: "work_ask".into(),
            prompt_hash: "abc123hash".into(),
        };
        let trace = TurnTrace {
            turn_no: 1,
            provider: "anthropic".into(),
            model: "claude-sonnet-5-5".into(),
            stop_reason: "tool_use".into(),
            latency_ms: 320,
            ttft_ms: 85,
            tool_ms: 40,
            usage: Usage {
                input_tokens: 500,
                output_tokens: 120,
                cache_read_tokens: 300,
                cache_write_tokens: 100,
                cost_micros: 4200,
            },
            assistant_text: "Checking host 10.20.30.40 for alice@corp.example with sk-ant-api03-SECRET999999".into(),
            tool_calls: vec![ToolCall {
                id: "tc_1".into(),
                name: "inspect_host".into(),
                input: json!({"host": "web-1.prod", "api_key": "sk-proj-secretvalue1234567890"}),
                provider_meta: None,
            }],
            spans: vec![ToolSpanRecord {
                call_id: "tc_1".into(),
                tool_name: "inspect_host".into(),
                input: json!({"host": "web-1.prod", "api_key": "sk-proj-secretvalue1234567890"}),
                output: "Bearer secret_token_value_12345 host=10.20.30.40".into(),
                duration_ms: 40,
                is_error: false,
                output_bytes: 46,
                truncated: false,
                linked_ref: "exec:ex_99".into(),
            }],
            error: String::new(),
        };
        let msgs =
            vec![CanonicalMsg::User { text: "Inspect 10.20.30.40 owned by alice (contact alice@corp.example)".into() }];
        let snap = TurnSnapshot {
            provider: "anthropic",
            model: "claude-sonnet-5-5",
            turns: 1,
            input_tokens: 500,
            output_tokens: 120,
            cost_micros: 4200,
            messages: &msgs,
            trace: Some(&trace),
        };
        record_turn(&s, &meta, "admin", &snap);

        // Verify JSONL exists and contains NO raw secret.
        let p = trace_file_path(&s.data_dir, "run_trace_demo_01").unwrap();
        let raw_jsonl = fs::read_to_string(&p).unwrap();
        assert!(!raw_jsonl.contains("SECRET999999"), "secret leaked to JSONL: {raw_jsonl}");
        assert!(!raw_jsonl.contains("secret_token_value_12345"));
        assert!(!raw_jsonl.contains("secretvalue1234567890"));
        assert!(raw_jsonl.contains("gen_ai.system"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
            assert_eq!(fs::metadata(p.parent().unwrap()).unwrap().permissions().mode() & 0o777, 0o700);
        }

        #[cfg(unix)]
        {
            // A trace file an older vserv left world-readable is made owner-only on next append.
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
            drop(private_append(&p).unwrap());
            assert_eq!(fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
        }

        // Verify access control: bob gets 403, alice gets full trace.
        assert_eq!(get_run_trace(&s, &bob, "run_trace_demo_01").unwrap_err().0, StatusCode::FORBIDDEN);
        let view = get_run_trace(&s, &alice, "run_trace_demo_01").unwrap();
        assert_eq!(view["summary"]["turns"], 1);
        assert_eq!(view["summary"]["first_ttft_ms"], 85);
        assert_eq!(view["summary"]["cache_read_tokens"], 300);
        assert_eq!(view["otel_attributes"]["gen_ai.system"], "anthropic");
        assert_eq!(view["turns"][0]["spans"][0]["linked_ref"], "exec:ex_99");

        // Verify anonymized eval export strips IPs, emails, owner, and secrets.
        let exported = export_run_eval(&s, &alice, "run_trace_demo_01").unwrap();
        let yaml = exported["yaml"].as_str().unwrap();
        assert!(!yaml.contains("10.20.30.40"));
        assert!(!yaml.contains("alice@corp.example"));
        assert!(!yaml.contains("SECRET999999"));
        assert!(yaml.contains("inspect_host"));

        // Verify 14-day retention rotation cleans both SQLite rows and JSONL file.
        let future_cutoff = now_ms() + TRACE_RETENTION_MS + 10_000;
        let purged = purge_expired_traces_before(&s, future_cutoff);
        assert!(purged >= 2, "expected turn row + jsonl file purged, got {purged}");
        assert!(!p.exists(), "expired JSONL file should be removed");
        assert_eq!(get_run_trace(&s, &alice, "run_trace_demo_01").unwrap_err().0, StatusCode::NOT_FOUND);
    }
}
