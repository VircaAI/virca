// SPDX-License-Identifier: AGPL-3.0-only

//! `query(source, opts)` for ActionPage: rows from VSERV's own records.
//!
//! Every source reads rows of one time range (`range` | `window` | `stime`/`etime`, default the
//! last 24 hours), then the same steps run for all: equality filters, server-side aggregation
//! (`group_by`, `agg`, `bucket`), `sort`, `limit` and `fields`. Bounds (rows scanned, report files
//! and bytes read) cut the result and mark it truncated instead of failing.

use std::collections::HashMap;

use actionbook::page::{query_duration_ms, Tz};
use actionbook::Literal;
use chrono::{Datelike, Duration as CDuration, Local, NaiveDate, TimeZone};
use rusqlite::params;
use serde_json::{json, Map, Value as J};

use crate::registry::State;

pub const DEFAULT_LIMIT: usize = 1000;
pub const MAX_LIMIT: usize = 10_000;
/// Rows read from the database for one query before filtering and aggregation.
const SCAN_MAX: usize = 100_000;
const REPORT_MAX_DAYS: i64 = 31;
const REPORT_MAX_FILES: usize = 2000;
const REPORT_MAX_BYTES: u64 = 64 * 1024 * 1024;
const DAY_MS: i64 = 86_400_000;

/// Options every source takes.
pub const COMMON_OPTIONS: &[&str] =
    &["range", "window", "stime", "etime", "fields", "sort", "limit", "group_by", "agg", "bucket"];
pub const WINDOWS: &[&str] = &["today", "yesterday", "this_week", "last_week", "this_month", "last_month"];
pub const AGG_FUNCS: &[&str] = &["count", "sum", "avg", "min", "max", "p50", "p95", "p99", "distinct"];

/// One source: name, filter options, required options, row fields, the time column, description.
pub struct Source {
    pub name: &'static str,
    pub filters: &'static [&'static str],
    pub required: &'static [&'static str],
    pub fields: &'static [&'static str],
    pub time: &'static str,
    pub description: &'static str,
}

pub const SOURCES: &[Source] = &[
    Source {
        name: "book/runs",
        filters: &["book", "host", "status", "requester", "fw_exid", "err_code"],
        required: &[],
        fields: &["br_exid", "book", "version", "host", "host_id", "status", "err_code", "err_msg", "requester", "fw_exid", "created", "started", "ended", "duration"],
        time: "created",
        description: "ActionBook runs (execution table), newest first. host matches the hostname or the host id.",
    },
    Source {
        name: "book/reports",
        filters: &["book", "host", "status", "step"],
        required: &["book"],
        fields: &["br_exid", "book", "host", "step", "time", "<top-level keys of the report() data>"],
        time: "time",
        description: "report(data) lines of one ActionBook's runs, read from the run logs. book is required; at most 31 days, 2000 runs and 64 MB of logs (more is cut and marked truncated). Top-level keys of data become columns (a non-struct data is the column value); use dot paths (\"result.size\") for nested values in fields, sort, group_by and agg.",
    },
    Source {
        name: "flow/runs",
        filters: &["name", "status", "requester"],
        required: &[],
        fields: &["fw_exid", "name", "version", "status", "error", "summary", "durable", "books", "requester", "started", "ended", "duration"],
        time: "started",
        description: "ActionFlow runs (flow_run table), newest first. books = ActionBook runs it started.",
    },
    Source {
        name: "flow/run",
        filters: &["fw_exid", "kind"],
        required: &["fw_exid"],
        fields: &["kind (run|step|book|report|log)", "run: fw_exid name version status error summary requester started ended duration", "step: step status message started ended duration", "book: br_exid book host status err_code err_msg started ended duration", "report: step time + data keys", "log: level step text time"],
        time: "",
        description: "One ActionFlow run in detail: one run row, then its steps, the ActionBook runs it started, its report() data and its log lines, each row tagged by kind. The time range does not apply.",
    },
    Source {
        name: "incidents",
        filters: &["name", "severity", "opened", "state", "group_key"],
        required: &[],
        fields: &["id", "name", "title", "severity", "count", "opened", "state", "by", "attrs", "recurred", "group_key", "created", "actions"],
        time: "created",
        description: "Incidents, newest first. name = cluster (opened by the fixed key), agent (formed by the incident agent) or the sender's name; by = {field: value} it was clustered by (action_group, host); attrs = its fixed attributes (group_by: [\"attrs.team\"] works). opened = notified (false = record only); state = open | resolved; recurred = it came back after closing automatically. actions = [{run, by}] the ActionBook and ActionFlow runs linked to it. Needs incident.view; without it the rows are left out and the call is marked filtered.",
    },
    Source {
        name: "approvals",
        filters: &["status", "kind", "name", "approver", "requester"],
        required: &[],
        fields: &["id", "kind", "name", "version", "host", "requester", "via", "approver", "status", "self_approved", "created", "decided", "wait", "target"],
        time: "created",
        description: "Run approvals, newest first. wait = decided - created (ms); target = the br_exid or fw_exid once started.",
    },
    Source {
        name: "schedules",
        filters: &["name", "kind", "status"],
        required: &[],
        fields: &["name", "kind", "target", "cron", "enabled", "planned", "fired", "status", "ref", "detail", "fails_in_row"],
        time: "fired",
        description: "Schedule firings (schedule_run with its schedule), newest first. status: started | skipped_overlap | skipped_misfire | flow_not_reviewed | owner_inactive | role_exceeded | ai_disabled | failed. fails_in_row = firings in a row that did not start, up to this one.",
    },
];

/// Whether `perms` may read `src`'s rows (incidents need incident.view, the rest view).
pub fn readable(perms: &crate::perms::Perms, src: &Source) -> bool {
    perms.has(if src.name == "incidents" { "incident.view" } else { "view" })
}

pub fn source(name: &str) -> Option<&'static Source> {
    SOURCES.iter().find(|s| s.name == name)
}

/// Rows of one call plus what happened.
#[derive(Debug, Default)]
pub struct Outcome {
    pub rows: Vec<J>,
    pub truncated: bool,
    /// Rows left out because the caller may not see them.
    pub filtered: usize,
}

/// Who asks and when.
pub struct Ctx<'a> {
    pub state: &'a State,
    pub perms: &'a crate::perms::Perms,
    pub now_ms: i64,
    pub tz: Tz,
}

// ---- checks ----------------------------------------------------------------------------------

/// Checks literal arguments of a `query(...)` call at save time. Values only known at run time
/// are checked then.
pub fn check_literal(args: &[Literal]) -> Vec<String> {
    let mut out = Vec::new();
    let Some(Literal::Str(name)) = args.first() else { return out };
    let Some(src) = source(name) else {
        out.push(format!(
            "query: unknown source \"{name}\" ({})",
            SOURCES.iter().map(|s| s.name).collect::<Vec<_>>().join(", ")
        ));
        return out;
    };
    let fields = match args.get(1) {
        Some(Literal::Struct(f)) => f,
        Some(Literal::Dynamic) => return out,
        Some(Literal::Null) | None => {
            for r in src.required {
                out.push(format!("query(\"{name}\"): opts.{r} is required"));
            }
            return out;
        }
        Some(_) => {
            out.push(format!("query(\"{name}\"): opts must be a struct"));
            return out;
        }
    };
    for (k, v) in fields {
        if !COMMON_OPTIONS.contains(&k.as_str()) && !src.filters.contains(&k.as_str()) {
            out.push(unknown_option(src, k));
            continue;
        }
        let lit = lit_json(v);
        if let Some(j) = lit {
            if let Err(e) = check_value(k, &j) {
                out.push(format!("query(\"{name}\"): {e}"));
            }
        }
    }
    for r in src.required {
        if !fields.iter().any(|(k, _)| k == r) {
            out.push(format!("query(\"{name}\"): opts.{r} is required"));
        }
    }
    out
}

fn unknown_option(src: &Source, k: &str) -> String {
    format!(
        "query(\"{}\"): unknown option \"{k}\" (options: {}; filters: {})",
        src.name,
        COMMON_OPTIONS.join(", "),
        if src.filters.is_empty() { "none".to_string() } else { src.filters.join(", ") }
    )
}

/// A fully literal value as JSON; None when any part is dynamic.
fn lit_json(l: &Literal) -> Option<J> {
    Some(match l {
        Literal::Str(s) => J::String(s.clone()),
        Literal::Number(n) => json!(n),
        Literal::Bool(b) => J::Bool(*b),
        Literal::Null => J::Null,
        Literal::Array(xs) => J::Array(xs.iter().map(lit_json).collect::<Option<Vec<_>>>()?),
        Literal::Struct(fs) => {
            let mut m = Map::new();
            for (k, v) in fs {
                m.insert(k.clone(), lit_json(v)?);
            }
            J::Object(m)
        }
        Literal::Dynamic => return None,
    })
}

/// Checks one option value (literal or at run time).
fn check_value(key: &str, v: &J) -> Result<(), String> {
    match key {
        "range" if query_duration_ms(v.as_str().unwrap_or("")).is_none() => {
            Err(format!("range must be a duration such as 24h or 7d, got {v}"))
        }
        "bucket" if query_duration_ms(v.as_str().unwrap_or("")).is_none() => {
            Err(format!("bucket must be a duration such as 1h or 1d, got {v}"))
        }
        "window" if !WINDOWS.contains(&v.as_str().unwrap_or("")) => {
            Err(format!("window must be one of {}, got {v}", WINDOWS.join(", ")))
        }
        "stime" | "etime" if !v.is_number() => Err(format!("{key} must be epoch milliseconds, got {v}")),
        "limit" if !v.is_number() => Err(format!("limit must be a number, got {v}")),
        "agg" => {
            let Some(m) = v.as_object() else {
                return Err("agg must be a struct of name: \"count\" | \"sum(col)\" …".into());
            };
            for (name, e) in m {
                parse_agg(e.as_str().unwrap_or("")).map_err(|err| format!("agg.{name}: {err}"))?;
            }
            Ok(())
        }
        "group_by" | "fields" if !(v.is_array() || v.is_string()) => {
            Err(format!("{key} must be an array of column names"))
        }
        "sort" if !(v.is_string() || v.is_array()) => Err("sort must be a column name, \"-col\" for descending".into()),
        _ => Ok(()),
    }
}

// ---- aggregation expressions -----------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
enum Agg {
    Count,
    CountIf { col: String, value: String, negate: bool },
    Sum(String),
    Avg(String),
    Min(String),
    Max(String),
    Pct(String, f64),
    Distinct(String),
}

fn parse_agg(e: &str) -> Result<Agg, String> {
    let e = e.trim();
    if e == "count" {
        return Ok(Agg::Count);
    }
    let (f, arg) =
        e.strip_suffix(')').and_then(|x| x.split_once('(')).map(|(f, a)| (f.trim(), a.trim())).ok_or_else(|| {
            format!("\"{e}\": use count, count(col=value), sum(col), avg, min, max, p50, p95, p99 or distinct(col)")
        })?;
    if arg.is_empty() {
        return Err(format!("\"{e}\": name a column"));
    }
    let col = arg.to_string();
    Ok(match f {
        "count" => {
            let (c, v, negate) = match arg.split_once("!=") {
                Some((c, v)) => (c, v, true),
                None => {
                    let (c, v) =
                        arg.split_once('=').ok_or_else(|| format!("\"{e}\": count needs col=value or col!=value"))?;
                    (c, v, false)
                }
            };
            Agg::CountIf { col: c.trim().into(), value: v.trim().trim_matches('"').into(), negate }
        }
        "sum" => Agg::Sum(col),
        "avg" => Agg::Avg(col),
        "min" => Agg::Min(col),
        "max" => Agg::Max(col),
        "p50" => Agg::Pct(col, 50.0),
        "p95" => Agg::Pct(col, 95.0),
        "p99" => Agg::Pct(col, 99.0),
        "distinct" => Agg::Distinct(col),
        _ => return Err(format!("\"{e}\": unknown function {f} ({})", AGG_FUNCS.join(", "))),
    })
}

// ---- running ---------------------------------------------------------------------------------

fn str_list(v: Option<&J>) -> Vec<String> {
    match v {
        Some(J::Array(a)) => a.iter().map(text).filter(|s| !s.is_empty()).collect(),
        Some(J::String(s)) => s.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect(),
        _ => vec![],
    }
}

/// A JSON value as plain text (strings without quotes).
fn text(v: &J) -> String {
    match v {
        J::String(s) => s.clone(),
        J::Null => String::new(),
        other => other.to_string(),
    }
}

/// `row[path]`: an exact key first, then a dot path into nested values.
fn get<'a>(row: &'a J, path: &str) -> &'a J {
    if let Some(v) = row.get(path) {
        return v;
    }
    let mut cur = row;
    for seg in path.split('.') {
        cur = match cur.get(seg) {
            Some(v) => v,
            None => return &J::Null,
        };
    }
    cur
}

fn num(v: &J) -> Option<f64> {
    match v {
        J::Number(n) => n.as_f64(),
        J::String(s) => s.trim().parse().ok(),
        J::Bool(b) => Some(if *b { 1.0 } else { 0.0 }),
        _ => None,
    }
}

fn jnum(d: f64) -> J {
    if d.fract() == 0.0 && d.abs() < 9.0e15 {
        json!(d as i64)
    } else {
        serde_json::Number::from_f64(d).map(J::Number).unwrap_or(J::Null)
    }
}

/// Start of the local day containing `ms`.
fn local_day(d: NaiveDate) -> i64 {
    Local.from_local_datetime(&d.and_hms_opt(0, 0, 0).unwrap()).earliest().map(|t| t.timestamp_millis()).unwrap_or(0)
}

/// `[from, to)` of a calendar window in VSERV's local time.
fn window(name: &str, now_ms: i64) -> Option<(i64, i64)> {
    let today = chrono::DateTime::from_timestamp_millis(now_ms)?.with_timezone(&Local).date_naive();
    let monday = today - CDuration::days(today.weekday().num_days_from_monday() as i64);
    let first = today.with_day(1)?;
    let prev_first = (first - CDuration::days(1)).with_day(1)?;
    let next_first = if first.month() == 12 {
        NaiveDate::from_ymd_opt(first.year() + 1, 1, 1)?
    } else {
        NaiveDate::from_ymd_opt(first.year(), first.month() + 1, 1)?
    };
    let (a, b) = match name {
        "today" => (today, today + CDuration::days(1)),
        "yesterday" => (today - CDuration::days(1), today),
        "this_week" => (monday, monday + CDuration::days(7)),
        "last_week" => (monday - CDuration::days(7), monday),
        "this_month" => (first, next_first),
        "last_month" => (prev_first, first),
        _ => return None,
    };
    Some((local_day(a), local_day(b)))
}

/// The time range of a call.
fn time_range(opts: &Map<String, J>, now: i64) -> Result<(i64, i64), String> {
    let has = |k: &str| opts.get(k).is_some_and(|v| !v.is_null());
    let explicit = has("stime") || has("etime");
    if explicit && (has("range") || has("window")) {
        return Err("stime/etime cannot be used with range or window".into());
    }
    if has("range") && has("window") {
        return Err("use range or window, not both".into());
    }
    if let Some(w) = opts.get("window").filter(|v| !v.is_null()) {
        check_value("window", w)?;
        return Ok(window(w.as_str().unwrap_or(""), now).unwrap_or((now - DAY_MS, now)));
    }
    if explicit {
        let st = opts.get("stime").and_then(num).map(|v| v as i64);
        let et = opts.get("etime").and_then(num).map(|v| v as i64);
        return Ok(match (st, et) {
            (Some(a), Some(b)) => (a, b),
            (Some(a), None) => (a, now),
            (None, Some(b)) => (b - DAY_MS, b),
            (None, None) => (now - DAY_MS, now),
        });
    }
    let range = match opts.get("range").filter(|v| !v.is_null()) {
        Some(r) => {
            check_value("range", r)?;
            query_duration_ms(r.as_str().unwrap_or("")).unwrap_or(DAY_MS)
        }
        None => DAY_MS,
    };
    Ok((now - range, now))
}

/// Runs one query.
pub fn run(ctx: &Ctx, source_name: &str, opts: &Map<String, J>) -> Result<Outcome, String> {
    let src = source(source_name).ok_or_else(|| {
        format!("unknown source \"{source_name}\" ({})", SOURCES.iter().map(|s| s.name).collect::<Vec<_>>().join(", "))
    })?;
    for (k, v) in opts {
        if !COMMON_OPTIONS.contains(&k.as_str()) && !src.filters.contains(&k.as_str()) {
            return Err(unknown_option(src, k));
        }
        if !v.is_null() {
            check_value(k, v)?;
        }
    }
    for r in src.required {
        if opts.get(*r).is_none_or(|v| v.is_null() || text(v).is_empty()) {
            return Err(format!("opts.{r} is required for {source_name}"));
        }
    }
    let (from, to) = time_range(opts, ctx.now_ms)?;
    let mut out = fetch(ctx, src, opts, from, to)?;
    filter(&mut out.rows, src, opts);
    aggregate(&mut out.rows, src, opts, &ctx.tz)?;
    if let Some(s) = opts.get("sort").filter(|v| !v.is_null()) {
        sort(&mut out.rows, &str_list(Some(s)));
    }
    let limit = opts.get("limit").and_then(num).map(|l| l.max(0.0) as usize).unwrap_or(DEFAULT_LIMIT).min(MAX_LIMIT);
    if out.rows.len() > limit {
        out.rows.truncate(limit);
        out.truncated = true;
    }
    let fields = str_list(opts.get("fields"));
    if !fields.is_empty() {
        for r in &mut out.rows {
            let mut m = Map::new();
            for f in &fields {
                m.insert(f.clone(), get(r, f).clone());
            }
            *r = J::Object(m);
        }
    }
    Ok(out)
}

/// Equality filters: a value, or an array of allowed values. `host` also matches the host id.
fn filter(rows: &mut Vec<J>, src: &Source, opts: &Map<String, J>) {
    for f in src.filters {
        let Some(want) = opts.get(*f).filter(|v| !v.is_null()) else { continue };
        let wants: Vec<String> = match want {
            J::Array(a) => a.iter().map(text).collect(),
            v => vec![text(v)],
        };
        let cols: &[&str] = if *f == "host" && src.name.starts_with("book/") { &["host", "host_id"] } else { &[*f] };
        rows.retain(|r| cols.iter().any(|c| wants.contains(&text(get(r, c)))));
    }
}

fn aggregate(rows: &mut Vec<J>, src: &Source, opts: &Map<String, J>, tz: &Tz) -> Result<(), String> {
    let group_by = str_list(opts.get("group_by"));
    let bucket = match opts.get("bucket").filter(|v| !v.is_null()) {
        Some(b) => Some(query_duration_ms(b.as_str().unwrap_or("")).ok_or("bad bucket")?),
        None => None,
    };
    let aggs: Vec<(String, Agg)> = match opts.get("agg").and_then(J::as_object) {
        Some(m) => m
            .iter()
            .map(|(k, v)| parse_agg(v.as_str().unwrap_or("")).map(|a| (k.clone(), a)))
            .collect::<Result<_, _>>()?,
        None if !group_by.is_empty() || bucket.is_some() => vec![("count".into(), Agg::Count)],
        None => return Ok(()),
    };
    if bucket.is_some() && src.time.is_empty() {
        return Err(format!("bucket does not apply to {}", src.name));
    }
    let mut order: Vec<Vec<J>> = Vec::new();
    let mut groups: HashMap<String, (Vec<J>, Vec<&J>)> = HashMap::new();
    for r in rows.iter() {
        let mut key: Vec<J> = group_by.iter().map(|g| get(r, g).clone()).collect();
        if let Some(b) = bucket {
            let t = get(r, src.time).as_i64().unwrap_or(0);
            // Day-sized buckets start at local midnight.
            let off = if b % DAY_MS == 0 { tz.offset_ms(t) } else { 0 };
            key.push(json!((t + off).div_euclid(b) * b - off));
        }
        let k = J::Array(key.clone()).to_string();
        let e = groups.entry(k).or_insert_with(|| {
            order.push(key.clone());
            (key, Vec::new())
        });
        e.1.push(r);
    }
    // Totals without group_by or bucket are one row, also over no rows (count 0).
    if order.is_empty() && group_by.is_empty() && bucket.is_none() {
        order.push(vec![]);
        groups.insert("[]".into(), (vec![], vec![]));
    }
    let mut out = Vec::with_capacity(order.len());
    for key in order {
        let (_, members) = &groups[&J::Array(key.clone()).to_string()];
        let mut m = Map::new();
        for (g, v) in group_by.iter().zip(key.iter()) {
            m.insert(g.clone(), v.clone());
        }
        if bucket.is_some() {
            m.insert("t".into(), key.last().cloned().unwrap_or(J::Null));
        }
        for (name, a) in &aggs {
            m.insert(name.clone(), compute(a, members));
        }
        out.push(J::Object(m));
    }
    if bucket.is_some() && opts.get("sort").is_none_or(J::is_null) {
        out.sort_by_key(|r| r["t"].as_i64().unwrap_or(0));
    }
    *rows = out;
    Ok(())
}

fn compute(a: &Agg, rows: &[&J]) -> J {
    let nums = |c: &str| -> Vec<f64> { rows.iter().filter_map(|r| num(get(r, c))).collect() };
    match a {
        Agg::Count => json!(rows.len()),
        Agg::CountIf { col, value, negate } => {
            json!(rows.iter().filter(|r| (text(get(r, col)) == *value) != *negate).count())
        }
        Agg::Sum(c) => jnum(nums(c).iter().sum()),
        Agg::Avg(c) => {
            let v = nums(c);
            if v.is_empty() {
                J::Null
            } else {
                jnum(v.iter().sum::<f64>() / v.len() as f64)
            }
        }
        Agg::Min(c) => nums(c).into_iter().reduce(f64::min).map(jnum).unwrap_or(J::Null),
        Agg::Max(c) => nums(c).into_iter().reduce(f64::max).map(jnum).unwrap_or(J::Null),
        Agg::Pct(c, p) => {
            let mut v = nums(c);
            if v.is_empty() {
                return J::Null;
            }
            v.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
            // Nearest rank.
            let rank = ((p / 100.0) * v.len() as f64).ceil().max(1.0) as usize;
            jnum(v[rank.min(v.len()) - 1])
        }
        Agg::Distinct(c) => {
            let mut seen: Vec<String> = rows.iter().map(|r| text(get(r, c))).collect();
            seen.sort();
            seen.dedup();
            json!(seen.len())
        }
    }
}

fn cmp_json(a: &J, b: &J) -> std::cmp::Ordering {
    use std::cmp::Ordering::*;
    match (a.is_null(), b.is_null()) {
        (true, true) => return Equal,
        (true, false) => return Less,
        (false, true) => return Greater,
        _ => {}
    }
    match (num(a).filter(|_| !a.is_string()), num(b).filter(|_| !b.is_string())) {
        (Some(x), Some(y)) => x.partial_cmp(&y).unwrap_or(Equal),
        _ => text(a).cmp(&text(b)),
    }
}

/// `"col"` ascending, `"-col"` descending; several keys in order.
fn sort(rows: &mut [J], keys: &[String]) {
    if keys.is_empty() {
        return;
    }
    rows.sort_by(|a, b| {
        for k in keys {
            let (desc, col) = match k.strip_prefix('-') {
                Some(c) => (true, c),
                None => (false, k.as_str()),
            };
            let o = cmp_json(get(a, col), get(b, col));
            let o = if desc { o.reverse() } else { o };
            if o != std::cmp::Ordering::Equal {
                return o;
            }
        }
        std::cmp::Ordering::Equal
    });
}

// ---- sources ---------------------------------------------------------------------------------

fn ms_or_null(v: i64) -> J {
    if v > 0 {
        json!(v)
    } else {
        J::Null
    }
}

fn dur(a: i64, b: i64) -> J {
    if a > 0 && b >= a {
        json!(b - a)
    } else {
        J::Null
    }
}

fn opt_text(opts: &Map<String, J>, k: &str) -> Option<String> {
    opts.get(k).filter(|v| v.is_string()).map(text)
}

fn fetch(ctx: &Ctx, src: &Source, opts: &Map<String, J>, from: i64, to: i64) -> Result<Outcome, String> {
    let s = ctx.state;
    let e = |e: rusqlite::Error| e.to_string();
    let mut out = Outcome::default();
    let cap = SCAN_MAX + 1;
    match src.name {
        "book/runs" => {
            out.rows = book_runs(s, opts.get("book").filter(|v| v.is_string()).map(text), from, to, cap)?;
        }
        "book/reports" => {
            if to - from > REPORT_MAX_DAYS * DAY_MS {
                return Err(format!("book/reports covers at most {REPORT_MAX_DAYS} days"));
            }
            let mut runs = book_runs(s, opt_text(opts, "book"), from, to, cap)?;
            // Runs are chosen first, so only their logs are read.
            let mut pre = Map::new();
            for k in ["host", "status"] {
                if let Some(v) = opts.get(k) {
                    pre.insert(k.into(), v.clone());
                }
            }
            filter(&mut runs, source("book/runs").unwrap(), &pre);
            if runs.len() > REPORT_MAX_FILES {
                runs.truncate(REPORT_MAX_FILES);
                out.truncated = true;
            }
            let mut bytes = 0u64;
            'runs: for r in &runs {
                let br = text(&r["br_exid"]);
                for ev in crate::runlog::lines(s, crate::runlog::RunKind::Book, &br) {
                    bytes += ev.to_string().len() as u64 + 1;
                    if bytes > REPORT_MAX_BYTES || out.rows.len() >= cap {
                        out.truncated = true;
                        break 'runs;
                    }
                    if ev["kind"] != "report" {
                        continue;
                    }
                    let mut m = Map::new();
                    m.insert("br_exid".into(), json!(br));
                    m.insert("book".into(), r["book"].clone());
                    m.insert("host".into(), r["host"].clone());
                    m.insert("host_id".into(), r["host_id"].clone());
                    m.insert("status".into(), r["status"].clone());
                    m.insert("step".into(), ev.get("step").cloned().unwrap_or(json!("")));
                    m.insert("time".into(), ev.get("time_ms").cloned().unwrap_or(J::Null));
                    flatten_into(&mut m, ev.get("data").cloned().unwrap_or(J::Null));
                    out.rows.push(J::Object(m));
                }
            }
        }
        "flow/runs" => {
            let db = s.store.db.lock().unwrap();
            let mut q = db
                .prepare(
                    "SELECT fw_exid, name, version, status, error, summary, durable, requester, created_ms, ended_ms,
                     (SELECT COUNT(*) FROM execution e WHERE e.fw_exid = f.fw_exid)
                     FROM flow_run f WHERE created_ms >= ?1 AND created_ms < ?2 ORDER BY created_ms DESC LIMIT ?3",
                )
                .map_err(e)?;
            out.rows = q
                .query_map(params![from, to, cap as i64], |r| {
                    let (st, en): (i64, i64) = (r.get(8)?, r.get(9)?);
                    Ok(json!({"fw_exid": r.get::<_, String>(0)?, "name": r.get::<_, String>(1)?, "version": r.get::<_, i64>(2)?,
                        "status": r.get::<_, String>(3)?, "error": r.get::<_, String>(4)?, "summary": r.get::<_, String>(5)?,
                        "durable": r.get::<_, i64>(6)? != 0, "requester": r.get::<_, String>(7)?, "books": r.get::<_, i64>(10)?,
                        "started": ms_or_null(st), "ended": ms_or_null(en), "duration": dur(st, en)}))
                })
                .map_err(e)?
                .collect::<Result<_, _>>()
                .map_err(e)?;
        }
        "flow/run" => out.rows = flow_run(s, &opt_text(opts, "fw_exid").unwrap_or_default())?,
        "incidents" => {
            let rows = crate::incidents::page_rows(from, to, cap)?;
            if ctx.perms.has("incident.view") {
                out.rows = rows;
            } else {
                out.filtered = rows.len();
            }
        }
        "approvals" => {
            let db = s.store.db.lock().unwrap();
            let mut q = db
                .prepare(
                    "SELECT id, kind, name, version, host, requester, via, approver, status, self_approved, created_ms, decided_ms, target
                     FROM approval WHERE created_ms >= ?1 AND created_ms < ?2 ORDER BY created_ms DESC LIMIT ?3",
                )
                .map_err(e)?;
            out.rows = q
                .query_map(params![from, to, cap as i64], |r| {
                    let (c, d): (i64, i64) = (r.get(10)?, r.get(11)?);
                    Ok(json!({"id": r.get::<_, String>(0)?, "kind": r.get::<_, String>(1)?, "name": r.get::<_, String>(2)?,
                        "version": r.get::<_, i64>(3)?, "host": r.get::<_, String>(4)?, "requester": r.get::<_, String>(5)?,
                        "via": r.get::<_, String>(6)?, "approver": r.get::<_, String>(7)?, "status": r.get::<_, String>(8)?,
                        "self_approved": r.get::<_, i64>(9)? != 0, "created": c, "decided": ms_or_null(d), "wait": dur(c, d),
                        "target": r.get::<_, String>(12)?}))
                })
                .map_err(e)?
                .collect::<Result<_, _>>()
                .map_err(e)?;
        }
        "schedules" => {
            let db = s.store.db.lock().unwrap();
            let mut q = db
                .prepare(
                    "SELECT s.id, s.name, s.kind, s.target, s.cron, s.enabled, r.planned_ms, r.fired_ms, r.status, r.ref, r.detail
                     FROM schedule_run r JOIN schedule s ON s.id = r.schedule_id
                     WHERE r.fired_ms >= ?1 AND r.fired_ms < ?2 ORDER BY r.fired_ms ASC LIMIT ?3",
                )
                .map_err(e)?;
            let rows: Vec<(String, J)> = q
                .query_map(params![from, to, cap as i64], |r| {
                    Ok((r.get::<_, String>(0)?, json!({"name": r.get::<_, String>(1)?, "kind": r.get::<_, String>(2)?,
                        "target": r.get::<_, String>(3)?, "cron": r.get::<_, String>(4)?, "enabled": r.get::<_, i64>(5)? != 0,
                        "planned": r.get::<_, i64>(6)?, "fired": r.get::<_, i64>(7)?, "status": r.get::<_, String>(8)?,
                        "ref": r.get::<_, String>(9)?, "detail": r.get::<_, String>(10)?})))
                })
                .map_err(e)?
                .collect::<Result<_, _>>()
                .map_err(e)?;
            let mut streak: HashMap<String, i64> = HashMap::new();
            for (id, mut row) in rows {
                let n = streak.entry(id).or_insert(0);
                *n = if row["status"] == "started" { 0 } else { *n + 1 };
                row["fails_in_row"] = json!(*n);
                out.rows.push(row);
            }
            out.rows.reverse();
        }
        other => return Err(format!("unknown source {other}")),
    }
    if out.rows.len() > SCAN_MAX {
        out.rows.truncate(SCAN_MAX);
        out.truncated = true;
    }
    Ok(out)
}

/// Report data into a row: a struct's top-level keys become columns (the row's own columns win),
/// anything else is the `value` column.
fn flatten_into(m: &mut Map<String, J>, data: J) {
    match data {
        J::Object(d) => {
            for (k, v) in d {
                m.entry(k).or_insert(v);
            }
        }
        J::Null => {}
        other => {
            m.entry("value".to_string()).or_insert(other);
        }
    }
}

fn book_runs(s: &State, book: Option<String>, from: i64, to: i64, cap: usize) -> Result<Vec<J>, String> {
    let db = s.store.db.lock().unwrap();
    let e = |e: rusqlite::Error| e.to_string();
    let mut q = db
        .prepare(
            "SELECT br_exid, book, version, host_id, hostname, fw_exid, status, requester, created_ms, started_ms, ended_ms,
             err_code, err_msg FROM execution
             WHERE created_ms >= ?1 AND created_ms < ?2 AND (?3 = '' OR book = ?3) ORDER BY created_ms DESC LIMIT ?4",
        )
        .map_err(e)?;
    let rows = q
        .query_map(params![from, to, book.unwrap_or_default(), cap as i64], |r| {
            let (host_id, hostname): (String, String) = (r.get(3)?, r.get(4)?);
            let (st, en): (i64, i64) = (r.get(9)?, r.get(10)?);
            Ok(json!({"br_exid": r.get::<_, String>(0)?, "book": r.get::<_, String>(1)?, "version": r.get::<_, i64>(2)?,
                "host": if hostname.is_empty() { host_id.clone() } else { hostname }, "host_id": host_id,
                "fw_exid": r.get::<_, String>(5)?, "status": r.get::<_, String>(6)?, "requester": r.get::<_, String>(7)?,
                "created": r.get::<_, i64>(8)?, "started": ms_or_null(st), "ended": ms_or_null(en), "duration": dur(st, en),
                "err_code": r.get::<_, String>(11)?, "err_msg": r.get::<_, String>(12)?}))
        })
        .map_err(e)?
        .collect::<Result<_, _>>()
        .map_err(e)?;
    Ok(rows)
}

/// One flow run: run, step, book, report and log rows.
fn flow_run(s: &State, fw_exid: &str) -> Result<Vec<J>, String> {
    let Some(run) = s.store.flow_run(fw_exid).map_err(|e| e.to_string())? else {
        return Err(format!("no flow run {fw_exid}"));
    };
    let mut rows = vec![json!({"kind": "run", "fw_exid": run.fw_exid, "name": run.name, "version": run.version,
        "status": run.status, "error": run.error, "summary": run.summary, "requester": run.requester,
        "started": run.created_ms, "ended": ms_or_null(run.ended_ms), "duration": dur(run.created_ms, run.ended_ms)})];
    let log = crate::flow::log(s, fw_exid);
    let mut steps: Vec<J> = Vec::new();
    let mut open: HashMap<String, usize> = HashMap::new();
    let mut tail: Vec<J> = Vec::new();
    for l in &log {
        let kind = l["kind"].as_str().unwrap_or("");
        let step = l["step"].as_str().unwrap_or("").to_string();
        let t = l["time_ms"].as_i64().unwrap_or(0);
        let txt = l["text"].as_str().unwrap_or("");
        match kind {
            "step" if txt == "start" => {
                open.insert(step.clone(), steps.len());
                steps.push(json!({"kind": "step", "step": step, "status": "running", "message": "", "started": t,
                    "ended": null, "duration": null}));
            }
            "step" if txt.starts_with("ok") || txt.starts_with("failed") => {
                let (st, msg) = txt.split_once(' ').unwrap_or((txt, ""));
                if let Some(i) = open.remove(&step) {
                    let started = steps[i]["started"].as_i64().unwrap_or(0);
                    steps[i]["status"] = json!(st);
                    steps[i]["message"] = json!(msg);
                    steps[i]["ended"] = json!(t);
                    steps[i]["duration"] = dur(started, t);
                }
            }
            "step" => {}
            "report" => {
                let mut m = Map::new();
                m.insert("kind".into(), json!("report"));
                m.insert("step".into(), json!(step));
                m.insert("time".into(), json!(t));
                flatten_into(&mut m, serde_json::from_str(txt).unwrap_or(json!(txt)));
                tail.push(J::Object(m));
            }
            "header" => {}
            level => tail.push(json!({"kind": "log", "level": level, "step": step, "text": txt, "time": t})),
        }
    }
    rows.extend(steps);
    for e in s.store.executions(Some(fw_exid), 1000).map_err(|e| e.to_string())?.into_iter().rev() {
        rows.push(json!({"kind": "book", "br_exid": e.br_exid, "book": e.book,
            "host": if e.hostname.is_empty() { e.host_id.clone() } else { e.hostname.clone() }, "status": e.status,
            "err_code": e.err_code, "err_msg": e.err_msg, "started": ms_or_null(e.started_ms), "ended": ms_or_null(e.ended_ms),
            "duration": dur(e.started_ms, e.ended_ms)}));
    }
    // Reports first, then log lines, each in time order.
    let (reports, logs): (Vec<J>, Vec<J>) = tail.into_iter().partition(|r| r["kind"] == "report");
    rows.extend(reports);
    rows.extend(logs);
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx<'a>(s: &'a State, p: &'a crate::perms::Perms) -> Ctx<'a> {
        Ctx { state: s, perms: p, now_ms: virca_proto::now_ms(), tz: Tz::Local }
    }

    fn opts(v: J) -> Map<String, J> {
        v.as_object().unwrap().clone()
    }

    #[test]
    fn literal_checks_name_sources_options_and_required() {
        let s = |x: &str| Literal::Str(x.into());
        assert!(check_literal(&[s("book/runs")]).is_empty());
        assert!(check_literal(&[s("nope")])[0].contains("unknown source"));
        assert!(check_literal(&[s("book/reports")])[0].contains("opts.book is required"));
        let bad = check_literal(&[s("book/runs"), Literal::Struct(vec![("bok".into(), s("x"))])]);
        assert!(bad[0].contains("unknown option \"bok\""), "{bad:?}");
        let agg = check_literal(&[
            s("book/runs"),
            Literal::Struct(vec![("agg".into(), Literal::Struct(vec![("n".into(), s("total(x)"))]))]),
        ]);
        assert!(agg[0].contains("agg.n"), "{agg:?}");
        assert!(check_literal(&[s("book/runs"), Literal::Struct(vec![("window".into(), s("someday"))])])[0]
            .contains("window"));
        assert!(check_literal(&[s("book/runs"), Literal::Dynamic]).is_empty());
        assert!(check_literal(&[Literal::Dynamic]).is_empty());
    }

    #[test]
    fn aggregates_sorts_limits_and_projects() {
        let st = State::for_test();
        let book = crate::repo::Book {
            kind: "book".into(),
            name: "disk".into(),
            version: 1,
            content: String::new(),
            sha256: String::new(),
            title: String::new(),
            description: String::new(),
            severity: "normal".into(),
            valid: true,
            last_error: String::new(),
            created_by: "a".into(),
            created_ms: 0,
        };
        let now = virca_proto::now_ms();
        for (i, status) in ["completed", "failed", "completed"].iter().enumerate() {
            let id = format!("10{i}");
            st.store.add_execution(&id, &book, "h1", "web-1", "", &json!({}), "admin", "sent", now - 1000).unwrap();
            st.store.exec_done(&id, status, &J::Null, "", "", now - 900, now - 500 + i as i64 * 100).unwrap();
        }
        let perms = st.store.perms_of("viewer");
        let c = ctx(&st, &perms);
        let all = run(&c, "book/runs", &Map::new()).unwrap();
        assert_eq!(all.rows.len(), 3);
        let g = run(&c, "book/runs", &opts(json!({"group_by": ["book"], "agg": {"runs": "count", "fails": "count(status=failed)", "ok": "count(status!=failed)"}}))).unwrap();
        assert_eq!(g.rows, vec![json!({"book": "disk", "runs": 3, "fails": 1, "ok": 2})]);
        let top = run(&c, "book/runs", &opts(json!({"sort": "-br_exid", "limit": 1, "fields": ["br_exid", "status"]})))
            .unwrap();
        assert_eq!(top.rows, vec![json!({"br_exid": "102", "status": "completed"})]);
        assert!(top.truncated);
        let f = run(&c, "book/runs", &opts(json!({"status": "failed", "host": "h1"}))).unwrap();
        assert_eq!(f.rows.len(), 1);
        let b = run(&c, "book/runs", &opts(json!({"bucket": "1d"}))).unwrap();
        assert_eq!(b.rows.len(), 1);
        assert_eq!(b.rows[0]["count"], 3);
        assert!(run(&c, "book/runs", &opts(json!({"range": "1d", "window": "today"}))).is_err());
        let none = run(
            &c,
            "book/runs",
            &opts(json!({"status": "nope", "agg": {"n": "count", "s": "sum(duration)", "a": "avg(duration)"}})),
        )
        .unwrap();
        assert_eq!(none.rows, vec![json!({"n": 0, "s": 0, "a": null})]);
        assert!(run(&c, "book/reports", &Map::new()).unwrap_err().contains("required"));
        assert!(run(&c, "book/reports", &opts(json!({"book": "disk", "range": "40d"})))
            .unwrap_err()
            .contains("31 days"));
        // No incident.view: rows are left out (none here) and nothing fails.
        assert_eq!(run(&c, "incidents", &Map::new()).unwrap().rows.len(), 0);
    }

    #[test]
    fn reports_are_read_from_run_logs() {
        let dir = std::env::temp_dir().join(format!("vserv-pq-{}", crate::ids::new_run_id()));
        let mut st = State::for_test();
        st.data_dir = dir.clone();
        let book = crate::repo::Book {
            kind: "book".into(),
            name: "disk_cleanup".into(),
            version: 1,
            content: String::new(),
            sha256: String::new(),
            title: String::new(),
            description: String::new(),
            severity: "normal".into(),
            valid: true,
            last_error: String::new(),
            created_by: "a".into(),
            created_ms: 0,
        };
        let now = virca_proto::now_ms();
        std::fs::create_dir_all(crate::ids::book_runs_dir(&dir)).unwrap();
        for (i, mb) in [10, 30].iter().enumerate() {
            let id = format!("20{i}");
            st.store
                .add_execution(&id, &book, "h1", "web-1", "", &json!({}), "admin", "completed", now - 1000)
                .unwrap();
            for line in [
                json!({"br_exid": id, "seq": 1, "kind": "log", "text": "x", "time_ms": now}),
                json!({"br_exid": id, "seq": 2, "kind": "report", "step": "clean", "data": {"freed_mb": mb, "r": {"n": i}}, "time_ms": now}),
            ] {
                crate::runlog::append(&st, crate::runlog::RunKind::Book, &id, &line);
            }
        }
        let perms = st.store.perms_of("viewer");
        let c = ctx(&st, &perms);
        let r = run(&c, "book/reports", &opts(json!({"book": "disk_cleanup"}))).unwrap();
        assert_eq!(r.rows.len(), 2);
        assert_eq!(r.rows[0]["step"], "clean");
        let t = run(
            &c,
            "book/reports",
            &opts(json!({"book": "disk_cleanup", "agg": {"mb": "sum(freed_mb)", "n": "max(r.n)"}})),
        )
        .unwrap();
        assert_eq!(t.rows, vec![json!({"mb": 40, "n": 1})]);
        let _ = std::fs::remove_dir_all(dir);
    }
}
