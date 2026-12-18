// SPDX-License-Identifier: AGPL-3.0-only

//! Action logs: the run logs of ActionBook, ActionFlow and ActionPage (data/actions/{book,flow,page}/<id>.jsonl).
//! Per-run hourly caps on log()/report() (setting `log.limits`), the stored-event meter for
//! ActionBook runs, the tail shown on run pages, full-log downloads and search across runs.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::{Path as FsPath, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use axum::extract::{Path, Query, State as AxState};
use axum::http::{header, StatusCode};
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use virca_proto::limits::{LogLimits, LogMeter};
use virca_proto::msg::ExecEvent;
use virca_proto::now_ms;

use crate::api::{err, ApiResult, Auth};
use crate::api_ops::Principal;
use crate::registry::State;

const KEY: &str = "log.limits";
/// Run pages show at most this many log lines (the newest); the rest is in the download.
pub const TAIL_LINES: usize = 2000;
const SEARCH_MAX_DAYS: i64 = 30;
/// On an older page, runs created up to this long after the cursor are still read: their lines can
/// be older than the cursor when the host clock is behind.
const CLOCK_SLACK_MS: i64 = 10 * 60_000;
const SEARCH_MAX_RESULTS: usize = 1000;
const SEARCH_MAX_RUNS: i64 = 2000;
const SEARCH_MAX_BYTES: u64 = 256 * 1024 * 1024;
const SEARCH_MAX_TIME: Duration = Duration::from_secs(5);

pub fn limits(s: &State) -> LogLimits {
    s.store
        .setting(KEY)
        .ok()
        .flatten()
        .and_then(|v| serde_json::from_str::<LogLimits>(&v).ok())
        .unwrap_or_default()
        .clamped()
}

/// Per-ActionBook-run meters on the server side (vgent already caps; this guards the server disk).
#[derive(Default)]
pub struct Meters(std::sync::Mutex<HashMap<String, LogMeter>>);

impl Meters {
    /// Applies the hourly caps to one incoming event: the event to store (None = drop it; text may
    /// come back cut), after a `runtime` note for the hour that just closed if it dropped anything.
    /// Windows follow the event's own time, so a backlog sent after an outage is judged by the
    /// hours it was written in. The meter is created on first use (also for runs open across a
    /// vserv restart).
    pub fn admit(&self, s: &State, mut ev: ExecEvent) -> (Option<ExecEvent>, Option<ExecEvent>) {
        if !matches!(ev.kind.as_str(), "report" | "log" | "print") {
            return (None, Some(ev));
        }
        let mut m = self.0.lock().unwrap();
        let meter = m.entry(ev.br_exid.clone()).or_insert_with(|| LogMeter::new(limits(s)));
        let note = meter.roll(ev.time_ms).map(|text| ExecEvent {
            br_exid: ev.br_exid.clone(),
            seq: ev.seq,
            kind: "log".into(),
            step: String::new(),
            level: "runtime".into(),
            text,
            data: Value::Null,
            time_ms: ev.time_ms,
        });
        let keep = match ev.kind.as_str() {
            "report" => meter.report(ev.data.to_string().len()),
            _ => match meter.log_line(&ev.text) {
                Some(t) => {
                    ev.text = t;
                    true
                }
                None => false,
            },
        };
        (note, keep.then_some(ev))
    }

    /// Forgets a finished run; returns the "limit reached" note if anything was dropped here.
    pub fn finish(&self, br_exid: &str) -> Option<String> {
        self.0.lock().unwrap().remove(br_exid).and_then(|m| m.summary())
    }
}

/// Run log pages are cut by file size; a line belongs to the page its first byte is on.
pub const PAGE_BYTES: u64 = 256 * 1024;

#[derive(Deserialize, Default)]
#[serde(default)]
pub struct PageQuery {
    /// 0-based; absent = the last (newest) page.
    pub page: Option<u64>,
}

/// One page of a run's `.jsonl` log: the lines whose first byte falls in
/// `[page * PAGE_BYTES, (page + 1) * PAGE_BYTES)`.
pub fn page(path: &std::path::Path, want: Option<u64>) -> Value {
    let size = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    let pages = size.div_ceil(PAGE_BYTES).max(1);
    let page = want.unwrap_or(pages - 1).min(pages - 1);
    let (start, end) = (page * PAGE_BYTES, (page + 1) * PAGE_BYTES);
    let mut lines = Vec::new();
    if let Ok(mut f) = std::fs::File::open(path) {
        // Start at the first line that begins at or after `start`.
        let mut pos = start;
        if start > 0 && f.seek(SeekFrom::Start(start - 1)).is_ok() {
            let mut prev = [0u8; 1];
            let _ = f.read_exact(&mut prev);
            pos = start;
            if prev[0] != b'\n' {
                let mut skip = Vec::new();
                let mut r = BufReader::new(&mut f);
                pos += r.read_until(b'\n', &mut skip).unwrap_or(0) as u64;
            }
        }
        if f.seek(SeekFrom::Start(pos)).is_ok() {
            let mut r = BufReader::new(f);
            let mut buf = Vec::new();
            while pos < end {
                buf.clear();
                let n = r.read_until(b'\n', &mut buf).unwrap_or(0);
                if n == 0 {
                    break;
                }
                pos += n as u64;
                if let Ok(v) = serde_json::from_slice::<Value>(&buf) {
                    lines.push(v);
                }
            }
        }
    }
    json!({"size": size, "page_bytes": PAGE_BYTES, "pages": pages, "page": page, "lines": lines})
}

/// How a run-log line reads: "problem" (the run went wrong: interpreter message, failed step,
/// run that did not complete), "alert" (the book's own info/warn/fatal, sent as events; the run
/// goes on), "ok" (a step or run that ended well) or "" (anything else).
pub fn line_class(kind: &str, level: &str, text: &str) -> &'static str {
    let lv = if kind == "log" { level } else { kind };
    match (kind, lv) {
        (_, "runtime") => "problem",
        ("step_end", _) if level == "failed" => "problem",
        ("step", _) if text.starts_with("failed") => "problem",
        ("outcome", _) if level != "completed" => "problem",
        ("outcome", _) | ("step_end", _) => "ok",
        ("step", _) if text.starts_with("ok") => "ok",
        (_, "info" | "warn" | "fatal") => "alert",
        _ => "",
    }
}

/// The run-page view of ActionBook events: every report, the newest TAIL_LINES other lines.
pub fn tail(events: Vec<Value>) -> (Vec<Value>, usize) {
    let (reports, lines): (Vec<Value>, Vec<Value>) = events.into_iter().partition(|e| e["kind"] == "report");
    let total = lines.len();
    let mut out = reports;
    out.extend(lines.into_iter().skip(total.saturating_sub(TAIL_LINES)));
    out.sort_by_key(|e| e["seq"].as_u64().unwrap_or(0));
    (out, total)
}

pub fn tail_lines(lines: Vec<Value>) -> (Vec<Value>, usize) {
    let total = lines.len();
    (lines.into_iter().skip(total.saturating_sub(TAIL_LINES)).collect(), total)
}

fn text_line(v: &Value) -> String {
    let t = ms(&v["time_ms"]);
    let step = v["step"].as_str().unwrap_or("");
    let kind = v["kind"].as_str().unwrap_or("");
    let level = v["level"].as_str().unwrap_or("");
    let text = if kind == "report" { v["data"].to_string() } else { v["text"].as_str().unwrap_or("").to_string() };
    let ts = chrono_like(t);
    format!(
        "{ts} {kind}{}{} {text}\n",
        if level.is_empty() || level == kind { String::new() } else { format!(" {level}") },
        if step.is_empty() { String::new() } else { format!(" [{step}]") }
    )
}

/// UTC "YYYY-MM-DD HH:MM:SS.mmm" without a date crate.
fn chrono_like(ms: i64) -> String {
    let secs = ms.div_euclid(1000);
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    let (h, mi, se) = (rem / 3600, rem % 3600 / 60, rem % 60);
    // Civil-from-days (Howard Hinnant).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02} {h:02}:{mi:02}:{se:02}.{:03}Z", ms.rem_euclid(1000))
}

fn download(name: String, body: String) -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "text/plain; charset=utf-8".to_string()),
            (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{name}\"")),
        ],
        body,
    )
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub struct SearchQuery {
    pub q: String,
    pub book: String,
    pub host: String,
    /// "" | log | info | warn | fatal | step | report
    pub kind: String,
    pub days: i64,
    pub limit: usize,
    /// `next_cursor` of the previous page: only lines after it in newest-first order.
    pub cursor: String,
    /// Older form of the cursor: only lines older than this epoch ms (0 = from now).
    pub before: i64,
}

/// Where a log line sits in newest-first order. Lines of one millisecond are told apart by run
/// and by the line's byte offset in its run log, so pages never skip or repeat a line.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct LineKey {
    time_ms: i64,
    run: String,
    offset: u64,
}

impl LineKey {
    fn cursor(&self) -> String {
        format!("{}.{}.{}", self.time_ms, self.offset, self.run)
    }

    fn parse(c: &str) -> Option<Self> {
        let mut it = c.splitn(3, '.');
        let time_ms = it.next()?.parse().ok()?;
        let offset = it.next()?.parse().ok()?;
        let run = it.next()?.to_string();
        Some(Self { time_ms, run, offset })
    }
}

/// A time field as epoch ms, whether it was written as an integer or a float.
fn ms(v: &Value) -> i64 {
    v.as_i64().or_else(|| v.as_f64().map(|f| f as i64)).unwrap_or(0)
}

/// The line times one run log holds, as of one file length and modification time.
#[derive(Debug, Clone, Copy, PartialEq)]
struct LineTimes {
    len: u64,
    modified: Option<SystemTime>,
    min_ms: i64,
    max_ms: i64,
    lines: usize,
}

/// Remembers [`LineTimes`] per run log, so a search can pass over files that cannot change its
/// page. The bounds come from the lines themselves, never from the run's own times. Two
/// generations of at most `TIMES_MAX` files: the older one is dropped when the newer is full.
#[derive(Default)]
pub struct TimesCache(std::sync::Mutex<[HashMap<PathBuf, LineTimes>; 2]>);

/// More than the runs of one search, so a search never pushes out its own entries.
const TIMES_MAX: usize = 2 * SEARCH_MAX_RUNS as usize;

impl TimesCache {
    /// The bounds of `path` if it has lines and is unchanged since they were stored. Any append
    /// changes the length, which makes the entry stale.
    fn get(&self, path: &FsPath) -> Option<LineTimes> {
        let meta = std::fs::metadata(path).ok()?;
        let mut g = self.0.lock().unwrap();
        let t = match g[0].get(path) {
            Some(t) => *t,
            None => {
                let t = g[1].remove(path)?;
                Self::put(&mut g, path, t);
                t
            }
        };
        (t.lines > 0 && (t.len, t.modified) == (meta.len(), meta.modified().ok())).then_some(t)
    }

    fn store(&self, path: &FsPath, t: LineTimes) {
        Self::put(&mut self.0.lock().unwrap(), path, t);
    }

    fn put(g: &mut [HashMap<PathBuf, LineTimes>; 2], path: &FsPath, t: LineTimes) {
        if g[0].len() >= TIMES_MAX && !g[0].contains_key(path) {
            g[1] = std::mem::take(&mut g[0]);
        }
        g[0].insert(path.to_path_buf(), t);
    }
}

/// What one search may still read.
struct Budget {
    read: u64,
    started: Instant,
}

#[derive(PartialEq)]
enum Scan {
    /// The file ended, could not be read, or `each` asked to stop.
    Done,
    /// The search's size or time limit was reached inside the file.
    OverLimit,
}

/// Passes every parsed line of a run log to `each` until it returns false. A file read to its end
/// leaves its line times in the cache.
fn scan_log(
    s: &State,
    path: &FsPath,
    run: &str,
    budget: &mut Budget,
    mut each: impl FnMut(LineKey, &Value) -> bool,
) -> Scan {
    let Ok(f) = std::fs::File::open(path) else { return Scan::Done };
    // Taken before reading: a line appended meanwhile makes the entry stale, never wrong.
    let meta = f.metadata();
    let (mut min_ms, mut max_ms, mut lines, mut offset) = (i64::MAX, i64::MIN, 0usize, 0u64);
    for line in BufReader::new(f).lines() {
        let Ok(line) = line else { return Scan::Done };
        let at = offset;
        offset += line.len() as u64 + 1;
        budget.read += line.len() as u64 + 1;
        if budget.read > SEARCH_MAX_BYTES || budget.started.elapsed() > SEARCH_MAX_TIME {
            return Scan::OverLimit;
        }
        let Ok(v) = serde_json::from_str::<Value>(&line) else { continue };
        let time_ms = ms(&v["time_ms"]);
        (min_ms, max_ms, lines) = (min_ms.min(time_ms), max_ms.max(time_ms), lines + 1);
        if !each(LineKey { time_ms, run: run.to_string(), offset: at }, &v) {
            return Scan::Done;
        }
    }
    if let Ok(m) = meta {
        s.log_times.store(path, LineTimes { len: m.len(), modified: m.modified().ok(), min_ms, max_ms, lines });
    }
    Scan::Done
}

/// Scan order: newest runs first. On a later page the runs created after the cursor go last: they
/// hold older lines only when a host clock is behind, so they must not use up the limits before the
/// rest. The cursor's own run keeps its place, since the next page usually continues in it.
fn run_order(created: i64, run: &str, upper: Option<&LineKey>) -> (bool, std::cmp::Reverse<i64>) {
    (upper.is_some_and(|u| created > u.time_ms && run != u.run), std::cmp::Reverse(created))
}

fn matches(hay: &str, needle: &str) -> bool {
    needle.is_empty() || hay.to_lowercase().contains(needle)
}

/// Searches run logs of ActionBook, ActionFlow and ActionPage runs, newest lines first, bounded in runs,
/// bytes read and time. `partial` says a bound stopped the scan; `next_cursor` (with `has_more`)
/// is set whenever older matching lines may exist, including after a partial scan.
pub fn search(s: &State, p: &Principal, q: &SearchQuery) -> ApiResult<Value> {
    p.need("view")?;
    let needle = q.q.trim().to_lowercase();
    // No text and no kind = the newest lines; one character is too broad to scan for.
    if needle.chars().count() == 1 {
        return Err(err(StatusCode::BAD_REQUEST, "type at least 2 characters"));
    }
    let upper = match q.cursor.trim() {
        "" if q.before > 0 => Some(LineKey { time_ms: q.before, run: String::new(), offset: 0 }),
        "" => None,
        c => Some(LineKey::parse(c).ok_or_else(|| err(StatusCode::BAD_REQUEST, "bad cursor"))?),
    };
    let days = if q.days <= 0 { 7 } else { q.days.min(SEARCH_MAX_DAYS) };
    let limit = if q.limit == 0 { 200 } else { q.limit.min(SEARCH_MAX_RESULTS) };
    // The window ends at the cursor (or now) and reaches `days` back, so `>> Older` keeps going past
    // the first window until no older run is left.
    let since = upper.as_ref().map_or_else(now_ms, |u| u.time_ms) - days * 86_400_000;
    let to = upper.as_ref().map_or(0, |u| u.time_ms + CLOCK_SLACK_MS);
    let mut budget = Budget { read: 0, started: Instant::now() };
    let mut partial = false;
    // A matching line was left off this page, so an older page exists.
    let mut more = false;
    let mut hits: Vec<(LineKey, LogHit)> = Vec::new();
    let kind_ok = |kind: &str, level: &str, text: &str| match q.kind.as_str() {
        "" => kind != "report" || !needle.is_empty(),
        "step" => kind == "step" || kind.starts_with("step_") || kind.starts_with("rollback"),
        // ActionBook events are kind "log" with a level; ActionFlow lines use the level as kind.
        "log" => (kind == "log" && level != "runtime") || matches!(kind, "info" | "warn" | "fatal"),
        "info" | "warn" | "fatal" | "runtime" => (kind == "log" && level == q.kind) || kind == q.kind,
        "problems" => line_class(kind, level, text) == "problem",
        "alerts" => line_class(kind, level, "") == "alert",
        k => kind == k,
    };
    // Keeps the newest `limit` hits.
    let keep_newest = |hits: &mut Vec<(LineKey, LogHit)>, more: &mut bool| {
        hits.sort_by(|a, b| b.0.cmp(&a.0));
        if hits.len() > limit {
            hits.truncate(limit);
            *more = true;
        }
    };
    let book_f = q.book.trim().to_lowercase();
    let host_f = q.host.trim().to_lowercase();
    // `created_ms` and `since` both come from the vserv clock, so the store's window filter is exact.
    // Line times do not bound a run the same way: vgent stamps them with its own clock, which may be
    // behind `created_ms`, and `exec::finish` appends a summary line after `ended_ms`. Only a line's
    // own `LineKey` says whether it belongs on this page.
    let mut runs: Vec<(i64, String, PathBuf, LogHit)> = Vec::new();
    let (book_runs, total) = s.store.executions_page(0, SEARCH_MAX_RUNS, since, to)?;
    partial |= total > SEARCH_MAX_RUNS;
    for e in book_runs {
        if matches(&e.book, &book_f) && matches(&e.hostname, &host_f) {
            let src = LogHit::of_run("book", &e.br_exid, &e.book, &e.hostname, &e.status);
            let path = crate::ids::book_run_log(&s.data_dir, &e.br_exid);
            runs.push((e.created_ms, format!("book/{}", e.br_exid), path, src));
        }
    }
    if host_f.is_empty() {
        let (flows, total) = s.store.flow_runs_page(0, SEARCH_MAX_RUNS, since, to)?;
        partial |= total > SEARCH_MAX_RUNS;
        for r in flows {
            if matches(&r.name, &book_f) {
                let src = LogHit::of_run("flow", &r.fw_exid, &r.name, "", &r.status);
                let path = crate::ids::flow_run_log(&s.data_dir, &r.fw_exid);
                runs.push((r.created_ms, format!("flow/{}", r.fw_exid), path, src));
            }
        }
        let (pages, total) = crate::pages::runs_between(s, since, to, SEARCH_MAX_RUNS)?;
        partial |= total > SEARCH_MAX_RUNS;
        for (id, name, status, created_ms) in pages {
            if matches(&name, &book_f) {
                let src = LogHit::of_run("page", &id, &name, "", &status);
                let path = crate::ids::page_run_log(&s.data_dir, &id);
                runs.push((created_ms, format!("page/{id}"), path, src));
            }
        }
    }
    runs.sort_by_key(|r| run_order(r.0, &r.1, upper.as_ref()));
    if runs.len() > SEARCH_MAX_RUNS as usize {
        partial = true;
        runs.truncate(SEARCH_MAX_RUNS as usize);
    }
    // The hit a line makes on this page or an older one, if it matches.
    let hit_of = |key: &LineKey, v: &Value, src: &LogHit| -> Option<LogHit> {
        if upper.as_ref().is_some_and(|u| key >= u) {
            return None;
        }
        let kind = v["kind"].as_str().unwrap_or("");
        let level = v["level"].as_str().unwrap_or("");
        let plain = v["text"].as_str().unwrap_or("");
        if !kind_ok(kind, level, plain) {
            return None;
        }
        let text = if kind == "report" { v["data"].to_string() } else { plain.to_string() };
        matches(&text, &needle).then(|| LogHit {
            time_ms: key.time_ms,
            step: v["step"].as_str().map(str::to_string),
            kind: kind.into(),
            level: level.into(),
            class: line_class(kind, level, plain).into(),
            text: text.chars().take(1000).collect(),
            ..src.clone()
        })
    };
    let mut runs_scanned = 0;
    // Runs whose lines are all older than this full page.
    let mut older: Vec<(String, PathBuf, LogHit)> = Vec::new();
    // The oldest time on a full page; None until it is needed again after new hits.
    let mut oldest: Option<i64> = None;
    for (_, run, path, src) in runs {
        runs_scanned += 1;
        if let Some(t) = s.log_times.get(&path) {
            if upper.as_ref().is_some_and(|u| t.min_ms > u.time_ms) {
                continue; // only lines that earlier pages covered
            }
            if hits.len() >= limit {
                let oldest = *oldest.get_or_insert_with(|| {
                    keep_newest(&mut hits, &mut more);
                    hits[limit - 1].0.time_ms
                });
                if t.max_ms < oldest {
                    older.push((run, path, src));
                    continue;
                }
            }
        }
        oldest = None;
        let end = scan_log(s, &path, &run, &mut budget, |key, v| {
            if let Some(h) = hit_of(&key, v, &src) {
                hits.push((key, h));
                if hits.len() >= 2 * limit {
                    keep_newest(&mut hits, &mut more);
                }
            }
            true
        });
        if end == Scan::OverLimit {
            partial = true;
            break;
        }
    }
    keep_newest(&mut hits, &mut more);
    // Passing over a run says nothing about whether its lines match, so look for one that does:
    // `has_more` must not promise an older page that turns out empty. Only a line older than this
    // page counts; one appended since the run was passed over may be newer.
    let page_tail = hits.last().map(|(k, _)| k.clone());
    for (run, path, src) in older {
        if more || partial {
            break;
        }
        let end = scan_log(s, &path, &run, &mut budget, |key, v| {
            more = page_tail.as_ref().is_none_or(|tail| &key < tail) && hit_of(&key, v, &src).is_some();
            !more
        });
        partial = end == Scan::OverLimit;
    }
    let mut has_more = more || (partial && !hits.is_empty());
    let mut next_cursor = if has_more { hits.last().map(|(k, _)| k.cursor()) } else { None };
    // Nothing more in this window: an older page still exists while runs older than it do. It starts
    // at the window's start, so an empty window never stops the walk into the past.
    if !has_more && !partial && older_runs_exist(s, since)? {
        has_more = true;
        next_cursor = Some(LineKey { time_ms: since, run: String::new(), offset: 0 }.cursor());
    }
    let hits = hits.into_iter().map(|(_, h)| h).collect();
    let until_ms = upper.as_ref().map_or(0, |u| u.time_ms);
    Ok(json!(LogSearch { hits, partial, has_more, next_cursor, runs_scanned, days, limit, from_ms: since, until_ms }))
}

/// Whether any book or flow run was created before `ms`.
fn older_runs_exist(s: &State, ms: i64) -> ApiResult<bool> {
    let before = ms.max(1);
    Ok(s.store.executions_page(0, 1, 0, before)?.1 > 0
        || s.store.flow_runs_page(0, 1, 0, before)?.1 > 0
        || crate::pages::runs_between(s, 0, before, 1)?.1 > 0)
}

/// `GET /api/action-logs`: matching lines, newest first.
#[derive(Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct LogSearch {
    pub hits: Vec<LogHit>,
    /// The search stopped at its run, size or time limit, so some lines were not read.
    pub partial: bool,
    /// An older page exists, or may exist when `partial` stopped the scan after finding lines;
    /// fetch it with `cursor` = `next_cursor`.
    pub has_more: bool,
    pub next_cursor: Option<String>,
    /// Runs this search reached before any limit stopped it, including those whose known line times
    /// ruled them out.
    pub runs_scanned: usize,
    pub days: i64,
    pub limit: usize,
    /// The window this page searched: runs created from `from_ms` up to `until_ms` (0 = now).
    pub from_ms: i64,
    pub until_ms: i64,
}

/// One matching run log line.
#[derive(Serialize, Clone, Default)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct LogHit {
    /// `book` | `flow` | `page`
    pub source: String,
    /// The run id (br_exid, fw_exid or pg_exid).
    pub id: String,
    pub name: String,
    /// "" for a flow or page run.
    pub hostname: String,
    pub status: String,
    pub time_ms: i64,
    pub step: Option<String>,
    pub kind: String,
    pub level: String,
    pub class: String,
    pub text: String,
}

impl LogHit {
    fn of_run(source: &str, id: &str, name: &str, hostname: &str, status: &str) -> Self {
        LogHit {
            source: source.into(),
            id: id.into(),
            name: name.into(),
            hostname: hostname.into(),
            status: status.into(),
            ..Default::default()
        }
    }
}

#[derive(Deserialize)]
pub struct LimitsBody {
    #[serde(flatten)]
    pub limits: LogLimits,
}

type S = AxState<Arc<State>>;

pub fn routes() -> Router<Arc<State>> {
    Router::new()
        .route(
            "/api/settings/log-limits",
            get(|AxState(s): S, a: Auth| async move {
                a.need("view")?;
                let p = Principal::from(&a);
                Ok::<_, crate::api::ApiError>(Json(json!({"limits": limits(&s), "defaults": LogLimits::default(), "can_edit": p.has("settings.manage")})))
            })
            .put(|AxState(s): S, a: Auth, Json(b): Json<LimitsBody>| async move {
                let p = Principal::from(&a);
                p.need("settings.manage")?;
                let l = b.limits.clamped();
                s.store.set_setting(KEY, &serde_json::to_string(&l).unwrap_or_default(), &p.who(), now_ms())?;
                s.store.audit(&p.who(), "settings.log_limits", "log.limits", &serde_json::to_string(&l).unwrap_or_default(), now_ms());
                Ok::<_, crate::api::ApiError>(Json(json!({"limits": l})))
            }),
        )
        .route(
            "/api/action-logs",
            get(|AxState(s): S, a: Auth, Query(q): Query<SearchQuery>| async move { search(&s, &(&a).into(), &q).map(Json) }),
        )
        .route(
            "/api/executions/:br_exid/log",
            get(|AxState(s): S, a: Auth, Path(id): Path<String>| async move {
                a.need("view")?;
                let e = s.store.execution(&id)?.ok_or_else(|| err(StatusCode::NOT_FOUND, "no such run"))?;
                let body: String = crate::exec::events(&s, &id).iter().map(text_line).collect();
                Ok::<_, crate::api::ApiError>(download(format!("{}-{}.log", e.book, id), body))
            }),
        )
        .route(
            "/api/executions/:br_exid/log/page",
            get(|AxState(s): S, a: Auth, Path(id): Path<String>, Query(q): Query<PageQuery>| async move {
                a.need("view")?;
                s.store.execution(&id)?.ok_or_else(|| err(StatusCode::NOT_FOUND, "no such run"))?;
                Ok::<_, crate::api::ApiError>(Json(page(&crate::ids::book_run_log(&s.data_dir, &id), q.page)))
            }),
        )
        .route(
            "/api/flow-runs/:id/log/page",
            get(|AxState(s): S, a: Auth, Path(id): Path<String>, Query(q): Query<PageQuery>| async move {
                a.need("view")?;
                s.store.flow_run(&id)?.ok_or_else(|| err(StatusCode::NOT_FOUND, "no such run"))?;
                Ok::<_, crate::api::ApiError>(Json(page(&crate::ids::flow_run_log(&s.data_dir, &id), q.page)))
            }),
        )
        .route(
            "/api/flow-runs/:id/log",
            get(|AxState(s): S, a: Auth, Path(id): Path<String>| async move {
                a.need("view")?;
                let r = s.store.flow_run(&id)?.ok_or_else(|| err(StatusCode::NOT_FOUND, "no such run"))?;
                let body: String = crate::flow::log(&s, &id).iter().map(text_line).collect();
                Ok::<_, crate::api::ApiError>(download(format!("{}-{}.log", r.name, id), body))
            }),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pages_split_by_size_on_line_starts() {
        let dir = std::env::temp_dir().join(format!("vserv-page-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("r.jsonl");
        let line = format!("{{\"kind\":\"log\",\"text\":\"{}\"}}\n", "x".repeat(1000));
        let n = (PAGE_BYTES as usize * 2 + 5000) / line.len() + 1;
        std::fs::write(&p, line.repeat(n)).unwrap();
        let last = page(&p, None);
        assert_eq!(last["pages"], 3);
        assert_eq!(last["page"], 2);
        let total: usize = (0..3).map(|i| page(&p, Some(i))["lines"].as_array().unwrap().len()).sum();
        assert_eq!(total, n, "every line on exactly one page");
        assert_eq!(page(&p, Some(99))["page"], 2);
        assert_eq!(page(&dir.join("none.jsonl"), None)["lines"].as_array().unwrap().len(), 0);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn line_classes() {
        assert_eq!(line_class("log", "runtime", "Unknown function: x"), "problem");
        assert_eq!(line_class("step_end", "failed", ""), "problem");
        assert_eq!(line_class("outcome", "failed", ""), "problem");
        assert_eq!(line_class("outcome", "completed", ""), "ok");
        assert_eq!(line_class("log", "fatal", ""), "alert");
        assert_eq!(line_class("step", "", "failed boom"), "problem");
        assert_eq!(line_class("log", "", ""), "");
    }

    #[test]
    fn tail_keeps_reports_and_newest_lines() {
        let mut ev = vec![json!({"seq": 0, "kind": "report", "data": 1})];
        for i in 1..=(TAIL_LINES as u64 + 10) {
            ev.push(json!({"seq": i, "kind": "log", "text": format!("l{i}")}));
        }
        let (out, total) = tail(ev);
        assert_eq!(total, TAIL_LINES + 10);
        assert_eq!(out.len(), TAIL_LINES + 1);
        assert_eq!(out[0]["kind"], "report");
        assert_eq!(out[1]["text"], "l11");
    }

    /// A flooding run goes through the real event path: vserv keeps only the cap, adds one note,
    /// and the kept lines are searchable.
    #[test]
    fn server_caps_a_flood_and_search_finds_lines() {
        let dir = std::env::temp_dir().join(format!("vserv-logs-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(crate::ids::book_runs_dir(&dir)).unwrap();
        let mut st = crate::registry::State::for_test();
        st.data_dir = dir.clone();
        let lim = LogLimits {
            max_line_bytes: 256,
            lines_per_hour: 100,
            bytes_per_hour: 1 << 20,
            reports_per_hour: 10,
            report_bytes_per_hour: 16 * 1024,
        };
        st.store.set_setting(KEY, &serde_json::to_string(&lim).unwrap(), "t", 0).unwrap();
        let nb = crate::repo::NewBook {
            kind: "book",
            name: "flood",
            content: "ACTION \"f\" {}",
            sha256: "x",
            title: "f",
            description: "",
            severity: "normal",
            valid: true,
            last_error: "",
            by: "t",
        };
        st.store.add_book(&nb, 0).unwrap();
        let book = st.store.book("book", "flood", None).unwrap().unwrap();
        st.store.add_execution("ex1", &book, "h1", "web-1", "", &json!({}), "t", "sent", now_ms()).unwrap();
        for i in 0..150u64 {
            let ev = ExecEvent {
                br_exid: "ex1".into(),
                seq: i,
                kind: "log".into(),
                step: "s".into(),
                level: "log".into(),
                text: format!("line {i} disk timeout"),
                data: Value::Null,
                time_ms: now_ms(),
            };
            crate::exec::on_event(&st, "h1", ev).unwrap();
        }
        assert_eq!(crate::exec::events(&st, "ex1").len(), 100, "server keeps only lines_per_hour");
        let note = st.log_meters.finish("ex1").unwrap();
        assert!(note.contains("dropped 50 log line(s)"), "{note}");
        let p = Principal::for_test(&st, "t", "viewer", false);
        let r = search(&st, &p, &SearchQuery { q: "TIMEOUT".into(), ..Default::default() }).ok().unwrap();
        assert_eq!(r["hits"].as_array().unwrap().len(), 100);
        assert_eq!(r["hits"][0]["hostname"], "web-1");
        assert!(search(&st, &p, &SearchQuery { q: "x".into(), ..Default::default() }).is_err(), "1 char is refused");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Pages through 201 lines of one millisecond and runs whose times overlap (an older,
    /// still-running run holds the newest lines) and sees every line exactly once, newest first.
    #[test]
    fn cursor_pages_keep_same_millisecond_lines_and_overlapping_runs() {
        let dir = std::env::temp_dir().join(format!("vserv-logs-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(crate::ids::book_runs_dir(&dir)).unwrap();
        let mut st = crate::registry::State::for_test();
        st.data_dir = dir.clone();
        let nb = crate::repo::NewBook {
            kind: "book",
            name: "page",
            content: "ACTION \"p\" {}",
            sha256: "x",
            title: "p",
            description: "",
            severity: "normal",
            valid: true,
            last_error: "",
            by: "t",
        };
        st.store.add_book(&nb, 0).unwrap();
        let book = st.store.book("book", "page", None).unwrap().unwrap();
        let t0 = now_ms() - 3_600_000;
        let write = |id: &str, times: &[i64]| {
            let body: String = times
                .iter()
                .enumerate()
                .map(|(i, t)| format!("{}\n", json!({"time_ms": t, "kind": "log", "level": "log", "step": "s", "text": format!("{id} line {i}")})))
                .collect();
            std::fs::write(crate::ids::book_run_log(&dir, id), body).unwrap();
        };
        // "long": oldest run, still running; its 201 newest lines share one millisecond.
        st.store.add_execution("long", &book, "h1", "web-1", "", &json!({}), "t", "running", t0).unwrap();
        let mut long: Vec<i64> = (0..30).map(|i| t0 + i).collect();
        long.extend(std::iter::repeat_n(t0 + 50_000, 201));
        write("long", &long);
        // "mid" and "late": newer runs that finished before the long run's burst; "old" ended
        // before the long run started.
        for (id, start) in [("old", t0 - 10_000), ("mid", t0 + 1_000), ("late", t0 + 2_000)] {
            st.store.add_execution(id, &book, "h1", "web-1", "", &json!({}), "t", "sent", start).unwrap();
            st.store.exec_done(id, "success", &json!({}), "", "", start, start + 100).unwrap();
            write(id, &(0..40).map(|i| start + i).collect::<Vec<_>>());
        }
        let p = Principal::for_test(&st, "t", "viewer", false);
        let total = 30 + 201 + 3 * 40;
        let mut seen: Vec<(i64, String)> = Vec::new();
        let mut cursor = String::new();
        for page in 0.. {
            assert!(page < 20, "pagination does not end");
            let q = SearchQuery { limit: 50, cursor: cursor.clone(), ..Default::default() };
            let r = search(&st, &p, &q).unwrap();
            assert_eq!(r["partial"], false);
            assert_eq!(r["runs_scanned"], 4, "no run is skipped for its created or ended time");
            let hits = r["hits"].as_array().unwrap();
            seen.extend(hits.iter().map(|h| (h["time_ms"].as_i64().unwrap(), h["text"].as_str().unwrap().to_string())));
            match r["next_cursor"].as_str() {
                Some(c) => {
                    assert_eq!((r["has_more"].as_bool(), hits.len()), (Some(true), 50));
                    cursor = c.to_string();
                }
                None => {
                    assert_eq!(r["has_more"], false);
                    break;
                }
            }
        }
        assert_eq!(seen.len(), total, "every line once");
        let unique: std::collections::BTreeSet<_> = seen.iter().map(|(_, t)| t.clone()).collect();
        assert_eq!(unique.len(), total, "no line repeats across pages");
        assert!(seen.windows(2).all(|w| w[0].0 >= w[1].0), "newest first across pages");
        assert!(seen[..201].iter().all(|(t, x)| *t == t0 + 50_000 && x.starts_with("long ")));

        // The older `before` form still means "older than this millisecond".
        let q = SearchQuery { limit: 1000, before: t0 + 50_000, ..Default::default() };
        assert_eq!(search(&st, &p, &q).unwrap()["hits"].as_array().unwrap().len(), total - 201);
        let bad = SearchQuery { cursor: "nonsense".into(), ..Default::default() };
        assert_eq!(search(&st, &p, &bad).unwrap_err().0, StatusCode::BAD_REQUEST);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// (id, `created_ms`, `ended_ms`, [(line time, level)])
    type RunSpec<'a> = (&'a str, i64, i64, &'a [(i64, &'a str)]);

    /// A store holding these finished book runs and their logs.
    fn store_with_runs(runs: &[RunSpec]) -> (State, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("vserv-logs-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(crate::ids::book_runs_dir(&dir)).unwrap();
        let mut st = crate::registry::State::for_test();
        st.data_dir = dir.clone();
        let nb = crate::repo::NewBook {
            kind: "book",
            name: "skew",
            content: "ACTION \"s\" {}",
            sha256: "x",
            title: "s",
            description: "",
            severity: "normal",
            valid: true,
            last_error: "",
            by: "t",
        };
        st.store.add_book(&nb, 0).unwrap();
        let book = st.store.book("book", "skew", None).unwrap().unwrap();
        for (id, created, ended, lines) in runs {
            st.store.add_execution(id, &book, "h1", "web-1", "", &json!({}), "t", "sent", *created).unwrap();
            st.store.exec_done(id, "completed", &json!({}), "", "", *created, *ended).unwrap();
            let body: String = lines
                .iter()
                .map(|(t, level)| {
                    format!("{}\n", json!({"time_ms": t, "kind": "log", "level": level, "step": "", "text": format!("{id} {level} {t}")}))
                })
                .collect();
            std::fs::write(crate::ids::book_run_log(&dir, id), body).unwrap();
        }
        (st, dir)
    }

    /// The text of every hit, page by page with `limit`, until the search reports no more.
    fn all_pages(st: &State, limit: usize) -> Vec<String> {
        let p = Principal::for_test(st, "t", "viewer", false);
        let (mut seen, mut cursor) = (Vec::new(), String::new());
        for page in 0.. {
            assert!(page < 20, "pagination does not end");
            let r = search(st, &p, &SearchQuery { limit, cursor: cursor.clone(), ..Default::default() }).unwrap();
            assert_eq!(r["partial"], false);
            seen.extend(r["hits"].as_array().unwrap().iter().map(|h| h["text"].as_str().unwrap().to_string()));
            match r["next_cursor"].as_str() {
                Some(c) => cursor = c.to_string(),
                None => {
                    assert_eq!(r["has_more"], false);
                    break;
                }
            }
        }
        seen
    }

    /// `exec::finish` appends the dropped-lines note after `ended_ms`. It belongs on the page its own
    /// time puts it on, even when a newer run already fills that page with lines past `ended_ms`.
    #[test]
    fn paging_keeps_a_summary_line_written_after_the_run_ended() {
        let t = now_ms() - 3_600_000;
        let (st, dir) = store_with_runs(&[
            ("ended", t, t + 1_000, &[(t + 900, "log"), (t + 5_000, "runtime")]),
            ("newer", t + 2_000, t + 4_500, &[(t + 3_000, "log"), (t + 4_000, "log")]),
        ]);
        let want = [
            format!("ended runtime {}", t + 5_000),
            format!("newer log {}", t + 4_000),
            format!("newer log {}", t + 3_000),
            format!("ended log {}", t + 900),
        ];
        for limit in [1, 2, 3, 10] {
            assert_eq!(all_pages(&st, limit), want, "limit {limit}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A vgent whose clock is behind stamps its lines before the run's `created_ms`.
    #[test]
    fn paging_keeps_lines_stamped_before_the_run_was_created() {
        let t = now_ms() - 3_600_000;
        let (st, dir) = store_with_runs(&[
            ("behind", t + 10_000, t + 11_000, &[(t + 9_000, "log"), (t + 9_100, "log")]),
            ("older", t, t + 100, &[(t + 50, "log")]),
        ]);
        let want =
            [format!("behind log {}", t + 9_100), format!("behind log {}", t + 9_000), format!("older log {}", t + 50)];
        for limit in [1, 2, 3] {
            assert_eq!(all_pages(&st, limit), want, "limit {limit}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `>> Older` walks past empty windows to runs older than the first window, then stops.
    #[test]
    fn older_pages_walk_past_the_first_window() {
        let day = 86_400_000;
        let old = now_ms() - 20 * day;
        let (st, dir) = store_with_runs(&[("old", old, old + 100, &[(old + 50, "log")])]);
        let p = Principal::for_test(&st, "t", "viewer", false);
        let mut q = SearchQuery { days: 7, ..Default::default() };
        let mut seen = Vec::new();
        for _ in 0..10 {
            let r = search(&st, &p, &q).unwrap();
            seen.extend(texts(&r));
            if r["has_more"] != true {
                break;
            }
            q.cursor = r["next_cursor"].as_str().unwrap().to_string();
        }
        assert_eq!(seen, [format!("old log {}", old + 50)]);
        let r = search(&st, &p, &q).unwrap();
        assert_eq!(r["has_more"], false);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Page (report) runs are searched like flows: from the `.jsonl` written when they end, and not
    /// under a host filter.
    #[test]
    fn page_runs_are_searched() {
        let (st, dir) = store_with_runs(&[]);
        std::fs::create_dir_all(crate::ids::page_runs_dir(&dir)).unwrap();
        let t = now_ms() - 60_000;
        st.store
            .db
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO page_run (pg_exid, name, version, sha256, requester, via, status, created_ms, ended_ms)
                 VALUES ('pg1','daily',1,'x','u','web','failed',?1,?1)",
                [t],
            )
            .unwrap();
        crate::pages::write_run_log(&st, "pg1", &["plain".into(), "[WARN] disk 91%".into()], "failed", "boom");
        let p = Principal::for_test(&st, "t", "viewer", false);
        let r = search(&st, &p, &SearchQuery::default()).unwrap();
        let hits = r["hits"].as_array().unwrap();
        let got: Vec<(&str, &str, &str, &str)> = hits
            .iter()
            .map(|h| {
                (
                    h["source"].as_str().unwrap(),
                    h["kind"].as_str().unwrap(),
                    h["level"].as_str().unwrap(),
                    h["text"].as_str().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            got,
            [
                ("page", "outcome", "failed", "boom"),
                ("page", "log", "warn", "disk 91%"),
                ("page", "log", "log", "plain")
            ]
        );
        assert_eq!(hits[0]["class"], "problem");
        let r = search(&st, &p, &SearchQuery { host: "h1".into(), ..Default::default() }).unwrap();
        assert!(r["hits"].as_array().unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn texts(r: &Value) -> Vec<String> {
        r["hits"].as_array().unwrap().iter().map(|h| h["text"].as_str().unwrap().to_string()).collect()
    }

    /// The run limit counts runs inside the time window only: thousands of older ones neither push
    /// a run out nor make the search partial.
    #[test]
    fn runs_outside_the_window_do_not_make_a_search_partial() {
        let t = now_ms() - 3_600_000;
        let (st, dir) = store_with_runs(&[("recent", t, t + 100, &[(t + 50, "log")])]);
        let book = st.store.book("book", "skew", None).unwrap().unwrap();
        for i in 0..=SEARCH_MAX_RUNS {
            let old = now_ms() - 10 * 86_400_000 + i;
            st.store.add_execution(&format!("old{i}"), &book, "h1", "web-1", "", &json!({}), "t", "sent", old).unwrap();
        }
        let p = Principal::for_test(&st, "t", "viewer", false);
        let r = search(&st, &p, &SearchQuery::default()).unwrap();
        assert_eq!(texts(&r), [format!("recent log {}", t + 50)]);
        // The older runs are past this window, so `>> Older` stays open and starts at the window's start.
        assert_eq!((&r["partial"], &r["has_more"], &r["runs_scanned"]), (&json!(false), &json!(true), &json!(1)));
        let cursor = r["next_cursor"].as_str().unwrap().to_string();
        assert_eq!(cursor, LineKey { time_ms: r["from_ms"].as_i64().unwrap(), run: String::new(), offset: 0 }.cursor());
        // That older 7-day window holds the old runs.
        let r = search(&st, &p, &SearchQuery { cursor, ..Default::default() }).unwrap();
        assert_eq!(r["partial"], true);
        // With the old runs inside the window the limit applies again.
        let r = search(&st, &p, &SearchQuery { days: 30, ..Default::default() }).unwrap();
        assert_eq!(r["partial"], true);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A warm search passes over files that cannot change its page, and reads one again as soon as
    /// a line is appended.
    #[test]
    fn line_time_cache_skips_unchanged_files_and_sees_appended_lines() {
        let t = now_ms() - 3_600_000;
        let (st, dir) = store_with_runs(&[
            ("new", t + 5_000, t + 6_000, &[(t + 5_100, "log"), (t + 5_200, "log")]),
            ("old", t, t + 1_000, &[(t + 100, "log")]),
        ]);
        let p = Principal::for_test(&st, "t", "viewer", false);
        let page = |cursor: &str| {
            search(&st, &p, &SearchQuery { limit: 2, cursor: cursor.into(), ..Default::default() }).unwrap()
        };
        let newest = [format!("new log {}", t + 5_200), format!("new log {}", t + 5_100)];
        let cold = page("");
        assert_eq!((texts(&cold), &cold["has_more"]), (newest.to_vec(), &json!(true)));

        // Same length and modification time, but a line that would lead the page if it were read.
        let old = crate::ids::book_run_log(&dir, "old");
        let was = std::fs::metadata(&old).unwrap().modified().unwrap();
        let body = std::fs::read_to_string(&old).unwrap();
        std::fs::write(&old, body.replace(&(t + 100).to_string(), &(t + 9_000).to_string())).unwrap();
        std::fs::File::options().append(true).open(&old).unwrap().set_modified(was).unwrap();
        let warm = page("");
        assert_eq!(texts(&warm), newest, "passed over unread");
        // Its line is now newer than the page, so it does not make an older page.
        assert_eq!((&warm["has_more"], &warm["next_cursor"]), (&json!(false), &Value::Null));

        // What exec::finish does after a run ended.
        use std::io::Write;
        let mut f = std::fs::File::options().append(true).open(&old).unwrap();
        writeln!(f, "{}", json!({"time_ms": t + 9_500, "kind": "log", "level": "runtime", "text": "appended"}))
            .unwrap();
        f.set_modified(was).unwrap(); // the length alone is enough to notice
        drop(f);
        assert_eq!(texts(&page("")), ["appended".to_string(), format!("old log {}", t + 9_000)]);

        // On an older page the newer run is ruled out by its oldest line.
        let next = page(&LineKey { time_ms: t + 5_000, run: "book/new".into(), offset: 0 }.cursor());
        assert_eq!((texts(&next).len(), &next["has_more"], &next["next_cursor"]), (0, &json!(false), &Value::Null));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Cold and warm, with and without a filter: every matching line once, and `has_more` only
    /// when an older page really has a line.
    #[test]
    fn warm_filtered_pages_end_cleanly_without_missing_lines() {
        let t = now_ms() - 3_600_000;
        let (st, dir) = store_with_runs(&[
            ("a", t + 4_000, t + 5_000, &[(t + 4_100, "warn"), (t + 4_200, "log"), (t + 4_300, "warn")]),
            ("b", t + 3_000, t + 4_000, &[(t + 3_100, "log"), (t + 3_200, "log")]),
            ("c", t + 2_000, t + 3_000, &[(t + 2_100, "warn"), (t + 9_000, "runtime")]),
            ("d", t + 6_000, t + 7_000, &[(t + 1_000, "warn"), (t + 1_100, "log")]), // host clock behind
            ("e", t, t + 500, &[(t + 100, "log"), (t + 200, "log")]),
        ]);
        let p = Principal::for_test(&st, "t", "viewer", false);
        let all = |q: &str, kind: &str, limit: usize| {
            let (mut seen, mut cursor) = (Vec::new(), String::new());
            for page in 0.. {
                assert!(page < 20, "pagination does not end");
                let query = SearchQuery { q: q.into(), kind: kind.into(), limit, cursor, ..Default::default() };
                let r = search(&st, &p, &query).unwrap();
                assert_eq!(r["partial"], false);
                let got = texts(&r);
                assert!(page == 0 || !got.is_empty(), "has_more promised a page that is empty");
                seen.extend(got);
                match r["next_cursor"].as_str() {
                    Some(c) => cursor = c.to_string(),
                    None => break,
                }
            }
            seen
        };
        let warns: Vec<String> = [("a", 4_300), ("a", 4_100), ("c", 2_100), ("d", 1_000)]
            .iter()
            .map(|(r, d)| format!("{r} warn {}", t + d))
            .collect();
        for round in ["cold", "warm"] {
            for limit in 1..=5 {
                assert_eq!(all("WARN", "", limit), warns, "{round} q limit {limit}");
                assert_eq!(all("", "warn", limit), warns, "{round} kind limit {limit}");
                assert_eq!(all("", "", limit).len(), 11, "{round} limit {limit}");
                assert_eq!(all("no such text", "", limit).len(), 0);
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_cursor_run_is_read_first_even_with_a_slow_host_clock() {
        // The cursor sits in "book/skew", created after the cursor's time because its host is behind.
        let u = LineKey { time_ms: 1_000, run: "book/skew".into(), offset: 40 };
        let mut runs = [(500, "book/older"), (5_000, "book/later"), (2_000, "book/skew"), (900, "book/old")];
        runs.sort_by_key(|(created, run)| run_order(*created, run, Some(&u)));
        assert_eq!(runs.map(|r| r.1), ["book/skew", "book/old", "book/older", "book/later"]);
        runs.sort_by_key(|(created, run)| run_order(*created, run, None));
        assert_eq!(runs.map(|r| r.1), ["book/later", "book/skew", "book/old", "book/older"]);
    }

    #[test]
    fn line_time_cache_stays_bounded() {
        let dir = std::env::temp_dir().join(format!("vserv-times-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("kept.jsonl");
        std::fs::write(&file, "x\n").unwrap();
        let m = std::fs::metadata(&file).unwrap();
        let t = LineTimes { len: m.len(), modified: m.modified().ok(), min_ms: 1, max_ms: 2, lines: 1 };
        let c = TimesCache::default();
        c.store(&file, t);
        for i in 0..3 * TIMES_MAX {
            c.store(&dir.join(i.to_string()), t);
            if i % TIMES_MAX == 0 {
                assert_eq!(c.get(&file), Some(t), "an entry in use survives");
            }
        }
        assert!(c.0.lock().unwrap().iter().all(|g| g.len() <= TIMES_MAX));
        c.store(&file, LineTimes { lines: 0, ..t });
        assert_eq!(c.get(&file), None, "a file without lines has no bounds");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn line_keys_round_trip_through_cursors() {
        let k = LineKey { time_ms: 1_700_000_000_123, run: "flow/fw.1.2".into(), offset: 4096 };
        assert_eq!(LineKey::parse(&k.cursor()), Some(k));
        assert_eq!(LineKey::parse("12.x.book/a"), None);
    }

    #[test]
    fn dates_format_in_utc() {
        assert_eq!(chrono_like(0), "1970-01-01 00:00:00.000Z");
        assert_eq!(chrono_like(1_764_892_800_123), "2025-12-05 00:00:00.123Z");
    }
}
