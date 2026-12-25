// SPDX-License-Identifier: AGPL-3.0-only

//! Action run logs (book, flow and page runs): one row per line while fresh, Parquet files after.
//!
//! - **Live rows.** Every log line is one row of `action_log_live` in its own SQLite file,
//!   `<data>/runlog.db`, so a busy run never holds the main database's lock. Lines are buffered and
//!   written as one multi-row insert every [`FLUSH_MS`], [`FLUSH_ROWS`] lines or [`FLUSH_BYTES`],
//!   whichever comes first, and at once for lines people and AI read right away (step ends,
//!   reports, outcomes). A crash loses at most the buffer: vgent resends book events from the
//!   `next_seq` vserv answers, which comes from the stored rows.
//! - **Parquet.** Every [`ARCHIVE_EVERY_MS`], or sooner when the live rows pass [`ARCHIVE_BYTES`],
//!   the rows of finished runs and the rows older than [`LIVE_KEEP_MS`] of open runs move into one
//!   Parquet file per time slice (`<data>/actions/archive/YYYY/MM/DD/HH/part-<id>.parquet`). Each
//!   run gets row groups of at most [`GROUP_LINES`] lines (and about [`GROUP_BYTES`]), starting at
//!   multiples of [`GROUP_LINES`]. `action_log_file` lists the files and `action_log_index` says which row
//!   group of which file holds which lines of a run. The rows are deleted in the same transaction
//!   that records the file, so a crash leaves the rows (and at worst an unlisted file that the
//!   next pass removes).
//! - **Reading.** A run's lines are its row groups (by line number) followed by its live rows; a
//!   page or line range reads only the row groups that overlap it ([`range`]). Both come back as the same JSON objects the old `.jsonl` files held.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use anyhow::Context;
use parquet::basic::{Compression, ZstdLevel};
use parquet::data_type::{ByteArray, ByteArrayType, Int64Type};
use parquet::file::properties::WriterProperties;
use parquet::file::reader::{FileReader, SerializedFileReader};
use parquet::file::writer::SerializedFileWriter;
use parquet::record::Field;
use parquet::schema::parser::parse_message_type;
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};
use virca_proto::now_ms;

use crate::registry::State;

pub const FLUSH_MS: i64 = 2_000;
pub const FLUSH_ROWS: usize = 1_000;
pub const FLUSH_BYTES: usize = 1 << 20;
pub const ARCHIVE_EVERY_MS: i64 = 3_600_000;
pub const ARCHIVE_BYTES: i64 = 128 << 20;
pub const LIVE_KEEP_MS: i64 = 3_600_000;
/// Lines per page of the log viewer.
pub const PAGE_LINES: u64 = 2_000;
/// Most lines in one Parquet row group. A run longer than this is split into several groups, so a
/// page of the log viewer reads at most two of them.
pub const GROUP_LINES: usize = PAGE_LINES as usize;
/// Most bytes (approximate JSON size) in one Parquet row group, for runs with very long lines.
pub const GROUP_BYTES: usize = 8 << 20;
/// Seq of vserv's own notes in a book run (they have no vgent seq): stored as -1 / -2.
const NOTE_SEQ: [(u64, i64); 2] = [(u64::MAX, -1), (u64::MAX - 1, -2)];

pub const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS action_log_live (
    run_kind TEXT NOT NULL,
    run_id TEXT NOT NULL,
    line_no INTEGER NOT NULL,
    seq INTEGER,
    time_ms INTEGER NOT NULL,
    kind TEXT NOT NULL,
    level TEXT,
    step TEXT NOT NULL DEFAULT '',
    text TEXT NOT NULL DEFAULT '',
    data TEXT,
    PRIMARY KEY (run_kind, run_id, line_no)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS action_log_live_time ON action_log_live(time_ms);
CREATE TABLE IF NOT EXISTS action_log_file (
    id INTEGER PRIMARY KEY,
    path TEXT NOT NULL UNIQUE,
    from_ms INTEGER NOT NULL,
    to_ms INTEGER NOT NULL,
    rows INTEGER NOT NULL,
    bytes INTEGER NOT NULL,
    created_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS action_log_index (
    run_kind TEXT NOT NULL,
    run_id TEXT NOT NULL,
    first_line INTEGER NOT NULL,
    last_line INTEGER NOT NULL,
    file_id INTEGER NOT NULL,
    row_group INTEGER NOT NULL,
    rows INTEGER NOT NULL,
    bytes INTEGER NOT NULL,
    from_ms INTEGER NOT NULL,
    to_ms INTEGER NOT NULL,
    PRIMARY KEY (run_kind, run_id, first_line)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS action_log_index_file ON action_log_index(file_id);
CREATE TABLE IF NOT EXISTS action_log_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
";

const PARQUET_SCHEMA: &str = "
message action_log {
    required binary run_kind (UTF8);
    required binary run_id (UTF8);
    required int64 line_no;
    optional int64 seq;
    required int64 time_ms;
    required binary kind (UTF8);
    optional binary level (UTF8);
    required binary step (UTF8);
    required binary text (UTF8);
    optional binary data (UTF8);
}";

/// Which kind of run a log belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RunKind {
    Book,
    Flow,
    Page,
}

impl RunKind {
    pub fn as_str(self) -> &'static str {
        match self {
            RunKind::Book => "book",
            RunKind::Flow => "flow",
            RunKind::Page => "page",
        }
    }
    fn parse(s: &str) -> Option<Self> {
        match s {
            "book" => Some(RunKind::Book),
            "flow" => Some(RunKind::Flow),
            "page" => Some(RunKind::Page),
            _ => None,
        }
    }
}

/// One log line, as stored.
#[derive(Clone, Debug, PartialEq)]
struct Row {
    kind: RunKind,
    run_id: String,
    line_no: i64,
    seq: Option<i64>,
    time_ms: i64,
    line_kind: String,
    level: Option<String>,
    step: String,
    text: String,
    data: Option<String>,
}

impl Row {
    fn bytes(&self) -> usize {
        64 + self.text.len() + self.step.len() + self.data.as_ref().map_or(0, String::len)
    }

    /// A line of the old `.jsonl` format, mapped to columns.
    fn from_json(kind: RunKind, run_id: &str, v: &Value) -> Self {
        let s = |k: &str| v.get(k).and_then(Value::as_str).map(String::from);
        let seq = v.get("seq").and_then(Value::as_u64).map(|q| {
            NOTE_SEQ.iter().find(|(big, _)| *big == q).map_or(q.min(i64::MAX as u64) as i64, |(_, small)| *small)
        });
        let data = match v.get("data") {
            None | Some(Value::Null) => None,
            Some(d) => Some(d.to_string()),
        };
        Row {
            kind,
            run_id: run_id.to_string(),
            line_no: 0,
            seq,
            time_ms: v.get("time_ms").and_then(Value::as_i64).unwrap_or_else(now_ms),
            line_kind: s("kind").unwrap_or_default(),
            level: s("level"),
            step: s("step").unwrap_or_default(),
            text: s("text").unwrap_or_default(),
            data,
        }
    }

    /// Size of the row as one JSON line, newline included.
    fn json_len(&self) -> usize {
        self.to_json().to_string().len() + 1
    }

    /// Back to the JSON line each run kind always had.
    fn to_json(&self) -> Value {
        match self.kind {
            RunKind::Book => {
                let seq = match self.seq {
                    Some(q) if q >= 0 => q as u64,
                    Some(q) => NOTE_SEQ.iter().find(|(_, small)| *small == q).map_or(0, |(big, _)| *big),
                    None => 0,
                };
                let data = self.data.as_deref().and_then(|d| serde_json::from_str(d).ok()).unwrap_or(Value::Null);
                json!({
                    "br_exid": self.run_id, "seq": seq, "kind": self.line_kind, "step": self.step,
                    "level": self.level.clone().unwrap_or_default(), "text": self.text, "data": data,
                    "time_ms": self.time_ms,
                })
            }
            RunKind::Flow | RunKind::Page => {
                let mut m = serde_json::Map::new();
                m.insert("time_ms".into(), json!(self.time_ms));
                m.insert("kind".into(), json!(self.line_kind));
                if let Some(l) = &self.level {
                    m.insert("level".into(), json!(l));
                }
                m.insert("step".into(), json!(self.step));
                m.insert("text".into(), json!(self.text));
                Value::Object(m)
            }
        }
    }
}

#[derive(Default)]
struct Buf {
    rows: Vec<Row>,
    bytes: usize,
    oldest_ms: i64,
}

/// The run-log store held by [`State`]. The database opens on first use under `State::data_dir`.
#[derive(Default)]
pub struct RunLog {
    db: OnceLock<Arc<Mutex<Connection>>>,
    buf: Mutex<Buf>,
    /// Next line number per run, once known.
    next: Mutex<HashMap<(RunKind, String), i64>>,
    /// Serializes archive passes.
    archiving: Mutex<()>,
}

/// Path of the run-log database.
pub fn db_path(data_dir: &Path) -> PathBuf {
    data_dir.join("runlog.db")
}

fn open_conn(s: &State) -> anyhow::Result<Connection> {
    #[cfg(test)]
    if s.data_dir == std::env::temp_dir().join("vserv-data") {
        let c = Connection::open_in_memory()?;
        c.execute_batch(SCHEMA)?;
        return Ok(c);
    }
    std::fs::create_dir_all(&s.data_dir).ok();
    let c = Connection::open(db_path(&s.data_dir))?;
    c.pragma_update(None, "journal_mode", "WAL")?;
    c.pragma_update(None, "synchronous", "NORMAL")?;
    c.busy_timeout(std::time::Duration::from_secs(10))?;
    c.execute_batch(SCHEMA)?;
    Ok(c)
}

impl RunLog {
    /// The connection (opened on first use).
    pub fn conn(&self, s: &State) -> anyhow::Result<&Mutex<Connection>> {
        if let Some(c) = self.db.get() {
            return Ok(c);
        }
        let c = Arc::new(Mutex::new(open_conn(s)?));
        Ok(self.db.get_or_init(|| c))
    }

    /// For the admin Database tool: the open connection, if any.
    pub fn admin_db(&self, s: &State) -> Option<&Mutex<Connection>> {
        self.conn(s).ok()
    }
}

fn store(s: &State) -> &RunLog {
    &s.runlog
}

/// The next line number of a run (from the database the first time).
fn next_line(s: &State, kind: RunKind, run_id: &str) -> i64 {
    let key = (kind, run_id.to_string());
    let mut next = store(s).next.lock().unwrap();
    if let Some(n) = next.get_mut(&key) {
        let v = *n;
        *n += 1;
        return v;
    }
    let from_db = store(s)
        .conn(s)
        .ok()
        .and_then(|m| {
            let c = m.lock().unwrap();
            c.query_row(
                "SELECT MAX(m) FROM (
                    SELECT MAX(line_no) AS m FROM action_log_live WHERE run_kind=?1 AND run_id=?2
                    UNION ALL SELECT MAX(last_line) FROM action_log_index WHERE run_kind=?1 AND run_id=?2)",
                params![kind.as_str(), run_id],
                |r| r.get::<_, Option<i64>>(0),
            )
            .ok()
            .flatten()
        })
        .map_or(0, |m| m + 1);
    next.insert(key, from_db + 1);
    from_db
}

/// Lines written at once rather than buffered: what people and AI read right away.
fn urgent(kind: &str) -> bool {
    matches!(kind, "step_end" | "rollback_end" | "report" | "outcome")
}

/// Adds one log line (a JSON object in the run kind's line format).
pub fn append(s: &State, kind: RunKind, run_id: &str, line: &Value) {
    let mut row = Row::from_json(kind, run_id, line);
    row.line_no = next_line(s, kind, run_id);
    let now = now_ms();
    let flush_now = {
        let mut b = store(s).buf.lock().unwrap();
        if b.rows.is_empty() {
            b.oldest_ms = now;
        }
        b.bytes += row.bytes();
        let urgent = urgent(&row.line_kind);
        b.rows.push(row);
        urgent || b.rows.len() >= FLUSH_ROWS || b.bytes >= FLUSH_BYTES
    };
    if flush_now {
        flush(s);
    }
}

/// Writes the buffered lines when they are due ([`FLUSH_MS`] since the oldest). Called by a timer.
pub fn flush_due(s: &State) {
    let due = {
        let b = store(s).buf.lock().unwrap();
        !b.rows.is_empty() && now_ms() - b.oldest_ms >= FLUSH_MS
    };
    if due {
        flush(s);
    }
}

/// Writes every buffered line now, in one transaction.
pub fn flush(s: &State) {
    let rows = {
        let mut b = store(s).buf.lock().unwrap();
        b.bytes = 0;
        std::mem::take(&mut b.rows)
    };
    if rows.is_empty() {
        return;
    }
    let res = (|| -> anyhow::Result<()> {
        let m = store(s).conn(s)?;
        let mut c = m.lock().unwrap();
        let tx = c.transaction()?;
        {
            let mut st = tx.prepare_cached(
                "INSERT OR REPLACE INTO action_log_live
                 (run_kind, run_id, line_no, seq, time_ms, kind, level, step, text, data)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
            )?;
            for r in &rows {
                st.execute(params![
                    r.kind.as_str(),
                    r.run_id,
                    r.line_no,
                    r.seq,
                    r.time_ms,
                    r.line_kind,
                    r.level,
                    r.step,
                    r.text,
                    r.data
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    })();
    if let Err(e) = res {
        tracing::warn!(target: "runlog", "writing {} log lines failed: {e:#}", rows.len());
    }
}

fn row_from_sql(r: &rusqlite::Row) -> rusqlite::Result<Row> {
    let kind: String = r.get(0)?;
    Ok(Row {
        kind: RunKind::parse(&kind).unwrap_or(RunKind::Book),
        run_id: r.get(1)?,
        line_no: r.get(2)?,
        seq: r.get(3)?,
        time_ms: r.get(4)?,
        line_kind: r.get(5)?,
        level: r.get(6)?,
        step: r.get(7)?,
        text: r.get(8)?,
        data: r.get(9)?,
    })
}

const ROW_COLS: &str = "run_kind, run_id, line_no, seq, time_ms, kind, level, step, text, data";

/// Every line of a run with its line number, oldest first: Parquet row groups, then live rows.
pub fn numbered(s: &State, kind: RunKind, run_id: &str) -> Vec<(i64, Value)> {
    range(s, kind, run_id, 0, i64::MAX)
}

/// The lines of a run whose line number is in `from..to`, oldest first. Reads only the row groups
/// that hold such lines.
pub fn range(s: &State, kind: RunKind, run_id: &str, from: i64, to: i64) -> Vec<(i64, Value)> {
    flush(s);
    let Ok(m) = store(s).conn(s) else { return Vec::new() };
    let (groups, live) = {
        let c = m.lock().unwrap();
        let groups: Vec<(String, usize)> = c
            .prepare_cached(
                "SELECT f.path, i.row_group FROM action_log_index i JOIN action_log_file f ON f.id = i.file_id
                 WHERE i.run_kind=?1 AND i.run_id=?2 AND i.last_line >= ?3 AND i.first_line < ?4
                 ORDER BY i.first_line",
            )
            .and_then(|mut st| {
                st.query_map(params![kind.as_str(), run_id, from, to], |r| {
                    Ok((r.get(0)?, r.get::<_, i64>(1)? as usize))
                })?
                .collect()
            })
            .unwrap_or_default();
        let live: Vec<Row> = c
            .prepare_cached(&format!(
                "SELECT {ROW_COLS} FROM action_log_live WHERE run_kind=?1 AND run_id=?2 AND line_no >= ?3 AND line_no < ?4
                 ORDER BY line_no"
            ))
            .and_then(|mut st| st.query_map(params![kind.as_str(), run_id, from, to], row_from_sql)?.collect())
            .unwrap_or_default();
        (groups, live)
    };
    let mut out = Vec::new();
    for (path, rg) in groups {
        match read_group(&archive_root(s).join(&path), rg) {
            Ok(rows) => out.extend(
                rows.into_iter().filter(|r| r.line_no >= from && r.line_no < to).map(|r| (r.line_no, r.to_json())),
            ),
            Err(e) => tracing::warn!(target: "runlog", "reading {path} row group {rg} failed: {e:#}"),
        }
    }
    out.extend(live.into_iter().map(|r| (r.line_no, r.to_json())));
    out
}

/// Every line of a run, oldest first.
pub fn lines(s: &State, kind: RunKind, run_id: &str) -> Vec<Value> {
    numbered(s, kind, run_id).into_iter().map(|(_, v)| v).collect()
}

/// One page of a run's log, by line number ([`PAGE_LINES`] per page; the last page by default).
/// Reads only the row groups the page needs. `size` is the log's approximate size in bytes.
pub fn page(s: &State, kind: RunKind, run_id: &str, want: Option<u64>) -> Value {
    let (total, size) = count_and_size(s, kind, run_id);
    let pages = total.div_ceil(PAGE_LINES).max(1);
    let page = want.unwrap_or(pages - 1).min(pages - 1);
    let from = (page * PAGE_LINES) as i64;
    let shown: Vec<Value> =
        range(s, kind, run_id, from, from + PAGE_LINES as i64).into_iter().map(|(_, v)| v).collect();
    json!({
        "size": size,
        "page_bytes": if pages > 1 { size / pages } else { size },
        "pages": pages,
        "page": page,
        "lines_total": total,
        "page_lines": PAGE_LINES,
        "lines": shown,
    })
}

/// Highest vgent seq stored for a book run (vserv's own notes left out).
pub fn max_seq(s: &State, br_exid: &str) -> Option<u64> {
    flush(s);
    let m = store(s).conn(s).ok()?;
    let c = m.lock().unwrap();
    let live: Option<i64> = c
        .query_row(
            "SELECT MAX(seq) FROM action_log_live WHERE run_kind='book' AND run_id=?1 AND seq >= 0",
            params![br_exid],
            |r| r.get(0),
        )
        .ok()
        .flatten();
    if live.is_some() {
        return live.map(|q| q as u64);
    }
    drop(c);
    numbered(s, RunKind::Book, br_exid)
        .iter()
        .filter_map(|(_, v)| v.get("seq").and_then(Value::as_u64))
        .filter(|q| *q < u64::MAX - 1)
        .max()
}

/// Oldest and newest line time of a run, without reading its lines.
pub fn time_range(s: &State, kind: RunKind, run_id: &str) -> Option<(i64, i64)> {
    flush(s);
    let m = store(s).conn(s).ok()?;
    let c = m.lock().unwrap();
    c.query_row(
        "SELECT MIN(a), MAX(b) FROM (
            SELECT MIN(time_ms) AS a, MAX(time_ms) AS b FROM action_log_live WHERE run_kind=?1 AND run_id=?2
            UNION ALL SELECT MIN(from_ms), MAX(to_ms) FROM action_log_index WHERE run_kind=?1 AND run_id=?2)",
        params![kind.as_str(), run_id],
        |r| Ok((r.get::<_, Option<i64>>(0)?, r.get::<_, Option<i64>>(1)?)),
    )
    .ok()
    .and_then(|(a, b)| Some((a?, b?)))
}

/// Number of lines a run has.
pub fn count(s: &State, kind: RunKind, run_id: &str) -> u64 {
    flush(s);
    let Ok(m) = store(s).conn(s) else { return 0 };
    let c = m.lock().unwrap();
    c.query_row(
        "SELECT (SELECT COUNT(*) FROM action_log_live WHERE run_kind=?1 AND run_id=?2)
              + (SELECT IFNULL(SUM(rows),0) FROM action_log_index WHERE run_kind=?1 AND run_id=?2)",
        params![kind.as_str(), run_id],
        |r| r.get::<_, i64>(0),
    )
    .map_or(0, |n| n.max(0) as u64)
}

/// Number of lines a run has and their approximate size in bytes (as JSON lines), without reading
/// any Parquet file: archived groups carry their size in `action_log_index`.
pub fn count_and_size(s: &State, kind: RunKind, run_id: &str) -> (u64, u64) {
    flush(s);
    let Ok(m) = store(s).conn(s) else { return (0, 0) };
    let c = m.lock().unwrap();
    c.query_row(
        &format!(
            "SELECT (SELECT COUNT(*) FROM action_log_live WHERE run_kind=?1 AND run_id=?2)
                  + (SELECT IFNULL(SUM(rows),0) FROM action_log_index WHERE run_kind=?1 AND run_id=?2),
                    (SELECT IFNULL(SUM({LIVE_BYTES}),0) FROM action_log_live WHERE run_kind=?1 AND run_id=?2)
                  + (SELECT IFNULL(SUM(bytes),0) FROM action_log_index WHERE run_kind=?1 AND run_id=?2)"
        ),
        params![kind.as_str(), run_id],
        |r| Ok((r.get::<_, i64>(0)?.max(0) as u64, r.get::<_, i64>(1)?.max(0) as u64)),
    )
    .unwrap_or((0, 0))
}

/// SQL estimate of a live row's size as a JSON line: its text fields plus the keys and numbers.
const LIVE_BYTES: &str =
    "length(CAST(text AS BLOB)) + IFNULL(length(CAST(data AS BLOB)),0) + IFNULL(length(level),0) + length(step) + length(kind) + 120";

/// Removes a run's lines (retention). Parquet files no run refers to any more are deleted.
pub fn delete_run(s: &State, kind: RunKind, run_id: &str) -> anyhow::Result<()> {
    flush(s);
    store(s).next.lock().unwrap().remove(&(kind, run_id.to_string()));
    let m = store(s).conn(s)?;
    let orphans: Vec<(i64, String)> = {
        let mut c = m.lock().unwrap();
        let tx = c.transaction()?;
        tx.execute("DELETE FROM action_log_live WHERE run_kind=?1 AND run_id=?2", params![kind.as_str(), run_id])?;
        tx.execute("DELETE FROM action_log_index WHERE run_kind=?1 AND run_id=?2", params![kind.as_str(), run_id])?;
        let orphans: Vec<(i64, String)> = tx
            .prepare(
                "SELECT id, path FROM action_log_file f
                 WHERE NOT EXISTS (SELECT 1 FROM action_log_index i WHERE i.file_id = f.id)",
            )?
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?;
        for (id, _) in &orphans {
            tx.execute("DELETE FROM action_log_file WHERE id=?1", params![id])?;
        }
        tx.commit()?;
        orphans
    };
    for (_, path) in orphans {
        let _ = std::fs::remove_file(archive_root(s).join(path));
    }
    Ok(())
}

/// Where a flow run writes its log lines (the run log; a file in tests).
pub trait LineSink: Send {
    fn line(&self, v: &Value);
}

#[cfg(test)]
impl LineSink for std::fs::File {
    fn line(&self, v: &Value) {
        use std::io::Write;
        let _ = writeln!(&*self, "{v}");
    }
}

struct Sink {
    state: Arc<State>,
    kind: RunKind,
    run_id: String,
}

impl LineSink for Sink {
    fn line(&self, v: &Value) {
        append(&self.state, self.kind, &self.run_id, v);
    }
}

/// A sink that appends to a run's log.
pub fn sink(state: Arc<State>, kind: RunKind, run_id: &str) -> Option<Box<dyn LineSink>> {
    Some(Box::new(Sink { state, kind, run_id: run_id.to_string() }))
}

/// Boxes a sink (tests hand in files).
#[cfg(test)]
pub fn boxed(f: std::fs::File) -> Box<dyn LineSink> {
    Box::new(f)
}

// ---- Parquet ---------------------------------------------------------------

/// Where Parquet files live (paths in `action_log_file` are relative to it).
pub fn archive_root(s: &State) -> PathBuf {
    s.data_dir.join("actions").join("archive")
}

fn meta_get(c: &Connection, key: &str) -> Option<String> {
    c.query_row("SELECT value FROM action_log_meta WHERE key=?1", params![key], |r| r.get(0)).optional().ok().flatten()
}

fn meta_set(c: &Connection, key: &str, value: &str) -> rusqlite::Result<()> {
    c.execute(
        "INSERT INTO action_log_meta (key, value) VALUES (?1, ?2)
         ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        params![key, value],
    )
    .map(|_| ())
}

/// Whether a run is still open (its log may still grow).
fn run_open(s: &State, kind: RunKind, run_id: &str) -> bool {
    match kind {
        RunKind::Book => {
            s.store.execution(run_id).ok().flatten().is_some_and(|e| matches!(e.status.as_str(), "sent" | "running"))
        }
        RunKind::Flow => s.store.flow_run(run_id).ok().flatten().is_some_and(|r| r.status == "running"),
        RunKind::Page => false,
    }
}

/// Moves rows to Parquet when due: [`ARCHIVE_EVERY_MS`] since the last pass, or the live rows passed
/// [`ARCHIVE_BYTES`]. Returns the number of rows moved.
pub fn archive_due(s: &State) -> anyhow::Result<usize> {
    flush(s);
    let m = store(s).conn(s)?;
    let (last, bytes) = {
        let c = m.lock().unwrap();
        let last = meta_get(&c, "archive.last_ms").and_then(|v| v.parse::<i64>().ok()).unwrap_or(0);
        let bytes: i64 = c.query_row(
            "SELECT IFNULL(SUM(64 + length(text) + length(step) + IFNULL(length(data),0)),0) FROM action_log_live",
            [],
            |r| r.get(0),
        )?;
        (last, bytes)
    };
    let now = now_ms();
    if last == 0 {
        // First pass after install: start the clock instead of archiving at once.
        meta_set(&m.lock().unwrap(), "archive.last_ms", &now.to_string())?;
        if bytes < ARCHIVE_BYTES {
            return Ok(0);
        }
    } else if now - last < ARCHIVE_EVERY_MS && bytes < ARCHIVE_BYTES {
        return Ok(0);
    }
    archive(s, now, LIVE_KEEP_MS)
}

/// Moves the rows of finished runs, and the rows older than `keep_ms` of open runs, into one new
/// Parquet file. Returns the number of rows moved.
pub fn archive(s: &State, now: i64, keep_ms: i64) -> anyhow::Result<usize> {
    let _one = store(s).archiving.lock().unwrap();
    flush(s);
    let m = store(s).conn(s)?;
    remove_unlisted_files(s, m);
    let runs: Vec<(String, String)> = {
        let c = m.lock().unwrap();
        let mut st = c.prepare("SELECT DISTINCT run_kind, run_id FROM action_log_live")?;
        let v = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<rusqlite::Result<_>>()?;
        v
    };
    // (kind, run_id, rows up to this line number)
    let mut picks: Vec<(RunKind, String, Option<i64>)> = Vec::new();
    for (k, id) in runs {
        let Some(kind) = RunKind::parse(&k) else { continue };
        if run_open(s, kind, &id) {
            picks.push((kind, id, Some(now - keep_ms)));
        } else {
            picks.push((kind, id, None));
        }
    }
    let mut groups: Vec<Vec<Row>> = Vec::new();
    {
        let c = m.lock().unwrap();
        for (kind, id, before) in &picks {
            let rows: Vec<Row> = match before {
                None => c
                    .prepare_cached(&format!(
                        "SELECT {ROW_COLS} FROM action_log_live WHERE run_kind=?1 AND run_id=?2 ORDER BY line_no"
                    ))?
                    .query_map(params![kind.as_str(), id], row_from_sql)?
                    .collect::<rusqlite::Result<_>>()?,
                // Only a prefix of lines, so the live rows that stay are always the newest ones.
                Some(t) => c
                    .prepare_cached(&format!(
                        "SELECT {ROW_COLS} FROM action_log_live WHERE run_kind=?1 AND run_id=?2 AND line_no <
                         IFNULL((SELECT MIN(line_no) FROM action_log_live
                                 WHERE run_kind=?1 AND run_id=?2 AND time_ms >= ?3), 9223372036854775807)
                         ORDER BY line_no"
                    ))?
                    .query_map(params![kind.as_str(), id, t], row_from_sql)?
                    .collect::<rusqlite::Result<_>>()?,
            };
            groups.extend(split_group(rows));
        }
    }
    let moved: usize = groups.iter().map(Vec::len).sum();
    if moved == 0 {
        meta_set(&m.lock().unwrap(), "archive.last_ms", &now.to_string())?;
        return Ok(0);
    }
    let file_id: i64 = {
        let c = m.lock().unwrap();
        c.query_row("SELECT IFNULL(MAX(id),0)+1 FROM action_log_file", [], |r| r.get(0))?
    };
    let rel = slice_path(now, file_id);
    let abs = archive_root(s).join(&rel);
    let bytes = write_parquet(&abs, &groups).with_context(|| format!("writing {}", abs.display()))?;
    let from_ms = groups.iter().flatten().map(|r| r.time_ms).min().unwrap_or(now);
    let to_ms = groups.iter().flatten().map(|r| r.time_ms).max().unwrap_or(now);
    let res = (|| -> anyhow::Result<()> {
        let mut c = m.lock().unwrap();
        let tx = c.transaction()?;
        tx.execute(
            "INSERT INTO action_log_file (id, path, from_ms, to_ms, rows, bytes, created_ms) VALUES (?1,?2,?3,?4,?5,?6,?7)",
            params![file_id, rel, from_ms, to_ms, moved as i64, bytes as i64, now],
        )?;
        for (i, g) in groups.iter().enumerate() {
            let first = g.first().map_or(0, |r| r.line_no);
            let last = g.last().map_or(0, |r| r.line_no);
            let (k, id) = (g[0].kind.as_str(), &g[0].run_id);
            tx.execute(
                "INSERT INTO action_log_index (run_kind, run_id, first_line, last_line, file_id, row_group, rows, bytes, from_ms, to_ms)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
                params![
                    k,
                    id,
                    first,
                    last,
                    file_id,
                    i as i64,
                    g.len() as i64,
                    g.iter().map(Row::json_len).sum::<usize>() as i64,
                    g.iter().map(|r| r.time_ms).min().unwrap_or(0),
                    g.iter().map(|r| r.time_ms).max().unwrap_or(0)
                ],
            )?;
            tx.execute(
                "DELETE FROM action_log_live WHERE run_kind=?1 AND run_id=?2 AND line_no BETWEEN ?3 AND ?4",
                params![k, id, first, last],
            )?;
        }
        meta_set(&tx, "archive.last_ms", &now.to_string())?;
        tx.commit()?;
        Ok(())
    })();
    if let Err(e) = res {
        let _ = std::fs::remove_file(&abs);
        return Err(e);
    }
    tracing::info!(target: "runlog", file = %rel, rows = moved, groups = groups.len(), bytes, "run logs moved to parquet");
    Ok(moved)
}

/// Splits one run's rows (in line order) into row groups of at most [`GROUP_LINES`] lines and about
/// [`GROUP_BYTES`] bytes. Groups start at multiples of [`GROUP_LINES`], so a page of the viewer
/// usually lies in one group.
fn split_group(rows: Vec<Row>) -> Vec<Vec<Row>> {
    let mut out: Vec<Vec<Row>> = Vec::new();
    let mut bytes = 0usize;
    for r in rows {
        let len = r.json_len();
        let boundary = r.line_no.rem_euclid(GROUP_LINES as i64) == 0;
        match out.last_mut() {
            Some(g) if !boundary && g.len() < GROUP_LINES && bytes + len <= GROUP_BYTES => {
                bytes += len;
                g.push(r);
            }
            _ => {
                bytes = len;
                out.push(vec![r]);
            }
        }
    }
    out
}

/// `YYYY/MM/DD/HH/part-<id>.parquet` (UTC) for a file written at `ms`.
fn slice_path(ms: i64, id: i64) -> String {
    let t = chrono::DateTime::from_timestamp_millis(ms).unwrap_or_default();
    format!("{}/part-{id:06}.parquet", t.format("%Y/%m/%d/%H"))
}

/// Parquet files on disk that no `action_log_file` row lists (a pass that died before its commit).
fn remove_unlisted_files(s: &State, m: &Mutex<Connection>) {
    let root = archive_root(s);
    if !root.exists() {
        return;
    }
    let listed: std::collections::HashSet<String> = {
        let c = m.lock().unwrap();
        c.prepare("SELECT path FROM action_log_file")
            .and_then(|mut st| st.query_map([], |r| r.get::<_, String>(0))?.collect())
            .unwrap_or_default()
    };
    let mut stack = vec![root.clone()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else { continue };
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.extension().is_some_and(|x| x == "parquet") || p.extension().is_some_and(|x| x == "tmp") {
                let rel = p.strip_prefix(&root).map(|r| r.to_string_lossy().replace('\\', "/")).unwrap_or_default();
                if !listed.contains(&rel) {
                    let _ = std::fs::remove_file(&p);
                }
            }
        }
    }
}

/// Writes the groups (one row group each) to `path` atomically; returns the file size.
fn write_parquet(path: &Path, groups: &[Vec<Row>]) -> anyhow::Result<u64> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("parquet.tmp");
    let file = std::fs::File::create(&tmp)?;
    let schema = Arc::new(parse_message_type(PARQUET_SCHEMA)?);
    let props = Arc::new(WriterProperties::builder().set_compression(Compression::ZSTD(ZstdLevel::default())).build());
    let mut w = SerializedFileWriter::new(file, schema, props)?;
    for g in groups {
        let mut rg = w.next_row_group()?;
        let mut col = 0usize;
        while let Some(mut cw) = rg.next_column()? {
            let req_str =
                |f: &dyn Fn(&Row) -> &str| -> Vec<ByteArray> { g.iter().map(|r| ByteArray::from(f(r))).collect() };
            match col {
                0 => {
                    cw.typed::<ByteArrayType>().write_batch(&req_str(&|r| r.kind.as_str()), None, None)?;
                }
                1 => {
                    cw.typed::<ByteArrayType>().write_batch(&req_str(&|r| &r.run_id), None, None)?;
                }
                2 => {
                    cw.typed::<Int64Type>().write_batch(
                        &g.iter().map(|r| r.line_no).collect::<Vec<_>>(),
                        None,
                        None,
                    )?;
                }
                3 => {
                    let vals: Vec<i64> = g.iter().filter_map(|r| r.seq).collect();
                    let defs: Vec<i16> = g.iter().map(|r| i16::from(r.seq.is_some())).collect();
                    cw.typed::<Int64Type>().write_batch(&vals, Some(&defs), None)?;
                }
                4 => {
                    cw.typed::<Int64Type>().write_batch(
                        &g.iter().map(|r| r.time_ms).collect::<Vec<_>>(),
                        None,
                        None,
                    )?;
                }
                5 => {
                    cw.typed::<ByteArrayType>().write_batch(&req_str(&|r| &r.line_kind), None, None)?;
                }
                6 | 9 => {
                    let pick = |r: &Row| if col == 6 { r.level.clone() } else { r.data.clone() };
                    let vals: Vec<ByteArray> =
                        g.iter().filter_map(pick).map(|v| ByteArray::from(v.into_bytes())).collect();
                    let defs: Vec<i16> = g.iter().map(|r| i16::from(pick(r).is_some())).collect();
                    cw.typed::<ByteArrayType>().write_batch(&vals, Some(&defs), None)?;
                }
                7 => {
                    cw.typed::<ByteArrayType>().write_batch(&req_str(&|r| &r.step), None, None)?;
                }
                8 => {
                    cw.typed::<ByteArrayType>().write_batch(&req_str(&|r| &r.text), None, None)?;
                }
                _ => anyhow::bail!("unexpected parquet column {col}"),
            }
            cw.close()?;
            col += 1;
        }
        rg.close()?;
    }
    let file = w.into_inner()?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&tmp, path)?;
    Ok(std::fs::metadata(path)?.len())
}

/// The rows of one row group.
fn read_group(path: &Path, rg: usize) -> anyhow::Result<Vec<Row>> {
    let reader = SerializedFileReader::new(std::fs::File::open(path)?)?;
    let group = reader.get_row_group(rg)?;
    let mut out = Vec::new();
    for row in group.get_row_iter(None)? {
        let row = row?;
        let mut cols: Vec<Field> = row.get_column_iter().map(|(_, f)| f.clone()).collect();
        if cols.len() != 10 {
            anyhow::bail!("{} columns in {}", cols.len(), path.display());
        }
        let text = |f: Field| match f {
            Field::Str(s) => Some(s),
            _ => None,
        };
        let int = |f: Field| match f {
            Field::Long(v) => Some(v),
            _ => None,
        };
        let data = text(cols.pop().unwrap());
        let body = text(cols.pop().unwrap()).unwrap_or_default();
        let step = text(cols.pop().unwrap()).unwrap_or_default();
        let level = text(cols.pop().unwrap());
        let line_kind = text(cols.pop().unwrap()).unwrap_or_default();
        let time_ms = int(cols.pop().unwrap()).unwrap_or(0);
        let seq = int(cols.pop().unwrap());
        let line_no = int(cols.pop().unwrap()).unwrap_or(0);
        let run_id = text(cols.pop().unwrap()).unwrap_or_default();
        let kind = text(cols.pop().unwrap()).and_then(|k| RunKind::parse(&k)).unwrap_or(RunKind::Book);
        out.push(Row { kind, run_id, line_no, seq, time_ms, line_kind, level, step, text: body, data });
    }
    Ok(out)
}

/// Imports the `.jsonl` run logs written before `runlog.db` existed, once (a marker in
/// `action_log_meta`). The files stay where they are; the log says how many were imported so an admin
/// can delete them. Returns the number of files imported.
pub fn import_jsonl(s: &State) -> anyhow::Result<usize> {
    let m = store(s).conn(s)?;
    if meta_get(&m.lock().unwrap(), "import.jsonl.done").is_some() {
        return Ok(0);
    }
    let dirs = [
        (RunKind::Book, crate::ids::book_runs_dir(&s.data_dir)),
        (RunKind::Flow, crate::ids::flow_runs_dir(&s.data_dir)),
        (RunKind::Page, crate::ids::page_runs_dir(&s.data_dir)),
    ];
    let mut files = 0;
    for (kind, dir) in dirs {
        let Ok(rd) = std::fs::read_dir(&dir) else { continue };
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            // Run logs only: not flow journals or variable snapshots.
            let Some(id) = name.strip_suffix(".jsonl").filter(|id| !id.contains('.')) else { continue };
            if count(s, kind, id) > 0 {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(e.path()) else { continue };
            for line in text.lines() {
                if let Ok(v) = serde_json::from_str::<Value>(line) {
                    append(s, kind, id, &v);
                }
            }
            flush(s);
            files += 1;
        }
    }
    meta_set(&m.lock().unwrap(), "import.jsonl.done", &now_ms().to_string())?;
    if files > 0 {
        tracing::info!(target: "runlog", files, "imported .jsonl run logs into runlog.db; the old files under actions/book, actions/flow and actions/page can be deleted");
    }
    Ok(files)
}

/// Background timers: flush buffered lines and move old rows to Parquet.
pub fn spawn(s: Arc<State>) {
    let import_state = s.clone();
    tokio::spawn(async move {
        if let Ok(Err(e)) = tokio::task::spawn_blocking(move || import_jsonl(&import_state)).await {
            tracing::warn!(target: "runlog", "importing .jsonl run logs failed: {e:#}");
        }
    });
    let flush_state = s.clone();
    tokio::spawn(async move {
        let mut t = tokio::time::interval(std::time::Duration::from_millis(500));
        loop {
            t.tick().await;
            let st = flush_state.clone();
            let _ = tokio::task::spawn_blocking(move || flush_due(&st)).await;
        }
    });
    tokio::spawn(async move {
        let mut t = tokio::time::interval(std::time::Duration::from_secs(60));
        loop {
            t.tick().await;
            let st = s.clone();
            if let Ok(Err(e)) = tokio::task::spawn_blocking(move || archive_due(&st)).await {
                tracing::warn!(target: "runlog", "moving run logs to parquet failed: {e:#}");
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state_in(dir: &Path) -> State {
        let mut s = State::for_test();
        s.data_dir = dir.to_path_buf();
        s
    }

    fn tmp() -> PathBuf {
        let d = std::env::temp_dir().join(format!("vserv-runlog-{}", crate::ids::new_run_id()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn ev(br: &str, seq: u64, kind: &str, text: &str, t: i64) -> Value {
        json!({"br_exid": br, "seq": seq, "kind": kind, "step": "s1", "level": "info", "text": text,
               "data": if kind == "report" { json!({"ok": true}) } else { Value::Null }, "time_ms": t})
    }

    #[test]
    fn lines_come_back_in_their_original_shape() {
        let dir = tmp();
        let s = state_in(&dir);
        let book = [
            ev("b1", 0, "step_start", "", 10),
            ev("b1", 1, "log", "hello", 11),
            ev("b1", 2, "report", "", 12),
            json!({"br_exid": "b1", "seq": u64::MAX - 1, "kind": "outcome", "step": "", "level": "completed",
                   "text": "", "data": null, "time_ms": 13}),
            json!({"br_exid": "b1", "seq": u64::MAX, "kind": "log", "step": "", "level": "runtime",
                   "text": "dropped 3", "data": null, "time_ms": 14}),
        ];
        for l in &book {
            append(&s, RunKind::Book, "b1", l);
        }
        assert_eq!(lines(&s, RunKind::Book, "b1"), book.to_vec());
        assert_eq!(max_seq(&s, "b1"), Some(2), "vserv notes are not vgent seqs");
        let flow = [
            json!({"time_ms": 1, "kind": "log", "step": "", "text": "a"}),
            json!({"time_ms": 2, "kind": "outcome", "level": "failed", "step": "", "text": "boom"}),
        ];
        for l in &flow {
            append(&s, RunKind::Flow, "f1", l);
        }
        assert_eq!(lines(&s, RunKind::Flow, "f1"), flow.to_vec());
        assert_eq!(time_range(&s, RunKind::Flow, "f1"), Some((1, 2)));
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn lines_are_buffered_until_due_and_urgent_ones_flush() {
        let dir = tmp();
        let s = state_in(&dir);
        append(&s, RunKind::Book, "b2", &ev("b2", 0, "log", "x", 1));
        let stored = |s: &State| -> i64 {
            let c = s.runlog.conn(s).unwrap().lock().unwrap();
            c.query_row("SELECT COUNT(*) FROM action_log_live WHERE run_id='b2'", [], |r| r.get(0)).unwrap()
        };
        assert_eq!(stored(&s), 0, "a log line waits in the buffer");
        append(&s, RunKind::Book, "b2", &ev("b2", 1, "step_end", "", 2));
        assert_eq!(stored(&s), 2, "a step end writes the buffer at once");
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn finished_runs_and_old_rows_move_to_parquet_and_read_the_same() {
        let dir = tmp();
        let s = state_in(&dir);
        // b3: a finished run (no execution row means not open); its lines all move.
        for i in 0..5u64 {
            append(
                &s,
                RunKind::Book,
                "b3",
                &ev("b3", i, if i == 4 { "report" } else { "log" }, &format!("l{i}"), 1_000 + i as i64),
            );
        }
        let before = lines(&s, RunKind::Book, "b3");
        let moved = archive(&s, 10_000_000, LIVE_KEEP_MS).unwrap();
        assert_eq!(moved, 5);
        let c = s.runlog.conn(&s).unwrap();
        let live: i64 = c.lock().unwrap().query_row("SELECT COUNT(*) FROM action_log_live", [], |r| r.get(0)).unwrap();
        assert_eq!(live, 0, "moved rows are deleted");
        let path: String = c.lock().unwrap().query_row("SELECT path FROM action_log_file", [], |r| r.get(0)).unwrap();
        assert!(archive_root(&s).join(&path).exists(), "{path}");
        assert!(path.ends_with(".parquet") && path.matches('/').count() == 4, "{path}");
        assert_eq!(lines(&s, RunKind::Book, "b3"), before, "read back from parquet unchanged");
        assert_eq!(count(&s, RunKind::Book, "b3"), 5);
        assert_eq!(max_seq(&s, "b3"), Some(4));
        // New lines after the move continue the line numbers and read after the parquet part.
        append(&s, RunKind::Book, "b3", &ev("b3", 5, "step_end", "", 2_000));
        let all = lines(&s, RunKind::Book, "b3");
        assert_eq!(all.len(), 6);
        assert_eq!(all[5]["seq"], 5);
        delete_run(&s, RunKind::Book, "b3").unwrap();
        assert!(lines(&s, RunKind::Book, "b3").is_empty());
        assert!(!archive_root(&s).join(&path).exists(), "a file no run uses is deleted");
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn open_runs_move_only_their_old_prefix() {
        let dir = tmp();
        let s = state_in(&dir);
        s.store
            .db
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO flow_run (fw_exid, name, version, status, requester, created_ms) VALUES ('f9','x',1,'running','u',0)",
                [],
            )
            .unwrap();
        for (i, t) in [100, 200, 5_000, 300].iter().enumerate() {
            append(&s, RunKind::Flow, "f9", &json!({"time_ms": t, "kind": "log", "step": "", "text": format!("{i}")}));
        }
        // Lines older than 1000 ms before now=6000 are 100 and 200; 300 comes after a newer line and stays.
        let moved = archive(&s, 6_000, 1_000).unwrap();
        assert_eq!(moved, 2);
        let texts: Vec<String> =
            lines(&s, RunKind::Flow, "f9").iter().map(|v| v["text"].as_str().unwrap().to_string()).collect();
        assert_eq!(texts, ["0", "1", "2", "3"]);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn pages_count_lines() {
        let dir = tmp();
        let s = state_in(&dir);
        for i in 0..(PAGE_LINES + 5) {
            append(&s, RunKind::Book, "b4", &ev("b4", i, "log", "x", i as i64));
        }
        let last = page(&s, RunKind::Book, "b4", None);
        assert_eq!(last["pages"], 2);
        assert_eq!(last["page"], 1);
        assert_eq!(last["lines"].as_array().unwrap().len(), 5);
        let first = page(&s, RunKind::Book, "b4", Some(0));
        assert_eq!(first["lines"].as_array().unwrap().len() as u64, PAGE_LINES);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn long_runs_are_split_into_row_groups_and_pages_read_only_theirs() {
        let dir = tmp();
        let s = state_in(&dir);
        let add = |from: u64, to: u64| {
            for i in from..to {
                append(&s, RunKind::Book, "b5", &ev("b5", i, "log", &format!("l{i}"), 1_000 + i as i64));
            }
        };
        add(0, 2_000);
        archive(&s, 10_000_000, LIVE_KEEP_MS).unwrap();
        add(2_000, 4_500);
        archive(&s, 10_000_001, LIVE_KEEP_MS).unwrap();
        add(4_500, 5_100);
        let groups: Vec<(i64, i64, i64, i64)> = {
            let m = store(&s).conn(&s).unwrap();
            let c = m.lock().unwrap();
            let mut st = c
                .prepare("SELECT first_line, last_line, file_id, row_group FROM action_log_index WHERE run_id='b5' ORDER BY first_line")
                .unwrap();
            st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
                .unwrap()
                .map(Result::unwrap)
                .collect()
        };
        assert_eq!(groups, vec![(0, 1_999, 1, 0), (2_000, 3_999, 2, 0), (4_000, 4_499, 2, 1)]);
        let (total, size) = count_and_size(&s, RunKind::Book, "b5");
        assert_eq!(total, 5_100);
        assert!(size > 5_100 * 50, "size {size}");

        // Without the first file, pages that do not need it still read: they never open it.
        let first: String = {
            let m = store(&s).conn(&s).unwrap();
            let c = m.lock().unwrap();
            c.query_row("SELECT path FROM action_log_file WHERE id=1", [], |r| r.get(0)).unwrap()
        };
        std::fs::remove_file(archive_root(&s).join(first)).unwrap();
        let mid = page(&s, RunKind::Book, "b5", Some(1));
        let mid_lines = mid["lines"].as_array().unwrap();
        assert_eq!(mid_lines.len(), 2_000);
        assert_eq!(mid_lines[0]["text"], "l2000");
        assert_eq!(mid_lines[1_999]["text"], "l3999");
        let last = page(&s, RunKind::Book, "b5", None);
        assert_eq!(
            (last["page"].as_u64(), last["pages"].as_u64(), last["lines_total"].as_u64()),
            (Some(2), Some(3), Some(5_100))
        );
        let last_lines = last["lines"].as_array().unwrap();
        assert_eq!(last_lines.len(), 1_100);
        assert_eq!(last_lines[0]["text"], "l4000");
        assert_eq!(last_lines[1_099]["text"], "l5099");
        let some: Vec<i64> = range(&s, RunKind::Book, "b5", 4_498, 4_502).into_iter().map(|(n, _)| n).collect();
        assert_eq!(some, vec![4_498, 4_499, 4_500, 4_501]);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn a_file_left_by_a_dead_pass_is_removed() {
        let dir = tmp();
        let s = state_in(&dir);
        let stray = archive_root(&s).join("2026/01/01/00/part-000099.parquet");
        std::fs::create_dir_all(stray.parent().unwrap()).unwrap();
        std::fs::write(&stray, b"x").unwrap();
        archive(&s, 10_000, LIVE_KEEP_MS).unwrap();
        assert!(!stray.exists());
        std::fs::remove_dir_all(dir).ok();
    }
}
