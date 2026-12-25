// SPDX-License-Identifier: AGPL-3.0-only

//! Reads a program's daily log files (`<dir>/<stem>.log.<YYYY-MM-DD>`) newest line first, for
//! VSERV's Server Log page: VSERV reads its own, VGENT reads its own when VSERV asks. Paging walks
//! back through a file and on into the previous day's file. Each call is bounded in bytes and time.

use std::io::{Read, Seek, SeekFrom};
use std::path::{Path as FsPath, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// A query error: the message says what to fix.
#[derive(Debug)]
pub struct BadQuery(pub String);

impl std::fmt::Display for BadQuery {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for BadQuery {}

fn bad(m: &str) -> BadQuery {
    BadQuery(m.into())
}

const CHUNK: u64 = 64 * 1024;
const MAX_LIMIT: usize = 1000;
const MAX_BYTES: u64 = 64 * 1024 * 1024;
const MAX_TIME: Duration = Duration::from_secs(3);
/// Longer lines are cut for display.
const MAX_TEXT: usize = 4000;

#[derive(Serialize, Deserialize, Default, Clone, Debug, PartialEq)]
#[serde(default)]
pub struct LogQuery {
    /// Text the line contains (any case).
    pub q: String,
    /// Lowest level shown: error | warn | info | debug | trace ("" = every line).
    pub level: String,
    pub limit: usize,
    /// `next_cursor` of the previous page: `<YYYY-MM-DD>:<byte offset>`, lines before it.
    pub cursor: String,
}

/// One page of log lines, newest first.
#[derive(Serialize, Deserialize, Default, Clone, Debug)]
pub struct LogPage {
    pub lines: Vec<LogLine>,
    /// An older page exists: fetch it with `cursor` = `next_cursor`.
    pub has_more: bool,
    pub next_cursor: Option<String>,
    /// The size or time limit of one request stopped the scan; `next_cursor` continues it.
    pub partial: bool,
    /// Daily files present, newest first.
    pub files: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct LogLine {
    /// The day file the line is in (YYYY-MM-DD).
    pub file: String,
    /// Epoch ms, whether the file was written in UTC or local time; null for a continuation line.
    pub time_ms: Option<i64>,
    /// ERROR | WARN | INFO | DEBUG | TRACE, or "" for a continuation line.
    pub level: String,
    pub target: String,
    pub text: String,
}

fn severity(level: &str) -> Option<u8> {
    match level.to_ascii_lowercase().as_str() {
        "error" => Some(1),
        "warn" => Some(2),
        "info" => Some(3),
        "debug" => Some(4),
        "trace" => Some(5),
        _ => None,
    }
}

/// Dates of the daily files in `dir`, newest first.
fn files(dir: &FsPath, prefix: &str) -> Vec<String> {
    let Ok(rd) = std::fs::read_dir(dir) else { return Vec::new() };
    let mut v: Vec<String> = rd
        .flatten()
        .take(10_000)
        .filter_map(|e| e.file_name().to_str()?.strip_prefix(prefix).map(str::to_string))
        .filter(|d| {
            d.len() == 10
                && d.as_bytes()[4] == b'-'
                && d.as_bytes()[7] == b'-'
                && d.chars().all(|c| c.is_ascii_digit() || c == '-')
        })
        .collect();
    v.sort_unstable_by(|a, b| b.cmp(a));
    v
}

/// Lines of `<dir>/<stem>.log.<date>` files matching `q`, newest first.
pub fn read(dir: &FsPath, stem: &str, q: &LogQuery) -> Result<LogPage, BadQuery> {
    let prefix = format!("{stem}.log.");
    let needle = q.q.trim().to_lowercase();
    let min = match q.level.trim() {
        "" => None,
        l => Some(severity(l).ok_or_else(|| bad("level must be error, warn, info, debug or trace"))?),
    };
    let limit = if q.limit == 0 { 200 } else { q.limit.min(MAX_LIMIT) };
    let files = files(dir, &prefix);
    let (mut idx, mut end) = match q.cursor.trim() {
        "" => (0, None),
        c => {
            let (date, off) = c.split_once(':').ok_or_else(|| bad("bad cursor"))?;
            let off: u64 = off.parse().map_err(|_| bad("bad cursor"))?;
            // A file pruned meanwhile: go on with the next older one.
            match files.iter().position(|d| d.as_str() <= date) {
                Some(i) if files[i] == date => (i, Some(off)),
                Some(i) => (i, None),
                None => (files.len(), None),
            }
        }
    };
    let started = Instant::now();
    let mut read_bytes = 0u64;
    let mut lines = Vec::new();
    while idx < files.len() {
        let date = &files[idx];
        let path: PathBuf = dir.join(format!("{prefix}{date}"));
        let Ok(mut f) = std::fs::File::open(&path) else {
            idx += 1;
            end = None;
            continue;
        };
        let len = f.metadata().map(|m| m.len()).unwrap_or(0);
        let mut pos = end.unwrap_or(len).min(len);
        while pos > 0 {
            if read_bytes > MAX_BYTES || started.elapsed() > MAX_TIME {
                return Ok(LogPage {
                    lines,
                    has_more: true,
                    next_cursor: Some(format!("{date}:{pos}")),
                    partial: true,
                    files,
                });
            }
            let start = pos.saturating_sub(CHUNK);
            let mut buf = vec![0u8; (pos - start) as usize];
            if f.seek(SeekFrom::Start(start)).is_err() || f.read_exact(&mut buf).is_err() {
                break;
            }
            read_bytes += buf.len() as u64;
            // Only whole lines: unless at the file start, the first line may begin in an earlier chunk.
            let first = if start == 0 {
                0
            } else {
                match buf.iter().position(|&b| b == b'\n') {
                    Some(i) => i + 1,
                    // A line longer than one chunk: skip this piece.
                    None => {
                        pos = start;
                        continue;
                    }
                }
            };
            let body = &buf[first..];
            let mut line_end = body.len();
            for i in (0..=body.len()).rev() {
                if i == 0 || body[i - 1] == b'\n' {
                    let raw = &body[i..line_end];
                    line_end = i.saturating_sub(1);
                    let at = start + (first + i) as u64;
                    if raw.is_empty() {
                        continue;
                    }
                    if let Some(l) = parse(date, &String::from_utf8_lossy(raw)) {
                        let lv_ok = min.is_none_or(|m| severity(&l.level).is_some_and(|s| s <= m));
                        if lv_ok
                            && (needle.is_empty()
                                || l.text.to_lowercase().contains(&needle)
                                || l.target.contains(&needle))
                        {
                            lines.push(l);
                            if lines.len() >= limit {
                                let more = at > 0 || idx + 1 < files.len();
                                let next = if at > 0 { format!("{date}:{at}") } else { format!("{date}:0") };
                                return Ok(LogPage {
                                    lines,
                                    has_more: more,
                                    next_cursor: more.then_some(next),
                                    partial: false,
                                    files,
                                });
                            }
                        }
                    }
                }
            }
            pos = start + first as u64;
        }
        idx += 1;
        end = None;
    }
    Ok(LogPage { lines, has_more: false, next_cursor: None, partial: false, files })
}

fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        if c == '\x1b' && it.peek() == Some(&'[') {
            it.next();
            for c in it.by_ref() {
                if c.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// One raw line of a `<stem>.log.<date>` file, parsed and masked as [`read`] does (for a viewer
/// that follows new lines as they are written).
pub fn parse_line(date: &str, raw: &str) -> Option<LogLine> {
    parse(date, raw)
}

/// Whether `l` passes a [`LogQuery`]'s level and text filters.
pub fn matches(l: &LogLine, q: &LogQuery) -> Result<bool, BadQuery> {
    let min = match q.level.trim() {
        "" => None,
        v => Some(severity(v).ok_or_else(|| bad("level must be error, warn, info, debug or trace"))?),
    };
    let needle = q.q.trim().to_lowercase();
    Ok(min.is_none_or(|m| severity(&l.level).is_some_and(|s| s <= m))
        && (needle.is_empty() || l.text.to_lowercase().contains(&needle) || l.target.contains(&needle)))
}

/// Dates of the `<stem>.log.<date>` files in `dir`, newest first.
pub fn day_files(dir: &FsPath, stem: &str) -> Vec<String> {
    files(dir, &format!("{stem}.log."))
}

/// One line of the text format (`<time> <LEVEL> <target>: <message>`) or the JSON format.
fn parse(date: &str, raw: &str) -> Option<LogLine> {
    // Files written before masking, or by an older build, may still hold secrets.
    let line = crate::redact::redact(&strip_ansi(raw.trim_end_matches('\r')));
    if line.trim().is_empty() {
        return None;
    }
    let cut = |s: &str| s.chars().take(MAX_TEXT).collect::<String>();
    if line.starts_with('{') {
        if let Ok(v) = serde_json::from_str::<Value>(&line) {
            let time_ms = v["timestamp"].as_str().and_then(rfc3339_ms);
            let mut fields = v["fields"].clone();
            let msg = fields.get("message").and_then(Value::as_str).unwrap_or("").to_string();
            if let Some(o) = fields.as_object_mut() {
                o.remove("message");
            }
            let extra = fields
                .as_object()
                .map(|o| {
                    o.iter()
                        .map(|(k, v)| format!(" {k}={}", v.as_str().map_or(v.to_string(), str::to_string)))
                        .collect::<String>()
                })
                .unwrap_or_default();
            return Some(LogLine {
                file: date.into(),
                time_ms,
                level: v["level"].as_str().unwrap_or("").to_uppercase(),
                target: v["target"].as_str().unwrap_or("").into(),
                text: cut(&format!("{msg}{extra}")),
            });
        }
    }
    let mut parts = line.splitn(2, ' ');
    let (first, rest) = (parts.next().unwrap_or(""), parts.next().unwrap_or("").trim_start());
    if let Some(time_ms) = rfc3339_ms(first) {
        let mut p = rest.splitn(2, ' ');
        let level = p.next().unwrap_or("").to_string();
        if severity(&level).is_some() {
            let rest = p.next().unwrap_or("");
            let (target, text) = rest.split_once(": ").unwrap_or(("", rest));
            return Some(LogLine {
                file: date.into(),
                time_ms: Some(time_ms),
                level,
                target: target.into(),
                text: cut(text),
            });
        }
    }
    Some(LogLine { file: date.into(), time_ms: None, level: String::new(), target: String::new(), text: cut(&line) })
}

fn rfc3339_ms(s: &str) -> Option<i64> {
    chrono::DateTime::parse_from_rfc3339(s).ok().map(|t| t.timestamp_millis())
}

#[cfg(test)]
mod tests {
    use super::*;

    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

    fn dir_with(files: &[(&str, &str)]) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "virca-log-reader-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        for (date, body) in files {
            std::fs::write(dir.join(format!("vserv.log.{date}")), body).unwrap();
        }
        std::fs::write(dir.join("vserv.out"), "not a day file\n").unwrap();
        dir
    }

    fn texts(p: &LogPage) -> Vec<String> {
        p.lines.iter().map(|l| format!("{} {}", l.file, l.text)).collect()
    }

    #[test]
    fn parses_text_json_and_colors() {
        let l = parse(
            "d",
            "\x1b[2m2026-12-17T07:59:54Z\x1b[0m \x1b[1;32m INFO\x1b[0m \x1b[1;36mconn\x1b[0m: connected addr=1",
        )
        .unwrap();
        assert_eq!(
            (l.time_ms, l.level.as_str(), l.target.as_str(), l.text.as_str()),
            (Some(1_797_494_394_000), "INFO", "conn", "connected addr=1")
        );
        let l = parse("d", "2026-12-17T16:59:54+09:00  WARN exec: slow").unwrap();
        assert_eq!((l.time_ms, l.level.as_str()), (Some(1_797_494_394_000), "WARN"));
        let l = parse(
            "d",
            r#"{"timestamp":"2026-12-17T07:59:54Z","level":"ERROR","target":"boot","fields":{"message":"bad","n":3}}"#,
        )
        .unwrap();
        assert_eq!((l.level.as_str(), l.target.as_str(), l.text.as_str()), ("ERROR", "boot", "bad n=3"));
        let l = parse("d", "   at some::frame").unwrap();
        assert_eq!((l.time_ms, l.level.as_str()), (None, ""));
    }

    #[test]
    fn pages_back_through_days_newest_first() {
        let day = |d: &str, n: usize| -> String {
            (0..n).map(|i| format!("{d}T00:00:{i:02}Z  INFO t: {d} line {i}\n")).collect()
        };
        let dir = dir_with(&[("2026-12-16", &day("2026-12-16", 3)), ("2026-12-17", &day("2026-12-17", 2))]);
        let mut q = LogQuery { limit: 2, ..Default::default() };
        let mut all = Vec::new();
        loop {
            let p = read(&dir, "vserv", &q).unwrap();
            assert!(p.lines.len() <= 2);
            assert_eq!(p.files, ["2026-12-17", "2026-12-16"]);
            all.extend(texts(&p));
            if !p.has_more {
                break;
            }
            q.cursor = p.next_cursor.unwrap();
        }
        assert_eq!(
            all,
            [
                "2026-12-17 2026-12-17 line 1",
                "2026-12-17 2026-12-17 line 0",
                "2026-12-16 2026-12-16 line 2",
                "2026-12-16 2026-12-16 line 1",
                "2026-12-16 2026-12-16 line 0",
            ]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn filters_by_level_and_text_across_chunks() {
        let mut body = String::new();
        for i in 0..5000 {
            let lv = if i % 1000 == 0 { "ERROR" } else { " INFO" };
            body += &format!("2026-12-17T00:00:00Z {lv} t: line {i} {}\n", "x".repeat(40));
        }
        let dir = dir_with(&[("2026-12-17", &body)]);
        let p = read(&dir, "vserv", &LogQuery { level: "warn".into(), ..Default::default() }).unwrap();
        let got: Vec<&str> = p.lines.iter().map(|l| l.text.split(' ').take(2).last().unwrap()).collect();
        assert_eq!(got, ["4000", "3000", "2000", "1000", "0"]);
        assert!(!p.has_more);
        let p = read(&dir, "vserv", &LogQuery { q: "LINE 4999".into(), ..Default::default() }).unwrap();
        assert_eq!(p.lines.len(), 1);
        assert!(read(&dir, "vserv", &LogQuery { level: "loud".into(), ..Default::default() }).is_err());
        assert!(read(&dir, "vserv", &LogQuery { cursor: "x".into(), ..Default::default() }).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
