// SPDX-License-Identifier: AGPL-3.0-only
//! Log viewer of the VPILOT console: VPILOT's own daily files (`<log.dir>/vpilot.log.<date>`).
//!
//! - **Pages** go through `virca_log::reader::read`, as VSERV's Server Log does: newest first,
//!   level and text filters, bounded by bytes, lines and time per request, older pages by cursor.
//! - **Follow** streams lines appended to the newest file as Server-Sent Events, polling once a
//!   second with at most [`FOLLOW_CHUNK`] bytes per poll, and ends after [`FOLLOW_MAX`].
//!
//! Lines are masked when written (`virca_log` masks every log line) and again when read.

use std::io::{Read, Seek, SeekFrom};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use serde_json::Value as J;
use virca_log::reader::{self, LogLine, LogQuery};

use crate::api::{err, ApiResult, StatusCode};
use crate::caller::Principal;

/// Bytes read from the followed file per poll; more waits for the next poll.
pub const FOLLOW_CHUNK: u64 = 256 * 1024;
/// A follow stream ends after this; the page offers to start it again.
pub const FOLLOW_MAX: Duration = Duration::from_secs(30 * 60);
/// A partial line longer than this is dropped.
const MAX_PENDING: usize = 64 * 1024;

fn files_of(files: Option<(PathBuf, String)>) -> ApiResult<(PathBuf, String)> {
    files.ok_or_else(|| err(StatusCode::NOT_FOUND, "VPILOT writes no log file (log.file=false)"))
}

/// One page of VPILOT's log (the shape of VSERV's `/api/server-log`).
pub fn page(p: &Principal, files: Option<(PathBuf, String)>, q: &LogQuery) -> ApiResult<J> {
    p.need("settings.manage")?;
    let (dir, stem) = files_of(files)?;
    let page = reader::read(&dir, &stem, q).map_err(|e| err(StatusCode::BAD_REQUEST, e.0))?;
    Ok(serde_json::to_value(page).unwrap_or_default())
}

/// Where a follow starts: the newest file, at its end.
pub struct Follow {
    dir: PathBuf,
    stem: String,
    date: String,
    pos: u64,
    pending: Vec<u8>,
    q: LogQuery,
    started: Instant,
}

impl Follow {
    pub fn start(p: &Principal, files: Option<(PathBuf, String)>, q: LogQuery) -> ApiResult<Follow> {
        p.need("settings.manage")?;
        let (dir, stem) = files_of(files)?;
        // Checks the filters once, so a bad level is a 400 and not a silent stream.
        let probe = LogLine {
            file: String::new(),
            time_ms: None,
            level: String::new(),
            target: String::new(),
            text: String::new(),
        };
        reader::matches(&probe, &q).map_err(|e| err(StatusCode::BAD_REQUEST, e.0))?;
        let date = reader::day_files(&dir, &stem).into_iter().next().unwrap_or_default();
        let pos = std::fs::metadata(dir.join(format!("{stem}.log.{date}"))).map(|m| m.len()).unwrap_or(0);
        Ok(Follow { dir, stem, date, pos, pending: Vec::new(), q, started: Instant::now() })
    }

    pub fn expired(&self) -> bool {
        self.started.elapsed() > FOLLOW_MAX
    }

    /// Lines written since the last poll that pass the filters (a newer day file starts over).
    pub fn poll(&mut self) -> Vec<LogLine> {
        if let Some(newest) = reader::day_files(&self.dir, &self.stem).into_iter().next() {
            if newest > self.date {
                self.date = newest;
                self.pos = 0;
                self.pending.clear();
            }
        }
        let path = self.dir.join(format!("{}.log.{}", self.stem, self.date));
        let Ok(mut f) = std::fs::File::open(&path) else { return Vec::new() };
        let len = f.metadata().map(|m| m.len()).unwrap_or(0);
        if len < self.pos {
            // Truncated or replaced: start at its new end.
            self.pos = len;
            self.pending.clear();
            return Vec::new();
        }
        let want = (len - self.pos).min(FOLLOW_CHUNK);
        if want == 0 || f.seek(SeekFrom::Start(self.pos)).is_err() {
            return Vec::new();
        }
        let mut buf = vec![0u8; want as usize];
        if f.read_exact(&mut buf).is_err() {
            return Vec::new();
        }
        self.pos += want;
        self.pending.extend_from_slice(&buf);
        let mut out = Vec::new();
        while let Some(i) = self.pending.iter().position(|&b| b == b'\n') {
            let raw: Vec<u8> = self.pending.drain(..=i).collect();
            let text = String::from_utf8_lossy(&raw[..raw.len() - 1]).to_string();
            if let Some(l) = reader::parse_line(&self.date, &text) {
                if reader::matches(&l, &self.q).unwrap_or(false) {
                    out.push(l);
                }
            }
        }
        if self.pending.len() > MAX_PENDING {
            self.pending.clear();
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn admin() -> Principal {
        Principal { name: "ada".into(), perms: vec!["view".into(), "settings.manage".into()] }
    }

    #[test]
    fn pages_and_follow_read_vpilot_logs_for_managers_only() {
        let dir = std::env::temp_dir().join(format!("vpilot-logs-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let day = dir.join("vpilot.log.2026-12-24");
        std::fs::write(&day, "2026-12-24T00:00:00Z  INFO boot: started\n2026-12-24T00:00:01Z  WARN pilot: slow\n")
            .unwrap();
        let files = Some((dir.clone(), "vpilot".to_string()));
        let viewer = Principal { name: "v".into(), perms: vec!["view".into()] };
        assert_eq!(page(&viewer, files.clone(), &LogQuery::default()).unwrap_err().0, StatusCode::FORBIDDEN);
        let p = page(&admin(), files.clone(), &LogQuery { level: "warn".into(), ..Default::default() }).unwrap();
        assert_eq!(p["lines"].as_array().unwrap().len(), 1);
        assert_eq!(page(&admin(), None, &LogQuery::default()).unwrap_err().0, StatusCode::NOT_FOUND);

        let q = LogQuery { q: "needle".into(), ..Default::default() };
        let mut f = Follow::start(&admin(), files.clone(), q).unwrap();
        assert!(f.poll().is_empty(), "starts at the end");
        use std::io::Write;
        let mut w = std::fs::OpenOptions::new().append(true).open(&day).unwrap();
        w.write_all(b"2026-12-24T00:00:02Z  INFO a: needle one\n2026-12-24T00:00:03Z  INFO a: other\n2026-12-24T00:00:04Z  INFO a: needle half").unwrap();
        let got = f.poll();
        assert_eq!(got.len(), 1, "only whole matching lines");
        assert_eq!(got[0].text, "needle one");
        w.write_all(b" done\n").unwrap();
        assert_eq!(f.poll()[0].text, "needle half done");
        // A newer day file is followed from its start.
        std::fs::write(dir.join("vpilot.log.2026-12-25"), "2026-12-25T00:00:00Z  ERROR a: needle new day\n").unwrap();
        assert_eq!(f.poll()[0].text, "needle new day");
        let bad = LogQuery { level: "loud".into(), ..Default::default() };
        assert_eq!(Follow::start(&admin(), files, bad).err().unwrap().0, StatusCode::BAD_REQUEST);
        std::fs::remove_dir_all(dir).ok();
    }
}
