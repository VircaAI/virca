// SPDX-License-Identifier: AGPL-3.0-only

//! Run ids and run log locations.
//!
//! Book runs (`br_exid`), flow runs (`fw_exid`) and page runs (`pg_exid`) share one id space: a decimal string of
//! `now_ms * 1000 + seq`. Ids grow strictly within the process and sort as strings (16 digits
//! for current times); values stay below 2^53 so browsers read them exactly.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// The last id handed out (as a number), shared by every caller in the process.
static LAST: AtomicU64 = AtomicU64::new(0);

/// A new book or flow run id.
pub fn new_run_id() -> String {
    let now =
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0);
    let floor = now * 1000;
    // Take the current millisecond's first slot, or the next slot after the last id; once a
    // millisecond's 1000 slots are used this naturally rolls into the next millisecond.
    let mut prev = LAST.load(Ordering::Relaxed);
    loop {
        let next = if prev < floor { floor } else { prev + 1 };
        match LAST.compare_exchange_weak(prev, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return next.to_string(),
            Err(p) => prev = p,
        }
    }
}

/// Folder of book run event logs: `<data>/actions/book`.
pub fn book_runs_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("actions").join("book")
}

/// Folder of flow run logs: `<data>/actions/flow`.
pub fn flow_runs_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("actions").join("flow")
}

/// Event log of one book run: `<data>/actions/book/<br_exid>.jsonl`.
pub fn book_run_log(data_dir: &Path, br_exid: &str) -> PathBuf {
    book_runs_dir(data_dir).join(format!("{br_exid}.jsonl"))
}

/// Log of one flow run: `<data>/actions/flow/<fw_exid>.jsonl`.
pub fn flow_run_log(data_dir: &Path, fw_exid: &str) -> PathBuf {
    flow_runs_dir(data_dir).join(format!("{fw_exid}.jsonl"))
}

/// Folder of ActionPage results: `<data>/actions/page`.
pub fn page_runs_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("actions").join("page")
}

/// Markdown of one page run: `<data>/actions/page/<pg_exid>.md`.
/// Log of one page run: its log()/info()/warn()/fatal() lines and outcome, as in book and flow logs.
pub fn page_run_log(data_dir: &Path, pg_exid: &str) -> PathBuf {
    page_runs_dir(data_dir).join(format!("{pg_exid}.jsonl"))
}

pub fn page_run_doc(data_dir: &Path, pg_exid: &str) -> PathBuf {
    page_runs_dir(data_dir).join(format!("{pg_exid}.md"))
}

/// Call journal of a durable flow run: `<data>/actions/flow/<fw_exid>.journal.jsonl`.
pub fn flow_run_journal(data_dir: &Path, fw_exid: &str) -> PathBuf {
    flow_runs_dir(data_dir).join(format!("{fw_exid}.journal.jsonl"))
}

/// Variable snapshots of a durable flow run: `<data>/actions/flow/<fw_exid>.vars.jsonl`.
pub fn flow_run_vars(data_dir: &Path, fw_exid: &str) -> PathBuf {
    flow_runs_dir(data_dir).join(format!("{fw_exid}.vars.jsonl"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn run_ids_are_unique_increasing_and_16_digits() {
        let ids: Vec<String> = (0..20_000).map(|_| new_run_id()).collect();
        for w in ids.windows(2) {
            assert!(w[0] < w[1], "{} then {}", w[0], w[1]);
            assert!(w[0].parse::<u64>().unwrap() < w[1].parse::<u64>().unwrap());
        }
        assert!(ids.iter().all(|x| x.len() == 16 && x.bytes().all(|b| b.is_ascii_digit())));
        assert!(ids.last().unwrap().parse::<u64>().unwrap() < (1u64 << 53));
    }

    #[test]
    fn run_ids_are_unique_across_threads() {
        let hs: Vec<_> =
            (0..4).map(|_| std::thread::spawn(|| (0..5000).map(|_| new_run_id()).collect::<Vec<_>>())).collect();
        let mut all: Vec<String> = hs.into_iter().flat_map(|h| h.join().unwrap()).collect();
        let n = all.len();
        all.sort();
        all.dedup();
        assert_eq!(all.len(), n);
    }
}
