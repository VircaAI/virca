// SPDX-License-Identifier: AGPL-3.0-only

//! Durable ActionFlow runs (`@durable = true`): the call journal and the variable snapshots.
//!
//! Every host call of a durable run (book_*, ai_*, now, now_sec, sleep) is appended to
//! `<data>/actions/flow/<fw_exid>.journal.jsonl` before its result is used. After a vserv restart the
//! run is replayed from the start: calls found in the journal return their recorded result, and the
//! run goes live where the journal ends. One call may take several lines (phases):
//!
//! ```text
//! {"kind":"header","sha256":"<flow sha>","fw_exid":"..."}
//! {"i":0,"fn":"book_run","args":"<sha256>","phase":"intent"}
//! {"i":0,"fn":"book_run","args":"<sha256>","phase":"started","start":{...}}
//! {"i":0,"fn":"book_run","args":"<sha256>","phase":"wait","deadline_ms":...}
//! {"i":0,"fn":"book_run","args":"<sha256>","phase":"done","ok":{...}}
//! ```
//!
//! Snapshots of the flow's variables go to `<fw_exid>.vars.jsonl` as
//! `{time_ms, step, call_index, vars}`; on replay each rebuilt snapshot must equal the stored one.

use std::fs::File;
use std::io::Write;
use std::path::Path;

use serde_json::{json, Value as J};
use sha2::{Digest, Sha256};

/// Largest stored snapshot (bytes of JSON).
pub const SNAPSHOT_LIMIT: usize = 256 * 1024;

/// Variable names (any depth) whose values are stored as "***".
const SECRET_WORDS: &[&str] = &["password", "passwd", "secret", "token", "key", "credential"];

/// What the journal holds for one call index.
#[derive(Debug, Clone, Default)]
pub struct Rec {
    pub name: String,
    pub args: String,
    /// The call was about to start a book (book_start / book_run).
    pub intent: bool,
    /// book_start's answer (book_run's first half).
    pub start: Option<J>,
    /// When a sleep or a book wait gives up.
    pub deadline_ms: Option<i64>,
    /// The call's result.
    pub done: Option<Result<J, String>>,
}

/// sha256 of a call's name and JSON arguments.
pub fn args_hash(name: &str, args: &J) -> String {
    let mut h = Sha256::new();
    h.update(name.as_bytes());
    h.update(b"\n");
    h.update(args.to_string().as_bytes());
    hex::encode(h.finalize())
}

fn append_synced(f: &mut File, line: &J) -> Result<(), String> {
    writeln!(f, "{line}").and_then(|_| f.sync_data()).map_err(|e| format!("journal write failed: {e}"))
}

/// Lines of a JSONL file. A broken last line (a crash in the middle of a write) is dropped; a broken
/// line before it makes the file unreadable.
fn read_lines(path: &Path) -> Result<Vec<J>, String> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
        Err(e) => return Err(format!("{} unreadable: {e}", path.display())),
    };
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    let mut out = Vec::with_capacity(lines.len());
    for (n, l) in lines.iter().enumerate() {
        match serde_json::from_str::<J>(l) {
            Ok(v) => out.push(v),
            Err(_) if n + 1 == lines.len() => {}
            Err(e) => return Err(format!("{} unreadable at line {}: {e}", path.display(), n + 1)),
        }
    }
    Ok(out)
}

/// The call journal of one flow run. `file == None`: the run is not durable and nothing is kept.
pub struct Journal {
    file: Option<File>,
    recs: Vec<Rec>,
    next: usize,
}

impl Journal {
    pub fn off() -> Self {
        Journal { file: None, recs: vec![], next: 0 }
    }

    /// A new journal for a run that starts now.
    pub fn create(path: &Path, sha256: &str, fw_exid: &str) -> Result<Self, String> {
        let mut f = File::create(path).map_err(|e| format!("journal create failed: {e}"))?;
        append_synced(&mut f, &json!({"kind": "header", "sha256": sha256, "fw_exid": fw_exid}))?;
        Ok(Journal { file: Some(f), recs: vec![], next: 0 })
    }

    /// The journal of a run being resumed; its header must name the same flow content.
    pub fn load(path: &Path, sha256: &str, fw_exid: &str) -> Result<Self, String> {
        let lines = read_lines(path).map_err(|e| format!("replay_mismatch: {e}"))?;
        if lines.is_empty() {
            return Self::create(path, sha256, fw_exid);
        }
        if lines[0]["kind"] != "header" {
            return Err("replay_mismatch: journal has no header".into());
        }
        let jsha = lines[0]["sha256"].as_str().unwrap_or("");
        if jsha != sha256 {
            return Err(format!("replay_mismatch: script changed (journal sha256 {jsha}, run sha256 {sha256})"));
        }
        let mut recs: Vec<Rec> = Vec::new();
        for (n, l) in lines.iter().enumerate().skip(1) {
            let i =
                l["i"].as_u64().ok_or_else(|| format!("replay_mismatch: journal line {} has no call index", n + 1))?
                    as usize;
            if i > recs.len() {
                return Err(format!("replay_mismatch: journal skips from call {} to {i}", recs.len()));
            }
            if i == recs.len() {
                recs.push(Rec {
                    name: l["fn"].as_str().unwrap_or("").into(),
                    args: l["args"].as_str().unwrap_or("").into(),
                    ..Default::default()
                });
            }
            let r = &mut recs[i];
            if r.name != l["fn"].as_str().unwrap_or("") || r.args != l["args"].as_str().unwrap_or("") {
                return Err(format!("replay_mismatch: journal lines of call {i} disagree"));
            }
            match l["phase"].as_str().unwrap_or("") {
                "intent" => r.intent = true,
                "started" => r.start = Some(l["start"].clone()),
                "wait" => r.deadline_ms = l["deadline_ms"].as_i64(),
                "done" => {
                    r.done = Some(match l.get("err").and_then(|e| e.as_str()) {
                        Some(e) => Err(e.to_string()),
                        None => Ok(l.get("ok").cloned().unwrap_or(J::Null)),
                    })
                }
                p => return Err(format!("replay_mismatch: journal line {} has unknown phase '{p}'", n + 1)),
            }
        }
        let file =
            std::fs::OpenOptions::new().append(true).open(path).map_err(|e| format!("journal open failed: {e}"))?;
        Ok(Journal { file: Some(file), recs, next: 0 })
    }

    /// Calls recorded by an earlier process.
    pub fn recorded(&self) -> usize {
        self.recs.len()
    }

    /// The next call index, and what the journal holds for it. A recorded call with another name or
    /// other arguments is a replay mismatch.
    pub fn begin(&mut self, name: &str, args: &str) -> Result<(usize, Option<Rec>), String> {
        let i = self.next;
        self.next += 1;
        let Some(r) = self.recs.get(i) else { return Ok((i, None)) };
        if r.name != name {
            return Err(format!("replay_mismatch: call {i} is {name} but the journal has {}", r.name));
        }
        if r.args != args {
            return Err(format!("replay_mismatch: call {i} ({name}) has other arguments than the journal"));
        }
        Ok((i, Some(r.clone())))
    }

    /// Calls made so far (the index of the next one).
    pub fn calls(&self) -> usize {
        self.next
    }

    /// Appends one phase of call `i` (fsync'd). No-op when the run is not durable.
    pub fn write(&mut self, i: usize, name: &str, args: &str, phase: &str, extra: J) -> Result<(), String> {
        let Some(f) = self.file.as_mut() else { return Ok(()) };
        let mut line = json!({"i": i, "fn": name, "args": args, "phase": phase});
        if let (J::Object(m), J::Object(x)) = (&mut line, extra) {
            m.extend(x);
        }
        append_synced(f, &line)
    }
}

fn is_secret(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    SECRET_WORDS.iter().any(|w| n.contains(w))
}

/// Replaces values of secret-looking names (at any depth) with "***".
pub fn mask(v: &mut J) {
    match v {
        J::Object(m) => {
            for (k, x) in m.iter_mut() {
                if is_secret(k) {
                    *x = J::String("***".into());
                } else {
                    mask(x);
                }
            }
        }
        J::Array(a) => a.iter_mut().for_each(mask),
        _ => {}
    }
}

/// Masks `vars` and shrinks it under [`SNAPSHOT_LIMIT`]: the largest values are replaced with
/// `{"omitted_bytes": N}` until it fits.
pub fn prepare(vars: &J) -> J {
    let mut v = vars.clone();
    mask(&mut v);
    let J::Object(m) = &mut v else { return v };
    let mut omitted = std::collections::HashSet::new();
    while J::Object(m.clone()).to_string().len() > SNAPSHOT_LIMIT {
        let biggest = m
            .iter()
            .filter(|(k, _)| !omitted.contains(*k))
            .map(|(k, x)| (k.clone(), x.to_string().len()))
            .max_by_key(|(_, n)| *n);
        let Some((k, n)) = biggest else { break };
        m.insert(k.clone(), json!({"omitted_bytes": n}));
        omitted.insert(k);
    }
    v
}

/// Variable snapshots of one flow run. `file == None`: the run is not durable.
pub struct Snapshots {
    file: Option<File>,
    stored: Vec<J>,
    next: usize,
}

impl Snapshots {
    pub fn off() -> Self {
        Snapshots { file: None, stored: vec![], next: 0 }
    }

    /// Opens (or creates) the snapshot file; snapshots already there are checked on replay.
    pub fn open(path: &Path) -> Result<Self, String> {
        let stored = read_lines(path)
            .map_err(|e| format!("replay_mismatch: {e}"))?
            .into_iter()
            .map(|l| l["vars"].clone())
            .collect();
        let file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map_err(|e| format!("snapshot file open failed: {e}"))?;
        Ok(Snapshots { file: Some(file), stored, next: 0 })
    }

    pub fn durable(&self) -> bool {
        self.file.is_some()
    }

    /// Records one snapshot, or compares it with the stored one at this position on replay.
    pub fn take(&mut self, step: Option<&str>, call_index: usize, vars: &J, now: i64) -> Result<(), String> {
        let Some(f) = self.file.as_mut() else { return Ok(()) };
        let k = self.next;
        self.next += 1;
        let v = prepare(vars);
        if let Some(old) = self.stored.get(k) {
            if *old != v {
                let diff = diff_keys(old, &v);
                return Err(format!(
                    "replay_mismatch: variables at snapshot {k} (step '{}', call {call_index}) differ from the stored snapshot: {diff}",
                    step.unwrap_or("")
                ));
            }
            return Ok(());
        }
        let line = json!({"time_ms": now, "step": step.unwrap_or(""), "call_index": call_index, "vars": v});
        writeln!(f, "{line}").and_then(|_| f.sync_data()).map_err(|e| format!("snapshot write failed: {e}"))
    }
}

/// Names of the top-level variables that differ.
fn diff_keys(a: &J, b: &J) -> String {
    let (Some(a), Some(b)) = (a.as_object(), b.as_object()) else { return "not a struct".into() };
    let mut keys: Vec<&String> = a.keys().chain(b.keys()).collect();
    keys.sort();
    keys.dedup();
    keys.into_iter().filter(|k| a.get(*k) != b.get(*k)).map(|k| k.as_str()).collect::<Vec<_>>().join(", ")
}

/// Stored snapshots of a run for the UI: newest first, without their variables unless `pick`
/// names one (its `n`).
pub fn list_snapshots(path: &Path, pick: Option<usize>) -> J {
    let lines = read_lines(path).unwrap_or_default();
    let mut selected = J::Null;
    let snaps: Vec<J> = lines
        .iter()
        .enumerate()
        .map(|(n, l)| {
            if pick == Some(n) {
                selected = json!({"n": n, "vars": l["vars"]});
            }
            json!({"n": n, "time_ms": l["time_ms"], "step": l["step"], "call_index": l["call_index"]})
        })
        .rev()
        .collect();
    json!({"snapshots": snaps, "selected": selected})
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("vserv-durable-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&d).unwrap();
        d.join(name)
    }

    #[test]
    fn journal_append_and_read_back() {
        let p = tmp("j.jsonl");
        let mut j = Journal::create(&p, "sha1", "f1").unwrap();
        let h = args_hash("book_run", &json!(["web", "b"]));
        let (i, r) = j.begin("book_run", &h).unwrap();
        assert_eq!((i, r.is_none()), (0, true));
        j.write(0, "book_run", &h, "intent", json!({})).unwrap();
        j.write(0, "book_run", &h, "started", json!({"start": {"br_exid": "1"}})).unwrap();
        j.write(0, "book_run", &h, "wait", json!({"deadline_ms": 99})).unwrap();
        j.write(0, "book_run", &h, "done", json!({"ok": {"ok": true}})).unwrap();
        let hn = args_hash("now", &json!([]));
        j.begin("now", &hn).unwrap();
        j.write(1, "now", &hn, "done", json!({"err": "boom"})).unwrap();
        // A torn last line is ignored.
        std::fs::OpenOptions::new().append(true).open(&p).unwrap().write_all(b"{\"i\":2,\"fn").unwrap();

        let mut j = Journal::load(&p, "sha1", "f1").unwrap();
        assert_eq!(j.recorded(), 2);
        let (_, r) = j.begin("book_run", &h).unwrap();
        let r = r.unwrap();
        assert!(r.intent);
        assert_eq!(r.start.unwrap()["br_exid"], "1");
        assert_eq!(r.deadline_ms, Some(99));
        assert_eq!(r.done.unwrap().unwrap()["ok"], true);
        let (_, r) = j.begin("now", &hn).unwrap();
        assert_eq!(r.unwrap().done.unwrap().unwrap_err(), "boom");
        assert!(j.begin("now", &hn).unwrap().1.is_none());
    }

    #[test]
    fn journal_mismatches() {
        let p = tmp("j.jsonl");
        let mut j = Journal::create(&p, "sha1", "f1").unwrap();
        let h = args_hash("now", &json!([]));
        j.begin("now", &h).unwrap();
        j.write(0, "now", &h, "done", json!({"ok": 1})).unwrap();
        drop(j);
        let e = Journal::load(&p, "sha2", "f1").err().unwrap();
        assert!(e.starts_with("replay_mismatch: script changed"), "{e}");
        let mut j = Journal::load(&p, "sha1", "f1").unwrap();
        let e = j.begin("now_sec", &h).unwrap_err();
        assert!(e.contains("call 0 is now_sec but the journal has now"), "{e}");
        let mut j = Journal::load(&p, "sha1", "f1").unwrap();
        let e = j.begin("now", &args_hash("now", &json!([1]))).unwrap_err();
        assert!(e.contains("call 0 (now) has other arguments"), "{e}");
        // A broken line in the middle makes the journal unreadable.
        let text = std::fs::read_to_string(&p).unwrap();
        std::fs::write(&p, format!("{text}garbage\n{text}")).unwrap();
        assert!(Journal::load(&p, "sha1", "f1").err().unwrap().contains("unreadable"));
    }

    #[test]
    fn snapshots_mask_secrets_and_cap_size() {
        let vars = json!({
            "db_password": "pw", "apiKey": "k", "params": {"Token": "t", "host": "web"},
            "list": [{"secret": 1}], "name": "x",
            "big": "a".repeat(200 * 1024), "bigger": "b".repeat(300 * 1024),
        });
        let v = prepare(&vars);
        assert_eq!(v["db_password"], "***");
        assert_eq!(v["apiKey"], "***");
        assert_eq!(v["params"]["Token"], "***");
        assert_eq!(v["params"]["host"], "web");
        assert_eq!(v["list"][0]["secret"], "***");
        assert_eq!(v["name"], "x");
        assert!(v.to_string().len() <= SNAPSHOT_LIMIT);
        assert_eq!(v["bigger"]["omitted_bytes"], 300 * 1024 + 2);
        // Once the largest is gone it fits: the next one stays.
        assert_eq!(v["big"].as_str().map(str::len), Some(200 * 1024));
    }

    #[test]
    fn snapshots_compare_on_replay() {
        let p = tmp("v.jsonl");
        let mut s = Snapshots::open(&p).unwrap();
        s.take(Some("a"), 1, &json!({"x": 1, "token": "t1"}), 10).unwrap();
        drop(s);
        let mut s = Snapshots::open(&p).unwrap();
        // Masked values are not compared (both sides are "***").
        s.take(Some("a"), 1, &json!({"x": 1, "token": "other"}), 20).unwrap();
        s.take(Some("b"), 2, &json!({"x": 2}), 30).unwrap();
        drop(s);
        let mut s = Snapshots::open(&p).unwrap();
        s.take(Some("a"), 1, &json!({"x": 1}), 40).unwrap_err();
        let l = list_snapshots(&p, Some(0));
        assert_eq!(l["snapshots"].as_array().unwrap().len(), 2);
        assert_eq!(l["snapshots"][0]["n"], 1, "newest first");
        assert_eq!(l["selected"]["vars"]["x"], 1);
    }
}
