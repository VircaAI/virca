// SPDX-License-Identifier: AGPL-3.0-only
//! Runs in progress on this VPILOT, for the console's Runs screen: what is running now (kind,
//! reference, owner, model, turn, current tool, tokens so far), the last few that finished, and
//! when work was refused because VPILOT was at `run.max.concurrent`. Memory only; nothing here is
//! written to disk, and nothing holds message text.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Mutex;

use serde::Serialize;
use serde_json::{json, Value};
use virca_proto::now_ms;

/// Finished runs kept for the "Recently finished" list.
const RECENT: usize = 20;
/// Busy refusals remembered (their times), and how far back they count.
const BUSY_KEEP: usize = 200;
pub const BUSY_WINDOW_MS: i64 = 15 * 60_000;

#[derive(Debug, Clone, Serialize)]
pub struct LiveRun {
    pub run_id: String,
    pub kind: String,
    /// `ask:12`, `schedule:3`, `incident:7`, or "" (Web AI chat, a single model call).
    #[serde(rename = "ref")]
    pub reference: String,
    pub owner: String,
    pub model: String,
    pub started_ms: i64,
    pub turn: u32,
    /// The tool call running now, if any.
    pub tool: Option<String>,
    pub input_tokens: u64,
    pub output_tokens: u64,
    /// Whether the run has a trace to open (agent runs; single calls have none).
    pub traced: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct Finished {
    #[serde(flatten)]
    pub run: LiveRun,
    pub ended_ms: i64,
}

#[derive(Default)]
struct Inner {
    runs: BTreeMap<String, LiveRun>,
    recent: VecDeque<Finished>,
    busy: VecDeque<i64>,
    /// Bumped on every change, so a follower sends only when something moved.
    version: u64,
}

#[derive(Default)]
pub struct Live {
    inner: Mutex<Inner>,
}

/// Removes its run from the live list when dropped (however the run ends).
pub struct LiveGuard<'a> {
    live: &'a Live,
    run_id: String,
}

impl Drop for LiveGuard<'_> {
    fn drop(&mut self) {
        self.live.finish(&self.run_id);
    }
}

/// The same, for runs that outlive the call that started them (Web AI chat runs).
pub struct OwnedLiveGuard {
    state: std::sync::Arc<crate::state::State>,
    run_id: String,
}

impl Drop for OwnedLiveGuard {
    fn drop(&mut self) {
        self.state.live.finish(&self.run_id);
    }
}

impl Live {
    fn bump(i: &mut Inner) {
        i.version = i.version.wrapping_add(1);
    }

    /// An agent run (Ask, AI schedule, incident, Web AI chat): kind and reference from its run id.
    pub fn start(&self, run_id: &str, owner: &str, model: &str) -> LiveGuard<'_> {
        let (kind, reference) = crate::ai::trace_store::run_kind(run_id);
        self.insert(run_id, kind, &reference, owner, model, true);
        LiveGuard { live: self, run_id: run_id.to_string() }
    }

    /// [`Live::start`] for a run whose guard moves into a spawned task.
    pub fn start_owned(
        state: &std::sync::Arc<crate::state::State>,
        run_id: &str,
        owner: &str,
        model: &str,
    ) -> OwnedLiveGuard {
        let (kind, reference) = crate::ai::trace_store::run_kind(run_id);
        state.live.insert(run_id, kind, &reference, owner, model, true);
        OwnedLiveGuard { state: state.clone(), run_id: run_id.to_string() }
    }

    /// A single model call (book/flow `ai_ask`, a VSERV chat call): no trace to open.
    pub fn start_call(&self, kind: &str, reference: &str, owner: &str) -> LiveGuard<'_> {
        let id = format!("call-{}", uuid::Uuid::new_v4().simple());
        self.insert(&id, kind, reference, owner, "", false);
        LiveGuard { live: self, run_id: id }
    }

    fn insert(&self, run_id: &str, kind: &str, reference: &str, owner: &str, model: &str, traced: bool) {
        let mut i = self.inner.lock().unwrap();
        i.runs.insert(
            run_id.to_string(),
            LiveRun {
                run_id: run_id.to_string(),
                kind: kind.to_string(),
                reference: reference.to_string(),
                owner: owner.to_string(),
                model: model.to_string(),
                started_ms: now_ms(),
                turn: 0,
                tool: None,
                input_tokens: 0,
                output_tokens: 0,
                traced,
            },
        );
        Self::bump(&mut i);
    }

    fn update(&self, run_id: &str, f: impl FnOnce(&mut LiveRun)) {
        let mut i = self.inner.lock().unwrap();
        if let Some(r) = i.runs.get_mut(run_id) {
            f(r);
            Self::bump(&mut i);
        }
    }

    pub fn turn(&self, run_id: &str, turn: u32) {
        self.update(run_id, |r| r.turn = turn);
    }

    pub fn tool(&self, run_id: &str, tool: Option<&str>) {
        self.update(run_id, |r| r.tool = tool.map(str::to_string));
    }

    pub fn progress(&self, run_id: &str, model: &str, input_tokens: u64, output_tokens: u64) {
        self.update(run_id, |r| {
            if !model.is_empty() {
                r.model = model.to_string();
            }
            r.input_tokens = input_tokens;
            r.output_tokens = output_tokens;
        });
    }

    fn finish(&self, run_id: &str) {
        let mut i = self.inner.lock().unwrap();
        if let Some(run) = i.runs.remove(run_id) {
            i.recent.push_front(Finished { run, ended_ms: now_ms() });
            i.recent.truncate(RECENT);
            Self::bump(&mut i);
        }
    }

    /// Work refused because VPILOT was at `run.max.concurrent` (VSERV tried another VPILOT or waited).
    pub fn busy(&self) {
        let mut i = self.inner.lock().unwrap();
        i.busy.push_front(now_ms());
        i.busy.truncate(BUSY_KEEP);
        Self::bump(&mut i);
    }

    pub fn version(&self) -> u64 {
        self.inner.lock().unwrap().version
    }

    /// What the Runs screen shows: running (oldest first), recently finished, recent refusals.
    pub fn snapshot(&self) -> Value {
        let now = now_ms();
        let i = self.inner.lock().unwrap();
        let mut running: Vec<&LiveRun> = i.runs.values().collect();
        running.sort_by_key(|r| r.started_ms);
        let busy: Vec<i64> = i.busy.iter().copied().filter(|t| now - t <= BUSY_WINDOW_MS).collect();
        json!({
            "now_ms": now,
            "running": running,
            "recent": i.recent,
            "busy_recent": busy.len(),
            "busy_last_ms": busy.first(),
            "busy_window_ms": BUSY_WINDOW_MS,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runs_show_while_running_and_move_to_recent_when_done() {
        let live = Live::default();
        let v0 = live.version();
        {
            let _g = live.start("ask_12_1", "kim", "m1");
            live.turn("ask_12_1", 2);
            live.tool("ask_12_1", Some("list_hosts"));
            live.progress("ask_12_1", "m2", 100, 20);
            let s = live.snapshot();
            let r = &s["running"][0];
            assert_eq!(
                (r["kind"].clone(), r["ref"].clone(), r["turn"].clone()),
                (json!("ask"), json!("ask:12"), json!(2))
            );
            assert_eq!(
                (r["tool"].clone(), r["model"].clone(), r["input_tokens"].clone()),
                (json!("list_hosts"), json!("m2"), json!(100))
            );
            assert!(live.version() > v0);
        }
        let s = live.snapshot();
        assert_eq!(s["running"].as_array().unwrap().len(), 0);
        assert_eq!(s["recent"][0]["run_id"], "ask_12_1");
        assert!(s["recent"][0]["ended_ms"].as_i64().is_some());
        let call = live.start_call("ai_ask", "book:x", "system");
        assert_eq!(live.snapshot()["running"][0]["traced"], false);
        drop(call);
        live.busy();
        assert_eq!(live.snapshot()["busy_recent"], 1);
    }
}
