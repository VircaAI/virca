// SPDX-License-Identifier: AGPL-3.0-only

//! What runs send to vserv, kept apart from any one gRPC session so a run outlives a dropped link.
//!
//! Run threads only push into the outbox. Each run has its own FIFO queue; a pump task of the
//! current session drains the queues into that session's stream once vserv has answered the run
//! list (`exec.list` -> `exec.resume`). While there is no session, everything waits here.
//!
//! Bounds, per run:
//! - Queued `log` lines (level other than `runtime`): at most [`MAX_QUEUED_LOG_LINES`] lines and
//!   [`MAX_QUEUED_LOG_BYTES`] bytes of text. Beyond that the oldest queued log line is dropped; the
//!   first dropped line of a period becomes one `runtime` note that counts them.
//! - Everything else (step_start/step_end/rollback_*, report, event, runtime notes) and the final
//!   `exec.done` are never dropped. They are few by nature (reports are capped per hour by the log
//!   limits), so the queue stays small even for a long outage.
//! - Events already handed to a session are kept (last [`RETAIN_SENT`] events and at most
//!   [`RETAIN_SENT_BYTES`] bytes) so the tail lost in a dying stream is sent again; vserv tells
//!   where to resume (`next_seq`) and drops duplicates by seq.
//! - `exec.done` is resent on every new session until vserv acknowledges it (`exec.done.ack`);
//!   then the run is forgotten.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Mutex;

use tokio::sync::{mpsc, Notify};
use virca_proto::msg::{ExecDone, ExecEvent, ExecList, ExecResume, RunState};
use virca_proto::{kind, pb};

pub const MAX_QUEUED_LOG_LINES: usize = 10_000;
pub const MAX_QUEUED_LOG_BYTES: usize = 8 * 1024 * 1024;
pub const RETAIN_SENT: usize = 2_000;
pub const RETAIN_SENT_BYTES: usize = 4 * 1024 * 1024;

#[derive(Default)]
struct RunBox {
    started_ms: i64,
    next_seq: u64,
    /// Highest seq handed to a session.
    last_handed: Option<u64>,
    /// Handed to a session, not yet confirmed by an `exec.resume`.
    sent: VecDeque<ExecEvent>,
    sent_bytes: usize,
    queue: VecDeque<ExecEvent>,
    log_lines: usize,
    log_bytes: usize,
    /// The queued note standing for dropped lines (its seq) and how many it counts.
    note_seq: Option<u64>,
    dropped: u64,
    done: Option<ExecDone>,
    done_sent: bool,
}

fn ev_size(ev: &ExecEvent) -> usize {
    ev.text.len() + if ev.data.is_null() { 0 } else { ev.data.to_string().len() } + 64
}

impl RunBox {
    fn droppable(&self, ev: &ExecEvent) -> bool {
        ev.kind == "log" && ev.level != "runtime" && self.note_seq != Some(ev.seq)
    }

    fn count(&mut self, ev: &ExecEvent, add: bool) {
        if self.droppable(ev) {
            if add {
                self.log_lines += 1;
                self.log_bytes += ev.text.len();
            } else {
                self.log_lines -= 1;
                self.log_bytes -= ev.text.len();
            }
        }
    }

    fn enqueue(&mut self, ev: ExecEvent) {
        self.count(&ev, true);
        self.queue.push_back(ev);
        while self.log_lines > MAX_QUEUED_LOG_LINES || self.log_bytes > MAX_QUEUED_LOG_BYTES {
            let Some(i) = self.queue.iter().position(|e| self.droppable(e)) else { break };
            let old = self.queue[i].clone();
            self.count(&old, false);
            self.dropped += 1;
            if self.note_seq.is_none() {
                // The oldest dropped line becomes the note, so it sits where the gap starts.
                let e = &mut self.queue[i];
                e.level = "runtime".into();
                e.step.clear();
                e.data = serde_json::Value::Null;
                self.note_seq = Some(e.seq);
            } else {
                self.queue.remove(i);
            }
        }
    }

    fn retain(&mut self, ev: ExecEvent) {
        self.sent_bytes += ev_size(&ev);
        self.sent.push_back(ev);
        while self.sent.len() > RETAIN_SENT || self.sent_bytes > RETAIN_SENT_BYTES {
            match self.sent.pop_front() {
                Some(e) => self.sent_bytes -= ev_size(&e),
                None => break,
            }
        }
    }
}

#[derive(Default)]
struct Inner {
    /// br_exid -> run. br_exid are increasing numbers, so this is also start order.
    runs: BTreeMap<String, RunBox>,
    /// The session that may receive run traffic (set by `exec.resume`, cleared on disconnect).
    session: Option<mpsc::Sender<pb::Envelope>>,
}

#[derive(Default)]
pub struct Outbox {
    inner: Mutex<Inner>,
    wake: Notify,
}

fn new_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

impl Outbox {
    /// A new run; events and its outcome go through [`Self::push`] and [`Self::done`].
    pub fn register(&self, br_exid: &str, started_ms: i64) {
        let mut g = self.inner.lock().unwrap();
        g.runs.entry(br_exid.to_string()).or_default().started_ms = started_ms;
    }

    /// Queues one event; its seq is assigned here (0, 1, 2, ... per run).
    pub fn push(&self, mut ev: ExecEvent) {
        {
            let mut g = self.inner.lock().unwrap();
            let b = g.runs.entry(ev.br_exid.clone()).or_default();
            if b.done.is_some() {
                return;
            }
            ev.seq = b.next_seq;
            b.next_seq += 1;
            b.enqueue(ev);
        }
        self.wake.notify_one();
    }

    /// The run's outcome: sent after its queued events, kept until vserv acknowledges it.
    pub fn done(&self, d: ExecDone) {
        {
            let mut g = self.inner.lock().unwrap();
            let b = g.runs.entry(d.br_exid.clone()).or_default();
            b.done = Some(d);
            b.done_sent = false;
        }
        self.wake.notify_one();
    }

    /// vserv stored the outcome: forget the run.
    pub fn ack(&self, br_exid: &str) {
        let mut g = self.inner.lock().unwrap();
        if g.runs.get(br_exid).is_some_and(|b| b.done.is_some()) {
            g.runs.remove(br_exid);
        }
    }

    /// Every run vgent still holds, for `exec.list`.
    pub fn list(&self) -> ExecList {
        let g = self.inner.lock().unwrap();
        ExecList {
            runs: g
                .runs
                .iter()
                .map(|(id, b)| RunState {
                    br_exid: id.clone(),
                    last_seq: b.last_handed,
                    started_ms: b.started_ms,
                    finished: b.done.is_some(),
                })
                .collect(),
        }
    }

    /// Applies vserv's answer to the run list and starts sending on `session`. Events vserv already
    /// has are forgotten; the rest of what was handed to the old session goes out again first.
    /// Returns the runs vserv has closed (to cancel here).
    pub fn resume(&self, r: &ExecResume, session: mpsc::Sender<pb::Envelope>) -> Vec<String> {
        {
            let mut g = self.inner.lock().unwrap();
            for rr in &r.runs {
                let Some(b) = g.runs.get_mut(&rr.br_exid) else { continue };
                let again: Vec<ExecEvent> = b.sent.drain(..).filter(|e| e.seq >= rr.next_seq).collect();
                b.sent_bytes = 0;
                for ev in again.into_iter().rev() {
                    b.count(&ev, true);
                    b.queue.push_front(ev);
                }
            }
            for id in &r.closed {
                g.runs.remove(id);
            }
            for b in g.runs.values_mut() {
                b.done_sent = false;
            }
            g.session = Some(session);
        }
        self.wake.notify_one();
        r.closed.clone()
    }

    /// The session ended: queue until the next `exec.resume`.
    pub fn offline(&self) {
        self.inner.lock().unwrap().session = None;
    }

    /// The live session for requests that need an answer now (ai_ask); None while disconnected.
    pub fn session(&self) -> Option<mpsc::Sender<pb::Envelope>> {
        self.inner.lock().unwrap().session.clone()
    }

    /// Up to `max` envelopes ready to send, in order per run; nothing while offline.
    fn take(&self, max: usize) -> Vec<pb::Envelope> {
        let mut g = self.inner.lock().unwrap();
        if g.session.is_none() {
            return Vec::new();
        }
        let mut out = Vec::new();
        for b in g.runs.values_mut() {
            while out.len() < max {
                let Some(mut ev) = b.queue.pop_front() else { break };
                b.count(&ev, false);
                if b.note_seq == Some(ev.seq) {
                    ev.text = format!(
                        "dropped {} log line(s) while vserv was unreachable or slow (queue limit {} lines, {} bytes per run)",
                        b.dropped, MAX_QUEUED_LOG_LINES, MAX_QUEUED_LOG_BYTES
                    );
                    b.note_seq = None;
                    b.dropped = 0;
                }
                b.last_handed = Some(ev.seq);
                if let Ok(env) = virca_proto::envelope(kind::EXEC_EVENT, new_id(), String::new(), &ev) {
                    out.push(env);
                }
                b.retain(ev);
            }
            if b.queue.is_empty() && !b.done_sent {
                if let Some(d) = &b.done {
                    if let Ok(env) = virca_proto::envelope(kind::EXEC_DONE, new_id(), String::new(), d) {
                        out.push(env);
                    }
                    b.done_sent = true;
                }
            }
            if out.len() >= max {
                break;
            }
        }
        out
    }

    /// Drains the outbox into one session's stream until that stream closes.
    pub async fn pump(&self, tx: mpsc::Sender<pb::Envelope>) {
        loop {
            let batch = self.take(64);
            if batch.is_empty() {
                self.wake.notified().await;
                continue;
            }
            for env in batch {
                if tx.send(env).await.is_err() {
                    return;
                }
            }
            // Others (heartbeats, lib sync) share the stream; let them in between batches.
            tokio::task::yield_now().await;
        }
    }

    #[cfg(test)]
    pub(crate) fn done_of(&self, br_exid: &str) -> Option<ExecDone> {
        self.inner.lock().unwrap().runs.get(br_exid).and_then(|b| b.done.clone())
    }

    #[cfg(test)]
    fn queued(&self, br_exid: &str) -> usize {
        self.inner.lock().unwrap().runs.get(br_exid).map_or(0, |b| b.queue.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use virca_proto::msg::RunResume;

    fn ev(id: &str, kind_: &str, level: &str, text: &str) -> ExecEvent {
        ExecEvent {
            br_exid: id.into(),
            seq: 0,
            kind: kind_.into(),
            step: "s".into(),
            level: level.into(),
            text: text.into(),
            data: serde_json::Value::Null,
            time_ms: 1,
        }
    }

    fn done(id: &str) -> ExecDone {
        ExecDone {
            br_exid: id.into(),
            status: "completed".into(),
            result: serde_json::Value::Null,
            err_code: String::new(),
            err_msg: String::new(),
            started_ms: 1,
            ended_ms: 2,
        }
    }

    /// What one take() hands out, decoded: ("event", seq, text) or ("done", 0, br_exid).
    fn decode(envs: Vec<pb::Envelope>) -> Vec<(String, u64, String)> {
        envs.into_iter()
            .map(|e| match e.kind.as_str() {
                kind::EXEC_EVENT => {
                    let ev: ExecEvent = virca_proto::decode(&e).unwrap();
                    ("event".to_string(), ev.seq, ev.text)
                }
                _ => {
                    let d: ExecDone = virca_proto::decode(&e).unwrap();
                    ("done".to_string(), 0, d.br_exid)
                }
            })
            .collect()
    }

    fn resume(ob: &Outbox, runs: &[(&str, u64)], closed: &[&str]) -> mpsc::Receiver<pb::Envelope> {
        let (tx, rx) = mpsc::channel(16);
        ob.resume(
            &ExecResume {
                runs: runs.iter().map(|(id, n)| RunResume { br_exid: id.to_string(), next_seq: *n }).collect(),
                closed: closed.iter().map(|s| s.to_string()).collect(),
            },
            tx,
        );
        rx
    }

    #[test]
    fn queues_while_offline_then_flushes_in_order_then_done() {
        let ob = Outbox::default();
        ob.register("r1", 5);
        ob.push(ev("r1", "step_start", "", ""));
        ob.push(ev("r1", "log", "log", "a"));
        ob.push(ev("r1", "report", "", ""));
        ob.done(done("r1"));
        assert!(ob.take(100).is_empty(), "nothing leaves without a session");
        let l = ob.list();
        assert_eq!(l.runs.len(), 1);
        assert_eq!((l.runs[0].last_seq, l.runs[0].started_ms, l.runs[0].finished), (None, 5, true));
        let _rx = resume(&ob, &[("r1", 0)], &[]);
        let got = decode(ob.take(100));
        let seqs: Vec<u64> = got.iter().filter(|g| g.0 == "event").map(|g| g.1).collect();
        assert_eq!(seqs, vec![0, 1, 2]);
        assert_eq!(got.last().unwrap().0, "done", "done comes after the events");
        assert!(ob.take(100).is_empty(), "done is sent once per session");
    }

    #[test]
    fn drops_oldest_log_lines_never_steps_reports_or_events() {
        let ob = Outbox::default();
        ob.register("r1", 0);
        ob.push(ev("r1", "step_start", "", ""));
        for i in 0..(MAX_QUEUED_LOG_LINES + 50) {
            ob.push(ev("r1", "log", "log", &format!("l{i}")));
            if i == 10 {
                ob.push(ev("r1", "report", "", ""));
                ob.push(ev("r1", "event", "warn", "w"));
            }
        }
        ob.push(ev("r1", "step_end", "ok", ""));
        // MAX lines kept + 1 note + step_start/report/event/step_end.
        assert_eq!(ob.queued("r1"), MAX_QUEUED_LOG_LINES + 1 + 4);
        let _rx = resume(&ob, &[], &[]);
        let mut all = Vec::new();
        loop {
            let b = ob.take(1000);
            if b.is_empty() {
                break;
            }
            all.extend(b.into_iter().map(|e| virca_proto::decode::<ExecEvent>(&e).unwrap()));
        }
        let note: Vec<_> = all.iter().filter(|e| e.level == "runtime").collect();
        assert_eq!(note.len(), 1, "one note for the whole drop period");
        assert!(note[0].text.contains("dropped 50 log line(s)"), "{}", note[0].text);
        for k in ["step_start", "report", "event", "step_end"] {
            assert!(all.iter().any(|e| e.kind == k), "{k} kept");
        }
        assert!(all.windows(2).all(|w| w[0].seq < w[1].seq), "order kept");
        assert_eq!(all[all.len() - 2].text, format!("l{}", MAX_QUEUED_LOG_LINES + 49), "newest lines kept");
    }

    #[test]
    fn resends_what_vserv_missed_and_done_until_ack() {
        let ob = Outbox::default();
        ob.register("r1", 0);
        for i in 0..5 {
            ob.push(ev("r1", "log", "log", &format!("l{i}")));
        }
        let _rx = resume(&ob, &[], &[]);
        assert_eq!(decode(ob.take(100)).len(), 5);
        // The link dies; vserv stored only seq 0..=2. The run ends while offline.
        ob.offline();
        ob.push(ev("r1", "log", "log", "l5"));
        ob.done(done("r1"));
        assert_eq!(ob.list().runs[0].last_seq, Some(4));
        let _rx = resume(&ob, &[("r1", 3)], &[]);
        let got = decode(ob.take(100));
        let seqs: Vec<u64> = got.iter().filter(|g| g.0 == "event").map(|g| g.1).collect();
        assert_eq!(seqs, vec![3, 4, 5]);
        assert_eq!(got.last().unwrap().0, "done");
        // Not acknowledged: the next session sends done again.
        ob.offline();
        let _rx = resume(&ob, &[("r1", 6)], &[]);
        let got = decode(ob.take(100));
        assert_eq!(got, vec![("done".to_string(), 0, "r1".to_string())]);
        ob.ack("r1");
        assert!(ob.list().runs.is_empty(), "acknowledged runs are forgotten");
    }

    #[test]
    fn closed_runs_are_dropped() {
        let ob = Outbox::default();
        ob.register("r1", 0);
        ob.push(ev("r1", "log", "log", "x"));
        let _rx = resume(&ob, &[], &["r1"]);
        assert!(ob.take(100).is_empty());
        assert!(ob.list().runs.is_empty());
    }

    #[tokio::test]
    async fn pump_sends_once_online() {
        let ob = std::sync::Arc::new(Outbox::default());
        let (tx, mut rx) = mpsc::channel(16);
        let p = ob.clone();
        let task = tokio::spawn(async move { p.pump(tx).await });
        ob.register("r1", 0);
        ob.push(ev("r1", "log", "log", "x"));
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(rx.try_recv().is_err(), "offline: nothing on the stream");
        let (stx, _srx) = mpsc::channel(1);
        ob.resume(&ExecResume::default(), stx);
        let e = tokio::time::timeout(std::time::Duration::from_secs(2), rx.recv()).await.unwrap().unwrap();
        assert_eq!(e.kind, kind::EXEC_EVENT);
        task.abort();
    }
}
