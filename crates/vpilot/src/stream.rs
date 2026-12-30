// SPDX-License-Identifier: AGPL-3.0-only

//! In-memory SSE event hub with per-run ring buffer (`Last-Event-ID` sequence replay) and
//! cooperative `tokio::sync::watch` cancellation handles (`L4`).

use std::collections::{HashMap, VecDeque};
use std::sync::{Mutex, OnceLock};

use tokio::sync::{broadcast, watch};
use virca_ai::{RunEvent, SequencedRunEvent};

const MAX_RING_EVENTS: usize = 512;
const MAX_TRACKED_RUNS: usize = 256;

struct RunChannel {
    next_seq: u64,
    ring: VecDeque<SequencedRunEvent>,
    tx: broadcast::Sender<SequencedRunEvent>,
    cancel_tx: watch::Sender<bool>,
    done: bool,
}

impl RunChannel {
    fn push(&mut self, event: RunEvent) -> u64 {
        let seq = self.next_seq;
        self.next_seq += 1;
        let terminal = is_terminal(&event);
        let wrapped = SequencedRunEvent { seq, data: event };
        if self.ring.len() >= MAX_RING_EVENTS {
            self.ring.pop_front();
        }
        self.ring.push_back(wrapped.clone());
        let _ = self.tx.send(wrapped);
        if terminal {
            self.done = true;
        }
        seq
    }
}

pub struct RunHub {
    runs: Mutex<HashMap<String, RunChannel>>,
    order: Mutex<VecDeque<String>>,
}

impl RunHub {
    fn new() -> Self {
        Self { runs: Mutex::new(HashMap::new()), order: Mutex::new(VecDeque::new()) }
    }

    pub fn register_run(&self, run_id: &str) -> watch::Receiver<bool> {
        let mut runs = self.runs.lock().unwrap();
        let mut order = self.order.lock().unwrap();
        while order.len() >= MAX_TRACKED_RUNS {
            if let Some(old_id) = order.pop_front() {
                if runs.get(&old_id).is_some_and(|c| c.done) {
                    runs.remove(&old_id);
                } else {
                    order.push_back(old_id);
                    break;
                }
            }
        }
        let (tx, _) = broadcast::channel(256);
        let (cancel_tx, cancel_rx) = watch::channel(false);
        runs.insert(
            run_id.to_string(),
            RunChannel { next_seq: 1, ring: VecDeque::with_capacity(64), tx, cancel_tx, done: false },
        );
        order.push_back(run_id.to_string());
        cancel_rx
    }

    pub fn publish(&self, run_id: &str, event: RunEvent) -> u64 {
        let mut runs = self.runs.lock().unwrap();
        runs.get_mut(run_id).map_or(0, |ch| ch.push(event))
    }

    /// Publishes a run's terminal (or paused) event, unless one already went out.
    pub fn publish_terminal_once(&self, run_id: &str, event: RunEvent) {
        let mut runs = self.runs.lock().unwrap();
        if let Some(ch) = runs.get_mut(run_id).filter(|ch| !ch.done) {
            ch.push(event);
        }
    }

    pub fn cancel(&self, run_id: &str) -> bool {
        let runs = self.runs.lock().unwrap();
        if let Some(ch) = runs.get(run_id) {
            let _ = ch.cancel_tx.send(true);
            true
        } else {
            false
        }
    }

    pub fn is_canceled(&self, run_id: &str) -> bool {
        let runs = self.runs.lock().unwrap();
        runs.get(run_id).is_some_and(|c| *c.cancel_tx.borrow())
    }

    /// Whether the last thing the hub told about a run is that it paused.
    fn ends_paused(&self, run_id: &str) -> bool {
        let runs = self.runs.lock().unwrap();
        runs.get(run_id).and_then(|c| c.ring.back()).is_some_and(|e| matches!(e.data, RunEvent::RunPaused { .. }))
    }

    pub fn subscribe(
        &self,
        run_id: &str,
        after_seq: u64,
    ) -> Option<(Vec<SequencedRunEvent>, broadcast::Receiver<SequencedRunEvent>, bool)> {
        let runs = self.runs.lock().unwrap();
        let ch = runs.get(run_id)?;
        let replay: Vec<SequencedRunEvent> = ch.ring.iter().filter(|e| e.seq > after_seq).cloned().collect();
        let rx = ch.tx.subscribe();
        Some((replay, rx, ch.done))
    }
}

pub fn hub() -> &'static RunHub {
    static HUB: OnceLock<RunHub> = OnceLock::new();
    HUB.get_or_init(RunHub::new)
}

fn is_terminal(ev: &RunEvent) -> bool {
    matches!(ev, RunEvent::RunDone { .. } | RunEvent::RunPaused { .. } | RunEvent::RunError { .. })
}

/// A run's events after `last_event_id` (replayed from the ring, then live), ending with its terminal
/// event; for a run the hub no longer tracks, `stored_terminal` alone. A stored end (done or error)
/// replaces a pause the hub still holds: the run was canceled or failed while it waited. VSERV turns
/// them into SSE.
pub fn events_for_run(
    run_id: String,
    last_event_id: u64,
    stored_terminal: Option<RunEvent>,
) -> tokio::sync::mpsc::UnboundedReceiver<SequencedRunEvent> {
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<SequencedRunEvent>();
    tokio::spawn(async move {
        if let Some((replay, mut brx, already_done)) = hub().subscribe(&run_id, last_event_id) {
            let ended = stored_terminal.filter(|e| !matches!(e, RunEvent::RunPaused { .. }));
            let mut last_sent = last_event_id;
            for ev in replay {
                let term = is_terminal(&ev.data);
                last_sent = ev.seq;
                if matches!(ev.data, RunEvent::RunPaused { .. }) && ended.is_some() {
                    continue;
                }
                if tx.send(ev).is_err() || term {
                    return;
                }
            }
            if already_done {
                if let Some(data) = ended.filter(|_| hub().ends_paused(&run_id)) {
                    let _ = tx.send(SequencedRunEvent { seq: last_sent.saturating_add(1), data });
                }
                return;
            }
            loop {
                match brx.recv().await {
                    Ok(ev) => {
                        if ev.seq <= last_sent {
                            continue;
                        }
                        let term = is_terminal(&ev.data);
                        last_sent = ev.seq;
                        if tx.send(ev).is_err() || term {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        } else if let Some(ev) = stored_terminal {
            let _ = tx.send(SequencedRunEvent { seq: last_event_id.saturating_add(1), data: ev });
        }
    });
    rx
}
