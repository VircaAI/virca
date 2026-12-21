// SPDX-License-Identifier: AGPL-3.0-only

//! In-memory SSE event hub with per-run ring buffer (`Last-Event-ID` sequence replay) and
//! cooperative `tokio::sync::watch` cancellation handles (`L4`).

use std::collections::{HashMap, VecDeque};
use std::convert::Infallible;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use axum::response::sse::{Event, KeepAlive, Sse};
use tokio::sync::{broadcast, watch};
use tokio_stream::wrappers::UnboundedReceiverStream;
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
        let Some(ch) = runs.get_mut(run_id) else { return 0 };
        let seq = ch.next_seq;
        ch.next_seq += 1;
        let is_terminal =
            matches!(event, RunEvent::RunDone { .. } | RunEvent::RunPaused { .. } | RunEvent::RunError { .. });
        let wrapped = SequencedRunEvent { seq, data: event };
        if ch.ring.len() >= MAX_RING_EVENTS {
            ch.ring.pop_front();
        }
        ch.ring.push_back(wrapped.clone());
        let _ = ch.tx.send(wrapped);
        if is_terminal {
            ch.done = true;
        }
        seq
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

fn to_sse_event(ev: &SequencedRunEvent) -> Event {
    let data = serde_json::to_string(&ev.data).unwrap_or_else(|_| "{}".into());
    Event::default().id(ev.seq.to_string()).event(ev.data.event_name()).data(data)
}

fn is_terminal(ev: &RunEvent) -> bool {
    matches!(ev, RunEvent::RunDone { .. } | RunEvent::RunPaused { .. } | RunEvent::RunError { .. })
}

/// Builds an `axum` SSE stream for `run_id`, replaying any events with `seq > last_event_id`
/// from the ring buffer before forwarding live events until completion/pause/error.
pub fn sse_for_run(
    run_id: String,
    last_event_id: u64,
    fallback_terminal: Option<RunEvent>,
) -> Sse<UnboundedReceiverStream<Result<Event, Infallible>>> {
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<Result<Event, Infallible>>();

    tokio::spawn(async move {
        if let Some((replay, mut brx, already_done)) = hub().subscribe(&run_id, last_event_id) {
            let mut last_sent = last_event_id;
            for ev in replay {
                let term = is_terminal(&ev.data);
                last_sent = ev.seq;
                if tx.send(Ok(to_sse_event(&ev))).is_err() || term {
                    return;
                }
            }
            if already_done {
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
                        if tx.send(Ok(to_sse_event(&ev))).is_err() || term {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        } else if let Some(ev) = fallback_terminal {
            let wrapped = SequencedRunEvent { seq: last_event_id.saturating_add(1), data: ev };
            let _ = tx.send(Ok(to_sse_event(&wrapped)));
        }
    });

    Sse::new(UnboundedReceiverStream::new(rx))
        .keep_alive(KeepAlive::new().interval(Duration::from_secs(15)).text("ping"))
}
