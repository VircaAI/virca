// SPDX-License-Identifier: AGPL-3.0-only

//! Health of the incident pipeline's three background tasks and the watchdog over them.
//!
//! The tasks: the queue `writer` (group commit of incoming events), the `processor` tick (queue ->
//! alerts -> clusters -> incidents) and the `ai` loop (starting incident agent runs). Each records its runs ([`record`]): when, how long, how much it
//! handled and its last error. Each loop runs under [`supervise`], which restarts it when it ends or
//! panics and counts the restarts.
//!
//! The watchdog ([`check`], every [`WATCHDOG_SEC`]) raises notification `incident.pipeline` for a
//! processor that stopped ticking, an agent loop that stopped passing, a writer channel or event
//! queue near full, new dead events and agent runs past their time; each warning once, with a
//! recovered notice when it clears.

use std::collections::{BTreeMap, VecDeque};
use std::future::Future;

use super::*;

/// The tasks, in pipeline order.
pub const TASKS: &[&str] = &["writer", "processor", "ai"];
/// How often the watchdog checks.
pub const WATCHDOG_SEC: u64 = 30;
/// Runs kept per task for the duration chart.
const HISTORY: usize = 60;
/// The agent loop wakes at least every 5 s; a minute without a pass is a stall.
const AGENT_STALL_MS: i64 = 60_000;

#[derive(Debug, Default, Clone)]
struct Task {
    last_run_ms: i64,
    last_duration_ms: u64,
    history: VecDeque<(i64, u64)>,
    runs: u64,
    processed: u64,
    in_flight: u64,
    last_error: String,
    last_error_ms: i64,
    restarts: u64,
}

#[derive(Default)]
struct Health {
    tasks: BTreeMap<&'static str, Task>,
    /// Watchdog warnings raised and not yet recovered: key -> (since, text).
    active: BTreeMap<String, (i64, String)>,
    /// The highest dead event id already reported.
    dead_seen: i64,
    /// When the pipeline started (a task that never ran is judged from here).
    started_ms: i64,
}

fn health_mutex() -> &'static Mutex<Health> {
    static H: OnceLock<Mutex<Health>> = OnceLock::new();
    H.get_or_init(|| Mutex::new(Health { started_ms: now_ms(), ..Default::default() }))
}

/// The health table. A panic while it was held (a crashed loop) must not stop the status API or
/// the watchdog, so a poisoned lock is taken over as it is.
fn health() -> HealthGuard {
    HealthGuard(health_mutex().lock().unwrap_or_else(|e| e.into_inner()))
}

struct HealthGuard(std::sync::MutexGuard<'static, Health>);

impl std::ops::Deref for HealthGuard {
    type Target = Health;
    fn deref(&self) -> &Health {
        &self.0
    }
}

impl std::ops::DerefMut for HealthGuard {
    fn deref_mut(&mut self) -> &mut Health {
        &mut self.0
    }
}

/// Records one run of `task`: when it started, how long it took, what it handled, and its error.
pub fn record(task: &'static str, at_ms: i64, duration_ms: u64, processed: u64, error: Option<&str>) {
    let mut h = health();
    let t = h.tasks.entry(task).or_default();
    t.last_run_ms = at_ms;
    t.last_duration_ms = duration_ms;
    t.runs += 1;
    t.processed += processed;
    t.history.push_back((at_ms, duration_ms));
    while t.history.len() > HISTORY {
        t.history.pop_front();
    }
    if let Some(e) = error {
        t.last_error = e.chars().take(300).collect();
        t.last_error_ms = at_ms;
    }
}

/// Sets how many items `task` has in flight now (running agent runs, queued events).
pub fn in_flight(task: &'static str, n: u64) {
    health().tasks.entry(task).or_default().in_flight = n;
}

fn restarted(task: &'static str, why: &str) {
    let mut h = health();
    let t = h.tasks.entry(task).or_default();
    t.restarts += 1;
    t.last_error = format!("restarted: {why}");
    t.last_error_ms = now_ms();
}

/// Runs `make()` as `task`'s loop and starts it again whenever it ends or panics.
pub fn supervise<F, Fut>(task: &'static str, make: F)
where
    F: Fn() -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    tokio::spawn(async move {
        loop {
            let why = match tokio::spawn(make()).await {
                Ok(()) => "the loop ended".to_string(),
                Err(e) if e.is_panic() => "the loop panicked".to_string(),
                Err(e) => e.to_string(),
            };
            restarted(task, &why);
            tracing::error!(target: "incident", task, why, "incident pipeline task stopped; restarting it");
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        }
    });
}

/// One task's health (for tasks outside the pipeline's list, such as the AI approver).
pub fn task_snapshot(name: &str) -> Value {
    let h = health();
    let t = h.tasks.get(name).cloned().unwrap_or_default();
    json!({"task": name, "last_run_ms": t.last_run_ms, "last_duration_ms": t.last_duration_ms, "runs": t.runs,
           "processed": t.processed, "in_flight": t.in_flight, "last_error": t.last_error,
           "last_error_ms": t.last_error_ms, "restarts": t.restarts})
}

/// The writer channel's fill, set by the writer (queued jobs, capacity).
pub fn writer_fill(len: usize, cap: usize) {
    let mut h = health();
    let t = h.tasks.entry("writer").or_default();
    t.in_flight = len as u64;
    WRITER_CAP.store(cap as u64, Ordering::Relaxed);
}
static WRITER_CAP: AtomicU64 = AtomicU64::new(0);

/// The tasks' health and the watchdog's warnings, for the status API.
pub fn snapshot() -> Value {
    let h = health();
    let tasks: Vec<Value> = TASKS
        .iter()
        .map(|name| {
            let t = h.tasks.get(name).cloned().unwrap_or_default();
            json!({
                "task": name, "last_run_ms": t.last_run_ms, "last_duration_ms": t.last_duration_ms,
                "history": t.history.iter().map(|(at, d)| json!([at, d])).collect::<Vec<_>>(),
                "runs": t.runs, "processed": t.processed, "in_flight": t.in_flight,
                "last_error": t.last_error, "last_error_ms": t.last_error_ms, "restarts": t.restarts,
            })
        })
        .collect();
    let warnings: Vec<Value> =
        h.active.iter().map(|(k, (since, text))| json!({"key": k, "since_ms": since, "text": text})).collect();
    json!({"tasks": tasks, "warnings": warnings, "writer_capacity": WRITER_CAP.load(Ordering::Relaxed),
           "watchdog_sec": WATCHDOG_SEC, "started_ms": h.started_ms})
}

/// What is wrong now: (key, text) per problem.
pub fn problems(s: &State, now: i64) -> Vec<(String, String)> {
    let Some(st) = STORE.get() else { return vec![] };
    let c = &st.conf;
    let mut out = Vec::new();
    let (proc_last, act_last, writer_len, started) = {
        let h = health();
        let last = |n: &str| h.tasks.get(n).map(|t| t.last_run_ms).unwrap_or(0);
        (last("processor"), last("ai"), h.tasks.get("writer").map(|t| t.in_flight).unwrap_or(0), h.started_ms)
    };
    let since = |last: i64| now - if last > 0 { last } else { started };
    if super::processor_on(s) && since(proc_last) > 3 * c.tick_sec as i64 * 1000 {
        out.push((
            "processor_stalled".into(),
            format!("the incident processor has not ticked for {} s (tick {} s)", since(proc_last) / 1000, c.tick_sec),
        ));
    }
    if since(act_last) > AGENT_STALL_MS {
        out.push((
            "agent_stalled".into(),
            format!("the incident agent loop has not run for {} s", since(act_last) / 1000),
        ));
    }
    let cap = WRITER_CAP.load(Ordering::Relaxed);
    if cap > 0 && writer_len * 10 >= cap * 8 {
        out.push(("writer_full".into(), format!("the queue writer has {writer_len} of {cap} events waiting")));
    }
    let db = st.db.lock().unwrap();
    let queued: i64 = db.query_row("SELECT COUNT(*) FROM event_in WHERE dead=0", [], |r| r.get(0)).unwrap_or(0);
    if c.queue_max > 0 && queued * 10 >= c.queue_max * 8 {
        out.push(("queue_full".into(), format!("{queued} events wait in the queue (max {})", c.queue_max)));
    }
    let late = now - (c.agent_timeout_sec as i64) * 1000;
    let mut q = db
        .prepare("SELECT id, incident_id FROM incident_agent_run WHERE status='running' AND started_ms > 0 AND started_ms < ?1")
        .ok();
    if let Some(q) = q.as_mut() {
        for (aid, iid) in
            q.query_map([late], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))).into_iter().flatten().flatten()
        {
            out.push((
                format!("ai_late:{aid}"),
                format!(
                    "incident agent run {aid} (incident #{iid}) runs past incident.agent.timeout_sec ({} s)",
                    c.agent_timeout_sec
                ),
            ));
        }
    }
    out
}

fn notify(s: &State, level: &str, title: String, text: String, key: &str) {
    let _ = crate::notify::emit(
        s,
        crate::notify::Event {
            kind: "incident.pipeline".into(),
            level: level.into(),
            title,
            text,
            link: "incident-pipeline".into(),
            attrs: Default::default(),
            people: Vec::new(),
            key: format!("incident.pipeline:{key}"),
            chat_card_posted: false,
            to: Vec::new(),
        },
    );
}

/// One watchdog pass: raises new problems once, a recovered notice when one clears, and reports
/// dead events that appeared since the last pass. Returns the warnings now active.
pub fn check(s: &State, now: i64) -> Vec<String> {
    let found = problems(s, now);
    let dead: Vec<(i64, String, String)> = STORE
        .get()
        .map(|st| {
            let seen = health().dead_seen;
            let db = st.db.lock().unwrap();
            let mut q = db
                .prepare("SELECT id, source, error FROM event_in WHERE dead=1 AND id > ?1 ORDER BY id LIMIT 20")
                .expect("dead events query");
            q.query_map([seen], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).into_iter().flatten().flatten().collect()
        })
        .unwrap_or_default();
    if let Some(max) = dead.iter().map(|d| d.0).max() {
        health().dead_seen = max;
        let list: Vec<String> = dead.iter().map(|(id, src, e)| format!("#{id} from {src}: {e}")).collect();
        tracing::warn!(target: "incident", count = dead.len(), "new dead events in the incident queue");
        notify(
            s,
            "warning",
            format!("Incident pipeline: {} new dead event(s)", dead.len()),
            format!(
                "Events that failed event.retry.max times; reprocess them on the Incident pipeline page.\n{}",
                list.join("\n")
            ),
            &format!("dead:{max}"),
        );
    }
    let mut h = health();
    let mut raised = Vec::new();
    for (k, text) in &found {
        if !h.active.contains_key(k) {
            h.active.insert(k.clone(), (now, text.clone()));
            raised.push((k.clone(), text.clone()));
        }
    }
    let cleared: Vec<(String, String)> = h
        .active
        .iter()
        .filter(|(k, _)| !found.iter().any(|(f, _)| f == *k))
        .map(|(k, (_, t))| (k.clone(), t.clone()))
        .collect();
    for (k, _) in &cleared {
        h.active.remove(k);
    }
    let active = h.active.keys().cloned().collect();
    drop(h);
    for (k, text) in raised {
        tracing::warn!(target: "incident", key = %k, "{text}");
        notify(s, "warning", format!("Incident pipeline: {text}"), text.clone(), &k);
    }
    for (k, text) in cleared {
        tracing::info!(target: "incident", key = %k, "recovered: {text}");
        notify(s, "info", "Incident pipeline recovered".into(), format!("recovered: {text}"), &format!("{k}:ok"));
    }
    active
}

/// Starts the watchdog.
pub fn spawn_watchdog(s: Arc<State>) {
    supervise("watchdog", move || {
        let s = s.clone();
        async move {
            let mut t = tokio::time::interval(std::time::Duration::from_secs(WATCHDOG_SEC));
            t.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                t.tick().await;
                let s2 = s.clone();
                let _ = tokio::task::spawn_blocking(move || check(&s2, now_ms())).await;
            }
        }
    });
}

#[cfg(test)]
pub(crate) fn reset_for_test() {
    let mut h = health();
    // Only the pipeline's own tasks: other tests' probe tasks run concurrently and keep theirs.
    h.tasks.retain(|name, _| !TASKS.contains(name));
    h.active.clear();
    h.dead_seen = 0;
    h.started_ms = now_ms();
    WRITER_CAP.store(0, Ordering::Relaxed);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[tokio::test]
    async fn a_task_that_panics_or_ends_is_restarted_and_counted() {
        static STARTS: AtomicUsize = AtomicUsize::new(0);
        supervise("probe", || async {
            match STARTS.fetch_add(1, Ordering::SeqCst) {
                0 => panic!("boom"),
                1 => {}
                _ => std::future::pending::<()>().await,
            }
        });
        // Other tests may reset the shared health table, so judge by the starts and the last record.
        for _ in 0..100 {
            if STARTS.load(Ordering::SeqCst) >= 3 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert_eq!(STARTS.load(Ordering::SeqCst), 3, "a panic and an end are both restarted");
        let t = health().tasks.get("probe").cloned();
        let t = t.expect("restarts are recorded");
        assert!(t.restarts >= 1 && t.last_error.contains("restarted: the loop ended"), "{t:?}");
    }
}
