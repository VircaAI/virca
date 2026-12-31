// SPDX-License-Identifier: AGPL-3.0-only

//! ActionFlow (`.flow`) runs on vserv. A flow never runs shell or DB functions itself; it sends
//! ActionBooks to hosts with `book_*` and decides from their results.
//!
//! Refusals, failures and timeouts of a book are values (`s.sent`, `r.ok`), not errors. Script
//! mistakes (unknown book, a run id this run did not start, too many books) fail the STEP.

use std::collections::{BTreeMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use actionbook::{Host, LogLevel, Mode, OutcomeStatus, RunOptions, StepEvent, Value};
use virca_proto::now_ms;

use crate::exec::{self, StartRequest};
use crate::flow_durable::{self, Journal, Rec, Snapshots};
use crate::registry::State;
use crate::repo::{Book, Execution};

const MAX_BOOKS_PER_RUN: usize = 200;
/// sleep(ms) takes milliseconds, as in books; one call sleeps at most 10 minutes.
const MAX_SLEEP_MS: f64 = 600_000.0;
const DEFAULT_WAIT_SEC: f64 = 600.0;
const DEFAULT_FLOW_TIMEOUT_SEC: u64 = 3600;
/// Longest flow run (`@timeout`), and the longest book_wait / book_run wait inside a flow.
pub const MAX_FLOW_TIMEOUT_SEC: u64 = 30 * 86_400;
const RESULT_LIMIT: usize = 256 * 1024;

/// flow.max.concurrent: default and the highest allowed value.
pub const DEFAULT_MAX_FLOWS: usize = 128;
pub const MAX_FLOWS_CEILING: usize = 512;

// Flow runs hold a thread from start to end (the interpreter is synchronous and book_wait blocks),
// so they get their own runtime whose blocking pool is sized to flow.max.concurrent. The API,
// chat, notifications and incidents keep the main runtime's pool to themselves.
static FLOW_POOL: std::sync::OnceLock<(tokio::runtime::Runtime, usize)> = std::sync::OnceLock::new();
static FLOWS_RUNNING: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Sets flow.max.concurrent and builds the flow thread pool. Called once at start; later calls
/// (and runs before it, in tests) use what is there or the default.
pub fn init_pool(max: usize) -> anyhow::Result<()> {
    let max = max.clamp(1, MAX_FLOWS_CEILING);
    if FLOW_POOL.get().is_none() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .max_blocking_threads(max)
            .thread_name("vserv-flow")
            .enable_all()
            .build()?;
        let _ = FLOW_POOL.set((rt, max));
    }
    Ok(())
}

fn pool() -> &'static (tokio::runtime::Runtime, usize) {
    if FLOW_POOL.get().is_none() {
        let _ = init_pool(DEFAULT_MAX_FLOWS);
    }
    FLOW_POOL.get().expect("flow pool")
}

/// How many flow runs are running now, and the limit.
pub fn running() -> (usize, usize) {
    (FLOWS_RUNNING.load(Ordering::SeqCst), pool().1)
}

/// A taken flow slot; dropping it frees the slot.
struct FlowSlot;

impl Drop for FlowSlot {
    fn drop(&mut self) {
        FLOWS_RUNNING.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Takes a slot, or None when flow.max.concurrent runs are already running.
fn take_slot() -> Option<FlowSlot> {
    reserve(&FLOWS_RUNNING, pool().1).then_some(FlowSlot)
}

/// Counts one more run on `n` unless it is already at `max`.
#[allow(deprecated)]
fn reserve(n: &std::sync::atomic::AtomicUsize, max: usize) -> bool {
    n.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |v| (v < max).then_some(v + 1)).is_ok()
}

/// A resumed durable run was admitted before the restart, so it always gets a slot, even over the limit.
fn force_slot() -> FlowSlot {
    FLOWS_RUNNING.fetch_add(1, Ordering::SeqCst);
    FlowSlot
}

/// Runs a flow on the flow pool; the slot is freed when it ends.
fn spawn_flow<F: FnOnce() + Send + 'static>(slot: FlowSlot, f: F) -> tokio::task::JoinHandle<()> {
    pool().0.spawn_blocking(move || {
        let _slot = slot;
        f()
    })
}

fn arg_str(args: &[Value], i: usize) -> String {
    args.get(i).map(|v| v.as_string()).unwrap_or_default()
}

/// Book params must be scalars; they travel to the host as strings.
fn book_params(v: Option<&Value>) -> Result<BTreeMap<String, String>, String> {
    let mut out = BTreeMap::new();
    let Some(v) = v else { return Ok(out) };
    if v.is_null() {
        return Ok(out);
    }
    let Value::Struct(st) = v else { return Err("book params must be a struct".into()) };
    for (k, val) in st.entries() {
        if val.is_array() || val.is_struct() {
            return Err(format!("book param '{k}' must be a string, number or bool"));
        }
        out.insert(k, val.as_string());
    }
    Ok(out)
}

/// The `timeout` option of book_wait / book_run in seconds (default 600), capped at the longest
/// flow run so a wait of days is accepted and an absurd value cannot overflow.
fn opt_timeout(v: Option<&Value>) -> f64 {
    let t = match v {
        Some(Value::Struct(st)) => {
            st.get("timeout").map(|t| t.as_number()).filter(|t| t.is_finite() && *t > 0.0).unwrap_or(DEFAULT_WAIT_SEC)
        }
        // A plain number is the timeout in seconds (book_wait(h, 86400)).
        Some(Value::Number(n)) if n.is_finite() && *n > 0.0 => *n,
        _ => DEFAULT_WAIT_SEC,
    };
    t.min(MAX_FLOW_TIMEOUT_SEC as f64)
}

fn json_capped(v: &serde_json::Value) -> (serde_json::Value, bool) {
    if v.to_string().len() > RESULT_LIMIT {
        (serde_json::Value::Null, true)
    } else {
        (v.clone(), false)
    }
}

/// What a flow run needs from the outside world: books on hosts and the LLM. vserv's own
/// implementation is [`LiveExt`]; tests use a fake.
pub(crate) trait FlowExt: Send + Sync {
    /// Starts a book; the answer is book_start's struct as JSON. `fw_call` is the flow's call index.
    fn book_start(
        &self,
        host: &str,
        book: &str,
        params: BTreeMap<String, String>,
        version: Option<i64>,
        fw_call: i64,
    ) -> Result<serde_json::Value, String>;
    /// The book run this flow run already started at call `fw_call` (book_start's struct), if any.
    fn adopt(&self, fw_call: i64) -> Option<serde_json::Value>;
    /// Waits up to `slice` for a book run; returns its result struct and whether it has ended.
    fn book_wait(&self, br_exid: &str, slice: Duration) -> Result<(serde_json::Value, bool), String>;
    fn book_status(&self, br_exid: &str) -> Result<serde_json::Value, String>;
    fn book_cancel(&self, br_exid: &str) -> Result<bool, String>;
    fn ai(&self, kind: &str, prompt: &str, opts: &serde_json::Value) -> Result<serde_json::Value, String>;
    /// `llm.max_calls_per_run`.
    fn ai_max(&self) -> i64;
}

/// Books through `exec` and the LLM through `llm`, for one flow run.
pub(crate) struct LiveExt {
    state: Arc<State>,
    rt: tokio::runtime::Handle,
    fw_exid: String,
    requester: String,
}

impl LiveExt {
    fn book_result(&self, e: &Execution) -> serde_json::Value {
        let reports: Vec<serde_json::Value> = exec::events(&self.state, &e.br_exid)
            .into_iter()
            .filter(|ev| ev["kind"] == "report")
            .map(|ev| serde_json::json!({"step": ev["step"], "data": ev["data"]}))
            .collect();
        let (reports, reports_truncated) = json_capped(&serde_json::Value::Array(reports));
        serde_json::json!({
            "br_exid": e.br_exid, "vid": e.host_id, "hostname": e.hostname, "oid": e.host_id, "oname": e.hostname, "book": e.book,
            "status": e.status, "ok": e.status == "completed",
            "reports": if reports.is_null() { serde_json::json!([]) } else { reports },
            "reports_truncated": reports_truncated,
            "err_code": e.err_code, "err_msg": e.err_msg,
            "started_at": e.started_ms, "ended_at": e.ended_ms,
        })
    }
}

impl FlowExt for LiveExt {
    fn book_start(
        &self,
        host: &str,
        book: &str,
        params: BTreeMap<String, String>,
        version: Option<i64>,
        fw_call: i64,
    ) -> Result<serde_json::Value, String> {
        if self.state.store.book("book", book, version).map_err(|e| e.to_string())?.is_none() {
            return Err(format!("no ActionBook {book}"));
        }
        let r = self
            .rt
            .block_on(exec::start(
                &self.state,
                StartRequest {
                    host,
                    book,
                    params,
                    requester: &self.requester,
                    fw_exid: &self.fw_exid,
                    version,
                    fw_call,
                },
            ))
            .map_err(|e| e.to_string())?;
        Ok(serde_json::json!({
            "br_exid": r.br_exid, "vid": r.host_id, "hostname": r.hostname, "oid": r.host_id, "oname": r.hostname, "book": r.book, "sent": r.sent,
            "status": r.status, "err_code": r.err_code, "err_msg": r.err_msg,
        }))
    }

    fn adopt(&self, fw_call: i64) -> Option<serde_json::Value> {
        let e = self.state.store.execution_by_fw_call(&self.fw_exid, fw_call).ok().flatten()?;
        Some(serde_json::json!({
            "br_exid": e.br_exid, "vid": e.host_id, "hostname": e.hostname, "oid": e.host_id, "oname": e.hostname, "book": e.book,
            "sent": e.status != "rejected", "status": e.status, "err_code": e.err_code, "err_msg": e.err_msg,
        }))
    }

    fn book_wait(&self, br_exid: &str, slice: Duration) -> Result<(serde_json::Value, bool), String> {
        let e = self
            .rt
            .block_on(exec::wait(&self.state, br_exid, slice))
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("no run {br_exid}"))?;
        let done = !matches!(e.status.as_str(), "sent" | "running");
        Ok((self.book_result(&e), done))
    }

    fn book_status(&self, br_exid: &str) -> Result<serde_json::Value, String> {
        let e = self.state.store.execution(br_exid).map_err(|e| e.to_string())?;
        e.map(|e| self.book_result(&e)).ok_or_else(|| format!("no run {br_exid}"))
    }

    fn book_cancel(&self, br_exid: &str) -> Result<bool, String> {
        self.rt.block_on(exec::cancel(&self.state, br_exid, &self.requester)).map_err(|e| e.to_string())
    }

    /// ai_ask / ai_struct: the same LLM settings as books on hosts. Without an API key this fails
    /// with "ai not configured". Runs on the flow's blocking thread.
    fn ai(&self, kind: &str, prompt: &str, opts: &serde_json::Value) -> Result<serde_json::Value, String> {
        match self.rt.block_on(crate::ai::complete(&self.state, kind, prompt, opts, "flow", &self.fw_exid, "system")) {
            Ok((value, usage)) => {
                crate::ai::trace_store::audit_ai_call(
                    &self.state,
                    "system",
                    &format!("flow ai_{kind}"),
                    &self.fw_exid,
                    usage["provider"].as_str().unwrap_or(""),
                    usage["model"].as_str().unwrap_or(""),
                    usage["input_tokens"].as_u64().unwrap_or(0),
                    usage["output_tokens"].as_u64().unwrap_or(0),
                    usage["cost_micros"].as_u64().unwrap_or(0),
                    "",
                );
                Ok(value)
            }
            Err(e) => {
                self.state.store.audit(
                    "system",
                    "ai.call_failed",
                    &self.fw_exid,
                    &format!("flow ai_{kind}: {e}"),
                    now_ms(),
                );
                Err(e)
            }
        }
    }

    fn ai_max(&self) -> i64 {
        crate::llm::max_calls_per_run(&self.state)
    }
}

struct FlowHost {
    ext: Arc<dyn FlowExt>,
    fw_exid: String,
    params: BTreeMap<String, String>,
    cancel: Arc<AtomicBool>,
    started: Mutex<HashSet<String>>,
    /// ActionBook versions fixed by an approval; `None` when the run needed no approval.
    pins: Option<BTreeMap<String, i64>>,
    /// The hosts the run was decided (and approved) for: its `hosts` params, as vids and
    /// hostnames. book_start/book_run on any other host is refused. `None`: unrestricted (tests).
    allowed: Option<std::collections::BTreeSet<String>>,
    /// `report(...)` calls of the flow, in order: the run's structured result.
    reports: Mutex<Vec<serde_json::Value>>,
    meter: Mutex<virca_proto::limits::LogMeter>,
    log: Mutex<Option<Box<dyn crate::runlog::LineSink>>>,
    /// The STEP running now, so book_start lines say which step called the book.
    step: Mutex<String>,
    /// ai_* calls made so far, checked against `llm.max_calls_per_run`.
    ai_calls: Mutex<i64>,
    /// Host calls (durable runs only; otherwise it just counts).
    journal: Mutex<Journal>,
    snapshots: Mutex<Snapshots>,
    /// A resumed durable run is replaying its journal: log lines are already in the run log.
    replaying: AtomicBool,
    /// Replay found a difference: the run stops and fails with this error.
    mismatch: Mutex<Option<String>>,
    /// The running STEP's `timeout` deadline: book_wait/book_run/sleep stop there (books keep
    /// running). Not journaled: a resumed STEP's timeout counts again from resume.
    step_deadline: Mutex<Option<Instant>>,
}

/// book_start's checked arguments: host, book, params and the pinned version.
type StartArgs = (String, String, BTreeMap<String, String>, Option<i64>);

/// What a resumed run starts from: script, typed params, journal, snapshots and pins.
type Resume = (actionbook::Script, Value, Journal, Snapshots, Option<BTreeMap<String, i64>>);

fn args_json(args: &[Value]) -> serde_json::Value {
    serde_json::Value::Array(args.iter().map(Value::to_json).collect())
}

impl FlowHost {
    #[allow(clippy::too_many_arguments)]
    fn new(
        ext: Arc<dyn FlowExt>,
        fw_exid: &str,
        params: BTreeMap<String, String>,
        cancel: Arc<AtomicBool>,
        pins: Option<BTreeMap<String, i64>>,
        allowed: Option<std::collections::BTreeSet<String>>,
        limits: virca_proto::limits::LogLimits,
        log: Option<Box<dyn crate::runlog::LineSink>>,
        journal: Journal,
        snapshots: Snapshots,
        replaying: bool,
    ) -> Self {
        FlowHost {
            ext,
            fw_exid: fw_exid.to_string(),
            params,
            cancel,
            started: Mutex::new(HashSet::new()),
            pins,
            allowed,
            reports: Mutex::new(Vec::new()),
            meter: Mutex::new(virca_proto::limits::LogMeter::new(limits)),
            log: Mutex::new(log),
            step: Mutex::new(String::new()),
            ai_calls: Mutex::new(0),
            journal: Mutex::new(journal),
            snapshots: Mutex::new(snapshots),
            replaying: AtomicBool::new(replaying),
            mismatch: Mutex::new(None),
            step_deadline: Mutex::new(None),
        }
    }

    fn write_log(&self, kind: &str, step: Option<&str>, text: &str) {
        if self.replaying.load(Ordering::Relaxed) {
            return;
        }
        if let Some(f) = self.log.lock().unwrap().as_ref() {
            f.line(&serde_json::json!({"time_ms": now_ms(), "kind": kind, "step": step.unwrap_or(""), "text": text}));
        }
    }

    /// Replay is over: from here on the run is live again and logs as usual.
    fn go_live(&self, call: usize) {
        if self.replaying.swap(false, Ordering::Relaxed) {
            self.write_log("runtime", None, &format!("resumed after vserv restart at call {call}"));
        }
    }

    /// Stops the run because replay went wrong (or its journal cannot be written).
    fn abort(&self, why: String) -> String {
        tracing::warn!(target: "flow", fw_exid = %self.fw_exid, "{why}");
        self.mismatch.lock().unwrap().get_or_insert(why.clone());
        self.cancel.store(true, Ordering::Relaxed);
        why
    }

    fn jwrite(&self, i: usize, name: &str, args: &str, phase: &str, extra: serde_json::Value) -> Result<(), String> {
        self.journal.lock().unwrap().write(i, name, args, phase, extra).map_err(|e| self.abort(e))
    }

    fn owned_br_exid(&self, args: &[Value]) -> Result<String, String> {
        // The handle book_start returns is a struct with br_exid; a bare br_exid string works too.
        let br_exid = match args.first() {
            Some(Value::Struct(st)) => st.get("br_exid").map(|v| v.as_string()).unwrap_or_default(),
            _ => arg_str(args, 0),
        };
        if !self.started.lock().unwrap().contains(&br_exid) {
            return Err(format!("{br_exid} was not started by this run"));
        }
        Ok(br_exid)
    }

    /// Checks book_start's arguments; returns host, book, params and the pinned version.
    fn start_args(&self, args: &[Value]) -> Result<StartArgs, String> {
        let host = arg_str(args, 0);
        let book = arg_str(args, 1);
        if host.is_empty() || book.is_empty() {
            return Err("book_start(host, \"book\", params?) needs a host and a book".into());
        }
        if self.started.lock().unwrap().len() >= MAX_BOOKS_PER_RUN {
            return Err(format!("more than {MAX_BOOKS_PER_RUN} books in one run"));
        }
        if let Some(allowed) = &self.allowed {
            if !allowed.contains(&host) {
                return Err(format!(
                    "{host} is not among the hosts this run was started for (its hosts params); a flow may only run books on those"
                ));
            }
        }
        let params = book_params(args.get(2))?;
        let version = match &self.pins {
            None => None,
            Some(pins) => {
                Some(*pins.get(&book).ok_or_else(|| format!("ActionBook {book} was not part of the approved run"))?)
            }
        };
        Ok((host, book, params, version))
    }

    /// One journaled host call. A call the journal already finished returns its recorded result;
    /// otherwise `live` runs (with what the journal has of it) and its result is recorded.
    fn journaled(
        &self,
        name: &str,
        args: &[Value],
        live: impl FnOnce(usize, &str, Option<&Rec>) -> Result<serde_json::Value, String>,
    ) -> Result<Value, String> {
        if let Some(why) = self.mismatch.lock().unwrap().clone() {
            return Err(why);
        }
        let hash = flow_durable::args_hash(name, &args_json(args));
        let begun = self.journal.lock().unwrap().begin(name, &hash);
        let (i, rec) = begun.map_err(|e| self.abort(e))?;
        if let Some(done) = rec.as_ref().and_then(|r| r.done.clone()) {
            return done.map(|j| Value::from_json(&j));
        }
        self.go_live(i);
        let r = live(i, &hash, rec.as_ref());
        if r.is_err() && self.step_expired() {
            // Cut short by the STEP timeout = left open so a resumed run waits for it again.
            return r.map(|j| Value::from_json(&j));
        }
        let extra = match &r {
            Ok(j) => serde_json::json!({"ok": j}),
            Err(e) => serde_json::json!({"err": e}),
        };
        self.jwrite(i, name, &hash, "done", extra)?;
        r.map(|j| Value::from_json(&j))
    }

    /// book_start's first half, journaled in two phases: the intent before vserv starts the book,
    /// and the answer after. An intent without an answer adopts the book run started for this call.
    fn start_phase(
        &self,
        i: usize,
        name: &str,
        hash: &str,
        rec: Option<&Rec>,
        args: &[Value],
    ) -> Result<serde_json::Value, String> {
        if let Some(s) = rec.and_then(|r| r.start.clone()) {
            return Ok(s);
        }
        let (host, book, params, version) = self.start_args(args)?;
        let adopted = if rec.is_some_and(|r| r.intent) { self.ext.adopt(i as i64) } else { None };
        let s = match adopted {
            Some(s) => s,
            None => {
                if !rec.is_some_and(|r| r.intent) {
                    self.jwrite(i, name, hash, "intent", serde_json::json!({}))?;
                }
                self.ext.book_start(&host, &book, params, version, i as i64)?
            }
        };
        if name == "book_run" {
            self.jwrite(i, name, hash, "started", serde_json::json!({"start": s}))?;
        }
        let step = self.step.lock().unwrap().clone();
        let step = Some(step.as_str()).filter(|x| !x.is_empty());
        self.write_log(
            "book_start",
            step,
            &format!(
                "{book} on {} -> {} (br_exid {})",
                s["hostname"].as_str().unwrap_or(""),
                s["status"].as_str().unwrap_or(""),
                s["br_exid"].as_str().unwrap_or("")
            ),
        );
        Ok(s)
    }

    /// Waits for a book run until `timeout_sec` from now, or until the deadline the journal recorded
    /// (a resumed wait waits only what is left).
    fn wait_phase(
        &self,
        i: usize,
        name: &str,
        hash: &str,
        rec: Option<&Rec>,
        br_exid: &str,
        timeout_sec: f64,
    ) -> Result<serde_json::Value, String> {
        let deadline = match rec.and_then(|r| r.deadline_ms) {
            Some(d) => d,
            None => {
                let d = now_ms() + (timeout_sec * 1000.0) as i64;
                self.jwrite(i, name, hash, "wait", serde_json::json!({"deadline_ms": d}))?;
                d
            }
        };
        loop {
            let left = Duration::from_millis((deadline - now_ms()).max(0) as u64);
            let (res, done) = self.ext.book_wait(br_exid, left.min(Duration::from_millis(500)))?;
            if done || left.is_zero() || self.cancelled() {
                return Ok(res);
            }
            if self.step_expired() {
                return Err("step_timeout".into());
            }
        }
    }

    /// Starts a new log-cap window when the hour is over; the closed window's note goes to the log.
    fn roll_meter(&self) {
        let note = self.meter.lock().unwrap().roll(now_ms());
        if let Some(n) = note {
            self.write_log("runtime", None, &n);
        }
    }

    fn step_expired(&self) -> bool {
        self.step_deadline.lock().unwrap().is_some_and(|d| Instant::now() >= d)
    }

    fn remember_started(&self, v: &Value) {
        let br_exid = v.get_field("br_exid").as_string();
        if !br_exid.is_empty() {
            self.started.lock().unwrap().insert(br_exid);
        }
    }
}

impl Host for FlowHost {
    fn ai(&self, kind: &str, prompt: &str, opts: &Value) -> Result<Value, String> {
        let max = self.ext.ai_max();
        {
            let mut n = self.ai_calls.lock().unwrap();
            if *n >= max {
                return Err(format!("more than {max} AI calls in one run (llm.max_calls_per_run)"));
            }
            *n += 1;
        }
        let args = [Value::str(prompt.to_string()), opts.clone()];
        self.journaled(&format!("ai_{kind}"), &args, |_, _, _| self.ext.ai(kind, prompt, &opts.to_json()))
    }

    fn param(&self, key: &str) -> Option<String> {
        self.params.get(key).cloned()
    }

    fn report(&self, step: &str, data: &Value) {
        let j = data.to_json();
        self.roll_meter();
        if !self.meter.lock().unwrap().report(j.to_string().len()) {
            return;
        }
        self.write_log("report", Some(step), &j.to_string());
        self.reports.lock().unwrap().push(serde_json::json!({"step": step, "data": j}));
    }

    fn log(&self, level: LogLevel, step: Option<&str>, msg: &str) {
        let k = match level {
            LogLevel::Log => "log",
            LogLevel::Info => "info",
            LogLevel::Warn => "warn",
            LogLevel::Fatal => "fatal",
            LogLevel::Runtime => "runtime",
        };
        if level == LogLevel::Runtime && !self.replaying.load(Ordering::Relaxed) {
            tracing::warn!(target: "flow", fw_exid = %self.fw_exid, step = step.unwrap_or(""), "runtime: {msg}");
        }
        self.roll_meter();
        let Some(msg) = self.meter.lock().unwrap().log_line(msg) else { return };
        self.write_log(k, step, &msg);
    }

    fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }

    fn run_id(&self) -> String {
        self.fw_exid.clone()
    }

    fn step_deadline(&self, deadline: Option<Instant>) {
        *self.step_deadline.lock().unwrap() = deadline;
    }

    fn step_event(&self, step: &str, event: &StepEvent) {
        match event {
            StepEvent::Start => *self.step.lock().unwrap() = step.to_string(),
            StepEvent::End { .. } => self.step.lock().unwrap().clear(),
            _ => {}
        }
        let text = match event {
            StepEvent::Start => "start".to_string(),
            StepEvent::End { ok, message } => format!("{} {message}", if *ok { "ok" } else { "failed" }),
            StepEvent::RollbackStart => "rollback start".into(),
            StepEvent::RollbackEnd => "rollback end".into(),
        };
        self.write_log("step", Some(step), &text);
    }

    fn wants_snapshots(&self) -> bool {
        self.snapshots.lock().unwrap().durable()
    }

    fn snapshot(&self, step: Option<&str>, vars: &Value) {
        if self.mismatch.lock().unwrap().is_some() {
            return;
        }
        let call = self.journal.lock().unwrap().calls();
        let r = self.snapshots.lock().unwrap().take(step, call, &vars.to_json(), now_ms());
        if let Err(e) = r {
            self.abort(e);
        }
    }

    fn call_host_fn(&self, name: &str, args: Vec<Value>) -> Option<Result<Value, String>> {
        let r = match name {
            "book_start" => self.start_args(&args).and_then(|_| {
                self.journaled(name, &args, |i, h, rec| self.start_phase(i, name, h, rec, &args)).inspect(|v| self.remember_started(v))
            }),
            "book_wait" => self.owned_br_exid(&args).and_then(|br_exid| {
                let t = opt_timeout(args.get(1));
                self.journaled(name, &args, |i, h, rec| self.wait_phase(i, name, h, rec, &br_exid, t))
            }),
            "book_run" => self.start_args(&args).and_then(|_| {
                self.journaled(name, &args, |i, h, rec| {
                    let s = self.start_phase(i, name, h, rec, &args)?;
                    let br_exid = s["br_exid"].as_str().unwrap_or("").to_string();
                    if br_exid.is_empty() {
                        // Refused before sending: report it in BookResult shape.
                        return Ok(serde_json::json!({
                            "br_exid": "", "vid": s["vid"], "hostname": s["hostname"], "oid": s["oid"], "oname": s["oname"],
                            "book": s["book"], "status": s["status"], "ok": false,
                            "reports": [], "reports_truncated": false,
                            "err_code": s["err_code"], "err_msg": s["err_msg"],
                            "started_at": 0, "ended_at": 0,
                        }));
                    }
                    self.started.lock().unwrap().insert(br_exid.clone());
                    self.wait_phase(i, name, h, rec, &br_exid, opt_timeout(args.get(3)))
                })
                .inspect(|v| self.remember_started(v))
            }),
            "book_status" => self
                .owned_br_exid(&args)
                .and_then(|br_exid| self.journaled(name, &args, |_, _, _| self.ext.book_status(&br_exid))),
            "book_cancel" => self.owned_br_exid(&args).and_then(|br_exid| {
                self.journaled(name, &args, |_, _, _| self.ext.book_cancel(&br_exid).map(serde_json::Value::Bool))
            }),
            "sleep" => {
                let ms = args.first().map(|v| v.as_number()).unwrap_or(0.0).clamp(0.0, MAX_SLEEP_MS);
                // The wake-up time is journaled, so a resumed sleep waits only what is left.
                let sleep_until = |deadline: i64| {
                    while now_ms() < deadline && !self.cancelled() && !self.step_expired() {
                        let left = (deadline - now_ms()).max(0) as u64;
                        std::thread::sleep(Duration::from_millis(left.min(200)));
                    }
                };
                self.journaled(name, &args, |i, h, rec| {
                    let deadline = match rec.and_then(|r| r.deadline_ms) {
                        Some(d) => d,
                        None => {
                            let d = now_ms() + ms as i64;
                            self.jwrite(i, name, h, "wait", serde_json::json!({"deadline_ms": d}))?;
                            d
                        }
                    };
                    sleep_until(deadline);
                    if self.step_expired() {
                        return Err("step_timeout".into());
                    }
                    Ok(serde_json::Value::Null)
                })
            }
            "now" => self.journaled(name, &args, |_, _, _| Ok(serde_json::json!(now_ms()))),
            "now_sec" => self.journaled(name, &args, |_, _, _| Ok(serde_json::json!(now_ms() / 1000))),
            _ => return None,
        };
        Some(r)
    }
}

fn typed_params(flow: &actionbook::Script, raw: &BTreeMap<String, String>) -> Result<Value, String> {
    let st = actionbook::Struct::new();
    for p in &flow.header().params {
        let v = raw.get(&p.name).cloned().or_else(|| p.default.clone());
        let Some(v) = v else {
            if p.required {
                return Err(format!("param {} is required", p.name));
            }
            continue;
        };
        if !p.choices.is_empty() && !p.choices.iter().any(|c| c == &v) {
            return Err(format!("param {} must be one of {}", p.name, p.choices.join(", ")));
        }
        let val = match p.ty.as_str() {
            "number" | "duration" => {
                let n: f64 = v.parse().map_err(|_| format!("param {} must be a number", p.name))?;
                if p.min.is_some_and(|m| n < m) || p.max.is_some_and(|m| n > m) {
                    return Err(format!("param {} is out of range", p.name));
                }
                Value::Number(n)
            }
            "bool" => match v.as_str() {
                "true" | "1" | "yes" => Value::Bool(true),
                "false" | "0" | "no" => Value::Bool(false),
                _ => return Err(format!("param {} must be a boolean (true/false)", p.name)),
            },
            "hosts" => Value::array(
                v.split(',').map(str::trim).filter(|s| !s.is_empty()).map(|s| Value::str(s.to_string())).collect(),
            ),
            _ => Value::str(v),
        };
        st.set(&p.name, val);
    }
    for (k, v) in raw {
        if !st.contains(k) {
            st.set(k, Value::str(v.clone()));
        }
    }
    Ok(Value::Struct(st))
}

/// Latest version of every ActionBook the flow references (its dependencies, whether or not a run
/// reaches them).
pub fn dependencies(state: &State, flow: &Book) -> BTreeMap<String, i64> {
    let refs = actionbook::parse(&flow.content).map(|sc| sc.book_refs()).unwrap_or_default();
    refs.into_iter().filter_map(|r| state.store.book("book", &r, None).ok().flatten().map(|b| (r, b.version))).collect()
}

/// Hashes of deployed/approved function definitions called by ActionBooks referenced by `flow`,
/// keyed by `os/file:fn_name` across currently deployed files so function edits invalidate flow approvals.
pub fn function_dependencies(state: &State, flow: &Book) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let refs = actionbook::parse(&flow.content).map(|sc| sc.book_refs()).unwrap_or_default();
    let mut called = std::collections::BTreeSet::new();
    let mut imports = std::collections::BTreeSet::new();
    for r in refs {
        if let Ok(Some(b)) = state.store.book("book", &r, None) {
            if let Ok(sc) = actionbook::parse(&b.content) {
                imports.extend(sc.imports());
                called.extend(sc.called_functions());
            }
        }
    }
    if called.is_empty() || imports.is_empty() {
        return out;
    }
    if let Ok(deps) = state.store.deployments(None, None) {
        for d in deps {
            if !imports.contains(&d.name) {
                continue;
            }
            if let Ok(Some(ff)) = state.store.function_file(&d.name, &d.os, Some(d.version)) {
                for (fn_name, h) in crate::requests::function_hashes(&ff.content) {
                    if called.contains(&fn_name) {
                        out.insert(format!("{}:{}/{}@{fn_name}", d.action_group, d.os, d.name), h);
                    }
                }
            }
        }
    }
    out
}

pub fn full_dependencies(state: &State, flow: &Book) -> serde_json::Value {
    serde_json::json!({
        "books": dependencies(state, flow),
        "functions": function_dependencies(state, flow),
    })
}

/// The flow's severity from the books it references now (at least the stored value).
pub fn live_severity(state: &State, flow: &Book) -> crate::content::LiveSeverity {
    crate::content::live_flow_severity(state, flow)
}

/// The flow declares `@durable = true`.
pub fn is_durable(flow: &Book) -> bool {
    actionbook::parse(&flow.content).is_ok_and(|sc| sc.header().durable)
}

/// Names of the flow's params of type `hosts`.
pub fn host_params(flow: &Book) -> Vec<String> {
    actionbook::parse(&flow.content)
        .map(|sc| sc.header().params.iter().filter(|p| p.ty == "hosts").map(|p| p.name.clone()).collect())
        .unwrap_or_default()
}

/// The hosts a run's `hosts` params name (vids, as normalized when it was requested).
pub fn param_hosts(flow: &Book, params: &BTreeMap<String, String>) -> Vec<String> {
    host_params(flow)
        .iter()
        .filter_map(|n| params.get(n))
        .flat_map(|v| v.split(',').map(str::trim).filter(|x| !x.is_empty()).map(String::from).collect::<Vec<_>>())
        .collect()
}

/// [`param_hosts`] as both vids and hostnames, for checking book_start's host argument.
fn allowed_hosts(state: &State, flow: &Book, params: &BTreeMap<String, String>) -> std::collections::BTreeSet<String> {
    let mut out = std::collections::BTreeSet::new();
    for v in param_hosts(flow, params) {
        if let Ok(Some(h)) = crate::exec::resolve_host(state, &v) {
            out.insert(h.hostname.clone());
            out.insert(h.virca_id.clone());
        }
        out.insert(v);
    }
    out
}

/// Rewrites every `hosts` param (including declared defaults when omitted) to virca ids (vid).
/// Entries may be a vid, a hostname or a condition such as `group:web&tag:prod`; they are fixed
/// when the run is requested, so an approver sees the exact hosts. Unknown hosts and empty matches are refused.
pub fn normalize_hosts(state: &State, flow: &Book, params: &mut BTreeMap<String, String>) -> Result<(), String> {
    let Ok(sc) = actionbook::parse(&flow.content) else { return Ok(()) };
    for p in sc.header().params.iter().filter(|p| p.ty == "hosts") {
        let raw = params.get(&p.name).cloned().or_else(|| p.default.clone());
        let Some(raw) = raw.filter(|r| !r.trim().is_empty()) else { continue };
        let hosts = crate::exec::expand_hosts(state, &raw).map_err(|m| format!("param {}: {m}", p.name))?;
        params.insert(p.name.clone(), hosts.into_iter().map(|h| h.virca_id).collect::<Vec<_>>().join(","));
    }
    Ok(())
}

/// Checks the run params against the flow's declared params without starting it.
pub fn check_params(flow: &Book, params: &BTreeMap<String, String>) -> Result<(), String> {
    let script = actionbook::parse(&flow.content).map_err(|d| d[0].to_string())?;
    typed_params(&script, params).map(|_| ())
}

/// Starts a flow run in the background. The flow must be valid and reviewed at its current content.
pub fn start(
    state: Arc<State>,
    flow: Book,
    params: BTreeMap<String, String>,
    requester: &str,
    pins: Option<BTreeMap<String, i64>>,
) -> Result<String, (String, String)> {
    start_linked(state, flow, params, requester, pins, None)
}

/// [`start`] for an approved flow request: the run record and the link from the request's target
/// row commit together before the run is dispatched, so a vserv that stops in between still knows
/// the run.
pub fn start_for_approval(
    state: Arc<State>,
    flow: Book,
    params: BTreeMap<String, String>,
    requester: &str,
    pins: Option<BTreeMap<String, i64>>,
    approval_id: &str,
) -> Result<String, (String, String)> {
    start_linked(state, flow, params, requester, pins, Some(approval_id))
}

fn start_linked(
    state: Arc<State>,
    flow: Book,
    params: BTreeMap<String, String>,
    requester: &str,
    pins: Option<BTreeMap<String, i64>>,
    approval_id: Option<&str>,
) -> Result<String, (String, String)> {
    let script =
        actionbook::parse(&flow.content).map_err(|d| ("invalid".to_string(), d[0].to_string()))?.named(&flow.name);
    if !flow.valid {
        return Err(("invalid".into(), flow.last_error.clone()));
    }
    match state.store.flow_review(&flow.name, &flow.sha256) {
        Ok(Some(_)) => {}
        Ok(None) => return Err(("flow_not_reviewed".into(), "this flow content has no review".into())),
        Err(e) => return Err(("internal".into(), e.to_string())),
    }
    let typed = typed_params(&script, &params).map_err(|m| ("invalid_params".to_string(), m))?;
    // Refused at once, before any run row exists, when flow.max.concurrent runs are running.
    let slot = take_slot().ok_or_else(|| {
        let (n, max) = running();
        (
            "max_flows_exceeded".to_string(),
            format!("VSERV is already running {n} flow runs (flow.max.concurrent = {max})"),
        )
    })?;
    let durable = script.header().durable;
    // At most @concurrency runs of this flow at once (checked with the insert, below).
    let limit = script.header().concurrency_or_default().clamp(1, pool().1 as u64) as usize;
    let fw_exid = crate::ids::new_run_id();
    let params_json = serde_json::to_value(&params).unwrap_or_default();
    let _ = std::fs::create_dir_all(crate::ids::flow_runs_dir(&state.data_dir));
    let (journal, snapshots) = if durable {
        let j = Journal::create(&crate::ids::flow_run_journal(&state.data_dir, &fw_exid), &flow.sha256, &fw_exid)
            .map_err(|e| ("internal".to_string(), e))?;
        let s = Snapshots::open(&crate::ids::flow_run_vars(&state.data_dir, &fw_exid))
            .map_err(|e| ("internal".to_string(), e))?;
        (j, s)
    } else {
        (Journal::off(), Snapshots::off())
    };
    let link = approval_id.map(|approval_id| crate::repo::TargetLink { approval_id, host_id: "" });
    let added = state
        .store
        .add_flow_run_limited(&fw_exid, &flow, &params_json, requester, durable, pins.as_ref(), now_ms(), link, limit)
        .map_err(|e| ("internal".into(), e.to_string()))?;
    if let Err(running) = added {
        // The journal files made for a durable run are not needed.
        if durable {
            let _ = std::fs::remove_file(crate::ids::flow_run_journal(&state.data_dir, &fw_exid));
            let _ = std::fs::remove_file(crate::ids::flow_run_vars(&state.data_dir, &fw_exid));
        }
        return Err(("flow_busy".into(), busy_message(&flow.name, limit, &running)));
    }
    let cancel = Arc::new(AtomicBool::new(false));
    state.flow_cancel.lock().unwrap().insert(fw_exid.clone(), cancel.clone());
    let log = crate::runlog::sink(state.clone(), crate::runlog::RunKind::Flow, &fw_exid);
    let ext = Arc::new(LiveExt {
        state: state.clone(),
        rt: tokio::runtime::Handle::current(),
        fw_exid: fw_exid.clone(),
        requester: requester.to_string(),
    });
    let allowed = Some(allowed_hosts(&state, &flow, &params));
    let host = FlowHost::new(
        ext,
        &fw_exid,
        params,
        cancel,
        pins,
        allowed,
        crate::action_logs::limits(&state),
        log,
        journal,
        snapshots,
        false,
    );
    state.store.audit(requester, "flow.run", &fw_exid, &flow.name, now_ms());
    let timeout = run_timeout(&script);
    spawn_flow(slot, move || run_to_end(state, host, script, typed, timeout, flow.name));
    Ok(fw_exid)
}

/// Runs of `flow` at once (`@concurrency`, default 5).
pub fn concurrency_of(flow: &Book) -> u64 {
    actionbook::parse(&flow.content)
        .map(|sc| sc.header().concurrency_or_default())
        .unwrap_or(actionbook::DEFAULT_FLOW_CONCURRENCY)
}

/// "flow scan allows 1 run at a time (@concurrency = 1); running: run 1767... by kim since
/// 2026-12-31 09:30 UTC". The run ids stay in the text as `run <id>` so screens can link them.
pub fn busy_message(name: &str, limit: usize, running: &[crate::repo::RunningFlowRun]) -> String {
    use chrono::TimeZone;
    let at = |ms: i64| {
        chrono::Utc
            .timestamp_millis_opt(ms)
            .single()
            .map(|t| t.format("%Y-%m-%d %H:%M UTC").to_string())
            .unwrap_or_default()
    };
    let runs: Vec<String> =
        running.iter().map(|r| format!("run {} by {} since {}", r.fw_exid, r.requester, at(r.created_ms))).collect();
    let allows = if limit == 1 { "1 run at a time".to_string() } else { format!("{limit} runs at once") };
    format!("flow {name} allows {allows} (@concurrency = {limit}); running: {}", runs.join(", "))
}

/// The flow's whole-run limit (`@timeout`, default 1 hour, at most 30 days).
fn run_timeout(script: &actionbook::Script) -> Duration {
    Duration::from_secs(script.header().timeout_sec.unwrap_or(DEFAULT_FLOW_TIMEOUT_SEC).min(MAX_FLOW_TIMEOUT_SEC))
}

/// Runs the interpreter on the current (blocking) thread. A replay mismatch overrides the outcome.
fn run_host(host: &FlowHost, script: &actionbook::Script, typed: Value, timeout: Duration) -> (&'static str, String) {
    let catalog = actionbook::FunctionCatalog::new();
    let opts = RunOptions { timeout: Some(timeout), params: Some(typed), ..Default::default() };
    let out = actionbook::run(script, &catalog, Mode::Flow, host, opts);
    if let Some(why) = host.mismatch.lock().unwrap().clone() {
        return ("failed", why);
    }
    // Replay reached the end without a live call: still note the resume once.
    let calls = host.journal.lock().unwrap().calls();
    host.go_live(calls);
    let status = match out.status {
        OutcomeStatus::Ok | OutcomeStatus::Done => "completed",
        OutcomeStatus::Failed => "failed",
        OutcomeStatus::Cancelled => "canceled",
        OutcomeStatus::Timeout => "timeout",
    };
    (status, out.error.unwrap_or_default())
}

fn run_to_end(
    state: Arc<State>,
    host: FlowHost,
    script: actionbook::Script,
    typed: Value,
    timeout: Duration,
    flow_name: String,
) {
    let rid = host.fw_exid.clone();
    let (status, err) = run_host(&host, &script, typed, timeout);
    if let Some(note) = host.meter.lock().unwrap().summary() {
        host.write_log("runtime", None, &note);
    }
    let reports = json_capped(&serde_json::Value::Array(host.reports.lock().unwrap().clone())).0;
    // Waiters read the run's record: without it they have nothing new to see.
    if record_end(&state, &rid, status, &err, &reports) {
        crate::ask::wake_waiters();
        let _ = std::fs::remove_file(crate::ids::flow_run_cancel_mark(&state.data_dir, &rid));
    }
    state.flow_cancel.lock().unwrap().remove(&rid);
    crate::chat::run_finished(&state, &rid, status, &err);
    crate::notify::run_ended(&state, &rid, status, &err);
    if let Some(f) = host.log.lock().unwrap().as_ref() {
        f.line(&serde_json::json!({"time_ms": now_ms(), "kind": "outcome", "level": status, "step": "", "text": err}));
    }
    if status == "completed" {
        tracing::info!(target: "flow", fw_exid = %rid, status, "flow run finished");
    } else {
        tracing::warn!(target: "flow", fw_exid = %rid, flow = %flow_name, status, "flow run did not complete: {err}");
    }
}

/// Records how a flow run ended, trying again when the write fails. False: the record still says
/// the run is open.
fn record_end(state: &State, fw_exid: &str, status: &str, err: &str, reports: &serde_json::Value) -> bool {
    for wait_ms in [100, 500, 0] {
        match state.store.finish_flow_run(fw_exid, status, err, reports, "", now_ms()) {
            Ok(()) => return true,
            Err(e) => tracing::error!(target: "flow", %fw_exid, status, "flow run end not recorded: {e}"),
        }
        std::thread::sleep(Duration::from_millis(wait_ms));
    }
    false
}

/// Ends a run that cannot be resumed.
fn fail_resume(state: &State, fw_exid: &str, err: &str) {
    end_unresumed(state, fw_exid, "failed", err)
}

/// Ends a durable run that is not resumed: failed (it cannot be), or canceled (a cancel was asked
/// before the restart).
fn end_unresumed(state: &State, fw_exid: &str, status: &str, err: &str) {
    tracing::warn!(target: "flow", %fw_exid, status, "durable flow run not resumed: {err}");
    if record_end(state, fw_exid, status, err, &serde_json::Value::Null) {
        crate::ask::wake_waiters();
        let _ = std::fs::remove_file(crate::ids::flow_run_cancel_mark(&state.data_dir, fw_exid));
    }
    crate::chat::run_finished(state, fw_exid, status, err);
    crate::notify::run_ended(state, fw_exid, status, err);
    crate::runlog::append(
        state,
        crate::runlog::RunKind::Flow,
        fw_exid,
        &serde_json::json!({"time_ms": now_ms(), "kind": "outcome", "level": status, "step": "", "text": err}),
    );
}

/// Everything a durable run needs to go on after a restart, or why it cannot.
fn prepare_resume(state: &State, fr: &crate::repo::FlowRun) -> Result<Resume, String> {
    let flow = state
        .store
        .book("flow", &fr.name, Some(fr.version))
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("replay_mismatch: flow {} version {} no longer exists", fr.name, fr.version))?;
    if flow.sha256 != fr.sha256 {
        return Err(format!("replay_mismatch: script changed (run sha256 {}, flow sha256 {})", fr.sha256, flow.sha256));
    }
    let script = actionbook::parse(&flow.content)
        .map_err(|d| format!("replay_mismatch: flow does not parse: {}", d[0]))?
        .named(&flow.name);
    let params: BTreeMap<String, String> = serde_json::from_value(fr.params.clone()).unwrap_or_default();
    let typed = typed_params(&script, &params).map_err(|e| format!("replay_mismatch: params: {e}"))?;
    let journal = Journal::load(&crate::ids::flow_run_journal(&state.data_dir, &fr.fw_exid), &fr.sha256, &fr.fw_exid)?;
    let snapshots = Snapshots::open(&crate::ids::flow_run_vars(&state.data_dir, &fr.fw_exid))?;
    let pins: Option<BTreeMap<String, i64>> = serde_json::from_value(fr.pins.clone()).unwrap_or(None);
    Ok((script, typed, journal, snapshots, pins))
}

/// Resumes one durable flow run with the given book/LLM access. Returns `None` (and ends the run
/// failed) when it cannot be resumed.
fn resume_with(
    state: Arc<State>,
    fr: crate::repo::FlowRun,
    ext: Arc<dyn FlowExt>,
) -> Option<tokio::task::JoinHandle<()>> {
    // Cancelled before vserv stopped: it stays canceled.
    if crate::ids::flow_run_cancel_mark(&state.data_dir, &fr.fw_exid).exists() {
        end_unresumed(&state, &fr.fw_exid, "canceled", "execution cancelled (before vserv restarted)");
        return None;
    }
    let (script, typed, journal, snapshots, pins) = match prepare_resume(&state, &fr) {
        Ok(x) => x,
        Err(e) => {
            fail_resume(&state, &fr.fw_exid, &e);
            return None;
        }
    };
    let now = now_ms();
    // The run keeps its original deadline.
    let left = run_timeout(&script).saturating_sub(Duration::from_millis((now - fr.created_ms).max(0) as u64));
    let cancel = Arc::new(AtomicBool::new(false));
    state.flow_cancel.lock().unwrap().insert(fr.fw_exid.clone(), cancel.clone());
    let log = crate::runlog::sink(state.clone(), crate::runlog::RunKind::Flow, &fr.fw_exid);
    let params: BTreeMap<String, String> = serde_json::from_value(fr.params.clone()).unwrap_or_default();
    let recorded = journal.recorded();
    let allowed =
        state.store.book("flow", &fr.name, Some(fr.version)).ok().flatten().map(|f| allowed_hosts(&state, &f, &params));
    let host = FlowHost::new(
        ext,
        &fr.fw_exid,
        params,
        cancel,
        pins,
        allowed,
        crate::action_logs::limits(&state),
        log,
        journal,
        snapshots,
        true,
    );
    let _ = state.store.set_flow_run_resumed(&fr.fw_exid, now);
    state.store.audit("system", "flow.resume", &fr.fw_exid, &format!("{} (replaying {recorded} calls)", fr.name), now);
    tracing::info!(target: "flow", fw_exid = %fr.fw_exid, flow = %fr.name, calls = recorded, "resuming durable flow run");
    Some(spawn_flow(force_slot(), move || run_to_end(state, host, script, typed, left, fr.name)))
}

/// After a vserv restart: resumes every open durable flow run from its journal (non-durable ones
/// were already ended by `abandon_open_flow_runs`). Returns how many were resumed.
pub fn resume_open(state: &Arc<State>) -> usize {
    let runs = state.store.open_durable_flow_runs().unwrap_or_default();
    let mut n = 0;
    for fr in runs {
        let ext = Arc::new(LiveExt {
            state: state.clone(),
            rt: tokio::runtime::Handle::current(),
            fw_exid: fr.fw_exid.clone(),
            requester: fr.requester.clone(),
        });
        if resume_with(state.clone(), fr, ext).is_some() {
            n += 1;
        }
    }
    n
}

/// Stored variable snapshots of a durable run (newest first); `pick` adds one snapshot's variables.
pub fn snapshots(state: &State, fw_exid: &str, pick: Option<usize>) -> serde_json::Value {
    flow_durable::list_snapshots(&crate::ids::flow_run_vars(&state.data_dir, fw_exid), pick)
}

/// Stops a running flow and cancels the books it started that are still open.
pub async fn cancel(state: &State, fw_exid: &str, by: &str) -> anyhow::Result<bool> {
    let Some(flag) = state.flow_cancel.lock().unwrap().get(fw_exid).cloned() else { return Ok(false) };
    flag.store(true, Ordering::Relaxed);
    // A durable run could be resumed after a restart before its end is written: the mark keeps
    // it canceled.
    if state.store.flow_run(fw_exid)?.is_some_and(|r| r.durable) {
        std::fs::write(crate::ids::flow_run_cancel_mark(&state.data_dir, fw_exid), by)?;
    }
    for e in state.store.executions(Some(fw_exid), 1000)? {
        if matches!(e.status.as_str(), "sent" | "running") {
            exec::cancel(state, &e.br_exid, by).await?;
        }
    }
    state.store.audit(by, "flow.cancel", fw_exid, "", now_ms());
    Ok(true)
}

pub fn log(state: &State, fw_exid: &str) -> Vec<serde_json::Value> {
    crate::runlog::lines(state, crate::runlog::RunKind::Flow, fw_exid)
}

#[cfg(test)]
mod pool_tests {
    use super::*;

    #[test]
    fn reserve_stops_at_the_limit_and_frees() {
        let n = std::sync::atomic::AtomicUsize::new(0);
        assert!(reserve(&n, 2) && reserve(&n, 2));
        assert!(!reserve(&n, 2), "the third run is refused");
        n.fetch_sub(1, Ordering::SeqCst);
        assert!(reserve(&n, 2), "a freed slot is used again");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn flows_run_on_their_own_pool() {
        let (tx, rx) = std::sync::mpsc::channel();
        spawn_flow(force_slot(), move || tx.send(std::thread::current().name().unwrap_or("").to_string()).unwrap())
            .await
            .unwrap();
        assert_eq!(rx.recv().unwrap(), "vserv-flow");
    }
}

#[cfg(test)]
mod host_builtin_tests {
    use super::*;

    /// Every built-in actionbook hands to the embedder in flows is provided here
    /// (actionbook/tests/coverage.rs checks the interpreter does the rest).
    #[tokio::test(flavor = "multi_thread")]
    async fn vserv_provides_every_host_builtin_of_flows() {
        let state = Arc::new(State::for_test());
        let ext = Arc::new(LiveExt {
            state: state.clone(),
            rt: tokio::runtime::Handle::current(),
            fw_exid: "t".into(),
            requester: "admin".into(),
        });
        let host = FlowHost::new(
            ext,
            "t",
            BTreeMap::new(),
            Arc::default(),
            None,
            None,
            Default::default(),
            None,
            Journal::off(),
            Snapshots::off(),
            false,
        );
        tokio::task::spawn_blocking(move || {
            for name in actionbook::host_builtins(actionbook::Mode::Flow) {
                match name {
                    // Default Host::ai answers exactly "ai not configured"; ours names the setting.
                    "ai_ask" | "ai_struct" => {
                        let e = host.ai("ask", "q", &Value::Null).unwrap_err();
                        assert!(e.starts_with("ai not configured: ") && e.contains("VPILOT console"), "{name}: {e}");
                    }
                    _ => {
                        let args = vec![Value::str("nohost"), Value::str("nobook")];
                        assert!(host.call_host_fn(name, args).is_some(), "{name} is not provided by vserv");
                    }
                }
            }
        })
        .await
        .unwrap();
    }
}

#[cfg(test)]
mod durable_tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    /// Book runs a fake executor knows: br_exid -> (book, fw_call).
    type Runs = Arc<Mutex<BTreeMap<String, (String, i64)>>>;

    /// Books and AI without hosts. Books in `hold` keep running; `crash_on_wait` panics in
    /// book_wait (a vserv that dies mid-wait: nothing after it reaches the journal).
    #[derive(Default)]
    struct FakeExt {
        runs: Runs,
        starts: Mutex<Vec<String>>,
        hold: Mutex<HashSet<String>>,
        crash_on_wait: AtomicBool,
        waiting: AtomicBool,
        ai_calls: AtomicUsize,
    }

    impl FakeExt {
        fn with_runs(runs: Runs) -> Self {
            FakeExt { runs, ..Default::default() }
        }
        fn start_json(br_exid: &str, book: &str) -> serde_json::Value {
            serde_json::json!({"br_exid": br_exid, "vid": "v1", "hostname": "web", "oid": "v1", "oname": "web", "book": book,
                               "sent": true, "status": "sent", "err_code": "", "err_msg": ""})
        }
    }

    impl FlowExt for FakeExt {
        fn book_start(
            &self,
            _: &str,
            book: &str,
            _: BTreeMap<String, String>,
            _: Option<i64>,
            fw_call: i64,
        ) -> Result<serde_json::Value, String> {
            self.starts.lock().unwrap().push(book.to_string());
            let mut runs = self.runs.lock().unwrap();
            let br = format!("br{}", runs.len() + 1);
            runs.insert(br.clone(), (book.to_string(), fw_call));
            Ok(Self::start_json(&br, book))
        }
        fn adopt(&self, fw_call: i64) -> Option<serde_json::Value> {
            let runs = self.runs.lock().unwrap();
            runs.iter().find(|(_, (_, c))| *c == fw_call).map(|(br, (book, _))| Self::start_json(br, book))
        }
        fn book_wait(&self, br_exid: &str, slice: Duration) -> Result<(serde_json::Value, bool), String> {
            let book = self.runs.lock().unwrap().get(br_exid).map(|r| r.0.clone()).ok_or("no run")?;
            if self.hold.lock().unwrap().contains(&book) {
                self.waiting.store(true, Ordering::SeqCst);
                if self.crash_on_wait.load(Ordering::SeqCst) {
                    panic!("simulated vserv crash");
                }
                std::thread::sleep(slice);
                return Ok((
                    serde_json::json!({"br_exid": br_exid, "book": book, "ok": false, "status": "running"}),
                    false,
                ));
            }
            Ok((serde_json::json!({"br_exid": br_exid, "book": book, "ok": true, "status": "completed"}), true))
        }
        fn book_status(&self, br_exid: &str) -> Result<serde_json::Value, String> {
            Ok(serde_json::json!({"br_exid": br_exid, "status": "completed"}))
        }
        fn book_cancel(&self, _: &str) -> Result<bool, String> {
            Ok(true)
        }
        fn ai(&self, _: &str, prompt: &str, _: &serde_json::Value) -> Result<serde_json::Value, String> {
            self.ai_calls.fetch_add(1, Ordering::SeqCst);
            Ok(serde_json::json!(format!("answer to {prompt}")))
        }
        fn ai_max(&self) -> i64 {
            10
        }
    }

    struct Files {
        dir: std::path::PathBuf,
    }

    impl Files {
        fn new() -> Self {
            let dir = std::env::temp_dir().join(format!("vserv-flowdur-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&dir).unwrap();
            Files { dir }
        }
        fn journal(&self) -> std::path::PathBuf {
            self.dir.join("f.journal.jsonl")
        }
        fn vars(&self) -> std::path::PathBuf {
            self.dir.join("f.vars.jsonl")
        }
        fn log(&self) -> std::path::PathBuf {
            self.dir.join("f.jsonl")
        }
        fn log_text(&self) -> String {
            std::fs::read_to_string(self.log()).unwrap_or_default()
        }
        /// A host for the flow run: a new journal, or the existing one when `resume`.
        fn host(&self, ext: Arc<dyn FlowExt>, resume: bool) -> FlowHost {
            let journal = if resume {
                Journal::load(&self.journal(), "sha", "f").unwrap()
            } else {
                Journal::create(&self.journal(), "sha", "f").unwrap()
            };
            let snaps = Snapshots::open(&self.vars()).unwrap();
            let log =
                std::fs::OpenOptions::new().create(true).append(true).open(self.log()).ok().map(crate::runlog::boxed);
            FlowHost::new(
                ext,
                "f",
                BTreeMap::new(),
                Arc::default(),
                None,
                None,
                Default::default(),
                log,
                journal,
                snaps,
                resume,
            )
        }
    }

    impl Drop for Files {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn script(body: &str) -> actionbook::Script {
        actionbook::parse(&format!("/**\n * @durable = true\n */\nACTION \"f\" {{ {body} }}")).unwrap()
    }

    fn run(host: &FlowHost, sc: &actionbook::Script) -> (&'static str, String) {
        run_host(host, sc, Value::empty_struct(), Duration::from_secs(60))
    }

    fn last_report(host: &FlowHost) -> serde_json::Value {
        host.reports.lock().unwrap().last().map(|r| r["data"].clone()).unwrap_or_default()
    }

    const FLOW: &str = r#"
        a = null; t = 0; h = null; r = null;
        STEP "one" { a = book_run("web", "b1"); t = now(); }
        STEP "two" { h = book_start("web", "b2"); r = book_wait(h.br_exid, 3600); }
        STEP "three" { x = ai_ask("q"); report({a = a.ok, r = r.ok, t = t, x = x}); }
    "#;

    #[test]
    fn a_live_flow_ai_ask_calls_the_model_and_is_audited_once() {
        use crate::llm::Provider;
        use crate::test_llm::{provider_text_resp, spawn_mock_llm};
        crate::secrets::init_for_test();
        let (base, mock) =
            spawn_mock_llm(1, |_, _, _| (200, provider_text_resp(Provider::OpenAi, "disk is fine", 7, 3)));
        let s = Arc::new(State::for_test());
        s.store.set_pilot_setting("llm.provider", "openai", "t", 1).unwrap();
        s.store.set_pilot_setting("llm.base_url", &base, "t", 1).unwrap();
        let rt = tokio::runtime::Runtime::new().unwrap();
        let ext =
            LiveExt { state: s.clone(), rt: rt.handle().clone(), fw_exid: "fw-ai-1".into(), requester: "alice".into() };
        let v = ext.ai("ask", "is the disk ok?", &serde_json::json!({})).unwrap();
        assert_eq!(v, serde_json::json!("disk is fine"));
        let wire = mock.join().unwrap();
        assert!(wire[0].1.to_string().contains("is the disk ok?"), "the prompt reaches the model");
        let audit = s.store.audit_recent(50).unwrap();
        let calls: Vec<_> = audit.iter().filter(|e| e.action == "ai.call").collect();
        assert_eq!(calls.len(), 1, "{calls:?}");
        assert_eq!(calls[0].target, "fw-ai-1");
    }

    #[test]
    fn replay_returns_recorded_results_without_calling_the_live_host() {
        let f = Files::new();
        let sc = script(FLOW);
        let ext1 = Arc::new(FakeExt::default());
        let h1 = f.host(ext1.clone(), false);
        assert_eq!(run(&h1, &sc), ("completed", String::new()));
        let first = last_report(&h1);
        assert_eq!(first["x"], "answer to q");
        drop(h1);
        assert_eq!(*ext1.starts.lock().unwrap(), vec!["b1", "b2"]);

        // The whole run again from the journal: nothing reaches the books or the LLM.
        let ext2 = Arc::new(FakeExt::default());
        let h2 = f.host(ext2.clone(), true);
        assert_eq!(run(&h2, &sc), ("completed", String::new()));
        assert_eq!(last_report(&h2), first);
        assert!(ext2.starts.lock().unwrap().is_empty());
        assert_eq!(ext2.ai_calls.load(Ordering::SeqCst), 0);
        assert!(f.log_text().contains("resumed after vserv restart at call 5"), "{}", f.log_text());
    }

    #[test]
    fn restart_mid_wait_resumes_and_starts_each_book_once() {
        let f = Files::new();
        let sc = script(FLOW);
        let runs: Runs = Arc::default();
        let ext1 = Arc::new(FakeExt::with_runs(runs.clone()));
        ext1.hold.lock().unwrap().insert("b2".into());
        ext1.crash_on_wait.store(true, Ordering::SeqCst);
        let h1 = f.host(ext1.clone(), false);
        // The "crash" ends this process's run in the middle of book_wait.
        let (status, err) = run(&h1, &sc);
        assert_eq!(status, "failed");
        assert!(err.contains("simulated vserv crash"), "{err}");
        drop(h1);
        let log_before = f.log_text();
        assert_eq!(log_before.matches("\"kind\":\"book_start\"").count(), 2);

        // vserv is back; b2 has finished meanwhile.
        let ext2 = Arc::new(FakeExt::with_runs(runs.clone()));
        let h2 = f.host(ext2.clone(), true);
        assert_eq!(run(&h2, &sc), ("completed", String::new()));
        let rep = last_report(&h2);
        assert_eq!(rep["a"], true);
        assert_eq!(rep["r"], true);
        assert_eq!(rep["x"], "answer to q");
        assert_eq!(*ext1.starts.lock().unwrap(), vec!["b1", "b2"]);
        assert!(ext2.starts.lock().unwrap().is_empty(), "no book starts twice");
        assert_eq!(runs.lock().unwrap().len(), 2);
        assert_eq!(ext2.ai_calls.load(Ordering::SeqCst), 1);
        // Replayed parts are not logged again.
        let log = f.log_text();
        assert_eq!(log.matches("\"kind\":\"book_start\"").count(), 2, "{log}");
        assert!(log.contains("resumed after vserv restart at call 3"), "{log}");
        // Snapshots: before book_run, end of "one", before book_wait (stored once), end of "two",
        // end of "three".
        let snaps = snapshots_at(&f.vars());
        assert_eq!(snaps.len(), 5, "{snaps:?}");
        assert_eq!(snaps[2]["call_index"], 3);
        assert_eq!(snaps[2]["vars"]["h"]["br_exid"], "br2");
        assert_eq!(snaps[2]["vars"]["a"]["ok"], true);
    }

    #[test]
    fn resumed_run_takes_its_step_lock_again() {
        // The restart emptied the lock table: replay re-enters the STEP and takes the lock anew.
        let f = Files::new();
        let sc = script(
            r#"
            h = null; r = null;
            STEP "two" (lock = "flow-resume-lock", wait = 5) { h = book_start("web", "b2"); r = book_wait(h.br_exid, 3600); }
            STEP "three" { report({r = r.ok}); }
        "#,
        );
        let runs: Runs = Arc::default();
        let ext1 = Arc::new(FakeExt::with_runs(runs.clone()));
        ext1.hold.lock().unwrap().insert("b2".into());
        ext1.crash_on_wait.store(true, Ordering::SeqCst);
        let h1 = f.host(ext1.clone(), false);
        assert_eq!(run(&h1, &sc).0, "failed");
        drop(h1);
        assert!(!actionbook::steplock::is_known("flow-resume-lock"));

        let ext2 = Arc::new(FakeExt::with_runs(runs.clone()));
        let h2 = f.host(ext2.clone(), true);
        assert_eq!(run(&h2, &sc), ("completed", String::new()));
        assert_eq!(last_report(&h2)["r"], true);
        assert!(ext2.starts.lock().unwrap().is_empty(), "no book starts twice");
        assert!(!actionbook::steplock::is_known("flow-resume-lock"));
    }

    const TIMEOUT_FLOW: &str = r#"
        h = null; r = null;
        STEP "wait" (timeout = 0.5) { h = book_start("web", "b2"); r = book_wait(h.br_exid, 3600); }
    "#;

    #[test]
    fn step_timeout_stops_book_wait_and_leaves_the_book_running() {
        let f = Files::new();
        let sc = script(TIMEOUT_FLOW);
        let ext = Arc::new(FakeExt::default());
        ext.hold.lock().unwrap().insert("b2".into());
        let h = f.host(ext.clone(), false);
        let t = std::time::Instant::now();
        let (status, err) = run(&h, &sc);
        assert_eq!(status, "failed");
        assert_eq!(err, r#"step_timeout: STEP "wait" ran longer than 500ms"#);
        assert!(t.elapsed() < Duration::from_secs(3), "{:?}", t.elapsed());
        assert_eq!(*ext.starts.lock().unwrap(), vec!["b2"]);
        assert!(ext.hold.lock().unwrap().contains("b2"), "the book is not cancelled");
    }

    #[test]
    fn step_timeout_sleep_wakes_at_the_step_deadline() {
        let f = Files::new();
        let sc = script(r#"STEP "s" (timeout = 0.3) { sleep(60000); }"#);
        let h = f.host(Arc::new(FakeExt::default()), false);
        let t = std::time::Instant::now();
        let (status, err) = run(&h, &sc);
        assert_eq!(status, "failed");
        assert!(err.starts_with("step_timeout: "), "{err}");
        assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
    }

    #[test]
    fn resumed_step_timeout_counts_from_resume() {
        let f = Files::new();
        let sc = script(TIMEOUT_FLOW);
        let runs: Runs = Arc::default();
        let ext1 = Arc::new(FakeExt::with_runs(runs.clone()));
        ext1.hold.lock().unwrap().insert("b2".into());
        ext1.crash_on_wait.store(true, Ordering::SeqCst);
        let h1 = f.host(ext1.clone(), false);
        assert_eq!(run(&h1, &sc).0, "failed");
        drop(h1);
        // Down longer than the STEP timeout = the resumed STEP still gets its full 0.5 s.
        std::thread::sleep(Duration::from_millis(700));

        let ext2 = Arc::new(FakeExt::with_runs(runs.clone()));
        ext2.hold.lock().unwrap().insert("b2".into());
        let h2 = f.host(ext2.clone(), true);
        let t = std::time::Instant::now();
        let (status, err) = run(&h2, &sc);
        assert_eq!(status, "failed");
        assert!(err.starts_with("step_timeout: "), "{err}");
        assert!(t.elapsed() >= Duration::from_millis(400), "{:?}", t.elapsed());
        assert!(ext2.starts.lock().unwrap().is_empty(), "no book starts twice");
    }

    fn snapshots_at(p: &std::path::Path) -> Vec<serde_json::Value> {
        std::fs::read_to_string(p).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect()
    }

    fn write_journal(f: &Files, lines: &[serde_json::Value]) {
        let mut text = serde_json::json!({"kind": "header", "sha256": "sha", "fw_exid": "f"}).to_string() + "\n";
        for l in lines {
            text += &(l.to_string() + "\n");
        }
        std::fs::write(f.journal(), text).unwrap();
    }

    #[test]
    fn book_wait_status_and_cancel_take_the_handle_itself() {
        // The documented form: pass what book_start returned, not only its br_exid.
        let sc = script(r#"h = book_start("web", "b1"); s = book_status(h); r = book_wait(h); report(r.br_exid);"#);
        for durable in [false, true] {
            let f = Files::new();
            let h = f.host(Arc::new(FakeExt::default()), durable);
            assert_eq!(run(&h, &sc), ("completed", String::new()), "durable={durable}");
            assert!(!last_report(&h).is_null());
        }
    }

    #[test]
    fn book_start_intent_without_answer_adopts_the_existing_run() {
        let sc = script(r#"h = book_start("web", "b1"); r = book_wait(h.br_exid); report(r.br_exid);"#);
        let hash = flow_durable::args_hash("book_start", &serde_json::json!(["web", "b1"]));
        let intent = serde_json::json!({"i": 0, "fn": "book_start", "args": hash, "phase": "intent"});

        // vserv started the book (row with fw_call 0) but died before journaling the answer.
        let f = Files::new();
        write_journal(&f, std::slice::from_ref(&intent));
        let runs: Runs = Arc::default();
        runs.lock().unwrap().insert("br77".into(), ("b1".into(), 0));
        let ext = Arc::new(FakeExt::with_runs(runs));
        let h = f.host(ext.clone(), true);
        assert_eq!(run(&h, &sc), ("completed", String::new()));
        assert_eq!(last_report(&h), "br77");
        assert!(ext.starts.lock().unwrap().is_empty());

        // It died before starting the book: it is started now, once.
        let f = Files::new();
        write_journal(&f, &[intent]);
        let ext = Arc::new(FakeExt::default());
        let h = f.host(ext.clone(), true);
        assert_eq!(run(&h, &sc), ("completed", String::new()));
        assert_eq!(*ext.starts.lock().unwrap(), vec!["b1"]);
        let j = std::fs::read_to_string(f.journal()).unwrap();
        assert_eq!(j.matches("\"phase\":\"intent\"").count(), 1, "the intent is not written twice");
    }

    #[test]
    fn resumed_sleep_waits_only_the_remainder() {
        let f = Files::new();
        let hash = flow_durable::args_hash("sleep", &serde_json::json!([600]));
        write_journal(
            &f,
            &[serde_json::json!({"i": 0, "fn": "sleep", "args": hash, "phase": "wait", "deadline_ms": now_ms() + 300})],
        );
        let h = f.host(Arc::new(FakeExt::default()), true);
        let t = std::time::Instant::now();
        assert_eq!(run(&h, &script("sleep(600); report(1);")), ("completed", String::new()));
        let took = t.elapsed();
        assert!(took >= Duration::from_millis(200) && took < Duration::from_secs(3), "{took:?}");
    }

    #[test]
    fn sleep_takes_milliseconds() {
        let f = Files::new();
        let h = f.host(Arc::new(FakeExt::default()), false);
        let t = std::time::Instant::now();
        assert_eq!(run(&h, &script("sleep(300); report(1);")), ("completed", String::new()));
        let took = t.elapsed();
        assert!(took >= Duration::from_millis(250) && took < Duration::from_secs(2), "{took:?}");
    }

    #[test]
    fn changed_arguments_are_a_replay_mismatch() {
        let f = Files::new();
        let ext = Arc::new(FakeExt::default());
        let h = f.host(ext.clone(), false);
        assert_eq!(run(&h, &script(r#"r = book_run("web", "b1"); report(r.ok);"#)).0, "completed");
        drop(h);
        let ext2 = Arc::new(FakeExt::default());
        let h = f.host(ext2.clone(), true);
        let (status, err) = run(&h, &script(r#"r = book_run("web", "b2"); report(r.ok);"#));
        assert_eq!(status, "failed");
        assert!(err.starts_with("replay_mismatch: call 0 (book_run) has other arguments"), "{err}");
        assert!(ext2.starts.lock().unwrap().is_empty(), "nothing runs live after a mismatch");
    }

    #[test]
    fn non_durable_runs_write_no_journal() {
        let f = Files::new();
        let log = std::fs::OpenOptions::new().create(true).append(true).open(f.log()).ok().map(crate::runlog::boxed);
        let ext = Arc::new(FakeExt::default());
        let h = FlowHost::new(
            ext,
            "f",
            BTreeMap::new(),
            Arc::default(),
            None,
            None,
            Default::default(),
            log,
            Journal::off(),
            Snapshots::off(),
            false,
        );
        let sc = actionbook::parse(r#"ACTION "f" { r = book_run("web", "b1"); t = now(); report(r.ok); }"#).unwrap();
        assert_eq!(run(&h, &sc).0, "completed");
        assert!(!f.journal().exists() && !f.vars().exists());
    }

    fn add_flow(s: &State, name: &str, content: &str) -> Book {
        let sha = format!("sha-{name}-{}", content.len());
        let nb = crate::repo::NewBook {
            kind: "flow",
            name,
            content,
            sha256: &sha,
            title: name,
            description: "",
            severity: "normal",
            valid: true,
            last_error: "",
            by: "t",
        };
        s.store.add_book(&nb, now_ms()).unwrap();
        s.store.book("flow", name, None).unwrap().unwrap()
    }

    #[tokio::test]
    async fn a_flow_run_end_that_cannot_be_written_is_retried_and_wakes_no_one_until_it_is() {
        let s = State::for_test();
        let flow = add_flow(&s, "w", "ACTION \"w\" { report(1); }");
        for id in ["r1", "r2"] {
            s.store.add_flow_run(id, &flow, &serde_json::json!({}), "kim", false, None, now_ms()).unwrap();
        }
        let sql = |q: &str| s.store.db.lock().unwrap().execute_batch(q).unwrap();
        sql("CREATE TABLE failures_left (n INTEGER); INSERT INTO failures_left VALUES (1);
             CREATE TRIGGER no_end BEFORE UPDATE OF status ON flow_run WHEN (SELECT n FROM failures_left) <> 0
             BEGIN UPDATE failures_left SET n = n - 1; SELECT RAISE(FAIL, 'disk I/O error'); END");
        let before = crate::ask::WAKES.get();
        fail_resume(&s, "r1", "replay_mismatch: test");
        assert_eq!(s.store.flow_run("r1").unwrap().unwrap().status, "failed", "written on the second try");
        assert_eq!(crate::ask::WAKES.get(), before + 1);
        sql("UPDATE failures_left SET n = -1");
        fail_resume(&s, "r2", "replay_mismatch: test");
        assert_eq!(s.store.flow_run("r2").unwrap().unwrap().status, "running");
        assert_eq!(crate::ask::WAKES.get(), before + 1, "nothing new to read: no wake");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_flow_run_that_ends_or_cannot_resume_wakes_the_waiters() {
        let s = Arc::new(State::for_test());
        let flow = add_flow(&s, "w", "ACTION \"w\" { report(1); }");
        for id in ["r1", "r2"] {
            s.store.add_flow_run(id, &flow, &serde_json::json!({}), "kim", false, None, now_ms()).unwrap();
        }
        let ext = Arc::new(LiveExt {
            state: s.clone(),
            rt: tokio::runtime::Handle::current(),
            fw_exid: "r1".into(),
            requester: "kim".into(),
        });
        let host = FlowHost::new(
            ext,
            "r1",
            BTreeMap::new(),
            Arc::default(),
            None,
            None,
            Default::default(),
            None,
            Journal::off(),
            Snapshots::off(),
            false,
        );
        let script = actionbook::parse(&flow.content).unwrap();
        let typed = typed_params(&script, &BTreeMap::new()).unwrap();
        let before = crate::ask::WAKES.get();
        run_to_end(s.clone(), host, script, typed, Duration::from_secs(5), "w".into());
        assert_eq!(s.store.flow_run("r1").unwrap().unwrap().status, "completed");
        assert_eq!(crate::ask::WAKES.get(), before + 1);
        fail_resume(&s, "r2", "replay_mismatch: test");
        assert_eq!(crate::ask::WAKES.get(), before + 2);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn boot_resumes_durable_runs_and_fails_the_others() {
        let dir = std::env::temp_dir().join(format!("vserv-flowboot-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(crate::ids::flow_runs_dir(&dir)).unwrap();
        let mut st = State::for_test();
        st.data_dir = dir.clone();
        let s = Arc::new(st);
        let body = "/**\n * @durable = true\n */\nACTION \"d\" { t = now(); report(t); }";
        let flow = add_flow(&s, "d", body);
        s.store.add_flow_run("r1", &flow, &serde_json::json!({}), "kim", true, None, now_ms()).unwrap();
        let hash = flow_durable::args_hash("now", &serde_json::json!([]));
        let j = crate::ids::flow_run_journal(&s.data_dir, "r1");
        let mut jn = Journal::create(&j, &flow.sha256, "r1").unwrap();
        jn.begin("now", &hash).unwrap();
        jn.write(0, "now", &hash, "done", serde_json::json!({"ok": 12345})).unwrap();
        drop(jn);
        s.store.add_flow_run("r2", &flow, &serde_json::json!({}), "kim", false, None, now_ms()).unwrap();
        // r3 started with content that has changed since.
        let old = Book { sha256: "older".into(), ..flow.clone() };
        s.store.add_flow_run("r3", &old, &serde_json::json!({}), "kim", true, None, now_ms()).unwrap();

        assert_eq!(s.store.abandon_open_flow_runs(now_ms()).unwrap(), 1);
        assert_eq!(resume_open(&s), 1);
        let r2 = s.store.flow_run("r2").unwrap().unwrap();
        assert!(r2.status == "failed" && r2.error.starts_with("server_restart"), "{r2:?}");
        let r3 = s.store.flow_run("r3").unwrap().unwrap();
        assert!(r3.status == "failed" && r3.error.starts_with("replay_mismatch: script changed"), "{r3:?}");
        let mut r1 = s.store.flow_run("r1").unwrap().unwrap();
        for _ in 0..100 {
            if r1.status != "running" {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
            r1 = s.store.flow_run("r1").unwrap().unwrap();
        }
        assert_eq!(r1.status, "completed", "{r1:?}");
        assert!(r1.resumed_ms > 0);
        assert_eq!(r1.result[0]["data"], 12345, "now() came from the journal");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod concurrency_tests {
    use super::*;

    fn add_flow(s: &State, name: &str, content: &str) -> Book {
        let sha = format!("sha-{name}-{}", content.len());
        let nb = crate::repo::NewBook {
            kind: "flow",
            name,
            content,
            sha256: &sha,
            title: name,
            description: "",
            severity: "normal",
            valid: true,
            last_error: "",
            by: "t",
        };
        s.store.add_book(&nb, now_ms()).unwrap();
        s.store.add_flow_review(name, &sha, "boss", "", now_ms()).unwrap();
        s.store.book("flow", name, None).unwrap().unwrap()
    }

    fn state() -> (Arc<State>, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("vserv-flowconc-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(crate::ids::flow_runs_dir(&dir)).unwrap();
        let mut st = State::for_test();
        st.data_dir = dir.clone();
        (Arc::new(st), dir)
    }

    /// A second start of a flow at its @concurrency is refused at once with flow_busy, naming the
    /// running run; once that run ends the flow starts again.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_start_over_the_flow_s_concurrency_is_refused_with_the_running_run() {
        let (s, dir) = state();
        let flow = add_flow(&s, "scan", "/**\n * @concurrency = 1\n */\nACTION \"scan\" { sleep(30000); }");
        let first = start(s.clone(), flow.clone(), BTreeMap::new(), "kim", None).unwrap();
        let (code, msg) = start(s.clone(), flow.clone(), BTreeMap::new(), "lee", None).unwrap_err();
        assert_eq!(code, "flow_busy");
        assert!(msg.starts_with("flow scan allows 1 run at a time (@concurrency = 1); running: run "), "{msg}");
        assert!(msg.contains(&format!("run {first} by kim since ")), "{msg}");
        // Nothing was recorded for the refused start.
        assert_eq!(s.store.flow_runs_for_flow("scan", 10).unwrap().len(), 1);
        // The run ends: the next start goes.
        s.flow_cancel.lock().unwrap().get(&first).unwrap().store(true, Ordering::SeqCst);
        for _ in 0..200 {
            if s.store.flow_run(&first).unwrap().unwrap().status != "running" {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let second = start(s.clone(), flow, BTreeMap::new(), "lee", None).unwrap();
        s.flow_cancel.lock().unwrap().get(&second).unwrap().store(true, Ordering::SeqCst);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The count and the insert are one step: two starts at the same moment never both pass.
    #[test]
    fn two_starts_at_once_never_both_pass() {
        let s = State::for_test();
        for i in 0..20 {
            let flow = add_flow(&s, &format!("f{i}"), "/**\n * @concurrency = 1\n */\nACTION \"f\" { report(1); }");
            let barrier = std::sync::Barrier::new(2);
            let added: Vec<bool> = std::thread::scope(|sc| {
                let hs: Vec<_> = ["a", "b"]
                    .iter()
                    .map(|who| {
                        let (s, flow, barrier) = (&s, &flow, &barrier);
                        sc.spawn(move || {
                            barrier.wait();
                            let id = format!("{}-{who}", flow.name);
                            s.store
                                .add_flow_run_limited(
                                    &id,
                                    flow,
                                    &serde_json::json!({}),
                                    who,
                                    false,
                                    None,
                                    now_ms(),
                                    None,
                                    1,
                                )
                                .unwrap()
                                .is_ok()
                        })
                    })
                    .collect();
                hs.into_iter().map(|h| h.join().unwrap()).collect()
            });
            assert_eq!(added.iter().filter(|a| **a).count(), 1, "round {i}: {added:?}");
        }
    }

    /// Durable runs that were running when vserv stopped always resume, even over @concurrency, and
    /// count against it while they run.
    #[tokio::test(flavor = "multi_thread")]
    async fn resumed_durable_runs_always_resume_and_count() {
        let (s, dir) = state();
        let body = "/**\n * @durable = true\n * @concurrency = 1\n */\nACTION \"d\" { t = now(); report(t); }";
        let flow = add_flow(&s, "d", body);
        for id in ["r1", "r2"] {
            s.store.add_flow_run(id, &flow, &serde_json::json!({}), "kim", true, None, now_ms()).unwrap();
            Journal::create(&crate::ids::flow_run_journal(&s.data_dir, id), &flow.sha256, id).unwrap();
        }
        // Two running already: a new start is refused before they resume.
        let (code, msg) = start(s.clone(), flow.clone(), BTreeMap::new(), "lee", None).unwrap_err();
        assert_eq!(code, "flow_busy");
        assert!(msg.contains("run r1 by kim") && msg.contains("run r2 by kim"), "{msg}");
        assert_eq!(resume_open(&s), 2, "both resume although the flow allows 1");
        for id in ["r1", "r2"] {
            let mut r = s.store.flow_run(id).unwrap().unwrap();
            for _ in 0..200 {
                if r.status != "running" {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
                r = s.store.flow_run(id).unwrap().unwrap();
            }
            assert_eq!(r.status, "completed", "{r:?}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// @concurrency above what VSERV runs at once makes the flow invalid.
    #[test]
    fn concurrency_above_flow_max_concurrent_is_an_error() {
        let s = State::for_test();
        let max = running().1;
        let src = |n: usize| format!("/**\n * @concurrency = {n}\n */\nACTION \"f\" {{ report(1); }}");
        let ok = crate::content::check_script(&s, "flow", "f", &src(max)).unwrap();
        assert!(ok.valid, "{:?}", ok.errors);
        let over = crate::content::check_script(&s, "flow", "f", &src(max + 1)).unwrap();
        assert!(!over.valid);
        assert!(
            over.errors
                .iter()
                .any(|e| e.contains(&format!("@concurrency = {}: at most flow.max.concurrent ({max})", max + 1))),
            "{:?}",
            over.errors
        );
    }

    #[test]
    fn the_busy_message_names_each_running_run() {
        let runs = [
            crate::repo::RunningFlowRun { fw_exid: "11".into(), requester: "kim".into(), created_ms: 0 },
            crate::repo::RunningFlowRun { fw_exid: "12".into(), requester: "mcp:ai".into(), created_ms: 60_000 },
        ];
        assert_eq!(
            busy_message("scan", 2, &runs),
            "flow scan allows 2 runs at once (@concurrency = 2); running: run 11 by kim since 1970-01-01 00:00 UTC, run 12 by mcp:ai since 1970-01-01 00:01 UTC"
        );
    }
}

#[cfg(test)]
mod cancel_tests {
    use super::*;

    fn add_flow(s: &State, name: &str, content: &str) -> Book {
        let sha = format!("sha-{name}-{}", content.len());
        let nb = crate::repo::NewBook {
            kind: "flow",
            name,
            content,
            sha256: &sha,
            title: name,
            description: "",
            severity: "normal",
            valid: true,
            last_error: "",
            by: "t",
        };
        s.store.add_book(&nb, now_ms()).unwrap();
        s.store.add_flow_review(name, &sha, "boss", "", now_ms()).unwrap();
        s.store.book("flow", name, None).unwrap().unwrap()
    }

    fn state() -> (Arc<State>, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("vserv-flowcancel-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(crate::ids::flow_runs_dir(&dir)).unwrap();
        let mut st = State::for_test();
        st.data_dir = dir.clone();
        (Arc::new(st), dir)
    }

    async fn ended(s: &State, id: &str) -> crate::repo::FlowRun {
        for _ in 0..200 {
            let r = s.store.flow_run(id).unwrap().unwrap();
            if r.status != "running" {
                return r;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("run {id} did not end");
    }

    /// A run cancelled during sleep ends canceled within about a second, and nothing after the sleep
    /// runs (the sleep waits in short slices, never one long sleep).
    #[tokio::test(flavor = "multi_thread")]
    async fn a_flow_cancelled_during_sleep_ends_canceled() {
        for durable in [false, true] {
            let (s, dir) = state();
            let head = if durable { "/**\n * @durable = true\n */\n" } else { "" };
            let flow = add_flow(
                &s,
                "nap",
                &format!("{head}ACTION \"nap\" {{ report(\"before\"); sleep(120000); report(\"after\"); }}"),
            );
            let id = start(s.clone(), flow, BTreeMap::new(), "kim", None).unwrap();
            tokio::time::sleep(Duration::from_millis(300)).await;
            let t = std::time::Instant::now();
            assert!(cancel(&s, &id, "kim").await.unwrap());
            let r = ended(&s, &id).await;
            assert!(t.elapsed() < Duration::from_millis(1200), "durable={durable}: {:?}", t.elapsed());
            assert_eq!(r.status, "canceled", "durable={durable}: {r:?}");
            assert_eq!(
                r.result,
                serde_json::json!([{"step": "", "data": "before"}]),
                "durable={durable}: nothing after the sleep"
            );
            // The end is recorded, so the mark is gone and the run is not open for a resume.
            assert!(!crate::ids::flow_run_cancel_mark(&s.data_dir, &id).exists());
            assert_eq!(resume_open(&s), 0);
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// vserv stopped after a durable run was cancelled but before its end was written: it is not
    /// resumed, it ends canceled.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_cancelled_durable_run_stays_canceled_across_a_restart() {
        let (s, dir) = state();
        let body = "/**\n * @durable = true\n */\nACTION \"d\" { sleep(120000); report(\"after\"); }";
        let flow = add_flow(&s, "d", body);
        s.store.add_flow_run("r1", &flow, &serde_json::json!({}), "kim", true, None, now_ms()).unwrap();
        Journal::create(&crate::ids::flow_run_journal(&s.data_dir, "r1"), &flow.sha256, "r1").unwrap();
        std::fs::write(crate::ids::flow_run_cancel_mark(&s.data_dir, "r1"), "kim").unwrap();
        assert_eq!(s.store.abandon_open_flow_runs(now_ms()).unwrap(), 0);
        assert_eq!(resume_open(&s), 0, "a cancelled durable run is not resumed");
        let r = s.store.flow_run("r1").unwrap().unwrap();
        assert_eq!(
            (r.status.as_str(), r.error.as_str()),
            ("canceled", "execution cancelled (before vserv restarted)"),
            "{r:?}"
        );
        assert!(!crate::ids::flow_run_cancel_mark(&s.data_dir, "r1").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
