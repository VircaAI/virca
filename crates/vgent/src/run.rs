// SPDX-License-Identifier: AGPL-3.0-only

//! Runs ActionBooks sent by vserv.
//!
//! A run is refused unless the server signature verifies and every imported function file in
//! `lib/` has exactly the hash the server expects (`lib_mismatch`). Nothing is repaired here;
//! vserv starts a separate lib sync.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use actionbook::{Host, LogLevel, Mode, OutcomeStatus, RunOptions, StepEvent, Value};
use virca_proto::msg::{ExecDone, ExecEvent, ExecStart};
use virca_proto::{kind, now_ms, sign};

use crate::lib_sync::Lib;
use crate::outbox::Outbox;

#[derive(Clone, Default)]
pub struct Runs {
    /// Everything runs send to vserv; outlives any one session.
    pub outbox: Arc<Outbox>,
    cancel: Arc<Mutex<HashMap<String, Arc<AtomicBool>>>>,
    /// ai_ask / ai_struct waiting for vserv: request id -> where to deliver the answer.
    ai: Arc<Mutex<HashMap<String, std::sync::mpsc::Sender<virca_proto::msg::AiResponse>>>>,
}

impl Runs {
    /// Delivers an `ai.response` to the run that asked. False when nobody is waiting.
    pub fn ai_answer(&self, corr: &str, r: virca_proto::msg::AiResponse) -> bool {
        match self.ai.lock().unwrap().remove(corr) {
            Some(tx) => tx.send(r).is_ok(),
            None => false,
        }
    }

    pub fn cancel(&self, br_exid: &str) -> bool {
        match self.cancel.lock().unwrap().get(br_exid) {
            Some(f) => {
                f.store(true, Ordering::Relaxed);
                true
            }
            None => false,
        }
    }

    pub fn cancel_all(&self) {
        for f in self.cancel.lock().unwrap().values() {
            f.store(true, Ordering::Relaxed);
        }
    }
}

/// Local per-run log: `<vgent home>/logs/runs/book/<br_exid>.log`, so a host can be debugged on the spot and
/// nothing is lost while vserv is unreachable. Kept apart from vgent.log; pruned by age and count.
type RunLog = Arc<Mutex<Option<std::fs::File>>>;
/// Run log retention from vgent.conf: `log.keep.days` (default 14, 0 = no age limit, the same value
/// as vgent.log) and `log.runs.max` (default 200, 0 = no count limit). Set once at startup.
static RUN_LOG_RETENTION: std::sync::OnceLock<(u64, usize)> = std::sync::OnceLock::new();

/// Hard ceiling for `run.max.concurrent`: each run holds one blocking thread for its whole life.
pub const MAX_CONCURRENT_CEILING: usize = 512;
/// Default for `run.max.concurrent`.
pub const DEFAULT_MAX_CONCURRENT: usize = 128;
static MAX_CONCURRENT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(DEFAULT_MAX_CONCURRENT);

/// Sets `run.max.concurrent` (1..=512, checked by the caller).
pub fn set_max_concurrent(n: usize) {
    MAX_CONCURRENT.store(n, Ordering::Relaxed);
}

// Book runs hold a thread from start to end, so they get their own runtime whose blocking pool is
// sized to run.max.concurrent. Inspections and other blocking work keep the main runtime's pool.
static RUN_POOL: std::sync::OnceLock<tokio::runtime::Runtime> = std::sync::OnceLock::new();

/// Builds the book run thread pool with `max` threads. Called once at start; runs before it (tests)
/// get a pool of the default size.
pub fn init_pool(max: usize) -> std::io::Result<()> {
    if RUN_POOL.get().is_none() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .max_blocking_threads(max.clamp(1, MAX_CONCURRENT_CEILING))
            .thread_name("vgent-run")
            .enable_all()
            .build()?;
        let _ = RUN_POOL.set(rt);
    }
    Ok(())
}

fn run_pool() -> &'static tokio::runtime::Runtime {
    if RUN_POOL.get().is_none() {
        let _ = init_pool(DEFAULT_MAX_CONCURRENT);
    }
    RUN_POOL.get().expect("run pool")
}

pub fn max_concurrent() -> usize {
    MAX_CONCURRENT.load(Ordering::Relaxed)
}

pub fn set_run_log_retention(keep_days: u64, max: usize) {
    let _ = RUN_LOG_RETENTION.set((keep_days, max));
}

fn run_log_retention() -> (Option<Duration>, Option<usize>) {
    let (days, max) = *RUN_LOG_RETENTION.get().unwrap_or(&(14, 200));
    ((days > 0).then(|| Duration::from_secs(days * 24 * 3600)), (max > 0).then_some(max))
}
/// Upper bound on directory entries looked at while pruning (never walk an unbounded directory).
const RUN_LOG_SCAN_LIMIT: usize = 10_000;

fn run_log_dir(lib_dir: &std::path::Path) -> PathBuf {
    lib_dir.parent().unwrap_or(lib_dir).join("logs").join("runs").join("book")
}

/// Deletes run logs older than `log.keep.days`, then the oldest beyond the newest `log.runs.max`.
pub fn prune_run_logs(dir: &std::path::Path) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    let (max_age, keep) = run_log_retention();
    let now = std::time::SystemTime::now();
    let mut logs: Vec<(std::time::SystemTime, PathBuf)> = rd
        .flatten()
        .take(RUN_LOG_SCAN_LIMIT)
        .filter(|e| e.path().extension().is_some_and(|x| x == "log"))
        .filter_map(|e| Some((e.metadata().ok()?.modified().ok()?, e.path())))
        .collect();
    logs.retain(|(t, p)| {
        let old = max_age.is_some_and(|m| now.duration_since(*t).is_ok_and(|age| age > m));
        if old {
            let _ = std::fs::remove_file(p);
        }
        !old
    });
    if let Some(keep) = keep.filter(|k| logs.len() > *k) {
        logs.sort_by_key(|x| std::cmp::Reverse(x.0));
        for (_, p) in logs.drain(keep..) {
            let _ = std::fs::remove_file(p);
        }
    }
}

fn safe_br_exid(br_exid: &str) -> bool {
    !br_exid.is_empty()
        && br_exid.len() <= 128
        && br_exid.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
}

fn open_run_log(lib_dir: &std::path::Path, br_exid: &str, book: &str) -> RunLog {
    if !safe_br_exid(br_exid) {
        return Arc::new(Mutex::new(None));
    }
    let dir = run_log_dir(lib_dir);
    if std::fs::create_dir_all(&dir).is_err() {
        return Arc::new(Mutex::new(None));
    }
    prune_run_logs(&dir);
    let f = std::fs::OpenOptions::new().create(true).append(true).open(dir.join(format!("{br_exid}.log"))).ok();
    let log: RunLog = Arc::new(Mutex::new(f));
    write_run_log(&log, &format!("run {br_exid} book {book} started"));
    log
}

fn write_run_log(log: &RunLog, line: &str) {
    use std::io::Write;
    if let Some(f) = log.lock().unwrap().as_mut() {
        let _ = writeln!(f, "{} {line}", virca_proto::now_ms());
    }
}

struct RunHost {
    file: RunLog,
    meter: Mutex<virca_proto::limits::LogMeter>,
    /// Levels (bits: info 1, warn 2, fatal 4) this run has already sent as an event.
    events_sent: std::sync::atomic::AtomicU8,
    ai: Arc<Mutex<HashMap<String, std::sync::mpsc::Sender<virca_proto::msg::AiResponse>>>>,
    br_exid: String,
    outbox: Arc<Outbox>,
    params: std::collections::BTreeMap<String, String>,
    cancel: Arc<AtomicBool>,
}

impl RunHost {
    fn emit(&self, kind_: &str, step: &str, level: &str, text: &str, data: serde_json::Value) {
        // Caps on log() and report() per hour: extra lines are dropped at the source; one note per
        // hour that dropped anything follows when the hour is over (or at the end of the run).
        if matches!(kind_, "log" | "report") {
            let note = self.meter.lock().unwrap().roll(now_ms());
            if let Some(n) = note {
                self.send_event("log", "", "runtime", &n, serde_json::Value::Null);
            }
        }
        let text = match kind_ {
            "log" => match self.meter.lock().unwrap().log_line(text) {
                Some(t) => t,
                None => return,
            },
            "report" if !self.meter.lock().unwrap().report(data.to_string().len()) => return,
            _ => text.to_string(),
        };
        self.send_event(kind_, step, level, &text, data);
    }

    /// The "limit reached" note, if the run dropped anything.
    fn finish_limits(&self) {
        let note = self.meter.lock().unwrap().summary();
        if let Some(n) = note {
            self.send_event("log", "", "runtime", &n, serde_json::Value::Null);
        }
    }

    fn send_event(&self, kind_: &str, step: &str, level: &str, text: &str, data: serde_json::Value) {
        let ev = ExecEvent {
            br_exid: self.br_exid.clone(),
            // Assigned by the outbox.
            seq: 0,
            kind: kind_.into(),
            step: step.into(),
            level: level.into(),
            text: text.into(),
            data,
            time_ms: now_ms(),
        };
        // The local file keeps the run log (steps and log() lines); report data goes only to vserv.
        if kind_ != "report" {
            let step = if ev.step.is_empty() { String::new() } else { format!(" [{}]", ev.step) };
            let level = if ev.level.is_empty() { String::new() } else { format!(" {}", ev.level) };
            write_run_log(&self.file, format!("{}{level}{step} {}", ev.kind, ev.text).trim_end());
        }
        self.outbox.push(ev);
    }
}

impl Host for RunHost {
    fn param(&self, key: &str) -> Option<String> {
        self.params.get(key).cloned()
    }

    fn report(&self, step: &str, data: &Value) {
        self.emit("report", step, "", "", data.to_json());
    }

    fn log(&self, level: LogLevel, step: Option<&str>, msg: &str) {
        let l = match level {
            LogLevel::Log => "log",
            LogLevel::Info => "info",
            LogLevel::Warn => "warn",
            LogLevel::Fatal => "fatal",
            LogLevel::Runtime => "runtime",
        };
        self.emit("log", step.unwrap_or(""), l, msg, serde_json::Value::Null);
    }

    fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }

    fn run_id(&self) -> String {
        self.br_exid.clone()
    }

    /// One event per level per run, sent apart from the log (no log cap) and right away.
    fn event(&self, level: LogLevel, step: Option<&str>, msg: &str) {
        let (bit, l) = match level {
            LogLevel::Info => (1, "info"),
            LogLevel::Warn => (2, "warn"),
            LogLevel::Fatal => (4, "fatal"),
            LogLevel::Log | LogLevel::Runtime => return,
        };
        if self.events_sent.fetch_or(bit, Ordering::Relaxed) & bit != 0 {
            return;
        }
        let text: String = msg.chars().take(1000).collect();
        self.send_event("event", step.unwrap_or(""), l, &text, serde_json::Value::Null);
    }

    /// ai_ask / ai_struct: vserv holds the LLM key, so ask it and wait (5 min, or until cancel).
    fn ai(&self, kind_name: &str, prompt: &str, opts: &Value) -> Result<Value, String> {
        let id = uuid::Uuid::new_v4().to_string();
        let (done, wait) = std::sync::mpsc::channel();
        self.ai.lock().unwrap().insert(id.clone(), done);
        let wait_for = Duration::from_secs(300);
        let req = virca_proto::msg::AiRequest {
            br_exid: self.br_exid.clone(),
            kind: kind_name.into(),
            prompt: prompt.into(),
            opts: opts.to_json(),
            deadline_ms: Some(now_ms() + wait_for.as_millis() as i64),
        };
        let env =
            virca_proto::envelope(kind::AI_REQUEST, id.clone(), String::new(), &req).map_err(|e| e.to_string())?;
        if self.outbox.session().is_none_or(|tx| tx.blocking_send(env).is_err()) {
            self.ai.lock().unwrap().remove(&id);
            return Err("not connected to vserv".into());
        }
        let deadline = std::time::Instant::now() + wait_for;
        loop {
            match wait.recv_timeout(Duration::from_millis(500)) {
                Ok(r) if r.ok => return Ok(Value::from_json(&r.value)),
                Ok(r) => return Err(r.error),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    if self.cancel.load(Ordering::SeqCst) || std::time::Instant::now() > deadline {
                        self.ai.lock().unwrap().remove(&id);
                        return Err(if self.cancel.load(Ordering::SeqCst) {
                            "cancelled".into()
                        } else {
                            "no answer from vserv within 300s".into()
                        });
                    }
                }
                Err(_) => return Err("vserv connection closed".into()),
            }
        }
    }

    /// `inspect(section, opts?)`: a read-only host section. A section that cannot be read reports
    /// its status in the result instead of failing the step.
    fn call_host_fn(&self, name: &str, args: Vec<Value>) -> Option<Result<Value, String>> {
        if name != "inspect" {
            return None;
        }
        let section = args.first().map(|v| v.as_string()).unwrap_or_default();
        let opts = args.get(1).map(|v| v.to_json()).filter(|j| j.is_object()).unwrap_or(serde_json::json!({}));
        Some(Ok(Value::from_json(&crate::book_inspect::section(&section, &opts))))
    }

    fn step_event(&self, step: &str, event: &StepEvent) {
        match event {
            StepEvent::Start => self.emit("step_start", step, "", "", serde_json::Value::Null),
            StepEvent::End { ok, message } => {
                self.emit("step_end", step, if *ok { "ok" } else { "failed" }, message, serde_json::Value::Null)
            }
            StepEvent::RollbackStart => self.emit("rollback_start", step, "", "", serde_json::Value::Null),
            StepEvent::RollbackEnd => self.emit("rollback_end", step, "", "", serde_json::Value::Null),
        }
    }
}

/// The handoff request as vserv reads it: target book (or prescription text), params, options.
fn handoff_json(h: &actionbook::HandoffSpec) -> serde_json::Value {
    let params: serde_json::Map<String, serde_json::Value> =
        h.params.iter().map(|(k, v)| (k.clone(), serde_json::Value::String(v.clone()))).collect();
    serde_json::json!({
        "book": h.book, "prescription": h.prescription, "params": params,
        "on_fail": h.on_fail, "timeout_sec": h.timeout_sec,
    })
}

fn done(br_exid: &str, status: &str, code: &str, msg: &str, result: serde_json::Value, started: i64) -> ExecDone {
    ExecDone {
        br_exid: br_exid.into(),
        status: status.into(),
        result,
        err_code: code.into(),
        err_msg: msg.into(),
        started_ms: started,
        ended_ms: now_ms(),
    }
}

fn send_done(outbox: &Outbox, d: ExecDone) {
    outbox.done(d);
}

/// Checks and starts a run in the background. Refusals are reported as `rejected`.
pub async fn start(runs: &Runs, lib: &Arc<Mutex<Lib>>, server_key: &str, req: ExecStart, lib_dir: PathBuf) {
    let started = now_ms();
    let ob = runs.outbox.clone();
    if server_key.is_empty() || !sign::verify(server_key, &sign::exec_digest(&req), &req.signature) {
        tracing::warn!(target: "exec", br_exid = %req.br_exid, "refused: bad signature");
        send_done(
            &ob,
            done(
                &req.br_exid,
                "rejected",
                "bad_signature",
                "run request signature does not verify",
                serde_json::Value::Null,
                0,
            ),
        );
        return;
    }
    let loaded = { lib.lock().unwrap().load_expected(&req.expect) };
    let files = match loaded {
        Ok(f) => f,
        Err(m) => {
            tracing::warn!(target: "exec", br_exid = %req.br_exid, reason = %m, "refused: lib mismatch");
            send_done(&ob, done(&req.br_exid, "rejected", "lib_mismatch", &m, serde_json::Value::Null, 0));
            return;
        }
    };
    let script = match actionbook::parse(&req.source) {
        // The stored book name (handoff may not target the book itself); there is no @name header.
        Ok(s) => s.named(&req.book),
        Err(d) => {
            let msg = d.first().map(ToString::to_string).unwrap_or_else(|| "parse error".into());
            send_done(&ob, done(&req.br_exid, "failed", "invalid", &msg, serde_json::Value::Null, started));
            return;
        }
    };
    let catalog = actionbook::FunctionCatalog::from_files(files);

    let cancel = Arc::new(AtomicBool::new(false));
    {
        // Check and take the slot under one lock, so two requests cannot both get the last one.
        let mut running = runs.cancel.lock().unwrap();
        let max = max_concurrent();
        if running.len() >= max {
            drop(running);
            tracing::warn!(target: "exec", br_exid = %req.br_exid, book = %req.book, max, "refused: too many runs");
            let msg = format!("vgent is already running {max} books (run.max.concurrent = {max})");
            send_done(&ob, done(&req.br_exid, "failed", "max_runs_exceeded", &msg, serde_json::Value::Null, started));
            return;
        }
        running.insert(req.br_exid.clone(), cancel.clone());
    }
    ob.register(&req.br_exid, started);
    let br_exid = req.br_exid.clone();
    let book_name = req.book.clone();
    let timeout = Duration::from_secs(req.timeout_sec.max(1));
    let runs2 = runs.clone();
    let ai = runs.ai.clone();
    let limits = req.limits;
    let params = req.params;
    tracing::info!(target: "exec", %br_exid, book = %book_name, "run started");
    tokio::spawn(async move {
        let br_exid_for_log = br_exid.clone();
        let ob_in = ob.clone();
        let (out, run_log) = match run_pool()
            .spawn_blocking(move || {
                let run_log = open_run_log(&lib_dir, &br_exid_for_log, &book_name);
                let params_json: serde_json::Map<String, serde_json::Value> =
                    params.iter().map(|(k, v)| (k.clone(), serde_json::Value::String(v.clone()))).collect();
                let params_val = Value::from_json(&serde_json::Value::Object(params_json));
                let host = RunHost {
                    file: run_log.clone(),
                    meter: Mutex::new(virca_proto::limits::LogMeter::new(limits)),
                    events_sent: Default::default(),
                    ai,
                    br_exid: br_exid_for_log,
                    outbox: ob_in,
                    params,
                    cancel,
                };
                let opts = RunOptions { timeout: Some(timeout), params: Some(params_val), ..Default::default() };
                let out = actionbook::run(&script, &catalog, Mode::Book, &host, opts);
                host.finish_limits();
                (out, run_log)
            })
            .await
        {
            Ok((o, rl)) => (Ok(o), Some(rl)),
            Err(e) => (Err(e), None),
        };
        runs2.cancel.lock().unwrap().remove(&br_exid);
        let d = match out {
            Ok(o) => {
                let status = match o.status {
                    OutcomeStatus::Ok | OutcomeStatus::Done => "completed",
                    OutcomeStatus::Failed => "failed",
                    OutcomeStatus::Cancelled => "canceled",
                    OutcomeStatus::Timeout => "timeout",
                };
                let msg = o.error.unwrap_or(o.message);
                // handoff(): vserv runs the next book; the request travels in the result.
                let result = match (&o.handoff, status) {
                    (Some(h), "completed") => serde_json::json!({"handoff": handoff_json(h)}),
                    _ => serde_json::Value::Null,
                };
                done(&br_exid, status, if status == "completed" { "" } else { status }, &msg, result, started)
            }
            Err(e) => done(&br_exid, "failed", "panic", &e.to_string(), serde_json::Value::Null, started),
        };
        if let Some(rl) = &run_log {
            write_run_log(rl, format!("run finished: {} {}", d.status, d.err_msg).trim_end());
        }
        tracing::info!(target: "exec", %br_exid, status = %d.status, "run finished");
        send_done(&ob, d);
    });
}

#[cfg(test)]
mod run_log_tests {
    use super::*;

    #[test]
    fn run_logs_are_written_and_pruned() {
        let base = std::env::temp_dir().join(format!("vgent-runlog-{}", uuid::Uuid::new_v4()));
        let lib = base.join("lib");
        std::fs::create_dir_all(&lib).unwrap();
        let log = open_run_log(&lib, "ex1", "disk_check");
        write_run_log(&log, "log info [check] hello");
        drop(log);
        let text = std::fs::read_to_string(base.join("logs/runs/book/ex1.log")).unwrap();
        assert!(text.contains("run ex1 book disk_check started") && text.contains("[check] hello"));
        let dir = run_log_dir(&lib);
        for i in 0..(200 + 5) {
            std::fs::write(dir.join(format!("old{i}.log")), "x").unwrap();
        }
        prune_run_logs(&dir);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 200, "only the newest run logs stay");
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod host_builtin_tests {
    use super::*;

    /// Every built-in actionbook hands to the embedder in books is provided here
    /// (actionbook/tests/coverage.rs checks the interpreter does the rest).
    #[test]
    fn vgent_provides_every_host_builtin_of_books() {
        let host = RunHost {
            file: Arc::new(Mutex::new(None)),
            meter: Mutex::new(virca_proto::limits::LogMeter::new(Default::default())),
            events_sent: Default::default(),
            ai: Arc::default(),
            br_exid: "t".into(),
            outbox: Arc::default(),
            params: Default::default(),
            cancel: Arc::default(),
        };
        for name in actionbook::host_builtins(actionbook::Mode::Book) {
            match name {
                // Default Host::ai answers exactly "ai not configured"; ours goes to vserv.
                "ai_ask" | "ai_struct" => {
                    let e = host.ai("ask", "q", &Value::Null).unwrap_err();
                    assert_eq!(e, "not connected to vserv", "{name}");
                }
                _ => {
                    let r = host.call_host_fn(name, vec![Value::str("usage")]);
                    assert!(matches!(r, Some(Ok(_))), "{name}: {r:?}");
                }
            }
        }
        // An unknown section is reported in the result; the step goes on.
        let r = host.call_host_fn("inspect", vec![Value::str("nope")]).unwrap().unwrap().to_json();
        assert_eq!(r["status"], "unknown");
    }
}

#[cfg(test)]
mod max_concurrent_tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    fn req(key: &SigningKey, id: &str, ms: u64) -> ExecStart {
        let mut r = ExecStart {
            br_exid: id.into(),
            book: "t".into(),
            source: format!("ACTION \"t\" {{ STEP \"s\" {{ sleep({ms}); ok(); }} }}"),
            params: Default::default(),
            expect: vec![],
            timeout_sec: 60,
            limits: Default::default(),
            signature: String::new(),
        };
        r.signature = sign::sign(key, &sign::exec_digest(&r));
        r
    }

    /// With every slot taken, a new run fails at once with max_runs_exceeded; a freed slot is reused.
    #[test]
    fn runs_use_their_own_pool() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let name =
            rt.block_on(run_pool().spawn_blocking(|| std::thread::current().name().unwrap_or("").to_string())).unwrap();
        assert_eq!(name, "vgent-run");
    }

    #[test]
    fn run_over_the_limit_fails_at_once() {
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build().unwrap();
        rt.block_on(async {
            let key = SigningKey::from_bytes(&[9u8; 32]);
            let pk = sign::public_hex(&key);
            let base = std::env::temp_dir().join(format!("vgent-max-{}", uuid::Uuid::new_v4()));
            let lib_dir = base.join("lib");
            std::fs::create_dir_all(&lib_dir).unwrap();
            let lib = Arc::new(Mutex::new(Lib::new(lib_dir.clone())));
            let runs = Runs::default();
            set_max_concurrent(1);

            start(&runs, &lib, &pk, req(&key, "long", 1500), lib_dir.clone()).await;
            let t = std::time::Instant::now();
            start(&runs, &lib, &pk, req(&key, "short", 0), lib_dir.clone()).await;
            let d = runs.outbox.done_of("short").expect("refused right away");
            assert!(t.elapsed() < Duration::from_millis(200), "no waiting for a slot");
            assert_eq!((d.status.as_str(), d.err_code.as_str()), ("failed", "max_runs_exceeded"));
            assert!(d.err_msg.contains("run.max.concurrent = 1"), "{}", d.err_msg);
            assert!(runs.outbox.done_of("long").is_none(), "the long run is untouched");

            while runs.outbox.done_of("long").is_none() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            assert_eq!(runs.outbox.done_of("long").unwrap().status, "completed");
            start(&runs, &lib, &pk, req(&key, "after", 0), lib_dir.clone()).await;
            while runs.outbox.done_of("after").is_none() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            assert_eq!(runs.outbox.done_of("after").unwrap().status, "completed", "the freed slot is used");
            set_max_concurrent(DEFAULT_MAX_CONCURRENT);
            let _ = std::fs::remove_dir_all(&base);
        });
    }
}
