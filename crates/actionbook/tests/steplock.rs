// SPDX-License-Identifier: AGPL-3.0-only

//! STEP options (named locks). Each test uses its own lock keys: tests run in parallel and the
//! lock table is process-wide.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use actionbook::steplock::{self, LockGuard};
use actionbook::*;

#[derive(Default)]
struct H {
    logs: Mutex<Vec<String>>,
    events: Mutex<Vec<(String, StepEvent)>>,
    cancel: AtomicBool,
}

impl Host for H {
    fn param(&self, _: &str) -> Option<String> {
        None
    }
    fn report(&self, _: &str, _: &Value) {}
    fn log(&self, _: LogLevel, _: Option<&str>, msg: &str) {
        self.logs.lock().unwrap().push(msg.into());
    }
    fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::SeqCst)
    }
    fn call_host_fn(&self, _: &str, _: Vec<Value>) -> Option<Result<Value, String>> {
        None
    }
    fn run_id(&self) -> String {
        "77".into()
    }
    fn step_event(&self, step: &str, event: &StepEvent) {
        self.events.lock().unwrap().push((step.into(), event.clone()));
    }
}

/// Takes key as another run (4242) would, until the guard is dropped.
fn hold(key: &str) -> LockGuard {
    steplock::acquire(key, "4242", Duration::ZERO, &|| false).expect("hold")
}

fn run_book(src: &str, h: &H) -> (Outcome, Duration) {
    let s = parse(src).unwrap_or_else(|d| panic!("{}", d[0]));
    let start = Instant::now();
    let out = run(&s, &FunctionCatalog::new(), Mode::Book, h, RunOptions::default());
    (out, start.elapsed())
}

fn rollbacks(h: &H) -> Vec<String> {
    h.events.lock().unwrap().iter().filter(|(_, e)| *e == StepEvent::RollbackStart).map(|(s, _)| s.clone()).collect()
}

#[test]
fn step_without_options_still_runs() {
    let (out, _) = run_book(r#"ACTION "a" { STEP "s" { log("x"); } }"#, &H::default());
    assert_eq!(out.status, OutcomeStatus::Ok);
}

#[test]
fn step_empty_options_are_allowed() {
    let src = r#"ACTION "a" { STEP "s" () { log("x"); } }"#;
    let (out, _) = run_book(src, &H::default());
    assert_eq!(out.status, OutcomeStatus::Ok);
    assert!(validate(&parse(src).unwrap(), &FunctionCatalog::new(), Mode::Book).is_empty());
}

#[test]
fn step_lock_is_released_when_the_step_ends() {
    let (out, _) = run_book(r#"ACTION "a" { STEP "s" (lock = "t-release") { log("x"); } }"#, &H::default());
    assert_eq!(out.status, OutcomeStatus::Ok);
    assert!(!steplock::is_known("t-release"));
    drop(hold("t-release"));
}

#[test]
fn step_lock_is_released_when_the_step_fails() {
    let (out, _) =
        run_book(r#"ACTION "a" { STEP "s" (lock = "t-fail") { fail("no"); } rollback { log("r"); } }"#, &H::default());
    assert_eq!(out.status, OutcomeStatus::Failed);
    assert!(!steplock::is_known("t-fail"));
}

#[test]
fn step_lock_nowait_fails_at_once_and_skips_the_body_and_its_rollback() {
    let _g = hold("t-busy");
    let h = H::default();
    let (out, took) = run_book(
        r#"
ACTION "a" {
  STEP "first" { log("1"); } rollback { log("undo first"); }
  STEP "s" (lock = "t-" + "busy", nowait = true) { fail("body ran"); } rollback { log("own rollback ran"); }
}"#,
        &h,
    );
    assert_eq!(out.status, OutcomeStatus::Failed);
    assert!(took < Duration::from_secs(1));
    let msg = &out.steps.last().unwrap().message;
    assert!(msg.starts_with("lock_busy: ") && msg.contains("4242"), "{msg}");
    assert_eq!(rollbacks(&h), vec!["first".to_string()]);
}

#[test]
fn step_lock_wait_times_out() {
    let _g = hold("t-timeout");
    let h = H::default();
    let (out, took) = run_book(r#"ACTION "a" { STEP "s" (lock = "t-timeout", wait = 0.3) { log("x"); } }"#, &h);
    assert_eq!(out.status, OutcomeStatus::Failed);
    assert!(took >= Duration::from_millis(250) && took < Duration::from_secs(2), "{took:?}");
    assert!(out.steps[0].message.starts_with("lock_timeout: "), "{}", out.steps[0].message);
    assert!(h.logs.lock().unwrap().iter().any(|l| l.starts_with("waiting up to")));
}

#[test]
fn step_lock_wait_gets_the_lock_when_freed() {
    let g = hold("t-wait");
    let t = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(200));
        drop(g);
    });
    let h = H::default();
    let (out, took) = run_book(r#"ACTION "a" { STEP "s" (lock = "t-wait", wait = 5) { log("x"); } }"#, &h);
    t.join().unwrap();
    assert_eq!(out.status, OutcomeStatus::Ok);
    assert!(took >= Duration::from_millis(150));
    assert!(h.logs.lock().unwrap().iter().any(|l| l == r#"lock "t-wait" taken"#));
}

#[test]
fn step_lock_wait_stops_on_cancel() {
    let _g = hold("t-cancel");
    let h = Arc::new(H::default());
    let h2 = h.clone();
    let t = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(200));
        h2.cancel.store(true, Ordering::SeqCst);
    });
    let (out, took) = run_book(r#"ACTION "a" { STEP "s" (lock = "t-cancel", wait = 60) { log("x"); } }"#, &h);
    t.join().unwrap();
    assert_eq!(out.status, OutcomeStatus::Cancelled);
    assert!(took < Duration::from_secs(2), "{took:?}");
}

#[test]
fn step_lock_runs_same_key_one_at_a_time() {
    let src = r#"ACTION "a" { STEP "s" (lock = "t-serial", wait = 10) { sleep(150); } }"#;
    let start = Instant::now();
    let ts: Vec<_> = (0..3).map(|_| std::thread::spawn(move || run_book(src, &H::default()).0.status)).collect();
    for t in ts {
        assert_eq!(t.join().unwrap(), OutcomeStatus::Ok);
    }
    assert!(start.elapsed() >= Duration::from_millis(400), "runs overlapped: {:?}", start.elapsed());
}

#[test]
fn step_lock_bad_value_fails_the_step() {
    let (out, _) = run_book(r#"ACTION "a" { STEP "s" (lock = "", nowait = true) { log("x"); } }"#, &H::default());
    assert_eq!(out.status, OutcomeStatus::Failed);
    assert!(out.steps[0].message.contains("non-empty"), "{}", out.steps[0].message);
    let (out, _) = run_book(r#"ACTION "a" { STEP "s" (lock = "t-bad", wait = "x") { log("x"); } }"#, &H::default());
    assert!(out.steps[0].message.contains("wait must be a number"), "{}", out.steps[0].message);
}

#[test]
fn validator_step_options() {
    let cases = [
        (r#"STEP "s" (lock = "k", wait = 30) { log("x"); }"#, ""),
        (r#"STEP "s" (lock = "k", nowait = true) { log("x"); }"#, ""),
        (r#"STEP "s" (lock = "k") { log("x"); }"#, ""),
        (r#"STEP "s" () { log("x"); }"#, ""),
        (r#"STEP "s" (lokc = "k") { log("x"); }"#, "unknown STEP option"),
        (r#"STEP "s" (lock = "k", lock = "j") { log("x"); }"#, "given twice"),
        (r#"STEP "s" (wait = 30) { log("x"); }"#, "need lock"),
        (r#"STEP "s" (lock = "k", wait = 30, nowait = true) { log("x"); }"#, "cannot be used together"),
        (r#"STEP "s" (lock = "k", wait = 100000) { log("x"); }"#, "0..86400"),
        (r#"STEP "s" (lock = "") { log("x"); }"#, "must not be empty"),
        (r#"STEP "s" (timeout = 60) { log("x"); }"#, ""),
        (r#"STEP "s" (lock = "k", wait = 5, timeout = 0.5) { log("x"); }"#, ""),
        (r#"STEP "s" (timeout = 0) { log("x"); }"#, "STEP option timeout must be > 0 and at most 86400 seconds"),
        (r#"STEP "s" (timeout = 90000) { log("x"); }"#, "STEP option timeout must be > 0 and at most 86400 seconds"),
    ];
    for (src, want) in cases {
        let s = parse(&format!(r#"ACTION "a" {{ {src} }}"#)).unwrap_or_else(|d| panic!("{src}: {}", d[0]));
        let d: Vec<_> = validate(&s, &FunctionCatalog::new(), Mode::Book)
            .into_iter()
            .filter(|d| d.severity == DiagLevel::Error)
            .collect();
        if want.is_empty() {
            assert!(d.is_empty(), "{src}: {d:?}");
        } else {
            assert!(d.iter().any(|x| x.message.contains(want)), "{src}: want {want:?}, got {d:?}");
        }
    }
}

#[test]
fn step_timeout_fails_a_slow_body_and_runs_its_own_rollback() {
    let h = H::default();
    let (out, took) = run_book(
        r#"
ACTION "a" {
  STEP "first" { log("1"); } rollback { log("undo first"); }
  STEP "slow" (timeout = 0.3) { sleep(5000); log("after"); } rollback { log("undo slow"); }
}"#,
        &h,
    );
    assert_eq!(out.status, OutcomeStatus::Failed);
    assert!(took < Duration::from_secs(2), "{took:?}");
    let msg = &out.steps.last().unwrap().message;
    assert_eq!(msg, r#"step_timeout: STEP "slow" ran longer than 300ms"#);
    assert_eq!(rollbacks(&h), vec!["slow".to_string(), "first".to_string()]);
    let logs = h.logs.lock().unwrap();
    assert!(logs.iter().any(|l| l == "undo slow") && !logs.iter().any(|l| l == "after"), "{logs:?}");
}

#[test]
fn step_timeout_fast_body_passes() {
    let (out, _) = run_book(r#"ACTION "a" { STEP "s" (timeout = 5) { log("x"); } }"#, &H::default());
    assert_eq!(out.status, OutcomeStatus::Ok, "{:?}", out.error);
}

#[test]
fn step_timeout_does_not_count_the_lock_wait() {
    let g = hold("t-timeout-lock");
    let t = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(400));
        drop(g);
    });
    let (out, _) = run_book(
        r#"ACTION "a" { STEP "s" (lock = "t-timeout-lock", wait = 5, timeout = 0.3) { sleep(100); } }"#,
        &H::default(),
    );
    t.join().unwrap();
    assert_eq!(out.status, OutcomeStatus::Ok, "{:?}", out.error);
}

#[test]
fn step_timeout_bad_value_fails_the_step() {
    let (out, _) = run_book(r#"ACTION "a" { STEP "s" (timeout = "x") { log("x"); } }"#, &H::default());
    assert_eq!(out.steps[0].message, "STEP option timeout must be a number of seconds > 0, got string");
    let (out, _) = run_book(r#"ACTION "a" { STEP "s" (timeout = 0) { log("x"); } }"#, &H::default());
    assert_eq!(out.steps[0].message, "STEP option timeout must be a number of seconds > 0, got 0");
}

#[cfg(unix)]
#[test]
fn step_timeout_kills_a_shell_command() {
    let cat = FunctionCatalog::from_files(vec![("tools".into(), "slow:\n  type: shell\n  command: sleep 5\n".into())]);
    let h = H::default();
    let s = parse(
        r#"import tools; ACTION "a" { STEP "s" (timeout = 0.3) { slow(); log("after"); } rollback { log("undo"); } STEP "next" { log("n"); } }"#,
    )
    .unwrap();
    let start = Instant::now();
    let out = run(&s, &cat, Mode::Book, &h, RunOptions::default());
    assert!(start.elapsed() < Duration::from_secs(2), "{:?}", start.elapsed());
    assert_eq!(out.status, OutcomeStatus::Failed);
    assert!(out.steps[0].message.starts_with("step_timeout: "), "{}", out.steps[0].message);
    assert_eq!(rollbacks(&h), vec!["s".to_string()]);
    assert_eq!(out.steps.len(), 1);
}

#[test]
fn run_deadline_wins_over_a_later_step_timeout() {
    let s = parse(r#"ACTION "a" { STEP "s" (timeout = 60) { sleep(5000); } }"#).unwrap();
    let opts = RunOptions { timeout: Some(Duration::from_millis(300)), ..Default::default() };
    let out = run(&s, &FunctionCatalog::new(), Mode::Book, &H::default(), opts);
    assert_eq!(out.status, OutcomeStatus::Timeout);
}

#[test]
fn step_options_take_assign_and_colon_forms() {
    for src in [
        r#"ACTION "a" { STEP "s" (lock = "t-forms-a", wait = 5, timeout = 5) { log("x"); } }"#,
        r#"ACTION "a" { STEP "s" (lock: "t-forms-c", wait: 5, timeout: 5) { log("x"); } }"#,
        r#"ACTION "a" { STEP "s" (lock = "t-forms-m", nowait: true) { log("x"); } }"#,
    ] {
        let s = parse(src).unwrap_or_else(|d| panic!("{src}: {}", d[0]));
        assert!(validate(&s, &FunctionCatalog::new(), Mode::Book).is_empty(), "{src}");
        let (out, _) = run_book(src, &H::default());
        assert_eq!(out.status, OutcomeStatus::Ok, "{src}: {:?}", out.error);
    }
}
