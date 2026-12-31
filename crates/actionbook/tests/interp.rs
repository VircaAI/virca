// SPDX-License-Identifier: AGPL-3.0-only

//! Interpreter and validator behaviour (Go parity cases).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use actionbook::*;

#[derive(Default)]
struct H {
    params: Vec<(String, String)>,
    reports: Mutex<Vec<(String, Value)>>,
    logs: Mutex<Vec<(LogLevel, String)>>,
    events: Mutex<Vec<(String, StepEvent)>>,
    calls: Mutex<Vec<(String, Vec<Value>)>>,
    cancel: AtomicBool,
    ai_answer: Option<Value>,
}

impl Host for H {
    fn param(&self, key: &str) -> Option<String> {
        self.params.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone())
    }
    fn report(&self, step: &str, data: &Value) {
        self.reports.lock().unwrap().push((step.into(), data.clone()));
    }
    fn log(&self, level: LogLevel, _: Option<&str>, msg: &str) {
        self.logs.lock().unwrap().push((level, msg.into()));
    }
    fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::SeqCst)
    }
    fn call_host_fn(&self, name: &str, args: Vec<Value>) -> Option<Result<Value, String>> {
        self.calls.lock().unwrap().push((name.into(), args.clone()));
        match name {
            "book_run" | "book_start" => Some(Ok(Value::from_pairs(vec![
                ("br_exid", 7.0.into()),
                ("book", args.get(1).cloned().unwrap_or_default()),
                ("ok", true.into()),
                ("status", "completed".into()),
            ]))),
            "now" => Some(Ok(Value::Number(1000.0))),
            "inspect" => Some(Ok(Value::from_pairs(vec![("section", args[0].clone()), ("status", "ok".into())]))),
            "boom" => Some(Err("bad".into())),
            _ => None,
        }
    }
    fn ai(&self, kind: &str, _: &str, _: &Value) -> Result<Value, String> {
        match &self.ai_answer {
            Some(v) => Ok(v.clone()),
            None => Err(format!("no ai for {}", kind)),
        }
    }
    fn step_event(&self, step: &str, event: &StepEvent) {
        self.events.lock().unwrap().push((step.into(), event.clone()));
    }
}

fn run_book(src: &str, h: &H) -> Outcome {
    let s = parse(src).unwrap_or_else(|d| panic!("{}", d[0]));
    run(&s, &FunctionCatalog::new(), Mode::Book, h, RunOptions::default())
}

/// Runs a book saved as `name` (the stored name; there is no @name header).
fn run_named(src: &str, name: &str, h: &H) -> Outcome {
    let s = parse(src).unwrap_or_else(|d| panic!("{}", d[0])).named(name);
    run(&s, &FunctionCatalog::new(), Mode::Book, h, RunOptions::default())
}

fn result_of(body: &str) -> Value {
    let h = H::default();
    let out = run_book(&format!("ACTION \"t\" {{ STEP \"s\" {{ {} }} }}", body), &h);
    assert_eq!(out.status, OutcomeStatus::Ok, "{:?}", out.error);
    last_report(&h)
}

/// The last `report(...)` value: tests read results this way, like operators and AI do.
fn last_report(h: &H) -> Value {
    h.reports.lock().unwrap().last().map(|(_, v)| v.clone()).unwrap_or_default()
}

#[test]
fn reference_semantics_and_auto_extend() {
    let r = result_of("let a = [1]; let b = a; b[3] = 9; let s = {x: a}; s.x[0] = 5; report(a);");
    assert_eq!(r.as_string(), "[5, null, null, 9]");
    let r = result_of("let s = {}; let t = s; t.k.j = 1; t[\"z\"] = 2; report(s);");
    assert_eq!(r.to_json().to_string(), r#"{"k":{"j":1},"z":2}"#);
    let r = result_of("let n; n[2] = 1; report(n);");
    assert_eq!(r.as_string(), "[null, null, 1]");
}

#[test]
fn struct_key_order_and_functions() {
    let r = result_of("let s = {b: 1, a: 2}; s.c = 3; s.b = 4; struct_del(s, \"a\"); s.a = 5; report(keys(s));");
    assert_eq!(r.as_string(), "[b, c, a]");
    let r = result_of("let x; arr_add(x, 1); arr_add(x, 2); report(x);");
    assert_eq!(r.as_string(), "[1, 2]");
    let r = result_of("let m; set(m, \"k\", 1); report(m);");
    assert_eq!(r.to_json().to_string(), r#"{"k":1}"#);
}

#[test]
fn operators_like_go() {
    let r = result_of(
        "report([1 + 2 * 3, \"a\" + 1, 7 % 0, 1 / 0, 1 == \"1\", !null, -\"3\", 10 - 2 - 3, 2 < 3, null || 0, 5 && \"x\", true ? 1 : 2]);",
    );
    assert_eq!(r.as_string(), "[7, a1, 0, 0, true, true, -3, 5, true, false, true, 1]");
    let r = result_of("let x = 0; let r = (x != 0) && (10 / x > 1); report(r);");
    assert!(!r.as_bool());
    let r = result_of("report(this.name + \"/\" + this.task + \"/\" + parent.name);");
    assert_eq!(r.as_string(), "s/t/t");
}

#[test]
fn loops_break_and_iterators() {
    let r = result_of(
        "let out = []; let xs = [\"a\", \"b\", \"c\"]; for xs { arr_add(out, xs.index + xs.current); } \
         for i, v in xs { if i == 1 { break; } arr_add(out, v); } \
         let n = 0; for n < 3 { n = n + 1; } arr_add(out, n); \
         for k, v in {p: 1, q: 2} { arr_add(out, k + v); } report(out);",
    );
    assert_eq!(r.as_string(), "[0a, 1b, 2c, a, 3, p1, q2]");
}

#[test]
fn step_scope_and_action_scope() {
    let h = H::default();
    let out = run_book(
        "ACTION \"t\" { let total = 0; STEP \"a\" { let local = 1; total = total + 5; ok(); } \
         STEP \"b\" { report([total, local]); } }",
        &h,
    );
    assert_eq!(out.status, OutcomeStatus::Ok, "{:?}", out.error);
    assert_eq!(last_report(&h).as_string(), "[5, null]");
}

#[test]
fn fail_runs_cascade_rollback_in_reverse() {
    let h = H::default();
    let out = run_book(
        r#"ACTION "t" {
          STEP "a" { let tag = "A"; ok(); } ROLLBACK { log("rb " + tag); }
          STEP "b" { report("fine"); } ROLLBACK { log("rb B"); }
          STEP "c" { fail("boom"); log("not reached"); } ROLLBACK { log("rb C"); }
          STEP "d" { log("never"); }
        }"#,
        &h,
    );
    assert_eq!(out.status, OutcomeStatus::Failed);
    assert_eq!(out.error.as_deref(), Some("boom"));
    let logs: Vec<String> = h.logs.lock().unwrap().iter().map(|(_, m)| m.clone()).collect();
    assert_eq!(logs, vec!["rb C", "rb B", "rb A"]);
    assert_eq!(out.steps.len(), 3);
    assert!(out.steps.iter().all(|s| s.rolled_back));
    assert_eq!(out.steps[2].status, StepStatus::Failed);
    let ev = h.events.lock().unwrap();
    assert!(ev.iter().any(|(s, e)| s == "a" && *e == StepEvent::RollbackStart));
}

#[test]
fn done_and_handoff_end_the_action() {
    let h = H::default();
    let out = run_book("ACTION \"t\" { STEP \"a\" { done(\"early\"); } STEP \"b\" { fail(); } }", &h);
    assert_eq!(out.status, OutcomeStatus::Done);
    assert_eq!(out.message, "early");
    assert_eq!(out.steps.len(), 1);

    let out = run_book(
        "ACTION \"t\" { STEP \"a\" { handoff(\"next_book\", {pid = 42, f = 1.5}, {timeout = 30}); } STEP \"b\" { fail(); } }",
        &h,
    );
    assert_eq!(out.status, OutcomeStatus::Ok);
    let ho = out.handoff.unwrap();
    assert_eq!(ho.book, "next_book");
    assert_eq!(ho.params, vec![("pid".to_string(), "42".to_string()), ("f".to_string(), "1.5".to_string())]);
    assert_eq!(ho.timeout_sec, 30);
    assert_eq!(out.message, "handoff -> next_book");

    // Handing off to itself is refused by the stored name, whatever a header says (or none).
    let out = run_named("ACTION \"t\" { STEP \"a\" { let n = \"me\"; handoff(n); } }", "me", &h);
    assert_eq!(out.status, OutcomeStatus::Failed);
    let out = run_named("/** @name = other */\nACTION \"t\" { STEP \"a\" { handoff(\"me\"); } }", "me", &h);
    assert_eq!(out.status, OutcomeStatus::Failed);
    let out = run_named("/** @name = me */\nACTION \"t\" { STEP \"a\" { handoff(\"me\"); } }", "other", &h);
    assert_eq!(out.status, OutcomeStatus::Ok, "a header no longer names the book");
    let out = run_book("ACTION \"t\" { STEP \"a\" { handoff(\"x\", {}, {bogus = 1}); } }", &h);
    assert!(out.error.unwrap().contains("unknown option"));
}

#[test]
fn unknown_function_and_collection_errors_fail_the_step() {
    let h = H::default();
    let out = run_book("ACTION \"t\" { STEP \"a\" { nope(); ok(\"x\"); } }", &h);
    assert_eq!(out.status, OutcomeStatus::Failed);
    assert_eq!(out.error.as_deref(), Some("Unknown function: nope"));
    let out = run_book("ACTION \"t\" { STEP \"a\" { arr_add(\"s\", 1); } }", &h);
    assert!(out.error.unwrap().contains("arr must be an array"));
    let out = run_book("ACTION \"t\" { STEP \"a\" { let s = \"x\"; s.k = 1; } }", &h);
    assert!(out.error.unwrap().contains("Cannot use string key on string"));
    // Host function errors are warnings in books (Go hostFuncs).
    let out = run_book("ACTION \"t\" { STEP \"a\" { let r = boom(); report(is_null(r)); } }", &h);
    assert_eq!(out.status, OutcomeStatus::Ok, "{:?}", out.error);
    assert!(last_report(&h).as_bool());
}

#[test]
fn params_report_print_meta_and_logs() {
    let h = H { params: vec![("port".into(), "9090".into())], ..Default::default() };
    let out = run_book(
        "/**\n * @owner = ops\n */\nACTION \"t\" { STEP \"s\" { report({a: 1}); report({}); report(null); \
         info(\"i\"); warn(\"w\"); fatal(\"f\"); \
         report([param(\"port\", 1), param(\"x\", \"d\"), has_param(\"port\"), meta(\"owner\"), meta(\"zz\")]); } }",
        &h,
    );
    assert_eq!(out.status, OutcomeStatus::Ok, "{:?}", out.error);
    assert_eq!(last_report(&h).as_string(), "[9090, d, true, ops, null]");
    let reps = h.reports.lock().unwrap();
    assert_eq!(reps.len(), 2);
    assert_eq!(reps[0].0, "s");
    let levels: Vec<LogLevel> = h.logs.lock().unwrap().iter().map(|(l, _)| *l).collect();
    assert_eq!(levels, vec![LogLevel::Info, LogLevel::Warn, LogLevel::Fatal]);
}

#[test]
fn ai_and_inspect_go_through_the_host() {
    let h = H { ai_answer: Some(Value::from_pairs(vec![("v", "ok".into())])), ..Default::default() };
    let out = run_book("ACTION \"t\" { STEP \"s\" { let r = ai_struct(\"classify\", {data = 1}); report(r.v); } }", &h);
    assert_eq!(out.status, OutcomeStatus::Ok, "{:?}", out.error);
    assert_eq!(last_report(&h).as_string(), "ok");
    let out = run_book("ACTION \"t\" { STEP \"s\" { ai_ask(\"\"); } }", &h);
    assert!(out.error.unwrap().contains("prompt must be a non-empty string"));
    let out = run_book("ACTION \"t\" { STEP \"s\" { let r = inspect(\"usage\"); report(r.status); } }", &h);
    assert_eq!(out.status, OutcomeStatus::Ok, "{:?}", out.error);
    assert_eq!(last_report(&h).as_string(), "ok");
    let none = H::default();
    let out = run_book("ACTION \"t\" { STEP \"s\" { ai_ask(\"q\"); } }", &none);
    assert!(out.error.unwrap().contains("no ai"));
}

#[test]
fn cancel_and_timeout() {
    let h = H::default();
    h.cancel.store(true, Ordering::SeqCst);
    let out = run_book("ACTION \"t\" { STEP \"a\" { ok(); } }", &h);
    assert_eq!(out.status, OutcomeStatus::Cancelled);

    let h = H::default();
    let s = parse("ACTION \"t\" { STEP \"a\" { for true { } } }").unwrap();
    let t = Instant::now();
    let opts = RunOptions { timeout: Some(Duration::from_millis(200)), ..Default::default() };
    let out = run(&s, &FunctionCatalog::new(), Mode::Book, &h, opts);
    assert_eq!(out.status, OutcomeStatus::Timeout);
    assert!(t.elapsed() < Duration::from_secs(3));

    let s = parse("ACTION \"t\" { option({timeout = 0}); STEP \"a\" { sleep(5000); ok(); } }").unwrap();
    let t = Instant::now();
    let out = run(&s, &FunctionCatalog::new(), Mode::Book, &h, RunOptions::default());
    assert_eq!(out.status, OutcomeStatus::Timeout);
    assert!(t.elapsed() < Duration::from_secs(2));
}

#[cfg(unix)]
#[test]
fn yaml_functions_run_with_imports_and_sanitizing() {
    let cat = FunctionCatalog::from_files(vec![(
        "tools".into(),
        r#"
echo_it:
  type: shell
  args:
    - name: s
      type: string
  command: echo {{s}}
  parser: single_value
  returns: string
count_lines:
  type: shell
  command: printf 'a 1\nb 2\n'
  parser: line_separated
  line_parser: space_separated
  fields:
    - {name: k, type: string, index: 0}
    - {name: v, type: number, index: 1}
  returns: array
fails:
  type: shell
  command: exit 4
slow:
  type: shell
  command: sleep 5
  timeout: 1
"#
        .into(),
    )]);
    let h = H::default();
    let go = |src: &str| {
        let s = parse(src).unwrap();
        run(&s, &cat, Mode::Book, &h, RunOptions::default())
    };
    let out = go("import tools; ACTION \"t\" { STEP \"s\" { report([echo_it(\"a;$(id)\"), count_lines()]); } }");
    assert_eq!(out.status, OutcomeStatus::Ok, "{:?}", out.error);
    let r = last_report(&h);
    assert_eq!(r.get_index(0).as_string(), "a;$(id)");
    assert_eq!(r.get_index(1).get_index(1).get_field("v").as_number(), 2.0);
    let out = go("ACTION \"t\" { STEP \"s\" { echo_it(\"x\"); } }");
    assert_eq!(out.error.as_deref(), Some("function echo_it() requires 'import tools;'"));
    let out = go("import tools; ACTION \"t\" { STEP \"s\" { fails(); } }");
    assert_eq!(out.error.as_deref(), Some("fails: exit status 4"));
    let out = go("import tools; ACTION \"t\" { option({function = \"slow\", timeout = 1}); STEP \"s\" { slow(); } }");
    assert_eq!(out.error.as_deref(), Some("slow: timeout after 1s"));
}

#[test]
fn flow_mode_runs_host_functions_and_params() {
    let h = H::default();
    let s = parse(
        r#"/**
 * @param = hosts: hosts, required
 */
ACTION "Flow" {
  let results = [];
  STEP "run" {
    for oid in params.hosts {
      let r = book_run(oid, "disk_full", {threshold = params.threshold});
      arr_add(results, r.book);
    }
    report({books: results, t: now()});
    ok();
  }
}"#,
    )
    .unwrap();
    assert!(validate(&s, &FunctionCatalog::new(), Mode::Flow).is_empty());
    assert_eq!(s.book_refs(), vec!["disk_full"]);
    let params =
        Value::from_pairs(vec![("hosts", Value::array(vec![1.0.into(), 2.0.into()])), ("threshold", 85.0.into())]);
    let opts = RunOptions { params: Some(params), ..Default::default() };
    let out = run(&s, &FunctionCatalog::new(), Mode::Flow, &h, opts);
    assert_eq!(out.status, OutcomeStatus::Ok, "{:?}", out.error);
    assert_eq!(last_report(&h).to_json().to_string(), r#"{"books":["disk_full","disk_full"],"t":1000}"#);
    let calls = h.calls.lock().unwrap();
    assert_eq!(calls.iter().filter(|(n, _)| n == "book_run").count(), 2);
    drop(calls);
    let out = run(
        &parse("ACTION \"f\" { STEP \"s\" { report({over: 2}); } }").unwrap(),
        &FunctionCatalog::new(),
        Mode::Flow,
        &h,
        RunOptions::default(),
    );
    assert_eq!(out.status, OutcomeStatus::Ok, "report() is allowed in flows: {:?}", out.error);
    assert_eq!(last_report(&h).to_json().to_string(), r#"{"over":2}"#);
    let out = run(
        &parse("ACTION \"f\" { STEP \"s\" { handoff(\"x\"); } }").unwrap(),
        &FunctionCatalog::new(),
        Mode::Flow,
        &h,
        RunOptions::default(),
    );
    assert!(out.error.unwrap().contains("not available in ActionFlow"));
}

fn errors(src: &str, mode: Mode, cat: &FunctionCatalog) -> Vec<String> {
    validate(&parse(src).unwrap(), cat, mode)
        .into_iter()
        .filter(|d| d.severity == DiagLevel::Error)
        .map(|d| d.message)
        .collect()
}

fn warnings(src: &str, mode: Mode) -> Vec<String> {
    validate(&parse(src).unwrap(), &FunctionCatalog::new(), mode)
        .into_iter()
        .filter(|d| d.severity == DiagLevel::Warning)
        .map(|d| d.message)
        .collect()
}

#[test]
fn validator_book_rules() {
    let cat = FunctionCatalog::from_files(vec![(
        "ops".into(),
        "kill_it:\n  type: shell\n  severity: critical\n  args:\n    - {name: pid, type: number, required: true}\n  command: kill {{pid}}\nlist_it:\n  type: shell\n  command: ls\n".into(),
    )]);
    let none = FunctionCatalog::new();
    assert_eq!(errors("ACTION \"x\" { nope(); nope(); }", Mode::Book, &none), vec!["Unknown function: nope()"]);
    assert_eq!(errors("ACTION \"x\" { kill_it(1); }", Mode::Book, &cat), vec!["kill_it() requires 'import ops;'"]);
    assert!(errors("import ops; ACTION \"x\" { STEP \"s\" { kill_it(1); } }", Mode::Book, &cat).is_empty());
    let e = errors("ACTION \"x\" { STEP \"a\" { handoff(\"b\"); log(1); } }", Mode::Book, &none);
    assert!(e[0].contains("must be the last statement"));
    let e = errors("ACTION \"x\" { STEP \"a\" { fail(); } ROLLBACK { done(); } }", Mode::Book, &none);
    assert!(e[0].contains("not allowed inside a rollback"));
    let named_errors = |src: &str, name: &str| -> Vec<String> {
        validate(&parse(src).unwrap().named(name), &none, Mode::Book)
            .into_iter()
            .filter(|d| d.severity == DiagLevel::Error)
            .map(|d| d.message)
            .collect()
    };
    let e = named_errors("ACTION \"x\" { STEP \"a\" { handoff(\"me\"); } }", "me");
    assert!(e[0].contains("must not target the actionbook itself"));
    let e = named_errors("/** @name = other */\nACTION \"x\" { STEP \"a\" { handoff(\"me\"); } }", "me");
    assert!(e[0].contains("must not target the actionbook itself"), "the stored name decides");
    assert!(named_errors("/** @name = me */\nACTION \"x\" { STEP \"a\" { handoff(\"me\"); } }", "other").is_empty());
    assert!(
        named_errors("ACTION \"x\" { STEP \"a\" { handoff(\"me\", {}, {prescription = true}); } }", "me").is_empty()
    );
    // @name is not used: a warning, not an error, so old content still saves.
    let w = warnings("/** @name = me */\nACTION \"x\" { STEP \"a\" { ok(); } }", Mode::Book);
    assert!(w.iter().any(|m| m == "@name is not used: the name is set when saving"), "{w:?}");
    assert!(errors("/** @name = me */\nACTION \"x\" { STEP \"a\" { ok(); } }", Mode::Book, &none).is_empty());
    let e = errors(
        "import ops; ACTION \"x\" { STEP \"a\" { let p = ai_ask(\"pid?\"); let q = p + 1; kill_it(q); } }",
        Mode::Book,
        &cat,
    );
    assert!(e[0].contains("receives an AI answer (q)"), "{:?}", e);
    assert!(errors(
        "import ops; ACTION \"x\" { STEP \"a\" { let p = ai_ask(\"pid?\"); if p == \"1\" { kill_it(1); } } }",
        Mode::Book,
        &cat
    )
    .is_empty());
    let e = errors("ACTION \"x\" { STEP \"a\" { fail(); } ROLLBACK { ai_ask(\"q\"); } }", Mode::Book, &none);
    assert!(e[0].contains("rollback must be deterministic"));
    let w = warnings(
        "ACTION \"x\" { for true { ai_ask(\"q\", {bogus = 1}); } inspect(\"nope\", {zz = 1}); len(1, 2); }",
        Mode::Book,
    );
    assert!(w.iter().any(|m| m.contains("inside a for loop")));
    assert!(w.iter().any(|m| m.contains("should be called inside a STEP")));
    assert!(w.iter().any(|m| m.contains("unknown option \"bogus\"")));
    assert!(w.iter().any(|m| m.contains("unknown section \"nope\"")));
    assert!(w.iter().any(|m| m.contains("unknown option \"zz\"")));
    assert!(w.iter().any(|m| m.contains("len() takes 1 argument(s), got 2")));
}

#[test]
fn ai_tier_and_profile_options_validate_cleanly() {
    let src = "ACTION \"x\" { STEP \"a\" { let t = ai_ask(\"q\", {tier = \"strong\"}); let s = ai_struct(\"q\", {profile = \"fast\"}); log(t); log(s); } }";
    assert!(errors(src, Mode::Book, &FunctionCatalog::new()).is_empty());
    let w = warnings(src, Mode::Book);
    assert!(w.is_empty(), "{:?}", w);
}

#[test]
fn validator_flow_rules() {
    let none = FunctionCatalog::new();
    let e = errors("import system; ACTION \"f\" { report(1); handoff(\"x\"); book_run(1, \"a\"); }", Mode::Flow, &none);
    assert_eq!(e.len(), 3, "{:?}", e); // import, handoff (+ handoff not last); report() is allowed in flows
    let e = errors("ACTION \"f\" { let b = \"disk\"; book_start(1, b); }", Mode::Flow, &none);
    assert!(e[0].contains("must be a string literal"));
    let e =
        errors("ACTION \"f\" { STEP \"s\" { let r = ai_struct(\"q\"); book_run(r.oid, \"a\"); } }", Mode::Flow, &none);
    assert!(e.is_empty(), "{:?}", e);
    let e = errors(
        "ACTION \"f\" { STEP \"s\" { let r = ai_struct(\"q\"); book_run(1, \"a\", {p = r}); } }",
        Mode::Flow,
        &none,
    );
    assert!(e[0].contains("receives an AI answer"), "{:?}", e);
    let e = errors("ACTION \"f\" { book_run(1, \"a\"); }", Mode::Book, &none);
    assert_eq!(e, vec!["Unknown function: book_run()"]);
    assert!(warnings("ACTION \"f\" { STEP \"s\" { } ROLLBACK { } }", Mode::Flow)
        .iter()
        .any(|w| w.contains("rollback")));
}

#[test]
fn script_queries_and_severity() {
    let cat = FunctionCatalog::from_files(vec![
        (
            "ops".into(),
            "w:\n  type: shell\n  severity: warning\n  command: x\nl:\n  type: shell\n  command: x\n".into(),
        ),
        ("critical_x".into(), "c:\n  type: shell\n  command: x\n".into()),
    ]);
    let s = parse("/**\n * @description = d\n */\nimport ops;\nACTION \"Title\" { STEP \"a\" { l(); log(w()); } STEP \"b\" { l(); } }").unwrap().named("n");
    assert_eq!(s.name(), Some("n"));
    assert_eq!(s.header().description.as_deref(), Some("d"));
    assert_eq!(s.header().title, "Title");
    assert_eq!(s.imports(), vec!["ops"]);
    assert_eq!(s.called_functions(), vec!["l", "log", "w"]);
    assert_eq!(s.step_names(), vec!["a", "b"]);
    assert_eq!(max_severity(&s, &cat), Severity::Warning);
    let s2 = parse("ACTION \"x\" { log(1); }").unwrap();
    assert_eq!(max_severity(&s2, &cat), Severity::Normal);
    let s3 = parse("import critical_x; ACTION \"x\" { c(); }").unwrap();
    assert_eq!(max_severity(&s3, &cat), Severity::Critical);
}

#[test]
fn parse_errors_have_positions() {
    let d = parse("ACTION \"x\" {\n  STEP \"s\" {\n    let = 1;\n  }\n}").unwrap_err();
    assert_eq!((d[0].line, d[0].col), (3, 9));
    assert_eq!(d[0].severity, DiagLevel::Error);
    assert!(parse("import x\nACTION \"y\" {}").is_err());
    assert!(parse("ACTION \"y\" { let t = \"\"\"no newline\"\"\"; }").is_err());
}

#[test]
fn outline_groups_calls_by_step() {
    let s = parse(
        "import f;\nACTION \"t\" {\n log(1);\n STEP \"a\" {\n  for x in [1] { rm(\"/tmp/x\", x); }\n } ROLLBACK { undo(); }\n STEP \"b\" { if true { ls(path); } }\n}",
    )
    .unwrap();
    let o = s.outline();
    assert_eq!(o.title, "t");
    assert_eq!(o.calls[0].name, "log");
    assert_eq!(o.steps.len(), 2);
    let a = &o.steps[0];
    assert_eq!((a.name.as_str(), a.calls[0].name.as_str()), ("a", "rm"));
    assert!(a.calls[0].in_loop);
    assert_eq!(a.calls[0].args, vec!["\"/tmp/x\"".to_string(), "x".to_string()]);
    assert_eq!(a.rollback[0].name, "undo");
    assert!(o.steps[1].calls[0].in_branch);
    assert_eq!(o.steps[1].calls[0].args, vec!["path".to_string()]);
}

#[test]
fn bool_args_accept_only_booleans() {
    let cat = FunctionCatalog::from_files(vec![(
        "t".into(),
        "flag:\n  type: shell\n  args:\n    - {name: on, type: bool}\n  command: echo {{on}}\n  parser: single_value\n"
            .into(),
    )]);
    let h = H::default();
    let run_with = |arg: &str| {
        let s = parse(&format!("import t; ACTION \"t\" {{ STEP \"s\" {{ report(flag({arg})); }} }}")).unwrap();
        run(&s, &cat, Mode::Book, &h, RunOptions::default())
    };
    let out = run_with("\"yes\"");
    assert_eq!(out.status, OutcomeStatus::Ok, "{:?}", out.error);
    assert_eq!(last_report(&h).as_string(), "true");
    let out = run_with("\"$(id)\"");
    assert!(out.error.unwrap_or_default().contains("invalid bool value"));
}

#[test]
fn failed_argument_aborts_before_outer_call() {
    let cat = FunctionCatalog::from_files(vec![(
        "t".into(),
        "bad:\n  type: shell\n  command: exit 2\n  parser: single_value\nouter:\n  type: shell\n  args:\n    - {name: x, type: string}\n  command: echo RAN:{{x}}\n  parser: single_value\n"
            .into(),
    )]);
    let h = H::default();
    let s = parse("import t; ACTION \"t\" { STEP \"s\" { report(outer(bad())); ok(\"done\"); } }").unwrap();
    let out = run(&s, &cat, Mode::Book, &h, RunOptions::default());
    assert_eq!(out.status, OutcomeStatus::Failed);
    assert!(out.error.as_deref().unwrap_or_default().contains("bad: exit status 2"));
    assert!(h.reports.lock().unwrap().is_empty(), "outer() and report() must not run after bad() fails");
}

/// A host that records snapshots and answers `now`.
#[derive(Default)]
struct SnapHost {
    snaps: Mutex<Vec<(Option<String>, serde_json::Value)>>,
    nows: Mutex<u32>,
}

impl Host for SnapHost {
    fn param(&self, _: &str) -> Option<String> {
        None
    }
    fn report(&self, _: &str, _: &Value) {}
    fn log(&self, _: LogLevel, _: Option<&str>, _: &str) {}
    fn cancelled(&self) -> bool {
        false
    }
    fn call_host_fn(&self, name: &str, args: Vec<Value>) -> Option<Result<Value, String>> {
        match name {
            "now" => {
                *self.nows.lock().unwrap() += 1;
                Some(Ok(Value::Number(5000.0)))
            }
            "book_wait" => Some(Ok(Value::from_pairs(vec![("ok", true.into()), ("br_exid", args[0].clone())]))),
            "book_start" => Some(Ok(Value::from_pairs(vec![("br_exid", "1".into())]))),
            _ => None,
        }
    }
    fn wants_snapshots(&self) -> bool {
        true
    }
    fn snapshot(&self, step: Option<&str>, vars: &Value) {
        self.snaps.lock().unwrap().push((step.map(str::to_string), vars.to_json()));
    }
}

#[test]
fn flow_snapshots_at_step_end_and_before_waits_and_elapsed_uses_host_time() {
    let src = "ACTION \"f\" { g = 1; STEP \"a\" { x = 2; h = book_start(\"web\", \"b\"); r = book_wait(h.br_exid); } STEP \"b\" { e = elapsed(1000); report(e); } }";
    let s = parse(src).unwrap();
    let h = SnapHost::default();
    let out = run(&s, &FunctionCatalog::new(), Mode::Flow, &h, RunOptions::default());
    assert_eq!(out.status, OutcomeStatus::Ok, "{:?}", out.error);
    let snaps = h.snaps.lock().unwrap();
    assert_eq!(snaps.len(), 3, "{snaps:?}");
    // Before book_wait: step locals and globals, sorted; `r` is not bound yet.
    assert_eq!(snaps[0].0.as_deref(), Some("a"));
    assert_eq!(snaps[0].1["g"], 1);
    assert_eq!(snaps[0].1["x"], 2);
    assert!(snaps[0].1.get("r").is_none());
    assert_eq!(snaps[1].0.as_deref(), Some("a"));
    assert_eq!(snaps[1].1["r"]["ok"], true);
    assert_eq!(snaps[2].1["e"], 4000);
    assert_eq!(*h.nows.lock().unwrap(), 1);
}

#[test]
fn concurrency_header_is_a_whole_number_of_one_or_more_in_flows_only() {
    let check = |src: &str, mode: Mode| -> Vec<String> {
        let s = parse(src).unwrap();
        validate(&s, &FunctionCatalog::new(), mode)
            .iter()
            .map(|x| x.to_string())
            .filter(|x| x.contains("@concurrency"))
            .collect()
    };
    assert!(check("/**\n * @concurrency = 1\n */\nACTION \"f\" { report(1); }", Mode::Flow).is_empty());
    assert!(check("/**\n * @concurrency = 12\n */\nACTION \"f\" { report(1); }", Mode::Flow).is_empty());
    for bad in ["0", "-1", "two", "1.5", ""] {
        let d = check(&format!("/**\n * @concurrency = {bad}\n */\nACTION \"f\" {{ report(1); }}"), Mode::Flow);
        assert!(d.iter().any(|x| x.contains("a whole number, 1 or more")), "{bad}: {d:?}");
    }
    let d = check("/**\n * @concurrency = 2\n */\nACTION \"b\" { ok(); }", Mode::Book);
    assert!(d.iter().any(|x| x.contains("@concurrency applies only to ActionFlow")), "{d:?}");
    let s = parse("ACTION \"f\" { report(1); }").unwrap();
    assert_eq!(s.header().concurrency_or_default(), actionbook::DEFAULT_FLOW_CONCURRENCY);
}

#[test]
fn durable_header_only_in_flows() {
    let s = parse("/**\n * @durable = true\n */\nACTION \"b\" { ok(); }").unwrap();
    assert!(s.header().durable);
    let d = validate(&s, &FunctionCatalog::new(), Mode::Book);
    assert!(d.iter().any(|x| x.to_string().contains("@durable applies only to ActionFlow")), "{d:?}");
    let d = validate(&s, &FunctionCatalog::new(), Mode::Flow);
    assert!(!d.iter().any(|x| x.to_string().contains("@durable")), "{d:?}");
}

/// A host whose sleep waits in short slices and wakes on a cancel, like vserv's flow sleep.
#[derive(Default)]
struct SleepHost {
    cancel: AtomicBool,
    reports: Mutex<Vec<Value>>,
}

impl Host for SleepHost {
    fn param(&self, _: &str) -> Option<String> {
        None
    }
    fn report(&self, _: &str, data: &Value) {
        self.reports.lock().unwrap().push(data.clone());
    }
    fn log(&self, _: LogLevel, _: Option<&str>, _: &str) {}
    fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::SeqCst)
    }
    fn call_host_fn(&self, name: &str, args: Vec<Value>) -> Option<Result<Value, String>> {
        match name {
            "sleep" => {
                let until = Instant::now() + Duration::from_millis(args[0].as_number() as u64);
                while Instant::now() < until && !self.cancelled() {
                    std::thread::sleep(Duration::from_millis(50));
                }
                Some(Ok(Value::Null))
            }
            _ => None,
        }
    }
}

/// Runs `src` in `mode` and cancels it after 300 ms: the outcome, what it reported and how long it took.
fn cancel_during_sleep(src: &str, mode: Mode) -> (Outcome, Vec<Value>, Duration) {
    let s = parse(src).unwrap_or_else(|d| panic!("{}", d[0]));
    let h = SleepHost::default();
    let t = Instant::now();
    let out = std::thread::scope(|sc| {
        sc.spawn(|| {
            std::thread::sleep(Duration::from_millis(300));
            h.cancel.store(true, Ordering::SeqCst);
        });
        run(&s, &FunctionCatalog::new(), mode, &h, RunOptions::default())
    });
    let reports = h.reports.lock().unwrap().clone();
    (out, reports, t.elapsed())
}

#[test]
fn a_flow_cancelled_during_sleep_ends_cancelled_and_runs_nothing_after_it() {
    // Statements after the sleep, in the STEP and after it.
    let (out, reports, took) = cancel_during_sleep(
        "ACTION \"f\" { STEP \"s\" { report(\"before\"); sleep(100000); report(\"after\"); } report(\"end\"); }",
        Mode::Flow,
    );
    assert_eq!(out.status, OutcomeStatus::Cancelled, "{:?}", out.error);
    assert_eq!(reports, vec![Value::from("before")], "nothing after the sleep runs");
    assert!(took < Duration::from_millis(1300), "a cancel stops sleep(100000) within about a second: {took:?}");
    // The sleep is the last statement: still cancelled, not ok.
    let (out, _, took) = cancel_during_sleep("ACTION \"f\" { sleep(100000); }", Mode::Flow);
    assert_eq!(out.status, OutcomeStatus::Cancelled, "{:?}", out.error);
    assert!(took < Duration::from_millis(1300), "{took:?}");
    // Woken inside an expression: the call around it does not run either.
    let (out, reports, _) = cancel_during_sleep("ACTION \"f\" { STEP \"s\" { report(sleep(100000)); } }", Mode::Flow);
    assert_eq!(out.status, OutcomeStatus::Cancelled);
    assert!(reports.is_empty(), "{reports:?}");
}

#[test]
fn a_book_cancelled_during_sleep_ends_cancelled_and_runs_nothing_after_it() {
    let (out, reports, took) = cancel_during_sleep(
        "ACTION \"b\" { STEP \"s\" { report(\"before\"); sleep(100000); report(\"after\"); ok(); } }",
        Mode::Book,
    );
    assert_eq!(out.status, OutcomeStatus::Cancelled, "{:?}", out.error);
    assert_eq!(reports, vec![Value::from("before")]);
    assert!(took < Duration::from_millis(1300), "{took:?}");
    let (out, _, _) = cancel_during_sleep("ACTION \"b\" { sleep(100000); }", Mode::Book);
    assert_eq!(out.status, OutcomeStatus::Cancelled);
}
