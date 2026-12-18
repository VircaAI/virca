// SPDX-License-Identifier: AGPL-3.0-only

//! Every built-in in `builtin_names(mode)` either runs inside the interpreter or is listed in
//! `host_builtins(mode)` and handed to the embedder. vgent and vserv test that they provide the
//! host part; together the two checks keep the function list honest.

use std::sync::Mutex;

use actionbook::*;

/// Provides nothing: records what the interpreter asked the embedder for.
#[derive(Default)]
struct Bare {
    asked: Mutex<Vec<String>>,
}

impl Host for Bare {
    fn param(&self, _: &str) -> Option<String> {
        None
    }
    fn report(&self, _: &str, _: &Value) {}
    fn log(&self, _: LogLevel, _: Option<&str>, _: &str) {}
    fn cancelled(&self) -> bool {
        false
    }
    fn call_host_fn(&self, name: &str, _: Vec<Value>) -> Option<Result<Value, String>> {
        self.asked.lock().unwrap().push(name.into());
        None
    }
    fn ai(&self, kind: &str, _: &str, _: &Value) -> Result<Value, String> {
        self.asked.lock().unwrap().push(if kind == "ask" { "ai_ask" } else { "ai_struct" }.into());
        Err("ai not configured".into())
    }
}

/// Calls `name` with 0..=4 arguments (plausible values, so argument checks pass where they can)
/// and returns every failure message and the names the embedder was asked for.
fn probe(mode: Mode, name: &str) -> (Vec<String>, Vec<String>) {
    let host = Bare::default();
    let mut errors = Vec::new();
    let vals = ["\"usage\"", "{}", "1", "\"x\""];
    for n in 0..=4 {
        let args = vals.iter().take(n).cloned().collect::<Vec<_>>().join(", ");
        let src = format!("ACTION \"t\" {{ STEP \"s\" {{ let r = {name}({args}); }} }}");
        let Ok(script) = parse(&src) else { continue };
        let opts = RunOptions { timeout: Some(std::time::Duration::from_secs(5)), ..Default::default() };
        let out = run(&script, &FunctionCatalog::new(), mode, &host, opts);
        if let Some(e) = out.error {
            errors.push(e);
        }
    }
    let asked = host.asked.lock().unwrap().clone();
    (errors, asked)
}

fn missing(e: &str) -> bool {
    e.contains("Unknown function")
        || e.contains("not provided by this runtime")
        || e.contains("not supported by this runtime")
}

#[test]
fn every_builtin_runs_in_the_interpreter_or_is_a_host_builtin() {
    for mode in [Mode::Book, Mode::Flow, Mode::Page] {
        let host = host_builtins(mode);
        for name in builtin_names(mode) {
            let (errors, asked) = probe(mode, name);
            if host.contains(&name) {
                assert!(
                    asked.iter().any(|a| a == name),
                    "{mode:?} {name}: listed as a host built-in but never handed to the host"
                );
            } else {
                let bad: Vec<_> = errors.iter().filter(|e| missing(e)).collect();
                assert!(bad.is_empty(), "{mode:?} {name}: needs the embedder but is not in host_builtins: {bad:?}");
            }
        }
        for name in &host {
            assert!(builtin_names(mode).contains(name), "{mode:?} {name}: in host_builtins but not a built-in");
        }
    }
}
