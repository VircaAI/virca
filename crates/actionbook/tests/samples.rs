// SPDX-License-Identifier: AGPL-3.0-only

//! Parse and validate every embedded VIRCA library ActionBook against the OS catalogs,
//! and run a read-only smoke ActionBook on macOS.

use std::path::{Path, PathBuf};
#[cfg(target_os = "macos")]
use std::sync::Mutex;

use actionbook::*;

fn library_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../library")
}

fn load_library_os(lib: &Path, os: &str) -> FunctionCatalog {
    fn walk_os(dir: &Path, os_file: &str, out: &mut Vec<(String, String)>) {
        let Ok(rd) = std::fs::read_dir(dir) else { return };
        let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
        entries.sort();
        for p in entries {
            if p.is_dir() {
                walk_os(&p, os_file, out);
            } else if p.file_name().and_then(|n| n.to_str()) == Some(os_file) {
                if let Some(group) = p.parent().and_then(|g| g.file_name()).and_then(|n| n.to_str()) {
                    let text = std::fs::read_to_string(&p).expect("read library yaml");
                    out.push((group.to_string(), text));
                }
            }
        }
    }
    let mut files = Vec::new();
    walk_os(&lib.join("functions"), &format!("{os}.yaml"), &mut files);
    FunctionCatalog::from_files(files)
}

fn acts(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let p = e.path();
        if p.is_dir() {
            acts(&p, out);
        } else if p.extension().is_some_and(|x| x == "book") {
            out.push(p);
        }
    }
}

#[test]
fn every_sample_parses_and_validates() {
    let lib = library_dir();
    assert!(lib.is_dir(), "library dir missing at {}", lib.display());
    let linux = load_library_os(&lib, "linux");
    let darwin = load_library_os(&lib, "darwin");
    assert!(linux.len() > 100 && darwin.len() > 100, "linux={} darwin={}", linux.len(), darwin.len());

    let mut files = Vec::new();
    acts(&lib.join("books"), &mut files);
    files.sort();
    assert!(!files.is_empty(), "no library books found");

    let mut failures = Vec::new();
    for f in &files {
        let src = std::fs::read_to_string(f).unwrap();
        let script = match parse(&src) {
            Ok(s) => s,
            Err(d) => {
                failures.push(format!("{}: {}", f.display(), d[0]));
                continue;
            }
        };
        for (os_name, cat) in [("linux", &linux), ("darwin", &darwin)] {
            if !script.imports().iter().all(|imp| cat.has_group(imp)) {
                continue;
            }
            for d in validate(&script, cat, Mode::Book) {
                if d.severity == DiagLevel::Error {
                    failures.push(format!("{} ({os_name}): {}", f.display(), d));
                }
            }
        }
    }
    assert!(failures.is_empty(), "{} problem(s):\n{}", failures.len(), failures.join("\n"));
}

// Only the darwin run below uses the recording host.
#[cfg(target_os = "macos")]
#[derive(Default)]
struct Rec {
    reports: Mutex<Vec<(String, Value)>>,
    logs: Mutex<Vec<String>>,
}

#[cfg(target_os = "macos")]
impl Host for Rec {
    fn param(&self, _: &str) -> Option<String> {
        None
    }
    fn report(&self, step: &str, data: &Value) {
        self.reports.lock().unwrap().push((step.into(), data.clone()));
    }
    fn log(&self, _: LogLevel, _: Option<&str>, msg: &str) {
        self.logs.lock().unwrap().push(msg.into());
    }
    fn cancelled(&self) -> bool {
        false
    }
    fn call_host_fn(&self, _: &str, _: Vec<Value>) -> Option<Result<Value, String>> {
        None
    }
}

#[cfg(target_os = "macos")]
#[test]
fn runs_read_only_books_on_darwin() {
    let lib = library_dir();
    let cat = load_library_os(&lib, "darwin");
    let src = r#"
/**
 * @name = rs_smoke
 */
import system;

ACTION "Rust smoke" {
    let info = {};
    STEP "Identity" {
        info.os = get_os_type();
        info.host = get_hostname();
        info.arch = get_arch();
        if info.os != "Darwin" { fail("unexpected os " + info.os); }
        report(info);
        ok();
    }
    STEP "Disk" {
        info.disk_pct = get_disk_usage("/");
        if !is_number(info.disk_pct) { fail("disk usage is not a number"); }
        report(info);
        ok();
    }
}
"#;
    let script = parse(src).unwrap();
    let diags = validate(&script, &cat, Mode::Book);
    assert!(diags.iter().all(|d| d.severity != DiagLevel::Error), "{:?}", diags);
    let host = Rec::default();
    let path = format!("{}:/usr/sbin:/sbin", std::env::var("PATH").unwrap_or_default());
    let opts = RunOptions { env: vec![("PATH".into(), path)], ..Default::default() };
    let out = run(&script, &cat, Mode::Book, &host, opts);
    assert_eq!(out.status, OutcomeStatus::Ok, "{:?} logs={:?}", out.error, host.logs.lock().unwrap());
    let result = host.reports.lock().unwrap().last().map(|(_, v)| v.clone()).unwrap();
    assert_eq!(result.get_field("os").as_string(), "Darwin");
    assert!(!result.get_field("host").as_string().is_empty());
    assert!(result.get_field("disk_pct").as_number() >= 0.0);
    assert_eq!(out.steps.len(), script.step_names().len());
}
