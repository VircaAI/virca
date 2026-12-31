// SPDX-License-Identifier: AGPL-3.0-only

//! Checking and saving function files, ActionBooks and ActionFlows. Shared by the Web API and MCP.

use serde::Serialize;
use virca_proto::{now_ms, sign::sha256_hex};

use crate::registry::State;
use crate::repo::{NewBook, NewFunctionFile};

pub const OSES: &[&str] = &["linux", "darwin", "windows"];

/// Function-file OS for a host (`std::env::consts::OS` reports macOS as "macos").
pub fn fn_os(os_type: &str) -> &str {
    match os_type {
        "macos" => "darwin",
        other => other,
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Check {
    pub valid: bool,
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
    pub severity: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub functions: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub books: Option<Vec<String>>,
}

pub fn valid_name(name: &str) -> bool {
    (1..=64).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// Parses one function YAML file and lists its functions.
pub fn check_function_file(name: &str, content: &str) -> Check {
    let mut cat = actionbook::FunctionCatalog::new();
    if let Err(e) = cat.add_file(name, content) {
        return Check {
            valid: false,
            errors: vec![e.0],
            warnings: vec![],
            severity: "normal".into(),
            functions: None,
            title: None,
            books: None,
        };
    }
    let mut max = actionbook::Severity::Normal;
    let fns: Vec<serde_json::Value> = cat
        .functions()
        .map(|f| {
            max = max.max(f.severity);
            serde_json::json!({
                "name": f.name, "severity": f.severity.as_str(), "description": f.description,
                "args": f.args.iter().map(|a| serde_json::json!({"name": a.name, "type": a.ty, "required": a.required})).collect::<Vec<_>>(),
            })
        })
        .collect();
    let missing = missing_severity(content);
    let warnings = if missing.is_empty() {
        vec![]
    } else {
        vec![format!("no severity (treated as normal): {}", missing.join(", "))]
    };
    let mut errors = vec![];
    if fns.is_empty() {
        errors.push("no functions in this file".to_string());
    }
    Check {
        valid: errors.is_empty(),
        errors,
        warnings,
        severity: max.as_str().into(),
        functions: Some(serde_json::Value::Array(fns)),
        title: None,
        books: None,
    }
}

/// Top-level functions that do not declare `severity`, or declare an unknown value.
fn missing_severity(content: &str) -> Vec<String> {
    let Ok(serde_yaml::Value::Mapping(m)) = serde_yaml::from_str::<serde_yaml::Value>(content) else { return vec![] };
    m.iter()
        .filter_map(|(k, v)| {
            // `env` holds variables for every function in the file; it is not a function.
            let name = k.as_str().filter(|n| *n != "env")?;
            let sev = v.get("severity").and_then(|x| x.as_str()).unwrap_or("");
            actionbook::Severity::parse(sev).is_none().then(|| name.to_string())
        })
        .collect()
}

/// Catalog of approved function files used to check books (latest approved version per name+os, merged).
pub fn approved_catalog(s: &State) -> anyhow::Result<actionbook::FunctionCatalog> {
    let files: Vec<(String, String)> =
        s.store.approved_function_files(None)?.into_iter().map(|f| (f.name, f.content)).collect();
    Ok(actionbook::FunctionCatalog::from_files(files))
}

/// Severity freshly computed against currently deployed/approved functions (never a stale stored
/// `Book.severity` string). Can only be constructed by [`live_book_severity`] or
/// [`live_flow_severity`], so [`crate::approval::needs_approval`] and [`crate::approval::request`]
/// cannot accidentally consume a stale cached column.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct LiveSeverity(actionbook::Severity);

impl LiveSeverity {
    pub fn fixed(sev: actionbook::Severity) -> Self {
        Self(sev)
    }

    #[cfg(test)]
    pub fn for_test(sev: actionbook::Severity) -> Self {
        Self(sev)
    }

    pub fn severity(self) -> actionbook::Severity {
        self.0
    }

    pub fn as_str(self) -> &'static str {
        self.0.as_str()
    }
}

/// Current severity of an ActionBook against the functions deployed to `(group, os)` (or the
/// approved catalog when no target group is known), at least its stored severity.
pub fn live_book_severity(s: &State, book: &crate::repo::Book, group_and_os: Option<(&str, &str)>) -> LiveSeverity {
    let mut sev = actionbook::Severity::parse(&book.severity).unwrap_or_default();
    let Ok(script) = actionbook::parse(&book.content) else { return LiveSeverity(sev) };
    let cat = match group_and_os {
        Some((grp, os)) => s
            .store
            .deployed_contents(grp, os)
            .ok()
            .filter(|v| !v.is_empty())
            .map(|v| actionbook::FunctionCatalog::from_files(v.into_iter().map(|(n, c, _)| (n, c)).collect())),
        None => None,
    }
    .or_else(|| approved_catalog(s).ok());
    if let Some(cat) = cat {
        sev = sev.max(actionbook::max_severity(&script, &cat));
    }
    LiveSeverity(sev)
}

/// Current severity of an ActionFlow from the books it references now (at least its stored value).
pub fn live_flow_severity(s: &State, flow: &crate::repo::Book) -> LiveSeverity {
    let mut max = actionbook::Severity::parse(&flow.severity).unwrap_or_default();
    for r in actionbook::parse(&flow.content).map(|sc| sc.book_refs()).unwrap_or_default() {
        if let Ok(Some(b)) = s.store.book("book", &r, None) {
            max = max.max(live_book_severity(s, &b, None).severity());
        }
    }
    LiveSeverity(max)
}

/// Function files deployed to at least one action group.
pub fn deployed_names(s: &State) -> anyhow::Result<std::collections::BTreeSet<String>> {
    Ok(s.store.deployments(None, None)?.into_iter().map(|d| d.name).collect())
}

/// Checks a `.book` (kind "book") or `.flow` (kind "flow") source saved (or to be saved) as
/// `name` ("" when not known yet).
pub fn check_script(s: &State, kind: &str, name: &str, content: &str) -> anyhow::Result<Check> {
    let script = match actionbook::parse(content) {
        Ok(sc) => sc.named(name),
        Err(d) => {
            return Ok(Check {
                valid: false,
                errors: d.iter().map(|x| x.to_string()).collect(),
                warnings: vec![],
                severity: "normal".into(),
                functions: None,
                title: None,
                books: None,
            })
        }
    };
    let (mode, catalog) = if kind == "flow" {
        (actionbook::Mode::Flow, actionbook::FunctionCatalog::new())
    } else {
        (actionbook::Mode::Book, approved_catalog(s)?)
    };
    let diags = actionbook::validate(&script, &catalog, mode);
    let mut errors: Vec<String> =
        diags.iter().filter(|d| d.severity == actionbook::DiagLevel::Error).map(|d| d.to_string()).collect();
    let mut warnings: Vec<String> =
        diags.iter().filter(|d| d.severity == actionbook::DiagLevel::Warning).map(|d| d.to_string()).collect();
    let mut severity = actionbook::max_severity(&script, &catalog).as_str().to_string();
    let mut books = None;
    if kind == "flow" {
        // A flow's severity is the highest of the books it sends.
        let mut max = actionbook::Severity::Normal;
        let refs = script.book_refs();
        for b in &refs {
            match s.store.book("book", b, None)? {
                Some(book) => max = max.max(live_book_severity(s, &book, None).severity()),
                None => warnings.push(format!("no ActionBook {b} yet")),
            }
        }
        severity = max.as_str().into();
        books = Some(refs);
        // @concurrency may not exceed what VSERV runs at once.
        let max_flows = crate::flow::running().1;
        if let Some(n) = script.header().concurrency.filter(|n| *n as usize > max_flows) {
            errors.push(format!("@concurrency = {n}: at most flow.max.concurrent ({max_flows})"));
        }
    } else {
        let deployed = deployed_names(s)?;
        for imp in script.imports() {
            if !catalog.has_group(&imp) || !deployed.contains(&imp) {
                errors.push(format!(
                    "import {imp}: not deployed to any action group; record the need with request_function and end the task"
                ));
            }
        }
    }
    errors.dedup();
    Ok(Check {
        valid: errors.is_empty(),
        errors,
        warnings,
        severity,
        functions: None,
        title: Some(script.header().title.clone()),
        books,
    })
}

pub struct Saved {
    pub version: i64,
    pub check: Check,
}

/// Saves a new draft version of a function file. Errors block saving.
pub fn save_function_file(
    s: &State,
    name: &str,
    os: &str,
    content: &str,
    note: &str,
    by: &str,
) -> Result<Saved, String> {
    if !valid_name(name) {
        return Err("name must be 1-64 chars of a-z 0-9 _".into());
    }
    if !OSES.contains(&os) {
        return Err(format!("os must be one of {}", OSES.join(", ")));
    }
    let check = check_function_file(name, content);
    if !check.valid {
        return Err(check.errors.join("; "));
    }
    let fns = check.functions.clone().unwrap_or_default();
    let version = s
        .store
        .add_function_file(
            &NewFunctionFile {
                name,
                os,
                content,
                sha256: &sha256_hex(content.as_bytes()),
                functions: &fns,
                severity: &check.severity,
                note,
                by,
            },
            now_ms(),
        )
        .map_err(|e| e.to_string())?;
    s.store.audit(by, "function.save", &format!("{os}/{name}"), &format!("v{version}"), now_ms());
    Ok(Saved { version, check })
}

/// Saves a new version of a book or flow. Invalid sources are saved too (marked invalid) so drafts
/// are not lost, but they cannot run.
pub fn save_script(s: &State, kind: &str, name: &str, content: &str, by: &str) -> Result<Saved, String> {
    if !valid_name(name) {
        return Err("name must be 1-64 chars of a-z 0-9 _".into());
    }
    let check = check_script(s, kind, name, content).map_err(|e| e.to_string())?;
    // A book that imports undeployed functions is not kept as a draft: the task ends and is retried
    // from the start once the functions are deployed.
    if let Some(e) = check.errors.iter().find(|e| e.contains("not deployed to any action group")) {
        return Err(e.clone());
    }
    let description =
        actionbook::parse(content).ok().and_then(|sc| sc.header().description.clone()).unwrap_or_default();
    let version = s
        .store
        .add_book(
            &NewBook {
                kind,
                name,
                content,
                sha256: &sha256_hex(content.as_bytes()),
                title: check.title.as_deref().unwrap_or(""),
                description: &description,
                severity: &check.severity,
                valid: check.valid,
                last_error: &check.errors.join("; "),
                by,
            },
            now_ms(),
        )
        .map_err(|e| e.to_string())?;
    s.store.audit(by, &format!("{kind}.save"), name, &format!("v{version}"), now_ms());
    Ok(Saved { version, check })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::groups::ActionGroup;

    #[test]
    fn live_severity_reflects_upgraded_function_over_stale_book_column() {
        let st = State::for_test();
        st.store
            .put_group(
                &ActionGroup {
                    name: "web".into(),
                    os: "linux".into(),
                    description: String::new(),
                    tags: vec![],
                    created_by: "admin".into(),
                    created_ms: 0,
                    updated_ms: 0,
                },
                true,
            )
            .unwrap();
        let fn_v1 = "ping:\n  description: \"ping\"\n  type: shell\n  severity: normal\n  command: echo ok\n  parser: single_value\n";
        let v1 = save_function_file(&st, "ops", "linux", fn_v1, "v1", "admin").unwrap().version;
        st.store.set_function_state("ops", "linux", v1, &["draft"], "approved", "admin", "", 0).unwrap();
        st.store.deploy("web", "ops", "linux", v1, "admin", 0).unwrap();

        let book_src = "import ops;\nACTION \"Ping\" {\n  STEP \"s\" { ping(); ok(); }\n}\n";
        save_script(&st, "book", "ping_book", book_src, "admin").unwrap();
        let book = st.store.book("book", "ping_book", None).unwrap().unwrap();
        assert_eq!(book.severity, "normal");
        let op = st.store.perms_of("operator");
        let web = vec!["web".to_string()];
        let normal = live_book_severity(&st, &book, Some(("web", "linux")));
        assert!(!crate::limits::needs_approval(&st, &op, normal.severity(), &web));

        // Upgrade function severity to critical and deploy v2; book row still holds stored "normal".
        let fn_v2 = "ping:\n  description: \"ping\"\n  type: shell\n  severity: critical\n  command: echo ok\n  parser: single_value\n";
        let v2 = save_function_file(&st, "ops", "linux", fn_v2, "v2", "admin").unwrap().version;
        st.store.set_function_state("ops", "linux", v2, &["draft"], "approved", "admin", "", 0).unwrap();
        st.store.deploy("web", "ops", "linux", v2, "admin", 1).unwrap();

        let sev = live_book_severity(&st, &book, Some(("web", "linux")));
        assert_eq!(sev.as_str(), "critical");
        assert!(crate::limits::needs_approval(&st, &op, sev.severity(), &web));

        // Flow check_script and live_flow_severity also see critical rather than stale book.severity.
        let flow_src = "ACTION \"Run ping\" {\n  STEP \"s\" { book_run(\"h1\", \"ping_book\"); ok(); }\n}\n";
        let chk = check_script(&st, "flow", "f", flow_src).unwrap();
        assert_eq!(chk.severity, "critical");
    }
}
