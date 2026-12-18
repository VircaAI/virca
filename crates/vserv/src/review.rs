// SPDX-License-Identifier: AGPL-3.0-only

//! What a run would do, for the person (or AI) who approves it: an outline of steps and the
//! functions each one calls, details of every host function (severity, description, command),
//! and a plain summary. Built from the exact version that was requested.

use std::collections::BTreeMap;

use actionbook::{FunctionCatalog, Mode, OutlineCall, OutlineStep, Severity};
use serde_json::{json, Value};

use crate::registry::State;

const COMMAND_PREVIEW: usize = 400;

fn call_json(c: &OutlineCall, cat: &FunctionCatalog, mode: Mode, imports: &[String]) -> Value {
    if mode == Mode::Flow && matches!(c.name.as_str(), "book_run" | "book_start") {
        // A flow sending a book: show the book and its severity instead of a plain built-in.
        let book = c.args.get(1).map(|v| v.trim_matches('"').to_string()).unwrap_or_default();
        let names = ["host", "book", "params", "timeout"];
        let args: Vec<Value> = c
            .args
            .iter()
            .enumerate()
            .map(|(i, v)| json!({"name": names.get(i).copied().unwrap_or(""), "value": v}))
            .collect();
        return json!({
            "name": c.name, "line": c.line, "kind": "book", "severity": "normal", "book": book,
            "args": args, "in_loop": c.in_loop, "in_branch": c.in_branch,
        });
    }
    let builtin = actionbook::builtin_names(mode).contains(&c.name.as_str());
    let def = if builtin { None } else { cat.resolve(&c.name, imports).or_else(|| cat.get(&c.name)) };
    let (kind, severity) = match def {
        Some(d) => ("function", d.severity.as_str()),
        None if builtin => ("builtin", "normal"),
        None => ("unknown", "normal"),
    };
    let arg_names: Vec<String> = def.map(|d| d.args.iter().map(|a| a.name.clone()).collect()).unwrap_or_default();
    let args: Vec<Value> = c
        .args
        .iter()
        .enumerate()
        .map(|(i, v)| json!({"name": arg_names.get(i).cloned().unwrap_or_default(), "value": v}))
        .collect();
    json!({
        "name": c.name, "line": c.line, "kind": kind, "severity": severity,
        "import": def.map(|d| d.import.clone()).unwrap_or_default(),
        "args": args, "in_loop": c.in_loop, "in_branch": c.in_branch,
    })
}

fn step_json(st: &OutlineStep, cat: &FunctionCatalog, mode: Mode, imports: &[String]) -> Value {
    json!({
        "name": st.name, "line": st.line,
        "calls": st.calls.iter().map(|c| call_json(c, cat, mode, imports)).collect::<Vec<_>>(),
        "rollback": st.rollback.iter().map(|c| call_json(c, cat, mode, imports)).collect::<Vec<_>>(),
        "steps": st.steps.iter().map(|x| step_json(x, cat, mode, imports)).collect::<Vec<_>>(),
    })
}

fn all_calls<'a>(steps: &'a [OutlineStep], out: &mut Vec<&'a OutlineCall>) {
    for s in steps {
        out.extend(s.calls.iter());
        out.extend(s.rollback.iter());
        all_calls(&s.steps, out);
    }
}

fn count_steps(steps: &[OutlineStep]) -> usize {
    steps.iter().map(|s| 1 + count_steps(&s.steps)).sum()
}

/// Outline and function details of one ActionBook source.
fn book_view(content: &str, cat: &FunctionCatalog) -> Value {
    let script = match actionbook::parse(content) {
        Ok(s) => s,
        Err(d) => return json!({"error": d.first().map(|x| x.to_string()).unwrap_or_default()}),
    };
    let imports = script.imports();
    let o = script.outline();
    let mut calls: Vec<&OutlineCall> = o.calls.iter().collect();
    all_calls(&o.steps, &mut calls);
    let mut functions: BTreeMap<String, Value> = BTreeMap::new();
    let mut uses: BTreeMap<String, usize> = BTreeMap::new();
    for c in &calls {
        if actionbook::builtin_names(Mode::Book).contains(&c.name.as_str()) {
            continue;
        }
        *uses.entry(c.name.clone()).or_default() += 1;
        if functions.contains_key(&c.name) {
            continue;
        }
        let v = match cat.resolve(&c.name, &imports).or_else(|| cat.get(&c.name)) {
            Some(d) => {
                let body = if d.command.is_empty() { &d.query } else { &d.command };
                let preview: String = body.chars().take(COMMAND_PREVIEW).collect();
                json!({
                    "name": d.name, "import": d.import, "severity": d.severity.as_str(), "description": d.description,
                    "type": d.kind, "command": preview, "truncated": body.chars().count() > COMMAND_PREVIEW,
                    "args": d.args.iter().map(|a| json!({"name": a.name, "type": a.ty, "required": a.required})).collect::<Vec<_>>(),
                    "user": d.user,
                })
            }
            None => json!({"name": c.name, "unknown": true, "severity": "normal"}),
        };
        functions.insert(c.name.clone(), v);
    }
    let mut funcs: Vec<Value> = functions.into_values().collect();
    for f in funcs.iter_mut() {
        let n = f["name"].as_str().unwrap_or_default().to_string();
        f["uses"] = json!(uses.get(&n).copied().unwrap_or(0));
    }
    funcs.sort_by_key(|f| std::cmp::Reverse(Severity::parse(f["severity"].as_str().unwrap_or("")).unwrap_or_default()));
    let h = script.header();
    json!({
        "title": o.title,
        "description": h.description.clone().unwrap_or_default(),
        "imports": imports,
        "top_calls": o.calls.iter().map(|c| call_json(c, cat, Mode::Book, &script.imports())).collect::<Vec<_>>(),
        "steps": o.steps.iter().map(|s| step_json(s, cat, Mode::Book, &script.imports())).collect::<Vec<_>>(),
        "step_count": count_steps(&o.steps),
        "functions": funcs,
        "timeout_sec": h.timeout_sec,
    })
}

fn severity_line(funcs: &[Value]) -> (String, Vec<String>) {
    let risky: Vec<String> = funcs
        .iter()
        .filter(|f| Severity::parse(f["severity"].as_str().unwrap_or("")).unwrap_or_default() >= Severity::Warning)
        .map(|f| format!("{} ({})", f["name"].as_str().unwrap_or(""), f["severity"].as_str().unwrap_or("")))
        .collect();
    let text = if risky.is_empty() {
        "Only read-level functions (normal/minor).".to_string()
    } else {
        format!("Functions at warning or above: {}.", risky.join(", "))
    };
    (text, risky)
}

/// Puts the sent book's severity on each `book_run`/`book_start` call of a flow outline.
fn set_book_severity(v: &mut Value, sev: &BTreeMap<String, String>) {
    for key in ["calls", "rollback"] {
        if let Some(arr) = v[key].as_array_mut() {
            for c in arr.iter_mut().filter(|c| c["kind"] == "book") {
                if let Some(x) = c["book"].as_str().and_then(|b| sev.get(b)) {
                    c["severity"] = json!(x);
                }
            }
        }
    }
    if let Some(arr) = v["steps"].as_array_mut() {
        arr.iter_mut().for_each(|x| set_book_severity(x, sev));
    }
}

/// Review data for an approval request (book or flow at the requested version).
/// `deps` holds the ActionBook versions fixed when a flow was requested (`{}` for a book).
/// `targets` is the number of hosts the run goes to; 0 means not decided yet (the ActionBook or
/// ActionFlow page, before a run), shown as "the chosen".
pub fn analyze(s: &State, kind: &str, name: &str, version: i64, targets: usize, deps: &Value) -> Value {
    let hosts = if targets == 0 { "the chosen".to_string() } else { targets.to_string() };
    let cat = crate::content::approved_catalog(s).unwrap_or_default();
    let Ok(Some(b)) = s.store.book(kind, name, Some(version)) else {
        return json!({"error": format!("{kind} {name} v{version} not found")});
    };
    if kind == "book" {
        let v = book_view(&b.content, &cat);
        let funcs = v["functions"].as_array().cloned().unwrap_or_default();
        let (sev_text, risky) = severity_line(&funcs);
        let mut summary = vec![];
        let desc = v["description"].as_str().unwrap_or("").lines().next().unwrap_or("");
        summary.push(format!(
            "{}{}",
            v["title"].as_str().unwrap_or(name),
            if desc.is_empty() { String::new() } else { format!(" — {desc}") }
        ));
        summary.push(format!(
            "Runs {} step(s) on {} host(s), calling {} host function(s) from {}.",
            v["step_count"],
            hosts,
            funcs.len(),
            if v["imports"].as_array().is_some_and(|a| !a.is_empty()) {
                v["imports"].as_array().unwrap().iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(", ")
            } else {
                "no function files".into()
            }
        ));
        summary.push(if risky.is_empty() {
            sev_text
        } else {
            format!("{} function(s) at warning or above — see the list below.", risky.len())
        });
        let mut out = v;
        out["kind"] = json!("book");
        out["summary"] = json!(summary);
        out["risky"] = json!(risky);
        out["source"] = json!(b.content);
        return out;
    }
    // Flow: what it sends, and what each sent book does.
    let script = match actionbook::parse(&b.content) {
        Ok(sc) => sc,
        Err(d) => return json!({"error": d.first().map(|x| x.to_string()).unwrap_or_default()}),
    };
    let o = script.outline();
    let fcat = FunctionCatalog::new();
    let mut books = vec![];
    let mut all_risky = vec![];
    // How each book is reached: always, or only inside a condition / loop.
    let mut reach: BTreeMap<String, (bool, bool)> = BTreeMap::new();
    let mut flow_calls: Vec<&OutlineCall> = o.calls.iter().collect();
    all_calls(&o.steps, &mut flow_calls);
    for c in flow_calls.iter().filter(|c| matches!(c.name.as_str(), "book_run" | "book_start")) {
        let b = c.args.get(1).map(|v| v.trim_matches('"').to_string()).unwrap_or_default();
        let e = reach.entry(b).or_insert((true, false));
        e.0 &= c.in_branch;
        e.1 |= c.in_loop;
    }
    let books_map = deps.get("books").unwrap_or(deps);
    for r in script.book_refs() {
        let pinned = books_map.get(&r).and_then(Value::as_i64);
        let current = s.store.book("book", &r, None).ok().flatten().map(|b| b.version);
        let (conditional, looped) = reach.get(&r).copied().unwrap_or((false, false));
        match s.store.book("book", &r, pinned) {
            Ok(Some(bk)) => {
                let v = book_view(&bk.content, &cat);
                let funcs = v["functions"].as_array().cloned().unwrap_or_default();
                let (sev_text, risky) = severity_line(&funcs);
                all_risky.extend(risky.iter().map(|x| format!("{r}: {x}")));
                books.push(json!({
                    "name": r, "version": bk.version, "severity": bk.severity, "title": v["title"],
                    "description": v["description"], "step_count": v["step_count"], "functions": funcs,
                    "steps": v["steps"], "summary": sev_text, "risky": risky, "imports": v["imports"],
                    "top_calls": v["top_calls"],
                    "pinned_version": pinned, "current_version": current,
                    "changed": pinned.is_some() && pinned != current,
                    "conditional": conditional, "looped": looped,
                }));
            }
            _ => books.push(json!({"name": r, "missing": true, "severity": "normal", "conditional": conditional})),
        }
    }
    let sev_of: BTreeMap<String, String> = books
        .iter()
        .map(|b| (b["name"].as_str().unwrap_or("").to_string(), b["severity"].as_str().unwrap_or("normal").to_string()))
        .collect();
    let mut steps: Vec<Value> = o.steps.iter().map(|st| step_json(st, &fcat, Mode::Flow, &[])).collect();
    steps.iter_mut().for_each(|st| set_book_severity(st, &sev_of));
    let h = script.header();
    let mut summary = vec![format!(
        "{}{}",
        o.title,
        h.description.as_ref().and_then(|d| d.lines().next()).map(|d| format!(" — {d}")).unwrap_or_default()
    )];
    summary.push(format!(
        "Runs on vserv and sends {} ActionBook(s) to {} host(s): {}.",
        books.len(),
        hosts,
        books.iter().map(|b| b["name"].as_str().unwrap_or("").to_string()).collect::<Vec<_>>().join(", ")
    ));
    let cond: Vec<&str> =
        books.iter().filter(|b| b["conditional"] == true).filter_map(|b| b["name"].as_str()).collect();
    if !cond.is_empty() {
        summary.push(format!(
            "{} may not run (only inside a condition) but are included in this review: {}.",
            cond.len(),
            cond.join(", ")
        ));
    }
    let changed: Vec<String> = books
        .iter()
        .filter(|b| b["changed"] == true)
        .map(|b| format!("{} v{} -> v{}", b["name"].as_str().unwrap_or(""), b["pinned_version"], b["current_version"]))
        .collect();
    if !changed.is_empty() {
        summary.push(format!("Changed since the request (approving will fail): {}.", changed.join(", ")));
    }
    summary.push(if all_risky.is_empty() {
        "The books use only read-level functions (normal/minor).".into()
    } else {
        format!("{} function use(s) at warning or above — see the list below.", all_risky.len())
    });
    let mut top_calls: Vec<Value> = o.calls.iter().map(|c| call_json(c, &fcat, Mode::Flow, &[])).collect();
    for c in &mut top_calls {
        if matches!(c["name"].as_str(), Some("book_run" | "book_start")) {
            let b = c["args"].get(1).and_then(Value::as_str).map(|s| s.trim_matches('"')).unwrap_or("");
            if let Some(sev) = sev_of.get(b) {
                c["severity"] = json!(sev);
            }
        }
    }
    json!({
        "kind": "flow",
        "title": o.title,
        "description": h.description.clone().unwrap_or_default(),
        "summary": summary,
        "risky": all_risky,
        "steps": steps,
        "top_calls": top_calls,
        "books": books,
        "source": b.content,
    })
}
