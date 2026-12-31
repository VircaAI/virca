// SPDX-License-Identifier: AGPL-3.0-only

//! The request breakdown: what an ActionBook or ActionFlow run will actually do, built with the
//! actionbook parser and the function catalog (never guessed from names). A flow is expanded into
//! the books it starts (recursively, with a depth limit and a cycle guard). Shared by the approval
//! detail, the AI approver's facts and policy item conditions.
//!
//! `writes` follows the functions' declared severity: `normal` is read-only by definition (see
//! docs/concepts.md); anything above it changes something. An unknown function makes it unknown.

use std::collections::BTreeMap;

use actionbook::{FunctionCatalog, Mode, OutlineCall, OutlineStep, Severity};
use serde_json::{json, Value};

use crate::registry::State;

/// How deep flows and the books they start are expanded.
pub const MAX_DEPTH: usize = 4;

#[derive(Default)]
struct Acc {
    /// name -> (definition json, calls)
    functions: BTreeMap<String, (Value, usize)>,
    hosts: Vec<String>,
    params_used: Vec<Value>,
    errors: Vec<String>,
    books: usize,
    unknown: bool,
    max: Severity,
}

fn book_name(c: &OutlineCall) -> Option<String> {
    matches!(c.name.as_str(), "book_run" | "book_start")
        .then(|| c.args.get(1).map(|v| v.trim_matches('"').to_string()))
        .flatten()
}

fn literal(v: &str) -> Option<String> {
    (v.len() >= 2 && v.starts_with('"') && v.ends_with('"')).then(|| v[1..v.len() - 1].to_string())
}

fn call_json(
    c: &OutlineCall,
    cat: &FunctionCatalog,
    mode: Mode,
    imports: &[String],
    acc: &mut Acc,
    owner: &str,
    step: &str,
) -> Value {
    if c.name == "param" {
        if let Some(p) = c.args.first().and_then(|v| literal(v)) {
            acc.params_used.push(json!({"param": p, "in": owner, "step": step, "line": c.line}));
        }
    }
    if mode == Mode::Flow {
        if let Some(b) = book_name(c) {
            if let Some(h) = c.args.first().and_then(|v| literal(v)) {
                if !acc.hosts.contains(&h) {
                    acc.hosts.push(h.clone());
                }
            }
            return json!({"name": c.name, "line": c.line, "kind": "book", "book": b, "args": c.args,
                          "in_loop": c.in_loop, "in_branch": c.in_branch});
        }
    }
    let builtin = actionbook::builtin_names(mode).contains(&c.name.as_str());
    let def = if builtin { None } else { cat.resolve(&c.name, imports).or_else(|| cat.get(&c.name)) };
    let (kind, sev) = match def {
        Some(d) => ("function", d.severity),
        None if builtin => ("builtin", Severity::Normal),
        None => ("unknown", Severity::Normal),
    };
    if kind != "builtin" {
        let e = acc.functions.entry(c.name.clone()).or_insert_with(|| {
            let v = match def {
                Some(d) => json!({"name": d.name, "severity": d.severity.as_str(), "description": d.description,
                                  "type": d.kind, "import": d.import, "where": "host", "user": d.user}),
                None => json!({"name": c.name, "severity": "normal", "unknown": true, "where": "host"}),
            };
            (v, 0)
        });
        e.1 += 1;
        acc.max = acc.max.max(sev);
        if kind == "unknown" {
            acc.unknown = true;
        }
    }
    json!({"name": c.name, "line": c.line, "kind": kind, "severity": sev.as_str(), "args": c.args,
           "in_loop": c.in_loop, "in_branch": c.in_branch})
}

fn step_json(
    st: &OutlineStep,
    cat: &FunctionCatalog,
    mode: Mode,
    imports: &[String],
    acc: &mut Acc,
    owner: &str,
) -> Value {
    let calls: Vec<Value> = st.calls.iter().map(|c| call_json(c, cat, mode, imports, acc, owner, &st.name)).collect();
    let rollback: Vec<Value> =
        st.rollback.iter().map(|c| call_json(c, cat, mode, imports, acc, owner, &st.name)).collect();
    let steps: Vec<Value> = st.steps.iter().map(|x| step_json(x, cat, mode, imports, acc, owner)).collect();
    json!({"name": st.name, "line": st.line, "calls": calls, "rollback": rollback, "steps": steps})
}

fn all_calls<'a>(steps: &'a [OutlineStep], out: &mut Vec<&'a OutlineCall>) {
    for s in steps {
        out.extend(s.calls.iter());
        out.extend(s.rollback.iter());
        all_calls(&s.steps, out);
    }
}

/// Where to find a script: (kind, name, version); `content` overrides the store (tests, drafts).
pub trait Source {
    fn get(&self, kind: &str, name: &str, version: Option<i64>) -> Option<(i64, String)>;
    /// How many hosts a host expression (names, `group:`, `tag:` ...) selects now; None if unknown.
    fn host_count(&self, _raw: &str) -> Option<usize> {
        None
    }
}

impl Source for State {
    fn get(&self, kind: &str, name: &str, version: Option<i64>) -> Option<(i64, String)> {
        self.store.book(kind, name, version).ok().flatten().map(|b| (b.version, b.content))
    }
    fn host_count(&self, raw: &str) -> Option<usize> {
        crate::exec::expand_hosts(self, raw).ok().map(|v| v.len())
    }
}

/// Where scripts and function definitions come from.
pub struct Env<'a> {
    pub src: &'a dyn Source,
    pub cat: &'a FunctionCatalog,
}

fn node(
    env: &Env,
    kind: &str,
    name: &str,
    version: Option<i64>,
    pins: &Value,
    path: &mut Vec<String>,
    acc: &mut Acc,
) -> Value {
    let key = format!("{kind}:{name}");
    if path.contains(&key) {
        acc.errors.push(format!("cycle: {} -> {key}", path.join(" -> ")));
        return json!({"kind": kind, "name": name, "cycle": true});
    }
    if path.len() >= MAX_DEPTH {
        acc.errors.push(format!("{key}: not expanded (deeper than {MAX_DEPTH} levels)"));
        return json!({"kind": kind, "name": name, "depth_limited": true});
    }
    let Some((ver, content)) = env.src.get(kind, name, version) else {
        acc.errors.push(format!("{key}: not found"));
        return json!({"kind": kind, "name": name, "error": "not found"});
    };
    let script = match actionbook::parse(&content) {
        Ok(sc) => sc,
        Err(d) => {
            let e = d.first().map(|x| x.to_string()).unwrap_or_else(|| "parse error".into());
            acc.errors.push(format!("{key} v{ver}: {e}"));
            return json!({"kind": kind, "name": name, "version": ver, "error": e});
        }
    };
    if kind == "book" {
        acc.books += 1;
    }
    let mode = if kind == "flow" { Mode::Flow } else { Mode::Book };
    let imports = script.imports();
    let o = script.outline();
    let owner = format!("{kind} {name}");
    let top: Vec<Value> = o.calls.iter().map(|c| call_json(c, env.cat, mode, &imports, acc, &owner, "")).collect();
    let steps: Vec<Value> = o.steps.iter().map(|st| step_json(st, env.cat, mode, &imports, acc, &owner)).collect();
    path.push(key);
    let mut children = vec![];
    let mut calls: Vec<&OutlineCall> = o.calls.iter().collect();
    all_calls(&o.steps, &mut calls);
    let mut seen: Vec<String> = vec![];
    for c in calls {
        let Some(b) = book_name(c) else { continue };
        if seen.contains(&b) {
            continue;
        }
        seen.push(b.clone());
        let pinned = pins.get("books").unwrap_or(pins).get(&b).and_then(Value::as_i64);
        let mut child = node(env, "book", &b, pinned, &json!({}), path, acc);
        child["conditional"] = json!(c.in_branch);
        child["looped"] = json!(c.in_loop);
        children.push(child);
    }
    path.pop();
    let h = script.header();
    json!({"kind": kind, "name": name, "version": ver, "title": o.title,
           "description": h.description.clone().unwrap_or_default(),
           "params": h.params.iter().map(|p| p.name.clone()).collect::<Vec<_>>(),
           "imports": imports, "top_calls": top, "steps": steps, "children": children})
}

/// The breakdown of `kind:name` (version, or the latest) with the request's params and target hosts.
pub fn build(
    env: &Env,
    kind: &str,
    name: &str,
    version: Option<i64>,
    pins: &Value,
    params: &Value,
    hosts: &[String],
) -> Value {
    let mut acc = Acc { hosts: hosts.to_vec(), ..Default::default() };
    let tree = node(env, kind, name, version, pins, &mut vec![], &mut acc);
    let mut functions: Vec<Value> = acc
        .functions
        .into_values()
        .map(|(mut v, n)| {
            v["count"] = json!(n);
            v
        })
        .collect();
    functions
        .sort_by_key(|f| std::cmp::Reverse(Severity::parse(f["severity"].as_str().unwrap_or("")).unwrap_or_default()));
    let writes = if acc.max > Severity::Normal {
        json!(true)
    } else if acc.unknown {
        Value::Null
    } else {
        json!(false)
    };
    let names: Vec<&str> = functions.iter().filter_map(|f| f["name"].as_str()).collect();
    let text = format!(
        "{} function(s){}, highest {}, {}, {} host(s){}{}",
        functions.len(),
        if names.is_empty() { String::new() } else { format!(" ({})", names.join(", ")) },
        acc.max.as_str(),
        match writes {
            Value::Bool(true) => "changes something (a function above normal)",
            Value::Bool(false) => "read-only (every function is normal)",
            _ => "writes unknown (unknown function)",
        },
        acc.hosts.len(),
        if kind == "flow" { format!(", {} book(s)", acc.books) } else { String::new() },
        if acc.errors.is_empty() { String::new() } else { format!(", {} error(s)", acc.errors.len()) },
    );
    let used: Vec<Value> = match params.as_object() {
        Some(m) => m
            .iter()
            .map(|(k, v)| {
                let at: Vec<&Value> = acc.params_used.iter().filter(|u| u["param"] == k.as_str()).collect();
                json!({"name": k, "value": v, "used_in": at})
            })
            .collect(),
        None => vec![],
    };
    let fan = if kind == "flow" {
        env.src.get(kind, name, version).map(|(_, c)| fan_out(env.src, &c, params, &tree)).unwrap_or(Value::Null)
    } else {
        Value::Null
    };
    json!({
        "kind": kind, "name": name,
        "tree": tree,
        "fan_out": fan,
        "functions": functions,
        "params": used,
        "hosts": acc.hosts,
        "errors": acc.errors,
        "summary": {"functions": functions.len(), "max_function_severity": acc.max.as_str(), "writes": writes,
                    "hosts": acc.hosts.len(), "books": acc.books, "errors": acc.errors.len(), "text": text},
    })
}

/// The breakdown of an approval request (the requested version, its pinned books, its targets),
/// with what an approver needs to review the content in the same decision: the author, a diff
/// against the last version that ran successfully or was approved, and the state of what it uses.
pub fn for_approval(s: &State, a: &crate::repo::Approval) -> Value {
    let cat = crate::content::approved_catalog(s).unwrap_or_default();
    let hosts: Vec<String> =
        crate::approval::targets(s, a).into_iter().filter_map(|t| t["hostname"].as_str().map(str::to_string)).collect();
    let mut b = build(&Env { src: s, cat: &cat }, &a.kind, &a.name, Some(a.version), &a.deps, &a.params, &hosts);
    b["context"] = context(s, &cat, a, &b);
    b
}

/// The last earlier version of `kind:name` that ran successfully or had a run approved.
fn last_good_version(s: &State, kind: &str, name: &str, before: i64) -> Option<i64> {
    let mut best: Option<i64> = None;
    let mut take = |v: i64| {
        if v < before && best.is_none_or(|b| v > b) {
            best = Some(v);
        }
    };
    for x in s.store.approvals(false, 2000).unwrap_or_default() {
        if x.kind == kind
            && x.name == name
            && matches!(x.status.as_str(), "approved_starting" | "approved" | "failed")
            && !x.approver.is_empty()
        {
            take(x.version);
        }
    }
    if kind == "flow" {
        for r in s.store.flow_runs_for_flow(name, 200).unwrap_or_default() {
            if r.status == "completed" {
                take(r.version);
            }
        }
    } else {
        for r in s.store.executions_for_book(name, 200).unwrap_or_default() {
            if r.status == "completed" {
                take(r.version);
            }
        }
    }
    best
}

fn context(s: &State, cat: &FunctionCatalog, a: &crate::repo::Approval, b: &Value) -> Value {
    let cur = s.store.book(&a.kind, &a.name, Some(a.version)).ok().flatten();
    let author = cur.as_ref().map(|c| c.created_by.clone()).unwrap_or_default();
    let diff = match (last_good_version(s, &a.kind, &a.name, a.version), cur.as_ref()) {
        (Some(v), Some(c)) => match s.store.book(&a.kind, &a.name, Some(v)).ok().flatten() {
            Some(old) => {
                let o: Vec<&str> = old.content.lines().collect();
                let n: Vec<&str> = c.content.lines().collect();
                let removed: Vec<String> =
                    o.iter().filter(|x| !n.contains(x)).take(200).map(|x| format!("- {x}")).collect();
                let added: Vec<String> =
                    n.iter().filter(|x| !o.contains(x)).take(200).map(|x| format!("+ {x}")).collect();
                json!({"base_version": v, "removed": removed, "added": added})
            }
            None => json!({"base_version": Value::Null}),
        },
        _ => json!({"base_version": Value::Null, "note": "no earlier version ran successfully or was approved"}),
    };
    let deployed = crate::content::deployed_names(s).unwrap_or_default();
    let mut books = vec![];
    if let Some(c) = cur.as_ref() {
        for r in actionbook::parse(&c.content).map(|sc| sc.book_refs()).unwrap_or_default() {
            let pinned = a.deps.get("books").unwrap_or(&a.deps).get(&r).and_then(Value::as_i64);
            let bk = s.store.book("book", &r, pinned).ok().flatten();
            let imports =
                bk.as_ref().and_then(|x| actionbook::parse(&x.content).ok()).map(|sc| sc.imports()).unwrap_or_default();
            books.push(json!({"name": r, "exists": bk.is_some(), "version": bk.as_ref().map(|x| x.version),
                              "valid": bk.as_ref().map(|x| x.valid),
                              "imports_deployed": imports.iter().all(|i| deployed.contains(i))}));
        }
    }
    let imports =
        cur.as_ref().and_then(|c| actionbook::parse(&c.content).ok()).map(|sc| sc.imports()).unwrap_or_default();
    let functions: Vec<Value> = b["functions"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .map(|f| {
            let name = f["name"].as_str().unwrap_or("");
            let import = cat.get(name).map(|d| d.import.clone()).unwrap_or_default();
            json!({"name": name, "severity": f["severity"], "approved": cat.get(name).is_some(),
                   "deployed": !import.is_empty() && deployed.contains(&import)})
        })
        .collect();
    json!({"author": author, "diff": diff,
           "references": {"books": books, "functions": functions,
                          "imports_deployed": imports.iter().all(|i| deployed.contains(i))}})
}

/// `GET /api/approvals/:id/breakdown` (and the MCP tool `get_approval_breakdown`).
pub fn get(s: &State, p: &crate::api_ops::Principal, id: &str) -> crate::api::ApiResult<Value> {
    p.need("view")?;
    // A flow review step (fr-...): the flow version under review.
    if id.starts_with("fr-") {
        let r = crate::flow_reviews::find(s, id)
            .ok_or_else(|| crate::api::err(axum::http::StatusCode::NOT_FOUND, "no such review step"))?;
        return Ok(crate::flow_reviews::breakdown(s, &r));
    }
    let a = s
        .store
        .approval(id)?
        .ok_or_else(|| crate::api::err(axum::http::StatusCode::NOT_FOUND, "no such approval request"))?;
    Ok(for_approval(s, &a))
}

/// More hosts than this at once without waiting between runs counts as parallel to all.
pub const PARALLEL_ALL_HOSTS: usize = 10;

/// Function calls a book makes (from its node in the tree), for the estimated calls.
fn book_function_calls(tree: &Value, book: &str) -> Option<usize> {
    fn count_steps(steps: &Value) -> usize {
        steps.as_array().map_or(0, |a| {
            a.iter()
                .map(|st| {
                    let c = |k: &str| {
                        st[k].as_array().map_or(0, |x| {
                            x.iter().filter(|c| c["kind"] == "function" || c["kind"] == "unknown").count()
                        })
                    };
                    c("calls") + c("rollback") + count_steps(&st["steps"])
                })
                .sum()
        })
    }
    fn find<'a>(n: &'a Value, book: &str) -> Option<&'a Value> {
        if n["kind"] == "book" && n["name"] == book {
            return Some(n);
        }
        n["children"].as_array().and_then(|c| c.iter().find_map(|x| find(x, book)))
    }
    let n = find(tree, book)?;
    let top = n["top_calls"]
        .as_array()
        .map_or(0, |x| x.iter().filter(|c| c["kind"] == "function" || c["kind"] == "unknown").count());
    Some(top + count_steps(&n["steps"]))
}

/// The fan-out of a flow: how many hosts each book call reaches (as of now), loops, parallelism,
/// estimated book runs and function calls, and flags for what has no bound.
pub fn fan_out(src: &dyn Source, content: &str, params: &Value, tree: &Value) -> Value {
    use actionbook::{FanLoop, FanSource, FanTarget};
    let Ok(script) = actionbook::parse(content) else { return Value::Null };
    let defaults: std::collections::HashMap<String, String> =
        script.header().params.iter().filter_map(|p| p.default.clone().map(|d| (p.name.clone(), d))).collect();
    let param_value = |p: &str| -> Option<String> {
        params
            .get(p)
            .and_then(|v| v.as_str().map(str::to_string).or_else(|| (!v.is_null()).then(|| v.to_string())))
            .filter(|v| !v.trim().is_empty())
            .or_else(|| defaults.get(p).cloned())
    };
    // (count, label) for a source of hosts or items.
    let resolve = |s: &FanSource| -> (Option<usize>, String) {
        match s {
            FanSource::Literal(v) => {
                let n = src.host_count(v).or_else(|| Some(v.split(',').filter(|x| !x.trim().is_empty()).count()));
                (n, format!("fixed: {v}"))
            }
            FanSource::Array(n) => (Some(*n), format!("fixed list of {n}")),
            FanSource::Param(p) => match param_value(p) {
                Some(v) => (src.host_count(&v), format!("param: {p} = {v}")),
                None => (None, format!("param: {p} (no value)")),
            },
            FanSource::Unknown => (None, "computed (unknown)".into()),
        }
    };
    let mut calls = vec![];
    let (mut flags, mut all_known, mut parallel) = (std::collections::BTreeSet::new(), true, false);
    let (mut max_hosts, mut est_runs, mut est_calls) = (0usize, 0usize, 0usize);
    for c in script.book_calls() {
        let (hosts, label) = match &c.target {
            FanTarget::Direct(s) => resolve(s),
            FanTarget::LoopVar(i) => match c.loops.get(*i) {
                Some(FanLoop::Over(s)) => {
                    let (n, l) = resolve(s);
                    (n, format!("each of {l}"))
                }
                _ => (None, "loop (unknown)".into()),
            },
        };
        let bound = match c.target {
            FanTarget::LoopVar(i) => Some(i),
            _ => None,
        };
        let mut mult = Some(1usize);
        let mut loops = vec![];
        for (i, l) in c.loops.iter().enumerate() {
            let (n, desc) = match l {
                FanLoop::While => {
                    flags.insert("unbounded_loop");
                    (None, "while loop (unbounded)".to_string())
                }
                FanLoop::Over(FanSource::Unknown) => {
                    flags.insert("unbounded_loop");
                    (None, "loop over a computed list (unknown)".to_string())
                }
                FanLoop::Over(s) => {
                    let (n, l) = resolve(s);
                    (n, format!("loop over {l}"))
                }
            };
            loops.push(json!({"loop": desc, "count": n}));
            if Some(i) != bound {
                mult = mult.zip(n).map(|(a, b)| a * b);
            }
        }
        if hosts.is_none() {
            flags.insert("unbounded_hosts");
        }
        let runs = hosts.zip(mult).map(|(h, m)| h * m);
        let per_book = c.book.as_deref().and_then(|b| book_function_calls(tree, b));
        let fcalls = runs.zip(per_book).map(|(r, f)| r * f);
        if c.parallel {
            parallel = true;
            if runs.is_none_or(|r| r > PARALLEL_ALL_HOSTS) {
                flags.insert("parallel_all");
            }
        }
        match (hosts, runs, fcalls) {
            (Some(h), Some(r), Some(f)) => {
                max_hosts = max_hosts.max(h);
                est_runs += r;
                est_calls += f;
            }
            _ => all_known = false,
        }
        calls.push(json!({"line": c.line, "call": c.call, "book": c.book, "target": label, "hosts": hosts,
                          "loops": loops, "parallel": c.parallel, "runs": runs, "function_calls": fcalls}));
    }
    let flags: Vec<&str> = flags.into_iter().collect();
    let hosts_txt = if all_known { format!("up to {max_hosts} host(s)") } else { "host count unknown".into() };
    let calls_txt = if all_known { format!("~{est_calls} call(s)") } else { "calls unknown".into() };
    json!({
        "as_of_ms": virca_proto::now_ms(),
        "max_hosts": if all_known { json!(max_hosts) } else { Value::Null },
        "parallel": parallel,
        // The flow language has no batch or limit option: parallel runs are bounded only by the hosts.
        "batch": Value::Null,
        "est_runs": if all_known { json!(est_runs) } else { Value::Null },
        "est_calls": if all_known { json!(est_calls) } else { Value::Null },
        "flags": flags,
        "calls": calls,
        // Runs of this flow at once (@concurrency, default 5): a second start over it is refused.
        "concurrency": script.header().concurrency_or_default(),
        "text": format!(
            "{hosts_txt} · {} · {calls_txt} · {} at a time",
            if parallel { "parallel" } else { "sequential" },
            script.header().concurrency_or_default()
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    struct Mem(HashMap<String, String>);
    impl Source for Mem {
        fn get(&self, kind: &str, name: &str, _v: Option<i64>) -> Option<(i64, String)> {
            self.0.get(&format!("{kind}:{name}")).map(|c| (1, c.clone()))
        }
        // group:web has 12 hosts, tag:dev 3; plain names are one host each.
        fn host_count(&self, raw: &str) -> Option<usize> {
            Some(
                raw.split(',')
                    .map(|e| match e.trim() {
                        "group:web" => 12,
                        "tag:dev" => 3,
                        _ => 1,
                    })
                    .sum(),
            )
        }
    }

    const FUNCS: &str = "
disk_usage:
  description: \"Disk usage\"
  type: shell
  severity: normal
  command: df -h
  parser: raw
  returns: string
service_restart:
  description: \"Restart a service\"
  type: shell
  severity: major
  args:
    - name: name
      type: identifier
      required: true
  command: systemctl restart {{name}}
  parser: raw
  returns: string
";

    fn cat() -> FunctionCatalog {
        FunctionCatalog::from_files(vec![("svc.yaml".into(), FUNCS.into())])
    }

    fn mem(items: &[(&str, &str)]) -> Mem {
        Mem(items.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect())
    }

    const BOOK: &str = "import svc;\nACTION \"fix\" {\n  STEP \"look\" { let d = disk_usage(); ok(\"\"); }\n  STEP \"restart\" { service_restart(param(\"svc\", \"nginx\")); service_restart(\"php\"); ok(\"\"); }\n}\n";
    const READ: &str = "import svc;\nACTION \"look\" {\n  STEP \"look\" { disk_usage(); ok(\"\"); }\n}\n";

    #[test]
    fn a_book_lists_its_steps_functions_params_and_summary() {
        let m = mem(&[("book:fix", BOOK)]);
        let b = build(
            &Env { src: &m, cat: &cat() },
            "book",
            "fix",
            None,
            &json!({}),
            &json!({"svc": "nginx"}),
            &["web1".into()],
        );
        assert_eq!(b["errors"], json!([]));
        assert_eq!(b["tree"]["steps"].as_array().unwrap().len(), 2);
        let f = &b["functions"];
        assert_eq!(f[0]["name"], "service_restart");
        assert_eq!(
            (f[0]["severity"].as_str(), f[0]["count"].as_i64(), f[0]["type"].as_str()),
            (Some("major"), Some(2), Some("shell"))
        );
        assert_eq!(f[1]["name"], "disk_usage");
        assert_eq!(b["summary"]["max_function_severity"], "major");
        assert_eq!(b["summary"]["writes"], true);
        assert_eq!(b["summary"]["hosts"], 1);
        assert_eq!(b["params"][0]["name"], "svc");
        assert_eq!(b["params"][0]["used_in"][0]["step"], "restart");
        let r = build(
            &Env { src: &mem(&[("book:look", READ)]), cat: &cat() },
            "book",
            "look",
            None,
            &json!({}),
            &json!({}),
            &[],
        );
        assert_eq!(r["summary"]["writes"], false, "every function normal: read-only");
    }

    #[test]
    fn a_flow_expands_its_books_with_a_cycle_guard_and_shows_parse_errors() {
        let flow = "ACTION \"f\" {\n  STEP \"a\" { book_run(\"web1\", \"look\", {}); if true { book_run(\"web2\", \"fix\", {}); } ok(\"\"); }\n}\n";
        let m = mem(&[("flow:f", flow), ("book:look", READ), ("book:fix", BOOK)]);
        let b = build(&Env { src: &m, cat: &cat() }, "flow", "f", None, &json!({}), &json!({}), &[]);
        assert_eq!(b["errors"], json!([]), "{b}");
        let kids = b["tree"]["children"].as_array().unwrap();
        assert_eq!(kids.len(), 2);
        assert_eq!(kids[1]["conditional"], true);
        assert_eq!(b["summary"]["books"], 2);
        assert_eq!(b["summary"]["max_function_severity"], "major");
        assert_eq!(b["hosts"], json!(["web1", "web2"]));
        let names: Vec<&str> = b["functions"].as_array().unwrap().iter().filter_map(|f| f["name"].as_str()).collect();
        assert_eq!(names, vec!["service_restart", "disk_usage"]);

        // A book that starts itself (only via the parser's book_refs) is cut by the cycle guard.
        let selfish = "ACTION \"s\" {\n  STEP \"a\" { book_run(\"h\", \"s\", {}); ok(\"\"); }\n}\n";
        let c = build(
            &Env { src: &mem(&[("flow:s", selfish), ("book:s", selfish)]), cat: &cat() },
            "flow",
            "s",
            None,
            &json!({}),
            &json!({}),
            &[],
        );
        assert!(c["errors"].to_string().contains("cycle"), "{c}");

        let bad = build(
            &Env { src: &mem(&[("book:x", "ACTION \"x\" { STEP ")]), cat: &cat() },
            "book",
            "x",
            None,
            &json!({}),
            &json!({}),
            &[],
        );
        assert_eq!(bad["summary"]["errors"], 1);
        assert!(bad["tree"]["error"].as_str().is_some());
    }

    fn fan(flow: &str, params: Value) -> Value {
        let m = mem(&[("flow:f", flow), ("book:look", READ), ("book:fix", BOOK)]);
        build(&Env { src: &m, cat: &cat() }, "flow", "f", None, &json!({}), &params, &[])["fan_out"].clone()
    }

    #[test]
    fn fan_out_counts_fixed_hosts_groups_params_parallelism_and_loops() {
        // Fixed hosts, sequential: 2 runs of look (1 call each) and fix (3 calls).
        let f = fan("ACTION \"f\" {\n  STEP \"a\" { book_run(\"web-1\", \"look\", {}); book_run(\"web-2\", \"fix\", {}); ok(\"\"); }\n}\n", json!({}));
        assert_eq!(
            (f["max_hosts"].as_i64(), f["parallel"].as_bool(), f["est_runs"].as_i64(), f["est_calls"].as_i64()),
            (Some(1), Some(false), Some(2), Some(4)),
            "{f}"
        );
        assert_eq!(f["flags"], json!([]));
        assert_eq!(f["text"], "up to 1 host(s) · sequential · ~4 call(s) · 5 at a time");
        // A host param with a group default, each host in turn, waiting each time: 12 hosts, sequential.
        let grp = "/**\n * @param = hosts: hosts = group:web, \"Hosts\"\n */\nACTION \"f\" {\n  STEP \"a\" { for h in params.hosts { let r = book_start(h, \"look\", {}); book_wait(r); } ok(\"\"); }\n}\n";
        let f = fan(grp, json!({}));
        assert_eq!(f["calls"][0]["target"], "each of param: hosts = group:web", "{f}");
        assert_eq!(
            (f["max_hosts"].as_i64(), f["parallel"].as_bool(), f["est_calls"].as_i64()),
            (Some(12), Some(false), Some(12))
        );
        // The request's value wins over the default.
        assert_eq!(fan(grp, json!({"hosts": "tag:dev"}))["max_hosts"], 3);
        // Started without waiting in the loop: parallel to all 12.
        let par = grp.replace("let r = book_start(h, \"look\", {}); book_wait(r);", "book_start(h, \"look\", {});");
        let f = fan(&par, json!({}));
        assert_eq!((f["parallel"].as_bool(), f["flags"].clone()), (Some(true), json!(["parallel_all"])), "{f}");
        // A host param with no value: unknown, so unbounded.
        let nodef = "ACTION \"f\" {\n  STEP \"a\" { book_run(param(\"target\"), \"look\", {}); ok(\"\"); }\n}\n";
        let f = fan(nodef, json!({}));
        assert_eq!((f["max_hosts"].clone(), f["flags"].clone()), (Value::Null, json!(["unbounded_hosts"])), "{f}");
        assert_eq!(f["text"], "host count unknown · sequential · calls unknown · 5 at a time");
        // A while loop has no bound.
        let wh = "ACTION \"f\" {\n  let n = 0;\n  STEP \"a\" { for n < 5 { book_run(\"web-1\", \"look\", {}); n = n + 1; } ok(\"\"); }\n}\n";
        let f = fan(wh, json!({}));
        assert!(f["flags"].as_array().unwrap().iter().any(|x| x == "unbounded_loop"), "{f}");
        assert!(f["est_calls"].is_null());
        // Books have no fan-out.
        let b = build(
            &Env { src: &mem(&[("book:look", READ)]), cat: &cat() },
            "book",
            "look",
            None,
            &json!({}),
            &json!({}),
            &[],
        );
        assert!(b["fan_out"].is_null());
    }
}
