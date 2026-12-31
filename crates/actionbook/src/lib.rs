// SPDX-License-Identifier: AGPL-3.0-only

//! ActionBook language: hand-written parser, validator and tree-walking interpreter for
//! ActionBook (`.book`, runs YAML shell functions on a host) and ActionFlow (`.flow`, server-side,
//! calls host-provided `book_*` functions).
//!
//! Semantics follow the Go interpreter (`virca/pkg/actionbook`), which is canonical.
//!
//! ```no_run
//! use actionbook::*;
//! struct H;
//! impl Host for H {
//!     fn param(&self, _: &str) -> Option<String> { None }
//!     fn report(&self, _: &str, _: &Value) {}
//!     fn log(&self, _: LogLevel, _: Option<&str>, msg: &str) { eprintln!("{msg}") }
//!     fn cancelled(&self) -> bool { false }
//!     fn call_host_fn(&self, _: &str, _: Vec<Value>) -> Option<Result<Value, String>> { None }
//! }
//! let script = parse("ACTION \"x\" { STEP \"s\" { ok(1 + 2); } }").unwrap();
//! let cat = FunctionCatalog::new();
//! assert!(validate(&script, &cat, Mode::Book).is_empty());
//! let out = run(&script, &cat, Mode::Book, &H, RunOptions::default());
//! assert_eq!(out.status, OutcomeStatus::Ok);
//! ```

mod ast;
mod catalog;
mod codec;
pub mod docs;
mod exec;
mod fanout;
pub use fanout::{BookCall, Loop as FanLoop, Source as FanSource, Target as FanTarget};
mod header;
mod interp;
mod natives;
pub mod page;
mod parser;
pub mod steplock;
mod validator;
mod value;

use std::time::Duration;

pub use catalog::{ArgDef, CatalogError, FieldDef, FunctionCatalog, FunctionDef, Severity};
pub use header::{children as handoff_children, Header, ParamSpec, DEFAULT_FLOW_CONCURRENCY};
pub use value::{Array, Struct, Value};

/// Diagnostic level.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiagLevel {
    Error,
    Warning,
}

/// A parse or validation finding. `line` and `col` are 1-based.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diag {
    pub line: u32,
    pub col: u32,
    pub severity: DiagLevel,
    pub message: String,
}

impl std::fmt::Display for Diag {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let lvl = match self.severity {
            DiagLevel::Error => "error",
            DiagLevel::Warning => "warning",
        };
        write!(f, "{}:{}: {}: {}", self.line, self.col, lvl, self.message)
    }
}

/// Which language flavour a script is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// `.book`: imports allowed, YAML functions run on the host.
    Book,
    /// `.flow`: no import/handoff/inspect; adds host functions book_* / sleep / now; `params.<name>`.
    Flow,
    /// `.page` (ActionPage, compiled by [`page`]): pure natives only — no import, shell or YAML
    /// functions, no STEP control (ok/done/report/handoff), no sleep/inspect/ai; page output
    /// functions and `query` come from the embedder. `params()` keeps typed values.
    Page,
}

/// A parsed script.
#[derive(Debug, Clone)]
pub struct Script {
    program: parser::Program,
    header: Header,
    /// The book or flow name it was saved as (set by the caller with [`Script::named`]; there is
    /// no `@name` header).
    name: Option<String>,
}

/// Parse a script. On failure returns the (first) syntax error.
pub fn parse(src: &str) -> Result<Script, Vec<Diag>> {
    let program = parser::parse_program(src).map_err(|d| vec![d])?;
    let header = header::build_header(src, &program.action.title);
    Ok(Script { program, header, name: None })
}

impl Script {
    /// Sets the name the book or flow is stored under (used by the handoff self-target check).
    pub fn named(mut self, name: &str) -> Self {
        self.name = (!name.trim().is_empty()).then(|| name.trim().to_string());
        self
    }

    /// The stored name, when the caller set one.
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    pub fn header(&self) -> &Header {
        &self.header
    }

    /// Import names in source order.
    pub fn imports(&self) -> Vec<String> {
        self.program.imports.iter().map(|i| i.name.clone()).collect()
    }

    fn calls(&self) -> Vec<(&str, &[ast::Expr])> {
        let mut out = Vec::new();
        ast::walk_stmts(&self.program.action.body, &mut |s| {
            for e in ast::stmt_exprs(s) {
                e.walk(&mut |x| {
                    if let ast::ExprKind::Call { name, args, .. } = &x.kind {
                        out.push((name.as_str(), args.as_slice()));
                    }
                });
            }
        });
        out
    }

    /// Every call of `name` with its position and the shape of its literal arguments.
    pub fn call_sites(&self, name: &str) -> Vec<CallSite> {
        let mut out = Vec::new();
        ast::walk_stmts(&self.program.action.body, &mut |s| {
            for e in ast::stmt_exprs(s) {
                e.walk(&mut |x| {
                    if let ast::ExprKind::Call { name: n, args, .. } = &x.kind {
                        if n == name {
                            out.push(CallSite {
                                line: x.pos.line,
                                col: x.pos.col,
                                args: args.iter().map(literal).collect(),
                            });
                        }
                    }
                });
            }
        });
        out
    }

    /// Every function name called (deduplicated, first-seen order).
    pub fn called_functions(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for (n, _) in self.calls() {
            if !out.iter().any(|o| o == n) {
                out.push(n.to_string());
            }
        }
        out
    }

    /// Book names given as string literals to `book_start` / `book_run` (deduplicated).
    pub fn book_refs(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for (n, args) in self.calls() {
            if matches!(n, "book_start" | "book_run") {
                if let Some(ast::ExprKind::Str(b)) = args.get(1).map(|a| &a.kind) {
                    if !out.contains(b) {
                        out.push(b.clone());
                    }
                }
            }
        }
        out
    }

    /// Steps in source order with the calls each one makes (for review screens).
    pub fn outline(&self) -> Outline {
        let mut o = Outline { title: self.program.action.title.clone(), calls: Vec::new(), steps: Vec::new() };
        collect(&self.program.action.body, Ctx::default(), &mut o.calls, &mut o.steps);
        o
    }

    /// Every `book_run` / `book_start` with where it sends the book, the loops around it and whether
    /// it runs in parallel (for a flow's fan-out).
    pub fn book_calls(&self) -> Vec<BookCall> {
        fanout::book_calls(&self.program.action.body)
    }

    /// Step names in source order (including nested ones).
    pub fn step_names(&self) -> Vec<String> {
        let mut out = Vec::new();
        ast::walk_stmts(&self.program.action.body, &mut |s| {
            if let ast::StmtKind::Step { name, .. } = &s.kind {
                out.push(name.clone());
            }
        });
        out
    }
}

/// A call found by [`Script::call_sites`].
#[derive(Debug, Clone, PartialEq)]
pub struct CallSite {
    pub line: u32,
    pub col: u32,
    pub args: Vec<Literal>,
}

/// What is known about an argument before running: its literal value, or `Dynamic`.
#[derive(Debug, Clone, PartialEq)]
pub enum Literal {
    Str(String),
    Number(f64),
    Bool(bool),
    Null,
    Array(Vec<Literal>),
    /// A struct literal: field names are always known, values may be dynamic.
    Struct(Vec<(String, Literal)>),
    Dynamic,
}

fn literal(e: &ast::Expr) -> Literal {
    match &e.kind {
        ast::ExprKind::Str(s) | ast::ExprKind::Text(s) => Literal::Str(s.clone()),
        ast::ExprKind::Number(n) => Literal::Number(*n),
        ast::ExprKind::Bool(b) => Literal::Bool(*b),
        ast::ExprKind::Null => Literal::Null,
        ast::ExprKind::Array(xs) => Literal::Array(xs.iter().map(literal).collect()),
        ast::ExprKind::Struct(fs) => Literal::Struct(fs.iter().map(|(k, v)| (k.clone(), literal(v))).collect()),
        ast::ExprKind::Paren(x) => literal(x),
        _ => Literal::Dynamic,
    }
}

/// A function call found in a script.
#[derive(Debug, Clone, PartialEq)]
pub struct OutlineCall {
    pub name: String,
    pub line: u32,
    /// Each argument as written when it is a literal or a variable name, otherwise `…`.
    pub args: Vec<String>,
    pub in_loop: bool,
    pub in_branch: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct OutlineStep {
    pub name: String,
    pub line: u32,
    pub calls: Vec<OutlineCall>,
    pub rollback: Vec<OutlineCall>,
    pub steps: Vec<OutlineStep>,
}

/// What a script does, step by step.
#[derive(Debug, Clone, PartialEq)]
pub struct Outline {
    pub title: String,
    /// Calls outside any STEP.
    pub calls: Vec<OutlineCall>,
    pub steps: Vec<OutlineStep>,
}

#[derive(Clone, Copy, Default)]
struct Ctx {
    in_loop: bool,
    in_branch: bool,
}

fn arg_text(e: &ast::Expr) -> String {
    match &e.kind {
        ast::ExprKind::Str(s) => format!("{s:?}"),
        ast::ExprKind::Text(_) => "\"\"\"…\"\"\"".into(),
        ast::ExprKind::Number(n) => n.to_string(),
        ast::ExprKind::Bool(b) => b.to_string(),
        ast::ExprKind::Null => "null".into(),
        ast::ExprKind::Var(p) if p.segs.is_empty() => p.base.clone(),
        ast::ExprKind::Var(p) => format!("{}…", p.base),
        _ => "…".into(),
    }
}

fn expr_calls(e: &ast::Expr, ctx: Ctx, out: &mut Vec<OutlineCall>) {
    e.walk(&mut |x| {
        if let ast::ExprKind::Call { name, args, .. } = &x.kind {
            out.push(OutlineCall {
                name: name.clone(),
                line: x.pos.line,
                args: args.iter().map(arg_text).collect(),
                in_loop: ctx.in_loop,
                in_branch: ctx.in_branch,
            });
        }
    });
}

fn collect(stmts: &[ast::Stmt], ctx: Ctx, calls: &mut Vec<OutlineCall>, steps: &mut Vec<OutlineStep>) {
    for s in stmts {
        match &s.kind {
            ast::StmtKind::Step { name, body, rollback, .. } => {
                let mut st = OutlineStep {
                    name: name.clone(),
                    line: s.pos.line,
                    calls: vec![],
                    rollback: vec![],
                    steps: vec![],
                };
                collect(body, ctx, &mut st.calls, &mut st.steps);
                if let Some(r) = rollback {
                    let mut nested = Vec::new();
                    collect(r, ctx, &mut st.rollback, &mut nested);
                    st.steps.extend(nested);
                }
                steps.push(st);
            }
            ast::StmtKind::If { branches, otherwise } => {
                let inner = Ctx { in_branch: true, ..ctx };
                for (c, b) in branches {
                    expr_calls(c, ctx, calls);
                    collect(b, inner, calls, steps);
                }
                if let Some(o) = otherwise {
                    collect(o, inner, calls, steps);
                }
            }
            ast::StmtKind::ForIn { iter, body, .. } => {
                expr_calls(iter, ctx, calls);
                collect(body, Ctx { in_loop: true, ..ctx }, calls, steps);
            }
            ast::StmtKind::ForExpr { cond, body } => {
                expr_calls(cond, ctx, calls);
                collect(body, Ctx { in_loop: true, ..ctx }, calls, steps);
            }
            _ => {
                for e in ast::stmt_exprs(s) {
                    expr_calls(e, ctx, calls);
                }
            }
        }
    }
}

/// Names of the built-in functions available in `mode` (for editors and syntax highlighting).
/// Descriptions of the built-ins available in `mode`, in reference order.
pub fn builtin_docs(mode: Mode) -> Vec<&'static docs::BuiltinDoc> {
    let names = builtin_names(mode);
    docs::BUILTIN_DOCS.iter().filter(|d| names.contains(&d.name)).collect()
}

/// Built-ins in `mode` that the interpreter cannot run on its own: the embedder must provide them
/// through [`Host::call_host_fn`] (inspect, book_*) or [`Host::ai`] (ai_ask, ai_struct).
/// Every other name in [`builtin_names`] runs inside the interpreter.
pub fn host_builtins(mode: Mode) -> Vec<&'static str> {
    let mut v = vec!["ai_ask", "ai_struct"];
    match mode {
        Mode::Book => v.push("inspect"),
        Mode::Flow => v.extend(natives::FLOW_NATIVES.iter().map(|n| n.name)),
        Mode::Page => v.clear(),
    }
    v.sort_unstable();
    v
}

pub fn builtin_names(mode: Mode) -> Vec<&'static str> {
    let mut v: Vec<&'static str> = natives::NATIVES.iter().map(|n| n.name).collect();
    match mode {
        Mode::Flow => {
            v.retain(|n| !natives::FLOW_EXCLUDED.contains(n));
            v.extend(natives::FLOW_NATIVES.iter().map(|n| n.name));
        }
        Mode::Page => v.retain(|n| !natives::PAGE_EXCLUDED.contains(n)),
        Mode::Book => {}
    }
    v.sort_unstable();
    v.dedup();
    v
}

/// Validate without running. Errors make the script invalid; warnings do not.
pub fn validate(script: &Script, catalog: &FunctionCatalog, mode: Mode) -> Vec<Diag> {
    validator::validate(script, catalog, mode)
}

/// Highest severity of any function the script calls (natives and unknown names count as `Normal`). YAML functions are resolved through the script's imports.
pub fn max_severity(script: &Script, catalog: &FunctionCatalog) -> Severity {
    let imports = script.imports();
    let mut max = Severity::Normal;
    for name in script.called_functions() {
        let s = if natives::native(&name).is_some() || natives::flow_native(&name).is_some() {
            Severity::Normal
        } else if let Some(d) = catalog.resolve(&name, &imports).or_else(|| catalog.get(&name)) {
            d.severity
        } else {
            Severity::Normal
        };
        max = max.max(s);
    }
    max
}

/// Log levels passed to [`Host::log`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogLevel {
    /// `log(...)`.
    Log,
    /// `info(...)`.
    Info,
    /// `warn(...)`.
    Warn,
    /// `fatal(...)` (does not end the step).
    Fatal,
    /// The interpreter's own messages (unknown function, missing import, a function that failed),
    /// kept apart from the book's info/warn/fatal and never sent as events.
    Runtime,
}

/// Step lifecycle notifications ([`Host::step_event`]).
#[derive(Debug, Clone, PartialEq)]
pub enum StepEvent {
    Start,
    End { ok: bool, message: String },
    RollbackStart,
    RollbackEnd,
}

/// What the embedder provides to a running script.
pub trait Host: Send + Sync {
    /// Book params (strings).
    fn param(&self, key: &str) -> Option<String>;
    /// `report(data)` from a step (`step` is "" outside a STEP).
    fn report(&self, step: &str, data: &Value);
    fn log(&self, level: LogLevel, step: Option<&str>, msg: &str);
    /// `info()`, `warn()` or `fatal()` called by the book (never interpreter warnings), after
    /// [`Host::log`]: the embedder may send it on as an event. The run goes on either way.
    fn event(&self, _level: LogLevel, _step: Option<&str>, _msg: &str) {}
    /// Checked between statements and while waiting on a shell command.
    fn cancelled(&self) -> bool;
    /// The running STEP's `timeout` deadline (`None` when it has none, or after the body). Host
    /// waits (book_wait, book_run, sleep) should stop there; the interpreter fails the STEP.
    fn step_deadline(&self, deadline: Option<std::time::Instant>) {
        let _ = deadline;
    }
    /// This run's id, named in STEP lock messages ("held by run <id>").
    fn run_id(&self) -> String {
        String::new()
    }
    /// Flow functions (book_*, sleep, now, now_sec), `inspect`, and anything else
    /// the embedder provides. `None` = not provided.
    fn call_host_fn(&self, name: &str, args: Vec<Value>) -> Option<Result<Value, String>>;
    /// `ai_ask` (kind "ask") / `ai_struct` (kind "struct").
    fn ai(&self, kind: &str, prompt: &str, opts: &Value) -> Result<Value, String> {
        let _ = (kind, prompt, opts);
        Err("ai not configured".into())
    }
    /// True when the embedder wants [`Host::snapshot`] calls (building them costs a copy of every
    /// visible variable, so the default skips it).
    fn wants_snapshots(&self) -> bool {
        false
    }
    /// The flow's visible variables (globals + current scope, sorted by name) at the end of each
    /// STEP and right before each `book_wait` / `book_run`. `step` is the STEP running, if any.
    fn snapshot(&self, step: Option<&str>, vars: &Value) {
        let _ = (step, vars);
    }
    /// Step start/end/rollback notifications (optional).
    fn step_event(&self, step: &str, event: &StepEvent) {
        let _ = (step, event);
    }
}

/// Run options.
#[derive(Debug, Clone, Default)]
pub struct RunOptions {
    /// Whole-run timeout; defaults to the header `@timeout` when unset. `option({timeout=N})` resets it.
    pub timeout: Option<Duration>,
    /// Extra environment variables for every shell function.
    pub env: Vec<(String, String)>,
    /// Typed params: bound to the `params` variable in flows, and a fallback for `param(key)`.
    pub params: Option<Value>,
    /// Authoritative import set (Go `SetImports`); `None` = the script's own imports.
    pub imports: Option<Vec<String>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutcomeStatus {
    Ok,
    Failed,
    /// Ended early by `done()`.
    Done,
    Cancelled,
    Timeout,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepStatus {
    Ok,
    Failed,
}

#[derive(Debug, Clone, PartialEq)]
pub struct StepOutcome {
    pub name: String,
    pub status: StepStatus,
    pub started_ms: u64,
    pub ended_ms: u64,
    pub error: Option<String>,
    /// The step's ok()/fail() message.
    pub message: String,
    /// Its rollback block ran.
    pub rolled_back: bool,
}

/// `handoff(target, params, options)` request (Go `runtime.HandoffSpec`).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct HandoffSpec {
    pub book: String,
    pub prescription: String,
    pub params: Vec<(String, String)>,
    pub meta: Option<Value>,
    pub generate: String,
    pub level: String,
    pub on_fail: String,
    pub timeout_sec: i64,
}

impl HandoffSpec {
    /// The book name, or the prescription text.
    pub fn target(&self) -> &str {
        if self.book.is_empty() {
            &self.prescription
        } else {
            &self.book
        }
    }
}

#[derive(Debug, Clone)]
pub struct Outcome {
    pub status: OutcomeStatus,
    /// Failure / cancel / timeout message.
    pub error: Option<String>,
    /// Go `return_msg`: the last step's message (or done/handoff message).
    pub message: String,
    pub steps: Vec<StepOutcome>,
    pub handoff: Option<HandoffSpec>,
    /// Where the run stopped when it did not end Ok/Done: (line, col), 1-based.
    pub error_pos: Option<(u32, u32)>,
}

/// Run a script synchronously.
pub fn run(script: &Script, catalog: &FunctionCatalog, mode: Mode, host: &dyn Host, opts: RunOptions) -> Outcome {
    interp::Interp::new(script, catalog, mode, host, &opts).run()
}
