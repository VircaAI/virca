// SPDX-License-Identifier: AGPL-3.0-only

//! Static checks without running (mirrors Go `interpreter/validator.go`) plus mode rules.

use std::collections::{HashMap, HashSet};

use crate::ast::*;
use crate::catalog::FunctionCatalog;
use crate::natives::{self, AI_OPTION_KEYS, FLOW_EXCLUDED, INSPECT_OPTION_KEYS, INSPECT_SECTIONS, PAGE_EXCLUDED};
use crate::{Diag, DiagLevel, Mode, Script};

struct V<'a> {
    cat: &'a FunctionCatalog,
    mode: Mode,
    /// Extra functions the embedder provides (ActionPage output functions, query): name, min, max args.
    extra: &'a [(&'a str, usize, usize)],
    imports: Vec<String>,
    diags: Vec<Diag>,
    self_name: Option<String>,
    /// Book names declared in `@children` (handoff targets).
    children: Vec<String>,
    in_rollback: bool,
    loop_depth: usize,
    in_step: bool,
    seen: HashSet<String>,
    taint_action: HashMap<String, bool>,
    taint_step: Option<HashMap<String, bool>>,
}

fn is_ai(name: &str) -> bool {
    matches!(name, "ai_ask" | "ai_struct")
}

fn stmt_call<'e>(s: &'e Stmt, name: &str) -> Option<&'e Expr> {
    match &s.kind {
        StmtKind::Expr(e) if e.call_name() == Some(name) => Some(e),
        _ => None,
    }
}

fn struct_lit(e: &Expr) -> Option<&[(String, Expr)]> {
    match &e.kind {
        ExprKind::Struct(f) => Some(f),
        _ => None,
    }
}

impl V<'_> {
    fn push(&mut self, level: DiagLevel, pos: Pos, msg: String) {
        self.diags.push(Diag { line: pos.line, col: pos.col, severity: level, message: msg });
    }
    fn error(&mut self, pos: Pos, msg: String) {
        self.push(DiagLevel::Error, pos, msg);
    }
    fn warning(&mut self, pos: Pos, msg: String) {
        self.push(DiagLevel::Warning, pos, msg);
    }

    fn block(&mut self, stmts: &[Stmt]) {
        for (idx, s) in stmts.iter().enumerate() {
            for name in ["handoff", "done"] {
                if stmt_call(s, name).is_some() {
                    if self.in_rollback {
                        self.error(s.pos, format!("{}() is not allowed inside a rollback block", name));
                    }
                    if idx != stmts.len() - 1 {
                        self.error(
                            s.pos,
                            format!("{}() must be the last statement of its block (it ends the ACTION)", name),
                        );
                    }
                }
            }
            self.stmt(s);
        }
    }

    fn stmt(&mut self, s: &Stmt) {
        match &s.kind {
            StmtKind::Step { options, body, rollback, .. } => {
                self.step_options(s.pos, options);
                let prev = self.in_step;
                self.in_step = true;
                self.taint_step = Some(HashMap::new());
                self.block(body);
                if let Some(rb) = rollback {
                    if self.mode == Mode::Flow {
                        self.warning(s.pos, "rollback blocks are not recommended in ActionFlow".into());
                    }
                    self.in_rollback = true;
                    self.block(rb);
                    self.in_rollback = false;
                }
                self.in_step = prev;
                self.taint_step = None;
            }
            StmtKind::Let { name, init } => {
                let mut tainted = false;
                if let Some(e) = init {
                    self.expr(e);
                    tainted = self.ai_source(e).is_some();
                }
                match &mut self.taint_step {
                    Some(m) => m.insert(name.clone(), tainted),
                    None => self.taint_action.insert(name.clone(), tainted),
                };
            }
            StmtKind::Assign { target, value } => {
                for seg in &target.segs {
                    if let Seg::Index(e) = seg {
                        self.expr(e);
                    }
                }
                self.expr(value);
                if !target.segs.is_empty() {
                    return;
                }
                let tainted = self.ai_source(value).is_some();
                let name = target.base.clone();
                let local = self.taint_step.as_ref().map(|m| m.contains_key(&name)).unwrap_or(false);
                if local {
                    if let Some(m) = &mut self.taint_step {
                        m.insert(name, tainted);
                    }
                } else if self.taint_action.contains_key(&name) || self.taint_step.is_none() {
                    self.taint_action.insert(name, tainted);
                } else if let Some(m) = &mut self.taint_step {
                    m.insert(name, tainted);
                }
            }
            StmtKind::If { branches, otherwise } => {
                for (c, _) in branches {
                    self.expr(c);
                }
                for (_, b) in branches {
                    self.block(b);
                }
                if let Some(o) = otherwise {
                    self.block(o);
                }
            }
            StmtKind::ForIn { iter: e, body, .. } | StmtKind::ForExpr { cond: e, body } => {
                self.expr(e);
                self.loop_depth += 1;
                self.block(body);
                self.loop_depth -= 1;
            }
            StmtKind::Expr(e) => self.expr(e),
            StmtKind::Break => {}
        }
    }

    /// Visit calls in evaluation order (a call is checked before its arguments, as in Go).
    fn expr(&mut self, e: &Expr) {
        match &e.kind {
            ExprKind::Call { name, args, segs } => {
                self.call(e.pos, name, args);
                for a in args {
                    self.expr(a);
                }
                for s in segs {
                    if let Seg::Index(x) = s {
                        self.expr(x);
                    }
                }
            }
            ExprKind::Array(xs) | ExprKind::And(xs) | ExprKind::Or(xs) | ExprKind::Cmp(xs, _) => {
                xs.iter().for_each(|x| self.expr(x))
            }
            ExprKind::Struct(fs) => fs.iter().for_each(|(_, x)| self.expr(x)),
            ExprKind::Var(p) => {
                for s in &p.segs {
                    if let Seg::Index(x) = s {
                        self.expr(x);
                    }
                }
            }
            ExprKind::Paren(x) | ExprKind::Unary(_, x) => self.expr(x),
            ExprKind::Arith(l, rest) => {
                self.expr(l);
                rest.iter().for_each(|(_, x)| self.expr(x));
            }
            ExprKind::Ternary(a, b, c) => {
                self.expr(a);
                self.expr(b);
                self.expr(c);
            }
            _ => {}
        }
    }

    /// STEP "x" (lock = ..., wait = N | nowait = true): known names, no repeats, wait and nowait
    /// only with lock and not together, literal values in range.
    fn step_options(&mut self, pos: Pos, options: &[(String, Expr)]) {
        use crate::steplock::{MAX_LOCK_WAIT_SEC, STEP_OPTION_NAMES};
        let mut seen: HashSet<&str> = HashSet::new();
        for (name, e) in options {
            if !STEP_OPTION_NAMES.contains(&name.as_str()) {
                self.error(pos, format!("unknown STEP option {:?} (known: {})", name, STEP_OPTION_NAMES.join(", ")));
            } else if seen.contains(name.as_str()) {
                self.error(pos, format!("STEP option {:?} is given twice", name));
            }
            seen.insert(name);
            self.expr(e);
            match (&e.kind, name.as_str()) {
                (ExprKind::Number(n), "wait") if *n < 0.0 || *n > MAX_LOCK_WAIT_SEC as f64 => {
                    self.error(pos, format!("STEP option wait must be 0..{} seconds", MAX_LOCK_WAIT_SEC));
                }
                (ExprKind::Number(n), "timeout") if *n <= 0.0 || *n > crate::steplock::MAX_STEP_TIMEOUT_SEC as f64 => {
                    self.error(
                        pos,
                        format!(
                            "STEP option timeout must be > 0 and at most {} seconds",
                            crate::steplock::MAX_STEP_TIMEOUT_SEC
                        ),
                    );
                }
                (ExprKind::Str(k), "lock") if k.is_empty() => {
                    self.error(pos, "STEP option lock must not be empty".into());
                }
                _ => {}
            }
        }
        if (seen.contains("wait") || seen.contains("nowait")) && !seen.contains("lock") {
            self.error(pos, "STEP options wait and nowait need lock".into());
        }
        if seen.contains("wait") && seen.contains("nowait") {
            self.error(pos, "STEP options wait and nowait cannot be used together".into());
        }
    }

    fn arity(&mut self, pos: Pos, name: &str, min: usize, max: usize, got: usize) {
        if got < min || got > max {
            let want = if max == usize::MAX {
                format!("at least {}", min)
            } else if min == max {
                format!("{}", min)
            } else {
                format!("{} to {}", min, max)
            };
            self.warning(pos, format!("{}() takes {} argument(s), got {}", name, want, got));
        }
    }

    /// Returns whether the function is a command (warning/critical severity).
    fn check_exists(&mut self, pos: Pos, name: &str, nargs: usize) -> bool {
        let first = self.seen.insert(name.to_string());
        if self.mode == Mode::Page {
            if let Some((_, min, max)) = self.extra.iter().find(|e| e.0 == name) {
                self.arity(pos, name, *min, *max, nargs);
            } else if matches!(name, "ai_ask" | "ai_struct") {
                if first {
                    self.error(pos, format!("{}() is not available in ActionPage yet", name));
                }
            } else if PAGE_EXCLUDED.contains(&name) {
                if first {
                    self.error(pos, format!("{}() is not allowed in ActionPage", name));
                }
            } else if let Some(n) = natives::native(name) {
                self.arity(pos, name, n.min, n.max, nargs);
            } else if first {
                self.error(pos, format!("Unknown function: {}()", name));
            }
            return false;
        }
        if let Some(n) = natives::native(name) {
            if self.mode == Mode::Flow && FLOW_EXCLUDED.contains(&name) {
                if first {
                    self.error(pos, format!("{}() is not available in ActionFlow", name));
                }
                return false;
            }
            self.arity(pos, name, n.min, n.max, nargs);
            return false;
        }
        if self.mode == Mode::Flow {
            if let Some(n) = natives::flow_native(name) {
                self.arity(pos, name, n.min, n.max, nargs);
                return false;
            }
            if first {
                self.error(pos, format!("Unknown function: {}()", name));
            }
            return false;
        }
        let def = self.cat.resolve(name, &self.imports).or_else(|| self.cat.get(name));
        match def {
            Some(d) if self.imports.contains(&d.import) => {
                let required = d.args.iter().filter(|a| a.required).count();
                self.arity(pos, name, required, d.args.len(), nargs);
                d.severity >= crate::Severity::Warning
            }
            Some(d) => {
                if first {
                    let msg = format!("{}() requires 'import {};'", name, d.import);
                    self.error(pos, msg);
                }
                false
            }
            None => {
                if first {
                    self.error(pos, format!("Unknown function: {}()", name));
                }
                false
            }
        }
    }

    fn call(&mut self, pos: Pos, name: &str, args: &[Expr]) {
        if name == "handoff" {
            if let Some(ExprKind::Str(target)) = args.first().map(|a| &a.kind) {
                let prescription = args
                    .get(2)
                    .and_then(struct_lit)
                    .map(|f| f.iter().any(|(k, v)| k == "prescription" && matches!(v.kind, ExprKind::Bool(true))))
                    .unwrap_or(false);
                if !target.is_empty() && !prescription && self.self_name.as_deref() == Some(target.as_str()) {
                    self.error(pos, format!("handoff() must not target the actionbook itself ({target})"));
                } else if !target.is_empty() && !prescription && !self.children.contains(target) {
                    self.warning(
                        pos,
                        format!(
                            "handoff(\"{target}\"): declare it in the header (@children = {target}: \"why\"), or vserv will not run it"
                        ),
                    );
                }
            }
        }
        if is_ai(name) && self.mode != Mode::Page {
            self.check_ai(pos, name, args);
        }
        if name == "inspect" {
            self.check_inspect(pos, args);
        }
        if self.mode == Mode::Flow && matches!(name, "book_start" | "book_run") {
            match args.get(1).map(|a| &a.kind) {
                Some(ExprKind::Str(_)) => {}
                Some(_) => self.error(
                    args[1].pos,
                    format!("{}(): the book name must be a string literal, e.g. {}(oid, \"disk_full\")", name, name),
                ),
                None => {}
            }
        }
        let is_command = self.check_exists(pos, name, args.len());
        self.check_ai_dataflow(pos, name, args, is_command);
    }

    fn check_ai(&mut self, pos: Pos, name: &str, args: &[Expr]) {
        if self.in_rollback {
            self.error(
                pos,
                format!("{}() is not allowed inside a rollback block (rollback must be deterministic)", name),
            );
        }
        if self.loop_depth > 0 {
            self.warning(pos, format!("{}() inside a for loop: pass the items as opts.data in one call instead", name));
        }
        if !self.in_step {
            self.warning(pos, format!("{}() should be called inside a STEP", name));
        }
        let Some(opts) = args.get(1) else { return };
        let Some(fields) = struct_lit(opts) else {
            self.warning(pos, format!("{}() opts should be a struct literal, e.g. {{data=x, schema={{...}}}}", name));
            return;
        };
        for (k, _) in fields {
            if !AI_OPTION_KEYS.contains(&k.as_str()) {
                self.warning(
                    pos,
                    format!("{}(): unknown option \"{}\" (known: {})", name, k, AI_OPTION_KEYS.join(", ")),
                );
            }
        }
    }

    fn check_inspect(&mut self, pos: Pos, args: &[Expr]) {
        if let Some(ExprKind::Str(sec)) = args.first().map(|a| &a.kind) {
            if !INSPECT_SECTIONS.contains(&sec.as_str()) {
                self.warning(
                    pos,
                    format!("inspect(): unknown section \"{}\" (known: {})", sec, INSPECT_SECTIONS.join(", ")),
                );
            }
        }
        if let Some(fields) = args.get(1).and_then(struct_lit) {
            for (k, _) in fields {
                if !INSPECT_OPTION_KEYS.contains(&k.as_str()) {
                    self.warning(
                        pos,
                        format!("inspect(): unknown option \"{}\" (known: {})", k, INSPECT_OPTION_KEYS.join(", ")),
                    );
                }
            }
        }
    }

    /// An ai_* answer must never flow into a command (warning/critical functions, handoff params,
    /// and in flows the book_* calls).
    fn check_ai_dataflow(&mut self, pos: Pos, name: &str, args: &[Expr], is_command: bool) {
        let flow_book = self.mode == Mode::Flow && matches!(name, "book_start" | "book_run");
        // handoff: its params; book_start/book_run: their params (the book name is a literal).
        let checked: &[Expr] = if name == "handoff" {
            args.get(1..2).unwrap_or(&[])
        } else if flow_book {
            args.get(2..3).unwrap_or(&[])
        } else if is_command {
            args
        } else {
            return;
        };
        for a in checked {
            if let Some((src, _)) = self.ai_source(a) {
                self.error(
                    pos,
                    format!(
                        "{}() receives an AI answer ({}) — compare it against allowed values and branch instead; never pass AI output to commands",
                        name, src
                    ),
                );
                return;
            }
        }
    }

    fn tainted(&self, name: &str) -> bool {
        if let Some(t) = self.taint_step.as_ref().and_then(|m| m.get(name)) {
            return *t;
        }
        self.taint_action.get(name).copied().unwrap_or(false)
    }

    /// Shallow taint analysis (Go `aiSource`): false negatives are fine, false positives are not.
    fn ai_source(&self, e: &Expr) -> Option<(String, bool)> {
        match &e.kind {
            ExprKind::Ternary(_, a, b) => self.ai_source(a).or_else(|| self.ai_source(b)),
            ExprKind::Or(_) | ExprKind::And(_) | ExprKind::Cmp(..) => None,
            ExprKind::Arith(l, rest) => self.ai_source(l).or_else(|| rest.iter().find_map(|(_, x)| self.ai_source(x))),
            ExprKind::Unary(_, x) => self.ai_source(x),
            ExprKind::Call { name, .. } if is_ai(name) => Some((name.clone(), true)),
            ExprKind::Paren(x) => self.ai_source(x),
            ExprKind::Array(xs) => xs.iter().find_map(|x| self.ai_source(x)),
            ExprKind::Struct(fs) => fs.iter().find_map(|(_, x)| self.ai_source(x)),
            ExprKind::Var(p) if self.tainted(&p.base) => Some((p.base.clone(), false)),
            _ => None,
        }
    }
}

pub(crate) fn validate(script: &Script, cat: &FunctionCatalog, mode: Mode) -> Vec<Diag> {
    validate_with(script, cat, mode, &[])
}

pub(crate) fn validate_with(
    script: &Script,
    cat: &FunctionCatalog,
    mode: Mode,
    extra: &[(&str, usize, usize)],
) -> Vec<Diag> {
    let prog = &script.program;
    let mut v = V {
        cat,
        mode,
        extra,
        imports: prog.imports.iter().map(|i| i.name.clone()).collect(),
        diags: vec![],
        self_name: script.name.clone(),
        children: crate::header::children(script.header.tag("children").unwrap_or("")),
        in_rollback: false,
        loop_depth: 0,
        in_step: false,
        seen: HashSet::new(),
        taint_action: HashMap::new(),
        taint_step: None,
    };
    for imp in &prog.imports {
        match mode {
            Mode::Flow => v.error(
                imp.pos,
                format!(
                    "import is not allowed in ActionFlow (import {}): call a book that uses the functions",
                    imp.name
                ),
            ),
            Mode::Page => v.error(imp.pos, format!("import is not allowed in ActionPage (import {})", imp.name)),
            Mode::Book => {
                if !cat.is_empty() && !cat.has_group(&imp.name) {
                    v.warning(imp.pos, format!("import {}: no such function file in the catalog", imp.name));
                }
            }
        }
    }
    if script.header.tag("name").is_some() {
        v.warning(Pos { line: 1, col: 1 }, "@name is not used: the name is set when saving".into());
    }
    if script.header.durable && mode != Mode::Flow {
        let pos = prog.action.body.first().map(|st| st.pos).unwrap_or_default();
        v.error(pos, "@durable applies only to ActionFlow".into());
    }
    if let Some(raw) = script.header.tag("concurrency") {
        let pos = Pos { line: 1, col: 1 };
        if mode != Mode::Flow {
            v.error(pos, "@concurrency applies only to ActionFlow".into());
        } else if script.header.concurrency.is_none() {
            v.error(pos, format!("@concurrency = {raw}: a whole number, 1 or more (runs of this flow at once)"));
        }
    }
    v.block(&prog.action.body);
    v.diags
}
