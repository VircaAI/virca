// SPDX-License-Identifier: AGPL-3.0-only

//! Tree-walking interpreter (mirrors Go `interpreter/interpreter.go`, `handoff.go`, `inspect.go`).

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;
use std::time::{Duration, Instant};

use crate::ast::*;
use crate::catalog::{self, FunctionDef};
use crate::exec::{self, ExecError};
use crate::natives;
use crate::steplock;
use crate::value::{go_int, IterState, Struct, Value};
use crate::{
    FunctionCatalog, HandoffSpec, Host, LogLevel, Mode, Outcome, OutcomeStatus, RunOptions, Script, StepEvent,
    StepOutcome, StepStatus,
};

struct Env {
    vars: RefCell<HashMap<String, Value>>,
    parent: Option<Rc<Env>>,
}

impl Env {
    fn new(parent: Option<Rc<Env>>) -> Rc<Env> {
        Rc::new(Env { vars: RefCell::new(HashMap::new()), parent })
    }
    fn declare(&self, name: &str, v: Value) {
        self.vars.borrow_mut().insert(name.to_string(), v);
    }
    fn lookup(&self, name: &str) -> Option<Value> {
        if let Some(v) = self.vars.borrow().get(name) {
            return Some(v.clone());
        }
        self.parent.as_ref().and_then(|p| p.lookup(name))
    }
    /// Update where bound; an undeclared name is created in this scope.
    fn assign(self: &Rc<Self>, name: &str, v: Value) {
        let mut s = Some(self.clone());
        while let Some(e) = s {
            if e.vars.borrow().contains_key(name) {
                e.vars.borrow_mut().insert(name.to_string(), v);
                return;
            }
            s = e.parent.clone();
        }
        self.declare(name, v);
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Stop {
    Cancelled,
    Timeout,
}

struct Completed<'a> {
    name: String,
    rollback: &'a [Stmt],
    env: Rc<Env>,
    outcome_idx: usize,
}

pub(crate) struct Interp<'a> {
    script: &'a Script,
    catalog: &'a FunctionCatalog,
    mode: Mode,
    host: &'a dyn Host,
    opts: &'a RunOptions,
    env: Rc<Env>,
    imports: Vec<String>,
    action_name: String,
    step_name: String,
    action_ok: bool,
    action_message: String,
    step_ok: bool,
    step_message: String,
    breaking: bool,
    step_ending: bool,
    action_ending: bool,
    in_step: bool,
    next: Option<HandoffSpec>,
    completed: Vec<Completed<'a>>,
    func_timeouts: HashMap<String, u64>,
    deadline: Option<Instant>,
    stop: Option<Stop>,
    steps: Vec<StepOutcome>,
    cur_step_started: u64,
    cur_rolled_back: bool,
    /// The STEP body's `timeout` deadline and its text (`step_timeout` message).
    step_deadline: Option<(Instant, Duration)>,
    /// Position of the statement or call being run, and where the first failure happened.
    pos: Pos,
    fail_pos: Option<Pos>,
}

fn epoch_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

fn join_args(args: &[Value]) -> String {
    args.iter().map(|a| a.as_string()).collect::<Vec<_>>().join(" ")
}

fn is_empty_report(v: &Value) -> bool {
    match v {
        Value::Null => true,
        Value::String(s) => s.is_empty(),
        Value::Array(a) => a.is_empty(),
        Value::Struct(s) => s.is_empty(),
        _ => false,
    }
}

enum PathEl {
    Key(String),
    Index(i64),
}

impl<'a> Interp<'a> {
    pub(crate) fn new(
        script: &'a Script,
        catalog: &'a FunctionCatalog,
        mode: Mode,
        host: &'a dyn Host,
        opts: &'a RunOptions,
    ) -> Self {
        let timeout = opts.timeout.or_else(|| script.header.timeout_sec.map(Duration::from_secs));
        let imports = match (&opts.imports, mode) {
            (_, Mode::Flow) => vec![],
            (Some(i), _) => i.clone(),
            (None, _) => script.imports(),
        };
        Interp {
            script,
            catalog,
            mode,
            host,
            opts,
            env: Env::new(None),
            imports,
            action_name: String::new(),
            step_name: String::new(),
            action_ok: true,
            action_message: String::new(),
            step_ok: true,
            step_message: String::new(),
            breaking: false,
            step_ending: false,
            action_ending: false,
            in_step: false,
            next: None,
            completed: vec![],
            func_timeouts: HashMap::new(),
            deadline: timeout.map(|t| Instant::now() + t),
            stop: None,
            steps: vec![],
            cur_step_started: 0,
            cur_rolled_back: false,
            step_deadline: None,
            pos: Pos::default(),
            fail_pos: None,
        }
    }

    pub(crate) fn run(mut self) -> Outcome {
        let action = &self.script.program.action;
        self.action_name = action.title.clone();
        if matches!(self.mode, Mode::Flow | Mode::Page) {
            let params = self.opts.params.clone().unwrap_or_else(Value::empty_struct);
            self.env.declare("params", params);
        }
        let body: &'a [Stmt] = &action.body;
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.visit_block(body);
            self
        }));
        match res {
            Ok(me) => me.finish(None),
            Err(p) => {
                let msg = p
                    .downcast_ref::<String>()
                    .cloned()
                    .or_else(|| p.downcast_ref::<&str>().map(|s| s.to_string()))
                    .unwrap_or_else(|| "panic".into());
                Outcome {
                    status: OutcomeStatus::Failed,
                    error: Some(format!("internal error: {}", msg)),
                    message: format!("internal error: {}", msg),
                    steps: vec![],
                    handoff: None,
                    error_pos: None,
                }
            }
        }
    }

    fn finish(self, _: Option<()>) -> Outcome {
        let status = match self.stop {
            Some(Stop::Cancelled) => OutcomeStatus::Cancelled,
            Some(Stop::Timeout) => OutcomeStatus::Timeout,
            None if !self.action_ok => OutcomeStatus::Failed,
            None if self.action_ending && self.next.is_none() => OutcomeStatus::Done,
            None => OutcomeStatus::Ok,
        };
        let failed = status != OutcomeStatus::Ok && status != OutcomeStatus::Done;
        let error = failed.then(|| self.action_message.clone());
        let error_pos = failed.then(|| self.fail_pos.unwrap_or(self.pos)).map(|p| (p.line, p.col));
        Outcome { status, error, message: self.action_message, steps: self.steps, handoff: self.next, error_pos }
    }

    // -----------------------------------------------------------------------------------------
    // control flow
    // -----------------------------------------------------------------------------------------

    fn should_continue(&mut self) -> bool {
        if self.stop.is_some() {
            return false;
        }
        if self.host.cancelled() {
            self.stop = Some(Stop::Cancelled);
            return false;
        }
        if self.deadline.map(|d| Instant::now() >= d).unwrap_or(false) {
            self.stop = Some(Stop::Timeout);
            return false;
        }
        true
    }

    /// After a host call: when the run was cancelled (or ran out of time) meanwhile, the run stops
    /// here, as it would before the next statement, so nothing after the call runs and the run ends
    /// cancelled rather than ok.
    fn stopped_during_call(&mut self) -> bool {
        if self.should_continue() {
            return false;
        }
        self.mark_cancel();
        if !self.in_step {
            self.action_ok = false;
            self.action_message = self.stop_message().into();
        }
        true
    }

    fn stop_message(&self) -> &'static str {
        match self.stop {
            Some(Stop::Timeout) => "execution timed out",
            _ => "execution cancelled",
        }
    }

    fn action_over(&self) -> bool {
        !self.in_step && (self.action_ending || !self.step_ok)
    }

    fn fail_step(&mut self, msg: impl Into<String>) -> Value {
        self.fail_pos.get_or_insert(self.pos);
        self.step_ok = false;
        self.step_ending = true;
        self.step_message = msg.into();
        Value::Null
    }

    fn warn(&self, msg: &str) {
        self.host.log(LogLevel::Runtime, self.cur_step(), msg);
    }

    fn cur_step(&self) -> Option<&str> {
        if self.in_step {
            Some(&self.step_name)
        } else {
            None
        }
    }

    /// True once the STEP body ran past its `timeout`: the STEP fails with step_timeout (once).
    fn step_expired(&mut self) -> bool {
        let Some((d, dur)) = self.step_deadline else { return false };
        if Instant::now() < d || self.stop.is_some() {
            return false;
        }
        self.step_deadline = None;
        self.host.step_deadline(None);
        let msg = format!("step_timeout: STEP {:?} ran longer than {:?}", self.step_name, dur);
        self.warn(&msg);
        self.fail_step(msg);
        true
    }

    fn mark_cancel(&mut self) {
        self.step_ok = false;
        self.step_message = self.stop_message().into();
    }

    fn visit_block(&mut self, stmts: &'a [Stmt]) {
        for s in stmts {
            if !self.should_continue() {
                self.mark_cancel();
                if !self.in_step {
                    self.action_ok = false;
                    self.action_message = self.stop_message().into();
                }
                break;
            }
            if self.step_expired() || self.breaking || self.step_ending || self.action_over() {
                break;
            }
            self.visit_stmt(s);
            if self.action_over() {
                if !self.step_ok {
                    self.action_ok = false;
                    self.action_message = self.step_message.clone();
                }
                break;
            }
        }
    }

    fn visit_stmt(&mut self, s: &'a Stmt) {
        self.pos = s.pos;
        match &s.kind {
            StmtKind::Step { name, options, body, rollback } => {
                self.visit_step(name, options, body, rollback.as_deref())
            }
            StmtKind::Let { name, init } => {
                let v = init.as_ref().map(|e| self.eval(e)).unwrap_or_default();
                if self.step_ending || self.stop.is_some() {
                    return;
                }
                self.env.declare(name, v);
            }
            StmtKind::Assign { target, value } => {
                let v = self.eval(value);
                if self.step_ending || self.stop.is_some() {
                    return;
                }
                self.write_path(target, v);
            }
            StmtKind::If { branches, otherwise } => {
                for (cond, block) in branches {
                    let c = self.eval(cond);
                    if self.step_ending || self.stop.is_some() {
                        return;
                    }
                    if c.as_bool() {
                        self.visit_block(block);
                        return;
                    }
                }
                if let Some(o) = otherwise {
                    self.visit_block(o);
                }
            }
            StmtKind::ForIn { first, second, iter, body } => self.visit_for_in(first, second.as_deref(), iter, body),
            StmtKind::ForExpr { cond, body } => self.visit_for_expr(cond, body),
            StmtKind::Expr(e) => {
                self.eval(e);
            }
            StmtKind::Break => self.breaking = true,
        }
    }

    fn visit_step(
        &mut self,
        name: &str,
        options: &'a [(String, Expr)],
        body: &'a [Stmt],
        rollback: Option<&'a [Stmt]>,
    ) {
        self.step_name = name.to_string();
        self.host.step_event(name, &StepEvent::Start);
        self.cur_step_started = epoch_ms();
        self.cur_rolled_back = false;
        self.step_ok = true;
        self.breaking = false;
        self.step_ending = false;
        self.step_message.clear();
        let prev_in_step = self.in_step;
        self.in_step = true;
        let action_env = self.env.clone();
        self.env = Env::new(Some(action_env.clone()));

        // STEP options: take the lock before the body. It is held through the body and this
        // STEP's own rollback, and dropped before earlier STEPs' rollbacks (or on any way out).
        let mut lock = None;
        let locked = match self.step_lock(options) {
            Ok((g, timeout)) => {
                lock = g;
                // The STEP clock starts once the lock is taken; it covers the body only.
                if let Some(t) = timeout {
                    let d = Instant::now() + t;
                    self.step_deadline = Some((d, t));
                    self.host.step_deadline(Some(d));
                }
                true
            }
            Err(msg) => {
                if self.stop.is_none() {
                    self.warn(&msg);
                }
                self.fail_step(msg);
                false
            }
        };

        if locked {
            self.visit_block(body);
            self.step_expired();
        }
        if self.step_deadline.take().is_some() {
            self.host.step_deadline(None);
        }

        if !self.step_ok && self.stop.is_none() {
            // A STEP that never got its lock did nothing to roll back.
            if let Some(rb) = rollback.filter(|_| locked) {
                self.host.step_event(name, &StepEvent::RollbackStart);
                self.step_ending = false;
                self.breaking = false;
                self.cur_rolled_back = true;
                self.visit_block(rb);
                self.host.step_event(name, &StepEvent::RollbackEnd);
            }
            drop(lock.take());
            let completed = std::mem::take(&mut self.completed);
            for c in completed.into_iter().rev() {
                if self.stop.is_some() {
                    break;
                }
                self.host.step_event(&c.name, &StepEvent::RollbackStart);
                self.step_ending = false;
                self.breaking = false;
                self.env = c.env.clone();
                if let Some(o) = self.steps.get_mut(c.outcome_idx) {
                    o.rolled_back = true;
                }
                self.visit_block(c.rollback);
                self.host.step_event(&c.name, &StepEvent::RollbackEnd);
            }
        } else if self.step_ok {
            if let Some(rb) = rollback {
                self.completed.push(Completed {
                    name: name.to_string(),
                    rollback: rb,
                    env: self.env.clone(),
                    outcome_idx: self.steps.len(),
                });
            }
        }

        self.step_ending = false;
        self.take_snapshot();
        self.in_step = prev_in_step;
        self.env = action_env;
        self.action_message = self.step_message.clone();
        let ok = self.step_ok;
        self.steps.push(StepOutcome {
            name: name.to_string(),
            status: if ok { StepStatus::Ok } else { StepStatus::Failed },
            started_ms: self.cur_step_started,
            ended_ms: epoch_ms(),
            error: (!ok).then(|| self.step_message.clone()),
            message: self.step_message.clone(),
            rolled_back: self.cur_rolled_back,
        });
        self.host.step_event(name, &StepEvent::End { ok, message: self.step_message.clone() });
    }

    /// Hands the visible variables to [`Host::snapshot`] (flows whose host asks for them).
    fn take_snapshot(&self) {
        if self.mode != Mode::Flow || !self.host.wants_snapshots() {
            return;
        }
        let mut vars: std::collections::BTreeMap<String, Value> = std::collections::BTreeMap::new();
        let mut e = Some(self.env.clone());
        while let Some(env) = e {
            for (k, v) in env.vars.borrow().iter() {
                vars.entry(k.clone()).or_insert_with(|| v.clone());
            }
            e = env.parent.clone();
        }
        let st = crate::Struct::new();
        for (k, v) in vars {
            st.set(&k, v);
        }
        let step = self.in_step.then_some(self.step_name.as_str());
        self.host.snapshot(step, &Value::Struct(st));
    }

    fn loop_guard(&mut self) -> bool {
        if !self.should_continue() {
            self.mark_cancel();
            return false;
        }
        true
    }

    fn visit_for_in(&mut self, first: &str, second: Option<&str>, iter: &Expr, body: &'a [Stmt]) {
        let v = self.eval(iter);
        match &v {
            Value::Struct(s) => {
                for k in s.keys() {
                    if !self.loop_guard() {
                        break;
                    }
                    if self.breaking || self.step_ending || self.action_over() {
                        break;
                    }
                    self.env.declare(first, Value::str(k.clone()));
                    if let Some(sec) = second {
                        self.env.declare(sec, s.get(&k).unwrap_or_default());
                    }
                    self.visit_block(body);
                }
                self.breaking = false;
            }
            Value::Array(a) => {
                let (idx_name, val_name) = match second {
                    Some(s) => (Some(first), s),
                    None => (None, first),
                };
                for (i, elem) in a.items().into_iter().enumerate() {
                    if !self.loop_guard() {
                        break;
                    }
                    if self.breaking || self.step_ending || self.action_over() {
                        self.breaking = false;
                        break;
                    }
                    if let Some(n) = idx_name {
                        self.env.declare(n, Value::Number(i as f64));
                    }
                    self.env.declare(val_name, elem);
                    self.visit_block(body);
                }
                self.breaking = false;
            }
            other => {
                if !other.is_none() {
                    self.warn(&format!("for-in requires an array or a struct, got {}", other.type_name()));
                }
            }
        }
    }

    fn visit_for_expr(&mut self, cond: &Expr, body: &'a [Stmt]) {
        let v = self.eval(cond);
        if let Value::Array(a) = &v {
            a.set_iter(Some(IterState::default()));
            for (i, elem) in a.items().into_iter().enumerate() {
                if !self.loop_guard() {
                    break;
                }
                if self.breaking || self.step_ending || self.action_over() {
                    self.breaking = false;
                    break;
                }
                a.set_iter(Some(IterState { index: i, current: Some(elem) }));
                self.visit_block(body);
            }
            self.breaking = false;
            a.set_iter(None);
            return;
        }
        loop {
            if self.breaking || self.step_ending || self.action_over() {
                self.breaking = false;
                break;
            }
            if !self.loop_guard() {
                break;
            }
            if !self.eval(cond).as_bool() {
                break;
            }
            self.visit_block(body);
        }
        self.breaking = false;
    }

    // -----------------------------------------------------------------------------------------
    // lvalues
    // -----------------------------------------------------------------------------------------

    fn write_path(&mut self, t: &Path, value: Value) {
        if t.segs.is_empty() {
            self.env.assign(&t.base, value);
            return;
        }
        let mut path = Vec::with_capacity(t.segs.len());
        for s in &t.segs {
            match s {
                Seg::Field(f) => path.push(PathEl::Key(f.clone())),
                Seg::Index(e) => match self.eval(e) {
                    Value::String(k) => path.push(PathEl::Key(k)),
                    other => path.push(PathEl::Index(go_int(other.as_number()))),
                },
            }
        }
        let new_container = |el: &PathEl| match el {
            PathEl::Index(_) => Value::array(vec![]),
            PathEl::Key(_) => Value::empty_struct(),
        };
        let name = &t.base;
        let mut current = match self.env.lookup(name) {
            Some(v) if !v.is_null() => v,
            existing => {
                let c = new_container(&path[0]);
                if existing.is_some() {
                    self.env.assign(name, c.clone());
                } else {
                    self.env.declare(name, c.clone());
                }
                c
            }
        };
        for (k, el) in path.iter().enumerate() {
            let last = k == path.len() - 1;
            match el {
                PathEl::Index(idx) => {
                    let Value::Array(a) = &current else {
                        self.fail_step(format!(
                            "Cannot use number index on {} (variable: {})",
                            current.type_name(),
                            name
                        ));
                        return;
                    };
                    if *idx < 0 || (*idx as usize) > 1_000_000 {
                        self.fail_step(format!("Array index out of bounds: {} (variable: {})", idx, name));
                        return;
                    }
                    let i = *idx as usize;
                    let next = a.with(|v| {
                        while v.len() <= i {
                            v.push(Value::Null);
                        }
                        if last {
                            v[i] = value.clone();
                            return None;
                        }
                        if v[i].is_null() {
                            v[i] = new_container(&path[k + 1]);
                        }
                        Some(v[i].clone())
                    });
                    match next {
                        None => return,
                        Some(n) => current = n,
                    }
                }
                PathEl::Key(key) => {
                    let Value::Struct(s) = &current else {
                        self.fail_step(format!(
                            "Cannot use string key on {} (variable: {})",
                            current.type_name(),
                            name
                        ));
                        return;
                    };
                    if last {
                        s.set(key, value);
                        return;
                    }
                    let child = match s.get(key) {
                        Some(c) if !c.is_null() => c,
                        _ => {
                            let c = new_container(&path[k + 1]);
                            s.set(key, c.clone());
                            c
                        }
                    };
                    current = child;
                }
            }
        }
    }

    // -----------------------------------------------------------------------------------------
    // expressions
    // -----------------------------------------------------------------------------------------

    fn apply_segs(&mut self, mut v: Value, segs: &[Seg]) -> Value {
        for s in segs {
            v = match s {
                Seg::Field(f) => v.get_field(f),
                Seg::Index(e) => match self.eval(e) {
                    Value::String(k) => v.get_field(&k),
                    idx => v.get_index(go_int(idx.as_number())),
                },
            };
        }
        v
    }

    pub(crate) fn eval(&mut self, e: &Expr) -> Value {
        if self.step_ending || self.stop.is_some() {
            return Value::Null;
        }
        match &e.kind {
            ExprKind::Number(n) => Value::Number(*n),
            ExprKind::Str(s) | ExprKind::Text(s) => Value::str(s.clone()),
            ExprKind::Bool(b) => Value::Bool(*b),
            ExprKind::Null => Value::Null,
            ExprKind::Array(xs) => {
                let items = xs.iter().map(|x| self.eval(x)).collect();
                Value::array(items)
            }
            ExprKind::Struct(fields) => {
                let s = Struct::new();
                for (k, x) in fields {
                    let v = self.eval(x);
                    s.set(k, v);
                }
                Value::Struct(s)
            }
            ExprKind::Var(p) => match self.env.lookup(&p.base) {
                None => Value::Null,
                Some(v) => self.apply_segs(v, &p.segs),
            },
            ExprKind::Call { name, args, segs } => {
                let v = self.call(e.pos, name, args);
                self.apply_segs(v, segs)
            }
            ExprKind::This(fields) => {
                let mut v = Value::from_pairs(vec![
                    ("name", Value::str(self.step_name.clone())),
                    ("task", Value::str(self.action_name.clone())),
                ]);
                for f in fields {
                    v = v.get_field(f);
                }
                v
            }
            ExprKind::Parent(fields) => {
                let mut v = Value::from_pairs(vec![("name", Value::str(self.action_name.clone()))]);
                for f in fields {
                    v = v.get_field(f);
                }
                v
            }
            ExprKind::Paren(x) => self.eval(x),
            ExprKind::Unary(op, x) => {
                let v = self.eval(x);
                match op {
                    UnaryOp::Not => Value::Bool(!v.as_bool()),
                    UnaryOp::Neg => Value::Number(-v.as_number()),
                }
            }
            ExprKind::Arith(first, rest) => {
                let mut acc = self.eval(first);
                for (op, x) in rest {
                    let r = self.eval(x);
                    acc = match op {
                        ArithOp::Add => acc.add(&r),
                        ArithOp::Sub => acc.sub(&r),
                        ArithOp::Mul => acc.mul(&r),
                        ArithOp::Div => acc.div(&r),
                        ArithOp::Mod => acc.rem(&r),
                    };
                }
                acc
            }
            ExprKind::Cmp(xs, ops) => {
                // Go evaluates only the first two operands; the operator is picked by priority.
                let l = self.eval(&xs[0]);
                let r = self.eval(&xs[1]);
                let has = |o: CmpOp| ops.contains(&o);
                let b = if has(CmpOp::Lt) {
                    l.compare(&r) < 0
                } else if has(CmpOp::Gt) {
                    l.compare(&r) > 0
                } else if has(CmpOp::Le) {
                    l.compare(&r) <= 0
                } else if has(CmpOp::Ge) {
                    l.compare(&r) >= 0
                } else if has(CmpOp::Eq) {
                    l.equals(&r)
                } else {
                    !l.equals(&r)
                };
                Value::Bool(b)
            }
            ExprKind::And(xs) => {
                let mut res = self.eval(&xs[0]);
                for x in &xs[1..] {
                    if !res.as_bool() {
                        return Value::Bool(false);
                    }
                    let r = self.eval(x);
                    res = Value::Bool(res.as_bool() && r.as_bool());
                }
                res
            }
            ExprKind::Or(xs) => {
                let mut res = self.eval(&xs[0]);
                for x in &xs[1..] {
                    if res.as_bool() {
                        return Value::Bool(true);
                    }
                    let r = self.eval(x);
                    res = Value::Bool(res.as_bool() || r.as_bool());
                }
                res
            }
            ExprKind::Ternary(c, a, b) => {
                if self.eval(c).as_bool() {
                    self.eval(a)
                } else {
                    self.eval(b)
                }
            }
        }
    }

    // -----------------------------------------------------------------------------------------
    // calls
    // -----------------------------------------------------------------------------------------

    fn call(&mut self, pos: Pos, name: &str, arg_exprs: &[Expr]) -> Value {
        // Once the run is stopped (cancelled or past its deadline) nothing more is called.
        if self.stop.is_some() {
            return Value::Null;
        }
        let mut args = Vec::with_capacity(arg_exprs.len());
        for x in arg_exprs {
            let val = self.eval(x);
            if self.step_ending || self.stop.is_some() {
                return Value::Null;
            }
            args.push(val);
        }
        self.pos = pos;
        if self.mode == Mode::Page && natives::PAGE_EXCLUDED.contains(&name) {
            return self.fail_step(format!("{}() is not available in ActionPage", name));
        }

        if let Some(is_struct) = natives::null_as_empty(name) {
            if args.first().map(Value::is_null).unwrap_or(false) {
                let empty = if is_struct { Value::empty_struct() } else { Value::array(vec![]) };
                if let ExprKind::Var(place) = &arg_exprs[0].kind {
                    self.write_path(place, empty.clone());
                    if self.step_ending {
                        return Value::Null;
                    }
                }
                args[0] = empty;
            }
        }

        if natives::is_collection(name) {
            return match natives::call_collection(name, &args) {
                Ok(v) => v,
                Err(msg) => self.fail_step(msg),
            };
        }

        if self.mode == Mode::Flow {
            if matches!(name, "book_wait" | "book_run") {
                self.take_snapshot();
            }
            // Time comes from the host in flows, so a durable flow replays it from its journal.
            if name == "elapsed" {
                let since = args.first().map(|a| a.as_number()).unwrap_or(0.0);
                if args.is_empty() {
                    return Value::Number(0.0);
                }
                return match self.host.call_host_fn("now", vec![]) {
                    Some(Ok(now)) => Value::Number((now.as_number() as i64 - since as i64) as f64),
                    Some(Err(msg)) => self.fail_step(format!("elapsed: {}", msg)),
                    None => Value::Number((epoch_ms() as i64 - since as i64) as f64),
                };
            }
            if natives::flow_native(name).is_some() || matches!(name, "sleep" | "now" | "now_sec") {
                let r = self.host.call_host_fn(name, args.clone());
                // A host wait (sleep, book_wait, ...) woken by a cancel ends the run there.
                if self.stopped_during_call() {
                    return Value::Null;
                }
                // A host wait cut short by the STEP deadline fails the STEP with step_timeout.
                if self.step_expired() {
                    return Value::Null;
                }
                match r {
                    Some(Ok(v)) => return v,
                    Some(Err(msg)) => return self.fail_step(format!("{}: {}", name, msg)),
                    None if natives::flow_native(name).is_some() => {
                        return self.fail_step(format!("{}() is not provided by this runtime", name));
                    }
                    None => {
                        if name == "sleep" {
                            let secs = args.first().map(|a| a.as_number()).unwrap_or(0.0).clamp(0.0, 600.0);
                            self.sleep_ms((secs * 1000.0) as i64);
                            return Value::Null;
                        }
                    }
                }
            }
            if natives::FLOW_EXCLUDED.contains(&name) {
                return self.fail_step(format!("{}() is not available in ActionFlow", name));
            }
        }

        if let Some(v) = self.call_control(name, &args) {
            return v;
        }
        if let Some(v) = natives::call_pure(name, &args) {
            return v;
        }

        // Host-provided functions (Go hostFuncs): a failure is a warning and null.
        if let Some(r) = self.host.call_host_fn(name, args.clone()) {
            if self.stopped_during_call() {
                return Value::Null;
            }
            return match r {
                Ok(v) => v,
                Err(e) => {
                    if self.mode == Mode::Flow {
                        return self.fail_step(format!("{}: {}", name, e));
                    }
                    // Page functions name themselves in their messages; the error stops the page.
                    if self.mode == Mode::Page {
                        return self.fail_step(e);
                    }
                    self.warn(&format!("Function {} failed: {}", name, e));
                    Value::Null
                }
            };
        }

        if self.mode == Mode::Book {
            let def = self.catalog.resolve(name, &self.imports).or_else(|| self.catalog.get(name));
            if let Some(def) = def {
                if !self.imports.contains(&def.import) {
                    let msg = format!("function {}() requires 'import {};'", name, def.import);
                    self.warn(&msg);
                    return self.fail_step(msg);
                }
                let def = def.clone();
                return self.exec_yaml(&def, name, &args);
            }
        }

        let msg = format!("Unknown function: {}", name);
        self.warn(&msg);
        self.fail_step(msg)
    }

    /// Evaluates the STEP's options and takes its lock. `Ok(None)` when the STEP has no lock;
    /// `Err` is the STEP's failure message.
    fn step_lock(
        &mut self,
        options: &'a [(String, Expr)],
    ) -> Result<(Option<steplock::LockGuard>, Option<Duration>), String> {
        if options.is_empty() {
            return Ok((None, None));
        }
        let mut timeout = None;
        let mut key = None;
        let mut wait_sec = steplock::DEFAULT_LOCK_WAIT_SEC as f64;
        for (opt, e) in options {
            let v = self.eval(e);
            if self.step_ending || self.stop.is_some() {
                return Err(if self.stop.is_some() { self.stop_message().into() } else { self.step_message.clone() });
            }
            match opt.as_str() {
                "lock" => key = Some(v),
                "wait" => {
                    if !v.is_number() || v.as_number() < 0.0 {
                        return Err(format!(
                            "STEP option wait must be a number of seconds >= 0, got {}",
                            v.type_name()
                        ));
                    }
                    wait_sec = v.as_number().min(steplock::MAX_LOCK_WAIT_SEC as f64);
                }
                "nowait" => {
                    if v.as_bool() {
                        wait_sec = 0.0;
                    }
                }
                "timeout" => {
                    if !v.is_number() || v.as_number() <= 0.0 {
                        let got = if v.is_number() { v.as_string() } else { v.type_name().to_string() };
                        return Err(format!("STEP option timeout must be a number of seconds > 0, got {}", got));
                    }
                    timeout = Some(Duration::from_secs_f64(v.as_number().min(steplock::MAX_STEP_TIMEOUT_SEC as f64)));
                }
                _ => {}
            }
        }
        let Some(key) = key else { return Ok((None, timeout)) };
        let k = key.as_string().trim().to_string();
        if !key.is_string() || k.is_empty() {
            return Err("STEP option lock must be a non-empty string".into());
        }
        let me = self.host.run_id();
        let wait = Duration::from_secs_f64(wait_sec);
        let holder = match steplock::acquire(&k, &me, Duration::ZERO, &|| false) {
            Ok(g) => return Ok((Some(g), timeout)),
            Err(steplock::LockError::Busy(h)) => h,
            Err(_) => String::new(),
        };
        if wait.is_zero() {
            return Err(format!("lock_busy: lock {:?} is held by run {}", k, holder));
        }
        let step = self.cur_step().map(str::to_string);
        self.host.log(
            LogLevel::Log,
            step.as_deref(),
            &format!("waiting up to {:?} for lock {:?} held by run {}", wait, k, holder),
        );
        let host = self.host;
        let deadline = self.deadline;
        let stop = || host.cancelled() || deadline.map(|d| Instant::now() >= d).unwrap_or(false);
        match steplock::acquire(&k, &me, wait, &stop) {
            Ok(g) => {
                self.host.log(LogLevel::Log, step.as_deref(), &format!("lock {:?} taken", k));
                Ok((Some(g), timeout))
            }
            Err(steplock::LockError::Timeout(h)) => {
                Err(format!("lock_timeout: waited {:?} for lock {:?} held by run {}", wait, k, h))
            }
            Err(_) => {
                self.should_continue();
                Err(self.stop_message().into())
            }
        }
    }

    fn sleep_ms(&mut self, mut ms: i64) {
        while ms > 0 {
            if !self.should_continue() || self.step_expired() {
                break;
            }
            let mut chunk = ms.min(200);
            if let Some((d, _)) = self.step_deadline {
                // Wake at the STEP deadline, not up to 200 ms after it.
                chunk = chunk.min(d.saturating_duration_since(Instant::now()).as_millis() as i64 + 1);
            }
            std::thread::sleep(Duration::from_millis(chunk as u64));
            ms -= chunk;
        }
    }

    /// Natives that read or change interpreter state.
    fn call_control(&mut self, name: &str, args: &[Value]) -> Option<Value> {
        let step = self.cur_step().map(str::to_string);
        let step = step.as_deref();
        let v = match name {
            "log" => {
                self.host.log(LogLevel::Log, step, &join_args(args));
                Value::Null
            }
            "info" | "warn" | "fatal" => {
                let level = match name {
                    "info" => LogLevel::Info,
                    "warn" => LogLevel::Warn,
                    _ => LogLevel::Fatal,
                };
                let msg = join_args(args);
                self.host.log(level, step, &msg);
                self.host.event(level, step, &msg);
                Value::Null
            }
            "report" => {
                if let Some(d) = args.first() {
                    if !is_empty_report(d) {
                        self.host.report(step.unwrap_or(""), d);
                    }
                }
                Value::Null
            }
            "ok" => {
                self.step_ending = true;
                if let Some(a) = args.first() {
                    self.step_message = a.as_string();
                }
                Value::Null
            }
            "done" => {
                let msg = args.first().map(|a| a.as_string()).unwrap_or_else(|| "done".into());
                self.step_ending = true;
                self.action_ending = true;
                self.step_message = msg.clone();
                self.action_message = msg;
                Value::Null
            }
            "fail" => {
                self.fail_pos.get_or_insert(self.pos);
                self.step_ok = false;
                self.step_ending = true;
                if let Some(a) = args.first() {
                    self.step_message = a.as_string();
                }
                Value::Null
            }
            "handoff" => self.handoff(args),
            "option" => {
                if let Some(Value::Struct(s)) = args.first() {
                    if let Some(f) = s.get("function") {
                        if let Some(t) = s.get("timeout") {
                            self.func_timeouts.insert(f.as_string(), go_int(t.as_number()).max(0) as u64);
                        }
                    } else if let Some(t) = s.get("timeout") {
                        let secs = go_int(t.as_number()).max(0) as u64;
                        self.deadline = Some(Instant::now() + Duration::from_secs(secs));
                    }
                }
                Value::Null
            }
            "param" => {
                let Some(k) = args.first() else {
                    self.warn("param() requires at least 1 argument");
                    return Some(Value::Null);
                };
                match self.param_value(&k.as_string()) {
                    Some(v) => v,
                    None => args.get(1).cloned().unwrap_or_default(),
                }
            }
            "has_param" => {
                Value::Bool(args.first().map(|k| self.param_value(&k.as_string()).is_some()).unwrap_or(false))
            }
            // ActionPage params are typed by their @param declaration; keep them as they are.
            "params" if self.mode == Mode::Page => self.opts.params.clone().unwrap_or_else(Value::empty_struct),
            "params" => match &self.opts.params {
                Some(Value::Struct(s)) => Value::Struct(Struct::from_pairs(
                    s.entries().into_iter().map(|(k, v)| (k, Value::str(v.as_string()))).collect(),
                )),
                _ => Value::empty_struct(),
            },
            "meta" => {
                let Some(k) = args.first() else {
                    self.warn("meta() requires a key argument");
                    return Some(Value::Null);
                };
                self.script.header.tag(&k.as_string()).map(Value::str).unwrap_or_default()
            }
            "sleep" => {
                let ms = args.first().map(|a| go_int(a.as_number())).unwrap_or(0);
                self.sleep_ms(ms);
                Value::Null
            }
            "ai_ask" | "ai_struct" => self.ai_call(name, args),
            "inspect" => self.inspect(args),
            _ => return None,
        };
        Some(v)
    }

    fn param_value(&self, key: &str) -> Option<Value> {
        if let Some(v) = self.host.param(key) {
            return Some(Value::str(v));
        }
        if let Some(Value::Struct(s)) = &self.opts.params {
            return s.get(key).map(|v| Value::str(v.as_string()));
        }
        None
    }

    fn ai_call(&mut self, name: &str, args: &[Value]) -> Value {
        let fail = |me: &mut Self, msg: String| {
            me.warn(&msg);
            me.fail_step(msg)
        };
        let prompt = match args.first() {
            Some(Value::String(s)) if !s.trim().is_empty() => s.clone(),
            _ => return fail(self, format!("{}: prompt must be a non-empty string", name)),
        };
        let opts = match args.get(1) {
            None | Some(Value::Null) => Value::empty_struct(),
            Some(v @ Value::Struct(_)) => v.clone(),
            Some(_) => return fail(self, format!("{}: opts (2nd argument) must be a struct", name)),
        };
        // The per-run limit is the host's (vserv llm.max_calls_per_run), not the interpreter's.
        let kind = if name == "ai_ask" { "ask" } else { "struct" };
        match self.host.ai(kind, &prompt, &opts) {
            Ok(v) => v,
            Err(e) => fail(self, format!("{}: {}", name, e)),
        }
    }

    fn inspect(&mut self, args: &[Value]) -> Value {
        let fail = |me: &mut Self, msg: String| {
            me.warn(&msg);
            me.fail_step(msg)
        };
        match args.first() {
            Some(Value::String(s)) if !s.trim().is_empty() => {}
            _ => return fail(self, "inspect: section must be a non-empty string".into()),
        }
        if let Some(o) = args.get(1) {
            if !o.is_null() && !o.is_struct() {
                return fail(self, "inspect: opts (2nd argument) must be a struct".into());
            }
        }
        match self.host.call_host_fn("inspect", args.to_vec()) {
            None => fail(self, "inspect: not supported by this runtime".into()),
            Some(Err(e)) => fail(self, format!("inspect: {}", e)),
            Some(Ok(v)) => v,
        }
    }

    fn handoff(&mut self, args: &[Value]) -> Value {
        if let Some(n) = &self.next {
            let t = n.target().to_string();
            return self.fail_step(format!("handoff() already requested ({})", t));
        }
        let target = match args.first() {
            Some(Value::String(s)) => s.trim().to_string(),
            _ => {
                return self.fail_step(
                    "handoff(target, [params], [options]) requires the target actionbook name as its first argument, e.g. handoff(\"cpu_batch_kill\", {pid=str(pid)})",
                )
            }
        };
        if args.len() > 3 {
            return self.fail_step("handoff() takes at most 3 arguments: target, params, options");
        }
        if target.is_empty() {
            return self.fail_step(
                "handoff: target is empty (pass the actionbook name, or a description with {prescription=true})",
            );
        }
        let mut spec = HandoffSpec { book: target, ..Default::default() };
        if let Some(p) = args.get(1).filter(|p| !p.is_null()) {
            let Value::Struct(s) = p else {
                return self.fail_step("handoff: params (2nd argument) must be a struct, e.g. {pid=str(pid)}");
            };
            spec.params = s.entries().into_iter().map(|(k, v)| (k, natives::value_to_param_string(&v))).collect();
        }
        if let Some(o) = args.get(2).filter(|o| !o.is_null()) {
            let Value::Struct(s) = o else { return self.fail_step("handoff: options (3rd argument) must be a struct") };
            if let Err(e) = apply_handoff_options(&mut spec, s) {
                return self.fail_step(format!("handoff: {}", e));
            }
        }
        if let Some(own) = self.script.name.as_deref() {
            if spec.book == own {
                return self.fail_step(format!("handoff: an actionbook cannot hand off to itself ({own})"));
            }
        }
        self.step_ending = true;
        self.action_ending = true;
        self.step_message = format!("handoff -> {}", spec.target());
        self.action_message = self.step_message.clone();
        self.next = Some(spec);
        Value::Null
    }

    // -----------------------------------------------------------------------------------------
    // YAML functions
    // -----------------------------------------------------------------------------------------

    fn exec_yaml(&mut self, def: &FunctionDef, name: &str, args: &[Value]) -> Value {
        let started = Instant::now();
        let step = self.cur_step().map(str::to_string);
        let r = self.exec_yaml_inner(def, name, args);
        let el = started.elapsed();
        if el >= Duration::from_secs(10) {
            self.host.log(LogLevel::Log, step.as_deref(), &format!("{} completed in {}ms", name, el.as_millis()));
        }
        match r {
            Ok(v) => v,
            Err(e) => {
                let msg = format!("{}: {}", name, e);
                self.warn(&msg);
                self.fail_step(msg)
            }
        }
    }

    fn exec_yaml_inner(&mut self, def: &FunctionDef, name: &str, args: &[Value]) -> Result<Value, String> {
        match def.kind.as_str() {
            "sql" => Err("DB query requires runtime callback".into()),
            "shell" => {
                let mut cmd = catalog::substitute_args(&def.command, &def.args, args)?;
                let has_user = cfg!(unix) && !def.user.is_empty();
                if has_user {
                    if !def.user.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')) {
                        return Err(format!("invalid run-as user '{}'", def.user));
                    }
                    let mut prefix = String::new();
                    for (k, v) in &def.env {
                        if !k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') || k.is_empty() {
                            continue;
                        }
                        let esc = v.replace('\\', "\\\\").replace('"', "\\\"").replace('`', "\\`").replace('$', "\\$");
                        prefix.push_str(&format!("export {}=\"{}\"; ", k, esc));
                    }
                    cmd = format!("su - {} -c '{}{}'", def.user, prefix, cmd.replace('\'', "'\\''"));
                }
                let timeout = self.func_timeouts.get(name).copied().filter(|t| *t > 0).unwrap_or(def.timeout_sec);
                let mut env = self.opts.env.clone();
                if !has_user {
                    env.extend(def.env.iter().cloned());
                }
                let host = self.host;
                let deadline = self.deadline;
                let step_deadline = self.step_deadline.map(|(d, _)| d);
                let stop = move || {
                    let now = Instant::now();
                    if host.cancelled() {
                        Some(true)
                    } else if deadline.into_iter().chain(step_deadline).any(|d| now >= d) {
                        Some(false)
                    } else {
                        None
                    }
                };
                match exec::run_shell(&cmd, &env, timeout, &stop) {
                    Ok(out) => Ok(catalog::parse_output(&out, def)),
                    Err(ExecError::Timeout(t)) => Err(format!("timeout after {}s", t)),
                    Err(ExecError::Deadline) => {
                        // The run deadline wins over the STEP's when both have passed.
                        if self.deadline.map(|d| Instant::now() >= d).unwrap_or(false) || !self.step_expired() {
                            self.stop = Some(Stop::Timeout);
                            return Err("execution timed out".into());
                        }
                        // step_expired() already failed the STEP with step_timeout.
                        Ok(Value::Null)
                    }
                    Err(ExecError::Cancelled) => {
                        self.stop = Some(Stop::Cancelled);
                        Err("cancelled".into())
                    }
                    Err(ExecError::Failed(msg)) => Err(msg),
                }
            }
            other => Err(format!("unsupported function type: {}", other)),
        }
    }
}

fn apply_handoff_options(spec: &mut HandoffSpec, s: &Struct) -> Result<(), String> {
    for (key, val) in s.entries() {
        match key.as_str() {
            "prescription" => {
                let Value::Bool(b) = val else {
                    return Err("prescription must be true or false (the description is the first argument)".into());
                };
                if b {
                    spec.prescription = std::mem::take(&mut spec.book);
                }
            }
            "meta" => match &val {
                Value::Null => {}
                Value::Struct(_) => spec.meta = Some(val.clone()),
                _ => return Err("meta must be a struct".into()),
            },
            "generate" => spec.generate = natives::value_to_param_string(&val).trim().to_string(),
            "level" => spec.level = natives::value_to_param_string(&val).trim().to_string(),
            "on_fail" => spec.on_fail = natives::value_to_param_string(&val).trim().to_string(),
            "timeout" => {
                let Value::Number(n) = val else { return Err("timeout must be a number of seconds".into()) };
                spec.timeout_sec = go_int(n);
            }
            "book" | "akid" => return Err("the target is the first argument: handoff(target, params, options)".into()),
            "params" => return Err("params belong in the second argument: handoff(target, params, options)".into()),
            other => {
                return Err(format!(
                    "unknown option \"{}\" (allowed: prescription, meta, generate, level, timeout, on_fail)",
                    other
                ))
            }
        }
    }
    match spec.generate.as_str() {
        "" | "never" | "if_missing" => Ok(()),
        _ => Err("generate must be never or if_missing".into()),
    }
}
