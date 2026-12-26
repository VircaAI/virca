// SPDX-License-Identifier: AGPL-3.0-only

//! Fan-out of an ActionFlow, from its syntax tree: where each `book_run` / `book_start` sends a
//! book (a fixed host, a host param, a loop over one), the loops around it, and whether book runs
//! go out in parallel (`book_start` without a `book_wait` in the same loop body). Nothing is
//! guessed: what the tree does not say is reported as unknown.

use std::collections::HashMap;

use crate::ast::{self, ExprKind, Seg, Stmt, StmtKind};

/// What an expression is, as far as the source says.
#[derive(Debug, Clone, PartialEq)]
pub enum Source {
    /// A literal string (a host name, or a comma list of them).
    Literal(String),
    /// A literal array with this many items.
    Array(usize),
    /// A flow param (`param("x")`, `params.x`).
    Param(String),
    /// Anything else.
    Unknown,
}

/// One loop around a book call.
#[derive(Debug, Clone, PartialEq)]
pub enum Loop {
    /// `for v in <source>`.
    Over(Source),
    /// `for <cond> { }`: a while loop, or an iteration the source does not bound.
    While,
}

/// Where a book call sends its book.
#[derive(Debug, Clone, PartialEq)]
pub enum Target {
    /// The host argument as a source (a literal or a param).
    Direct(Source),
    /// The loop variable of the enclosing loop at this index (each iteration = one host).
    LoopVar(usize),
}

#[derive(Debug, Clone, PartialEq)]
pub struct BookCall {
    pub line: u32,
    /// `book_run` | `book_start`.
    pub call: String,
    pub book: Option<String>,
    pub target: Target,
    /// Enclosing loops, outermost first.
    pub loops: Vec<Loop>,
    /// A `book_start` with no `book_wait` in the same loop body (or anywhere, outside loops after it).
    pub parallel: bool,
}

#[derive(Default, Clone)]
struct Env {
    lets: HashMap<String, Source>,
    loop_vars: Vec<(String, usize)>,
}

fn classify(e: &ast::Expr, env: &Env) -> Source {
    match &e.kind {
        ExprKind::Str(s) => Source::Literal(s.clone()),
        ExprKind::Array(xs) => Source::Array(xs.len()),
        ExprKind::Paren(x) => classify(x, env),
        ExprKind::Call { name, args, segs } if name == "param" && segs.is_empty() => {
            match args.first().map(|a| &a.kind) {
                Some(ExprKind::Str(p)) => Source::Param(p.clone()),
                _ => Source::Unknown,
            }
        }
        ExprKind::Var(p) if p.base == "params" => match p.segs.as_slice() {
            [Seg::Field(f)] => Source::Param(f.clone()),
            _ => Source::Unknown,
        },
        ExprKind::Var(p) if p.segs.is_empty() => env.lets.get(&p.base).cloned().unwrap_or(Source::Unknown),
        _ => Source::Unknown,
    }
}

fn target(e: &ast::Expr, env: &Env) -> Target {
    if let ExprKind::Var(p) = &e.kind {
        if p.segs.is_empty() {
            if let Some((_, i)) = env.loop_vars.iter().rev().find(|(n, _)| *n == p.base) {
                return Target::LoopVar(*i);
            }
        }
    }
    Target::Direct(classify(e, env))
}

fn calls_in(stmts: &[Stmt], name: &str) -> bool {
    let mut found = false;
    ast::walk_stmts(stmts, &mut |s| {
        for e in ast::stmt_exprs(s) {
            e.walk(&mut |x| {
                if x.call_name() == Some(name) {
                    found = true;
                }
            });
        }
    });
    found
}

fn visit(stmts: &[Stmt], env: &mut Env, loops: &mut Vec<Loop>, body_waits: bool, out: &mut Vec<BookCall>) {
    for s in stmts {
        match &s.kind {
            StmtKind::Step { body, rollback, .. } => {
                visit(body, env, loops, body_waits, out);
                if let Some(r) = rollback {
                    visit(r, env, loops, body_waits, out);
                }
            }
            StmtKind::If { branches, otherwise } => {
                for (_, b) in branches {
                    visit(b, env, loops, body_waits, out);
                }
                if let Some(o) = otherwise {
                    visit(o, env, loops, body_waits, out);
                }
            }
            StmtKind::ForIn { first, second, iter, body } => {
                let src = classify(iter, env);
                loops.push(Loop::Over(src));
                let mut inner = env.clone();
                // `for v in xs` binds the value to `first`; `for i, v in xs` binds it to `second`.
                let var = second.clone().unwrap_or_else(|| first.clone());
                inner.loop_vars.push((var, loops.len() - 1));
                visit(body, &mut inner, loops, calls_in(body, "book_wait"), out);
                loops.pop();
            }
            StmtKind::ForExpr { body, .. } => {
                loops.push(Loop::While);
                let mut inner = env.clone();
                visit(body, &mut inner, loops, calls_in(body, "book_wait"), out);
                loops.pop();
            }
            StmtKind::Let { name, init: Some(e) } => {
                env.lets.insert(name.clone(), classify(e, env));
                record(s, env, loops, body_waits, out);
            }
            _ => record(s, env, loops, body_waits, out),
        }
    }
}

fn record(s: &Stmt, env: &Env, loops: &[Loop], body_waits: bool, out: &mut Vec<BookCall>) {
    for e in ast::stmt_exprs(s) {
        e.walk(&mut |x| {
            if let ExprKind::Call { name, args, .. } = &x.kind {
                if matches!(name.as_str(), "book_run" | "book_start") {
                    let book = match args.get(1).map(|a| &a.kind) {
                        Some(ExprKind::Str(b)) => Some(b.clone()),
                        _ => None,
                    };
                    out.push(BookCall {
                        line: x.pos.line,
                        call: name.clone(),
                        book,
                        target: args.first().map(|a| target(a, env)).unwrap_or(Target::Direct(Source::Unknown)),
                        loops: loops.to_vec(),
                        parallel: name == "book_start" && !(if loops.is_empty() { false } else { body_waits }),
                    });
                }
            }
        });
    }
}

/// Every book call of a script with its target, loops and parallelism.
pub(crate) fn book_calls(body: &[Stmt]) -> Vec<BookCall> {
    let mut out = vec![];
    visit(body, &mut Env::default(), &mut vec![], false, &mut out);
    out
}
