// SPDX-License-Identifier: AGPL-3.0-only

//! Syntax tree for ActionScript (`.book` / `.flow`), shaped after the ANTLR grammar.

/// 1-based source position.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Pos {
    pub line: u32,
    pub col: u32,
}

#[derive(Debug, Clone)]
pub struct Import {
    pub name: String,
    pub pos: Pos,
}

#[derive(Debug, Clone)]
pub struct ActionDef {
    pub title: String,
    pub body: Vec<Stmt>,
}

#[derive(Debug, Clone)]
pub struct Stmt {
    pub pos: Pos,
    pub kind: StmtKind,
}

#[derive(Debug, Clone)]
pub enum StmtKind {
    Step {
        name: String,
        /// `STEP "x" (lock: k, wait: n)`: option name and value, in source order.
        options: Vec<(String, Expr)>,
        body: Vec<Stmt>,
        rollback: Option<Vec<Stmt>>,
    },
    Let {
        name: String,
        init: Option<Expr>,
    },
    Assign {
        target: Path,
        value: Expr,
    },
    If {
        branches: Vec<(Expr, Vec<Stmt>)>,
        otherwise: Option<Vec<Stmt>>,
    },
    /// `for v in xs` / `for i, v in xs` (first = index/key, second = value).
    ForIn {
        first: String,
        second: Option<String>,
        iter: Expr,
        body: Vec<Stmt>,
    },
    /// `for expr { }` — array iteration (`.current`/`.index`) or a while loop.
    ForExpr {
        cond: Expr,
        body: Vec<Stmt>,
    },
    Expr(Expr),
    Break,
}

/// A segment of a member path: `.name` or `[expr]`.
#[derive(Debug, Clone)]
pub enum Seg {
    Field(String),
    Index(Expr),
}

/// `IDENT (.f | [e])*` — usable as an lvalue.
#[derive(Debug, Clone)]
pub struct Path {
    pub base: String,
    pub segs: Vec<Seg>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CmpOp {
    Lt,
    Gt,
    Le,
    Ge,
    Eq,
    Ne,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArithOp {
    Add,
    Sub,
    Mul,
    Div,
    Mod,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnaryOp {
    Neg,
    Not,
}

#[derive(Debug, Clone)]
pub struct Expr {
    pub pos: Pos,
    pub kind: ExprKind,
}

#[derive(Debug, Clone)]
pub enum ExprKind {
    Number(f64),
    Str(String),
    /// A text block (already unquoted).
    Text(String),
    Bool(bool),
    Null,
    Array(Vec<Expr>),
    Struct(Vec<(String, Expr)>),
    Var(Path),
    Call {
        name: String,
        args: Vec<Expr>,
        segs: Vec<Seg>,
    },
    This(Vec<String>),
    Parent(Vec<String>),
    Paren(Box<Expr>),
    Unary(UnaryOp, Box<Expr>),
    /// Left-associative chain of `+ - * / %` at one precedence level.
    Arith(Box<Expr>, Vec<(ArithOp, Expr)>),
    /// `a op b op c` — evaluated like Go: only the first two operands, operator chosen by priority.
    Cmp(Vec<Expr>, Vec<CmpOp>),
    And(Vec<Expr>),
    Or(Vec<Expr>),
    Ternary(Box<Expr>, Box<Expr>, Box<Expr>),
}

impl Expr {
    /// The call name when this expression is (only) a function call.
    pub fn call_name(&self) -> Option<&str> {
        match &self.kind {
            ExprKind::Call { name, .. } => Some(name),
            _ => None,
        }
    }

    /// Visit this expression and every nested sub-expression (pre-order).
    pub fn walk<'a>(&'a self, f: &mut dyn FnMut(&'a Expr)) {
        f(self);
        let walk_segs = |segs: &'a [Seg], f: &mut dyn FnMut(&'a Expr)| {
            for s in segs {
                if let Seg::Index(e) = s {
                    e.walk(f);
                }
            }
        };
        match &self.kind {
            ExprKind::Array(xs) | ExprKind::And(xs) | ExprKind::Or(xs) | ExprKind::Cmp(xs, _) => {
                xs.iter().for_each(|x| x.walk(f))
            }
            ExprKind::Struct(fs) => fs.iter().for_each(|(_, x)| x.walk(f)),
            ExprKind::Var(p) => walk_segs(&p.segs, f),
            ExprKind::Call { args, segs, .. } => {
                args.iter().for_each(|x| x.walk(f));
                walk_segs(segs, f);
            }
            ExprKind::Paren(x) | ExprKind::Unary(_, x) => x.walk(f),
            ExprKind::Arith(l, rest) => {
                l.walk(f);
                rest.iter().for_each(|(_, x)| x.walk(f));
            }
            ExprKind::Ternary(a, b, c) => {
                a.walk(f);
                b.walk(f);
                c.walk(f);
            }
            _ => {}
        }
    }
}

/// Visit every statement (pre-order, including nested blocks and rollback blocks).
pub fn walk_stmts<'a>(stmts: &'a [Stmt], f: &mut dyn FnMut(&'a Stmt)) {
    for s in stmts {
        f(s);
        match &s.kind {
            StmtKind::Step { body, rollback, .. } => {
                walk_stmts(body, f);
                if let Some(r) = rollback {
                    walk_stmts(r, f);
                }
            }
            StmtKind::If { branches, otherwise } => {
                for (_, b) in branches {
                    walk_stmts(b, f);
                }
                if let Some(o) = otherwise {
                    walk_stmts(o, f);
                }
            }
            StmtKind::ForIn { body, .. } | StmtKind::ForExpr { body, .. } => walk_stmts(body, f),
            _ => {}
        }
    }
}

/// Visit every expression directly owned by a statement (not nested statements).
pub fn stmt_exprs(s: &Stmt) -> Vec<&Expr> {
    let mut out = Vec::new();
    match &s.kind {
        StmtKind::Let { init: Some(e), .. } | StmtKind::Expr(e) => out.push(e),
        StmtKind::Assign { target, value } => {
            for seg in &target.segs {
                if let Seg::Index(e) = seg {
                    out.push(e);
                }
            }
            out.push(value);
        }
        StmtKind::If { branches, .. } => out.extend(branches.iter().map(|(c, _)| c)),
        StmtKind::ForIn { iter, .. } => out.push(iter),
        StmtKind::ForExpr { cond, .. } => out.push(cond),
        _ => {}
    }
    out
}
