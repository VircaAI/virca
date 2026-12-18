// SPDX-License-Identifier: AGPL-3.0-only

//! Hand-written lexer and recursive-descent parser for the ActionScript grammar
//! (`ActionScript.g4`). Errors carry 1-based line:col.

use crate::ast::*;
use crate::{Diag, DiagLevel};

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Tok {
    Action,
    Step,
    Rollback,
    Import,
    Let,
    If,
    Else,
    For,
    In,
    Break,
    True,
    False,
    Null,
    This,
    Parent,
    Plus,
    Minus,
    Star,
    Slash,
    Mod,
    Lt,
    Gt,
    Le,
    Ge,
    EqEq,
    Ne,
    Not,
    AndAnd,
    OrOr,
    Question,
    Assign,
    LBrace,
    RBrace,
    LParen,
    RParen,
    LBrack,
    RBrack,
    Semi,
    Comma,
    Dot,
    Colon,
    Number(f64),
    /// Raw text block including the `"""` delimiters.
    TextBlock(String),
    /// Unquoted string value.
    Str(String),
    Ident(String),
    Eof,
}

impl Tok {
    fn describe(&self) -> String {
        match self {
            Tok::Number(n) => format!("number {}", n),
            Tok::TextBlock(_) => "text block".into(),
            Tok::Str(s) => format!("string \"{}\"", s),
            Tok::Ident(s) => format!("'{}'", s),
            Tok::Eof => "end of file".into(),
            other => format!("'{}'", tok_text(other)),
        }
    }
}

fn tok_text(t: &Tok) -> &'static str {
    match t {
        Tok::Action => "ACTION",
        Tok::Step => "STEP",
        Tok::Rollback => "ROLLBACK",
        Tok::Import => "import",
        Tok::Let => "let",
        Tok::If => "if",
        Tok::Else => "else",
        Tok::For => "for",
        Tok::In => "in",
        Tok::Break => "break",
        Tok::True => "true",
        Tok::False => "false",
        Tok::Null => "null",
        Tok::This => "this",
        Tok::Parent => "parent",
        Tok::Plus => "+",
        Tok::Minus => "-",
        Tok::Star => "*",
        Tok::Slash => "/",
        Tok::Mod => "%",
        Tok::Lt => "<",
        Tok::Gt => ">",
        Tok::Le => "<=",
        Tok::Ge => ">=",
        Tok::EqEq => "==",
        Tok::Ne => "!=",
        Tok::Not => "!",
        Tok::AndAnd => "&&",
        Tok::OrOr => "||",
        Tok::Question => "?",
        Tok::Assign => "=",
        Tok::LBrace => "{",
        Tok::RBrace => "}",
        Tok::LParen => "(",
        Tok::RParen => ")",
        Tok::LBrack => "[",
        Tok::RBrack => "]",
        Tok::Semi => ";",
        Tok::Comma => ",",
        Tok::Dot => ".",
        Tok::Colon => ":",
        _ => "?",
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Token {
    pub tok: Tok,
    pub pos: Pos,
}

fn err(pos: Pos, msg: impl Into<String>) -> Diag {
    Diag { line: pos.line, col: pos.col, severity: DiagLevel::Error, message: msg.into() }
}

pub(crate) fn lex(src: &str) -> Result<Vec<Token>, Diag> {
    let chars: Vec<char> = src.chars().collect();
    let mut toks = Vec::new();
    let (mut i, mut line, mut col) = (0usize, 1u32, 1u32);
    let advance = |i: &mut usize, line: &mut u32, col: &mut u32, n: usize, chars: &[char]| {
        for _ in 0..n {
            if *i < chars.len() {
                if chars[*i] == '\n' {
                    *line += 1;
                    *col = 1;
                } else {
                    *col += 1;
                }
                *i += 1;
            }
        }
    };
    let at = |i: usize, s: &str| -> bool { s.chars().enumerate().all(|(n, c)| chars.get(i + n) == Some(&c)) };
    while i < chars.len() {
        let c = chars[i];
        let pos = Pos { line, col };
        if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
            advance(&mut i, &mut line, &mut col, 1, &chars);
            continue;
        }
        if at(i, "//") {
            while i < chars.len() && chars[i] != '\n' && chars[i] != '\r' {
                advance(&mut i, &mut line, &mut col, 1, &chars);
            }
            continue;
        }
        if at(i, "/*") {
            let mut k = i + 2;
            while k + 1 < chars.len() && !(chars[k] == '*' && chars[k + 1] == '/') {
                k += 1;
            }
            if k + 1 >= chars.len() {
                return Err(err(pos, "unterminated block comment"));
            }
            {
                let n = k + 2 - i;
                advance(&mut i, &mut line, &mut col, n, &chars);
            }
            continue;
        }
        if c.is_ascii_digit() {
            let start = i;
            let mut k = i;
            while k < chars.len() && chars[k].is_ascii_digit() {
                k += 1;
            }
            if k + 1 < chars.len() && chars[k] == '.' && chars[k + 1].is_ascii_digit() {
                k += 1;
                while k < chars.len() && chars[k].is_ascii_digit() {
                    k += 1;
                }
            }
            let text: String = chars[start..k].iter().collect();
            {
                let n = k - i;
                advance(&mut i, &mut line, &mut col, n, &chars);
            }
            toks.push(Token { tok: Tok::Number(text.parse().unwrap_or(0.0)), pos });
            continue;
        }
        if c == '"' {
            if at(i, "\"\"\"") {
                // Longest match: a text block when a closing """ exists, else the empty string "".
                let mut k = i + 3;
                let mut close = None;
                while k + 2 < chars.len() {
                    if chars[k] == '\\' {
                        k += 2;
                        continue;
                    }
                    if chars[k] == '"' && chars[k + 1] == '"' && chars[k + 2] == '"' {
                        while k + 3 < chars.len() && chars[k + 3] == '"' {
                            k += 1;
                        }
                        close = Some(k);
                        break;
                    }
                    k += 1;
                }
                if let Some(k) = close {
                    let raw: String = chars[i..k + 3].iter().collect();
                    {
                        let n = k + 3 - i;
                        advance(&mut i, &mut line, &mut col, n, &chars);
                    }
                    toks.push(Token { tok: Tok::TextBlock(raw), pos });
                    continue;
                }
            }
            let mut k = i + 1;
            loop {
                if k >= chars.len() || chars[k] == '\n' || chars[k] == '\r' {
                    return Err(err(pos, "unterminated string literal"));
                }
                if chars[k] == '\\' {
                    if k + 1 >= chars.len() {
                        return Err(err(pos, "unterminated string literal"));
                    }
                    k += 2;
                    continue;
                }
                if chars[k] == '"' {
                    break;
                }
                k += 1;
            }
            let inner: String = chars[i + 1..k].iter().collect();
            {
                let n = k + 1 - i;
                advance(&mut i, &mut line, &mut col, n, &chars);
            }
            toks.push(Token { tok: Tok::Str(unescape(&inner, false)), pos });
            continue;
        }
        if c.is_ascii_alphabetic() || c == '_' {
            let start = i;
            let mut k = i;
            while k < chars.len() && (chars[k].is_ascii_alphanumeric() || chars[k] == '_') {
                k += 1;
            }
            let word: String = chars[start..k].iter().collect();
            {
                let n = k - i;
                advance(&mut i, &mut line, &mut col, n, &chars);
            }
            let lower = word.to_ascii_lowercase();
            let tok = match (lower.as_str(), word.as_str()) {
                ("action", _) => Tok::Action,
                ("step", _) => Tok::Step,
                ("rollback", _) => Tok::Rollback,
                (_, "import") => Tok::Import,
                (_, "let") => Tok::Let,
                (_, "if") => Tok::If,
                (_, "else") => Tok::Else,
                (_, "for") => Tok::For,
                (_, "in") => Tok::In,
                (_, "break") => Tok::Break,
                (_, "true") => Tok::True,
                (_, "false") => Tok::False,
                (_, "null") => Tok::Null,
                (_, "this") => Tok::This,
                (_, "parent") => Tok::Parent,
                _ => Tok::Ident(word),
            };
            toks.push(Token { tok, pos });
            continue;
        }
        let two: String = chars[i..(i + 2).min(chars.len())].iter().collect();
        let tok2 = match two.as_str() {
            "<=" => Some(Tok::Le),
            ">=" => Some(Tok::Ge),
            "==" => Some(Tok::EqEq),
            "!=" => Some(Tok::Ne),
            "&&" => Some(Tok::AndAnd),
            "||" => Some(Tok::OrOr),
            _ => None,
        };
        if let Some(t) = tok2 {
            advance(&mut i, &mut line, &mut col, 2, &chars);
            toks.push(Token { tok: t, pos });
            continue;
        }
        let tok1 = match c {
            '+' => Tok::Plus,
            '-' => Tok::Minus,
            '*' => Tok::Star,
            '/' => Tok::Slash,
            '%' => Tok::Mod,
            '<' => Tok::Lt,
            '>' => Tok::Gt,
            '!' => Tok::Not,
            '?' => Tok::Question,
            '=' => Tok::Assign,
            '{' => Tok::LBrace,
            '}' => Tok::RBrace,
            '(' => Tok::LParen,
            ')' => Tok::RParen,
            '[' => Tok::LBrack,
            ']' => Tok::RBrack,
            ';' => Tok::Semi,
            ',' => Tok::Comma,
            '.' => Tok::Dot,
            ':' => Tok::Colon,
            _ => return Err(err(pos, format!("token recognition error at: '{}'", c))),
        };
        advance(&mut i, &mut line, &mut col, 1, &chars);
        toks.push(Token { tok: tok1, pos });
    }
    toks.push(Token { tok: Tok::Eof, pos: Pos { line, col } });
    Ok(toks)
}

/// Interpret `\n` `\t` `\"` `\\`; any other `\x` stays as two characters. With `join_lines`, a
/// backslash before a newline removes both (text block line continuation).
pub(crate) fn unescape(text: &str, join_lines: bool) -> String {
    if !text.contains('\\') {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    let mut it = text.chars().peekable();
    while let Some(c) = it.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match it.next() {
            None => out.push('\\'),
            Some('n') => out.push('\n'),
            Some('t') => out.push('\t'),
            Some('"') => out.push('"'),
            Some('\\') => out.push('\\'),
            Some('\n') => {
                if !join_lines {
                    out.push_str("\\\n");
                }
            }
            Some(o) => {
                out.push('\\');
                out.push(o);
            }
        }
    }
    out
}

pub(crate) const TEXT_BLOCK_OPENING: &str = "text block must start with a newline after \"\"\"";

/// Java-style text block unquoting (mirrors Go `unquoteTextBlock`).
pub(crate) fn unquote_text_block(raw: &str) -> Result<String, &'static str> {
    if raw.len() < 6 || !raw.starts_with("\"\"\"") || !raw.ends_with("\"\"\"") {
        return Err(TEXT_BLOCK_OPENING);
    }
    let body = raw[3..raw.len() - 3].replace("\r\n", "\n");
    let nl = match body.find('\n') {
        Some(n) if body[..n].trim_matches([' ', '\t']).is_empty() => n,
        _ => return Err(TEXT_BLOCK_OPENING),
    };
    let mut lines: Vec<&str> = body[nl + 1..].split('\n').collect();
    let last = *lines.last().unwrap_or(&"");
    let closing_own_line = last.trim_matches([' ', '\t']).is_empty();
    let indent = if closing_own_line {
        let n = last.len();
        lines.pop();
        if lines.is_empty() {
            return Ok(String::new());
        }
        n
    } else {
        lines
            .iter()
            .filter(|l| !l.trim_matches([' ', '\t']).is_empty())
            .map(|l| l.len() - l.trim_start_matches([' ', '\t']).len())
            .min()
            .unwrap_or(0)
    };
    let stripped: Vec<String> = lines
        .iter()
        .map(|l| {
            let b = l.as_bytes();
            let mut n = 0;
            while n < indent && n < b.len() && (b[n] == b' ' || b[n] == b'\t') {
                n += 1;
            }
            l[n..].trim_end_matches([' ', '\t']).to_string()
        })
        .collect();
    let mut text = stripped.join("\n");
    if closing_own_line {
        text.push('\n');
    }
    Ok(unescape(&text, true))
}

/// The parsed program.
#[derive(Debug, Clone)]
pub(crate) struct Program {
    pub imports: Vec<Import>,
    pub action: ActionDef,
}

struct Parser {
    toks: Vec<Token>,
    p: usize,
}

type PResult<T> = Result<T, Diag>;

impl Parser {
    fn peek(&self) -> &Tok {
        &self.toks[self.p].tok
    }
    fn peek_at(&self, n: usize) -> &Tok {
        &self.toks[(self.p + n).min(self.toks.len() - 1)].tok
    }
    fn pos(&self) -> Pos {
        self.toks[self.p].pos
    }
    fn bump(&mut self) -> Token {
        let t = self.toks[self.p].clone();
        if self.p < self.toks.len() - 1 {
            self.p += 1;
        }
        t
    }
    fn eat(&mut self, t: &Tok) -> bool {
        if self.peek() == t {
            self.bump();
            true
        } else {
            false
        }
    }
    fn unexpected<T>(&self, expecting: &str) -> PResult<T> {
        Err(err(self.pos(), format!("unexpected {}, expecting {}", self.peek().describe(), expecting)))
    }
    fn expect(&mut self, t: &Tok) -> PResult<Pos> {
        if self.peek() == t {
            Ok(self.bump().pos)
        } else {
            self.unexpected(&format!("'{}'", tok_text(t)))
        }
    }
    fn ident(&mut self) -> PResult<String> {
        if let Tok::Ident(s) = self.peek().clone() {
            self.bump();
            Ok(s)
        } else {
            self.unexpected("an identifier")
        }
    }
    fn string(&mut self) -> PResult<String> {
        if let Tok::Str(s) = self.peek().clone() {
            self.bump();
            Ok(s)
        } else {
            self.unexpected("a string")
        }
    }

    fn program(&mut self) -> PResult<Program> {
        let mut imports = Vec::new();
        while *self.peek() == Tok::Import {
            let pos = self.bump().pos;
            let name = match self.peek().clone() {
                Tok::Ident(s) | Tok::Str(s) => {
                    self.bump();
                    s
                }
                _ => return self.unexpected("an import name"),
            };
            self.expect(&Tok::Semi)?;
            imports.push(Import { name, pos });
        }
        self.expect(&Tok::Action).or_else(|_| self.unexpected("ACTION"))?;
        let title = self.string()?;
        let body = self.block()?;
        if *self.peek() != Tok::Eof {
            return self.unexpected("end of file");
        }
        Ok(Program { imports, action: ActionDef { title, body } })
    }

    fn block(&mut self) -> PResult<Vec<Stmt>> {
        self.expect(&Tok::LBrace)?;
        let mut out = Vec::new();
        while *self.peek() != Tok::RBrace {
            if *self.peek() == Tok::Eof {
                return self.unexpected("'}'");
            }
            out.push(self.statement()?);
        }
        self.bump();
        Ok(out)
    }

    fn statement(&mut self) -> PResult<Stmt> {
        let pos = self.pos();
        let kind = match self.peek() {
            Tok::Step => {
                self.bump();
                let name = self.string()?;
                let mut options = Vec::new();
                if self.eat(&Tok::LParen) {
                    // `()` is allowed and means no options.
                    if *self.peek() != Tok::RParen {
                        loop {
                            // `name = expr` (preferred, like struct fields) or `name: expr`.
                            let key = self.ident()?;
                            if !self.eat(&Tok::Assign) {
                                self.expect(&Tok::Colon)?;
                            }
                            options.push((key, self.expr()?));
                            if !self.eat(&Tok::Comma) {
                                break;
                            }
                        }
                    }
                    self.expect(&Tok::RParen)?;
                }
                let body = self.block()?;
                let rollback = if self.eat(&Tok::Rollback) { Some(self.block()?) } else { None };
                StmtKind::Step { name, options, body, rollback }
            }
            Tok::Let => {
                self.bump();
                let name = self.ident()?;
                let init = if self.eat(&Tok::Assign) { Some(self.expr()?) } else { None };
                self.expect(&Tok::Semi)?;
                StmtKind::Let { name, init }
            }
            Tok::If => {
                self.bump();
                let mut branches = vec![(self.expr()?, self.block()?)];
                let mut otherwise = None;
                while *self.peek() == Tok::Else {
                    self.bump();
                    if self.eat(&Tok::If) {
                        branches.push((self.expr()?, self.block()?));
                    } else {
                        otherwise = Some(self.block()?);
                        break;
                    }
                }
                StmtKind::If { branches, otherwise }
            }
            Tok::For => {
                self.bump();
                let binding = matches!(self.peek(), Tok::Ident(_))
                    && (matches!(self.peek_at(1), Tok::In)
                        || (matches!(self.peek_at(1), Tok::Comma)
                            && matches!(self.peek_at(2), Tok::Ident(_))
                            && matches!(self.peek_at(3), Tok::In)));
                if binding {
                    let first = self.ident()?;
                    let second = if self.eat(&Tok::Comma) { Some(self.ident()?) } else { None };
                    self.expect(&Tok::In)?;
                    let iter = self.expr()?;
                    let body = self.block()?;
                    StmtKind::ForIn { first, second, iter, body }
                } else {
                    let cond = self.expr()?;
                    let body = self.block()?;
                    StmtKind::ForExpr { cond, body }
                }
            }
            Tok::Break => {
                self.bump();
                self.expect(&Tok::Semi)?;
                StmtKind::Break
            }
            _ => {
                let e = self.expr()?;
                if *self.peek() == Tok::Assign {
                    let target = match e.kind {
                        ExprKind::Var(p) => p,
                        _ => return Err(err(self.pos(), "unexpected '=': left side is not assignable")),
                    };
                    self.bump();
                    let value = self.expr()?;
                    self.expect(&Tok::Semi)?;
                    StmtKind::Assign { target, value }
                } else {
                    if *self.peek() != Tok::Semi {
                        return self.unexpected("';'");
                    }
                    self.bump();
                    StmtKind::Expr(e)
                }
            }
        };
        Ok(Stmt { pos, kind })
    }

    fn expr(&mut self) -> PResult<Expr> {
        let cond = self.or_expr()?;
        if *self.peek() == Tok::Question {
            self.bump();
            let a = self.expr()?;
            self.expect(&Tok::Colon)?;
            let b = self.expr()?;
            let pos = cond.pos;
            return Ok(Expr { pos, kind: ExprKind::Ternary(Box::new(cond), Box::new(a), Box::new(b)) });
        }
        Ok(cond)
    }

    fn or_expr(&mut self) -> PResult<Expr> {
        let first = self.and_expr()?;
        if *self.peek() != Tok::OrOr {
            return Ok(first);
        }
        let pos = first.pos;
        let mut xs = vec![first];
        while self.eat(&Tok::OrOr) {
            xs.push(self.and_expr()?);
        }
        Ok(Expr { pos, kind: ExprKind::Or(xs) })
    }

    fn and_expr(&mut self) -> PResult<Expr> {
        let first = self.cmp_expr()?;
        if *self.peek() != Tok::AndAnd {
            return Ok(first);
        }
        let pos = first.pos;
        let mut xs = vec![first];
        while self.eat(&Tok::AndAnd) {
            xs.push(self.cmp_expr()?);
        }
        Ok(Expr { pos, kind: ExprKind::And(xs) })
    }

    fn cmp_expr(&mut self) -> PResult<Expr> {
        let first = self.add_expr()?;
        let op_of = |t: &Tok| match t {
            Tok::Lt => Some(CmpOp::Lt),
            Tok::Gt => Some(CmpOp::Gt),
            Tok::Le => Some(CmpOp::Le),
            Tok::Ge => Some(CmpOp::Ge),
            Tok::EqEq => Some(CmpOp::Eq),
            Tok::Ne => Some(CmpOp::Ne),
            _ => None,
        };
        if op_of(self.peek()).is_none() {
            return Ok(first);
        }
        let pos = first.pos;
        let (mut xs, mut ops) = (vec![first], vec![]);
        while let Some(op) = op_of(self.peek()) {
            self.bump();
            ops.push(op);
            xs.push(self.add_expr()?);
        }
        Ok(Expr { pos, kind: ExprKind::Cmp(xs, ops) })
    }

    fn add_expr(&mut self) -> PResult<Expr> {
        let first = self.mul_expr()?;
        let mut rest = vec![];
        loop {
            let op = match self.peek() {
                Tok::Plus => ArithOp::Add,
                Tok::Minus => ArithOp::Sub,
                _ => break,
            };
            self.bump();
            rest.push((op, self.mul_expr()?));
        }
        if rest.is_empty() {
            return Ok(first);
        }
        let pos = first.pos;
        Ok(Expr { pos, kind: ExprKind::Arith(Box::new(first), rest) })
    }

    fn mul_expr(&mut self) -> PResult<Expr> {
        let first = self.unary()?;
        let mut rest = vec![];
        loop {
            let op = match self.peek() {
                Tok::Star => ArithOp::Mul,
                Tok::Slash => ArithOp::Div,
                Tok::Mod => ArithOp::Mod,
                _ => break,
            };
            self.bump();
            rest.push((op, self.unary()?));
        }
        if rest.is_empty() {
            return Ok(first);
        }
        let pos = first.pos;
        Ok(Expr { pos, kind: ExprKind::Arith(Box::new(first), rest) })
    }

    fn unary(&mut self) -> PResult<Expr> {
        let pos = self.pos();
        let op = match self.peek() {
            Tok::Minus => UnaryOp::Neg,
            Tok::Not => UnaryOp::Not,
            _ => return self.primary(),
        };
        self.bump();
        let inner = self.unary()?;
        Ok(Expr { pos, kind: ExprKind::Unary(op, Box::new(inner)) })
    }

    fn segs(&mut self) -> PResult<Vec<Seg>> {
        let mut segs = vec![];
        loop {
            match self.peek() {
                Tok::Dot => {
                    self.bump();
                    segs.push(Seg::Field(self.ident()?));
                }
                Tok::LBrack => {
                    self.bump();
                    let e = self.expr()?;
                    self.expect(&Tok::RBrack)?;
                    segs.push(Seg::Index(e));
                }
                _ => return Ok(segs),
            }
        }
    }

    fn dot_idents(&mut self) -> PResult<Vec<String>> {
        let mut out = vec![];
        while self.eat(&Tok::Dot) {
            out.push(self.ident()?);
        }
        Ok(out)
    }

    fn primary(&mut self) -> PResult<Expr> {
        let pos = self.pos();
        let kind = match self.peek().clone() {
            Tok::Number(n) => {
                self.bump();
                ExprKind::Number(n)
            }
            Tok::Str(s) => {
                self.bump();
                ExprKind::Str(s)
            }
            Tok::TextBlock(raw) => {
                self.bump();
                let s = unquote_text_block(&raw).map_err(|m| err(pos, m))?;
                ExprKind::Text(s)
            }
            Tok::True => {
                self.bump();
                ExprKind::Bool(true)
            }
            Tok::False => {
                self.bump();
                ExprKind::Bool(false)
            }
            Tok::Null => {
                self.bump();
                ExprKind::Null
            }
            Tok::LBrack => {
                self.bump();
                let mut xs = vec![];
                if *self.peek() != Tok::RBrack {
                    xs.push(self.expr()?);
                    while self.eat(&Tok::Comma) {
                        xs.push(self.expr()?);
                    }
                }
                self.expect(&Tok::RBrack)?;
                ExprKind::Array(xs)
            }
            Tok::LBrace => {
                self.bump();
                let mut fields = vec![];
                if *self.peek() != Tok::RBrace {
                    loop {
                        let key = match self.peek().clone() {
                            Tok::Ident(k) => {
                                self.bump();
                                if !self.eat(&Tok::Colon) && !self.eat(&Tok::Assign) {
                                    return self.unexpected("':' or '='");
                                }
                                k
                            }
                            Tok::Str(k) => {
                                self.bump();
                                self.expect(&Tok::Colon)?;
                                k
                            }
                            _ => return self.unexpected("a field name"),
                        };
                        fields.push((key, self.expr()?));
                        if !self.eat(&Tok::Comma) {
                            break;
                        }
                    }
                }
                self.expect(&Tok::RBrace)?;
                ExprKind::Struct(fields)
            }
            Tok::This => {
                self.bump();
                ExprKind::This(self.dot_idents()?)
            }
            Tok::Parent => {
                self.bump();
                ExprKind::Parent(self.dot_idents()?)
            }
            Tok::Ident(name) => {
                self.bump();
                if *self.peek() == Tok::LParen {
                    self.bump();
                    let mut args = vec![];
                    if *self.peek() != Tok::RParen {
                        args.push(self.expr()?);
                        while self.eat(&Tok::Comma) {
                            args.push(self.expr()?);
                        }
                    }
                    self.expect(&Tok::RParen)?;
                    let segs = self.segs()?;
                    ExprKind::Call { name, args, segs }
                } else {
                    let segs = self.segs()?;
                    ExprKind::Var(Path { base: name, segs })
                }
            }
            Tok::LParen => {
                self.bump();
                let e = self.expr()?;
                self.expect(&Tok::RParen)?;
                ExprKind::Paren(Box::new(e))
            }
            _ => return self.unexpected("an expression"),
        };
        Ok(Expr { pos, kind })
    }
}

pub(crate) fn parse_program(src: &str) -> Result<Program, Diag> {
    let toks = lex(src)?;
    Parser { toks, p: 0 }.program()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_ok(src: &str) -> Program {
        parse_program(src).unwrap_or_else(|d| panic!("{}:{} {}", d.line, d.col, d.message))
    }

    #[test]
    fn parses_basic_program() {
        let p = parse_ok(
            r#"import system; import "http";
            ACTION "t" {
              let a = [1, 2.5, "x", true, null, {k: 1, "s": 2, q = 3}];
              a[0] = -a[1] * (2 + 3) % 4;
              STEP "s" { if a.len > 1 && !false { ok("y"); } else if x { fail(); } else { break; } }
              ROLLBACK { log(this.name, parent.name); }
              for i, v in a { log(i); }
              for v in a { }
              for a { log(a.current); }
              for x < 3 { x = x + 1; }
              let t = c ? 1 : 2;
              f(1)[0].x;
            }"#,
        );
        assert_eq!(p.imports.len(), 2);
        assert_eq!(p.imports[1].name, "http");
        assert_eq!(p.action.title, "t");
        assert_eq!(p.action.body.len(), 9);
    }

    #[test]
    fn keywords_are_case_insensitive_for_action_step_rollback() {
        parse_ok(r#"action "x" { step "a" { } rollback { } Step "b" {} }"#);
    }

    #[test]
    fn reports_line_and_col() {
        let d = parse_program("ACTION \"x\" {\n  let a = ;\n}").unwrap_err();
        assert_eq!((d.line, d.col), (2, 11));
        let d = parse_program("ACTION \"x\" {\n  let a = 1 ~ 2;\n}").unwrap_err();
        assert!(d.message.contains("token recognition"));
        let d = parse_program("ACTION \"x\" { let s = \"abc\n\"; }").unwrap_err();
        assert!(d.message.contains("unterminated"));
    }

    #[test]
    fn text_blocks() {
        assert_eq!(unquote_text_block("\"\"\"\n    a\n      b\n    \"\"\"").unwrap(), "a\n  b\n");
        assert_eq!(unquote_text_block("\"\"\"\n  a\n    b\"\"\"").unwrap(), "a\n  b");
        assert_eq!(unquote_text_block("\"\"\"\n  a \\\n  b\n  \"\"\"").unwrap(), "a b\n");
        assert!(unquote_text_block("\"\"\"x\n\"\"\"").is_err());
        let p = parse_ok("ACTION \"x\" { let t = \"\"\"\n  hi \"q\"\n  \"\"\"; let e = \"\"; }");
        assert_eq!(p.action.body.len(), 2);
        assert!(parse_program("ACTION \"x\" { let t = \"\"\"bad\"\"\"; }").is_err());
    }

    #[test]
    fn string_escapes() {
        assert_eq!(unescape(r#"a\nb\t\"\\\q"#, false), "a\nb\t\"\\\\q");
    }

    #[test]
    fn rejects_assignment_to_call() {
        assert!(parse_program("ACTION \"x\" { f() = 1; }").is_err());
        assert!(parse_program("ACTION \"x\" { let a = 1 }").is_err());
        assert!(parse_program("ACTION \"x\" { }  extra").is_err());
    }
}
