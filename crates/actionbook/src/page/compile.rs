// SPDX-License-Identifier: AGPL-3.0-only

//! `.page` template -> plain ActionBook script.
//!
//! - `{%@ … %}` -> the book header outside ACTION (`@title` becomes the ACTION title,
//!   `@generated_from` is added, `key = value` aligned).
//! - `{% code %}` -> the code as is; Markdown -> `print("…");`; `{%= expr %}` -> `print(md_escape(expr));`.
//! - A line holding only one `{% %}` (blanks aside) prints no newline (trim_blocks).
//! - Printed for people: 4-space indent by brace depth, several blocks on one line are split, the
//!   output of one source line stays on one line.
//!
//! Columns here are 0-based char offsets while scanning; [`CompiledPage`] positions are 1-based.

use super::{PageIssue, PageMeta, PageParam, DEFAULT_TIMEOUT_SEC, MAX_TIMEOUT_SEC};

/// Largest template accepted.
pub const MAX_SOURCE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Text,
    Value,
    Code,
    Header,
}

struct Item {
    kind: Kind,
    s: String,
    line: u32,
    /// 0-based column where the code starts (after `{%`).
    col: usize,
}

/// A template turned into a plain script.
#[derive(Debug, Clone)]
pub struct CompiledPage {
    pub meta: PageMeta,
    /// The generated ActionBook script.
    pub act: String,
    /// `line_map[act line]` = template line (1-based, 0 = generated line).
    line_map: Vec<u32>,
    /// Added to a script column (on code lines) to get the template column.
    col_shift: Vec<i64>,
    pub warnings: Vec<PageIssue>,
}

impl CompiledPage {
    /// Script position (1-based) -> template position. A generated line maps to the nearest
    /// template line above it, without a column.
    pub fn to_page(&self, act_line: u32, act_col: u32, message: impl Into<String>) -> PageIssue {
        let message = message.into();
        if act_line == 0 || self.line_map.len() < 2 {
            return PageIssue::new(0, 0, message);
        }
        let mut l = (act_line as usize).min(self.line_map.len() - 1);
        while l > 0 && self.line_map[l] == 0 {
            l -= 1;
        }
        if l == 0 {
            return PageIssue::new(0, 0, message);
        }
        let col =
            if l == act_line as usize && act_col > 0 { (act_col as i64 + self.col_shift[l]).max(1) as u32 } else { 0 };
        PageIssue::new(self.line_map[l], col, message)
    }

    /// Template line of a script line (0 = generated).
    pub fn line_of(&self, act_line: usize) -> u32 {
        self.line_map.get(act_line).copied().unwrap_or(0)
    }
}

fn fail(line: u32, col: usize, msg: impl Into<String>) -> PageIssue {
    // Scanning columns are 0-based; issues are 1-based (a header-wide issue has no column).
    PageIssue::new(line, if line == 0 { 0 } else { col as u32 + 1 }, msg)
}

/// Compiles a template. `file_name` (`<name>.page`) names the page (there is no `@name` header) and
/// goes into `@generated_from`.
pub fn compile(src: &str, file_name: Option<&str>) -> Result<CompiledPage, PageIssue> {
    if src.len() > MAX_SOURCE_BYTES {
        return Err(PageIssue::new(0, 0, "template is larger than 4 MB"));
    }
    let c: Vec<char> = src.chars().collect();
    let n = c.len();
    let mut header: Vec<(Option<String>, String)> = Vec::new();
    let mut header_lines: Vec<u32> = Vec::new();
    let (mut header_open, mut header_close) = (0u32, 0u32);
    let mut items: Vec<Item> = Vec::new();
    let mut md = String::new();
    let mut md_line = 1u32;
    let (mut seen_output, mut seen_header) = (false, false);
    let (mut i, mut line, mut line_begin) = (0usize, 1u32, 0usize);
    let (mut in_fence, mut line_start) = (false, true);
    let mut fence_line = 0u32;
    let sub = |a: usize, b: usize| -> String { c[a..b].iter().collect() };
    while i < n {
        let ch = c[i];
        if line_start && ch == '`' && i + 2 < n && c[i + 1] == '`' && c[i + 2] == '`' {
            in_fence = !in_fence;
            if in_fence {
                fence_line = line;
            }
        }
        if !in_fence && ch == '`' && !(line_start && i + 2 < n && c[i + 1] == '`') {
            let mut j = i + 1;
            while j < n && c[j] != '`' && c[j] != '\n' {
                j += 1;
            }
            if j < n && c[j] == '`' {
                md.push_str(&sub(i, j + 1));
                i = j + 1;
                line_start = false;
                seen_output = true;
                continue;
            }
        }
        if !in_fence && ch == '\\' && i + 1 < n && c[i + 1] == '{' {
            md.push('{');
            i += 2;
            line_start = false;
            seen_output = true;
            continue;
        }
        if !in_fence && ch == '{' && i + 1 < n && c[i + 1] == '%' {
            let mut kind = Kind::Code;
            let mut start = i + 2;
            if start < n && c[start] == '=' {
                kind = Kind::Value;
                start += 1;
            } else if start < n && c[start] == '@' {
                kind = Kind::Header;
                start += 1;
            }
            let col = i - line_begin;
            let Some(end) = find_close(&c, start) else {
                let open = match kind {
                    Kind::Value => "{%=",
                    Kind::Header => "{%@",
                    _ => "{%",
                };
                return Err(fail(line, col, format!("unclosed {open}")));
            };
            let inner = sub(start, end);
            let mut eol = end + 2;
            while eol < n && matches!(c[eol], ' ' | '\t' | '\r') {
                eol += 1;
            }
            let trim = kind != Kind::Value && md.trim().is_empty() && (eol == n || c[eol] == '\n');
            if kind == Kind::Header {
                if seen_header {
                    return Err(fail(line, col, "{%@ … %} can appear only once"));
                }
                if seen_output {
                    return Err(fail(line, col, "{%@ … %} must come first (only blank lines before it)"));
                }
                if !trim {
                    return Err(fail(line, col, "{%@ … %} must be on its own lines"));
                }
                seen_header = true;
                header_open = line;
                let ls: Vec<&str> = inner.split('\n').collect();
                for (k, l) in ls.iter().enumerate() {
                    let t = l.trim();
                    if t.is_empty() {
                        continue;
                    }
                    let at = line + k as u32;
                    if t.starts_with("//") {
                        header.push((None, t.to_string()));
                        header_lines.push(at);
                        continue;
                    }
                    if !t.starts_with('@') {
                        return Err(PageIssue::new(at, 0, "header lines must be \"@key = value\""));
                    }
                    let Some(e) = t.find('=') else {
                        return Err(PageIssue::new(at, 0, format!("header line needs \"=\": {t}")));
                    };
                    header.push((Some(t[..e].trim().to_string()), t[e + 1..].trim().to_string()));
                    header_lines.push(at);
                }
                line += ls.len() as u32 - 1;
                header_close = line;
                md.clear();
                i = if eol < n { eol + 1 } else { n };
                line += 1;
                md_line = line;
                line_begin = i;
                line_start = true;
                continue;
            }
            if trim {
                md.clear();
            } else {
                flush_md(&mut md, md_line, &mut items);
            }
            seen_output = true;
            if kind == Kind::Value && inner.trim().is_empty() {
                return Err(fail(line, col, "{%= %} needs an expression"));
            }
            let s = if kind == Kind::Value { join_lines(inner.trim()) } else { inner.clone() };
            items.push(Item { kind, s, line, col: start - line_begin });
            for (k, ch) in c.iter().enumerate().take(end).skip(start) {
                if *ch == '\n' {
                    line += 1;
                    line_begin = k + 1;
                }
            }
            if trim {
                if eol < n {
                    line += 1;
                }
                i = if eol < n { eol + 1 } else { n };
                line_start = true;
                line_begin = i;
            } else {
                i = end + 2;
                line_start = false;
            }
            md_line = line;
            continue;
        }
        if ch == '\n' {
            md.push('\n');
            flush_md(&mut md, md_line, &mut items);
            line += 1;
            md_line = line;
            i += 1;
            line_start = true;
            line_begin = i;
            continue;
        }
        md.push(ch);
        i += 1;
        line_start = false;
        if !ch.is_whitespace() {
            seen_output = true;
        }
    }
    flush_md(&mut md, md_line, &mut items);
    let mut warnings = Vec::new();
    if in_fence {
        // An unclosed fence runs to the end, so any {% %} after it silently stays text.
        warnings.push(PageIssue::new(fence_line, 0, "code fence ``` is not closed; {% %} after it is printed as text"));
    }
    let mut meta = read_meta(&header, &header_lines, header_open, &mut warnings)?;
    // The page's name: the one it is saved under, from the caller (`<name>.page`).
    meta.name = file_name.map(|f| f.trim_end_matches(".page").to_string()).unwrap_or_default();

    let mut p = Printer::default();
    if seen_header {
        let mut w = "@generated_from".len();
        for (k, _) in &header {
            if let Some(k) = k.as_deref().filter(|k| *k != "@title") {
                w = w.max(k.chars().count());
            }
        }
        p.raw("/**".into(), header_open);
        for (idx, (k, v)) in header.iter().enumerate() {
            match k.as_deref() {
                Some("@title") | Some("@name") => continue,
                None => p.raw(format!(" * {v}"), header_lines[idx]),
                Some(k) => p.raw(format!(" * {} = {}", pad(k, w), v), header_lines[idx]),
            }
        }
        let from = match file_name {
            Some(f) if !f.is_empty() => f.to_string(),
            _ if !meta.name.is_empty() => format!("{}.page", meta.name),
            _ => "template.page".to_string(),
        };
        p.raw(format!(" * {} = {}", pad("@generated_from", w), from), 0);
        p.raw(" */".into(), header_close);
    }
    p.raw(format!("ACTION \"{}\" {{", esc(meta.action_title())), 0);
    p.depth = 1;
    p.raw(format!("{}let params = params();", indent(1)), 0);
    p.blank(0);
    for it in &items {
        match it.kind {
            Kind::Text => p.output(format!("print(\"{}\");", str_lit(&it.s)), it.line),
            Kind::Value => p.output(format!("print(md_escape({}));", it.s), it.line),
            _ => p.code(&it.s, it.line, it.col),
        }
    }
    p.flush();
    p.trim_trailing_blank();
    p.raw("}".into(), 0);

    let act = p.out.join("\n") + "\n";
    let mut line_map = vec![0u32];
    line_map.extend(p.map.iter().copied());
    let mut col_shift = vec![0i64];
    col_shift.extend(p.shift.iter().copied());
    Ok(CompiledPage { meta, act, line_map, col_shift, warnings })
}

fn read_meta(
    header: &[(Option<String>, String)],
    lines: &[u32],
    open: u32,
    warnings: &mut Vec<PageIssue>,
) -> Result<PageMeta, PageIssue> {
    let mut meta = PageMeta {
        name: String::new(),
        title: None,
        description: String::new(),
        timeout_sec: DEFAULT_TIMEOUT_SEC,
        params: Vec::new(),
        tags: Vec::new(),
    };
    for (idx, (key, val)) in header.iter().enumerate() {
        let at = lines[idx];
        let Some(key) = key else { continue };
        match key.as_str() {
            // The name is the one the page is saved under (from `file_name`), not a header tag.
            "@name" => warnings.push(PageIssue::new(at, 0, "@name is not used: the name is set when saving")),
            "@title" => meta.title = Some(val.clone()),
            "@description" => meta.description = val.clone(),
            "@timeout" => {
                let t: u64 = val.parse().map_err(|_| PageIssue::new(at, 0, "@timeout must be seconds"))?;
                if !(1..=MAX_TIMEOUT_SEC).contains(&t) {
                    return Err(PageIssue::new(at, 0, format!("@timeout must be 1-{MAX_TIMEOUT_SEC}")));
                }
                meta.timeout_sec = t;
            }
            "@param" => {
                let p = PageParam::parse(val).map_err(|e| PageIssue::new(at, 0, e))?;
                if meta.params.iter().any(|q| q.name == p.name) {
                    return Err(PageIssue::new(at, 0, format!("@param {} is defined twice", p.name)));
                }
                meta.params.push(p);
            }
            "@tags" => {
                let mut all = meta.tags.clone();
                let parsed = super::tags::parse(val).map_err(|e| PageIssue::new(at, 0, format!("@tags: {e}")))?;
                all.extend(parsed);
                meta.tags = super::tags::normalize(&all).map_err(|e| PageIssue::new(at, 0, format!("@tags: {e}")))?;
            }
            other => warnings.push(PageIssue::new(at, 0, format!("unknown header key {other}"))),
        }
    }
    let _ = open;
    Ok(meta)
}

/// Writes the generated script line by line: output statements one line per template line, code
/// indented by brace depth.
#[derive(Default)]
struct Printer {
    out: Vec<String>,
    map: Vec<u32>,
    shift: Vec<i64>,
    depth: usize,
    cur: Option<(String, u32)>,
    in_text_block: bool,
    blank_next: bool,
    text_shift: i64,
}

impl Printer {
    fn add(&mut self, s: String, line: u32, shift: i64) {
        self.out.push(s);
        self.map.push(line);
        self.shift.push(shift);
    }
    fn raw(&mut self, s: String, line: u32) {
        self.flush();
        self.add(s, line, 0);
    }
    fn blank(&mut self, line: u32) {
        self.flush();
        if self.out.last().is_none_or(|l| l.is_empty() || l.ends_with('{')) {
            return;
        }
        self.add(String::new(), line, 0);
    }
    fn output(&mut self, s: String, line: u32) {
        if let Some((cur, l)) = &mut self.cur {
            if *l == line {
                cur.push(' ');
                cur.push_str(&s);
                return;
            }
        }
        self.flush();
        if self.blank_next {
            self.blank(0);
            self.blank_next = false;
        }
        self.cur = Some((format!("{}{}", indent(self.depth), s), line));
    }
    fn flush(&mut self) {
        if let Some((s, l)) = self.cur.take() {
            self.add(s, l, 0);
        }
    }
    fn trim_trailing_blank(&mut self) {
        while self.out.last().is_some_and(|l| l.is_empty()) {
            self.out.pop();
            self.map.pop();
            self.shift.pop();
        }
    }

    fn code(&mut self, s: &str, line: u32, first_col: usize) {
        self.flush();
        // Output after a multi-line code block gets a blank line before it.
        self.blank_next = s.trim().contains('\n');
        let ls: Vec<&str> = s.split('\n').collect();
        for (k, raw) in ls.iter().enumerate() {
            let at = line + k as u32;
            if self.in_text_block {
                // Inner and closing lines move by as much as the opening line (the common indent
                // is stripped from the value, so the value stays the same).
                let shifted = shift_line(raw, self.text_shift);
                self.add(shifted, at, -self.text_shift);
                self.in_text_block = count_triple_quotes(raw).is_multiple_of(2);
                continue;
            }
            let whole = raw.trim();
            if whole.is_empty() {
                if k > 0 && k < ls.len() - 1 {
                    self.blank(at);
                }
                continue;
            }
            let wc: Vec<char> = whole.chars().collect();
            // Column where this line's content starts in the template (the first line counts from `{%`).
            let lead_chars = raw.chars().take_while(|ch| ch.is_whitespace()).count();
            let orig_lead = lead_chars as i64 + if k == 0 { first_col as i64 } else { 0 };
            for (a, b) in split_blocks(&wc) {
                let piece: String = wc[a..b].iter().collect();
                let t = piece.trim();
                let piece_lead = piece.chars().count() - piece.trim_start().chars().count();
                let (lead_close, net) = braces(t);
                let ind = indent(self.depth.saturating_sub(lead_close));
                let shift = orig_lead + a as i64 + piece_lead as i64 - ind.len() as i64;
                self.add(format!("{ind}{t}"), at, shift);
                self.depth = (self.depth as i64 + net).max(1) as usize;
                if count_triple_quotes(t) % 2 == 1 {
                    self.in_text_block = true;
                    self.text_shift = ind.len() as i64 - leading(raw) as i64;
                }
            }
        }
    }
}

/// A line that opens two or more blocks (`for r in all { if !r.active {`) or only closes two or
/// more (`} }`) is split one block per piece. Braces inside parentheses or strings ({} values) are
/// left alone. Returns `[start, end)` pieces.
fn split_blocks(t: &[char]) -> Vec<(usize, usize)> {
    let whole = vec![(0, t.len())];
    let mut stack: Vec<Option<usize>> = Vec::new();
    let mut paren = 0i32;
    let mut only_closes = true;
    let mut k = 0;
    while k < t.len() {
        let ch = t[k];
        if ch == '"' {
            if starts_with(t, k, "\"\"\"") {
                return whole;
            }
            k += 1;
            while k < t.len() && t[k] != '"' {
                if t[k] == '\\' {
                    k += 1;
                }
                k += 1;
            }
            only_closes = false;
            k += 1;
            continue;
        }
        if ch == '/' && k + 1 < t.len() && (t[k + 1] == '/' || t[k + 1] == '*') {
            return whole;
        }
        match ch {
            '(' | '[' => paren += 1,
            ')' | ']' => paren -= 1,
            '{' => stack.push((paren == 0).then_some(k)),
            '}' => {
                stack.pop();
            }
            _ => {}
        }
        if ch != '}' && !ch.is_whitespace() {
            only_closes = false;
        }
        k += 1;
    }
    if only_closes {
        let r: Vec<(usize, usize)> =
            t.iter().enumerate().filter(|(_, ch)| **ch == '}').map(|(k, _)| (k, k + 1)).collect();
        return if r.len() < 2 { whole } else { r };
    }
    let opens: Vec<usize> = stack.into_iter().flatten().collect();
    if opens.len() < 2 || t.last() != Some(&'{') {
        return whole;
    }
    let mut r = Vec::new();
    let mut from = 0;
    for v in opens {
        r.push((from, v + 1));
        from = v + 1;
    }
    r
}

/// Braces outside strings and comments: (leading `}` count, `{` minus `}`).
fn braces(t: &str) -> (usize, i64) {
    let c: Vec<char> = t.chars().collect();
    let (mut lead, mut net, mut leading) = (0usize, 0i64, true);
    let mut k = 0;
    while k < c.len() {
        let ch = c[k];
        if ch == '"' {
            if starts_with(&c, k, "\"\"\"") {
                match find_from(&c, k + 3, "\"\"\"") {
                    Some(j) => {
                        k = j + 3;
                        leading = false;
                        continue;
                    }
                    None => break,
                }
            }
            k += 1;
            while k < c.len() && c[k] != '"' {
                if c[k] == '\\' {
                    k += 1;
                }
                k += 1;
            }
            leading = false;
            k += 1;
            continue;
        }
        if ch == '/' && k + 1 < c.len() && c[k + 1] == '/' {
            break;
        }
        if ch == '/' && k + 1 < c.len() && c[k + 1] == '*' {
            match find_from(&c, k + 2, "*/") {
                Some(j) => {
                    k = j + 2;
                    continue;
                }
                None => break,
            }
        }
        if ch == '{' {
            net += 1;
            leading = false;
        } else if ch == '}' {
            net -= 1;
            if leading {
                lead += 1;
            }
        } else if !ch.is_whitespace() {
            leading = false;
        }
        k += 1;
    }
    (lead, net)
}

/// Finds `%}` outside strings, text blocks and comments.
fn find_close(s: &[char], mut i: usize) -> Option<usize> {
    let n = s.len();
    while i < n {
        let ch = s[i];
        if ch == '"' {
            if starts_with(s, i, "\"\"\"") {
                i = find_from(s, i + 3, "\"\"\"")? + 3;
                continue;
            }
            i += 1;
            while i < n && s[i] != '"' {
                if s[i] == '\\' {
                    i += 1;
                }
                i += 1;
            }
            i += 1;
            continue;
        }
        if ch == '/' && i + 1 < n && s[i + 1] == '/' {
            while i < n && s[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if ch == '/' && i + 1 < n && s[i + 1] == '*' {
            i = find_from(s, i + 2, "*/")? + 2;
            continue;
        }
        if ch == '%' && i + 1 < n && s[i + 1] == '}' {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn starts_with(s: &[char], at: usize, pat: &str) -> bool {
    let p: Vec<char> = pat.chars().collect();
    at + p.len() <= s.len() && s[at..at + p.len()] == p[..]
}

fn find_from(s: &[char], from: usize, pat: &str) -> Option<usize> {
    (from..s.len()).find(|&k| starts_with(s, k, pat))
}

fn flush_md(md: &mut String, line: u32, items: &mut Vec<Item>) {
    if md.is_empty() {
        return;
    }
    items.push(Item { kind: Kind::Text, s: std::mem::take(md), line, col: 0 });
}

/// `{%= %}` over several lines becomes one line.
fn join_lines(s: &str) -> String {
    if !s.contains('\n') {
        return s.to_string();
    }
    s.split('\n').map(str::trim).collect::<Vec<_>>().join(" ")
}

fn leading(s: &str) -> usize {
    s.chars().take_while(|c| *c == ' ' || *c == '\t').count()
}

fn shift_line(s: &str, by: i64) -> String {
    if s.trim().is_empty() {
        return String::new();
    }
    if by >= 0 {
        return " ".repeat(by as usize) + s;
    }
    let drop = ((-by) as usize).min(leading(s));
    s.chars().skip(drop).collect()
}

fn count_triple_quotes(s: &str) -> usize {
    s.matches("\"\"\"").count()
}

fn indent(d: usize) -> String {
    "    ".repeat(d)
}

fn pad(s: &str, w: usize) -> String {
    format!("{s}{}", " ".repeat(w.saturating_sub(s.chars().count())))
}

fn esc(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Text -> the inside of a script string literal.
pub(crate) fn str_lit(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\r' => {}
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEAD: &str = "{%@\n  @description = Disk use per mount\n  @title = Disk \"Review\"\n  @param = oid: host, required, \"Target host\"\n  @param = warn: number = 80, min 50, max 99\n%}\n";

    fn act(src: &str) -> String {
        compile(src, None).unwrap().act
    }

    #[test]
    fn header_becomes_book_header_and_action_title() {
        let p = compile(&format!("{HEAD}# hi\n"), Some("disk_review.page")).unwrap();
        assert_eq!(p.meta.name, "disk_review");
        assert_eq!(p.meta.action_title(), "Disk \"Review\"");
        assert_eq!(p.meta.params.len(), 2);
        assert!(
            p.act.starts_with("/**\n * @description    = Disk use per mount\n * @param          = oid: host"),
            "{}",
            p.act
        );
        assert!(
            p.act.contains(" * @generated_from = disk_review.page\n */\nACTION \"Disk \\\"Review\\\"\" {\n    let params = params();\n"),
            "{}",
            p.act
        );
        assert!(!p.act.contains("@title"));
        // No @name: the page is named by what it is saved as; a leftover one only warns.
        let script = crate::parse(&p.act).unwrap();
        assert_eq!(script.header().tag("name"), None);
        let w = compile("{%@\n @name = old\n @title = T\n%}\nhi\n", Some("new_name.page")).unwrap();
        assert_eq!(w.meta.name, "new_name");
        assert_eq!(w.warnings[0].message, "@name is not used: the name is set when saving");
        assert!(!w.act.contains("@name"));
    }

    #[test]
    fn tags_are_read_from_the_header() {
        let p = compile("{%@\n  @tags = Host, ai\n  @tags = ai, cpu\n%}\n# hi\n", None).unwrap();
        assert_eq!(p.meta.tags, vec!["host", "ai", "cpu"]);
        assert!(p.warnings.is_empty(), "{:?}", p.warnings);
        assert!(compile(&format!("{HEAD}# hi\n"), None).unwrap().meta.tags.is_empty());
        let e = compile("{%@\n  @tags = no spaces\n%}\n", None).unwrap_err();
        assert!(e.message.contains("@tags"), "{}", e.message);
    }

    #[test]
    fn code_only_lines_do_not_print_newlines() {
        let a = act(&format!("{HEAD}| a |\n|---|\n{{% for r in [1, 2] {{ %}}\n| {{%= r %}} |\n{{% }} %}}\nend\n"));
        assert!(
            a.contains(
                "    print(\"| a |\\n\");\n    print(\"|---|\\n\");\n    for r in [1, 2] {\n        print(\"| \"); print(md_escape(r)); print(\" |\\n\");\n    }\n    print(\"end\\n\");\n"
            ),
            "{a}"
        );
    }

    #[test]
    fn reindents_and_splits_blocks() {
        let a = act(&format!(
            "{HEAD}{{%\nlet n = 0;\n      for r in [1] {{ if r > 0 {{ n = n + 1; }} }}\n%}}\n{{% for r in [1] {{ if r > 0 {{ %}}\nx\n{{% }} }} %}}\n"
        ));
        assert!(a.contains("    let n = 0;\n    for r in [1] { if r > 0 { n = n + 1; } }\n"), "{a}");
        assert!(
            a.contains("    for r in [1] {\n        if r > 0 {\n            print(\"x\\n\");\n        }\n    }\n"),
            "{a}"
        );
    }

    #[test]
    fn text_block_value_survives_reindent() {
        let a = act(&format!("{HEAD}{{%\nlet q = \"\"\"\n    A\n      B\n    \"\"\";\n%}}\n{{%= q %}}\n"));
        let start = a.find("\"\"\"").unwrap();
        let end = a[start + 3..].find("\"\"\"").unwrap() + start + 6;
        assert_eq!(crate::parser::unquote_text_block(&a[start..end]).unwrap(), "A\n  B\n");
    }

    #[test]
    fn line_map_points_back_to_the_template() {
        let p = compile(&format!("{HEAD}{{%\nlet a = 1;\nlet b = 2;\n%}}\n# t\n"), None).unwrap();
        for (k, l) in p.act.split('\n').enumerate() {
            if l.contains("let b = 2;") {
                assert_eq!(p.line_of(k + 1), 9);
                let at = p.to_page(k as u32 + 1, l.find("let").unwrap() as u32 + 1, "x");
                assert_eq!((at.line, at.col), (9, 1));
            }
            if l.contains("# t") {
                assert_eq!(p.line_of(k + 1), 11);
            }
        }
    }

    #[test]
    fn inline_code_and_fences_are_left_alone() {
        let a = act(&format!("{HEAD}`{{%= x %}}` and \\{{% y\n```\n{{% not code %}}\n```\n"));
        assert!(a.contains("print(\"`{%= x %}` and {% y\\n\");"), "{a}");
        assert!(a.contains("print(\"{% not code %}\\n\");"), "{a}");
    }

    #[test]
    fn errors_carry_template_lines() {
        let e = compile(&format!("{HEAD}a\n\n  {{% let x = 1;\n"), None).unwrap_err();
        assert_eq!((e.line, e.col), (9, 3));
        let e = compile(&format!("# t\n{HEAD}"), None).unwrap_err();
        assert!(e.message.contains("must come first"));
        assert!(compile("{%@\n @title = x\n%}\n", None).is_ok(), "no @name needed");
        let e = compile("{%@\n @param = w: number = 5, min 10\n%}\n", None).unwrap_err();
        assert_eq!(e.line, 2);
    }

    #[test]
    fn close_marker_inside_strings_and_comments() {
        let a = act(&format!("{HEAD}{{% let s = \"%}}\"; // %}}\n /* %}} */ %}}{{%= s %}}\n"));
        assert!(a.contains("let s = \"%}\"; // %}"), "{a}");
        assert!(a.contains("print(md_escape(s));"), "{a}");
    }
}
