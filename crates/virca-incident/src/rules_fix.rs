// SPDX-License-Identifier: AGPL-3.0-only

//! Validate incident rules with the same parser as saving ([`crate::rules::parse`]) and fix their
//! format. Validate puts every rule into one shape: `- name:` / `when:` / `do:` (a list, each action
//! under it), 2-space indentation, keys in the order name, when, do, continue. It also fixes what can
//! be fixed mechanically: tabs, wrong indentation, a bare action line at the top level (moved into
//! the previous rule's `do:`, or wrapped in a new rule), `do` given as a map, a missing `when:` or
//! `name`, and misspelled keys with a close match (`run-as`, `runas` -> `run_as`, `flows` ->
//! `flow`). The fixed text comes back as `fixed_yaml` with a line-numbered list of `fixes`; nothing
//! is saved here. Full-line comments are kept above their rule; inline comments cannot be kept.
//! Text over several lines (a guide) is written as a `|` block.
//! What cannot be fixed comes back as line-numbered errors, and rules that can never match (after
//! a catch-all `when: {}` without `continue: true`) as warnings.

use serde::Serialize;
use serde_yaml::{Mapping, Value};

use crate::rules::{parse, Rule};

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Problem {
    /// 1-based line in the YAML it refers to (`fixed_yaml` when there is one); 0 when unknown.
    pub line: usize,
    pub msg: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    /// The YAML as given is valid.
    pub ok: bool,
    pub errors: Vec<Problem>,
    pub warnings: Vec<Problem>,
    /// The text in the fixed format, when it differs from the input (errors and warnings refer to it).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fixed_yaml: Option<String>,
    /// What the fix changed: the line in the input and a short reason.
    pub fixes: Vec<Problem>,
}

const RULE_KEYS: &[&str] = &["name", "when", "do", "continue"];
const ACTION_KEYS: &[&str] = &["notify", "record", "flow", "ai"];
const WHEN_KEYS: &[&str] =
    &["source", "name", "host", "group", "service", "status", "labels", "severity", "count", "time"];
const FLOW_KEYS: &[&str] = &["name", "run_as", "params"];
const AI_KEYS: &[&str] = &["guide", "run_as"];
const NOTIFY_KEYS: &[&str] = &["to", "level"];

/// Words people use for a key, and the key they mean.
const ALIASES: &[(&str, &str)] = &[
    ("runas", "run_as"),
    ("run", "run_as"),
    ("flows", "flow"),
    ("actionflow", "flow"),
    ("actions", "do"),
    ("then", "do"),
    ("if", "when"),
    ("conditions", "when"),
    ("notification", "notify"),
];

/// Validate `yaml` and return it in the fixed format (when that differs) with what changed.
pub fn check(yaml: &str) -> Report {
    let mut fixes: Vec<Problem> = Vec::new();
    let mut text = yaml.to_string();

    let tab_line = text.lines().position(|l| l.chars().take_while(|c| c.is_whitespace()).any(|c| c == '\t'));
    if let Some(i) = tab_line {
        text = text
            .lines()
            .map(|l| {
                let lead: String = l.chars().take_while(|c| c.is_whitespace()).collect();
                format!("{}{}", lead.replace('\t', "  "), &l[lead.len()..])
            })
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";
        fixes.push(Problem { line: i + 1, msg: "tabs in the indentation replaced with spaces".into() });
    }

    let mut value = serde_yaml::from_str::<Value>(&text).ok();
    if value.is_none() {
        let re = reindent(&text);
        if let Ok(v) = serde_yaml::from_str::<Value>(&re) {
            let first = text.lines().zip(re.lines()).position(|(a, b)| a != b).map(|i| i + 1).unwrap_or(0);
            text = re;
            value = Some(v);
            fixes.push(Problem { line: first, msg: "indentation fixed".into() });
        }
    }
    let Some(v) = value else {
        return Report { ok: false, errors: errors_of(yaml), warnings: vec![], fixed_yaml: None, fixes: vec![] };
    };
    // Nothing to put into the format: no rules (empty, or only comments), or not a list of rules at all.
    if !matches!(v, Value::Sequence(_) | Value::Mapping(_)) {
        let errors = errors_of(yaml);
        return Report { ok: errors.is_empty(), errors, warnings: vec![], fixed_yaml: None, fixes: vec![] };
    }
    let items = item_lines(&text);
    let (fixed, origin) = fix_value(v, &items, &mut fixes);
    let comments = comment_blocks(&text);
    let mut out = emit(&fixed, &comments, &origin);
    if comments.inline {
        fixes.push(Problem {
            line: comments.inline_line,
            msg: "inline comments (after a value) cannot be kept; Undo brings them back".into(),
        });
    }
    let ok = parse(yaml).is_ok();
    if out.trim_end() == yaml.trim_end() {
        return Report { ok, errors: errors_of(yaml), warnings: unreachable(yaml), fixed_yaml: None, fixes: vec![] };
    }
    if !out.ends_with('\n') {
        out.push('\n');
    }
    if fixes.iter().all(|f| f.msg.starts_with("inline comments")) {
        fixes.insert(
            0,
            Problem {
                line: 1,
                msg:
                    "format: 2-space indentation, actions listed under do:, keys in the order name, when, do, continue"
                        .into(),
            },
        );
    }
    let errors = errors_of(&out);
    let warnings = if errors.is_empty() { unreachable(&out) } else { vec![] };
    Report { ok, errors, warnings, fixed_yaml: Some(out), fixes }
}

/// The 1-based line of each top-level item (`-` at column 0).
fn item_lines(text: &str) -> Vec<usize> {
    text.lines().enumerate().filter(|(_, l)| l.starts_with('-')).map(|(i, _)| i + 1).collect()
}

/// Full-line comments: those before the first item, and per item those inside or right above it.
struct Comments {
    header: Vec<String>,
    per_item: Vec<Vec<String>>,
    inline: bool,
    inline_line: usize,
}

fn comment_blocks(text: &str) -> Comments {
    let mut c = Comments { header: vec![], per_item: vec![], inline: false, inline_line: 0 };
    let mut pending: Vec<String> = Vec::new();
    let mut in_item = false;
    // Inside a block scalar (`guide: |`): the column its text is indented past. A `#` there is text.
    let mut block: Option<usize> = None;
    for (i, l) in text.lines().enumerate() {
        let t = l.trim_start();
        if let Some(at) = block {
            if t.is_empty() || l.len() - t.len() > at {
                continue;
            }
            block = None;
        }
        if t.starts_with('#') {
            pending.push(t.to_string());
            continue;
        }
        if l.starts_with('-') {
            c.per_item.push(std::mem::take(&mut pending));
            in_item = true;
        } else if !pending.is_empty() {
            match (in_item, c.per_item.last_mut()) {
                (true, Some(last)) => last.append(&mut pending),
                _ => c.header.append(&mut pending),
            }
        }
        if !c.inline && has_inline_comment(t) {
            c.inline = true;
            c.inline_line = i + 1;
        }
        block = block_scalar(l);
    }
    match c.per_item.last_mut() {
        Some(last) => last.append(&mut pending),
        None => c.header.append(&mut pending),
    }
    c
}

/// When `line` starts a block scalar (`key: |`, `- >-`): the column its text is indented past.
fn block_scalar(line: &str) -> Option<usize> {
    let head = line.split(" #").next().unwrap_or(line).trim_end();
    let (before, header) = head.rsplit_once(' ')?;
    let marks = header.strip_prefix(['|', '>'])?;
    let before = before.trim_end();
    if !marks.chars().all(|c| matches!(c, '+' | '-' | '1'..='9')) || !before.ends_with([':', '-']) {
        return None;
    }
    let mut rest = before.trim_start();
    while let Some(r) = rest.strip_prefix("- ") {
        rest = r.trim_start();
    }
    Some(before.len() - rest.len())
}

/// A ` #` outside quotes.
fn has_inline_comment(line: &str) -> bool {
    let (mut sq, mut dq, mut prev) = (false, false, ' ');
    for ch in line.chars() {
        match ch {
            '\'' if !dq => sq = !sq,
            '"' if !sq => dq = !dq,
            '#' if !sq && !dq && prev.is_whitespace() => return true,
            _ => {}
        }
        prev = ch;
    }
    false
}

/// The rules in the fixed format; `origin[i]` is the output rule the i-th input item went into.
fn emit(v: &Value, comments: &Comments, origin: &[usize]) -> String {
    let mut out = String::new();
    for c in &comments.header {
        out.push_str(c);
        out.push('\n');
    }
    let Some(rules) = v.as_sequence() else { return serde_yaml::to_string(v).unwrap_or_default() };
    for (ri, r) in rules.iter().enumerate() {
        for (ii, _) in origin.iter().enumerate().filter(|(_, o)| **o == ri) {
            for c in comments.per_item.get(ii).into_iter().flatten() {
                out.push_str(c);
                out.push('\n');
            }
        }
        let Some(m) = r.as_mapping() else {
            out.push_str(&format!("- {}\n", flow(r)));
            continue;
        };
        let mut first = true;
        let mut line = |k: &str, rest: String, out: &mut String| {
            out.push_str(if first { "- " } else { "  " });
            first = false;
            out.push_str(k);
            out.push_str(&rest);
            out.push('\n');
        };
        let mut keys: Vec<&Value> = m.keys().collect();
        let rank =
            |k: &Value| k.as_str().and_then(|k| RULE_KEYS.iter().position(|r| *r == k)).unwrap_or(RULE_KEYS.len());
        keys.sort_by_key(|k| rank(k));
        for k in keys {
            let ks = k.as_str().map(str::to_string).unwrap_or_else(|| flow(k));
            let val = &m[k];
            match (ks.as_str(), val) {
                ("when", Value::Mapping(w)) if !w.is_empty() => {
                    line("when:", String::new(), &mut out);
                    for (wk, wv) in w {
                        out.push_str(&format!("    {}: {}\n", flow(wk), flow(wv)));
                    }
                }
                ("do", Value::Sequence(list)) => {
                    line("do:", String::new(), &mut out);
                    for a in list {
                        out.push_str(&format!("    - {}\n", action(a)));
                    }
                }
                _ => line(&format!("{ks}:"), format!(" {}", flow(val)), &mut out),
            }
        }
    }
    out
}

/// One action as `kind: {...}` (a null value as `{}`), or with a key per line when a value is text
/// over several lines, so that the text stays readable as a `|` block.
fn action(a: &Value) -> String {
    match a.as_mapping() {
        Some(m) if m.len() == 1 => {
            let (k, v) = m.iter().next().expect("one entry");
            if let Some(inner) = v.as_mapping().filter(|i| i.values().any(|v| literal(v).is_some())) {
                let mut out = format!("{}:", flow(k));
                for (ik, iv) in inner {
                    let iv = literal(iv).unwrap_or_else(|| flow(iv));
                    out.push_str(&format!("\n        {}: {iv}", flow(ik)));
                }
                return out;
            }
            let v = if v.is_null() { "{}".to_string() } else { flow(v) };
            format!("{}: {v}", flow(k))
        }
        _ => flow(a),
    }
}

/// Text over several lines as a `|` block under a key of an action; None when it is not such text or
/// a block would not read back as the same string (then it is quoted).
fn literal(v: &Value) -> Option<String> {
    let s = v.as_str()?;
    let body = s.strip_suffix('\n').unwrap_or(s);
    let odd = |c: char| (c.is_control() && c != '\n') || matches!(c, '\u{2028}' | '\u{2029}' | '\u{feff}');
    if !s.contains('\n')
        || body.is_empty()
        || body.starts_with(char::is_whitespace)
        || body.ends_with(char::is_whitespace)
        || body.contains(odd)
    {
        return None;
    }
    let mut out = String::from(if body.len() < s.len() { "|" } else { "|-" });
    for l in body.split('\n') {
        out.push('\n');
        if !l.is_empty() {
            out.push_str("          ");
            out.push_str(l);
        }
    }
    Some(out)
}

/// A value in YAML flow style, on one line.
fn flow(v: &Value) -> String {
    match v {
        Value::Null => "null".into(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => scalar(s),
        Value::Sequence(l) => format!("[{}]", l.iter().map(flow).collect::<Vec<_>>().join(", ")),
        Value::Mapping(m) => {
            format!("{{{}}}", m.iter().map(|(k, v)| format!("{}: {}", flow(k), flow(v))).collect::<Vec<_>>().join(", "))
        }
        Value::Tagged(t) => flow(&t.value),
    }
}

/// A string plain when that reads back as the same string inside flow style, else double-quoted.
fn scalar(s: &str) -> String {
    let safe_start = s.chars().next().is_some_and(|c| c.is_ascii_alphanumeric() || "_./".contains(c));
    let safe = safe_start
        && !s.ends_with([' ', ':'])
        && !s.contains(": ")
        && !s.contains(" #")
        && !s.contains([',', '[', ']', '{', '}', '"', '\'', '\n'])
        && serde_yaml::from_str::<Value>(s).ok() == Some(Value::String(s.to_string()));
    if safe {
        s.to_string()
    } else {
        serde_json::to_string(s).unwrap_or_default()
    }
}

/// Errors from the save parser, with the line they point at.
fn errors_of(yaml: &str) -> Vec<Problem> {
    match parse(yaml) {
        Ok(_) => vec![],
        Err(msg) => vec![Problem { line: line_of_error(yaml, &msg), msg }],
    }
}

fn line_of_error(yaml: &str, msg: &str) -> usize {
    // serde_yaml: "... at line 3 column 5".
    if let Some(i) = msg.find("at line ") {
        let n: String = msg[i + 8..].chars().take_while(|c| c.is_ascii_digit()).collect();
        if let Ok(n) = n.parse() {
            return n;
        }
    }
    // Rule checks: "<rule name>: ...".
    msg.split_once(": ").map(|(name, _)| line_of_rule(yaml, name)).unwrap_or(0)
}

/// The line of `name: <rule>` in the YAML (0 when not found).
fn line_of_rule(yaml: &str, name: &str) -> usize {
    yaml.lines()
        .position(|l| {
            let t = l.trim_start().trim_start_matches("- ").trim();
            t.strip_prefix("name:").is_some_and(|v| v.trim().trim_matches(|c| c == '"' || c == '\'') == name)
        })
        .map(|i| i + 1)
        .unwrap_or(0)
}

/// Rules that can never match: they come after a catch-all `when: {}` rule without `continue`.
fn unreachable(yaml: &str) -> Vec<Problem> {
    let Ok(rules) = parse(yaml) else { return vec![] };
    let catch_all = |r: &Rule| serde_json::to_value(&r.when).is_ok_and(|v| v.as_object().is_some_and(|m| m.is_empty()));
    let Some(i) = rules.iter().position(|r| catch_all(r) && !r.cont) else { return vec![] };
    let first = &rules[i].name;
    rules[i + 1..]
        .iter()
        .map(|r| Problem {
            line: line_of_rule(yaml, &r.name),
            msg: format!(
                "{}: can never match: the catch-all rule {first} (when: {{}}) comes first without continue: true",
                r.name
            ),
        })
        .collect()
}

/// A key as one of `allowed`: itself, an alias, or the one allowed key within a few edits. Only one
/// edit for a condition: `node` is two from `name`, and a guess there changes what the rule matches.
fn close(key: &str, allowed: &[&'static str]) -> Option<&'static str> {
    let norm = key.trim().to_ascii_lowercase().replace(['-', ' '], "_");
    let pick = |k: &str| allowed.iter().copied().find(|a| *a == k);
    if let Some(a) = pick(&norm) {
        return Some(a);
    }
    if let Some((_, to)) = ALIASES.iter().find(|(from, _)| *from == norm.replace('_', "")) {
        if let Some(a) = pick(to) {
            return Some(a);
        }
    }
    let edits = if allowed == WHEN_KEYS { 1 } else { 2 };
    let near: Vec<&'static str> =
        allowed.iter().copied().filter(|a| norm.len() >= 2 && distance(&norm, a) <= edits).collect();
    match near.as_slice() {
        [one] => Some(one),
        _ => None,
    }
}

fn distance(a: &str, b: &str) -> usize {
    let b: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.chars().enumerate() {
        let mut cur = vec![i + 1];
        for (j, cb) in b.iter().enumerate() {
            cur.push((prev[j] + usize::from(ca != *cb)).min(prev[j + 1] + 1).min(cur[j] + 1));
        }
        prev = cur;
    }
    prev[b.len()]
}

fn key_str(k: &Value) -> Option<&str> {
    k.as_str()
}

/// Renames the keys of `m` that are close to one of `allowed`.
fn rename_keys(m: &mut Mapping, allowed: &[&'static str], line: usize, fixes: &mut Vec<Problem>) {
    let keys: Vec<Value> = m.keys().cloned().collect();
    for k in keys {
        let Some(ks) = key_str(&k) else { continue };
        if allowed.contains(&ks) {
            continue;
        }
        if let Some(to) = close(ks, allowed) {
            if !m.contains_key(to) {
                let v = m.remove(&k).unwrap_or(Value::Null);
                m.insert(Value::from(to), v);
                fixes.push(Problem { line, msg: format!("{ks} renamed to {to}") });
            }
        }
    }
}

fn is_action(m: &Mapping) -> bool {
    m.keys().filter_map(key_str).any(|k| ACTION_KEYS.contains(&k)) && !m.contains_key("do") && !m.contains_key("when")
}

fn fix_action(item: &mut Value, line: usize, fixes: &mut Vec<Problem>) {
    let Some(m) = item.as_mapping_mut() else { return };
    rename_keys(m, ACTION_KEYS, line, fixes);
    for (kind, allowed) in [("flow", FLOW_KEYS), ("ai", AI_KEYS), ("notify", NOTIFY_KEYS)] {
        if let Some(inner) = m.get_mut(kind).and_then(Value::as_mapping_mut) {
            rename_keys(inner, allowed, line, fixes);
        }
    }
}

fn unique_name(taken: &[String], base: &str) -> String {
    (1..).map(|i| format!("{base}-{i}")).find(|n| !taken.contains(n)).unwrap_or_else(|| base.into())
}

fn names_in(list: &[Value]) -> Vec<String> {
    list.iter().filter_map(|v| v.get("name").and_then(Value::as_str)).map(str::to_string).collect()
}

/// Fixes the structure; returns the rules and, per input item, the output rule it went into.
fn fix_value(v: Value, item_lines: &[usize], fixes: &mut Vec<Problem>) -> (Value, Vec<usize>) {
    let items = match v {
        Value::Sequence(s) => s,
        Value::Mapping(m) => {
            fixes.push(Problem { line: 1, msg: "the rule was not in a list: made it the first item".into() });
            vec![Value::Mapping(m)]
        }
        other => return (other, vec![]),
    };
    let mut out: Vec<Value> = Vec::new();
    let mut origin = Vec::new();
    for (i, mut item) in items.into_iter().enumerate() {
        let line = item_lines.get(i).copied().unwrap_or(0);
        let Some(m) = item.as_mapping_mut() else {
            origin.push(out.len());
            out.push(item);
            continue;
        };
        let mut all: Vec<&'static str> = RULE_KEYS.to_vec();
        all.extend_from_slice(ACTION_KEYS);
        rename_keys(m, &all, line, fixes);
        if is_action(m) {
            let kind = m.keys().filter_map(key_str).find(|k| ACTION_KEYS.contains(k)).unwrap_or("action").to_string();
            let mut action = item;
            fix_action(&mut action, line, fixes);
            match out.iter().rposition(|r| r.get("do").is_some()) {
                Some(at) => {
                    let prev = &mut out[at];
                    let pname = prev.get("name").and_then(Value::as_str).unwrap_or("the previous rule").to_string();
                    if let Some(d) = prev.get_mut("do") {
                        if let Value::Sequence(s) = d {
                            s.push(action);
                        } else {
                            *d = Value::Sequence(vec![d.clone(), action]);
                        }
                    }
                    origin.push(at);
                    fixes.push(Problem {
                        line,
                        msg: format!("the bare {kind} action moved into the do of rule {pname}"),
                    });
                }
                None => {
                    let name = unique_name(&names_in(&out), &kind);
                    let mut rule = Mapping::new();
                    rule.insert("name".into(), Value::from(name.clone()));
                    rule.insert("when".into(), Value::Mapping(Mapping::new()));
                    rule.insert("do".into(), Value::Sequence(vec![action]));
                    fixes.push(Problem { line, msg: format!("the bare {kind} action wrapped in a new rule {name}") });
                    origin.push(out.len());
                    out.push(Value::Mapping(rule));
                }
            }
            continue;
        }
        if !m.contains_key("name") {
            let name = unique_name(&names_in(&out), "rule");
            m.insert("name".into(), Value::from(name.clone()));
            fixes.push(Problem { line, msg: format!("missing name: named {name}") });
        }
        match m.get_mut("when") {
            None | Some(Value::Null) => {
                m.insert("when".into(), Value::Mapping(Mapping::new()));
                fixes.push(Problem { line, msg: "missing when: added when: {} (matches every incident)".into() });
            }
            Some(Value::Mapping(w)) => rename_keys(w, WHEN_KEYS, line, fixes),
            _ => {}
        }
        if let Some(Value::Mapping(d)) = m.get("do").cloned() {
            let list: Vec<Value> = d
                .into_iter()
                .map(|(k, v)| {
                    let mut one = Mapping::new();
                    one.insert(k, v);
                    Value::Mapping(one)
                })
                .collect();
            m.insert("do".into(), Value::Sequence(list));
            fixes.push(Problem { line, msg: "do was a map: made it a list of actions".into() });
        }
        if let Some(Value::Sequence(list)) = m.get_mut("do") {
            for a in list.iter_mut() {
                fix_action(a, line, fixes);
            }
        }
        origin.push(out.len());
        out.push(item);
    }
    (Value::Sequence(out), origin)
}

#[derive(Clone, Copy, PartialEq)]
enum Ctx {
    Top,
    Rule,
    When,
    Do,
    DoItem,
}

/// Re-indents rules by what each line is: `- name:` at column 0, `when:` / `do:` / `continue:` at 2,
/// action items at 4, and everything under them kept relative to its block.
fn reindent(text: &str) -> String {
    let mut out = Vec::new();
    let mut ctx = Ctx::Top;
    let mut block_orig: Option<usize> = None;
    for line in text.lines() {
        let t = line.trim_start();
        if t.is_empty() || t.starts_with('#') {
            out.push(line.to_string());
            continue;
        }
        let ind = line.len() - t.len();
        let item_key =
            |s: &str| s.trim_start_matches('-').trim_start().split(':').next().unwrap_or("").trim().to_string();
        let (col, next) = if t.starts_with("- ") {
            let k = item_key(t);
            if k == "name" || (!ACTION_KEYS.contains(&k.as_str()) && ctx == Ctx::Top) {
                (0, Ctx::Rule)
            } else if ACTION_KEYS.contains(&k.as_str()) && matches!(ctx, Ctx::Do | Ctx::DoItem) {
                block_orig = None;
                (4, Ctx::DoItem)
            } else if ACTION_KEYS.contains(&k.as_str()) && ctx == Ctx::Top {
                (0, Ctx::Top)
            } else {
                let base = block_orig.get_or_insert(ind);
                (6 + ind.saturating_sub(*base), ctx)
            }
        } else {
            let k = t.split(':').next().unwrap_or("").trim();
            let rule_key = matches!(k, "when" | "do" | "continue") || (k == "name" && ctx != Ctx::When);
            if rule_key && ctx != Ctx::Top {
                block_orig = None;
                (
                    2,
                    if k == "when" {
                        Ctx::When
                    } else if k == "do" {
                        Ctx::Do
                    } else {
                        Ctx::Rule
                    },
                )
            } else {
                let base = *block_orig.get_or_insert(ind);
                let start = match ctx {
                    Ctx::DoItem => 6,
                    _ => 4,
                };
                (start + ind.saturating_sub(base), ctx)
            }
        };
        ctx = next;
        out.push(format!("{}{}", " ".repeat(col), t));
    }
    out.join("\n") + "\n"
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The fixed text (valid, in the fixed format) and the reasons.
    fn fixed(yaml: &str) -> (String, Vec<String>) {
        let r = check(yaml);
        let f = r.fixed_yaml.unwrap_or_else(|| panic!("no fix for {yaml}: {:?}", r.errors));
        assert!(parse(&f).is_ok(), "fixed YAML is valid: {f}\n{:?}", r.errors);
        assert!(r.errors.is_empty(), "{:?}", r.errors);
        assert!(check(&f).fixed_yaml.is_none(), "the fixed format is stable:\n{f}");
        (f, r.fixes.into_iter().map(|p| format!("{}: {}", p.line, p.msg)).collect())
    }

    fn rules(yaml: &str) -> Vec<Rule> {
        parse(yaml).unwrap()
    }

    const CANON: &str = "- name: a\n  when:\n    severity: {at_least: warning}\n  do:\n    - notify: {}\n";

    #[test]
    fn rules_in_the_format_are_left_alone() {
        let r = check(CANON);
        assert!(r.ok && r.fixed_yaml.is_none() && r.fixes.is_empty() && r.errors.is_empty(), "{r:?}");
    }

    #[test]
    fn valid_rules_are_put_into_the_format_keys_in_order() {
        let (f, fixes) =
            fixed("- do:\n  - notify: {}\n  when:\n      severity:\n        at_least: warning\n  name: a\n");
        assert_eq!(f, CANON);
        assert!(fixes[0].contains("format"), "{fixes:?}");
        let r = check("- do:\n  - notify: {}\n  when: {}\n  name: a\n");
        assert!(r.ok, "the input was valid; only the format changed");
    }

    #[test]
    fn a_bare_action_moves_into_the_previous_rule_or_gets_its_own() {
        let (f, fixes) = fixed("- name: a\n  when: {}\n  do:\n    - notify: {}\n- ai: {guide: look, run_as: ops}\n");
        assert_eq!(f, "- name: a\n  when: {}\n  do:\n    - notify: {}\n    - ai: {guide: look, run_as: ops}\n");
        assert!(fixes.iter().any(|x| x == "5: the bare ai action moved into the do of rule a"), "{fixes:?}");
        let (f, fixes) = fixed("- flow: {name: triage, run_as: ops}\n");
        let r = rules(&f);
        assert_eq!((r[0].name.as_str(), r[0].actions[0].kind()), ("flow-1", "flow"));
        assert!(fixes.iter().any(|x| x.contains("wrapped in a new rule")), "{fixes:?}");
    }

    #[test]
    fn tabs_and_wrong_indentation_are_fixed() {
        let (f, fixes) = fixed("- name: a\n\twhen: {}\n\tdo:\n\t\t- notify: {}\n");
        assert_eq!(f, "- name: a\n  when: {}\n  do:\n    - notify: {}\n");
        assert!(fixes[0].starts_with("2: tabs"), "{fixes:?}");
        let (f, fixes) = fixed("- name: a\n   when:\n         severity: {at_least: warning}\n do:\n  - notify: {}\n");
        assert_eq!(f, CANON);
        assert!(fixes.iter().any(|x| x.contains("indentation")), "{fixes:?}");
    }

    #[test]
    fn do_as_a_map_missing_when_and_missing_name() {
        let (f, fixes) = fixed("- name: a\n  when: {}\n  do:\n    notify: {}\n");
        assert_eq!(rules(&f)[0].actions.len(), 1);
        assert!(fixes.iter().any(|x| x.contains("do was a map")), "{fixes:?}");
        let (f, fixes) = fixed("- name: a\n  do:\n    - record: {}\n");
        assert!(f.contains("  when: {}\n"), "{f}");
        assert!(fixes.iter().any(|x| x.contains("missing when")), "{fixes:?}");
        let (f, fixes) = fixed("- name: rule-1\n  when: {}\n  do: [{record: {}}]\n- when: {}\n  do: [{notify: {}}]\n");
        assert_eq!(rules(&f)[1].name, "rule-2", "unique");
        assert!(fixes.iter().any(|x| x == "4: missing name: named rule-2"), "{fixes:?}");
    }

    #[test]
    fn close_keys_are_renamed() {
        let (f, fixes) = fixed(
            "- name: a\n  when: {}\n  do:\n    - flows: {name: t, run-as: ops}\n    - ai: {guide: g, runas: ops}\n",
        );
        let r = rules(&f);
        assert_eq!(r[0].actions[0].flow_action().unwrap().run_as(), "mcp:ops");
        assert_eq!(r[0].actions[1].ai_action().unwrap().run_as(), "mcp:ops");
        for want in ["flows renamed to flow", "run-as renamed to run_as", "runas renamed to run_as"] {
            assert!(fixes.iter().any(|x| x.contains(want)), "{want}: {fixes:?}");
        }
    }

    #[test]
    fn a_condition_key_is_only_renamed_for_a_small_typo() {
        let (f, _) = fixed("- name: a\n  when: {hosts: web-1, severty: {at_least: warning}}\n  do: [{notify: {}}]\n");
        assert_eq!(rules(&f)[0].when.host.as_deref(), Some("web-1"));
        assert!(rules(&f)[0].when.severity.is_some(), "{f}");
        // `node` means a host, not the alert name: an error, not a guess.
        let r = check("- name: a\n  when: {node: web-1}\n  do:\n    - notify: {}\n");
        assert!(!r.errors.is_empty() && !r.fixes.iter().any(|x| x.msg.contains("renamed")), "{r:?}");
        assert!(r.fixed_yaml.unwrap().contains("    node: web-1\n"));
    }

    #[test]
    fn no_rules_are_left_alone() {
        for y in ["", "\n", "# - name: a\n#   when: {}\n"] {
            let r = check(y);
            assert!(r.ok && r.fixed_yaml.is_none() && r.fixes.is_empty() && r.errors.is_empty(), "{y:?}: {r:?}");
        }
        let r = check("# note\nnotify\n");
        assert!(!r.ok && r.fixed_yaml.is_none() && !r.errors.is_empty(), "{r:?}");
    }

    #[test]
    fn a_guide_over_several_lines_stays_a_block() {
        let y = "- name: a\n  when: {}\n  do:\n    - ai:\n        run_as: ops\n        guide: |\n          # Steps\n          check: disk # and inodes\n\n            - then report\n    - record: {}\n";
        let r = check(y);
        assert!(r.ok && r.fixed_yaml.is_none(), "already in the format, no comment in it: {r:?}");
        // Re-indented and without the final newline: the same text, and # lines are not comments.
        let (f, fixes) = fixed(
            "- name: a\n  do:\n  - ai:\n      guide: |-\n        # Steps\n        check disk\n      run_as: ops\n  # real\n  when: {}\n",
        );
        assert_eq!(
            f,
            "# real\n- name: a\n  when: {}\n  do:\n    - ai:\n        guide: |-\n          # Steps\n          check disk\n        run_as: ops\n"
        );
        assert_eq!(rules(&f)[0].actions[0].ai_action().unwrap().guide, "# Steps\ncheck disk");
        assert!(!fixes.iter().any(|x| x.contains("inline comments")), "{fixes:?}");
        // A block of one line stays one too.
        let y = "- name: a\n  when: {}\n  do:\n    - ai:\n        guide: |\n          look\n        run_as: ops\n";
        assert!(check(y).fixed_yaml.is_none());
        // Text a block cannot hold as it is stays quoted.
        let (f, _) = fixed("- name: a\n  when: {}\n  do: [{ai: {guide: \"  x\\ny\\n\\n\", run_as: ops}}]\n");
        assert_eq!(rules(&f)[0].actions[0].ai_action().unwrap().guide, "  x\ny\n\n");
    }

    #[test]
    fn full_line_comments_stay_with_their_rule_and_inline_ones_are_reported() {
        let y = "# team rules\n- name: a\n  when: {}\n  do:\n    - notify: {}\n# the next one is bare\n- record: {}\n- name: b\n  # only disks\n  when: {name: Disk*}\n  do: [{record: {}}]  # quiet\n";
        let (f, fixes) = fixed(y);
        assert!(f.starts_with("# team rules\n# the next one is bare\n- name: a\n"), "{f}");
        assert!(f.contains("# only disks\n- name: b\n"), "{f}");
        assert!(fixes.iter().any(|x| x.starts_with("11: inline comments")), "{fixes:?}");
        assert!(f.contains("    name: Disk*\n"), "{f}");
    }

    #[test]
    fn strings_that_need_quotes_keep_them() {
        let (f, _) = fixed("- name: a\n  when: {name: \"*Disk|Full\", labels: {role: \"yes\"}}\n  do: [{ai: {guide: \"Check: disk, logs\", run_as: ops}}]\n");
        let r = rules(&f);
        assert_eq!(r[0].actions[0].ai_action().unwrap().guide, "Check: disk, logs");
        assert_eq!(r[0].when.labels["role"], "yes");
        assert!(f.contains("\"*Disk|Full\""), "{f}");
    }

    #[test]
    fn what_cannot_be_fixed_is_a_line_numbered_error() {
        let r = check("- name: a\n  when: {}\n  do:\n    - notify: {}\n- name: b\n  when: {status: maybe}\n  do:\n    - record: {}\n");
        assert!(!r.ok);
        // The format is still fixed; the error points into the fixed text.
        let f = r.fixed_yaml.as_deref().unwrap();
        assert_eq!(f.lines().nth(r.errors[0].line - 1), Some("- name: b"), "{:?}\n{f}", r.errors);
        assert!(r.errors[0].msg.contains("firing or resolved"));
        let r = check("- name: a\n  when: {}\n  do:\n    - notify: {unclosed\n");
        assert!(r.errors[0].line > 0, "{:?}", r.errors);
    }

    #[test]
    fn rules_after_a_catch_all_without_continue_are_warned_about() {
        let y = "- name: all\n  when: {}\n  do:\n    - notify: {}\n- name: disk\n  when:\n    name: Disk*\n  do:\n    - record: {}\n";
        let r = check(y);
        assert!(r.ok && r.fixed_yaml.is_none(), "{r:?}");
        assert_eq!(
            r.warnings,
            vec![Problem {
                line: 5,
                msg: "disk: can never match: the catch-all rule all (when: {}) comes first without continue: true"
                    .into()
            }]
        );
        let cont = "- name: all\n  when: {}\n  do:\n    - notify: {}\n  continue: true\n- name: disk\n  when:\n    name: Disk*\n  do:\n    - record: {}\n";
        assert!(check(cont).warnings.is_empty());
    }
}
