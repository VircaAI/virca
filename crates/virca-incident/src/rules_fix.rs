// SPDX-License-Identifier: AGPL-3.0-only

//! Validate incident rules with the same parser as saving ([`crate::rules::parse`]) and propose a
//! fix for mistakes that can be corrected mechanically. The fix is only proposed (`fixed_yaml` and
//! the list of `fixes`); nothing is saved here. What cannot be fixed comes back as line-numbered
//! errors, and rules that can never match (after a catch-all `when: {}` without `continue: true`)
//! as warnings.
//!
//! Fixable: tabs in the indentation, wrong indentation, a bare action line at the top level (moved
//! into the previous rule's `do:`, or wrapped in a new rule), `do` given as a map, a missing
//! `when:`, misspelled keys with a close match (`run-as`, `runas` -> `run_as`, `flows` -> `flow`)
//! and a missing `name`.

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
    /// The proposed fix, when there is one; apply it only when the person chooses to.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fixed_yaml: Option<String>,
    /// What the proposed fix changes, one line each.
    pub fixes: Vec<String>,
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
    ("match", "when"),
    ("conditions", "when"),
    ("notification", "notify"),
];

/// Validate `yaml` and, when it is wrong in a fixable way, propose the fixed YAML.
pub fn check(yaml: &str) -> Report {
    if parse(yaml).is_ok() {
        return Report { ok: true, errors: vec![], warnings: unreachable(yaml), fixed_yaml: None, fixes: vec![] };
    }
    let mut fixes = Vec::new();
    let mut text = yaml.to_string();

    if text.lines().any(|l| l.chars().take_while(|c| c.is_whitespace()).any(|c| c == '\t')) {
        text = text
            .lines()
            .map(|l| {
                let lead: String = l.chars().take_while(|c| c.is_whitespace()).collect();
                format!("{}{}", lead.replace('\t', "  "), &l[lead.len()..])
            })
            .collect::<Vec<_>>()
            .join("\n");
        fixes.push("tabs in the indentation replaced with spaces".into());
    }

    let mut value = serde_yaml::from_str::<Value>(&text).ok();
    if value.is_none() {
        let re = reindent(&text);
        if let Ok(v) = serde_yaml::from_str::<Value>(&re) {
            text = re;
            value = Some(v);
            fixes.push("indentation fixed (rules at column 0, their keys at 2, actions at 4)".into());
        }
    }
    if let Some(v) = value {
        let n = fixes.len();
        let fixed = fix_value(v, &mut fixes);
        if fixes.len() > n {
            text = serde_yaml::to_string(&fixed).unwrap_or(text);
            if yaml.contains('#') {
                fixes.push("comments are not kept in the fixed text".into());
            }
        }
    }

    if fixes.is_empty() {
        return Report { ok: false, errors: errors_of(yaml), warnings: vec![], fixed_yaml: None, fixes };
    }
    let errors = errors_of(&text);
    let warnings = if errors.is_empty() { unreachable(&text) } else { vec![] };
    Report { ok: false, errors, warnings, fixed_yaml: Some(text), fixes }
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

/// A key as one of `allowed`: itself, an alias, or the one allowed key within two edits.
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
    let near: Vec<&'static str> =
        allowed.iter().copied().filter(|a| norm.len() >= 2 && distance(&norm, a) <= 2).collect();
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

/// Renames the keys of `m` that are close to one of `allowed`; `at` says where, for the fix list.
fn rename_keys(m: &mut Mapping, allowed: &[&'static str], at: &str, fixes: &mut Vec<String>) {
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
                fixes.push(format!("{at}: {ks} renamed to {to}"));
            }
        }
    }
}

fn is_action(m: &Mapping) -> bool {
    m.keys().filter_map(key_str).any(|k| ACTION_KEYS.contains(&k)) && !m.contains_key("do") && !m.contains_key("when")
}

fn fix_action(item: &mut Value, rule: &str, fixes: &mut Vec<String>) {
    let Some(m) = item.as_mapping_mut() else { return };
    rename_keys(m, ACTION_KEYS, &format!("{rule}: action"), fixes);
    for (kind, allowed) in [("flow", FLOW_KEYS), ("ai", AI_KEYS), ("notify", NOTIFY_KEYS)] {
        if let Some(inner) = m.get_mut(kind).and_then(Value::as_mapping_mut) {
            rename_keys(inner, allowed, &format!("{rule}: {kind}"), fixes);
        }
    }
}

fn unique_name(taken: &[String], base: &str) -> String {
    (1..).map(|i| format!("{base}-{i}")).find(|n| !taken.contains(n)).unwrap_or_else(|| base.into())
}

fn names_in(list: &[Value]) -> Vec<String> {
    list.iter().filter_map(|v| v.get("name").and_then(Value::as_str)).map(str::to_string).collect()
}

fn fix_value(v: Value, fixes: &mut Vec<String>) -> Value {
    let items = match v {
        Value::Sequence(s) => s,
        Value::Mapping(m) => {
            fixes.push("the rule was not in a list: made it the first item".into());
            vec![Value::Mapping(m)]
        }
        other => return other,
    };
    let mut out: Vec<Value> = Vec::new();
    for (i, mut item) in items.into_iter().enumerate() {
        let Some(m) = item.as_mapping_mut() else {
            out.push(item);
            continue;
        };
        let mut all: Vec<&'static str> = RULE_KEYS.to_vec();
        all.extend_from_slice(ACTION_KEYS);
        rename_keys(m, &all, &format!("item {}", i + 1), fixes);
        if is_action(m) {
            let kind = m.keys().filter_map(key_str).find(|k| ACTION_KEYS.contains(k)).unwrap_or("action").to_string();
            match out.iter_mut().rev().find(|r| r.get("do").is_some()) {
                Some(prev) => {
                    let pname = prev.get("name").and_then(Value::as_str).unwrap_or("the previous rule").to_string();
                    let mut action = item;
                    fix_action(&mut action, &pname, fixes);
                    if let Some(d) = prev.get_mut("do") {
                        if let Value::Sequence(s) = d {
                            s.push(action);
                        } else {
                            *d = Value::Sequence(vec![d.clone(), action]);
                        }
                    }
                    fixes.push(format!("item {}: the bare {kind} action moved into the do of rule {pname}", i + 1));
                }
                None => {
                    let name = unique_name(&names_in(&out), &kind);
                    let mut action = item;
                    fix_action(&mut action, &name, fixes);
                    let mut rule = Mapping::new();
                    rule.insert("name".into(), Value::from(name.clone()));
                    rule.insert("when".into(), Value::Mapping(Mapping::new()));
                    rule.insert("do".into(), Value::Sequence(vec![action]));
                    fixes.push(format!("item {}: the bare {kind} action wrapped in a new rule {name}", i + 1));
                    out.push(Value::Mapping(rule));
                }
            }
            continue;
        }
        if !m.contains_key("name") {
            let name = unique_name(&names_in(&out), "rule");
            m.insert("name".into(), Value::from(name.clone()));
            fixes.push(format!("item {}: missing name, named {name}", i + 1));
        }
        let rname = m.get("name").and_then(Value::as_str).unwrap_or("rule").to_string();
        match m.get_mut("when") {
            None | Some(Value::Null) => {
                m.insert("when".into(), Value::Mapping(Mapping::new()));
                fixes.push(format!("{rname}: missing when, added when: {{}} (matches every incident)"));
            }
            Some(Value::Mapping(w)) => rename_keys(w, WHEN_KEYS, &format!("{rname}: when"), fixes),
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
            fixes.push(format!("{rname}: do was a map, made it a list of actions"));
        }
        if let Some(Value::Sequence(list)) = m.get_mut("do") {
            for a in list.iter_mut() {
                fix_action(a, &rname, fixes);
            }
        }
        out.push(item);
    }
    Value::Sequence(out)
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

    fn fixed(yaml: &str) -> (String, Vec<String>) {
        let r = check(yaml);
        assert!(!r.ok, "{yaml}");
        let f = r.fixed_yaml.unwrap_or_else(|| panic!("no fix for {yaml}: {:?}", r.errors));
        assert!(parse(&f).is_ok(), "fixed YAML is valid: {f}\n{:?}", r.errors);
        assert!(r.errors.is_empty(), "{:?}", r.errors);
        (f, r.fixes)
    }

    fn rules(yaml: &str) -> Vec<Rule> {
        parse(yaml).unwrap()
    }

    #[test]
    fn valid_rules_are_ok_and_never_fixed() {
        let r = check("- name: a\n  when: {}\n  do:\n    - notify: {}\n");
        assert!(r.ok && r.fixed_yaml.is_none() && r.fixes.is_empty() && r.errors.is_empty());
    }

    #[test]
    fn a_bare_action_moves_into_the_previous_rule_or_gets_its_own() {
        let (f, fixes) = fixed("- name: a\n  when: {}\n  do:\n    - notify: {}\n- ai: {guide: look, run_as: ops}\n");
        let r = rules(&f);
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].actions.len(), 2);
        assert!(fixes.iter().any(|x| x.contains("moved into the do of rule a")), "{fixes:?}");
        let (f, fixes) = fixed("- flow: {name: triage, run_as: ops}\n");
        let r = rules(&f);
        assert_eq!((r[0].name.as_str(), r[0].actions[0].kind()), ("flow-1", "flow"));
        assert!(fixes.iter().any(|x| x.contains("wrapped in a new rule")), "{fixes:?}");
    }

    #[test]
    fn tabs_and_wrong_indentation_are_fixed() {
        let (f, fixes) = fixed("- name: a\n\twhen: {}\n\tdo:\n\t\t- notify: {}\n");
        assert_eq!(rules(&f)[0].name, "a");
        assert!(fixes[0].contains("tabs"), "{fixes:?}");
        let (f, fixes) = fixed("- name: a\n   when:\n         severity: {at_least: warning}\n do:\n  - notify: {}\n");
        let r = rules(&f);
        assert!(r[0].when.severity.is_some(), "{f}");
        assert!(fixes.iter().any(|x| x.contains("indentation")), "{fixes:?}");
    }

    #[test]
    fn do_as_a_map_missing_when_and_missing_name() {
        let (f, fixes) = fixed("- name: a\n  when: {}\n  do:\n    notify: {}\n");
        assert_eq!(rules(&f)[0].actions.len(), 1);
        assert!(fixes.iter().any(|x| x.contains("do was a map")), "{fixes:?}");
        // when is optional for the parser; once the rule is being fixed it is written out.
        let (f, fixes) = fixed("- name: a\n  do:\n    record: {}\n");
        assert!(rules(&f)[0].when.severity.is_none());
        assert!(f.contains("when: {}"), "{f}");
        assert!(fixes.iter().any(|x| x.contains("missing when")), "{fixes:?}");
        let (f, fixes) = fixed("- name: rule-1\n  when: {}\n  do: [{record: {}}]\n- when: {}\n  do: [{notify: {}}]\n");
        assert_eq!(rules(&f)[1].name, "rule-2", "unique");
        assert!(fixes.iter().any(|x| x.contains("missing name")), "{fixes:?}");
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
    fn what_cannot_be_fixed_is_a_line_numbered_error() {
        let r = check("- name: a\n  when: {}\n  do:\n    - notify: {}\n- name: b\n  when: {status: maybe}\n  do: [{record: {}}]\n");
        assert!(!r.ok && r.fixed_yaml.is_none());
        assert_eq!(r.errors[0].line, 5, "{:?}", r.errors);
        assert!(r.errors[0].msg.contains("firing or resolved"));
        let r = check("- name: a\n  when: {}\n  do:\n    - notify: {unclosed\n");
        assert!(r.errors[0].line > 0, "{:?}", r.errors);
    }

    #[test]
    fn rules_after_a_catch_all_without_continue_are_warned_about() {
        let y = "- name: all\n  when: {}\n  do: [{notify: {}}]\n- name: disk\n  when: {name: Disk*}\n  do: [{record: {}}]\n";
        let r = check(y);
        assert!(r.ok);
        assert_eq!(
            r.warnings,
            vec![Problem {
                line: 4,
                msg: "disk: can never match: the catch-all rule all (when: {}) comes first without continue: true"
                    .into()
            }]
        );
        let cont = "- name: all\n  when: {}\n  continue: true\n  do: [{notify: {}}]\n- name: disk\n  when: {name: Disk*}\n  do: [{record: {}}]\n";
        assert!(check(cont).warnings.is_empty());
    }
}
