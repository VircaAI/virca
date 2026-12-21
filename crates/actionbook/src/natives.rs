// SPDX-License-Identifier: AGPL-3.0-only

//! Native function registry (Go `function/native.go`) and the pure natives
//! (`interpreter.go` switch + `collections.go`). Natives that touch interpreter state
//! (ok/fail/report/param/...) live in `interp.rs`.

use crate::codec;
use crate::value::{go_int, Array, Struct, Value};

/// Arity of a native: `(name, min, max)`; `max == usize::MAX` means variadic.
pub(crate) struct Native {
    pub name: &'static str,
    pub min: usize,
    pub max: usize,
}

const V: usize = usize::MAX;

macro_rules! natives {
    ($($name:literal $min:literal $max:expr),* $(,)?) => {
        &[$(Native { name: $name, min: $min, max: $max }),*]
    };
}

/// Every native of Go `NativeFunctions` (all severity normal).
pub(crate) const NATIVES: &[Native] = natives![
    "log" 0 V, "info" 1 1, "warn" 1 1, "fatal" 1 1, "report" 1 1, "ok" 0 1, "done" 0 1,
    "fail" 0 1, "handoff" 1 3, "option" 1 1,
    "sleep" 1 1, "len" 1 1, "str" 1 1, "num" 1 1,
    "is_none" 1 1, "is_null" 1 1, "is_bool" 1 1, "is_number" 1 1, "is_string" 1 1, "is_array" 1 1,
    "is_struct" 1 1, "type" 1 1, "first" 1 1, "last" 1 1,
    "param" 1 2, "has_param" 1 1, "params" 0 0, "meta" 1 1,
    "arr_contains" 2 2, "arr_find" 2 2, "arr_find_last" 2 2, "arr_filter" 2 2, "arr_count" 2 2, "arr_index" 2 2,
    "arr_add" 2 2, "arr_add_all" 2 2, "arr_remove" 2 2, "arr_sort" 1 3, "arr_reverse" 1 1, "arr_unique" 1 2,
    "arr_where" 4 4, "arr_find_where" 4 4, "arr_pluck" 2 2, "arr_slice" 2 3, "arr_group" 2 2, "arr_max" 1 2,
    "arr_min" 1 2, "arr_copy" 1 1, "arr_deep_copy" 1 1,
    "str_contains" 2 2, "str_starts_with" 2 2, "str_ends_with" 2 2, "str_index_of" 2 2, "str_replace" 3 3,
    "str_replace_all" 3 3, "str_split" 2 2, "str_join" 2 2, "str_trim" 1 1, "str_lower" 1 1, "str_upper" 1 1,
    "str_substr" 2 3, "str_match" 2 2,
    "abs" 1 1, "min" 2 2, "max" 2 2, "round" 1 2, "ceil" 1 1, "floor" 1 1, "clamp" 3 3, "avg" 1 1, "sum" 1 1,
    "pct" 2 2,
    "now" 0 0, "now_sec" 0 0, "format_time" 1 2, "elapsed" 1 1,
    "json_parse" 1 1, "json_str" 1 1, "json_pretty" 1 1, "json_get" 2 2,
    "ai_ask" 1 2, "ai_struct" 1 2, "inspect" 1 2,
    "yaml_parse" 1 1, "yaml_str" 1 1, "properties_parse" 1 1, "properties_str" 1 1,
    "xml_parse" 1 1, "xml_str" 1 1, "xml_get" 2 2,
    "has_key" 2 2, "get" 2 3, "set" 3 3, "merge" 2 2, "keys" 1 1, "values" 1 1,
    "struct_get" 2 3, "struct_has" 2 2, "struct_keys" 1 1, "struct_values" 1 1, "struct_set" 3 3,
    "struct_del" 2 2, "struct_merge" 2 2, "struct_copy" 1 1, "struct_deep_copy" 1 1,
];

/// Host-provided ActionFlow functions (spec §3). `sleep`/`now`/`now_sec` are natives too.
pub(crate) const FLOW_NATIVES: &[Native] = natives![
    "book_start" 2 3, "book_wait" 1 2, "book_run" 2 4, "book_status" 1 1, "book_cancel" 1 1,
];

/// Natives that ActionFlow does not have.
pub(crate) const FLOW_EXCLUDED: &[&str] = &["handoff", "inspect"];

/// Natives that ActionPage does not have: STEP control, waiting, host access and (for now) AI.
pub(crate) const PAGE_EXCLUDED: &[&str] =
    &["report", "ok", "done", "handoff", "option", "sleep", "inspect", "ai_ask", "ai_struct"];

pub(crate) fn native(name: &str) -> Option<&'static Native> {
    NATIVES.iter().find(|n| n.name == name)
}

pub(crate) fn flow_native(name: &str) -> Option<&'static Native> {
    FLOW_NATIVES.iter().find(|n| n.name == name)
}

/// The inspect() sections and option keys VGENT knows (vgent `inspect::run`).
pub(crate) const INSPECT_SECTIONS: &[&str] = &[
    "system",
    "processes",
    "ports",
    "containers",
    "mounts",
    "accounts",
    "network_conf",
    "process",
    // Also accepted: the inspections vserv itself asks for.
    "usage",
    "filesystem",
    "nic",
    "process.list",
    "package.list",
];
pub(crate) const INSPECT_OPTION_KEYS: &[&str] = &["timeout", "limit", "filter", "parts", "pid", "mask"];
pub(crate) const AI_OPTION_KEYS: &[&str] =
    &["system", "data", "schema", "model", "temperature", "max_tokens", "max_input", "timeout", "tier", "profile"];

/// Changing collection functions and the container a null first argument stands for.
pub(crate) fn null_as_empty(name: &str) -> Option<bool /* true = struct */> {
    match name {
        "arr_add" | "arr_add_all" | "arr_remove" | "arr_sort" | "arr_reverse" | "arr_unique" => Some(false),
        "struct_set" | "set" | "struct_del" => Some(true),
        _ => None,
    }
}

pub(crate) fn is_collection(name: &str) -> bool {
    matches!(
        name,
        "arr_add"
            | "arr_add_all"
            | "arr_remove"
            | "arr_sort"
            | "arr_reverse"
            | "arr_unique"
            | "arr_where"
            | "arr_find_where"
            | "arr_pluck"
            | "arr_slice"
            | "arr_group"
            | "arr_max"
            | "arr_min"
            | "struct_get"
            | "struct_has"
            | "struct_keys"
            | "struct_values"
            | "struct_set"
            | "set"
            | "struct_del"
            | "struct_merge"
            | "struct_copy"
            | "struct_deep_copy"
            | "arr_copy"
            | "arr_deep_copy"
    )
}

fn arg(args: &[Value], k: usize) -> Value {
    args.get(k).cloned().unwrap_or_default()
}

fn need_array(name: &str, v: &Value) -> Result<Array, String> {
    match v {
        Value::Array(a) => Ok(a.clone()),
        Value::Null => Err(format!("{}: arr is null — start with let a = [];", name)),
        o => Err(format!("{}: arr must be an array, got {}", name, o.type_name())),
    }
}

fn need_struct(name: &str, v: &Value) -> Result<Struct, String> {
    match v {
        Value::Struct(s) => Ok(s.clone()),
        Value::Null => Err(format!("{}: s is null — start with let s = {{}};", name)),
        o => Err(format!("{}: s must be a struct, got {}", name, o.type_name())),
    }
}

fn key_arg(v: &Value) -> String {
    if v.is_null() {
        String::new()
    } else {
        v.as_string()
    }
}

fn path_value(item: &Value, key: &str) -> Value {
    if key.is_empty() {
        item.clone()
    } else {
        codec::json_get(item, key)
    }
}

fn order_values(a: &Value, b: &Value) -> std::cmp::Ordering {
    use std::cmp::Ordering::*;
    match (a, b) {
        (Value::Null, Value::Null) => Equal,
        (Value::Null, _) => Less,
        (_, Value::Null) => Greater,
        (Value::String(x), Value::String(y)) => x.cmp(y),
        _ => a.compare(b).cmp(&0),
    }
}

fn slice_bound(n: i64, b: i64) -> usize {
    let b = if b < 0 { b + n } else { b };
    b.clamp(0, n) as usize
}

fn where_match(field: &Value, op: &str, want: &Value) -> bool {
    match op {
        "==" => field.equals(want),
        "!=" => !field.equals(want),
        ">" => field.compare(want) > 0,
        ">=" => field.compare(want) >= 0,
        "<" => field.compare(want) < 0,
        "<=" => field.compare(want) <= 0,
        "contains" => match field {
            Value::Array(a) => a.items().iter().any(|e| e.equals(want)),
            Value::String(s) => s.contains(&want.as_string()),
            _ => false,
        },
        "in" => match want {
            Value::Array(a) => a.items().iter().any(|e| e.equals(field)),
            _ => false,
        },
        _ => false,
    }
}

/// Run a collection function (`collections.go`). `Err` fails the STEP.
pub(crate) fn call_collection(name: &str, args: &[Value]) -> Result<Value, String> {
    let a0 = arg(args, 0);
    match name {
        "arr_add" => {
            let a = need_array(name, &a0)?;
            a.push(arg(args, 1));
            Ok(a0)
        }
        "arr_add_all" => {
            let a = need_array(name, &a0)?;
            let other = arg(args, 1);
            let Value::Array(o) = &other else {
                return Err(format!("{}: other must be an array, got {}", name, other.type_name()));
            };
            let items = o.items(); // snapshot: arr_add_all(a, a) doubles a once
            a.with(|v| v.extend(items));
            Ok(a0)
        }
        "arr_remove" => {
            let a = need_array(name, &a0)?;
            let idx = go_int(arg(args, 1).as_number());
            Ok(a.with(|v| {
                let n = v.len() as i64;
                let i = if idx < 0 { idx + n } else { idx };
                if i >= 0 && i < n {
                    v.remove(i as usize)
                } else {
                    Value::Null
                }
            }))
        }
        "arr_sort" => {
            let a = need_array(name, &a0)?;
            let (key, desc) = (key_arg(&arg(args, 1)), arg(args, 2).as_bool());
            let mut items = a.items();
            items.sort_by(|x, y| {
                let c = order_values(&path_value(x, &key), &path_value(y, &key));
                if desc {
                    c.reverse()
                } else {
                    c
                }
            });
            a.with(|v| *v = items);
            Ok(a0)
        }
        "arr_reverse" => {
            let a = need_array(name, &a0)?;
            a.with(|v| v.reverse());
            Ok(a0)
        }
        "arr_unique" => {
            let a = need_array(name, &a0)?;
            let key = key_arg(&arg(args, 1));
            let (mut kept, mut seen): (Vec<Value>, Vec<Value>) = (vec![], vec![]);
            for item in a.items() {
                let v = path_value(&item, &key);
                if !seen.iter().any(|s| s.equals(&v)) {
                    seen.push(v);
                    kept.push(item);
                }
            }
            a.with(|v| *v = kept);
            Ok(a0)
        }
        "arr_where" | "arr_find_where" => {
            let Value::Array(a) = &a0 else {
                return Ok(if name == "arr_where" { Value::array(vec![]) } else { Value::Null });
            };
            let op = arg(args, 2).as_string();
            if !matches!(op.as_str(), "==" | "!=" | ">" | ">=" | "<" | "<=" | "contains" | "in") {
                return Err(format!("{}: unknown operator \"{}\" (use == != > >= < <= contains in)", name, op));
            }
            let (key, want) = (key_arg(&arg(args, 1)), arg(args, 3));
            let mut out = vec![];
            for item in a.items() {
                if where_match(&path_value(&item, &key), &op, &want) {
                    if name == "arr_find_where" {
                        return Ok(item);
                    }
                    out.push(item);
                }
            }
            Ok(if name == "arr_find_where" { Value::Null } else { Value::array(out) })
        }
        "arr_pluck" => {
            let key = key_arg(&arg(args, 1));
            let out = match &a0 {
                Value::Array(a) => a.items().iter().map(|i| path_value(i, &key)).collect(),
                _ => vec![],
            };
            Ok(Value::array(out))
        }
        "arr_slice" => {
            let Value::Array(a) = &a0 else { return Ok(Value::array(vec![])) };
            let items = a.items();
            let n = items.len() as i64;
            let start = slice_bound(n, go_int(arg(args, 1).as_number()));
            let mut end = n as usize;
            if args.len() > 2 && !arg(args, 2).is_null() {
                end = slice_bound(n, go_int(arg(args, 2).as_number()));
            }
            let end = end.max(start);
            Ok(Value::array(items[start..end].to_vec()))
        }
        "arr_group" => {
            let out = Struct::new();
            if let Value::Array(a) = &a0 {
                let key = key_arg(&arg(args, 1));
                for item in a.items() {
                    let g = path_value(&item, &key).as_string();
                    match out.get(&g) {
                        Some(Value::Array(list)) => list.push(item),
                        _ => out.set(&g, Value::array(vec![item])),
                    }
                }
            }
            Ok(Value::Struct(out))
        }
        "arr_max" | "arr_min" => {
            let Value::Array(a) = &a0 else { return Ok(Value::Null) };
            let items = a.items();
            let Some(first) = items.first() else { return Ok(Value::Null) };
            let key = key_arg(&arg(args, 1));
            let mut best = first.clone();
            for item in &items[1..] {
                let c = order_values(&path_value(item, &key), &path_value(&best, &key));
                if (name == "arr_max" && c.is_gt()) || (name == "arr_min" && c.is_lt()) {
                    best = item.clone();
                }
            }
            Ok(best)
        }
        "struct_get" => Ok(match &a0 {
            Value::Struct(s) => s.get(&arg(args, 1).as_string()).unwrap_or_else(|| arg(args, 2)),
            _ => arg(args, 2),
        }),
        "struct_has" => Ok(Value::Bool(matches!(&a0, Value::Struct(s) if s.contains(&arg(args, 1).as_string())))),
        "struct_keys" | "struct_values" => {
            let out = match &a0 {
                Value::Struct(s) => s
                    .entries()
                    .into_iter()
                    .map(|(k, v)| if name == "struct_keys" { Value::String(k) } else { v })
                    .collect(),
                _ => vec![],
            };
            Ok(Value::array(out))
        }
        "struct_set" | "set" => {
            let s = need_struct(name, &a0)?;
            s.set(&arg(args, 1).as_string(), arg(args, 2));
            Ok(a0)
        }
        "struct_del" => {
            let s = need_struct(name, &a0)?;
            s.remove(&arg(args, 1).as_string());
            Ok(a0)
        }
        "struct_copy" | "struct_deep_copy" => match &a0 {
            Value::Null => Ok(Value::Null),
            Value::Struct(s) => Ok(if name == "struct_deep_copy" {
                a0.deep_clone()
            } else {
                Value::Struct(Struct::from_pairs(s.entries()))
            }),
            o => Err(format!("{}: s must be a struct, got {}", name, o.type_name())),
        },
        "arr_copy" | "arr_deep_copy" => match &a0 {
            Value::Null => Ok(Value::Null),
            Value::Array(a) => Ok(if name == "arr_deep_copy" { a0.deep_clone() } else { Value::array(a.items()) }),
            o => Err(format!("{}: arr must be an array, got {}", name, o.type_name())),
        },
        "struct_merge" => Ok(merge(&a0, &arg(args, 1))),
        _ => Ok(Value::Null),
    }
}

fn merge(a: &Value, b: &Value) -> Value {
    let out = Struct::new();
    for src in [a, b] {
        if let Value::Struct(s) = src {
            for (k, v) in s.entries() {
                out.set(&k, v);
            }
        }
    }
    Value::Struct(out)
}

fn go_round(x: f64) -> f64 {
    // Go math.Round: half away from zero (same as f64::round).
    x.round()
}

fn substr_bytes(s: &str, start: usize, end: usize) -> String {
    String::from_utf8_lossy(&s.as_bytes()[start..end]).into_owned()
}

fn now_ms() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

fn pattern_items(args: &[Value]) -> Option<(Vec<Value>, String)> {
    match (args.first(), args.get(1)) {
        (Some(Value::Array(a)), Some(p)) => Some((a.items(), p.as_string())),
        _ => None,
    }
}

fn truthy_arg<F: Fn(&Value) -> bool>(args: &[Value], f: F, default: bool) -> Value {
    Value::Bool(args.first().map(f).unwrap_or(default))
}

/// Pure natives. `None` when `name` is not one of them.
pub(crate) fn call_pure(name: &str, args: &[Value]) -> Option<Value> {
    let n = args.len();
    let num = |k: usize| arg(args, k).as_number();
    let s = |k: usize| arg(args, k).as_string();
    let v = match name {
        "is_none" => truthy_arg(args, Value::is_none, true),
        "is_null" => truthy_arg(args, Value::is_null, true),
        "is_bool" => truthy_arg(args, Value::is_bool, false),
        "is_array" => truthy_arg(args, Value::is_array, false),
        "is_struct" => truthy_arg(args, Value::is_struct, false),
        "is_number" => truthy_arg(args, Value::is_number, false),
        "is_string" => truthy_arg(args, Value::is_string, false),
        "type" => Value::str(args.first().map(|v| v.type_name()).unwrap_or("null")),
        "len" => Value::Number(match args.first() {
            Some(v @ (Value::Array(_) | Value::String(_) | Value::Struct(_))) => v.len() as f64,
            _ => 0.0,
        }),
        "keys" | "values" => match args.first() {
            Some(Value::Struct(st)) => Value::array(
                st.entries().into_iter().map(|(k, v)| if name == "keys" { Value::String(k) } else { v }).collect(),
            ),
            _ => Value::array(vec![]),
        },
        "str" => Value::str(if n == 0 { String::new() } else { s(0) }),
        "num" => Value::Number(num(0)),
        "first" | "last" => match args.first() {
            None => Value::Null,
            Some(Value::Array(a)) => {
                let items = a.items();
                let x = if name == "first" { items.first() } else { items.last() };
                x.cloned().unwrap_or_default()
            }
            Some(other) => other.clone(),
        },
        "arr_contains" => {
            Value::Bool(pattern_items(args).is_some_and(|(xs, p)| xs.iter().any(|x| x.as_string().contains(&p))))
        }
        "arr_find" => pattern_items(args)
            .and_then(|(xs, p)| xs.into_iter().find(|x| x.as_string().contains(&p)))
            .unwrap_or_default(),
        "arr_find_last" => pattern_items(args)
            .and_then(|(xs, p)| xs.into_iter().rev().find(|x| x.as_string().contains(&p)))
            .unwrap_or_default(),
        "arr_filter" => Value::array(
            pattern_items(args)
                .map(|(xs, p)| xs.into_iter().filter(|x| x.as_string().contains(&p)).collect())
                .unwrap_or_default(),
        ),
        "arr_count" => Value::Number(
            pattern_items(args).map(|(xs, p)| xs.iter().filter(|x| x.as_string().contains(&p)).count()).unwrap_or(0)
                as f64,
        ),
        "arr_index" => Value::Number(
            pattern_items(args)
                .and_then(|(xs, p)| xs.iter().position(|x| x.as_string().contains(&p)))
                .map(|i| i as f64)
                .unwrap_or(-1.0),
        ),
        "str_contains" => Value::Bool(n >= 2 && s(0).contains(&s(1))),
        "str_starts_with" => Value::Bool(n >= 2 && s(0).starts_with(&s(1))),
        "str_ends_with" => Value::Bool(n >= 2 && s(0).ends_with(&s(1))),
        "str_index_of" => Value::Number(if n < 2 { -1.0 } else { s(0).find(&s(1)).map(|i| i as f64).unwrap_or(-1.0) }),
        "str_replace" | "str_replace_all" => {
            if n == 0 {
                Value::Null
            } else if n < 3 {
                args[0].clone()
            } else if name == "str_replace" {
                Value::str(s(0).replacen(&s(1), &s(2), 1))
            } else {
                Value::str(go_replace_all(&s(0), &s(1), &s(2)))
            }
        }
        "str_split" => {
            if n < 2 {
                Value::array(vec![])
            } else {
                let (text, sep) = (s(0), s(1));
                let parts: Vec<Value> = if sep.is_empty() {
                    text.chars().map(|c| Value::str(c.to_string())).collect()
                } else {
                    text.split(sep.as_str()).map(Value::str).collect()
                };
                Value::array(parts)
            }
        }
        "str_join" => match args.first() {
            Some(Value::Array(a)) if n >= 2 => {
                Value::str(a.items().iter().map(|x| x.as_string()).collect::<Vec<_>>().join(&s(1)))
            }
            _ => Value::str(""),
        },
        "str_trim" => Value::str(if n == 0 { String::new() } else { s(0).trim().to_string() }),
        "str_lower" => Value::str(if n == 0 { String::new() } else { s(0).to_lowercase() }),
        "str_upper" => Value::str(if n == 0 { String::new() } else { s(0).to_uppercase() }),
        "str_substr" => {
            if n == 0 {
                Value::str("")
            } else {
                let text = s(0);
                let start = if n > 1 { go_int(num(1)).max(0) as usize } else { 0 };
                if start >= text.len() {
                    Value::str("")
                } else if n > 2 {
                    let len = go_int(num(2));
                    if len <= 0 {
                        Value::str("")
                    } else {
                        let end = start.saturating_add(len as usize).min(text.len());
                        Value::str(substr_bytes(&text, start, end))
                    }
                } else {
                    Value::str(substr_bytes(&text, start, text.len()))
                }
            }
        }
        "str_match" => Value::Bool(n >= 2 && cached_regex_is_match(&s(1), &s(0))),
        "abs" => Value::Number(if n == 0 { 0.0 } else { num(0).abs() }),
        "min" => Value::Number(if n < 2 { 0.0 } else { go_min(num(0), num(1)) }),
        "max" => Value::Number(if n < 2 { 0.0 } else { go_max(num(0), num(1)) }),
        "round" => {
            if n == 0 {
                Value::Number(0.0)
            } else {
                let mult = 10f64.powf(if n > 1 { num(1) } else { 0.0 });
                Value::Number(go_round(num(0) * mult) / mult)
            }
        }
        "ceil" => Value::Number(if n == 0 { 0.0 } else { num(0).ceil() }),
        "floor" => Value::Number(if n == 0 { 0.0 } else { num(0).floor() }),
        "clamp" => Value::Number(if n < 3 { 0.0 } else { go_max(num(1), go_min(num(2), num(0))) }),
        "avg" | "sum" => match args.first() {
            Some(Value::Array(a)) => {
                let items = a.items();
                let total: f64 = items.iter().map(|x| x.as_number()).sum();
                if name == "avg" {
                    Value::Number(if items.is_empty() { 0.0 } else { total / items.len() as f64 })
                } else {
                    Value::Number(total)
                }
            }
            _ => Value::Number(0.0),
        },
        "pct" => Value::Number(if n < 2 || num(1) == 0.0 { 0.0 } else { num(0) / num(1) * 100.0 }),
        "now" => Value::Number(now_ms() as f64),
        "now_sec" => Value::Number((now_ms() / 1000) as f64),
        "format_time" => {
            if n == 0 {
                Value::str("")
            } else {
                let layout = if n > 1 { s(1) } else { "2006-01-02 15:04:05".into() };
                Value::str(codec::format_time(go_int(num(0)), &layout))
            }
        }
        "elapsed" => Value::Number(if n == 0 { 0.0 } else { (now_ms() - go_int(num(0))) as f64 }),
        "json_parse" => {
            if n == 0 {
                Value::Null
            } else {
                codec::json_parse(&s(0))
            }
        }
        "json_str" | "json_pretty" => {
            Value::str(if n == 0 { String::new() } else { codec::json_str(&args[0], name == "json_pretty") })
        }
        "json_get" => {
            if n < 2 {
                Value::Null
            } else {
                codec::json_get(&args[0], &s(1))
            }
        }
        "yaml_parse" => {
            if n == 0 {
                Value::Null
            } else {
                codec::yaml_parse(&s(0))
            }
        }
        "yaml_str" => Value::str(if n == 0 { String::new() } else { codec::yaml_str(&args[0]) }),
        "properties_parse" => {
            if n == 0 {
                Value::empty_struct()
            } else {
                codec::properties_parse(&s(0))
            }
        }
        "properties_str" => Value::str(if n == 0 { String::new() } else { codec::properties_str(&args[0]) }),
        "xml_parse" => {
            if n == 0 {
                Value::Null
            } else {
                codec::xml_parse(&s(0))
            }
        }
        "xml_str" => Value::str(if n == 0 { String::new() } else { codec::xml_str(&args[0]) }),
        "xml_get" => {
            if n < 2 {
                Value::Null
            } else {
                codec::xml_get(&args[0], &s(1))
            }
        }
        "has_key" => Value::Bool(n >= 2 && matches!(&args[0], Value::Struct(st) if st.contains(&s(1)))),
        "get" => match args.first() {
            Some(Value::Struct(st)) if n >= 2 => st.get(&s(1)).unwrap_or_else(|| arg(args, 2)),
            _ => arg(args, 2),
        },
        "merge" => {
            if n < 2 {
                Value::empty_struct()
            } else {
                merge(&args[0], &args[1])
            }
        }
        _ => return None,
    };
    Some(v)
}

fn go_replace_all(s: &str, old: &str, new: &str) -> String {
    if old.is_empty() {
        // Go inserts `new` before every rune and at the end.
        let mut out = String::new();
        for c in s.chars() {
            out.push_str(new);
            out.push(c);
        }
        out.push_str(new);
        return out;
    }
    s.replace(old, new)
}

fn go_min(a: f64, b: f64) -> f64 {
    if a.is_nan() || b.is_nan() {
        f64::NAN
    } else {
        a.min(b)
    }
}

fn go_max(a: f64, b: f64) -> f64 {
    if a.is_nan() || b.is_nan() {
        f64::NAN
    } else {
        a.max(b)
    }
}

fn cached_regex_is_match(pattern: &str, hay: &str) -> bool {
    use std::cell::RefCell;
    thread_local! {
        static CACHE: RefCell<indexmap::IndexMap<String, Option<regex::Regex>>> = RefCell::new(indexmap::IndexMap::new());
    }
    CACHE.with(|cell| {
        let mut map = cell.borrow_mut();
        if let Some(re) = map.get(pattern) {
            return re.as_ref().is_some_and(|r| r.is_match(hay));
        }
        if map.len() >= 64 {
            map.shift_remove_index(0);
        }
        let compiled = regex::Regex::new(pattern).ok();
        let matched = compiled.as_ref().is_some_and(|r| r.is_match(hay));
        map.insert(pattern.to_string(), compiled);
        matched
    })
}

/// Scalar rendering for handoff params (`strconv.FormatFloat(f, 'f', -1, 64)` etc.).
pub(crate) fn value_to_param_string(v: &Value) -> String {
    value_to_param_string_depth(v, 0)
}

fn value_to_param_string_depth(v: &Value, depth: usize) -> String {
    if depth > crate::value::MAX_VALUE_DEPTH {
        return String::new();
    }
    match v {
        Value::Null => String::new(),
        Value::Number(n) => format!("{}", n),
        Value::String(s) => s.clone(),
        Value::Bool(b) => b.to_string(),
        Value::Array(a) => {
            a.items().iter().map(|x| value_to_param_string_depth(x, depth + 1)).collect::<Vec<_>>().join(",")
        }
        Value::Struct(s) => {
            let mut e = s.entries();
            e.sort_by(|a, b| a.0.cmp(&b.0));
            e.iter()
                .map(|(k, v)| format!("{}={}", k, value_to_param_string_depth(v, depth + 1)))
                .collect::<Vec<_>>()
                .join(",")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn arr(xs: Vec<Value>) -> Value {
        Value::array(xs)
    }
    fn st(p: Vec<(&str, Value)>) -> Value {
        Value::from_pairs(p)
    }

    #[test]
    fn string_family() {
        let c = |n: &str, a: Vec<Value>| call_pure(n, &a).unwrap();
        assert_eq!(c("str_substr", vec!["Hello, World!".into(), 7.0.into(), 5.0.into()]).as_string(), "World");
        assert_eq!(c("str_substr", vec!["abc".into(), 5.0.into()]).as_string(), "");
        assert_eq!(c("str_split", vec!["a,b,,c".into(), ",".into()]).len(), 4);
        assert_eq!(c("str_split", vec!["ab".into(), "".into()]).len(), 2);
        assert_eq!(c("str_join", vec![arr(vec!["x".into(), 1.0.into()]), "-".into()]).as_string(), "x-1");
        assert_eq!(c("str_replace", vec!["aaa".into(), "a".into(), "b".into()]).as_string(), "baa");
        assert_eq!(c("str_replace_all", vec!["aaa".into(), "a".into(), "b".into()]).as_string(), "bbb");
        assert!(c("str_match", vec!["abc123".into(), "[0-9]+".into()]).as_bool());
        assert!(!c("str_match", vec!["abc".into(), "(".into()]).as_bool());
        assert_eq!(c("str_index_of", vec!["abc".into(), "z".into()]).as_number(), -1.0);
        assert_eq!(c("str_trim", vec!["  x \n".into()]).as_string(), "x");
        assert_eq!(c("str_upper", vec!["ab".into()]).as_string(), "AB");
    }

    #[test]
    fn math_and_type_family() {
        let c = |n: &str, a: Vec<Value>| call_pure(n, &a).unwrap();
        assert_eq!(c("round", vec![3.567.into(), 1.0.into()]).as_number(), 3.6);
        assert_eq!(c("round", vec![2.5.into()]).as_number(), 3.0);
        assert_eq!(c("clamp", vec![15.0.into(), 0.0.into(), 10.0.into()]).as_number(), 10.0);
        assert_eq!(c("avg", vec![arr(vec![10.0.into(), 20.0.into(), 30.0.into()])]).as_number(), 20.0);
        assert_eq!(c("sum", vec![arr(vec!["1".into(), 2.0.into()])]).as_number(), 3.0);
        assert_eq!(c("pct", vec![25.0.into(), 200.0.into()]).as_number(), 12.5);
        assert_eq!(c("min", vec![3.0.into()]).as_number(), 0.0);
        assert_eq!(c("type", vec![]).as_string(), "null");
        assert_eq!(c("type", vec![st(vec![])]).as_string(), "struct");
        assert!(c("is_none", vec![]).as_bool());
        assert!(!c("is_none", vec!["".into()]).as_bool());
        assert_eq!(c("len", vec!["héllo".into()]).as_number(), 6.0);
        assert_eq!(c("num", vec!["x".into()]).as_number(), 0.0);
        assert_eq!(c("first", vec![5.0.into()]).as_number(), 5.0);
        assert!(c("last", vec![arr(vec![])]).is_null());
    }

    #[test]
    fn pattern_array_family() {
        let a = arr(vec![10.0.into(), 20.0.into(), 30.0.into(), 20.0.into()]);
        let c = |n: &str, p: &str| call_pure(n, &[a.clone(), p.into()]).unwrap();
        assert!(c("arr_contains", "30").as_bool());
        assert_eq!(c("arr_index", "20").as_number(), 1.0);
        assert_eq!(c("arr_count", "20").as_number(), 2.0);
        assert_eq!(c("arr_filter", "0").len(), 4);
        assert!(c("arr_find", "9").is_null());
        assert_eq!(c("arr_find_last", "2").as_number(), 20.0);
    }

    #[test]
    fn collections_change_in_place() {
        let a = arr(vec![3.0.into(), 1.0.into(), Value::Null, 2.0.into()]);
        call_collection("arr_sort", std::slice::from_ref(&a)).unwrap();
        assert_eq!(a.as_string(), "[null, 1, 2, 3]");
        call_collection("arr_sort", &[a.clone(), Value::Null, true.into()]).unwrap();
        assert_eq!(a.as_string(), "[3, 2, 1, null]");
        call_collection("arr_add_all", &[a.clone(), a.clone()]).unwrap();
        assert_eq!(a.len(), 8);
        assert_eq!(call_collection("arr_remove", &[a.clone(), (-1.0).into()]).unwrap().as_string(), "null");
        assert_eq!(a.len(), 7);
        call_collection("arr_unique", std::slice::from_ref(&a)).unwrap();
        assert_eq!(a.as_string(), "[3, 2, 1, null]");
        call_collection("arr_reverse", std::slice::from_ref(&a)).unwrap();
        assert_eq!(a.as_string(), "[null, 1, 2, 3]");
        assert!(call_collection("arr_add", &["x".into(), 1.0.into()]).is_err());
        assert!(call_collection("struct_set", &[Value::Null, "k".into(), 1.0.into()]).is_err());
        let sl = call_collection("arr_slice", &[a.clone(), 1.0.into(), (-1.0).into()]).unwrap();
        assert_eq!(sl.as_string(), "[1, 2]");
    }

    #[test]
    fn collections_query() {
        let items = arr(vec![
            st(vec![("n", "a".into()), ("v", 3.0.into()), ("t", arr(vec!["x".into()]))]),
            st(vec![("n", "b".into()), ("v", 1.0.into()), ("t", arr(vec![]))]),
            st(vec![("n", "a".into()), ("v", 2.0.into()), ("t", arr(vec![]))]),
        ]);
        let w = call_collection("arr_where", &[items.clone(), "v".into(), ">".into(), 1.0.into()]).unwrap();
        assert_eq!(w.len(), 2);
        let f = call_collection("arr_find_where", &[items.clone(), "t".into(), "contains".into(), "x".into()]).unwrap();
        assert_eq!(f.get_field("n").as_string(), "a");
        let i = call_collection("arr_where", &[items.clone(), "n".into(), "in".into(), arr(vec!["b".into()])]).unwrap();
        assert_eq!(i.len(), 1);
        assert!(call_collection("arr_where", &[items.clone(), "n".into(), "~".into(), 1.0.into()]).is_err());
        assert_eq!(call_collection("arr_pluck", &[items.clone(), "v".into()]).unwrap().as_string(), "[3, 1, 2]");
        let g = call_collection("arr_group", &[items.clone(), "n".into()]).unwrap();
        let Value::Struct(gs) = &g else { panic!() };
        assert_eq!(gs.keys(), vec!["a", "b"]);
        assert_eq!(g.get_field("a").len(), 2);
        assert_eq!(call_collection("arr_max", &[items.clone(), "v".into()]).unwrap().get_field("v").as_number(), 3.0);
        assert_eq!(call_collection("arr_min", &[items.clone(), "v".into()]).unwrap().get_field("v").as_number(), 1.0);
    }

    #[test]
    fn struct_family() {
        let s = st(vec![("a", 1.0.into()), ("b", st(vec![("c", 2.0.into())]))]);
        assert_eq!(call_collection("struct_get", &[s.clone(), "z".into(), "d".into()]).unwrap().as_string(), "d");
        assert!(call_collection("struct_has", &[s.clone(), "a".into()]).unwrap().as_bool());
        call_collection("struct_set", &[s.clone(), "z".into(), 9.0.into()]).unwrap();
        call_collection("struct_del", &[s.clone(), "a".into()]).unwrap();
        assert_eq!(call_collection("struct_keys", std::slice::from_ref(&s)).unwrap().as_string(), "[b, z]");
        let shallow = call_collection("struct_copy", std::slice::from_ref(&s)).unwrap();
        let deep = call_collection("struct_deep_copy", std::slice::from_ref(&s)).unwrap();
        if let Value::Struct(inner) = s.get_field("b") {
            inner.set("c", 5.0.into());
        }
        assert_eq!(shallow.get_field("b").get_field("c").as_number(), 5.0);
        assert_eq!(deep.get_field("b").get_field("c").as_number(), 2.0);
        assert!(call_collection("arr_copy", std::slice::from_ref(&s)).is_err());
        let m = call_collection(
            "struct_merge",
            &[st(vec![("x", 1.0.into()), ("y", 1.0.into())]), st(vec![("y", 2.0.into()), ("w", 3.0.into())])],
        )
        .unwrap();
        assert_eq!(codec::json_str(&m, false), r#"{"x":1,"y":2,"w":3}"#);
        assert_eq!(call_pure("get", &[s.clone(), "q".into(), 7.0.into()]).unwrap().as_number(), 7.0);
        assert!(call_pure("has_key", &[s.clone(), "z".into()]).unwrap().as_bool());
        assert_eq!(call_pure("keys", std::slice::from_ref(&s)).unwrap().len(), 2);
    }

    #[test]
    fn data_family() {
        let v = call_pure("json_parse", &[r#"{"name":"kim"}"#.into()]).unwrap();
        assert_eq!(call_pure("json_get", &[v.clone(), "name".into()]).unwrap().as_string(), "kim");
        assert_eq!(call_pure("json_str", std::slice::from_ref(&v)).unwrap().as_string(), r#"{"name":"kim"}"#);
        assert!(call_pure("yaml_str", std::slice::from_ref(&v)).unwrap().as_string().contains("name: kim"));
        assert_eq!(call_pure("properties_parse", &["a=1".into()]).unwrap().get_field("a").as_string(), "1");
        let x = call_pure("xml_parse", &["<root><name>t</name></root>".into()]).unwrap();
        assert_eq!(call_pure("xml_get", &[x, "name".into()]).unwrap().get_field("_text").as_string(), "t");
        assert!(call_pure("now", &[]).unwrap().as_number() > 1.6e12);
        assert_eq!(value_to_param_string(&42.0.into()), "42");
        assert_eq!(value_to_param_string(&st(vec![("b", 1.5.into()), ("a", true.into())])), "a=true,b=1.5");
    }
}
