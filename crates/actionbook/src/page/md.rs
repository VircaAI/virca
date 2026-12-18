// SPDX-License-Identifier: AGPL-3.0-only

//! Markdown fragments and the small JSON writer of the output blocks (ported from ctrlbay `Md`
//! and `Json`).
//!
//! A fragment is the value `{__md: "…"}`: table(), chart() and the other output functions return
//! one, and print / `{%= %}` / md_escape write it as is instead of escaping it.

use serde_json::Value as J;

use crate::{Struct, Value};

pub const KEY: &str = "__md";

/// A Markdown fragment value.
pub fn of(markdown: impl Into<String>) -> Value {
    Value::Struct(Struct::from_pairs(vec![(KEY.to_string(), Value::str(markdown))]))
}

/// The Markdown of a fragment, or None for any other value.
pub fn text(v: &Value) -> Option<String> {
    let Value::Struct(s) = v else { return None };
    if s.len() != 1 {
        return None;
    }
    match s.get(KEY) {
        Some(Value::String(t)) => Some(t),
        _ => None,
    }
}

/// What print writes: a fragment as is, a string as is (it is structure), other values as text,
/// null as nothing.
pub fn printable(v: &Value) -> String {
    if v.is_null() {
        return String::new();
    }
    text(v).unwrap_or_else(|| v.as_string())
}

/// A data value as Markdown text: special characters get `\`, `|` and newlines are made safe for tables.
pub fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '\\' | '`' | '*' | '_' | '[' | ']' | '<' | '>' | '#' | '|' | '~' => {
                out.push('\\');
                out.push(c);
            }
            '-' | '+' | '!' => {
                if out.is_empty() {
                    out.push('\\');
                }
                out.push(c);
            }
            '\n' => out.push(' '),
            '\r' => {}
            c => out.push(c),
        }
    }
    out
}

/// One value as data text (before escaping).
pub fn plain(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::Array(a) => a.items().iter().map(plain).collect::<Vec<_>>().join(", "),
        _ => text(v).unwrap_or_else(|| v.as_string()),
    }
}

/// Writes JSON for the ```chart / ```value blocks: null object members are left out, numbers
/// are integers when whole, otherwise 6 significant digits.
pub fn json(v: &J) -> String {
    let mut out = String::new();
    write(&mut out, v);
    out
}

fn write(out: &mut String, v: &J) {
    match v {
        J::Null => out.push_str("null"),
        J::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        J::Number(n) => {
            if let Some(i) = n.as_i64() {
                out.push_str(&i.to_string());
            } else {
                out.push_str(&num(n.as_f64().unwrap_or(f64::NAN)));
            }
        }
        J::String(s) => string(out, s),
        J::Array(a) => {
            out.push('[');
            for (k, x) in a.iter().enumerate() {
                if k > 0 {
                    out.push(',');
                }
                write(out, x);
            }
            out.push(']');
        }
        J::Object(m) => {
            out.push('{');
            let mut first = true;
            for (k, x) in m {
                if x.is_null() {
                    continue;
                }
                if !first {
                    out.push(',');
                }
                first = false;
                string(out, k);
                out.push(':');
                write(out, x);
            }
            out.push('}');
        }
    }
}

/// 6 significant digits, whole numbers as integers; NaN and infinities are null.
pub fn num(d: f64) -> String {
    if !d.is_finite() {
        return "null".into();
    }
    if d == d.round() && d.abs() < 1e15 {
        return format!("{}", d as i64);
    }
    let rounded: f64 = format!("{d:.5e}").parse().unwrap_or(d);
    format!("{rounded}")
}

fn string(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// A number as a JSON value (NaN and infinities become null).
pub fn jnum(d: f64) -> J {
    serde_json::Number::from_f64(d).map(J::Number).unwrap_or(J::Null)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escape_keeps_fragments() {
        assert_eq!(escape("a|b #c"), "a\\|b \\#c");
        assert_eq!(escape("- x"), "\\- x");
        assert_eq!(printable(&of("| a |\n")), "| a |\n");
        assert_eq!(printable(&Value::Null), "");
    }

    #[test]
    fn json_numbers_and_nulls() {
        assert_eq!(num(3.0), "3");
        assert_eq!(num(81.234567), "81.2346");
        assert_eq!(num(0.000000123456789), "0.000000123457");
        let v = serde_json::json!({"a": null, "b": [1.5, null], "c": "x\"y"});
        assert_eq!(json(&v), "{\"b\":[1.5,null],\"c\":\"x\\\"y\"}");
    }
}
