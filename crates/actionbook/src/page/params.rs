// SPDX-License-Identifier: AGPL-3.0-only

//! One header `@param` line = one input (ported from ctrlbay `PageParam`).
//!
//! `@param = <name>: <type>[ = <default>][, required][, min N][, max N][, "<label>"]`
//! with type `string | number | bool | duration | host | enum(a|b|c)`.

use crate::Value;

pub const TYPES: &[&str] = &["string", "number", "bool", "duration", "host", "enum"];

#[derive(Debug, Clone, PartialEq)]
pub struct PageParam {
    pub name: String,
    pub r#type: String,
    pub default: Option<String>,
    pub required: bool,
    pub min: Option<f64>,
    pub max: Option<f64>,
    pub label: Option<String>,
    /// Allowed values of an `enum(...)`.
    pub options: Vec<String>,
}

impl PageParam {
    /// Reads the value of `@param` (after `=`). The error is the reason shown to the author.
    pub fn parse(spec: &str) -> Result<PageParam, String> {
        let colon = spec.find(':').filter(|c| *c > 0).ok_or("@param needs \"<name>: <type>\"")?;
        let name = spec[..colon].trim().to_string();
        let ident = regex::Regex::new(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$").unwrap();
        if !ident.is_match(&name) {
            return Err(format!("@param name \"{name}\" is not a valid identifier"));
        }
        if name == "params" || name == "ws" {
            return Err(format!("@param name \"{name}\" is reserved"));
        }
        let parts = split_top_level(&spec[colon + 1..]);
        let head = parts[0].trim();
        let (mut ty, default) = match head.find('=') {
            Some(eq) => (head[..eq].trim().to_string(), Some(unquote(head[eq + 1..].trim()))),
            None => (head.to_string(), None),
        };
        let mut options = Vec::new();
        if ty.starts_with("enum(") && ty.ends_with(')') {
            options = ty[5..ty.len() - 1].split('|').map(|v| v.trim().to_string()).filter(|v| !v.is_empty()).collect();
            if options.is_empty() {
                return Err(format!("@param {name}: enum() needs values, e.g. enum(a|b)"));
            }
            ty = "enum".into();
        }
        if !TYPES.contains(&ty.as_str()) {
            return Err(format!(
                "@param {name}: unknown type \"{ty}\" (string, number, bool, duration, host, enum(a|b))"
            ));
        }
        let mut p =
            PageParam { name, r#type: ty, default, required: false, min: None, max: None, label: None, options };
        for part in &parts[1..] {
            let t = part.trim();
            if t == "required" {
                p.required = true;
            } else if let Some(v) = t.strip_prefix("min ") {
                p.min = Some(number(&p.name, v)?);
            } else if let Some(v) = t.strip_prefix("max ") {
                p.max = Some(number(&p.name, v)?);
            } else if t.len() >= 2 && t.starts_with('"') && t.ends_with('"') {
                p.label = Some(unquote(t));
            } else {
                return Err(format!("@param {}: unknown option \"{t}\" (required, min N, max N, \"label\")", p.name));
            }
        }
        if let Some(d) = p.default.clone() {
            // The default must keep the type and range too.
            p.convert(Some(&d))?;
        }
        Ok(p)
    }

    /// Turns a run input (text) into a typed value. Empty uses the default; with no default a
    /// required param is an error, otherwise the type's empty value.
    pub fn convert(&self, raw: Option<&str>) -> Result<Value, String> {
        let v = match raw.filter(|r| !r.is_empty()) {
            Some(r) => Some(r.to_string()),
            None => self.default.clone(),
        };
        let Some(v) = v.filter(|v| !v.is_empty()) else {
            if self.required {
                return Err(format!("param {} is required", self.name));
            }
            return Ok(match self.r#type.as_str() {
                "number" => Value::Null,
                "bool" => Value::Bool(false),
                _ => Value::str(""),
            });
        };
        match self.r#type.as_str() {
            "number" => {
                let d: f64 = v.trim().parse().map_err(|_| format!("param {} must be a number: {v}", self.name))?;
                if self.min.is_some_and(|m| d < m) {
                    return Err(format!("param {} must be >= {}", self.name, fmt(self.min.unwrap())));
                }
                if self.max.is_some_and(|m| d > m) {
                    return Err(format!("param {} must be <= {}", self.name, fmt(self.max.unwrap())));
                }
                Ok(Value::Number(d))
            }
            "bool" => match v.trim().to_lowercase().as_str() {
                "true" => Ok(Value::Bool(true)),
                "false" => Ok(Value::Bool(false)),
                _ => Err(format!("param {} must be true or false: {v}", self.name)),
            },
            "enum" => {
                if !self.options.contains(&v) {
                    return Err(format!("param {} must be one of {}: {v}", self.name, self.options.join("|")));
                }
                Ok(Value::str(v))
            }
            "duration" => {
                if super::query_duration_ms(v.trim()).is_none() {
                    return Err(format!("param {} must be a duration such as 30m, 24h or 7d: {v}", self.name));
                }
                Ok(Value::str(v.trim()))
            }
            // A host is a VIRCA host id or hostname (text).
            _ => Ok(Value::str(v)),
        }
    }
}

fn number(name: &str, s: &str) -> Result<f64, String> {
    s.trim().parse().map_err(|_| format!("@param {name}: min/max needs a number: {}", s.trim()))
}

fn fmt(d: f64) -> String {
    if d == d.trunc() {
        format!("{}", d as i64)
    } else {
        format!("{d}")
    }
}

fn unquote(s: &str) -> String {
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        s[1..s.len() - 1].replace("\\\"", "\"")
    } else {
        s.to_string()
    }
}

/// Splits on commas outside quotes and parentheses.
fn split_top_level(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let (mut depth, mut quote, mut cur, mut prev) = (0i32, false, String::new(), '\0');
    for c in s.chars() {
        if c == '"' && prev != '\\' {
            quote = !quote;
        } else if !quote && c == '(' {
            depth += 1;
        } else if !quote && c == ')' {
            depth -= 1;
        } else if !quote && depth == 0 && c == ',' {
            out.push(std::mem::take(&mut cur));
            prev = c;
            continue;
        }
        cur.push(c);
        prev = c;
    }
    out.push(cur);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_types_options_and_defaults() {
        let p = PageParam::parse(" warn: number = 80, min 50, max 99, \"Warn at\"").unwrap();
        assert_eq!((p.name.as_str(), p.r#type.as_str()), ("warn", "number"));
        assert_eq!((p.min, p.max, p.label.as_deref()), (Some(50.0), Some(99.0), Some("Warn at")));
        let e = PageParam::parse("lvl: enum(a|b) = a, required").unwrap();
        assert_eq!(e.options, vec!["a", "b"]);
        assert!(e.required);
        assert!(PageParam::parse("x: thing").unwrap_err().contains("unknown type"));
        assert!(PageParam::parse("w: number = 5, min 10").is_err());
        assert!(PageParam::parse("params: string").unwrap_err().contains("reserved"));
        assert!(PageParam::parse("r: duration = 1x").is_err());
    }

    #[test]
    fn converts_inputs() {
        let n = PageParam::parse("n: number = 2").unwrap();
        assert_eq!(n.convert(None).unwrap(), Value::Number(2.0));
        assert_eq!(n.convert(Some("21")).unwrap(), Value::Number(21.0));
        assert!(n.convert(Some("abc")).unwrap_err().contains("must be a number"));
        let r = PageParam::parse("who: string, required").unwrap();
        assert!(r.convert(Some("")).unwrap_err().contains("required"));
        let b = PageParam::parse("on: bool").unwrap();
        assert_eq!(b.convert(None).unwrap(), Value::Bool(false));
        assert_eq!(b.convert(Some("TRUE")).unwrap(), Value::Bool(true));
    }
}
