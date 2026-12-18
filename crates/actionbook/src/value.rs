// SPDX-License-Identifier: AGPL-3.0-only

//! Dynamic values of the ActionBook language (mirrors Go `lang/value.go`).
//!
//! Arrays and structs have reference semantics: cloning a [`Value`] shares the underlying
//! container, so a write through one name is seen through every other name holding it (as Go's
//! `*lang.Value` does). Struct keys keep insertion order.

use std::fmt::Write as _;
use std::sync::{Arc, Mutex, MutexGuard};

use indexmap::IndexMap;

/// Iterator state used by the `for arr { arr.current / arr.index }` loop form.
#[derive(Debug, Clone, Default)]
pub(crate) struct IterState {
    pub index: usize,
    pub current: Option<Value>,
}

#[derive(Debug, Default)]
pub(crate) struct ArrInner {
    pub items: Vec<Value>,
    pub iter: Option<IterState>,
}

/// Shared, mutable array.
#[derive(Debug, Clone, Default)]
pub struct Array(pub(crate) Arc<Mutex<ArrInner>>);

/// Shared, mutable struct with insertion-ordered keys.
#[derive(Debug, Clone, Default)]
pub struct Struct(pub(crate) Arc<Mutex<IndexMap<String, Value>>>);

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Array {
    pub fn new(items: Vec<Value>) -> Self {
        Array(Arc::new(Mutex::new(ArrInner { items, iter: None })))
    }
    /// Snapshot of the items (elements are shared, not deep-copied).
    pub fn items(&self) -> Vec<Value> {
        lock(&self.0).items.clone()
    }
    pub fn len(&self) -> usize {
        lock(&self.0).items.len()
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    pub fn get(&self, idx: usize) -> Option<Value> {
        lock(&self.0).items.get(idx).cloned()
    }
    pub fn push(&self, v: Value) {
        lock(&self.0).items.push(v);
    }
    pub(crate) fn with<R>(&self, f: impl FnOnce(&mut Vec<Value>) -> R) -> R {
        f(&mut lock(&self.0).items)
    }
    pub(crate) fn set_iter(&self, it: Option<IterState>) {
        lock(&self.0).iter = it;
    }
    pub(crate) fn iter_state(&self) -> Option<IterState> {
        lock(&self.0).iter.clone()
    }
    pub fn ptr_eq(&self, other: &Array) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Struct {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn from_pairs(pairs: Vec<(String, Value)>) -> Self {
        let s = Struct::new();
        for (k, v) in pairs {
            s.set(&k, v);
        }
        s
    }
    /// Set a field: a new key goes to the end, an existing key keeps its place.
    pub fn set(&self, key: &str, v: Value) {
        let mut m = lock(&self.0);
        if let Some(slot) = m.get_mut(key) {
            *slot = v;
        } else {
            m.insert(key.to_string(), v);
        }
    }
    pub fn get(&self, key: &str) -> Option<Value> {
        lock(&self.0).get(key).cloned()
    }
    pub fn contains(&self, key: &str) -> bool {
        lock(&self.0).contains_key(key)
    }
    pub fn remove(&self, key: &str) -> Option<Value> {
        lock(&self.0).shift_remove(key)
    }
    pub fn keys(&self) -> Vec<String> {
        lock(&self.0).keys().cloned().collect()
    }
    /// Snapshot of (key, value) pairs in order.
    pub fn entries(&self) -> Vec<(String, Value)> {
        lock(&self.0).iter().map(|(k, v)| (k.clone(), v.clone())).collect()
    }
    pub fn len(&self) -> usize {
        lock(&self.0).len()
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    pub fn ptr_eq(&self, other: &Struct) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

/// A script value.
#[derive(Debug, Clone, Default)]
pub enum Value {
    #[default]
    Null,
    Number(f64),
    String(String),
    Bool(bool),
    Array(Array),
    Struct(Struct),
}

impl From<&str> for Value {
    fn from(s: &str) -> Self {
        Value::String(s.to_string())
    }
}
impl From<String> for Value {
    fn from(s: String) -> Self {
        Value::String(s)
    }
}
impl From<f64> for Value {
    fn from(n: f64) -> Self {
        Value::Number(n)
    }
}
impl From<bool> for Value {
    fn from(b: bool) -> Self {
        Value::Bool(b)
    }
}

pub(crate) const MAX_VALUE_DEPTH: usize = 128;

/// Strict structural equality (same types, deep); the script's `==` is [`Value::equals`].
impl PartialEq for Value {
    fn eq(&self, o: &Value) -> bool {
        self.eq_depth(o, 0)
    }
}

impl Value {
    fn eq_depth(&self, o: &Value, depth: usize) -> bool {
        if depth > MAX_VALUE_DEPTH {
            return false;
        }
        match (self, o) {
            (Value::Null, Value::Null) => true,
            (Value::Number(a), Value::Number(b)) => a == b,
            (Value::String(a), Value::String(b)) => a == b,
            (Value::Bool(a), Value::Bool(b)) => a == b,
            (Value::Array(a), Value::Array(b)) => {
                if a.ptr_eq(b) {
                    return true;
                }
                let (x, y) = (a.items(), b.items());
                x.len() == y.len() && x.iter().zip(y.iter()).all(|(p, q)| p.eq_depth(q, depth + 1))
            }
            (Value::Struct(a), Value::Struct(b)) => {
                if a.ptr_eq(b) {
                    return true;
                }
                let (x, y) = (a.entries(), b.entries());
                x.len() == y.len()
                    && x.iter().zip(y.iter()).all(|((ka, va), (kb, vb))| ka == kb && va.eq_depth(vb, depth + 1))
            }
            _ => false,
        }
    }
}

/// Go's `float64(int64(n)) == n` check.
pub(crate) fn is_integral(n: f64) -> bool {
    n.is_finite() && n.fract() == 0.0 && n.abs() < 9.2e18
}

/// Go `fmt.Sprintf("%v", f)` for a float64 (shortest repr, %g style with exponent threshold 21).
pub(crate) fn go_fmt_v(n: f64) -> String {
    if n.is_nan() {
        return "NaN".into();
    }
    if n.is_infinite() {
        return if n > 0.0 { "+Inf".into() } else { "-Inf".into() };
    }
    if n == 0.0 {
        return if n.is_sign_negative() { "-0".into() } else { "0".into() };
    }
    let e = format!("{:e}", n); // shortest digits, e.g. "1.5e-5"
    let (mant, exp) = e.split_once('e').unwrap_or((&e, "0"));
    let exp: i32 = exp.parse().unwrap_or(0);
    if !(-4..21).contains(&exp) {
        let sign = if exp < 0 { '-' } else { '+' };
        format!("{}e{}{:02}", mant, sign, exp.abs())
    } else {
        format!("{}", n)
    }
}

/// Number to string the way `AsString` / `ToJSON` do (`%d` for integral values).
pub(crate) fn num_str(n: f64) -> String {
    if is_integral(n) {
        format!("{}", n as i64)
    } else {
        go_fmt_v(n)
    }
}

impl Value {
    pub fn str(s: impl Into<String>) -> Value {
        Value::String(s.into())
    }
    pub fn array(items: Vec<Value>) -> Value {
        Value::Array(Array::new(items))
    }
    pub fn empty_struct() -> Value {
        Value::Struct(Struct::new())
    }
    pub fn from_pairs(pairs: Vec<(&str, Value)>) -> Value {
        Value::Struct(Struct::from_pairs(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect()))
    }

    pub fn type_name(&self) -> &'static str {
        match self {
            Value::Null => "null",
            Value::Number(_) => "number",
            Value::String(_) => "string",
            Value::Bool(_) => "bool",
            Value::Array(_) => "array",
            Value::Struct(_) => "struct",
        }
    }
    pub fn is_null(&self) -> bool {
        matches!(self, Value::Null)
    }
    pub fn is_string(&self) -> bool {
        matches!(self, Value::String(_))
    }
    pub fn is_number(&self) -> bool {
        matches!(self, Value::Number(_))
    }
    pub fn is_bool(&self) -> bool {
        matches!(self, Value::Bool(_))
    }
    pub fn is_array(&self) -> bool {
        matches!(self, Value::Array(_))
    }
    pub fn is_struct(&self) -> bool {
        matches!(self, Value::Struct(_))
    }
    /// Null, empty array or empty struct.
    pub fn is_none(&self) -> bool {
        match self {
            Value::Null => true,
            Value::Array(a) => a.is_empty(),
            Value::Struct(s) => s.is_empty(),
            _ => false,
        }
    }

    pub fn as_number(&self) -> f64 {
        match self {
            Value::Number(n) => *n,
            Value::String(s) => parse_go_float(s).unwrap_or(0.0),
            Value::Bool(b) if *b => 1.0,
            _ => 0.0,
        }
    }

    pub fn as_bool(&self) -> bool {
        match self {
            Value::Null => false,
            Value::Number(n) => *n != 0.0,
            Value::String(s) => !s.is_empty() && s.to_lowercase() != "false",
            Value::Bool(b) => *b,
            Value::Array(a) => !a.is_empty(),
            Value::Struct(s) => !s.is_empty(),
        }
    }

    /// Go `AsString`.
    pub fn as_string(&self) -> String {
        self.as_string_depth(0)
    }

    fn as_string_depth(&self, depth: usize) -> String {
        if depth > MAX_VALUE_DEPTH {
            return "\"[cyclic]\"".into();
        }
        match self {
            Value::Null => "null".into(),
            Value::Number(n) => num_str(*n),
            Value::String(s) => s.clone(),
            Value::Bool(b) => b.to_string(),
            Value::Array(a) => {
                let parts: Vec<String> = a.items().iter().map(|e| e.as_string_depth(depth + 1)).collect();
                format!("[{}]", parts.join(", "))
            }
            Value::Struct(_) => self.lang_json_depth(depth),
        }
    }

    /// Go `ToJSON` (the loose form used inside `AsString`; strings are not escaped).
    fn lang_json_depth(&self, depth: usize) -> String {
        if depth > MAX_VALUE_DEPTH {
            return "null".into();
        }
        match self {
            Value::Null => "null".into(),
            Value::Number(n) => num_str(*n),
            Value::String(s) => format!("\"{}\"", s),
            Value::Bool(b) => b.to_string(),
            Value::Array(a) => {
                let parts: Vec<String> = a.items().iter().map(|e| e.lang_json_depth(depth + 1)).collect();
                format!("[{}]", parts.join(", "))
            }
            Value::Struct(s) => {
                let mut out = String::from("{");
                for (i, (k, v)) in s.entries().iter().enumerate() {
                    if i > 0 {
                        out.push_str(", ");
                    }
                    let _ = write!(out, "\"{}\":{}", k, v.lang_json_depth(depth + 1));
                }
                out.push('}');
                out
            }
        }
    }

    /// Length of an array, struct (key count) or string (bytes); 0 otherwise.
    pub fn len(&self) -> usize {
        match self {
            Value::Array(a) => a.len(),
            Value::Struct(s) => s.len(),
            Value::String(s) => s.len(),
            _ => 0,
        }
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Index access (`a[i]`); null when out of range or not an array.
    pub fn get_index(&self, idx: i64) -> Value {
        if let Value::Array(a) = self {
            if idx >= 0 {
                return a.get(idx as usize).unwrap_or_default();
            }
        }
        Value::Null
    }

    /// Field access (`s.f`), including the special fields `len`, `current`, `index`.
    pub fn get_field(&self, name: &str) -> Value {
        if let Value::Struct(s) = self {
            if let Some(v) = s.get(name) {
                return v;
            }
        }
        match name {
            "len" => Value::Number(self.len() as f64),
            "current" => {
                if let Value::Array(a) = self {
                    if let Some(IterState { current: Some(c), .. }) = a.iter_state() {
                        return c;
                    }
                }
                Value::Null
            }
            "index" => {
                if let Value::Array(a) = self {
                    if let Some(it) = a.iter_state() {
                        return Value::Number(it.index as f64);
                    }
                }
                Value::Null
            }
            _ => Value::Null,
        }
    }

    /// Deep copy (Go `Clone`).
    pub fn deep_clone(&self) -> Value {
        self.deep_clone_depth(0)
    }

    fn deep_clone_depth(&self, depth: usize) -> Value {
        if depth > MAX_VALUE_DEPTH {
            return Value::Null;
        }
        match self {
            Value::Array(a) => Value::array(a.items().iter().map(|e| e.deep_clone_depth(depth + 1)).collect()),
            Value::Struct(s) => Value::Struct(Struct::from_pairs(
                s.entries().into_iter().map(|(k, v)| (k, v.deep_clone_depth(depth + 1))).collect(),
            )),
            other => other.clone(),
        }
    }

    pub(crate) fn add(&self, o: &Value) -> Value {
        if let (Value::Number(a), Value::Number(b)) = (self, o) {
            return Value::Number(a + b);
        }
        Value::String(self.as_string() + &o.as_string())
    }
    pub(crate) fn sub(&self, o: &Value) -> Value {
        Value::Number(self.as_number() - o.as_number())
    }
    pub(crate) fn mul(&self, o: &Value) -> Value {
        Value::Number(self.as_number() * o.as_number())
    }
    pub(crate) fn div(&self, o: &Value) -> Value {
        let d = o.as_number();
        if d == 0.0 {
            return Value::Number(0.0);
        }
        Value::Number(self.as_number() / d)
    }
    pub(crate) fn rem(&self, o: &Value) -> Value {
        let d = go_int(o.as_number());
        if d == 0 {
            return Value::Number(0.0);
        }
        Value::Number(go_int(self.as_number()).wrapping_rem(d) as f64)
    }

    /// The script's `==` (Go `Equals`): different types compare as strings.
    pub fn equals(&self, o: &Value) -> bool {
        self.equals_depth(o, 0)
    }

    fn equals_depth(&self, o: &Value, depth: usize) -> bool {
        if depth > MAX_VALUE_DEPTH {
            return false;
        }
        match (self, o) {
            (Value::Null, Value::Null) => true,
            (Value::Number(a), Value::Number(b)) => a == b,
            (Value::String(a), Value::String(b)) => a == b,
            (Value::Bool(a), Value::Bool(b)) => a == b,
            (Value::Array(a), Value::Array(b)) => {
                if a.ptr_eq(b) {
                    return true;
                }
                let (x, y) = (a.items(), b.items());
                x.len() == y.len() && x.iter().zip(y.iter()).all(|(p, q)| p.equals_depth(q, depth + 1))
            }
            (Value::Struct(a), Value::Struct(b)) => {
                if a.ptr_eq(b) {
                    return true;
                }
                let (x, y) = (a.entries(), b.clone());
                x.len() == y.len()
                    && x.iter().all(|(k, v)| y.get(k).map(|w| v.equals_depth(&w, depth + 1)).unwrap_or(false))
            }
            _ if std::mem::discriminant(self) != std::mem::discriminant(o) => self.as_string() == o.as_string(),
            _ => false,
        }
    }

    /// Numeric comparison (-1, 0, 1).
    pub fn compare(&self, o: &Value) -> i32 {
        let (a, b) = (self.as_number(), o.as_number());
        if a < b {
            -1
        } else if a > b {
            1
        } else {
            0
        }
    }

    /// Convert to a `serde_json::Value` (struct key order is kept).
    pub fn to_json(&self) -> serde_json::Value {
        self.to_json_depth(0)
    }

    fn to_json_depth(&self, depth: usize) -> serde_json::Value {
        use serde_json::Value as J;
        if depth > MAX_VALUE_DEPTH {
            return J::Null;
        }
        match self {
            Value::Null => J::Null,
            Value::Bool(b) => J::Bool(*b),
            Value::Number(n) => {
                if is_integral(*n) {
                    J::from(*n as i64)
                } else {
                    serde_json::Number::from_f64(*n).map(J::Number).unwrap_or(J::Null)
                }
            }
            Value::String(s) => J::String(s.clone()),
            Value::Array(a) => J::Array(a.items().iter().map(|e| e.to_json_depth(depth + 1)).collect()),
            Value::Struct(s) => {
                let mut m = serde_json::Map::new();
                for (k, v) in s.entries() {
                    m.insert(k, v.to_json_depth(depth + 1));
                }
                J::Object(m)
            }
        }
    }

    /// Build a value from a `serde_json::Value`.
    pub fn from_json(j: &serde_json::Value) -> Value {
        use serde_json::Value as J;
        match j {
            J::Null => Value::Null,
            J::Bool(b) => Value::Bool(*b),
            J::Number(n) => Value::Number(n.as_f64().unwrap_or(0.0)),
            J::String(s) => Value::String(s.clone()),
            J::Array(a) => Value::array(a.iter().map(Value::from_json).collect()),
            J::Object(m) => {
                Value::Struct(Struct::from_pairs(m.iter().map(|(k, v)| (k.clone(), Value::from_json(v))).collect()))
            }
        }
    }
}

/// Go `int64(f)` conversion (truncation; out-of-range saturates here instead of being undefined).
pub(crate) fn go_int(f: f64) -> i64 {
    if f.is_nan() {
        0
    } else {
        f as i64
    }
}

/// Go `strconv.ParseFloat(s, 64)` accepting the common forms (no surrounding spaces).
pub(crate) fn parse_go_float(s: &str) -> Option<f64> {
    if s.is_empty() || s.trim() != s {
        return None;
    }
    let l = s.to_ascii_lowercase();
    let body = l.trim_start_matches(['+', '-']);
    match body {
        "inf" | "infinity" => return Some(if l.starts_with('-') { f64::NEG_INFINITY } else { f64::INFINITY }),
        "nan" => return Some(f64::NAN),
        _ => {}
    }
    if !body.chars().all(|c| c.is_ascii_digit() || matches!(c, '.' | 'e' | '+' | '-')) {
        return None;
    }
    s.parse::<f64>().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reference_semantics_array() {
        let a = Value::array(vec![Value::Number(1.0)]);
        let b = a.clone();
        if let Value::Array(arr) = &b {
            arr.push(Value::Number(2.0));
        }
        assert_eq!(a.len(), 2);
    }

    #[test]
    fn struct_key_order_is_insertion_order() {
        let s = Struct::new();
        s.set("z", 1.0.into());
        s.set("a", 2.0.into());
        s.set("z", 3.0.into());
        assert_eq!(s.keys(), vec!["z", "a"]);
        s.remove("z");
        s.set("z", 4.0.into());
        assert_eq!(s.keys(), vec!["a", "z"]);
    }

    #[test]
    fn number_formatting_matches_go() {
        assert_eq!(num_str(3.0), "3");
        assert_eq!(num_str(2.75), "2.75");
        assert_eq!(num_str(0.00001), "1e-05");
        assert_eq!(num_str(0.0001), "0.0001");
        assert_eq!(go_fmt_v(1e21), "1e+21");
        assert_eq!(num_str(-10.0), "-10");
    }

    #[test]
    fn as_string_and_equality() {
        let s = Value::from_pairs(vec![("a", 1.0.into()), ("b", "x".into())]);
        assert_eq!(s.as_string(), "{\"a\":1, \"b\":\"x\"}");
        assert_eq!(Value::array(vec![1.0.into(), "a".into()]).as_string(), "[1, a]");
        assert!(Value::Number(1.0).equals(&"1".into()));
        assert!(Value::array(vec![1.0.into()]).equals(&Value::array(vec!["1".into()])));
        let x = Value::from_pairs(vec![("a", 1.0.into()), ("b", 2.0.into())]);
        let y = Value::from_pairs(vec![("b", 2.0.into()), ("a", 1.0.into())]);
        assert!(x.equals(&y));
        assert!(x.equals(&x.clone()));
    }

    #[test]
    fn truthiness_and_numbers() {
        assert!(!Value::str("false").as_bool());
        assert!(!Value::str("").as_bool());
        assert!(Value::str("0").as_bool());
        assert!(!Value::array(vec![]).as_bool());
        assert_eq!(Value::str("3.5").as_number(), 3.5);
        assert_eq!(Value::str(" 3").as_number(), 0.0);
        assert_eq!(Value::Number(7.0).rem(&Value::Number(0.0)).as_number(), 0.0);
        assert_eq!(Value::Number(7.5).rem(&Value::Number(2.0)).as_number(), 1.0);
    }

    #[test]
    fn json_round_trip_keeps_order() {
        let j: serde_json::Value = serde_json::from_str(r#"{"z":1,"a":[true,null,"s"],"m":1.5}"#).unwrap();
        let v = Value::from_json(&j);
        if let Value::Struct(s) = &v {
            assert_eq!(s.keys(), vec!["z", "a", "m"]);
        }
        assert_eq!(v.to_json(), j);
    }

    #[test]
    fn cyclic_values_do_not_overflow_stack() {
        let a = Value::array(vec![]);
        if let Value::Array(arr) = &a {
            arr.push(a.clone());
        }
        let b = Value::array(vec![]);
        if let Value::Array(arr) = &b {
            arr.push(b.clone());
        }
        let _ = a.as_string();
        let _ = a.to_json();
        let _ = a.deep_clone();
        assert!(!a.equals(&b));
        assert!(a != b);
    }
}
