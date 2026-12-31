// SPDX-License-Identifier: AGPL-3.0-only

//! Adapters are mapping definitions, not code. A definition says where in a product's event body
//! each common field is; this module runs any definition. Built-in ones live in
//! `library/adapters/*.yaml`.
//!
//! ```yaml
//! name: whatap
//! each: alerts                 # optional: one alert per element of this array
//! labels_from: [^commonLabels, labels]   # objects whose entries become labels (^ = body root)
//! labels: [pcode, oid]         # single values; the label key is the last path segment
//! fields:
//!   name:     {first: [title, metricName]}
//!   severity: {path: level, map: {Critical: critical}, default: warning}
//!   host:     {path: labels.instance, regex: "^([^:]+)"}
//!   starts_ms: {path: time, time: auto}
//! fingerprint: [pcode, oid, metricName]   # keys, or a field spec such as {path: fingerprint}
//! ```
//!
//! A definition also gives a source's receiving defaults (a source may override them):
//!
//! - `mode: alerts` (default): alerts go through the grouping rules; `group_default: {by, time}`
//!   groups what no priority rule took before the catch-all does.
//! - `mode: incidents`: the sender sends incidents with states. `incident:` says where the
//!   sender's id (`key`), the VIRCA name and attrs, the state (mapped by `states`), the page
//!   (`url`) and who acted (`actor`) are; one sender id is one VIRCA incident.
//! - `close: sender` (default) closes on the sender's resolve; `close: manual` leaves closing to
//!   people, the AI and response rules (for senders that never resolve).
//! - `only: {path, in: [...]}` keeps only the events whose value at `path` is listed (others are
//!   recorded and make no alert).
//! - `signature: {header, format, list}` says where a sender puts its HMAC-SHA256 signature of the
//!   body when the source has a secret (default: `X-Virca-Signature` or `X-Hub-Signature-256`,
//!   `sha256=<hex>`).

use std::collections::BTreeMap;

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::grouping::Time;
use crate::{Alert, SenderIncident, Severity};

pub const FIELDS: &[&str] =
    &["name", "status", "severity", "host", "service", "group", "summary", "description", "starts_ms"];

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Definition {
    pub name: String,
    #[serde(default)]
    pub version: i64,
    #[serde(default)]
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub each: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub labels_from: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub labels: Vec<String>,
    #[serde(default)]
    pub fields: BTreeMap<String, Spec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<Fingerprint>,
    /// The receiving defaults for a source using this adapter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<Mode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub close: Option<Close>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_default: Option<GroupDefault>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub only: Option<Only>,
    /// Incidents mode: where the sender's incident is in the body.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incident: Option<IncidentMap>,
    /// Where the sender puts its signature (checked only when the source has a secret).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<Signature>,
}

/// A sender's HMAC-SHA256 signature of the raw body, keyed with the source's secret.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signature {
    /// The header it comes in (case-insensitive).
    pub header: String,
    /// The value with `<hex>` where the lowercase hex digest goes: `sha256=<hex>`, `v1=<hex>`, `<hex>`.
    #[serde(default = "default_signature_format")]
    pub format: String,
    /// The header may hold several comma-separated values (a sender rotating its secret); one must match.
    #[serde(default)]
    pub list: bool,
}

fn default_signature_format() -> String {
    "sha256=<hex>".into()
}

impl Signature {
    /// The signature value expected for a digest.
    pub fn expected(&self, digest_hex: &str) -> String {
        self.format.replace("<hex>", digest_hex)
    }

    /// Whether the header value carries the expected signature (constant-time comparison).
    pub fn matches(&self, header_value: &str, digest_hex: &str) -> bool {
        let want = self.expected(digest_hex);
        let same = |got: &str| {
            let got = got.trim();
            want.len() == got.len() && want.bytes().zip(got.bytes()).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0
        };
        if self.list {
            // Every value is compared, so the time does not tell which one matched.
            header_value.split(',').fold(false, |any, v| same(v) | any)
        } else {
            same(header_value)
        }
    }
}

/// Checks a signature config.
pub fn check_signature(s: &Signature) -> Result<(), String> {
    if s.header.trim().is_empty() || !s.header.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
        return Err("signature.header: a header name (letters, digits, - and _)".into());
    }
    if s.format.matches("<hex>").count() != 1 {
        return Err("signature.format: put <hex> once where the digest goes, e.g. sha256=<hex>".into());
    }
    Ok(())
}

/// How a source's events become incidents.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Alerts, grouped by the grouping rules.
    #[default]
    Alerts,
    /// The sender's own incidents, one VIRCA incident each.
    Incidents,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Alerts => "alerts",
            Mode::Incidents => "incidents",
        }
    }
}

/// Who closes a source's incidents.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Close {
    /// The sender's resolve (alerts mode: every alert resolved; incidents mode: its resolved state).
    #[default]
    Sender,
    /// Only people, the AI and response rules; the sender's resolves are recorded.
    Manual,
}

impl Close {
    pub fn as_str(self) -> &'static str {
        match self {
            Close::Sender => "sender",
            Close::Manual => "manual",
        }
    }
}

/// Alerts mode: how a source groups what no priority grouping rule took (before the catch-all).
/// The incident is named after the source and carries the attr `source`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupDefault {
    #[serde(default)]
    pub by: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time: Option<Time>,
}

/// Keep only events whose value at `path` is one of `in` (case-insensitive).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Only {
    pub path: String,
    #[serde(rename = "in")]
    pub values: Vec<String>,
}

/// Incidents mode: where the sender's incident is in an event.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IncidentMap {
    /// The sender's incident id (required).
    pub key: Spec,
    /// The VIRCA incident name; absent or empty: the source name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<Spec>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub attrs: BTreeMap<String, Spec>,
    /// The sender's state, mapped by `states`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<Spec>,
    #[serde(default)]
    pub states: States,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<Spec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<Spec>,
}

/// The sender's state values for open, acknowledged and resolved (case-insensitive). A value in
/// none of them changes nothing (an update).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct States {
    #[serde(default)]
    pub open: Vec<String>,
    #[serde(default)]
    pub ack: Vec<String>,
    #[serde(default)]
    pub resolved: Vec<String>,
}

impl States {
    /// `open`, `ack` or `resolved` for a sender's value; "" when none lists it.
    pub fn of(&self, v: &str) -> &'static str {
        let has = |l: &[String]| l.iter().any(|x| x.eq_ignore_ascii_case(v.trim()));
        if has(&self.resolved) {
            "resolved"
        } else if has(&self.ack) {
            "ack"
        } else if has(&self.open) {
            "open"
        } else {
            ""
        }
    }
}

/// Checks a group_default's `by` and `time` as a grouping rule's.
pub fn check_group_default(g: &GroupDefault) -> Result<(), String> {
    let spec = crate::grouping::Spec { by: g.by.clone(), time: g.time.clone(), ..Default::default() };
    crate::grouping::validate("group_default", &spec).map(|_| ()).map_err(|e| format!("group_default: {e}"))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Fingerprint {
    Keys(Vec<String>),
    Spec(Spec),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Spec {
    Path(String),
    Full(SpecFull),
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpecFull {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub first: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template: Option<String>,
    /// Value table, compared case-insensitively.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub map: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<String>,
    #[serde(default)]
    pub lower: bool,
    /// Keep the first capture group (or the whole match when there is none).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub regex: Option<String>,
    /// `auto` (epoch s or ms, or RFC 3339), `s`, `ms`, `rfc3339`. Only for starts_ms.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time: Option<String>,
}

impl Spec {
    fn full(&self) -> SpecFull {
        match self {
            Spec::Path(p) => SpecFull { path: Some(p.clone()), ..Default::default() },
            Spec::Full(f) => f.clone(),
        }
    }
}

/// Where the fingerprint comes from when neither the source nor the definition says. How alerts
/// group into incidents is the grouping rules' business ([`crate::grouping`]).
#[derive(Debug, Clone)]
pub struct Keys {
    pub fingerprint_by: Vec<String>,
}

impl Default for Keys {
    fn default() -> Self {
        Keys { fingerprint_by: vec!["source".into(), "name".into(), "host".into()] }
    }
}

/// A source's own overrides (empty = use the definition, then the defaults).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Overrides {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fingerprint_by: Vec<String>,
}

pub fn parse(yaml: &str) -> Result<Definition, String> {
    let d: Definition = serde_yaml::from_str(yaml).map_err(|e| format!("adapter definition: {e}"))?;
    validate(&d)?;
    Ok(d)
}

pub fn validate(d: &Definition) -> Result<(), String> {
    if d.name.is_empty()
        || !d.name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
    {
        return Err("name: a-z 0-9 _ -".into());
    }
    if d.name == "native" {
        return Err("native is the built-in common form; choose another name".into());
    }
    for (k, spec) in &d.fields {
        if !FIELDS.contains(&k.as_str()) {
            return Err(format!("fields.{k}: unknown field; use {}", FIELDS.join(", ")));
        }
        let f = spec.full();
        check_spec(k, &f)?;
        if k == "severity" {
            for v in f.map.values().chain(f.default.iter()) {
                if Severity::parse(v).is_none() {
                    return Err(format!("fields.severity: {v} is not normal, minor, warning, major or critical"));
                }
            }
        }
        if k == "status" {
            for v in f.map.values().chain(f.default.iter()) {
                if v != "firing" && v != "resolved" {
                    return Err(format!("fields.status: {v} is not firing or resolved"));
                }
            }
        }
        if f.time.is_some() && k != "starts_ms" {
            return Err(format!("fields.{k}: time is only for starts_ms"));
        }
    }
    if !d.fields.contains_key("name") {
        return Err("fields.name is required".into());
    }
    if let Some(Fingerprint::Spec(s)) = &d.fingerprint {
        check_spec("fingerprint", &s.full())?;
    }
    if let Some(o) = &d.only {
        if o.path.trim().is_empty() || o.values.is_empty() {
            return Err("only: give path and in: [values]".into());
        }
    }
    if let Some(g) = &d.group_default {
        check_group_default(g)?;
    }
    if let Some(s) = &d.signature {
        check_signature(s)?;
    }
    if let Some(m) = &d.incident {
        check_spec("incident.key", &m.key.full())?;
        for (k, s) in m.name.iter().map(|s| ("name", s)).chain(m.state.iter().map(|s| ("state", s))) {
            check_spec(&format!("incident.{k}"), &s.full())?;
        }
        for (k, s) in &m.attrs {
            check_spec(&format!("incident.attrs.{k}"), &s.full())?;
        }
        if m.state.is_some() && m.states == States::default() {
            return Err("incident.states: list the sender's open, ack and resolved values".into());
        }
    }
    if d.mode == Some(Mode::Incidents) && d.incident.is_none() {
        return Err("mode: incidents needs incident: {key, ...}".into());
    }
    if d.mode == Some(Mode::Incidents) && d.group_default.is_some() {
        return Err("group_default is for mode: alerts".into());
    }
    Ok(())
}

fn check_spec(k: &str, f: &SpecFull) -> Result<(), String> {
    if f.path.is_none() && f.first.is_empty() && f.template.is_none() && f.default.is_none() {
        return Err(format!("{k}: give path, first, template or default"));
    }
    if let Some(r) = &f.regex {
        Regex::new(r).map_err(|e| format!("{k}.regex: {e}"))?;
    }
    if let Some(t) = &f.time {
        if !matches!(t.as_str(), "auto" | "s" | "ms" | "rfc3339") {
            return Err(format!("{k}.time: auto, s, ms or rfc3339"));
        }
    }
    Ok(())
}

/// Runs a definition on one body. `starts_ms` is 0 when the body has no time (the caller fills it).
pub fn apply(
    d: &Definition,
    source: &str,
    body: &Value,
    ov: &Overrides,
    defaults: &Keys,
) -> Result<Vec<Alert>, String> {
    let items: Vec<&Value> = match &d.each {
        Some(p) => match lookup(body, body, p) {
            Some(Value::Array(a)) => a.iter().collect(),
            Some(_) => return Err(format!("each: {p} is not an array")),
            None => return Err(format!("each: {p} is missing")),
        },
        None => vec![body],
    };
    let mut out = Vec::new();
    for item in items {
        if let Some(o) = &d.only {
            let v = lookup(body, item, &o.path).and_then(scalar).unwrap_or_default();
            if !o.values.iter().any(|x| x.eq_ignore_ascii_case(&v)) {
                continue;
            }
        }
        let mut a = Alert { source: source.to_string(), ..Default::default() };
        for p in &d.labels_from {
            if let Some(Value::Object(m)) = lookup(body, item, p) {
                for (k, v) in m {
                    if let Some(s) = scalar(v) {
                        a.labels.insert(k.clone(), s);
                    }
                }
            }
        }
        for p in &d.labels {
            if let Some(v) = lookup(body, item, p).and_then(scalar) {
                if !v.is_empty() {
                    let key = p.trim_start_matches('^').rsplit('.').next().unwrap_or(p).to_string();
                    a.labels.insert(key, v);
                }
            }
        }
        let get = |k: &str| d.fields.get(k).and_then(|s| eval(&s.full(), body, item));
        a.name = get("name").unwrap_or_default();
        a.status = match get("status").map(|s| s.to_ascii_lowercase()) {
            Some(s) if s == "resolved" => "resolved".into(),
            _ => "firing".into(),
        };
        a.severity = get("severity").and_then(|s| Severity::parse(&s)).unwrap_or(Severity::Warning);
        a.host = get("host").unwrap_or_default();
        a.service = get("service").unwrap_or_default();
        a.group = get("group").unwrap_or_default();
        a.summary = get("summary").unwrap_or_default();
        a.description = get("description").unwrap_or_default();
        a.starts_ms = d
            .fields
            .get("starts_ms")
            .and_then(|s| {
                let f = s.full();
                let raw = eval(&SpecFull { time: None, ..f.clone() }, body, item)?;
                parse_time(&raw, f.time.as_deref().unwrap_or("auto"))
            })
            .unwrap_or(0);
        if a.name.is_empty() {
            a.name = "alert".into();
        }
        finish(&mut a, d.fingerprint.as_ref().map(|f| (f, body, item)), ov, defaults);
        if let Some(m) = &d.incident {
            let get = |s: &Spec| eval(&s.full(), body, item).unwrap_or_default();
            a.sender = SenderIncident {
                key: get(&m.key),
                state: m.state.as_ref().map(|s| m.states.of(&get(s)).to_string()).unwrap_or_default(),
                name: m.name.as_ref().map(get).unwrap_or_default(),
                attrs: m.attrs.iter().map(|(k, s)| (k.clone(), get(s))).filter(|(_, v)| !v.is_empty()).collect(),
                url: m.url.as_ref().map(get).unwrap_or_default(),
                actor: m.actor.as_ref().map(get).unwrap_or_default(),
            };
            if !a.sender.key.is_empty() {
                // One member per sender incident: every message about it updates that member.
                a.fingerprint = crate::short_hash(&format!("{}\n{}", a.source, a.sender.key));
                a.status = if a.sender.state == "resolved" { "resolved".into() } else { "firing".into() };
            }
        }
        out.push(a);
    }
    Ok(out)
}

/// Fills the fingerprint. Source overrides win, then the definition, then the defaults.
fn finish(a: &mut Alert, fp: Option<(&Fingerprint, &Value, &Value)>, ov: &Overrides, defaults: &Keys) {
    a.fingerprint = if !ov.fingerprint_by.is_empty() {
        a.key_of(&ov.fingerprint_by)
    } else {
        match fp {
            Some((Fingerprint::Keys(k), _, _)) => a.key_of(k),
            Some((Fingerprint::Spec(s), body, item)) => eval(&s.full(), body, item).unwrap_or_default(),
            None => String::new(),
        }
    };
    if a.fingerprint.is_empty() {
        a.fingerprint = a.key_of(&defaults.fingerprint_by);
    }
    if a.fingerprint.is_empty() {
        a.fingerprint = crate::short_hash(&format!("{}\n{}", a.source, a.name));
    }
}

/// The built-in `native` adapter: the body already is the common form (an object or an array of them),
/// as sent by external connectors.
pub fn native(source: &str, body: &Value, ov: &Overrides, defaults: &Keys) -> Result<Vec<Alert>, String> {
    let items: Vec<&Value> = match body {
        Value::Array(a) => a.iter().collect(),
        Value::Object(_) => vec![body],
        _ => return Err("native: a JSON object or an array of objects".into()),
    };
    let mut out = Vec::new();
    for it in items {
        let s = |k: &str| it.get(k).and_then(scalar).unwrap_or_default();
        let mut a = Alert {
            source: source.to_string(),
            name: Some(s("name")).filter(|x| !x.is_empty()).unwrap_or_else(|| "alert".into()),
            status: if s("status") == "resolved" { "resolved".into() } else { "firing".into() },
            severity: Severity::parse(&s("severity")).unwrap_or(Severity::Warning),
            host: s("host"),
            service: s("service"),
            group: s("group"),
            summary: s("summary"),
            description: s("description"),
            starts_ms: it.get("starts_ms").and_then(Value::as_i64).unwrap_or(0),
            ..Default::default()
        };
        if let Some(Value::Object(m)) = it.get("labels") {
            for (k, v) in m {
                if let Some(x) = scalar(v) {
                    a.labels.insert(k.clone(), x);
                }
            }
        }
        let given = s("fingerprint");
        finish(&mut a, None, ov, defaults);
        if !given.is_empty() && ov.fingerprint_by.is_empty() {
            a.fingerprint = given;
        }
        out.push(a);
    }
    Ok(out)
}

fn eval(f: &SpecFull, root: &Value, item: &Value) -> Option<String> {
    let mut v: Option<String> = None;
    if let Some(p) = &f.path {
        v = lookup(root, item, p).and_then(scalar).filter(|s| !s.is_empty());
    }
    if v.is_none() {
        v = f.first.iter().find_map(|p| lookup(root, item, p).and_then(scalar).filter(|s| !s.is_empty()));
    }
    if v.is_none() {
        if let Some(t) = &f.template {
            v = Some(template(t, root, item)).filter(|s| !s.trim().is_empty());
        }
    }
    let mut v = v.map(|s| s.trim().to_string());
    if let (Some(s), Some(r)) = (&v, &f.regex) {
        v = Regex::new(r).ok().and_then(|re| {
            re.captures(s).map(|c| c.get(1).or_else(|| c.get(0)).map(|m| m.as_str().to_string()).unwrap_or_default())
        });
    }
    if f.lower {
        v = v.map(|s| s.to_lowercase());
    }
    if let Some(s) = &v {
        if !f.map.is_empty() {
            if let Some((_, to)) = f.map.iter().find(|(k, _)| k.eq_ignore_ascii_case(s)) {
                v = Some(to.clone());
            } else if f.default.is_some() {
                v = None;
            }
        }
    }
    v.filter(|s| !s.is_empty()).or_else(|| f.default.clone())
}

/// `{a.b}` is replaced by that path's value; `{a|b}` takes the first non-empty one.
fn template(t: &str, root: &Value, item: &Value) -> String {
    let re = Regex::new(r"\{([^{}]+)\}").expect("static regex");
    re.replace_all(t, |c: &regex::Captures| {
        c[1].split('|')
            .find_map(|p| lookup(root, item, p.trim()).and_then(scalar).filter(|s| !s.is_empty()))
            .unwrap_or_default()
    })
    .into_owned()
}

/// Dot path in `item`, or in the body root when it starts with `^`. Array elements by index.
fn lookup<'a>(root: &'a Value, item: &'a Value, path: &str) -> Option<&'a Value> {
    let (mut cur, p) = match path.strip_prefix('^') {
        Some(rest) => (root, rest),
        None => (item, path),
    };
    for seg in p.split('.').filter(|s| !s.is_empty()) {
        cur = match cur {
            Value::Object(m) => m.get(seg)?,
            Value::Array(a) => a.get(seg.parse::<usize>().ok()?)?,
            _ => return None,
        };
    }
    Some(cur)
}

fn scalar(v: &Value) -> Option<String> {
    match v {
        Value::Null => None,
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        other => Some(other.to_string()),
    }
}

pub fn parse_time(s: &str, how: &str) -> Option<i64> {
    let s = s.trim();
    let num = s.parse::<f64>().ok();
    match how {
        "s" => num.map(|n| (n * 1000.0) as i64),
        "ms" => num.map(|n| n as i64),
        "rfc3339" => chrono::DateTime::parse_from_rfc3339(s).ok().map(|d| d.timestamp_millis()),
        _ => match num {
            Some(n) if n > 1e12 => Some(n as i64),
            Some(n) if n > 0.0 => Some((n * 1000.0) as i64),
            Some(_) => None,
            None => chrono::DateTime::parse_from_rfc3339(s).ok().map(|d| d.timestamp_millis()),
        },
    }
    .filter(|ms| *ms > 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn lib(name: &str) -> Definition {
        let path = format!("{}/../../library/adapters/{name}.yaml", env!("CARGO_MANIFEST_DIR"));
        parse(&std::fs::read_to_string(&path).unwrap()).unwrap()
    }

    #[test]
    fn whatap_default_template() {
        let d = lib("whatap");
        let body = json!({"pcode": "1234", "projectName": "shop", "time": "1796837399180", "oid": "-55", "oname": "web1",
            "title": "CPU high", "message": "cpu 95%", "level": "Critical", "status": "on", "metricName": "cpu",
            "metricValue": "95", "metricThreshold": "90", "uuid": "u-1", "okind": "", "onode": ""});
        let a = &apply(&d, "whatap", &body, &Overrides::default(), &Keys::default()).unwrap()[0];
        assert_eq!((a.name.as_str(), a.status.as_str(), a.severity), ("CPU high", "firing", Severity::Critical));
        assert_eq!((a.host.as_str(), a.service.as_str(), a.group.as_str()), ("web1", "shop", "1234"));
        assert_eq!(a.starts_ms, 1796837399180);
        assert_eq!(a.labels.get("metricName").map(String::as_str), Some("cpu"));
        assert!(!a.labels.contains_key("okind"), "empty values are not labels");
        // Fingerprint follows pcode/oid/metricName, not the title.
        let b = apply(&d, "whatap", &json!({"pcode": "1234", "oid": "-55", "metricName": "cpu", "title": "other", "status": "off", "level": "Warning"}), &Overrides::default(), &Keys::default()).unwrap();
        assert_eq!(b[0].fingerprint, a.fingerprint);
        assert_eq!(b[0].status, "resolved");
    }

    #[test]
    fn alertmanager_each_and_common_labels() {
        let d = lib("alertmanager");
        let body = json!({"status": "firing", "groupKey": "{}:{alertname=\"HostDiskFull\"}",
        "commonLabels": {"env": "prod", "severity": "warning"},
        "alerts": [
            {"status": "firing", "labels": {"alertname": "HostDiskFull", "instance": "web1:9100", "severity": "critical"},
             "annotations": {"summary": "disk 95%"}, "startsAt": "2026-12-09T17:29:59Z", "fingerprint": "fp1"},
            {"status": "resolved", "labels": {"alertname": "HostDiskFull", "instance": "web2:9100"},
             "annotations": {}, "startsAt": "2026-12-09T17:00:00Z", "fingerprint": "fp2"}
        ]});
        let v = apply(&d, "am", &body, &Overrides::default(), &Keys::default()).unwrap();
        assert_eq!(v.len(), 2);
        assert_eq!((v[0].host.as_str(), v[0].severity, v[0].fingerprint.as_str()), ("web1", Severity::Critical, "fp1"));
        assert_eq!(v[0].labels.get("env").map(String::as_str), Some("prod"), "commonLabels merged");
        assert_eq!(v[1].severity, Severity::Warning, "falls back to the common severity label");
        assert_eq!(v[1].status, "resolved");
        assert_eq!(v[0].group, "{}:{alertname=\"HostDiskFull\"}");
        assert_eq!(v[0].starts_ms, 1796837399000);
        assert_eq!(v[0].summary, "disk 95%");
    }

    #[test]
    fn grafana_and_generic() {
        let g = lib("grafana");
        let body = json!({"groupKey": "gk", "commonLabels": {}, "alerts": [{"status": "firing",
            "labels": {"alertname": "HighLatency", "instance": "api1:3000", "grafana_folder": "ops"},
            "annotations": {"summary": "p99 2s"}, "startsAt": "2026-12-09T17:29:59.5Z", "fingerprint": "g1"}]});
        let a = &apply(&g, "grafana", &body, &Overrides::default(), &Keys::default()).unwrap()[0];
        assert_eq!((a.name.as_str(), a.host.as_str(), a.fingerprint.as_str()), ("HighLatency", "api1", "g1"));
        let n = lib("generic");
        let a = &apply(
            &n,
            "x",
            &json!({"title": "Backup failed", "host": "db1", "level": "error", "labels": {"job": "backup"}}),
            &Overrides::default(),
            &Keys::default(),
        )
        .unwrap()[0];
        assert_eq!((a.name.as_str(), a.host.as_str(), a.severity), ("Backup failed", "db1", Severity::Major));
        assert_eq!(a.labels.get("job").map(String::as_str), Some("backup"));
    }

    #[test]
    fn overrides_and_native() {
        let d = lib("generic");
        let ov = Overrides { fingerprint_by: vec!["name".into()] };
        let a =
            &apply(&d, "x", &json!({"name": "n", "host": "h", "service": "svc"}), &ov, &Keys::default()).unwrap()[0];
        assert_eq!(a.fingerprint, a.key_of(&["name".into()]));
        let v = native(
            "cw",
            &json!([{"name": "CPU", "host": "h1", "severity": "major", "fingerprint": "f"}]),
            &Overrides::default(),
            &Keys::default(),
        )
        .unwrap();
        assert_eq!((v[0].fingerprint.as_str(), v[0].severity), ("f", Severity::Major));
    }

    #[test]
    fn validation_and_time() {
        assert!(parse("name: x\nfields: {}\n").unwrap_err().contains("fields.name"));
        assert!(parse("name: x\nfields: {name: a, color: b}\n").unwrap_err().contains("unknown field"));
        assert!(parse("name: x\nfields: {name: a, severity: {path: l, map: {A: loud}}}\n")
            .unwrap_err()
            .contains("loud"));
        assert!(parse("name: x\nfields: {name: {path: a, regex: '('}}\n").unwrap_err().contains("regex"));
        assert_eq!(parse_time("1796837399", "auto"), Some(1796837399000));
        assert_eq!(parse_time("2026-12-09T17:29:59+09:00", "auto"), Some(1796804999000));
        assert_eq!(parse_time("nope", "auto"), None);
    }

    #[test]
    fn a_signature_config_matches_its_format_and_any_listed_value() {
        let s = Signature { header: "X-Tool-Signature".into(), format: "v1=<hex>".into(), list: true };
        assert!(check_signature(&s).is_ok());
        assert!(s.matches("v1=0000, v1=abcd", "abcd"), "one of several values (rotation)");
        assert!(!s.matches("v1=0000", "abcd"));
        assert!(!s.matches("abcd", "abcd"), "the format counts");
        let one = Signature { list: false, ..s.clone() };
        assert!(!one.matches("v1=0000, v1=abcd", "abcd"), "not a list: the whole value");
        assert!(check_signature(&Signature { format: "sha256".into(), ..s.clone() }).is_err());
        assert!(check_signature(&Signature { header: "bad header".into(), ..s }).is_err());
    }
}
