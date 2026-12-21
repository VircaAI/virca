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
//! group_by: [group, host]
//! ```

use std::collections::BTreeMap;

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{Alert, Severity};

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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub group_by: Vec<String>,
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

/// Where the fingerprint and group keys come from when neither the source nor the definition says.
#[derive(Debug, Clone)]
pub struct Keys {
    pub fingerprint_by: Vec<String>,
    pub group_by: Vec<String>,
}

impl Default for Keys {
    fn default() -> Self {
        Keys { fingerprint_by: vec!["source".into(), "name".into(), "host".into()], group_by: vec!["host".into()] }
    }
}

/// A source's own overrides (empty = use the definition, then the defaults).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Overrides {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fingerprint_by: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub group_by: Vec<String>,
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
        finish(&mut a, d.fingerprint.as_ref().map(|f| (f, body, item)), &d.group_by, ov, defaults);
        out.push(a);
    }
    Ok(out)
}

/// Fills fingerprint and group key. Source overrides win, then the definition, then the defaults.
fn finish(
    a: &mut Alert,
    fp: Option<(&Fingerprint, &Value, &Value)>,
    def_group: &[String],
    ov: &Overrides,
    defaults: &Keys,
) {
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
    let gb = if !ov.group_by.is_empty() {
        &ov.group_by
    } else if !def_group.is_empty() {
        def_group
    } else {
        &defaults.group_by
    };
    a.group_key = a.key_of(gb);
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
        finish(&mut a, None, &[], ov, defaults);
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
        // Group key = group + host, so another host in the same project is another incident.
        let c = apply(
            &d,
            "whatap",
            &json!({"pcode": "1234", "oid": "1", "oname": "web2", "title": "x"}),
            &Overrides::default(),
            &Keys::default(),
        )
        .unwrap();
        assert_ne!(c[0].group_key, a.group_key);
    }

    #[test]
    fn alertmanager_each_common_labels_group_key() {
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
        assert_eq!(v[0].group_key, v[1].group_key, "group_by [group] keeps the sender's group");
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
        assert_eq!(a.group_key, a.key_of(&["host".into()]), "default group key: host");
    }

    #[test]
    fn overrides_and_native() {
        let d = lib("generic");
        let ov = Overrides { group_by: vec!["service".into()], fingerprint_by: vec!["name".into()] };
        let a =
            &apply(&d, "x", &json!({"name": "n", "host": "h", "service": "svc"}), &ov, &Keys::default()).unwrap()[0];
        assert_eq!(a.group_key, a.key_of(&["service".into()]));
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
}
