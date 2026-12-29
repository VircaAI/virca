// SPDX-License-Identifier: AGPL-3.0-only

//! Grouping rules: which alerts make one incident, and its name.
//!
//! Each alert takes the first enabled grouping rule (lowest priority first) whose `when` it matches.
//! The rule's name becomes the incident's name, `by` picks the values that keep incidents apart
//! (the rule name is always part of the key, so two rules never share an incident), and `time` says
//! how long one incident takes new alerts: a session (`gap` of quiet ends it, `max` caps it) or a
//! fixed clock window. A grouping rule knows nothing about responses.
//!
//! ```yaml
//! when: {action_group: web}
//! by: [action_group]
//! time: {gap: 10m, max: 4h}
//! title: "web tier: {{name}}"
//! attrs: {tier: web}
//! open: {at_least: warning}
//! ```

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::{glob_match, short_hash, Alert, Severity};

/// One grouping rule's definition (the record keeps name, priority, enabled and version apart).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Spec {
    #[serde(default)]
    pub when: AlertWhen,
    /// The fields whose values keep incidents apart: action_group, host, service, source, name,
    /// group, labels.<key>. Empty: every alert this rule takes is one incident (per time).
    #[serde(default)]
    pub by: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time: Option<Time>,
    /// The incident title, with `{{...}}` values from the first alert; absent: made from the alerts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Fixed attributes every incident of this rule carries, for responses to choose by.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub attrs: BTreeMap<String, String>,
    /// When the incident opens (is notified and gets a response); absent: the defaults.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub open: Option<Open>,
}

/// Alert conditions: glob patterns (`*`, `|` between alternatives), case-insensitive; all must hold.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlertWhen {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<Pattern>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// The VIRCA action group of the alert's host (empty when no VIRCA host matches).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_group: Option<String>,
    /// The sender's own grouping value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    /// `firing` or `resolved`, as the sender reported it. Absent: either.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
}

/// A glob, written plain or as `{match: "..."}`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Pattern {
    Plain(String),
    Match {
        #[serde(rename = "match")]
        pattern: String,
    },
}

impl Pattern {
    pub fn text(&self) -> &str {
        match self {
            Pattern::Plain(s) => s,
            Pattern::Match { pattern } => pattern,
        }
    }
}

/// A session (`gap`, `max`) or a fixed clock window (`window`). Durations: `30s`, `10m`, `4h`, `1d`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Time {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gap: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Open {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at_least: Option<Severity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub count: Option<u64>,
}

/// The fields `by` may use (and `labels.<key>`).
pub const BY_FIELDS: &[&str] = &["action_group", "host", "service", "source", "name", "group"];

/// How long one incident takes new alerts, resolved against the defaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeRule {
    /// Joins while the last alert is at most `gap_ms` old and the incident at most `max_ms`.
    Session { gap_ms: i64, max_ms: i64 },
    /// Joins inside the same clock-aligned window of `ms`.
    Window { ms: i64 },
}

/// `30s`, `10m`, `4h`, `1d` in milliseconds.
pub fn duration_ms(s: &str) -> Option<i64> {
    let s = s.trim();
    let (num, unit) = s.split_at(s.find(|c: char| !c.is_ascii_digit())?);
    let n: i64 = num.parse().ok().filter(|n| *n > 0)?;
    let mul = match unit.trim() {
        "s" => 1_000,
        "m" => 60_000,
        "h" => 3_600_000,
        "d" => 86_400_000,
        _ => return None,
    };
    n.checked_mul(mul)
}

impl Spec {
    /// The rule that takes every alert (`when: {}`): it stays last.
    pub fn is_catch_all(&self) -> bool {
        self.when == AlertWhen::default()
    }

    pub fn time_rule(&self, default_gap_ms: i64, default_max_ms: i64) -> TimeRule {
        let t = self.time.clone().unwrap_or_default();
        if let Some(ms) = t.window.as_deref().and_then(duration_ms) {
            return TimeRule::Window { ms };
        }
        TimeRule::Session {
            gap_ms: t.gap.as_deref().and_then(duration_ms).unwrap_or(default_gap_ms),
            max_ms: t.max.as_deref().and_then(duration_ms).unwrap_or(default_max_ms),
        }
    }

    pub fn matches(&self, a: &Alert) -> bool {
        self.when.matches(a)
    }

    /// The values this rule groups `a` by (`by` field -> value).
    pub fn by_values(&self, a: &Alert) -> BTreeMap<String, String> {
        self.by.iter().map(|k| (k.clone(), a.field(k))).collect()
    }

    /// The incident key of `a` under rule `name`: the rule name, the `by` values and, for a fixed
    /// window, the window start. Same key = same incident while its time holds.
    pub fn key(&self, name: &str, a: &Alert, time: TimeRule, received_ms: i64) -> String {
        let mut parts = vec![format!("rule={name}")];
        parts.extend(self.by_values(a).into_iter().map(|(k, v)| format!("{k}={v}")));
        if let TimeRule::Window { ms } = time {
            parts.push(format!("window={}", window_start(received_ms, ms)));
        }
        short_hash(&parts.join("\n"))
    }

    /// The title for an incident this rule starts with `a`: the rule's `title` with its values, or
    /// `None` when it has none or a value is missing (the title then comes from the alerts).
    pub fn title_for(&self, a: &Alert, by: &BTreeMap<String, String>) -> Option<String> {
        let t = self.title.as_deref()?;
        crate::template::render(t, &title_context(a, by, &self.attrs)).ok().filter(|s| !s.trim().is_empty())
    }

    /// One line for lists: "action_group=web · by action_group · session 10m".
    pub fn summary(&self) -> String {
        let mut w: Vec<String> = Vec::new();
        let mut put = |k: &str, v: &Option<String>| {
            if let Some(v) = v {
                w.push(format!("{k}={v}"));
            }
        };
        put("source", &self.when.source);
        put("name", &self.when.name.as_ref().map(|p| p.text().to_string()));
        put("host", &self.when.host);
        put("action_group", &self.when.action_group);
        put("group", &self.when.group);
        put("service", &self.when.service);
        put("status", &self.when.status);
        for (k, v) in &self.when.labels {
            w.push(format!("labels.{k}={v}"));
        }
        let when = if w.is_empty() { "every alert".to_string() } else { w.join(", ") };
        let by = if self.by.is_empty() { "one incident".to_string() } else { format!("by {}", self.by.join(", ")) };
        let t = self.time.clone().unwrap_or_default();
        let time = match (&t.window, &t.gap, &t.max) {
            (Some(w), _, _) => format!("window {w}"),
            (None, Some(g), Some(m)) => format!("session {g}, max {m}"),
            (None, Some(g), None) => format!("session {g}"),
            (None, None, Some(m)) => format!("session max {m}"),
            _ => "session (default)".to_string(),
        };
        format!("{when} · {by} · {time}")
    }
}

/// What a title may use: the alert's fields, `by.<k>`, `attrs.<k>` and `labels.<k>`.
fn title_context(a: &Alert, by: &BTreeMap<String, String>, attrs: &BTreeMap<String, String>) -> serde_json::Value {
    serde_json::json!({
        "source": a.source, "name": a.name, "host": a.host, "service": a.service, "group": a.group,
        "action_group": a.action_group, "severity": a.severity.as_str(), "summary": a.summary,
        "labels": a.labels, "by": by, "attrs": attrs,
    })
}

/// The clock-aligned start of the window of `ms` that holds `at`.
pub fn window_start(at: i64, ms: i64) -> i64 {
    at - at.rem_euclid(ms.max(1))
}

impl AlertWhen {
    pub fn matches(&self, a: &Alert) -> bool {
        let ok = |p: &Option<String>, v: &str| p.as_ref().is_none_or(|p| glob_match(p, v));
        ok(&self.source, &a.source)
            && self.name.as_ref().is_none_or(|p| glob_match(p.text(), &a.name))
            && ok(&self.host, &a.host)
            && ok(&self.action_group, &a.action_group)
            && ok(&self.group, &a.group)
            && ok(&self.service, &a.service)
            // A sender that never reports recovery leaves the status empty: that alert is firing.
            && self.status.as_ref().is_none_or(|v| *v == if a.status == "resolved" { "resolved" } else { "firing" })
            && self.labels.iter().all(|(k, p)| glob_match(p, &a.field(k)))
    }

    /// Whether every alert `lower` takes, `self` takes too (so a rule with `lower` below one with
    /// `self` never gets an alert). Conservative: only same patterns and absent fields count.
    pub fn covers(&self, lower: &AlertWhen) -> bool {
        fn one(up: &Option<String>, low: &Option<String>) -> bool {
            match (up, low) {
                (None, _) => true,
                (Some(u), _) if u.trim() == "*" => true,
                (Some(u), Some(l)) => u.trim().eq_ignore_ascii_case(l.trim()),
                (Some(_), None) => false,
            }
        }
        let name = |w: &AlertWhen| w.name.as_ref().map(|p| p.text().to_string());
        one(&self.source, &lower.source)
            && one(&name(self), &name(lower))
            && one(&self.host, &lower.host)
            && one(&self.action_group, &lower.action_group)
            && one(&self.group, &lower.group)
            && one(&self.service, &lower.service)
            && one(&self.status, &lower.status)
            && self.labels.iter().all(|(k, u)| one(&Some(u.clone()), &lower.labels.get(k).cloned()))
    }
}

/// A grouping rule name (also the incident name): 1-64 of a-z 0-9 - _ (lowercase, starts with a
/// letter or digit).
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
        && !name.starts_with(['-', '_'])
}

/// The roots a title may use.
const TITLE_ROOTS: &[&str] =
    &["source", "name", "host", "service", "group", "action_group", "severity", "summary", "labels", "by", "attrs"];

/// Checks a rule; returns warnings (it saves) or the first error (it does not).
pub fn validate(name: &str, spec: &Spec) -> Result<Vec<String>, String> {
    let mut warn = Vec::new();
    if !valid_name(name) {
        return Err(format!("name {name:?}: 1-64 of a-z 0-9 - _ (it becomes the incident name)"));
    }
    if spec.when.status.as_deref().is_some_and(|v| v != "firing" && v != "resolved") {
        return Err("when.status is firing or resolved".into());
    }
    let mut seen = std::collections::BTreeSet::new();
    for b in &spec.by {
        let ok = BY_FIELDS.contains(&b.as_str()) || b.strip_prefix("labels.").is_some_and(|k| !k.is_empty());
        if !ok {
            return Err(format!("by: unknown field {b}; use {} or labels.<key>", BY_FIELDS.join(", ")));
        }
        if !seen.insert(b) {
            return Err(format!("by: {b} is listed twice"));
        }
    }
    if let Some(t) = &spec.time {
        let d = |field: &str, v: &Option<String>| -> Result<Option<i64>, String> {
            v.as_deref()
                .map(|s| {
                    duration_ms(s).ok_or_else(|| format!("time.{field}: {s:?} is not a duration (30s, 10m, 4h, 1d)"))
                })
                .transpose()
        };
        let (gap, max, window) = (d("gap", &t.gap)?, d("max", &t.max)?, d("window", &t.window)?);
        if window.is_some() && (gap.is_some() || max.is_some()) {
            return Err("time: a session (gap, max) or a window, not both".into());
        }
        if let Some(w) = window {
            if !(60_000..=86_400_000).contains(&w) {
                return Err("time.window: 1m to 24h".into());
            }
        }
        if let Some(g) = gap {
            if g < 60_000 {
                return Err("time.gap: at least 1m".into());
            }
        }
        if let (Some(g), Some(m)) = (gap, max) {
            if m < g {
                return Err("time.max must be at least time.gap".into());
            }
        }
        if let Some(m) = max {
            if m > 7 * 86_400_000 {
                return Err("time.max: at most 7d".into());
            }
        }
    }
    if let Some(o) = &spec.open {
        if o.count == Some(0) {
            return Err("open.count: at least 1".into());
        }
    }
    for k in spec.attrs.keys() {
        if k.trim().is_empty() || !k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
            return Err(format!("attrs: key {k:?}: letters, digits, _ and -"));
        }
    }
    if let Some(t) = &spec.title {
        for p in crate::template::paths(t) {
            let root = p.split('.').next().unwrap_or("");
            if !TITLE_ROOTS.contains(&root) {
                warn.push(format!(
                    "title: {{{{{p}}}}} is not a known value ({}); the title then comes from the alerts",
                    TITLE_ROOTS.join(", ")
                ));
            } else if root == "by" && !spec.by.iter().any(|b| p == format!("by.{b}")) {
                warn.push(format!("title: {{{{{p}}}}} is not one of this rule's by fields"));
            }
        }
    }
    Ok(warn)
}

/// Parses a rule's YAML or JSON definition (as in an export or an MCP call).
pub fn parse_spec(text: &str) -> Result<Spec, String> {
    if text.trim().is_empty() {
        return Ok(Spec::default());
    }
    serde_yaml::from_str(text).map_err(|e| format!("grouping rule: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alert(name: &str, host: &str, group: &str) -> Alert {
        Alert {
            source: "am".into(),
            name: name.into(),
            host: host.into(),
            action_group: group.into(),
            ..Default::default()
        }
    }

    fn spec(y: &str) -> Spec {
        parse_spec(y).unwrap()
    }

    #[test]
    fn matches_on_action_group_and_keys_by_the_rule_and_its_values() {
        let web = spec("when: {action_group: web}\nby: [action_group]\ntime: {gap: 10m, max: 4h}\n");
        let (a, b) = (alert("CPU", "web-01", "web"), alert("Disk", "web-02", "web"));
        assert!(web.matches(&a) && !web.matches(&alert("CPU", "db-01", "db")) && !web.matches(&alert("CPU", "x", "")));
        let t = web.time_rule(600_000, 86_400_000);
        assert_eq!(t, TimeRule::Session { gap_ms: 600_000, max_ms: 14_400_000 });
        assert_eq!(web.key("web-tier", &a, t, 1), web.key("web-tier", &b, t, 999), "one incident for the group");
        assert_ne!(web.key("web-tier", &a, t, 1), web.key("other", &a, t, 1), "the rule name is part of the key");
        let host = spec("by: [host]\n");
        let th = host.time_rule(600_000, 86_400_000);
        assert_ne!(host.key("h", &a, th, 1), host.key("h", &b, th, 1));
        // A fixed window puts its start in the key.
        let hourly = spec("by: []\ntime: {window: 1h}\n");
        let tw = hourly.time_rule(1, 1);
        assert_eq!(tw, TimeRule::Window { ms: 3_600_000 });
        assert_eq!(hourly.key("b", &a, tw, 10), hourly.key("b", &b, tw, 3_599_999));
        assert_ne!(hourly.key("b", &a, tw, 10), hourly.key("b", &a, tw, 3_600_000));
    }

    #[test]
    fn titles_summaries_and_shadowing() {
        let s = spec("when: {name: {match: \"HostDisk*\"}}\nby: [host]\ntitle: \"{{host}} disk ({{by.host}})\"\n");
        let a = alert("HostDiskFull", "db-01", "db");
        assert_eq!(s.title_for(&a, &s.by_values(&a)).as_deref(), Some("db-01 disk (db-01)"));
        let missing = spec("by: [host]\ntitle: \"{{labels.service}}\"\n");
        assert_eq!(missing.title_for(&a, &missing.by_values(&a)), None, "a missing value falls back to the alerts");
        assert_eq!(s.summary(), "name=HostDisk* · by host · session (default)");
        assert!(spec("when: {}\nby: [host]").is_catch_all());
        let wide = spec("when: {source: am}\n").when;
        let narrow = spec("when: {source: am, name: X}\n").when;
        assert!(wide.covers(&narrow) && !narrow.covers(&wide));
        assert!(AlertWhen::default().covers(&narrow));
        assert!(!spec("when: {source: am, labels: {env: prod}}").when.covers(&narrow));
    }

    #[test]
    fn validation() {
        let ok = |y: &str| validate("r", &spec(y));
        assert!(ok("by: [host, labels.env]\ntime: {gap: 5m, max: 1h}\n").unwrap().is_empty());
        assert!(ok("by: [color]").unwrap_err().contains("unknown field"));
        assert!(ok("time: {gap: 5m, window: 1h}").unwrap_err().contains("not both"));
        assert!(ok("time: {gap: 10m, max: 5m}").unwrap_err().contains("at least time.gap"));
        assert!(ok("time: {window: 10x}").unwrap_err().contains("not a duration"));
        assert!(ok("when: {status: up}").unwrap_err().contains("firing or resolved"));
        assert!(ok("title: \"{{nope}}\"").unwrap()[0].contains("not a known value"));
        assert!(ok("by: [host]\ntitle: \"{{by.service}}\"").unwrap()[0].contains("by fields"));
        assert!(validate("Disk Full", &Spec::default()).is_err());
        assert!(parse_spec("when: {colour: red}").is_err(), "unknown fields are refused");
        assert_eq!(duration_ms("90s"), Some(90_000));
        assert_eq!(duration_ms("0m"), None);
    }
}
