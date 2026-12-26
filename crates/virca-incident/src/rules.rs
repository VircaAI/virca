// SPDX-License-Identifier: AGPL-3.0-only

//! Incident rules: conditions + actions, checked from the top; the first match wins unless the rule
//! says `continue: true`. Rules run once per incident, when it is made.
//!
//! ```yaml
//! - name: disk-full-on-db
//!   when:
//!     name: "HostDisk*|DiskUsage*"
//!     severity: {at_least: warning}
//!     labels: {role: db}
//!   do:
//!     - notify: {}
//! ```
//!
//! Actions: `notify: {to?, level?}` (Activity incident.opened, then the notification rules plus the
//! `to` destinations, at the highest `level` of the hit rules), `record` (keep the
//! incident, tell nobody), `flow: {name, run_as, params?}` (run a reviewed ActionFlow, as the
//! `run_as` MCP token, with the incident as
//! data) and `ai: {guide, run_as}` (hand the incident to the AI agent with this guide, acting as
//! the `run_as` MCP token: that token's role decides what it may do).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::incident::Bundle;
use crate::{glob_match, Alert, Severity};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub name: String,
    #[serde(default)]
    pub when: When,
    #[serde(rename = "do", default)]
    pub actions: Vec<Action>,
    #[serde(rename = "continue", default, skip_serializing_if = "std::ops::Not::not")]
    pub cont: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct When {
    /// Glob patterns (`*`, `|` between alternatives) on one alert's fields; all must hold for the
    /// same alert in the incident.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<Pattern>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    /// `firing` or `resolved`, as the sender last reported that alert. Absent: either.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
    /// On the incident: its highest severity and its alert count (repeats included).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<AtLeastSeverity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub count: Option<AtLeastCount>,
    /// Local time of day, `HH:MM`; `from` later than `to` wraps past midnight.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time: Option<TimeRange>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Pattern {
    Plain(String),
    Match {
        #[serde(rename = "match")]
        pattern: String,
    },
}

impl Pattern {
    fn text(&self) -> &str {
        match self {
            Pattern::Plain(s) => s,
            Pattern::Match { pattern } => pattern,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AtLeastSeverity {
    pub at_least: Severity,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AtLeastCount {
    pub at_least: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimeRange {
    pub from: String,
    pub to: String,
}

/// Exactly one of the fields is set.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Action {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notify: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ai: Option<serde_json::Value>,
}

/// `flow: {name, run_as, params?}`: the ActionFlow runs as the `run_as` MCP token (required), whose
/// role decides what it may do; params are passed to it as strings, next to `incident`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlowAction {
    pub name: String,
    #[serde(default)]
    pub run_as: String,
    #[serde(default)]
    pub params: BTreeMap<String, String>,
}

impl FlowAction {
    /// `run_as` as `mcp:<name>` ("" when missing, which the rules refuse).
    pub fn run_as(&self) -> String {
        mcp_name(&self.run_as)
    }
}

fn mcp_name(raw: &str) -> String {
    let raw = raw.trim();
    let name = raw.strip_prefix("mcp:").unwrap_or(raw).trim();
    if name.is_empty() {
        String::new()
    } else {
        format!("mcp:{name}")
    }
}

/// `notify: {to?, level?}`: `to` adds destinations next to what the notification rules pick (each entry
/// has one key: slack, slack_dm, email, webhook or mcp); `level` sets the notification level.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotifyAction {
    #[serde(default)]
    pub to: Vec<BTreeMap<String, String>>,
    #[serde(default)]
    pub level: Option<String>,
}

/// Destination kinds and levels of the notification rules (vserv notify).
pub const NOTIFY_DESTS: &[&str] = &["slack", "slack_dm", "email", "webhook", "mcp"];
pub const NOTIFY_LEVELS: &[&str] = &["info", "warning", "critical"];

impl NotifyAction {
    /// `(kind, target)` per `to` entry.
    pub fn dests(&self) -> Vec<(String, String)> {
        self.to.iter().filter_map(|m| m.iter().next()).map(|(k, v)| (k.clone(), v.trim().to_string())).collect()
    }
}

/// `ai: {guide, run_as}`: what the agent should look at and may do, written by a person, and the
/// MCP token it acts as (`run_as`, required). That token's role decides the rest, including the
/// highest severity it may start (the role's run ceiling); there is no severity field.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AiAction {
    pub guide: String,
    #[serde(default)]
    pub run_as: String,
}

impl AiAction {
    /// `run_as` as `mcp:<name>` ("" when missing, which the rules refuse).
    pub fn run_as(&self) -> String {
        mcp_name(&self.run_as)
    }
}

impl Action {
    pub fn flow_action(&self) -> Option<FlowAction> {
        self.flow.as_ref().and_then(|v| serde_json::from_value(v.clone()).ok())
    }

    pub fn notify_action(&self) -> Option<NotifyAction> {
        self.notify.as_ref().and_then(|v| {
            if v.is_null() {
                Some(NotifyAction::default())
            } else {
                serde_json::from_value(v.clone()).ok()
            }
        })
    }

    pub fn ai_action(&self) -> Option<AiAction> {
        self.ai.as_ref().and_then(|v| serde_json::from_value(v.clone()).ok())
    }

    pub fn kind(&self) -> &'static str {
        if self.notify.is_some() {
            "notify"
        } else if self.record.is_some() {
            "record"
        } else if self.flow.is_some() {
            "flow"
        } else {
            "ai"
        }
    }
}

pub fn parse(yaml: &str) -> Result<Vec<Rule>, String> {
    let rules: Vec<Rule> = if yaml.trim().is_empty() {
        Vec::new()
    } else {
        serde_yaml::from_str(yaml).map_err(|e| format!("rules: {e}"))?
    };
    validate(&rules)?;
    Ok(rules)
}

/// Rules as stored, for running them: like [`parse`], except that a flow or ai action without
/// `run_as` (saved before it was required) keeps its place and is listed in the returned problems
/// instead of failing the whole set; that action then fails when it runs. Saving uses [`parse`].
pub fn parse_stored(yaml: &str) -> Result<(Vec<Rule>, Vec<String>), String> {
    let rules: Vec<Rule> = if yaml.trim().is_empty() {
        Vec::new()
    } else {
        serde_yaml::from_str(yaml).map_err(|e| format!("rules: {e}"))?
    };
    let mut problems = Vec::new();
    check(&rules, Some(&mut problems))?;
    Ok((rules, problems))
}

pub fn validate(rules: &[Rule]) -> Result<(), String> {
    check(rules, None)
}

/// `missing_run_as`: where to list a missing run_as instead of failing.
fn check(rules: &[Rule], mut missing_run_as: Option<&mut Vec<String>>) -> Result<(), String> {
    let mut no_run_as = |e: String| match missing_run_as.as_deref_mut() {
        Some(list) => {
            list.push(e);
            Ok(())
        }
        None => Err(e),
    };
    let mut seen = std::collections::BTreeSet::new();
    for r in rules {
        if r.name.trim().is_empty() {
            return Err("every rule needs a name".into());
        }
        if !seen.insert(r.name.as_str()) {
            return Err(format!("{}: two rules with this name", r.name));
        }
        if r.when.status.as_deref().is_some_and(|v| v != "firing" && v != "resolved") {
            return Err(format!("{}: when.status is firing or resolved", r.name));
        }
        if r.actions.is_empty() {
            return Err(format!("{}: do needs at least one action (notify, record, flow or ai)", r.name));
        }
        for a in &r.actions {
            let n = [a.notify.is_some(), a.record.is_some(), a.flow.is_some(), a.ai.is_some()]
                .iter()
                .filter(|x| **x)
                .count();
            if n != 1 {
                return Err(format!("{}: each action is one of notify, record, flow, ai", r.name));
            }
            if let Some(v) = &a.flow {
                let f: FlowAction = serde_json::from_value(v.clone())
                    .map_err(|e| format!("{}: flow needs {{name, run_as, params?}}: {e}", r.name))?;
                if f.name.trim().is_empty() {
                    return Err(format!("{}: flow needs the name of an ActionFlow", r.name));
                }
                if f.run_as().is_empty() {
                    no_run_as(format!("{}: flow needs run_as: the MCP token the ActionFlow runs as", r.name))?;
                }
                if f.params.contains_key("incident") {
                    return Err(format!("{}: flow param incident is set by VIRCA", r.name));
                }
            }
            if let Some(v) = &a.notify {
                let n: NotifyAction = if v.is_null() {
                    NotifyAction::default()
                } else {
                    serde_json::from_value(v.clone())
                        .map_err(|e| format!("{}: notify takes {{to?, level?}}: {e}", r.name))?
                };
                for d in &n.to {
                    let (k, t) = match (d.len(), d.iter().next()) {
                        (1, Some(x)) => x,
                        _ => {
                            return Err(format!(
                                "{}: each notify.to entry has one key: {}",
                                r.name,
                                NOTIFY_DESTS.join(", ")
                            ))
                        }
                    };
                    if !NOTIFY_DESTS.contains(&k.as_str()) {
                        return Err(format!(
                            "{}: unknown notify destination {k}; use {}",
                            r.name,
                            NOTIFY_DESTS.join(", ")
                        ));
                    }
                    if t.trim().is_empty() {
                        return Err(format!("{}: notify.to {k} needs a target", r.name));
                    }
                }
                if let Some(l) = &n.level {
                    if !NOTIFY_LEVELS.contains(&l.as_str()) {
                        return Err(format!("{}: notify level is one of {}", r.name, NOTIFY_LEVELS.join(", ")));
                    }
                }
            }
            if let Some(v) = &a.ai {
                let g: AiAction =
                    serde_json::from_value(v.clone()).map_err(|e| format!("{}: ai needs {{guide}}: {e}", r.name))?;
                if g.guide.trim().is_empty() {
                    return Err(format!("{}: ai needs a guide: what to look at and what it may do", r.name));
                }
                if g.run_as().is_empty() {
                    no_run_as(format!("{}: ai needs run_as: the MCP token the AI acts as", r.name))?;
                }
            }
        }
        if let Some(t) = &r.when.time {
            minutes(&t.from).ok_or_else(|| format!("{}: time.from must be HH:MM", r.name))?;
            minutes(&t.to).ok_or_else(|| format!("{}: time.to must be HH:MM", r.name))?;
        }
    }
    Ok(())
}

fn minutes(hhmm: &str) -> Option<u32> {
    let (h, m) = hhmm.trim().split_once(':')?;
    let (h, m): (u32, u32) = (h.parse().ok()?, m.parse().ok()?);
    (h < 24 && m < 60).then_some(h * 60 + m)
}

/// The rules that apply to an incident, in order. `now_min` is the local minute of the day.
pub fn matching<'a>(rules: &'a [Rule], b: &Bundle, now_min: u32) -> Vec<&'a Rule> {
    let mut out = Vec::new();
    for r in rules {
        if hits(&r.when, b, now_min) {
            out.push(r);
            if !r.cont {
                break;
            }
        }
    }
    out
}

fn hits(w: &When, b: &Bundle, now_min: u32) -> bool {
    if let Some(s) = &w.severity {
        if b.max_severity < s.at_least {
            return false;
        }
    }
    if let Some(c) = &w.count {
        if b.count < c.at_least {
            return false;
        }
    }
    if let Some(t) = &w.time {
        let (Some(f), Some(to)) = (minutes(&t.from), minutes(&t.to)) else { return false };
        let inside = if f <= to { now_min >= f && now_min < to } else { now_min >= f || now_min < to };
        if !inside {
            return false;
        }
    }
    b.members.iter().any(|m| member_hits(w, &m.alert))
}

fn member_hits(w: &When, a: &Alert) -> bool {
    let ok = |p: &Option<String>, v: &str| p.as_ref().is_none_or(|p| glob_match(p, v));
    ok(&w.source, &a.source)
        && w.name.as_ref().is_none_or(|p| glob_match(p.text(), &a.name))
        && ok(&w.host, &a.host)
        && ok(&w.group, &a.group)
        && ok(&w.service, &a.service)
        // A sender that never reports recovery leaves the status empty: that alert is firing.
        && w.status.as_ref().is_none_or(|v| *v == if a.status == "resolved" { "resolved" } else { "firing" })
        && w.labels.iter().all(|(k, p)| glob_match(p, &a.field(k)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::incident::bundle;

    fn inc(source: &str, name: &str, sev: Severity, labels: &[(&str, &str)]) -> Bundle {
        let mut a =
            Alert { source: source.into(), name: name.into(), host: "db1".into(), severity: sev, ..Default::default() };
        for (k, v) in labels {
            a.labels.insert(k.to_string(), v.to_string());
        }
        a.fingerprint = "f".into();
        a.group_key = "g".into();
        bundle(vec![(a, 1)]).remove(0)
    }

    const RULES: &str = r#"
- name: disk-on-db
  when:
    name: {match: "HostDisk*|DiskUsage*"}
    severity: {at_least: warning}
    labels: {role: db}
  do:
    - notify: {}
- name: also-record
  when: {source: whatap}
  do:
    - record: {}
  continue: true
- name: whatap-night
  when: {source: whatap, time: {from: "22:00", to: "06:00"}}
  do:
    - notify: {}
- name: everything-else
  when: {}
  do:
    - notify: {}
"#;

    #[test]
    fn first_match_and_continue() {
        let rules = parse(RULES).unwrap();
        let names = |b: &Bundle, t: u32| matching(&rules, b, t).iter().map(|r| r.name.clone()).collect::<Vec<_>>();
        assert_eq!(names(&inc("am", "HostDiskFull", Severity::Critical, &[("role", "db")]), 600), ["disk-on-db"]);
        assert_eq!(names(&inc("am", "HostDiskFull", Severity::Minor, &[("role", "db")]), 600), ["everything-else"]);
        assert_eq!(names(&inc("whatap", "CPU", Severity::Warning, &[]), 23 * 60), ["also-record", "whatap-night"]);
        assert_eq!(names(&inc("whatap", "CPU", Severity::Warning, &[]), 12 * 60), ["also-record", "everything-else"]);
    }

    /// A sender that reports recovery (Alertmanager does by default) would otherwise run the same
    /// remediation again; `status` lets a rule take only one of the two.
    #[test]
    fn status_separates_firing_from_resolved() {
        let rules = parse(
            "- name: fix\n  when: {name: Disk, status: firing}\n  do: [{flow: {name: clean, run_as: ops}}]\n\
             - name: recovered\n  when: {status: resolved}\n  do: [{notify: {}}]\n\
             - name: any\n  do: [{record: {}}]\n",
        )
        .unwrap();
        let names = |b: &Bundle| matching(&rules, b, 600).iter().map(|r| r.name.clone()).collect::<Vec<_>>();
        let alert = |name: &str, status: &str, fp: &str| Alert {
            source: "am".into(),
            name: name.into(),
            status: status.into(),
            fingerprint: fp.into(),
            group_key: "g".into(),
            ..Default::default()
        };
        let one = |a: Alert| bundle(vec![(a, 1)]).remove(0);
        assert_eq!(names(&one(alert("Disk", "firing", "f"))), ["fix"]);
        assert_eq!(names(&one(alert("Disk", "resolved", "f"))), ["recovered"]);
        // An alert with no status came from a sender that only reports problems.
        assert_eq!(names(&one(alert("Disk", "", "f"))), ["fix"]);
        // The status belongs to the alert the other conditions match, not to any alert of the incident.
        let mixed = bundle(vec![(alert("Disk", "resolved", "f1"), 1), (alert("Cpu", "firing", "f2"), 1)]).remove(0);
        assert_eq!(names(&mixed), ["recovered"]);
        // Fired and recovered inside one window: the last word from the sender counts.
        let gone = bundle(vec![(alert("Disk", "firing", "f"), 1), (alert("Disk", "resolved", "f"), 2)]).remove(0);
        assert_eq!(names(&gone), ["recovered"]);

        assert!(parse("- name: a\n  when: {status: open}\n  do: [{notify: {}}]\n")
            .unwrap_err()
            .contains("firing or resolved"));
        assert!(parse("- name: a\n  when: {status: 'fir*'}\n  do: [{notify: {}}]\n").is_err(), "not a pattern");
    }

    #[test]
    fn validation() {
        let r =
            parse("- name: a\n  do: [{flow: {name: x, run_as: ops, params: {mode: quick}}}, {ai: {guide: look, run_as: ops_ai}}]\n")
                .unwrap();
        assert_eq!(r[0].actions[0].flow_action().unwrap().params["mode"], "quick");
        assert_eq!(r[0].actions[1].ai_action().unwrap().guide, "look");
        assert!(parse("- name: a\n  do: [{flow: {}}]\n").is_err(), "flow needs a name");
        let e = parse("- name: a\n  do: [{flow: {name: x}}]\n").unwrap_err();
        assert!(e.contains("flow needs run_as"), "{e}");
        assert_eq!(
            parse("- name: a\n  do: [{flow: {name: x, run_as: ops}}]\n").unwrap()[0].actions[0]
                .flow_action()
                .unwrap()
                .run_as(),
            "mcp:ops"
        );
        assert!(parse("- name: a\n  do: [{ai: {guide: ' '}}]\n").is_err(), "ai needs a guide");
        assert!(
            parse("- name: a\n  do: [{flow: {name: x, run_as: ops, params: {incident: y}}}]\n").is_err(),
            "incident is reserved"
        );
        assert!(parse("- name: a\n  do: []\n").unwrap_err().contains("at least one action"));
        assert!(parse("- name: a\n  do: [{notify: {}, record: {}}]\n").unwrap_err().contains("one of"));
        assert!(parse("- name: a\n  when: {colour: red}\n  do: [{notify: {}}]\n").is_err());
        assert!(parse("- name: a\n  when: {time: {from: '25:00', to: '01:00'}}\n  do: [{notify: {}}]\n")
            .unwrap_err()
            .contains("HH:MM"));
        assert!(parse("").unwrap().is_empty());
    }

    /// Rules saved before run_as was required still load, every rule and action in place.
    #[test]
    fn stored_rules_without_run_as_load_with_problems() {
        let y = "- name: look\n  when: {name: Disk}\n  do: [{ai: {guide: x}}]\n\
                 - name: fix\n  when: {name: Cpu}\n  do: [{flow: {name: f}}, {notify: {}}]\n\
                 - name: keep\n  when: {source: am}\n  do: [{record: {}}]\n\
                 - name: tell\n  do: [{notify: {}}]\n";
        assert!(parse(y).unwrap_err().contains("ai needs run_as"), "saving stays strict");
        let (rules, problems) = parse_stored(y).unwrap();
        let names: Vec<&str> = rules.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, ["look", "fix", "keep", "tell"]);
        assert_eq!(rules[0].actions[0].ai_action().unwrap().run_as(), "");
        assert_eq!(rules[1].actions[0].flow_action().unwrap().run_as(), "");
        assert_eq!(rules[1].actions.len(), 2);
        assert_eq!(rules[2].actions[0].kind(), "record");
        assert_eq!(problems.len(), 2, "{problems:?}");
        assert!(problems[0].starts_with("look: ai needs run_as") && problems[1].starts_with("fix: flow needs run_as"));
        // Anything else still fails the set.
        assert!(parse_stored("- name: a\n  do: [{flow: {}}]\n").is_err());
        assert!(parse_stored("- name: a\n  do: []\n").is_err());
        assert!(parse_stored(RULES).unwrap().1.is_empty());
    }

    #[test]
    fn notify_options() {
        let r = parse("- name: a\n  do:\n    - notify:\n        to: [{slack: C0123}, {webhook: pagerduty}, {email: dba@example.com}, {slack_dm: kim}, {mcp: 'mcp:ai_ops'}]\n        level: critical\n").unwrap();
        let n = r[0].actions[0].notify_action().unwrap();
        assert_eq!(n.level.as_deref(), Some("critical"));
        assert_eq!(n.dests()[0], ("slack".to_string(), "C0123".to_string()));
        assert_eq!(n.dests().len(), 5);
        let empty = parse("- name: a\n  do: [{notify: {}}]\n").unwrap();
        assert!(empty[0].actions[0].notify_action().unwrap().to.is_empty());
        let bad = |y: &str| parse(y).unwrap_err();
        assert!(bad("- name: a\n  do: [{notify: {colour: red}}]\n").starts_with("a: notify takes"));
        assert!(bad("- name: a\n  do: [{notify: {to: [{fax: x}]}}]\n").contains("unknown notify destination fax"));
        assert!(bad("- name: a\n  do: [{notify: {to: [{slack: C1, email: x@y}]}}]\n").contains("one key"));
        assert!(bad("- name: a\n  do: [{notify: {to: [{}]}}]\n").contains("one key"));
        assert!(bad("- name: a\n  do: [{notify: {to: [{slack: ' '}]}}]\n").contains("needs a target"));
        assert!(bad("- name: a\n  do: [{notify: {level: loud}}]\n").contains("level is one of info, warning, critical"));
    }
}
