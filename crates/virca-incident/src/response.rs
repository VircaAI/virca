// SPDX-License-Identifier: AGPL-3.0-only

//! Response rules: what happens to an incident once it opens.
//!
//! A response rule looks only at the incident (its name from the grouping rule and its
//! attributes), never at single alerts. When an incident opens, the first enabled response rule
//! (lowest priority first) whose `when` it matches runs; when the incident's highest severity rises
//! later, the choice is made again, and a rule that has not run on this incident yet runs too (each
//! rule at most once per incident). Its steps run in order; a step that fails or is refused skips
//! the rest, and the outcome picks the follow-up under `on:` (one level: follow-ups do not chain).
//!
//! ```yaml
//! when: {incident: disk-full, action_groups: [db]}
//! do:
//!   - book: {name: disk_check}
//!   - book: {name: log_cleanup, params: {days: "7"}, if: "{{steps.1.report.used_pct}} > 90"}
//! on:
//!   resolved:  [close: {}]
//!   unchanged: [ai: {guide: "Disk is still high after cleanup. Find what grows. Delete nothing."}]
//!   refused:   [ask: {text: "{{incident.title}}: cleanup is above the level"}]
//! ```

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::{glob_match, Severity};

/// One response rule's definition (the record keeps name, priority, enabled and version apart).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Spec {
    #[serde(default)]
    pub when: IncidentWhen,
    #[serde(rename = "do", default)]
    pub steps: Vec<Step>,
    #[serde(default, skip_serializing_if = "On::is_empty")]
    pub on: On,
    /// The MCP token unattended steps (book, flow, ai) run as, and an ask's requester; overrides
    /// the defaults.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_as: Option<String>,
    /// Destinations and level for this rule's notify steps that set none; overrides the defaults.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notify: Option<NotifyAction>,
}

/// Values every response rule gets unless it sets its own.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Defaults {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_as: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notify: Option<NotifyAction>,
}

/// Follow-ups by outcome.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct On {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resolved: Vec<Step>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unchanged: Vec<Step>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failed: Vec<Step>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub refused: Vec<Step>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recurred: Vec<Step>,
}

impl On {
    pub fn is_empty(&self) -> bool {
        self.resolved.is_empty()
            && self.unchanged.is_empty()
            && self.failed.is_empty()
            && self.refused.is_empty()
            && self.recurred.is_empty()
    }

    pub fn steps(&self, o: Outcome) -> &[Step] {
        match o {
            Outcome::Resolved => &self.resolved,
            Outcome::Unchanged => &self.unchanged,
            Outcome::Failed => &self.failed,
            Outcome::Refused => &self.refused,
            Outcome::Recurred => &self.recurred,
        }
    }

    fn all(&self) -> impl Iterator<Item = (Outcome, &Step)> {
        OUTCOMES.iter().flat_map(move |o| self.steps(*o).iter().map(move |s| (*o, s)))
    }
}

/// How a response's steps ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Outcome {
    /// A book or flow said `resolved: true`, the AI said recovered, or an ask's run recovered it.
    Resolved,
    /// Ended fine without saying it resolved anything.
    Unchanged,
    /// Failed, timed out or was canceled.
    Failed,
    /// Could not start: above the Run-as level, missing permission or an inactive token.
    Refused,
    /// The incident came back after it was closed automatically.
    Recurred,
}

pub const OUTCOMES: &[Outcome] =
    &[Outcome::Resolved, Outcome::Unchanged, Outcome::Failed, Outcome::Refused, Outcome::Recurred];

impl Outcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Outcome::Resolved => "resolved",
            Outcome::Unchanged => "unchanged",
            Outcome::Failed => "failed",
            Outcome::Refused => "refused",
            Outcome::Recurred => "recurred",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        OUTCOMES.iter().copied().find(|o| o.as_str() == s)
    }
}

/// Incident conditions (section "incident attributes"): all must hold; a list means any of them.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IncidentWhen {
    /// The incident name (its grouping rule), a glob such as `disk-*`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incident: Option<String>,
    /// The values the incident was grouped by (`{host: db-*}`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub by: BTreeMap<String, String>,
    /// The grouping rule's fixed attributes.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub attrs: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<AtLeastSeverity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub count: Option<AtLeastCount>,
    /// Any alert's VIRCA action group, host, service or source in the list.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub action_groups: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hosts: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub services: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<String>,
    /// Labels every alert of the incident has with this value.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
    /// When the incident opened, in local time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time: Option<TimeRange>,
    /// Only incidents that came back after closing automatically (true), or only new ones (false).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recurred: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AtLeastSeverity {
    pub at_least: Severity,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AtLeastCount {
    pub at_least: u64,
}

/// `HH:MM` to `HH:MM` local time (`from` later than `to` wraps past midnight), optionally on some
/// days (`mon` .. `sun`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimeRange {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub days: Vec<String>,
}

const DAYS: &[&str] = &["mon", "tue", "wed", "thu", "fri", "sat", "sun"];

/// What a response rule sees of an incident.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Facts {
    pub name: String,
    pub by: BTreeMap<String, String>,
    pub attrs: BTreeMap<String, String>,
    pub severity: Severity,
    pub count: u64,
    pub action_groups: Vec<String>,
    pub hosts: Vec<String>,
    pub services: Vec<String>,
    pub sources: Vec<String>,
    /// Labels common to every alert.
    pub labels: BTreeMap<String, String>,
    /// Local minute of the day and weekday (0 = Monday) when it opened.
    pub minute: u32,
    pub weekday: u32,
    pub recurred: bool,
}

impl IncidentWhen {
    /// The conditions in words: "every incident", or "incident disk-* · severity ≥ critical · ...".
    pub fn summary(&self) -> String {
        let mut parts: Vec<String> = Vec::new();
        let list = |v: &[String]| v.join("|");
        let pairs =
            |m: &BTreeMap<String, String>| m.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join(", ");
        if let Some(i) = &self.incident {
            parts.push(format!("incident {i}"));
        }
        if let Some(s) = &self.severity {
            parts.push(format!("severity ≥ {}", s.at_least.as_str()));
        }
        if let Some(c) = &self.count {
            parts.push(format!("{} or more alerts", c.at_least));
        }
        if !self.by.is_empty() {
            parts.push(format!("by {}", pairs(&self.by)));
        }
        if !self.attrs.is_empty() {
            parts.push(format!("attrs {}", pairs(&self.attrs)));
        }
        for (label, v) in [
            ("action group", &self.action_groups),
            ("host", &self.hosts),
            ("service", &self.services),
            ("source", &self.sources),
        ] {
            if !v.is_empty() {
                parts.push(format!("{label} {}", list(v)));
            }
        }
        if !self.labels.is_empty() {
            parts.push(format!("labels {}", pairs(&self.labels)));
        }
        if let Some(t) = &self.time {
            let mut s = match (&t.from, &t.to) {
                (Some(f), Some(to)) => format!("{f}–{to}"),
                _ => String::new(),
            };
            if !t.days.is_empty() {
                s = format!("{} {}", t.days.join(","), s).trim().to_string();
            }
            if !s.is_empty() {
                parts.push(format!("opened {s}"));
            }
        }
        match self.recurred {
            Some(true) => parts.push("came back".into()),
            Some(false) => parts.push("new (not came back)".into()),
            None => {}
        }
        if parts.is_empty() {
            "every incident".into()
        } else {
            parts.join(" · ")
        }
    }

    pub fn matches(&self, f: &Facts) -> bool {
        let any = |pats: &[String], vals: &[String]| {
            pats.is_empty() || pats.iter().any(|p| vals.iter().any(|v| glob_match(p, v)))
        };
        let map = |pats: &BTreeMap<String, String>, vals: &BTreeMap<String, String>| {
            pats.iter().all(|(k, p)| vals.get(k).is_some_and(|v| glob_match(p, v)))
        };
        self.incident.as_ref().is_none_or(|p| glob_match(p, &f.name))
            && map(&self.by, &f.by)
            && map(&self.attrs, &f.attrs)
            && self.severity.as_ref().is_none_or(|s| f.severity >= s.at_least)
            && self.count.as_ref().is_none_or(|c| f.count >= c.at_least)
            && any(&self.action_groups, &f.action_groups)
            && any(&self.hosts, &f.hosts)
            && any(&self.services, &f.services)
            && any(&self.sources, &f.sources)
            && map(&self.labels, &f.labels)
            && self.recurred.is_none_or(|r| r == f.recurred)
            && self.time.as_ref().is_none_or(|t| t.contains(f.minute, f.weekday))
    }
}

impl TimeRange {
    fn contains(&self, minute: u32, weekday: u32) -> bool {
        if !self.days.is_empty()
            && !self.days.iter().any(|d| DAYS.iter().position(|x| x == d) == Some(weekday as usize))
        {
            return false;
        }
        match (self.from.as_deref().and_then(minutes), self.to.as_deref().and_then(minutes)) {
            (Some(f), Some(t)) if f <= t => minute >= f && minute < t,
            (Some(f), Some(t)) => minute >= f || minute < t,
            _ => true,
        }
    }
}

fn minutes(hhmm: &str) -> Option<u32> {
    let (h, m) = hhmm.trim().split_once(':')?;
    let (h, m): (u32, u32) = (h.parse().ok()?, m.parse().ok()?);
    (h < 24 && m < 60).then_some(h * 60 + m)
}

/// The first rule (in order) whose `when` holds for `f`.
pub fn first_match<'a, R>(rules: &'a [R], f: &Facts, spec: impl Fn(&R) -> &Spec) -> Option<&'a R> {
    rules.iter().find(|r| spec(r).when.matches(f))
}

/// One step: exactly one action, and an optional `if`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Step {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub book: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ai: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ask: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notify: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub close: Option<serde_json::Value>,
    /// One comparison (`{{steps.1.report.used_pct}} > 90`); false skips this step.
    #[serde(rename = "if", default, skip_serializing_if = "Option::is_none")]
    pub cond: Option<String>,
}

/// `book: {name, host?, params?, run_as?}`: one ActionBook on one host (default the incident's
/// first host), as the Run-as token.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BookStep {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub params: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_as: Option<String>,
}

/// `flow: {name, params?, run_as?}`: a reviewed ActionFlow, as the Run-as token, with `incident`,
/// `incident_id`, `host` and `hosts` filled in.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlowStep {
    pub name: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub params: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_as: Option<String>,
}

/// `ai: {guide, run_as?}`: the incident AI agent with this guide, acting as the Run-as token.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AiStep {
    pub guide: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_as: Option<String>,
}

/// `ask: {text?, to?, as?}`: an Ask request from the Run-as token (or `as`). It goes through that
/// requester's level and approver chain, so work above the level waits in Approvals.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AskStep {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    /// Where the answer goes, besides the incident: `{slack: "#dba"}`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub to: BTreeMap<String, String>,
    #[serde(rename = "as", default, skip_serializing_if = "Option::is_none")]
    pub requester: Option<String>,
}

/// `notify: {to?, level?}`: extra destinations (one key each: slack, slack_dm, email, webhook, mcp)
/// and the level of incident.handled.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotifyAction {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub to: Vec<BTreeMap<String, String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub level: Option<String>,
}

/// `close: {note?}` (only under `on:`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CloseStep {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

pub const NOTIFY_DESTS: &[&str] = &["slack", "slack_dm", "email", "webhook", "mcp"];
pub const NOTIFY_LEVELS: &[&str] = &["info", "warning", "critical"];
pub const STEP_KINDS: &[&str] = &["book", "flow", "ai", "ask", "notify", "record", "close"];

impl NotifyAction {
    /// `(kind, target)` per `to` entry.
    pub fn dests(&self) -> Vec<(String, String)> {
        self.to.iter().filter_map(|m| m.iter().next()).map(|(k, v)| (k.clone(), v.trim().to_string())).collect()
    }
}

/// Reads a step's value as `T`; a bare key (`notify:` with no value) reads as `{}`. An `if` written
/// inside the action (`book: {name: x, if: "..."}`) belongs to the step, not to the action.
fn obj<T: for<'de> Deserialize<'de>>(v: &Option<serde_json::Value>) -> Option<Result<T, String>> {
    v.as_ref().map(|v| {
        let mut v = if v.is_null() { serde_json::json!({}) } else { v.clone() };
        if let Some(m) = v.as_object_mut() {
            m.remove("if");
        }
        serde_json::from_value(v).map_err(|e| e.to_string())
    })
}

/// A step with its action read.
#[derive(Debug, Clone, PartialEq)]
pub enum Action {
    Book(BookStep),
    Flow(FlowStep),
    Ai(AiStep),
    Ask(AskStep),
    Notify(NotifyAction),
    Record,
    Close(CloseStep),
}

impl Action {
    pub fn kind(&self) -> &'static str {
        match self {
            Action::Book(_) => "book",
            Action::Flow(_) => "flow",
            Action::Ai(_) => "ai",
            Action::Ask(_) => "ask",
            Action::Notify(_) => "notify",
            Action::Record => "record",
            Action::Close(_) => "close",
        }
    }

    /// Whether it runs on its own and reports back later (the others are done at once).
    pub fn waits(&self) -> bool {
        matches!(self, Action::Book(_) | Action::Flow(_) | Action::Ai(_) | Action::Ask(_))
    }

    /// The step's own run_as (book, flow, ai) or requester (ask), if it sets one.
    pub fn own_run_as(&self) -> Option<&str> {
        match self {
            Action::Book(b) => b.run_as.as_deref(),
            Action::Flow(f) => f.run_as.as_deref(),
            Action::Ai(a) => a.run_as.as_deref(),
            Action::Ask(a) => a.requester.as_deref(),
            _ => None,
        }
        .filter(|s| !s.trim().is_empty())
    }

    /// The texts that may hold `{{...}}` values.
    pub fn texts(&self) -> Vec<&str> {
        match self {
            Action::Book(b) => b.params.values().map(String::as_str).chain(b.host.as_deref()).collect(),
            Action::Flow(f) => f.params.values().map(String::as_str).collect(),
            Action::Ai(a) => vec![a.guide.as_str()],
            Action::Ask(a) => a.text.as_deref().into_iter().collect(),
            Action::Close(c) => c.note.as_deref().into_iter().collect(),
            _ => vec![],
        }
    }
}

impl Step {
    /// The step's `if`: written on the step, or inside its action.
    pub fn condition(&self) -> Option<String> {
        self.cond.clone().or_else(|| {
            [&self.book, &self.flow, &self.ai, &self.ask, &self.notify, &self.record, &self.close]
                .into_iter()
                .flatten()
                .find_map(|v| v.get("if").and_then(|x| x.as_str()).map(String::from))
        })
    }

    /// The one action of this step.
    pub fn action(&self) -> Result<Action, String> {
        let set = [
            self.book.is_some(),
            self.flow.is_some(),
            self.ai.is_some(),
            self.ask.is_some(),
            self.notify.is_some(),
            self.record.is_some(),
            self.close.is_some(),
        ];
        if set.iter().filter(|x| **x).count() != 1 {
            return Err(format!("each step is exactly one of {}", STEP_KINDS.join(", ")));
        }
        let bad = |k: &str, e: String| format!("{k}: {e}");
        Ok(if let Some(r) = obj::<BookStep>(&self.book) {
            Action::Book(r.map_err(|e| bad("book takes {name, host?, params?, run_as?}", e))?)
        } else if let Some(r) = obj::<FlowStep>(&self.flow) {
            Action::Flow(r.map_err(|e| bad("flow takes {name, params?, run_as?}", e))?)
        } else if let Some(r) = obj::<AiStep>(&self.ai) {
            Action::Ai(r.map_err(|e| bad("ai takes {guide, run_as?}", e))?)
        } else if let Some(r) = obj::<AskStep>(&self.ask) {
            Action::Ask(r.map_err(|e| bad("ask takes {text?, to?, as?}", e))?)
        } else if let Some(r) = obj::<NotifyAction>(&self.notify) {
            Action::Notify(r.map_err(|e| bad("notify takes {to?, level?}", e))?)
        } else if self.record.is_some() {
            Action::Record
        } else {
            let c = match &self.close {
                Some(v) if v.is_null() => CloseStep::default(),
                Some(v) => serde_json::from_value(v.clone()).map_err(|e| bad("close takes {note?}", e.to_string()))?,
                None => CloseStep::default(),
            };
            Action::Close(c)
        })
    }
}

/// `mcp:<name>` for a token name given with or without the prefix; "" when empty.
pub fn mcp_name(raw: &str) -> String {
    let raw = raw.trim();
    let name = raw.strip_prefix("mcp:").unwrap_or(raw).trim();
    if name.is_empty() {
        String::new()
    } else {
        format!("mcp:{name}")
    }
}

/// The Run as of a step: its own, else the rule's, else the defaults' (`mcp:` added to a bare
/// token name; an ask's `as` may also be a person).
pub fn run_as_of(a: &Action, rule: &Spec, defaults: &Defaults) -> String {
    let raw = a.own_run_as().or(rule.run_as.as_deref()).or(defaults.run_as.as_deref()).unwrap_or("");
    match a {
        // An ask's `as` may name a person; a bare name is a person, mcp:<name> a token.
        Action::Ask(x) if x.requester.as_deref().is_some_and(|r| !r.trim().is_empty()) => raw.trim().to_string(),
        _ => mcp_name(raw),
    }
}

/// The roots a step's `{{...}}` may use.
/// Template values whose content the event's sender controls: the alert itself (`alert.*`: name,
/// summary, labels, host, ...), the hosts and services named in the alerts (`host`, `hosts`,
/// `services`), the incident title built from alert text (`incident.title`) and attributes an
/// incidents-mode adapter takes from the sender's payload (`attrs.*`).
///
/// Not listed: `incident.name` and `incident.id` (set by VIRCA from the grouping rule), `by.*` (the
/// incident's grouping key: the field the rule groups by), `action_groups` (from VIRCA's own host
/// matching), `count`, `incident.severity` and `steps.*` (results of VIRCA runs).
pub const SENDER_CONTROLLED: &[&str] = &["alert", "attrs", "host", "hosts", "services", "incident.title"];

/// Whether template path `p` reads content the sender controls ([`SENDER_CONTROLLED`]).
pub fn sender_controlled(p: &str) -> bool {
    SENDER_CONTROLLED.iter().any(|r| p == *r || p.strip_prefix(r).is_some_and(|rest| rest.starts_with('.')))
}

pub const TEMPLATE_ROOTS: &[&str] =
    &["incident", "count", "by", "attrs", "host", "hosts", "services", "action_groups", "alert", "steps"];

impl Spec {
    /// The rule in words: "every incident → notify", "incident disk-* · severity ≥ critical → book,
    /// notify · on failed, refused".
    pub fn summary(&self) -> String {
        let kinds: Vec<&str> = self.steps.iter().filter_map(|x| x.action().ok()).map(|a| a.kind()).collect();
        let on: Vec<&str> = OUTCOMES.iter().filter(|o| !self.on.steps(**o).is_empty()).map(|o| o.as_str()).collect();
        format!(
            "{} → {}{}",
            self.when.summary(),
            if kinds.is_empty() { "nothing".to_string() } else { kinds.join(", ") },
            if on.is_empty() { String::new() } else { format!(" · on {}", on.join(", ")) }
        )
    }
}

/// Checks a rule; returns warnings (it saves) or the first error (it does not).
pub fn validate(name: &str, spec: &Spec, defaults: &Defaults) -> Result<Vec<String>, String> {
    let mut warn = Vec::new();
    if !crate::grouping::valid_name(name) {
        return Err(format!("name {name:?}: 1-64 of a-z 0-9 - _"));
    }
    if spec.steps.is_empty() {
        return Err("do needs at least one step".into());
    }
    if let Some(t) = &spec.when.time {
        for (k, v) in [("from", &t.from), ("to", &t.to)] {
            if v.as_deref().is_some_and(|x| minutes(x).is_none()) {
                return Err(format!("when.time.{k} must be HH:MM"));
            }
        }
        if t.from.is_some() != t.to.is_some() {
            return Err("when.time needs both from and to".into());
        }
        if let Some(d) = t.days.iter().find(|d| !DAYS.contains(&d.as_str())) {
            return Err(format!("when.time.days: {d}? use {}", DAYS.join(", ")));
        }
    }
    if let Some(n) = &spec.notify {
        check_notify(n)?;
    }
    if let Some(n) = &defaults.notify {
        check_notify(n)?;
    }
    let steps = spec.steps.iter().enumerate().map(|(i, s)| (format!("do[{}]", i + 1), None, s));
    let ons = spec.on.all().enumerate().map(|(i, (o, s))| (format!("on.{}[{}]", o.as_str(), i + 1), Some(o), s));
    for (at, outcome, step) in steps.chain(ons) {
        let a = step.action().map_err(|e| format!("{at}: {e}"))?;
        if matches!(a, Action::Close(_)) && outcome.is_none() {
            return Err(format!("{at}: close is only for on: (after the steps)"));
        }
        let cond = step.condition();
        if let Some(c) = &cond {
            crate::template::check_if(c).map_err(|e| format!("{at}: {e}"))?;
        }
        match &a {
            Action::Book(b) if b.name.trim().is_empty() => {
                return Err(format!("{at}: book needs the name of an ActionBook"))
            }
            Action::Flow(f) if f.name.trim().is_empty() => {
                return Err(format!("{at}: flow needs the name of an ActionFlow"))
            }
            Action::Flow(f) if f.params.contains_key("incident") || f.params.contains_key("incident_id") => {
                return Err(format!("{at}: flow params incident and incident_id are set by VIRCA"))
            }
            Action::Ai(x) if x.guide.trim().is_empty() => {
                return Err(format!("{at}: ai needs a guide: what to look at and what it may do"))
            }
            Action::Notify(n) => check_notify(n).map_err(|e| format!("{at}: {e}"))?,
            Action::Ask(x) => {
                for (k, v) in &x.to {
                    if !matches!(k.as_str(), "slack" | "slack_dm" | "user") || v.trim().is_empty() {
                        return Err(format!("{at}: ask.to takes slack, slack_dm or user with a target"));
                    }
                }
            }
            _ => {}
        }
        if matches!(a, Action::Book(_) | Action::Flow(_) | Action::Ai(_) | Action::Ask(_))
            && run_as_of(&a, spec, defaults).is_empty()
        {
            return Err(format!(
                "{at}: {} needs run_as: the MCP token it acts as (on the step, the rule or the defaults)",
                a.kind()
            ));
        }
        // A target host from event content lets whoever can post to the source choose it among the
        // hosts the Run-as token may run the book on (the level check at start still bounds the run).
        let from_sender = |text: &str| crate::template::paths(text).iter().any(|p| sender_controlled(p));
        let params = match &a {
            Action::Book(b) => {
                if b.host.as_deref().is_some_and(from_sender) {
                    warn.push(format!(
                        "{at}: host comes from event content the sender controls; it may pick any host the run_as token can run this book on. Prefer {{{{by.host}}}} (the incident's grouping key) or a fixed host."
                    ));
                }
                Some(&b.params)
            }
            Action::Flow(f) => Some(&f.params),
            _ => None,
        };
        for (k, v) in params.into_iter().flatten() {
            if from_sender(v) {
                warn.push(format!(
                    "{at}: params.{k} comes from event content the sender controls; make sure the {} treats it as data, not as a choice of what to act on.",
                    a.kind()
                ));
            }
        }
        let mut texts: Vec<&str> = a.texts();
        if let Some(c) = &cond {
            texts.push(c);
        }
        for t in texts {
            for p in crate::template::paths(t) {
                let root = p.split('.').next().unwrap_or("");
                if !TEMPLATE_ROOTS.contains(&root) {
                    warn.push(format!(
                        "{at}: {{{{{p}}}}} is not a known value ({}); the step fails when it runs",
                        TEMPLATE_ROOTS.join(", ")
                    ));
                }
            }
        }
    }
    Ok(warn)
}

fn check_notify(n: &NotifyAction) -> Result<(), String> {
    for d in &n.to {
        let (k, t) = match (d.len(), d.iter().next()) {
            (1, Some(x)) => x,
            _ => return Err(format!("each notify.to entry has one key: {}", NOTIFY_DESTS.join(", "))),
        };
        if !NOTIFY_DESTS.contains(&k.as_str()) {
            return Err(format!("unknown notify destination {k}; use {}", NOTIFY_DESTS.join(", ")));
        }
        if t.trim().is_empty() {
            return Err(format!("notify.to {k} needs a target"));
        }
    }
    if let Some(l) = &n.level {
        if !NOTIFY_LEVELS.contains(&l.as_str()) {
            return Err(format!("notify level is one of {}", NOTIFY_LEVELS.join(", ")));
        }
    }
    Ok(())
}

/// Parses a rule's YAML or JSON definition.
pub fn parse_spec(text: &str) -> Result<Spec, String> {
    serde_yaml::from_str(text).map_err(|e| format!("response rule: {e}"))
}

pub fn parse_defaults(text: &str) -> Result<Defaults, String> {
    if text.trim().is_empty() {
        return Ok(Defaults::default());
    }
    serde_yaml::from_str(text).map_err(|e| format!("response defaults: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts() -> Facts {
        Facts {
            name: "disk-full".into(),
            by: [("host".to_string(), "db-01".to_string())].into(),
            severity: Severity::Warning,
            count: 3,
            action_groups: vec!["db".into()],
            hosts: vec!["db-01".into()],
            minute: 600,
            weekday: 2,
            ..Default::default()
        }
    }

    fn spec(y: &str) -> Spec {
        parse_spec(y).unwrap()
    }

    #[test]
    fn conditions_on_name_and_attributes() {
        let f = facts();
        let m = |y: &str| spec(&format!("when: {y}\ndo: [record: {{}}]")).when.matches(&f);
        assert!(m("{incident: disk-*}") && m("{incident: disk-full, action_groups: [web, db]}"));
        assert!(!m("{incident: disk-full, action_groups: [web]}"));
        assert!(m("{by: {host: db-*}, severity: {at_least: warning}, count: {at_least: 3}}"));
        assert!(!m("{severity: {at_least: critical}}"));
        assert!(
            m("{time: {from: \"09:00\", to: \"18:00\", days: [wed]}}")
                && !m("{time: {from: \"18:00\", to: \"09:00\"}}")
        );
        assert!(!m("{recurred: true}") && m("{recurred: false}") && m("{}"));
        // First match wins.
        let rules = [
            spec("when: {incident: other}\ndo: [record: {}]"),
            spec("when: {incident: disk-*}\ndo: [notify: {}]"),
            spec("when: {}\ndo: [record: {}]"),
        ];
        assert_eq!(first_match(&rules, &f, |r| r).map(|r| r.steps[0].action().unwrap().kind()), Some("notify"));
    }

    #[test]
    fn steps_and_validation() {
        let d = Defaults { run_as: Some("ops_ai".into()), ..Default::default() };
        let ok = |y: &str| validate("r", &spec(y), &d);
        let s = spec("do:\n  - book: {name: disk_check}\n  - book: {name: cleanup, params: {days: \"7\"}, if: \"{{steps.1.report.used_pct}} > 90\"}\non:\n  resolved: [close: {}]\n  refused: [ask: {text: \"{{incident.title}}\"}]\n");
        assert!(validate("disk-clean", &s, &d).unwrap().is_empty());
        assert_eq!(run_as_of(&s.steps[0].action().unwrap(), &s, &d), "mcp:ops_ai");
        assert_eq!(s.on.steps(Outcome::Refused).len(), 1);
        assert!(ok("do: [close: {}]").unwrap_err().contains("only for on:"));
        assert!(ok("do: [{notify: {}, record: {}}]").unwrap_err().contains("exactly one"));
        assert!(ok("do: [book: {name: x, if: \"nope\"}]").unwrap_err().contains("one comparison"));
        assert_eq!(s.steps[1].condition().as_deref(), Some("{{steps.1.report.used_pct}} > 90"));
        assert!(ok("do:\n  - book: {name: x}\n    if: \"{{steps.1.status}} == done\"\n").is_ok(), "if on the step");
        assert!(ok("do: [book: {name: x}]\n").is_ok());
        assert!(validate("r", &spec("do: [book: {name: x}]"), &Defaults::default()).unwrap_err().contains("run_as"));
        assert!(validate("r", &spec("do: [notify: {}]"), &Defaults::default()).is_ok(), "notify needs no run_as");
        assert!(ok("do: [notify: {level: loud}]").unwrap_err().contains("level"));
        assert!(ok("do: [flow: {name: f, params: {incident: x}}]").unwrap_err().contains("set by VIRCA"));
        assert!(ok("do: [ai: {guide: \"look at {{nope.x}}\"}]").unwrap()[0].contains("not a known value"));
        assert!(ok("do: []").unwrap_err().contains("at least one"));
        assert!(parse_spec("when: {color: red}\ndo: [record: {}]").is_err());
        // An ask may name a person as its requester.
        let a = spec("do: [ask: {text: hi, as: kim}]");
        assert_eq!(run_as_of(&a.steps[0].action().unwrap(), &a, &Defaults::default()), "kim");
    }

    #[test]
    fn a_rule_reads_in_words() {
        let s = parse_spec("when: {}\ndo: [notify: {}]\n").unwrap();
        assert_eq!(s.summary(), "every incident → notify");
        let s = parse_spec(
            "when: {incident: \"disk-*\", severity: {at_least: critical}, attrs: {team: shop}}\ndo: [book: {name: clean}, notify: {}]\non: {failed: [record: {}]}\n",
        )
        .unwrap();
        assert_eq!(s.summary(), "incident disk-* · severity ≥ critical · attrs team=shop → book, notify · on failed");
    }

    #[test]
    fn a_host_or_params_from_event_content_warns_at_save() {
        let d = Defaults::default();
        let rule = |step: &str| parse_spec(&format!("run_as: ops_ai\ndo:\n  - {step}\n")).unwrap();
        let warns = |step: &str| validate("r1", &rule(step), &d).unwrap();
        let w = warns(r#"book: {name: clean_logs, host: "{{alert.labels.instance}}"}"#);
        assert!(w.iter().any(|x| x.contains("host comes from event content the sender controls")), "{w:?}");
        for host in [r#""{{by.host}}""#, "web-01"] {
            let w = warns(&format!("book: {{name: clean_logs, host: {host}}}"));
            assert!(!w.iter().any(|x| x.contains("sender controls")), "{host}: {w:?}");
        }
        let w = warns(r#"flow: {name: triage, params: {target: "{{alert.summary}}", mode: quick}}"#);
        assert!(w.iter().any(|x| x.contains("params.target comes from event content")), "{w:?}");
        assert!(!w.iter().any(|x| x.contains("params.mode")), "{w:?}");
        assert!(sender_controlled("incident.title") && !sender_controlled("incident.name"));
        assert!(sender_controlled("hosts") && !sender_controlled("hostsx") && !sender_controlled("by.host"));
    }
}
