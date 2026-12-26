// SPDX-License-Identifier: AGPL-3.0-only

//! An AI approver token's Approval policy: an ordered list of numbered items, each with optional
//! structured conditions (`applies_when`) and a plain-language body. Stored as JSON in the token's
//! overlay (`task:approve_work:<token>`), so it keeps that store's version history, diff, revert and
//! old -> new audit. The server decides which items apply (deterministic, recorded); the AI only
//! reads the items that apply, in order, and the first one that covers the request decides.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub const MAX_ITEMS: usize = 100;
const SEVERITIES: [&str; 5] = ["normal", "minor", "warning", "major", "critical"];
const WEEKDAYS: [&str; 7] = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"];

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct DateRange {
    /// `YYYY-MM-DD`, inclusive.
    pub from: String,
    /// `YYYY-MM-DD`, inclusive.
    pub to: String,
}

/// When an item applies. Every field is optional (empty = no limit); fields are ANDed, the values in
/// one field ORed. Host fields must hold for every target host.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct AppliesWhen {
    /// `run` | `review` (a flow review). Empty: runs only, so an item must opt in to reviews.
    pub request_kinds: Vec<String>,
    /// `mon`..`sun`, in the server's timezone.
    pub weekdays: Vec<String>,
    /// `HH:MM-HH:MM` (end exclusive); a range may cross midnight (`18:00-09:00`).
    pub times: Vec<String>,
    /// Maintenance windows (dates, inclusive).
    pub dates: Vec<DateRange>,
    /// Every target host has at least one of these tags.
    pub host_tags: Vec<String>,
    /// Every target host is in one of these groups.
    pub host_groups: Vec<String>,
    /// Every target host name matches one of these globs (`web-*`).
    pub host_names: Vec<String>,
    /// The requester is one of these (`mcp:ops_ai` or `ops_ai`, or a user name).
    pub requesters: Vec<String>,
    /// The requester holds one of these roles.
    pub requester_roles: Vec<String>,
    /// `book` | `flow`.
    pub item_kinds: Vec<String>,
    /// The book or flow name matches one of these globs.
    pub item_names: Vec<String>,
    /// The request's severity is at most this.
    pub max_severity: String,
    /// The run calls at least one function matching one of these globs (from the breakdown).
    pub uses_any_functions: Vec<String>,
    /// The run calls no function matching any of these globs.
    pub uses_no_functions: Vec<String>,
    /// The highest function severity the run uses is at most this.
    pub max_function_severity: String,
    /// A flow reaches at most this many hosts (its fan-out, as of now); a book, its targets. An
    /// unknown count (a host param with no value) does not match.
    pub max_target_hosts: Option<u64>,
    /// false: a flow that starts runs on more hosts at once than the parallel limit does not match.
    pub allow_parallel_all: Option<bool>,
    /// Whether a flow with unbounded hosts or loops may match. Unset counts as false once any
    /// fan-out condition is set.
    pub allow_unbounded: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Item {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub title: String,
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default)]
    pub applies_when: AppliesWhen,
    #[serde(default)]
    pub body: String,
}

fn yes() -> bool {
    true
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Policy {
    #[serde(default)]
    pub items: Vec<Item>,
}

/// The stored policy (an empty or unreadable one has no items; `put` never stores an invalid one).
pub fn parse(content: &str) -> Policy {
    if content.trim().is_empty() {
        return Policy::default();
    }
    serde_json::from_str(content).unwrap_or_default()
}

fn hhmm(s: &str) -> Option<u32> {
    let (h, m) = s.trim().split_once(':')?;
    let (h, m): (u32, u32) = (h.parse().ok()?, m.parse().ok()?);
    (h <= 24 && m < 60 && h * 60 + m <= 24 * 60).then_some(h * 60 + m)
}

fn time_range(s: &str) -> Option<(u32, u32)> {
    let (a, b) = s.split_once('-')?;
    Some((hhmm(a)?, hhmm(b)?))
}

fn date_ok(s: &str) -> bool {
    chrono::NaiveDate::parse_from_str(s.trim(), "%Y-%m-%d").is_ok()
}

/// Checks a whole policy; the error names the item and the field.
pub fn validate(p: &Policy) -> Result<(), String> {
    if p.items.len() > MAX_ITEMS {
        return Err(format!("at most {MAX_ITEMS} items"));
    }
    let mut ids = std::collections::HashSet::new();
    for (i, it) in p.items.iter().enumerate() {
        let n = i + 1;
        let at = |m: String| format!("item {n}: {m}");
        if it.id.trim().is_empty() || !ids.insert(it.id.clone()) {
            return Err(at("needs a unique id".into()));
        }
        if it.title.trim().is_empty() {
            return Err(at("needs a title".into()));
        }
        if it.body.trim().is_empty() {
            return Err(at("needs a body".into()));
        }
        let w = &it.applies_when;
        if let Some(d) = w.weekdays.iter().find(|d| !WEEKDAYS.contains(&d.to_ascii_lowercase().as_str())) {
            return Err(at(format!("unknown weekday {d} (mon..sun)")));
        }
        if let Some(t) = w.times.iter().find(|t| time_range(t).is_none()) {
            return Err(at(format!("time range {t} must be HH:MM-HH:MM")));
        }
        if let Some(d) = w.dates.iter().find(|d| !date_ok(&d.from) || !date_ok(&d.to) || d.from > d.to) {
            return Err(at(format!("date range {}..{} must be YYYY-MM-DD, from <= to", d.from, d.to)));
        }
        for (f, v) in [("max_severity", &w.max_severity), ("max_function_severity", &w.max_function_severity)] {
            if !v.is_empty() && !SEVERITIES.contains(&v.as_str()) {
                return Err(at(format!("{f} {v} is not a severity")));
            }
        }
        if let Some(k) = w.request_kinds.iter().find(|k| !matches!(k.as_str(), "run" | "review")) {
            return Err(at(format!("request kind {k} must be run or review")));
        }
        if w.max_target_hosts == Some(0) {
            return Err(at("max_target_hosts must be at least 1".into()));
        }
        if let Some(k) = w.item_kinds.iter().find(|k| !matches!(k.as_str(), "book" | "flow")) {
            return Err(at(format!("item kind {k} must be book or flow")));
        }
    }
    Ok(())
}

/// `*` and `?` globs, case-insensitive.
pub fn glob(pat: &str, s: &str) -> bool {
    fn go(p: &[char], s: &[char]) -> bool {
        match (p.first(), s.first()) {
            (None, None) => true,
            (Some('*'), _) => go(&p[1..], s) || (!s.is_empty() && go(p, &s[1..])),
            (Some('?'), Some(_)) => go(&p[1..], &s[1..]),
            (Some(a), Some(b)) => a == b && go(&p[1..], &s[1..]),
            _ => false,
        }
    }
    let p: Vec<char> = pat.trim().to_lowercase().chars().collect();
    let s: Vec<char> = s.to_lowercase().chars().collect();
    go(&p, &s)
}

fn sev(s: &str) -> usize {
    SEVERITIES.iter().position(|x| x.eq_ignore_ascii_case(s.trim())).unwrap_or(0)
}

fn strs(v: &Value) -> Vec<String> {
    match v {
        Value::Array(a) => a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect(),
        Value::String(s) => s.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect(),
        _ => vec![],
    }
}

/// Which conditions of `w` fail for the request `facts` (the AI approver's facts, or sample facts of
/// the same shape: `request_time.local`/`weekday`, `request.severity`, `requester`, `item`,
/// `targets[]`, `breakdown`). Empty = the item applies.
pub fn failed(w: &AppliesWhen, facts: &Value) -> Vec<String> {
    let mut out = vec![];
    let rk = facts["request_kind"].as_str().unwrap_or("run");
    let kinds_ok = if w.request_kinds.is_empty() { rk == "run" } else { w.request_kinds.iter().any(|k| k == rk) };
    if !kinds_ok {
        out.push(if w.request_kinds.is_empty() {
            format!("a {rk} (items without request kinds apply to runs only)")
        } else {
            format!("a {rk}, not {}", w.request_kinds.join(", "))
        });
    }
    let local = facts["request_time"]["local"].as_str().unwrap_or("");
    let (date, time) = local.split_once(' ').unwrap_or((local, ""));
    if !w.weekdays.is_empty() {
        let wd = facts["request_time"]["weekday"].as_str().unwrap_or("").to_ascii_lowercase();
        if !w.weekdays.iter().any(|d| wd.starts_with(&d.to_ascii_lowercase())) {
            out.push(format!("weekday {wd} not in {}", w.weekdays.join(", ")));
        }
    }
    if !w.times.is_empty() {
        let now = hhmm(time);
        let inside = |r: &String| match (time_range(r), now) {
            (Some((a, b)), Some(t)) if a <= b => t >= a && t < b,
            (Some((a, b)), Some(t)) => t >= a || t < b,
            _ => false,
        };
        if !w.times.iter().any(inside) {
            out.push(format!("time {time} not in {}", w.times.join(", ")));
        }
    }
    if !w.dates.is_empty() && !w.dates.iter().any(|d| date >= d.from.as_str() && date <= d.to.as_str()) {
        out.push(format!("date {date} not in a window"));
    }
    let targets = facts["targets"].as_array().cloned().unwrap_or_default();
    let every = |f: &dyn Fn(&Value) -> bool| !targets.is_empty() && targets.iter().all(f);
    if !w.host_tags.is_empty()
        && !every(&|t| strs(&t["tags"]).iter().any(|x| w.host_tags.iter().any(|y| y.eq_ignore_ascii_case(x))))
    {
        out.push(format!("a host has none of the tags {}", w.host_tags.join(", ")));
    }
    if !w.host_groups.is_empty()
        && !every(&|t| w.host_groups.iter().any(|g| g.eq_ignore_ascii_case(t["group"].as_str().unwrap_or(""))))
    {
        out.push(format!("a host is outside the groups {}", w.host_groups.join(", ")));
    }
    if !w.host_names.is_empty()
        && !every(&|t| w.host_names.iter().any(|g| glob(g, t["hostname"].as_str().unwrap_or(""))))
    {
        out.push(format!("a host name does not match {}", w.host_names.join(", ")));
    }
    let who = facts["requester"]["name"].as_str().unwrap_or("").trim_start_matches("mcp:").to_string();
    if !w.requesters.is_empty() && !w.requesters.iter().any(|r| r.trim_start_matches("mcp:").eq_ignore_ascii_case(&who))
    {
        out.push(format!("requester {who} not in {}", w.requesters.join(", ")));
    }
    if !w.requester_roles.is_empty() {
        let roles = strs(&facts["requester"]["role"]);
        if !roles.iter().any(|r| w.requester_roles.iter().any(|x| x.eq_ignore_ascii_case(r))) {
            out.push(format!("requester role {} not in {}", roles.join(","), w.requester_roles.join(", ")));
        }
    }
    let kind = facts["item"]["kind"].as_str().unwrap_or("");
    if !w.item_kinds.is_empty() && !w.item_kinds.iter().any(|k| k == kind) {
        out.push(format!("kind {kind} not in {}", w.item_kinds.join(", ")));
    }
    let name = facts["item"]["name"].as_str().unwrap_or("");
    if !w.item_names.is_empty() && !w.item_names.iter().any(|g| glob(g, name)) {
        out.push(format!("name {name} does not match {}", w.item_names.join(", ")));
    }
    let rsev = facts["request"]["severity"].as_str().unwrap_or("normal");
    if !w.max_severity.is_empty() && sev(rsev) > sev(&w.max_severity) {
        out.push(format!("severity {rsev} above {}", w.max_severity));
    }
    let funcs: Vec<String> = facts["breakdown"]["functions"]
        .as_array()
        .map(|a| a.iter().filter_map(|f| f["name"].as_str().map(str::to_string)).collect())
        .unwrap_or_default();
    if !w.uses_any_functions.is_empty() && !funcs.iter().any(|f| w.uses_any_functions.iter().any(|g| glob(g, f))) {
        out.push(format!("uses none of {}", w.uses_any_functions.join(", ")));
    }
    if let Some(f) = funcs.iter().find(|f| w.uses_no_functions.iter().any(|g| glob(g, f))) {
        out.push(format!("uses {f}"));
    }
    // Fan-out (flows): host count, parallel to all, unbounded. Unknown is not within limits.
    let fan = &facts["breakdown"]["fan_out"];
    let fan_set = w.max_target_hosts.is_some() || w.allow_parallel_all.is_some() || w.allow_unbounded.is_some();
    let flags: Vec<String> = strs(&fan["flags"]);
    if let Some(max) = w.max_target_hosts {
        let n = if fan.is_object() { fan["max_hosts"].as_u64() } else { Some(targets.len() as u64) };
        match n {
            Some(n) if n <= max => {}
            Some(n) => out.push(format!("{n} hosts, above {max}")),
            None => out.push(format!("host count unknown (limit {max})")),
        }
    }
    if w.allow_parallel_all == Some(false) && flags.iter().any(|f| f == "parallel_all") {
        out.push("starts runs on many hosts at once (parallel to all)".into());
    }
    if fan_set && w.allow_unbounded != Some(true) {
        if let Some(f) = flags.iter().find(|f| *f == "unbounded_hosts" || *f == "unbounded_loop") {
            out.push(format!("fan-out has no bound ({f})"));
        }
    }
    let fsev = facts["breakdown"]["summary"]["max_function_severity"].as_str().unwrap_or("normal");
    if !w.max_function_severity.is_empty() && sev(fsev) > sev(&w.max_function_severity) {
        out.push(format!("function severity {fsev} above {}", w.max_function_severity));
    }
    out
}

/// Every item with its number, whether it applies, and why not (disabled, or the failed conditions).
pub fn evaluate(p: &Policy, facts: &Value) -> Vec<Value> {
    p.items
        .iter()
        .enumerate()
        .map(|(i, it)| {
            let why = if it.enabled { failed(&it.applies_when, facts) } else { vec!["disabled".to_string()] };
            json!({"n": i + 1, "id": it.id, "title": it.title, "applies": why.is_empty(), "failed": why})
        })
        .collect()
}

/// The items that apply, numbered by their place in the policy.
pub fn applying<'a>(p: &'a Policy, eval: &[Value]) -> Vec<(usize, &'a Item)> {
    p.items
        .iter()
        .enumerate()
        .filter(|(i, _)| eval.get(*i).is_some_and(|e| e["applies"] == true))
        .map(|(i, it)| (i + 1, it))
        .collect()
}

/// The prompt part for the AI: only the items that apply, numbered, first match decides.
pub fn render_for_ai(items: &[(usize, &Item)]) -> String {
    let mut s = String::from(
        "<approval_policy>\nThese policy items apply to this request, in order. The first item that covers the request decides; \
         answer with its number in `item`. If none covers it, defer (item 0). Judge the request by what its breakdown shows \
         the run will do, not by its name or purpose text.\n",
    );
    for (n, it) in items {
        s.push_str(&format!("\n[{n}] {}\n{}\n", it.title.trim(), it.body.trim()));
    }
    s.push_str("</approval_policy>");
    s
}

/// One line in plain English for a condition set ("Always" when empty).
pub fn summary(w: &AppliesWhen) -> String {
    let mut p: Vec<String> = vec![];
    let list = |v: &Vec<String>| v.join(", ");
    if w.request_kinds.iter().any(|k| k == "review") {
        p.push(if w.request_kinds.len() > 1 { "runs and reviews".into() } else { "reviews".into() });
    }
    if !w.weekdays.is_empty() {
        p.push(list(&w.weekdays));
    }
    if !w.times.is_empty() {
        p.push(list(&w.times));
    }
    if !w.dates.is_empty() {
        p.push(w.dates.iter().map(|d| format!("{}..{}", d.from, d.to)).collect::<Vec<_>>().join(", "));
    }
    for (label, v) in [
        ("tags", &w.host_tags),
        ("groups", &w.host_groups),
        ("hosts", &w.host_names),
        ("requesters", &w.requesters),
        ("roles", &w.requester_roles),
        ("kind", &w.item_kinds),
        ("names", &w.item_names),
        ("uses", &w.uses_any_functions),
        ("never uses", &w.uses_no_functions),
    ] {
        if !v.is_empty() {
            p.push(format!("{label} {}", list(v)));
        }
    }
    if !w.max_severity.is_empty() {
        p.push(format!("up to {}", w.max_severity));
    }
    if !w.max_function_severity.is_empty() {
        p.push(format!("functions up to {}", w.max_function_severity));
    }
    if let Some(n) = w.max_target_hosts {
        p.push(format!("at most {n} hosts"));
    }
    if w.allow_parallel_all == Some(false) {
        p.push("not parallel to all".into());
    }
    if w.allow_unbounded == Some(true) {
        p.push("unbounded allowed".into());
    }
    if p.is_empty() {
        "Always".into()
    } else {
        p.join(" · ")
    }
}

/// The whole policy as a numbered plain document.
pub fn as_text(p: &Policy) -> String {
    p.items
        .iter()
        .enumerate()
        .map(|(i, it)| {
            format!(
                "{}. {}{}\n   When: {}\n   {}\n",
                i + 1,
                it.title.trim(),
                if it.enabled { "" } else { " (disabled)" },
                summary(&it.applies_when),
                it.body.trim().replace('\n', "\n   ")
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// The condition fields an item may use (the policy examples are checked against this).
pub const CONDITION_FIELDS: &[&str] = &[
    "request_kinds",
    "weekdays",
    "times",
    "dates",
    "host_tags",
    "host_groups",
    "host_names",
    "requesters",
    "requester_roles",
    "item_kinds",
    "item_names",
    "max_severity",
    "uses_any_functions",
    "uses_no_functions",
    "max_function_severity",
    "max_target_hosts",
    "allow_parallel_all",
    "allow_unbounded",
];

#[cfg(test)]
mod tests {
    use super::*;

    fn facts(local: &str, weekday: &str) -> Value {
        json!({
            "request_time": {"local": local, "weekday": weekday},
            "request": {"severity": "warning"},
            "requester": {"name": "ops_ai", "kind": "token", "role": "ai-operator"},
            "item": {"kind": "book", "name": "fix_disk"},
            "targets": [{"hostname": "web-1", "group": "web", "tags": ["dev", "env=test"]},
                        {"hostname": "web-2", "group": "web", "tags": ["dev"]}],
            "breakdown": {"functions": [{"name": "disk_usage"}, {"name": "service_restart"}],
                          "summary": {"max_function_severity": "major"}},
        })
    }

    fn when(v: Value) -> AppliesWhen {
        serde_json::from_value(v).unwrap()
    }

    #[test]
    fn conditions_match_weekday_time_across_midnight_dates_hosts_requester_and_functions() {
        let sat_night = facts("2026-12-26 23:30", "Sat");
        let mon_noon = facts("2026-12-28 12:00", "Mon");
        let w = when(json!({"weekdays": ["sat", "sun"]}));
        assert!(failed(&w, &sat_night).is_empty());
        assert_eq!(failed(&w, &mon_noon).len(), 1);
        let night = when(json!({"times": ["18:00-09:00"]}));
        assert!(failed(&night, &sat_night).is_empty(), "crosses midnight");
        assert!(failed(&night, &facts("2026-12-27 08:59", "Sun")).is_empty());
        assert!(!failed(&night, &mon_noon).is_empty());
        assert!(failed(&when(json!({"times": ["09:00-18:00"]})), &mon_noon).is_empty());
        let win = when(json!({"dates": [{"from": "2026-12-26", "to": "2026-12-27"}]}));
        assert!(failed(&win, &sat_night).is_empty());
        assert!(!failed(&win, &mon_noon).is_empty());
        assert!(failed(&when(json!({"host_tags": ["dev"]})), &mon_noon).is_empty());
        assert!(!failed(&when(json!({"host_tags": ["env=test"]})), &mon_noon).is_empty(), "every host must have it");
        assert!(failed(&when(json!({"host_groups": ["WEB"]})), &mon_noon).is_empty());
        assert!(failed(&when(json!({"host_names": ["web-*"]})), &mon_noon).is_empty());
        assert!(!failed(&when(json!({"host_names": ["db-*"]})), &mon_noon).is_empty());
        assert!(failed(&when(json!({"requesters": ["mcp:ops_ai"], "requester_roles": ["ai-operator"]})), &mon_noon)
            .is_empty());
        assert!(failed(&when(json!({"item_kinds": ["book"], "item_names": ["fix_*"]})), &mon_noon).is_empty());
        assert!(failed(&when(json!({"max_severity": "warning"})), &mon_noon).is_empty());
        assert!(!failed(&when(json!({"max_severity": "minor"})), &mon_noon).is_empty());
        assert!(failed(&when(json!({"uses_any_functions": ["service_*"]})), &mon_noon).is_empty());
        assert_eq!(
            failed(&when(json!({"uses_no_functions": ["service_restart"]})), &mon_noon),
            vec!["uses service_restart"]
        );
        assert!(!failed(&when(json!({"max_function_severity": "normal"})), &mon_noon).is_empty());
        // AND between fields.
        let both = when(json!({"weekdays": ["sat"], "host_tags": ["prod"]}));
        assert_eq!(failed(&both, &sat_night).len(), 1);
        assert_eq!(summary(&both), "sat · tags prod");
        assert_eq!(summary(&AppliesWhen::default()), "Always");
        // Fan-out: unknown counts are not within limits.
        let mut flow = mon_noon.clone();
        flow["breakdown"]["fan_out"] = json!({"max_hosts": 8, "parallel": false, "flags": []});
        assert!(failed(&when(json!({"max_target_hosts": 10})), &flow).is_empty());
        assert_eq!(failed(&when(json!({"max_target_hosts": 5})), &flow), vec!["8 hosts, above 5"]);
        flow["breakdown"]["fan_out"] =
            json!({"max_hosts": null, "parallel": true, "flags": ["unbounded_hosts", "parallel_all"]});
        assert_eq!(failed(&when(json!({"max_target_hosts": 10})), &flow).len(), 2, "unknown count and unbounded");
        assert!(failed(&when(json!({"allow_parallel_all": false, "allow_unbounded": true})), &flow)
            .contains(&"starts runs on many hosts at once (parallel to all)".to_string()));
        assert!(failed(&when(json!({"allow_parallel_all": true, "allow_unbounded": true})), &flow).is_empty());
        // A book: its targets are the hosts.
        assert!(failed(&when(json!({"max_target_hosts": 2})), &mon_noon).is_empty());
        assert!(!failed(&when(json!({"max_target_hosts": 1})), &mon_noon).is_empty());
        assert_eq!(
            summary(&when(json!({"max_target_hosts": 10, "allow_parallel_all": false}))),
            "at most 10 hosts · not parallel to all"
        );
        // Request kinds: no kinds = runs only; a review must be opted in.
        let mut review = mon_noon.clone();
        review["request_kind"] = json!("review");
        assert!(failed(&AppliesWhen::default(), &mon_noon).is_empty());
        assert_eq!(
            failed(&AppliesWhen::default(), &review),
            vec!["a review (items without request kinds apply to runs only)"]
        );
        assert!(failed(&when(json!({"request_kinds": ["review"]})), &review).is_empty());
        assert!(!failed(&when(json!({"request_kinds": ["review"]})), &mon_noon).is_empty());
        assert!(failed(&when(json!({"request_kinds": ["run", "review"]})), &review).is_empty());
        assert_eq!(
            summary(&when(json!({"request_kinds": ["review"], "max_function_severity": "minor"}))),
            "reviews · functions up to minor"
        );
    }

    #[test]
    fn evaluation_keeps_order_skips_disabled_and_says_why_and_validation_names_the_item() {
        let p: Policy = serde_json::from_value(json!({"items": [
            {"id": "a", "title": "Weekends", "applies_when": {"weekdays": ["sat", "sun"]}, "body": "Approve."},
            {"id": "b", "title": "Off", "enabled": false, "body": "x"},
            {"id": "c", "title": "Dev", "applies_when": {"host_tags": ["dev"]}, "body": "Approve dev."},
        ]}))
        .unwrap();
        validate(&p).unwrap();
        let e = evaluate(&p, &facts("2026-12-28 12:00", "Mon"));
        assert_eq!(e[0]["applies"], false);
        assert_eq!(e[1]["failed"], json!(["disabled"]));
        assert_eq!(e[2]["applies"], true);
        let a = applying(&p, &e);
        assert_eq!(a.iter().map(|(n, _)| *n).collect::<Vec<_>>(), vec![3]);
        assert!(render_for_ai(&a).contains("[3] Dev"));
        assert!(!render_for_ai(&a).contains("Weekends"));
        assert!(as_text(&p).starts_with("1. Weekends\n   When: sat, sun"));
        let mut bad = p.clone();
        bad.items[2].applies_when.times = vec!["25:00-1".into()];
        assert!(validate(&bad).unwrap_err().starts_with("item 3:"));
        let mut dup = p.clone();
        dup.items[1].id = "a".into();
        assert!(validate(&dup).is_err());
    }
}
