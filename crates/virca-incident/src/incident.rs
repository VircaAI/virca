// SPDX-License-Identifier: AGPL-3.0-only

//! The alerts of one incident. Alerts with the same fingerprint are one member with a count; the
//! incident's severity is its members' highest. Which alerts belong together, and for how long, is
//! decided by the cluster key ([`crate::cluster`]), the incident agent and vserv's sessions.

use serde::{Deserialize, Serialize};

use crate::{Alert, Severity};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Member {
    pub alert: Alert,
    pub count: u64,
    pub first_ms: i64,
    pub last_ms: i64,
}

/// Adds one received alert: a repeat of a member's fingerprint counts there (the latest alert is
/// kept, with the highest severity seen), anything else is a new member.
pub fn merge(members: &mut Vec<Member>, a: Alert, ms: i64) {
    match members.iter_mut().find(|m| m.alert.fingerprint == a.fingerprint) {
        Some(m) => {
            m.count += 1;
            m.first_ms = m.first_ms.min(ms);
            if ms >= m.last_ms {
                let keep = m.alert.severity.max(a.severity);
                let report = newest_report(&m.alert, &a);
                m.last_ms = ms;
                m.alert = a;
                m.alert.severity = keep;
                // A sender's report number (`obs_id`) only goes up: a resolve is compared with it.
                if let Some(n) = report {
                    m.alert.labels.insert("obs_id".into(), n.to_string());
                }
            } else {
                m.alert.severity = m.alert.severity.max(a.severity);
            }
        }
        None => members.push(Member { alert: a, count: 1, first_ms: ms, last_ms: ms }),
    }
}

/// The higher `obs_id` label of two reports of one alert, when either has one.
fn newest_report(a: &Alert, b: &Alert) -> Option<i64> {
    let n = |x: &Alert| x.labels.get("obs_id").and_then(|v| v.parse::<i64>().ok());
    n(a).max(n(b))
}

pub fn max_severity(members: &[Member]) -> Severity {
    members.iter().map(|m| m.alert.severity).max().unwrap_or_default()
}

/// Alerts received, repeats included.
pub fn count(members: &[Member]) -> u64 {
    members.iter().map(|m| m.count).sum()
}

/// A one-line title from the alerts: the most severe member, plus how many others.
pub fn title(members: &[Member]) -> String {
    let top = members.iter().max_by_key(|m| (m.alert.severity, m.count));
    let Some(t) = top else { return "incident".into() };
    // Summaries often already say the name and the host ("HostHighCPU on web-01"); do not repeat them.
    let what = if t.alert.summary.is_empty() {
        t.alert.name.clone()
    } else if t.alert.summary.contains(&t.alert.name) {
        t.alert.summary.clone()
    } else {
        format!("{}: {}", t.alert.name, t.alert.summary)
    };
    let host = if t.alert.host.is_empty() || what.contains(&t.alert.host) {
        String::new()
    } else {
        format!(" on {}", t.alert.host)
    };
    let more = if members.len() > 1 { format!(" (+{} more)", members.len() - 1) } else { String::new() };
    format!("{what}{host}{more}")
}

/// Sorted, distinct non-empty values of one alert field over the members.
pub fn values(members: &[Member], field: &str) -> Vec<String> {
    let mut v: Vec<String> = members.iter().map(|m| m.alert.field(field)).filter(|x| !x.is_empty()).collect();
    v.sort();
    v.dedup();
    v
}

/// Labels every member has with the same value.
pub fn common_labels(members: &[Member]) -> std::collections::BTreeMap<String, String> {
    let Some((first, rest)) = members.split_first() else { return Default::default() };
    first
        .alert
        .labels
        .iter()
        .filter(|(k, v)| rest.iter().all(|m| m.alert.labels.get(*k) == Some(*v)))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(source: &str, name: &str, host: &str, sev: Severity) -> Alert {
        let mut x =
            Alert { source: source.into(), name: name.into(), host: host.into(), severity: sev, ..Default::default() };
        x.fingerprint = x.key_of(&["source".into(), "name".into(), "host".into()]);
        x
    }

    #[test]
    fn repeats_count_and_keep_the_highest_severity() {
        let mut m = Vec::new();
        merge(&mut m, a("whatap", "CPU", "web1", Severity::Warning), 1);
        merge(&mut m, a("am", "Disk", "web1", Severity::Critical), 2);
        merge(&mut m, a("whatap", "CPU", "web1", Severity::Minor), 3);
        assert_eq!((m.len(), count(&m), max_severity(&m)), (2, 3, Severity::Critical));
        let cpu = m.iter().find(|x| x.alert.name == "CPU").unwrap();
        assert_eq!((cpu.count, cpu.alert.severity, cpu.first_ms, cpu.last_ms), (2, Severity::Warning, 1, 3));
        assert_eq!(values(&m, "source"), ["am", "whatap"]);
    }

    #[test]
    fn title_names_the_worst_member_and_common_labels_hold_for_all() {
        let mut m = Vec::new();
        let mut x = a("x", "CPU", "web1", Severity::Warning);
        x.labels.insert("env".into(), "prod".into());
        x.labels.insert("team".into(), "a".into());
        let mut y = a("y", "Disk", "web1", Severity::Critical);
        y.labels.insert("env".into(), "prod".into());
        y.labels.insert("team".into(), "b".into());
        merge(&mut m, x, 1);
        merge(&mut m, y, 1);
        assert_eq!(title(&m), "Disk on web1 (+1 more)");
        assert_eq!(common_labels(&m), [("env".to_string(), "prod".to_string())].into());
        let mut b = a("z", "HostHighCPU", "web-01", Severity::Warning);
        b.summary = "HostHighCPU on web-01".into();
        let mut one = Vec::new();
        merge(&mut one, b, 1);
        assert_eq!(title(&one), "HostHighCPU on web-01");
    }
}
