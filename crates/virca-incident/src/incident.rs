// SPDX-License-Identifier: AGPL-3.0-only

//! An incident is the alerts of one time window that share a group key. There is no incident state:
//! vserv does not monitor, so it never decides that something recovered. Inside the window, alerts
//! with the same fingerprint are one member with a count.

use std::collections::BTreeMap;

use serde::Serialize;

use crate::{Alert, Severity};

#[derive(Debug, Clone, Serialize, serde::Deserialize)]
pub struct Member {
    pub alert: Alert,
    pub count: u64,
    pub first_ms: i64,
    pub last_ms: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct Bundle {
    /// The alerts' group key, or `solo:<fingerprint>` for an alert that had none.
    pub group_key: String,
    pub members: Vec<Member>,
    pub max_severity: Severity,
    /// Alerts in the window, repeats included.
    pub count: u64,
}

/// When a bundle becomes an incident (a source may override).
#[derive(Debug, Clone, Copy)]
pub struct OpenRule {
    pub open_level: Severity,
    pub min_count: u64,
}

/// Groups one window's alerts. Each item is (alert, received ms). Output order: highest severity first.
pub fn bundle(alerts: Vec<(Alert, i64)>) -> Vec<Bundle> {
    let mut by_key: BTreeMap<String, Vec<Member>> = BTreeMap::new();
    for (a, ms) in alerts {
        let key = if a.group_key.is_empty() { format!("solo:{}", a.fingerprint) } else { a.group_key.clone() };
        let members = by_key.entry(key).or_default();
        match members.iter_mut().find(|m| m.alert.fingerprint == a.fingerprint) {
            Some(m) => {
                m.count += 1;
                m.first_ms = m.first_ms.min(ms);
                if ms >= m.last_ms {
                    let keep = m.alert.severity.max(a.severity);
                    m.last_ms = ms;
                    m.alert = a;
                    m.alert.severity = keep;
                } else {
                    m.alert.severity = m.alert.severity.max(a.severity);
                }
            }
            None => members.push(Member { alert: a, count: 1, first_ms: ms, last_ms: ms }),
        }
    }
    let mut out: Vec<Bundle> = by_key
        .into_iter()
        .map(|(group_key, members)| Bundle {
            max_severity: members.iter().map(|m| m.alert.severity).max().unwrap_or_default(),
            count: members.iter().map(|m| m.count).sum(),
            group_key,
            members,
        })
        .collect();
    out.sort_by(|a, b| b.max_severity.cmp(&a.max_severity).then_with(|| a.group_key.cmp(&b.group_key)));
    out
}

impl Bundle {
    /// True when some member reaches its source's open level and the bundle has enough alerts.
    pub fn opens(&self, rule_for: impl Fn(&str) -> OpenRule) -> bool {
        self.members.iter().any(|m| {
            let r = rule_for(&m.alert.source);
            m.alert.severity >= r.open_level && self.count >= r.min_count
        })
    }

    /// A one-line title: the most severe member, plus how many others.
    pub fn title(&self) -> String {
        let top = self.members.iter().max_by_key(|m| (m.alert.severity, m.count));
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
        let more = if self.members.len() > 1 { format!(" (+{} more)", self.members.len() - 1) } else { String::new() };
        format!("{what}{host}{more}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(source: &str, name: &str, host: &str, sev: Severity) -> Alert {
        let mut x =
            Alert { source: source.into(), name: name.into(), host: host.into(), severity: sev, ..Default::default() };
        x.fingerprint = x.key_of(&["source".into(), "name".into(), "host".into()]);
        x.group_key = x.key_of(&["host".into()]);
        x
    }

    #[test]
    fn same_host_across_sources_is_one_incident_and_repeats_count() {
        let v = bundle(vec![
            (a("whatap", "CPU", "web1", Severity::Warning), 1),
            (a("am", "Disk", "web1", Severity::Critical), 2),
            (a("whatap", "CPU", "web1", Severity::Major), 3),
            (a("am", "Disk", "web2", Severity::Minor), 4),
        ]);
        assert_eq!(v.len(), 2);
        let web1 = &v[0];
        assert_eq!((web1.members.len(), web1.count, web1.max_severity), (2, 3, Severity::Critical));
        let cpu = web1.members.iter().find(|m| m.alert.name == "CPU").unwrap();
        assert_eq!((cpu.count, cpu.alert.severity, cpu.first_ms, cpu.last_ms), (2, Severity::Major, 1, 3));
    }

    #[test]
    fn no_group_key_means_alone_and_open_rules() {
        let mut x = a("s", "n", "", Severity::Minor);
        x.group_key.clear();
        let mut y = a("s", "m", "", Severity::Critical);
        y.group_key.clear();
        let v = bundle(vec![(x, 1), (y, 1)]);
        assert_eq!(v.len(), 2);
        let low = v.iter().find(|b| b.max_severity == Severity::Minor).unwrap();
        let rule = |_: &str| OpenRule { open_level: Severity::Warning, min_count: 1 };
        assert!(!low.opens(rule));
        assert!(v.iter().find(|b| b.max_severity == Severity::Critical).unwrap().opens(rule));
        let needs_two = |_: &str| OpenRule { open_level: Severity::Normal, min_count: 2 };
        assert!(!low.opens(needs_two));
    }

    #[test]
    fn title_names_the_worst_member() {
        let v = bundle(vec![
            (a("x", "CPU", "web1", Severity::Warning), 1),
            (a("y", "Disk", "web1", Severity::Critical), 1),
        ]);
        assert_eq!(v[0].title(), "Disk on web1 (+1 more)");
        // A summary that already names the alert and the host is used as is.
        let mut b = a("z", "HostHighCPU", "web-01", Severity::Warning);
        b.summary = "HostHighCPU on web-01".into();
        assert_eq!(bundle(vec![(b, 1)])[0].title(), "HostHighCPU on web-01");
    }
}
