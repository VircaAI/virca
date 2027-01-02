// SPDX-License-Identifier: AGPL-3.0-only

//! Clusters: the alerts that belong together before an incident is formed.
//!
//! VIRCA clusters by one fixed key, the alert's action group and host ([`BY`]), in a session that
//! takes alerts of the same key until it has been quiet for the gap or has reached its maximum age.
//! The incident agent forms incidents from the clusters; where it does not, a cluster opens as an
//! incident by itself. A cluster knows nothing about how the incident is handled.

use std::collections::BTreeMap;

use crate::{short_hash, Alert};

/// The fields a cluster is keyed by.
pub const BY: &[&str] = &["action_group", "host"];

/// The values `a` is clustered by (field -> value).
pub fn by_values(a: &Alert) -> BTreeMap<String, String> {
    BY.iter().map(|k| (k.to_string(), a.field(k))).collect()
}

/// The cluster key of `a` for incidents named `name`: same key = same cluster while its session
/// holds.
pub fn key(name: &str, a: &Alert) -> String {
    let mut parts = vec![format!("name={name}")];
    parts.extend(by_values(a).into_iter().map(|(k, v)| format!("{k}={v}")));
    short_hash(&parts.join("\n"))
}

/// Until when a session started at `start_ms` takes new alerts after one at `last_ms`: `gap_ms`
/// after the last alert, at most `max_ms` after the start.
pub fn session_until(gap_ms: i64, max_ms: i64, start_ms: i64, last_ms: i64) -> i64 {
    (last_ms + gap_ms).min(start_ms + max_ms)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alert(host: &str, group: &str) -> Alert {
        Alert { name: "DiskFull".into(), host: host.into(), action_group: group.into(), ..Default::default() }
    }

    #[test]
    fn keys_by_name_action_group_and_host() {
        let a = alert("db1", "prod");
        assert_eq!(
            by_values(&a).into_iter().collect::<Vec<_>>(),
            vec![("action_group".to_string(), "prod".to_string()), ("host".to_string(), "db1".to_string())]
        );
        assert_eq!(key("cluster", &a), key("cluster", &Alert { name: "CpuHigh".into(), ..a.clone() }));
        assert_ne!(key("cluster", &a), key("cluster", &alert("db2", "prod")));
        assert_ne!(key("cluster", &a), key("cluster", &alert("db1", "web")));
        assert_ne!(key("cluster", &a), key("agent", &a));
    }

    #[test]
    fn a_session_ends_after_the_gap_or_at_its_maximum_age() {
        assert_eq!(session_until(600_000, 3_600_000, 0, 1_000), 601_000);
        assert_eq!(session_until(600_000, 3_600_000, 0, 3_500_000), 3_600_000);
    }
}
