// SPDX-License-Identifier: AGPL-3.0-only

//! The incident engine, free of vserv internals and of any channel (HTTP, polling, queues).
//!
//! - [`adapter`]: mapping definitions (YAML) that turn a product's event body into [`Alert`]s.
//! - [`grouping`]: grouping rules: which alerts, by which values and over which time make one
//!   incident, and that incident's name.
//! - [`incident`]: the members of an incident: repeats of the same fingerprint are counted, not
//!   stored twice.
//! - [`response`]: response rules: chosen by an incident's name and attributes, they run steps
//!   (books, flows, asks, the AI agent, notifications) and follow up on the outcome.
//! - [`template`]: `{{path}}` values in titles, params and texts, and simple `if` comparisons.
//!
//! vserv stores and schedules; this crate only decides. See https://virca.ai/docs/incidents/.

pub mod adapter;
pub mod grouping;
pub mod incident;
pub mod response;
pub mod template;

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// VIRCA's five levels, low to high.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    #[default]
    Normal,
    Minor,
    Warning,
    Major,
    Critical,
}

impl Severity {
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s.trim().to_ascii_lowercase().as_str() {
            "normal" => Severity::Normal,
            "minor" => Severity::Minor,
            "warning" => Severity::Warning,
            "major" => Severity::Major,
            "critical" => Severity::Critical,
            _ => return None,
        })
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Normal => "normal",
            Severity::Minor => "minor",
            Severity::Warning => "warning",
            Severity::Major => "major",
            Severity::Critical => "critical",
        }
    }
}

/// One alert in the common form, after an adapter ran.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Alert {
    pub source: String,
    pub name: String,
    /// `firing` or `resolved` (the sender says the problem is gone). Rules may match on it.
    pub status: String,
    pub severity: Severity,
    pub host: String,
    pub service: String,
    /// The sender's own grouping (Alertmanager groupKey, WhaTap pcode), when it has one.
    pub group: String,
    /// The VIRCA action group of the host this alert is about (matched by hostname or host id when
    /// it comes in); empty when no VIRCA host matches. Not the sender's `group`.
    #[serde(default)]
    pub action_group: String,
    pub labels: BTreeMap<String, String>,
    pub summary: String,
    pub description: String,
    pub starts_ms: i64,
    /// Same value = same alert repeating (one member of an incident, with a count).
    pub fingerprint: String,
    /// Incidents mode: what the adapter read of the sender's incident (empty in alerts mode).
    #[serde(default, skip_serializing_if = "SenderIncident::is_empty")]
    pub sender: SenderIncident,
}

/// A sender's incident as one message describes it (incidents mode): its id, state and where it
/// lives at the sender. One sender id is one VIRCA incident.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SenderIncident {
    /// The sender's incident id.
    #[serde(default)]
    pub key: String,
    /// `open`, `ack` or `resolved`; empty when the message does not change the state (an update).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub state: String,
    /// The VIRCA incident name (the sender's service, say); empty: the source name.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub attrs: BTreeMap<String, String>,
    /// The incident's page at the sender.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub url: String,
    /// Who acted at the sender (who acknowledged it, say), when the message says.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub actor: String,
}

impl SenderIncident {
    pub fn is_empty(&self) -> bool {
        self.key.is_empty()
    }
}

impl Alert {
    /// A field by key for fingerprints, grouping keys and rules: a common field name, else a label.
    pub fn field(&self, key: &str) -> String {
        match key {
            "source" => self.source.clone(),
            "name" => self.name.clone(),
            "status" => self.status.clone(),
            "severity" => self.severity.as_str().to_string(),
            "host" => self.host.clone(),
            "service" => self.service.clone(),
            "group" => self.group.clone(),
            "action_group" => self.action_group.clone(),
            "summary" => self.summary.clone(),
            k => self.labels.get(k.strip_prefix("labels.").unwrap_or(k)).cloned().unwrap_or_default(),
        }
    }

    /// Hash of the values of `keys`; keys with an empty value are left out. Empty when every value is.
    pub fn key_of(&self, keys: &[String]) -> String {
        let parts: Vec<String> = keys
            .iter()
            .filter_map(|k| Some(self.field(k)).filter(|v| !v.is_empty()).map(|v| format!("{k}={v}")))
            .collect();
        if parts.is_empty() {
            return String::new();
        }
        short_hash(&parts.join("\n"))
    }
}

pub fn short_hash(s: &str) -> String {
    hex::encode(&Sha256::digest(s.as_bytes())[..8])
}

/// Simple glob: `*` matches any run of characters; several patterns joined by `|`. Case-insensitive.
pub fn glob_match(patterns: &str, value: &str) -> bool {
    patterns
        .split('|')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .any(|p| glob_one(&p.to_lowercase(), &value.to_lowercase()))
}

fn glob_one(p: &str, v: &str) -> bool {
    let parts: Vec<&str> = p.split('*').collect();
    if parts.len() == 1 {
        return p == v;
    }
    let mut rest = v;
    for (i, part) in parts.iter().enumerate() {
        if part.is_empty() {
            continue;
        }
        if i == 0 {
            match rest.strip_prefix(part) {
                Some(r) => rest = r,
                None => return false,
            }
        } else if i == parts.len() - 1 {
            return rest.ends_with(part);
        } else {
            match rest.find(part) {
                Some(at) => rest = &rest[at + part.len()..],
                None => return false,
            }
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn globs() {
        assert!(glob_match("HostDisk*|DiskUsage*", "hostdiskfull"));
        assert!(glob_match("*disk*", "HostDiskFull"));
        assert!(glob_match("web1", "WEB1"));
        assert!(!glob_match("web1", "web10"));
        assert!(glob_match("a*c", "abc") && !glob_match("a*c", "abd"));
    }

    #[test]
    fn keys_skip_empty_values() {
        let a = Alert { source: "s".into(), name: "n".into(), ..Default::default() };
        assert_eq!(a.key_of(&["host".into()]), "");
        assert_eq!(a.key_of(&["source".into(), "host".into()]), a.key_of(&["source".into()]));
    }
}
