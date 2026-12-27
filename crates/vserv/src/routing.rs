// SPDX-License-Identifier: AGPL-3.0-only

//! Who decides a request: one step, the first principal up the requester's Approver chain whose
//! "Decides up to" for the target groups covers the severity (passing over inactive principals and
//! those whose limit is too low), else the default approvers, else admins. One decision ends it.

use std::collections::BTreeSet;

use actionbook::Severity;
use serde::{Deserialize, Serialize};
use virca_proto::now_ms;

use crate::approvers::{decision_perm, principal_perms_for, Decision};
use crate::registry::State;

const MAX_CHAIN: usize = 16;

/// A request's decision step, fixed when the request is made (one per request; the list form
/// is kept for the step timeout's pass-on record).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct Stage {
    pub step: String,
    pub assignees: Vec<String>,
    #[serde(default)]
    pub why: String,
    #[serde(default)]
    pub approver: String,
    #[serde(default)]
    pub decided_ms: i64,
    /// When the step was last given to its assignees by a pass-on (0: when the step began).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub assigned_ms: i64,
}

fn is_zero(v: &i64) -> bool {
    *v == 0
}

/// What a request runs on: its target hosts, or its action groups when no hosts are known yet.
#[derive(Debug, Clone, Default)]
pub struct Target {
    /// Target host vids.
    pub vids: Vec<String>,
    /// Action groups when no hosts are known yet (a schedule on a group).
    pub groups: Vec<String>,
}

impl Target {
    /// The action groups whose limits apply: the hosts' groups, or the named groups.
    pub fn groups(&self, s: &State) -> Vec<String> {
        let mut g: BTreeSet<String> = crate::limits::groups_of_hosts(s, &self.vids).into_iter().collect();
        g.extend(self.groups.iter().cloned());
        g.into_iter().collect()
    }
}

/// The one upper approver of a principal (the first user or token entry).
pub fn upper(s: &State, principal: &str) -> Option<String> {
    s.store.approvers_of(principal).ok()?.into_iter().find(|e| !e.starts_with("role:"))
}

/// The chain above `principal`: each upper approver in turn, stopping at a loop.
pub fn chain(s: &State, principal: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::from([principal.to_string()]);
    let mut cur = principal.to_string();
    while out.len() < MAX_CHAIN {
        let Some(up) = upper(s, &cur) else { break };
        if !seen.insert(up.clone()) {
            break;
        }
        out.push(up.clone());
        cur = up;
    }
    out
}

/// Whether `name` is active and may decide `sev` on `groups`.
pub fn covers(s: &State, name: &str, sev: Severity, d: Decision, groups: &[String], now: i64) -> bool {
    principal_perms_for(s, name, now, groups).is_some_and(|p| p.may_decide(decision_perm(d), sev))
}

fn default_group(s: &State, sev: Severity, d: Decision, groups: &[String], now: i64) -> (Vec<String>, &'static str) {
    let cover = |n: &String| covers(s, n, sev, d, groups, now);
    let mut def = BTreeSet::new();
    for e in crate::approvers::default_approvers(s) {
        match e.strip_prefix("role:") {
            Some(r) => def.extend(crate::approvers::holders(s, r).into_iter().filter(cover)),
            None if cover(&e) => {
                def.insert(e);
            }
            None => {}
        }
    }
    if !def.is_empty() {
        return (def.into_iter().collect(), "default approvers");
    }
    let admins: Vec<String> = crate::approvers::holders(s, "admin");
    let live: Vec<String> =
        admins.iter().filter(|a| crate::approvers::principal_perms(s, a, now).is_some()).cloned().collect();
    (if live.is_empty() { admins } else { live }, "admins")
}

/// The one decision step for a request by `requester` of `sev` on `groups`.
pub fn assign(s: &State, requester: &str, sev: Severity, d: Decision, groups: &[String]) -> Stage {
    let now = now_ms();
    let upchain = chain(s, requester);
    let mut passed = Vec::new();
    for n in &upchain {
        if crate::approvers::principal_perms(s, n, now).is_none() {
            passed.push(format!("{n} inactive"));
            continue;
        }
        if !covers(s, n, sev, d, groups, now) {
            passed.push(format!("{n} cannot decide {}", sev.as_str()));
            continue;
        }
        let note = if passed.is_empty() { String::new() } else { format!(" (passed over: {})", passed.join(", ")) };
        return Stage {
            step: "next".into(),
            assignees: vec![n.clone()],
            why: format!("chain{note}"),
            ..Default::default()
        };
    }
    let (g, from) = default_group(s, sev, d, groups, now);
    let note = if passed.is_empty() { String::new() } else { format!(" (passed over: {})", passed.join(", ")) };
    let why =
        if upchain.is_empty() { format!("no upper approver: {from}") } else { format!("end of chain: {from}{note}") };
    Stage { step: "next".into(), assignees: g, why, ..Default::default() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_upper_approver_whose_limit_covers_the_groups_decides() {
        let s = State::for_test();
        s.store.create_user("boss", "x", "admin", 0).unwrap();
        s.store.create_user("lead", "x", "supervisor", 0).unwrap();
        s.store.create_user("op", "x", "operator", 0).unwrap();
        s.store.set_approvers("op", &["lead".into()], "boss", 0).unwrap();
        s.store.set_approvers("lead", &["boss".into()], "boss", 0).unwrap();
        let boss = crate::api_ops::Principal::for_test(&s, "boss", "admin", false);
        let g = crate::groups::GroupBody {
            name: "prod".into(),
            os: "linux".into(),
            description: String::new(),
            tags: vec![],
        };
        crate::groups::create(&s, &boss, &g).unwrap();
        let lim = crate::limits::GroupLimit { action_group: "prod".into(), level: "warning".into() };
        crate::limits::set_for_role(&s, &boss, "supervisor", &crate::limits::LimitsBody { limits: vec![lim] }).unwrap();
        let st = assign(&s, "op", Severity::Major, Decision::Run, &[]);
        assert_eq!((st.assignees, st.why.as_str()), (vec!["lead".to_string()], "chain"));
        let st = assign(&s, "op", Severity::Major, Decision::Run, &["prod".into()]);
        assert_eq!(st.assignees, vec!["boss".to_string()], "lead decides only up to warning on prod");
        assert!(st.why.contains("lead cannot decide major"), "{}", st.why);
        let st = assign(&s, "boss", Severity::Critical, Decision::Run, &[]);
        assert!(st.why.starts_with("no upper approver"), "{}", st.why);
    }
}
