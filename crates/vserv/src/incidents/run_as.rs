// SPDX-License-Identifier: AGPL-3.0-only

//! Incident rule actions that act in someone's name (`ai` and `flow`, the `run_as` token). The
//! Run-as token's level on the action's targets is the only authority: a run above it is refused,
//! never sent for approval. The guard is on setting it: whoever saves the rules must hold
//! `incident.rules`, may choose only their own or (with `tokens.manage`) admin-issued tokens, and
//! their own level must cover what the token runs there (no escalation). Changes are audited as
//! `incident.run_as` A -> B.

use super::*;

/// One rule action that acts as a Run-as token.
#[derive(Debug, Clone)]
pub(crate) struct Act {
    /// "ai" or "flow".
    pub kind: &'static str,
    /// The AI guide or the ActionFlow name.
    pub subject: String,
    /// `mcp:<token>`.
    pub run_as: String,
    /// A flow action's params (none for ai).
    pub params: BTreeMap<String, String>,
}

impl Act {
    pub fn ai(a: &rules::AiAction) -> Self {
        Act { kind: "ai", subject: a.guide.trim().to_string(), run_as: a.run_as(), params: BTreeMap::new() }
    }
    pub fn flow(f: &rules::FlowAction) -> Self {
        Act { kind: "flow", subject: f.name.trim().to_string(), run_as: f.run_as(), params: f.params.clone() }
    }
    /// The actions of a rule that act as a token.
    pub fn of_rule(r: &rules::Rule) -> Vec<Act> {
        r.actions
            .iter()
            .filter_map(|a| a.ai_action().map(|x| Act::ai(&x)).or_else(|| a.flow_action().map(|f| Act::flow(&f))))
            .collect()
    }
}

/// The action's target groups: a flow action's hosts params ("" for a host outside any group, where
/// the role defaults apply); none for an AI action.
pub(crate) fn groups(s: &State, a: &Act) -> Vec<String> {
    if a.kind != "flow" {
        return vec![];
    }
    // Only the flow's hosts params name hosts; its other params are not looked up.
    let hosts: Vec<String> = match s.store.book("flow", &a.subject, None).ok().flatten() {
        Some(f) => {
            // Selectors and declared defaults resolve to hosts, as when the flow starts.
            let mut params = a.params.clone();
            let _ = crate::flow::normalize_hosts(s, &f, &mut params);
            crate::flow::param_hosts(&f, &params)
        }
        None => a.params.values().flat_map(|v| v.split(',').map(|x| x.trim().to_string())).collect(),
    };
    crate::limits::groups_of_hosts(s, &hosts)
}

/// Where the action's Run as is checked: a flow action's targets when the rule fixes them, or
/// everywhere for an AI action (its AI may run work on any host) and for a flow whose hosts are
/// unset, come from the incident or do not resolve now.
pub(crate) fn scope(s: &State, a: &Act) -> crate::limits::Scope {
    if a.kind == "flow" && hosts_fixed(s, a) {
        crate::limits::Scope::Targets(groups(s, a))
    } else {
        crate::limits::Scope::Everywhere
    }
}

/// Whether the rule and the flow's defaults settle every hosts param of the flow. When it fires, the
/// incident replaces `host` and fills `hosts` if the rule leaves it out, even over a default.
fn hosts_fixed(s: &State, a: &Act) -> bool {
    let Some(f) = s.store.book("flow", &a.subject, None).ok().flatten() else { return false };
    let mut params = a.params.clone();
    crate::flow::normalize_hosts(s, &f, &mut params).is_ok()
        && crate::flow::host_params(&f).iter().all(|n| {
            n != "host"
                && (n != "hosts" || a.params.contains_key(n))
                && params.get(n).is_some_and(|v| !v.trim().is_empty())
        })
}

/// What the Run-as token runs on the action's groups, read now (`None`: nothing).
pub(crate) fn run_max(s: &State, a: &Act) -> Option<actionbook::Severity> {
    crate::schedules::role_run_max(s, &a.run_as, &groups(s, a))
}

/// Why this action's runs would be refused now: its Run as cannot act, or (a flow action) the
/// flow's severity is above what the Run as runs on its targets. None when they fit.
pub(crate) fn refused_now(s: &State, a: &Act) -> Option<String> {
    if let Err(m) = Principal::load(s, &a.run_as) {
        return Some(format!("Run as {} cannot act: {m}", a.run_as));
    }
    if a.kind != "flow" {
        return None;
    }
    let f = s.store.book("flow", &a.subject, None).ok().flatten()?;
    let sev = crate::flow::live_severity(s, &f).severity();
    let max = run_max(s, a);
    (!max.is_some_and(|m| sev <= m))
        .then(|| format!("would be refused now ({} > {})", sev.as_str(), crate::approval::limit_text(max)))
}

/// Before rules are saved by `p`: every Run-as token is one `p` may choose, and `p`'s own level on
/// each action's targets covers the token's (no escalation). A rule saved exactly as it was is
/// not checked again; any change to it (its conditions, a flow or its params, an AI guide) puts
/// other work under its Run as, so its actions are checked like new ones.
pub(crate) fn check_actions(s: &State, p: &Principal, parsed: &[rules::Rule], before: &[rules::Rule]) -> ApiResult<()> {
    let as_json = |r: &rules::Rule| serde_json::to_value(r).ok();
    let old: Vec<Value> = before.iter().filter_map(as_json).collect();
    for r in parsed {
        if as_json(r).is_some_and(|v| old.contains(&v)) {
            continue;
        }
        for a in Act::of_rule(r) {
            if a.run_as.is_empty() {
                continue;
            }
            crate::schedules::check_run_as(s, p, &a.run_as, &scope(s, &a))
                .map_err(|e| err(e.0, format!("{}: {}", r.name, e.1)))?;
        }
    }
    Ok(())
}

/// After rules are saved: audits each rule whose Run as changed (A -> B).
pub(crate) fn audit_changes(s: &State, p: &Principal, parsed: &[rules::Rule], before: &[rules::Rule]) {
    let first = |rs: &[rules::Rule], name: &str| {
        rs.iter().find(|r| r.name == name).and_then(|r| Act::of_rule(r).into_iter().next()).map(|a| a.run_as)
    };
    for r in parsed {
        let (old, new) = (first(before, &r.name), first(parsed, &r.name));
        if old != new {
            let show = |v: Option<String>| v.unwrap_or_else(|| "none".into());
            s.store.audit(&p.who(), "incident.run_as", &r.name, &format!("{} -> {}", show(old), show(new)), now_ms());
        }
    }
}
