// SPDX-License-Identifier: AGPL-3.0-only

//! Response steps that act in someone's name. `book`, `flow` and `ai` are unattended: they run as
//! the Run-as MCP token, and its level on the step's targets is the only authority (a run above it
//! is refused, never sent for approval; the response's `on: refused` decides what next). `ask` is
//! not unattended: its requester (the Run-as token, or `as`) goes through its own level and
//! approver chain, so work above the level waits in Approvals.
//!
//! The guard is on setting it: whoever saves a response rule holds `incident.rules`, may choose only
//! their own or (with `tokens.manage`) admin-issued tokens, and their own level must cover what the
//! token runs where the step may act (no escalation). A `book` step is also checked against the
//! book's severity when saved and again when it runs. Changes of Run as are audited as
//! `incident.run_as` A -> B.

use virca_incident::response::{self, Action, Defaults, Spec};

use super::*;

/// One response step that acts as someone.
#[derive(Debug, Clone)]
pub(crate) struct Act {
    /// "book", "flow", "ai" or "ask".
    pub kind: &'static str,
    /// The ActionBook or ActionFlow name, the AI guide or the ask text.
    pub subject: String,
    /// `mcp:<token>`, or a person for an ask's `as`.
    pub run_as: String,
    /// A flow's params.
    pub params: BTreeMap<String, String>,
    /// A book's host, as written (may hold `{{...}}`; absent: the incident's first host).
    pub host: Option<String>,
}

impl Act {
    /// The step as an [`Act`], when it acts as someone.
    pub fn of(a: &Action, rule: &Spec, defaults: &Defaults) -> Option<Act> {
        let run_as = response::run_as_of(a, rule, defaults);
        let (kind, subject, params, host) = match a {
            Action::Book(b) => ("book", b.name.trim().to_string(), b.params.clone(), b.host.clone()),
            Action::Flow(f) => ("flow", f.name.trim().to_string(), f.params.clone(), None),
            Action::Ai(x) => ("ai", x.guide.trim().to_string(), BTreeMap::new(), None),
            Action::Ask(x) => ("ask", x.text.clone().unwrap_or_default(), BTreeMap::new(), None),
            _ => return None,
        };
        Some(Act { kind, subject, run_as, params, host })
    }

    /// Every step of a rule that acts as someone, in the do steps and every `on:`.
    pub fn of_rule(rule: &Spec, defaults: &Defaults) -> Vec<Act> {
        let on = &rule.on;
        rule.steps
            .iter()
            .chain(response::OUTCOMES.iter().flat_map(|o| on.steps(*o).iter()))
            .filter_map(|s| s.action().ok())
            .filter_map(|a| Act::of(&a, rule, defaults))
            .collect()
    }
}

/// The hosts a step is fixed to. A flow: its hosts params as saved in the rule, with selectors such
/// as `group:web` and declared defaults resolved the way a schedule's are; `None` when a hosts
/// param is unset or does not resolve, or the incident replaces it when the step runs (`host`
/// always gets the incident's first host; `hosts` left out is filled from the incident, even over a
/// declared default). A book: its `host` when written without values; `None` when it is the
/// incident's first host or comes from a value.
fn fixed_hosts(s: &State, a: &Act) -> Option<Vec<String>> {
    match a.kind {
        "book" => {
            let h = a.host.as_deref().map(str::trim).filter(|h| !h.is_empty() && !h.contains("{{"))?;
            Some(vec![h.to_string()])
        }
        "flow" => {
            let f = s.store.book("flow", &a.subject, None).ok().flatten()?;
            let mut params = a.params.clone();
            crate::flow::normalize_hosts(s, &f, &mut params).ok()?;
            let fixed = |n: &String| {
                n != "host"
                    && (n != "hosts" || a.params.contains_key(n))
                    && params.get(n).is_some_and(|v| !v.trim().is_empty() && !v.contains("{{"))
            };
            if !crate::flow::host_params(&f).iter().all(fixed) {
                return None;
            }
            Some(crate::flow::param_hosts(&f, &params))
        }
        _ => None,
    }
}

/// The step's target groups ("" for a host outside any group, where the role defaults apply): its
/// fixed hosts, or every group when they are not fixed; none for an AI step or an ask.
pub(crate) fn groups(s: &State, a: &Act) -> Vec<String> {
    if !matches!(a.kind, "book" | "flow") {
        return vec![];
    }
    match fixed_hosts(s, a) {
        Some(hosts) => crate::limits::groups_of_hosts(s, &hosts),
        None => crate::limits::every_group_in(&s.store.db.lock().unwrap()),
    }
}

/// Where the step's Run as is checked: its fixed targets; everywhere otherwise (it may act on any
/// host).
pub(crate) fn scope(s: &State, a: &Act) -> crate::limits::Scope {
    match fixed_hosts(s, a) {
        Some(hosts) if matches!(a.kind, "book" | "flow") => {
            crate::limits::Scope::Targets(crate::limits::groups_of_hosts(s, &hosts))
        }
        _ => crate::limits::Scope::Everywhere,
    }
}

/// What the Run-as token runs on the step's groups, read now (`None`: nothing).
pub(crate) fn run_max(s: &State, a: &Act) -> Option<actionbook::Severity> {
    crate::schedules::role_run_max(s, &a.run_as, &groups(s, a))
}

/// The live severity of the book or flow a step runs.
fn severity_of(s: &State, a: &Act) -> Option<actionbook::Severity> {
    let b = s.store.book(a.kind, &a.subject, None).ok().flatten()?;
    Some(if a.kind == "flow" {
        crate::flow::live_severity(s, &b).severity()
    } else {
        crate::content::live_book_severity(s, &b, None).severity()
    })
}

/// Why this step's runs would be refused now: its Run as cannot act, or its book or flow is above
/// what the Run as runs on its targets. None when they fit (an ask never is: it asks).
pub(crate) fn refused_now(s: &State, a: &Act) -> Option<String> {
    if let Err(m) = Principal::load(s, &a.run_as) {
        return Some(format!("Run as {} cannot act: {m}", a.run_as));
    }
    if !matches!(a.kind, "book" | "flow") {
        return None;
    }
    let sev = severity_of(s, a)?;
    let max = run_max(s, a);
    (!max.is_some_and(|m| sev <= m))
        .then(|| format!("would be refused now ({} > {})", sev.as_str(), crate::approval::limit_text(max)))
}

/// Before a response rule (or the defaults) is saved by `p`: every Run as is one `p` may choose and
/// `p`'s level covers it where the step may act; a book step's book must be within the token's
/// level. Steps of a rule saved exactly as before are not checked again.
pub(crate) fn check_rule(
    s: &State,
    p: &Principal,
    name: &str,
    rule: &Spec,
    defaults: &Defaults,
    before: Option<(&Spec, &Defaults)>,
) -> ApiResult<Vec<String>> {
    if before.is_some_and(|(b, d)| b == rule && d == defaults) {
        return Ok(vec![]);
    }
    let mut warnings = Vec::new();
    for a in Act::of_rule(rule, defaults) {
        if a.run_as.is_empty() {
            continue;
        }
        crate::schedules::check_run_as(s, p, &a.run_as, &scope(s, &a))
            .map_err(|e| err(e.0, format!("{name}: {}", e.1)))?;
        if a.kind == "book" {
            let b = s
                .store
                .book("book", &a.subject, None)
                .map_err(db_err)?
                .ok_or_else(|| err(StatusCode::BAD_REQUEST, format!("{name}: no ActionBook {}", a.subject)))?;
            let sev = crate::content::live_book_severity(s, &b, None).severity();
            let fixed = fixed_hosts(s, &a).is_some();
            // On fixed hosts the level there decides; otherwise the token's best level must cover it
            // (where it does not, the run is refused when it happens).
            let max = if fixed {
                run_max(s, &a)
            } else {
                let every = crate::limits::every_group_in(&s.store.db.lock().unwrap());
                every.iter().filter_map(|g| crate::schedules::role_run_max(s, &a.run_as, std::slice::from_ref(g))).max()
            };
            if !max.is_some_and(|m| sev <= m) {
                return Err(err(
                    StatusCode::FORBIDDEN,
                    format!(
                        "{name}: book {} is {}, above what {} runs ({}): it would always be refused",
                        a.subject,
                        sev.as_str(),
                        a.run_as,
                        crate::approval::limit_text(max)
                    ),
                ));
            }
            if !fixed {
                if let Some(why) = refused_now(s, &a) {
                    warnings.push(format!("{name}: book {} {why} on some hosts", a.subject));
                }
            }
        }
    }
    Ok(warnings)
}

/// After a response rule is saved: audits a change of who its steps act as (A -> B).
pub(crate) fn audit_changes(
    s: &State,
    p: &Principal,
    name: &str,
    before: Option<(&Spec, &Defaults)>,
    after: (&Spec, &Defaults),
) {
    let set = |r: Option<(&Spec, &Defaults)>| -> Vec<String> {
        let mut v: Vec<String> =
            r.map(|(s, d)| Act::of_rule(s, d).into_iter().map(|a| a.run_as).collect()).unwrap_or_default();
        v.sort();
        v.dedup();
        v
    };
    let (old, new) = (set(before), set(Some(after)));
    if old != new {
        let show = |v: &[String]| if v.is_empty() { "none".to_string() } else { v.join(", ") };
        s.store.audit(&p.who(), "incident.run_as", name, &format!("{} -> {}", show(&old), show(&new)), now_ms());
    }
}
