// SPDX-License-Identifier: AGPL-3.0-only

//! What follows when an incident opens, its severity rises or it comes back: the incident agent is
//! asked to plan (shadow or for real, by its group's execution rules), and the must-notify rules of
//! the hard guide tell people. With none written, an opened incident goes to the notification rules
//! (`incident.opened`, as the old default response did), and a rise to critical as
//! `incident.escalated`; a recurrence only reopens (`incident.reopened`).

use super::agent_loop::{load, log};
use super::*;

/// The agent's plan for the incident (its group's stage decides shadow or for real).
fn ask_agent(db: &Connection, c: &agent::ShadowConf, iid: i64, trigger: &str, now: i64) {
    use super::strategy::Planner;
    let input = super::strategy::PlanInput { incident_id: iid, trigger, shadow: Some(c) };
    let _ = super::strategy::PLAN_SHADOW.judge(db, &input, now);
}

/// Whether the incident's automatic handling is held (its sender reopened it after we closed it).
pub(super) fn held(db: &Connection, iid: i64) -> bool {
    db.query_row("SELECT held FROM incident WHERE id=?1", [iid], |r| r.get::<_, i64>(0)).unwrap_or(0) == 1
}

/// The hard guide's must-notify for the incident's group and source: destinations (`kind:target`,
/// e.g. `slack:#ops`, `email:oncall@example.com`, `webhook:pager`) and the highest level. Nothing
/// written: the notification rules decide.
pub(super) fn must_notify(db: &Connection, iid: i64) -> (Vec<crate::notify::Dest>, Option<String>) {
    let Some(inc) = load(db, iid) else { return (Vec::new(), None) };
    let first = inc.members.first();
    let group = first.map(|m| m.alert.action_group.as_str()).unwrap_or("");
    let source = first.map(|m| m.alert.source.as_str()).unwrap_or("");
    let rules = policy::guide_for(db, group, source).must_notify.unwrap_or_default();
    let rank = |x: &str| ["info", "warning", "critical"].iter().position(|y| *y == x);
    let mut to = Vec::new();
    let mut level: Option<String> = None;
    for n in rules {
        for t in &n.targets {
            if let Some((kind, target)) =
                t.split_once(':').filter(|(k, v)| !k.trim().is_empty() && !v.trim().is_empty())
            {
                let d = crate::notify::Dest { kind: kind.trim().to_string(), target: target.trim().to_string() };
                if !to.contains(&d) {
                    to.push(d);
                }
            }
        }
        if rank(&n.level).is_some() && level.as_deref().is_none_or(|cur| rank(&n.level) > rank(cur)) {
            level = Some(n.level.clone());
        }
    }
    (to, level)
}

pub(super) fn on_opened(s: &State, st: &Store, iid: i64, now: i64) {
    let c = agent::conf(s);
    let (to, level) = {
        let db = st.db.lock().unwrap();
        ask_agent(&db, &c, iid, "opened", now);
        must_notify(&db, iid)
    };
    emit_opened(s, st, iid, to, level.as_deref());
    agent_loop::wake();
}

/// The highest severity rose: the agent looks again; reaching critical, people are told.
pub(super) fn on_severity_rise(s: &State, st: &Store, iid: i64, now: i64) {
    let c = agent::conf(s);
    let (critical, to) = {
        let db = st.db.lock().unwrap();
        if held(&db, iid) {
            log(&db, iid, "agent", "severity rose: automatic handling held", now);
            return;
        }
        ask_agent(&db, &c, iid, "severity", now);
        let sev: String =
            db.query_row("SELECT max_severity FROM incident WHERE id=?1", [iid], |r| r.get(0)).unwrap_or_default();
        (Severity::parse(&sev) == Some(Severity::Critical), must_notify(&db, iid).0)
    };
    if critical {
        emit_escalated(s, st, iid, to);
    }
    agent_loop::wake();
}

/// An incident closed automatically came back: the agent looks again.
pub(super) fn on_recurred(s: &State, st: &Store, iid: i64, now: i64) {
    let c = agent::conf(s);
    let db = st.db.lock().unwrap();
    if held(&db, iid) {
        log(&db, iid, "agent", "recurred: automatic handling held", now);
        return;
    }
    ask_agent(&db, &c, iid, "recurred", now);
    agent::signal(iid, "reopen", "came back after closing automatically", "", "vserv", now);
    drop(db);
    agent_loop::wake();
}

/// `incident.escalated`: an open incident rose to critical.
fn emit_escalated(s: &State, st: &Store, iid: i64, to: Vec<crate::notify::Dest>) {
    let Some(inc) = load(&st.db.lock().unwrap(), iid) else { return };
    let _ = crate::notify::emit(
        s,
        crate::notify::Event {
            kind: "incident.escalated".into(),
            level: "critical".into(),
            title: format!("Incident #{iid} {}: rose to critical: {}", inc.name, inc.title),
            text: String::new(),
            link: format!("incidents/{iid}"),
            attrs: incident_attrs(&inc.members, &inc.max_severity),
            people: Vec::new(),
            key: format!("incident:{}:{iid}:escalated", inc.root_id),
            chat_card_posted: false,
            to,
        },
    );
}
