// SPDX-License-Identifier: AGPL-3.0-only

//! The incident agent forming incidents for real (stage investigate and above, design S2): for those
//! action groups the fixed key no longer opens incidents by itself. A firing alert is
//! 1. dropped when the hard guide says so (recorded only, no judgment),
//! 2. joined to the incident the agent formed from its cluster while that incident is open and the
//!    cluster has not gone quiet, or
//! 3. held: the pass's held alerts are clustered (action group + host) and each cluster gets one
//!    active judgment (`decide_incident`), after the guide's flap minutes.
//!
//! The decision is applied: open (a new incident with the agent's title and priority), merge into an
//! open incident (within the guide's grouping limits) or dismiss. Whenever the agent cannot judge a
//! cluster (no Run as, over budget, the model fails, it was turned off meanwhile), the fixed key
//! places its alerts, so nothing is lost. What the fixed key would have done is logged as a shadow
//! decision for the agreement figures.

use virca_incident::incident as inc;

use super::agent_loop::log;
use super::policy::{self, Stage};
use super::strategy::{self as stg, Correlator};
use super::*;

/// A firing alert held for the agent's judgment.
#[derive(Debug, Clone, serde::Serialize, Deserialize)]
pub struct Held {
    pub item: i64,
    pub ms: i64,
    pub alert: Alert,
}

/// Whether the agent forms incidents for alerts of `group` (its stage is investigate or above).
pub(super) fn agent_forms(st: &Store, group: &str) -> bool {
    policy::policy_for(&st.db.lock().unwrap(), group).0.stage >= Stage::Investigate
}

/// `<group>|<host>`: the cluster an alert belongs to (as [`stg::FixedKey`] keys it).
fn base_key(a: &Alert) -> String {
    let g = if a.action_group.is_empty() { "-" } else { &a.action_group };
    let h = a.host.to_lowercase();
    format!("{g}|{}", if h.is_empty() { "-" } else { &h })
}

/// A sender said this alert is resolved: held alerts resolved within the flap window are left out
/// of their judgment.
pub(super) fn note_resolved(st: &Store, a: &Alert, ms: i64) {
    let db = st.db.lock().unwrap();
    state_set(&db, &format!("agent_resolved:{}|{}", a.source, a.fingerprint), &ms.to_string());
}

/// Adds alerts to an open incident (its members, count, top severity, timeline). Returns whether its
/// top severity rose.
fn add_members(db: &Connection, iid: i64, alerts: &[(i64, &Alert)], now: i64) -> anyhow::Result<bool> {
    let (members, sev): (String, String) =
        db.query_row("SELECT members, max_severity FROM incident WHERE id=?1", [iid], |r| Ok((r.get(0)?, r.get(1)?)))?;
    let mut m: Vec<Member> = serde_json::from_str(&members).unwrap_or_default();
    let was = Severity::parse(&sev).unwrap_or_default();
    let mut last = 0;
    for (ms, a) in alerts {
        let before = m.len();
        inc::merge(&mut m, (*a).clone(), *ms);
        if m.len() > before {
            log(db, iid, "alert", &alert_line(m.last().expect("added")), now);
        }
        last = last.max(*ms);
    }
    let top = inc::max_severity(&m);
    db.execute(
        "UPDATE incident SET members=?2, count=?3, max_severity=?4, last_alert_ms=MAX(last_alert_ms, ?5) WHERE id=?1",
        params![iid, serde_json::to_string(&m)?, inc::count(&m) as i64, top.as_str(), last],
    )?;
    Ok(top > was)
}

/// The incident a cluster was formed into, while it is open and the cluster has not gone quiet.
fn joined(db: &Connection, base: &str, now: i64) -> Option<i64> {
    let v = state_get(db, &format!("agent_cluster:{base}"))?;
    let (iid, until) = v.split_once('|')?;
    let (iid, until): (i64, i64) = (iid.parse().ok()?, until.parse().ok()?);
    let open: bool =
        db.query_row("SELECT state='open' FROM incident WHERE id=?1", [iid], |r| r.get(0)).unwrap_or(false);
    (open && now < until).then_some(iid)
}

fn map_cluster(db: &Connection, base: &str, iid: i64, now: i64) {
    state_set(db, &format!("agent_cluster:{base}"), &format!("{iid}|{}", now + stg::CLUSTER_GAP_MS));
}

/// A firing alert of an agent group: dropped, joined or held.
pub(super) fn take(st: &Store, a: &Alert, ms: i64, now: i64) -> anyhow::Result<Placed> {
    let db = st.db.lock().unwrap();
    let g = policy::guide_for(&db, &a.action_group, &a.source);
    if let Some(why) = g.drop.as_ref().and_then(|d| policy::drop_reason(d, a)) {
        let mut d = stg::Decision::by(
            &stg::HARD_GUIDE,
            "correlate",
            format!("drop:{now}:{why}"),
            json!({"fingerprints": [format!("{}|{}", a.source, a.fingerprint)]}),
            json!({"compare": "dropped", "count": 1}),
        );
        d.reason = why.clone();
        stg::log_decision(&db, &d, now);
        return Ok(Placed { note: format!("dropped by the incident guide: {why}"), agent: true, ..Default::default() });
    }
    let base = base_key(a);
    if let Some(iid) = joined(&db, &base, now) {
        let rose = add_members(&db, iid, &[(ms, a)], now)?;
        map_cluster(&db, &base, iid, now);
        return Ok(Placed {
            incident: iid,
            note: format!("joined incident #{iid}, which the incident agent formed from this cluster"),
            rose,
            agent: true,
            ..Default::default()
        });
    }
    Ok(Placed { note: "held for the incident agent's judgment".into(), held: true, agent: true, ..Default::default() })
}

/// What the fixed key alone would have done with the cluster (read only): open, merge into the open
/// session's incident, or dismiss (below the open level).
fn fixed_would(db: &Connection, cl: &stg::Cluster) -> String {
    let Some(first) = cl.alerts.first() else { return "dismiss".into() };
    let a = &first.alert;
    let key = virca_incident::cluster::key(FIXED_NAME, a);
    let open: Option<(i64, i64)> = db
        .query_row(
            "SELECT id, opened FROM incident WHERE name=?1 AND group_key=?2 AND session_open=1",
            params![FIXED_NAME, key],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .ok()
        .flatten();
    match open {
        Some((iid, 1)) => format!("merge_into:{iid}"),
        _ if cl.max_severity() >= open_rule(db, a).0 => "open".into(),
        _ => "dismiss".into(),
    }
}

/// After a processor pass: cluster the held alerts and queue one active judgment per cluster (what
/// the fixed key would have done is logged beside it). A cluster the agent cannot take is placed by
/// the fixed key at once.
pub(super) fn queue_held(s: &State, st: &Store, held: Vec<Held>, now: i64) {
    if held.is_empty() {
        return;
    }
    let sc = super::agent::conf(s);
    let mut fall_back: Vec<Held> = Vec::new();
    {
        let db = st.db.lock().unwrap();
        let tick: Vec<stg::TickAlert> =
            held.iter().map(|h| stg::TickAlert { alert: h.alert.clone(), incident: 0, opened_now: false }).collect();
        for cl in stg::CORRELATE.cluster(&db, &tick, now) {
            let mine: Vec<Held> =
                held.iter().filter(|h| base_key(&h.alert) == cl.key.split('@').next().unwrap_or("")).cloned().collect();
            let would = fixed_would(&db, &cl);
            let mut d = stg::Decision::by(
                &stg::FORM_ACTIVE,
                stg::FORM,
                cl.input_key(),
                json!({"cluster": cl.key, "fingerprints": cl.fingerprints()}),
                json!({"compare": would}),
            );
            d.mode = stg::Mode::Shadow;
            d.reason = "what the fixed key alone would have done (the agent forms incidents in this group)".into();
            stg::log_decision(&db, &d, now);
            let guide = policy::guide_for(&db, &cl.group, "");
            // Critical alerts, and those at a must-notify level, are judged at once (no flap hold).
            let urgent = cl.max_severity() >= Severity::Critical
                || guide
                    .must_notify
                    .iter()
                    .flatten()
                    .any(|n| Severity::parse(&n.level).is_some_and(|l| cl.max_severity() >= l));
            let flap_ms = if urgent { 0 } else { guide.drop.and_then(|d| d.flap_min).unwrap_or(0) as i64 * 60_000 };
            let first_ms = mine.iter().map(|h| h.ms).min().unwrap_or(now);
            match super::agent::queue_form_active(&db, &sc, &cl, &mine, first_ms + flap_ms, now) {
                stg::Judgment::Queued(_) => {}
                _ => {
                    log_fallback(
                        &db,
                        &mine,
                        "the agent could not take the cluster (no Run as or over its formation budget)",
                        now,
                    );
                    fall_back.extend(mine);
                }
            }
        }
    }
    for h in fall_back {
        let _ = place_fixed(s, st, h.item, h.ms, &h.alert, "no Run as or over its formation budget", now);
    }
}

/// Logs a fallback placement in the decision log (stage form, strategy fallback, why).
fn log_fallback(db: &Connection, held: &[Held], why: &str, now: i64) {
    let Some(first) = held.first() else { return };
    let fps: Vec<String> = held.iter().map(|h| format!("{}|{}", h.alert.source, h.alert.fingerprint)).collect();
    let mut d = stg::Decision::by(
        &stg::FALLBACK,
        stg::FORM,
        format!("cluster:{}", base_key(&first.alert)),
        json!({"fingerprints": fps}),
        json!({"compare": "placed_without_agent"}),
    );
    d.reason = why.to_string();
    stg::log_decision(db, &d, now);
}

/// The agent could not judge its cluster: it opens by the fixed key (logged as a fallback decision
/// with `why`).
pub(super) fn fall_back(s: &State, st: &Store, input: &Value, why: &str, now: i64) {
    let held: Vec<Held> = serde_json::from_value(input["held"].clone()).unwrap_or_default();
    log_fallback(&st.db.lock().unwrap(), &held, why, now);
    for h in held {
        let _ = place_fixed(s, st, h.item, h.ms, &h.alert, why, now);
    }
}

/// The held alerts still to judge: those a sender did not resolve within the flap window.
pub(super) fn still_firing(db: &Connection, input: &Value) -> (Vec<Held>, Vec<Held>) {
    let held: Vec<Held> = serde_json::from_value(input["held"].clone()).unwrap_or_default();
    held.into_iter().partition(|h| {
        let key = format!("agent_resolved:{}|{}", h.alert.source, h.alert.fingerprint);
        !state_get(db, &key).and_then(|v| v.parse::<i64>().ok()).is_some_and(|r| r >= h.ms)
    })
}

/// Records alerts as left out (recorded only), with the reason, in their trace.
pub(super) fn record_only(db: &Connection, held: &[Held], note: &str) {
    for h in held {
        let _ = db.execute("UPDATE alert_trace SET incident_id=0, note=?2 WHERE item_id=?1", params![h.item, note]);
    }
}

/// Checks a merge against the hard guide's grouping limits before it is recorded.
pub(super) fn check_merge(db: &Connection, held: &[Held], target: i64, now: i64) -> Result<(), String> {
    let Some(first) = held.first() else { return Ok(()) };
    let g = policy::guide_for(db, &first.alert.action_group, &first.alert.source);
    let Some(limits) = g.grouping else { return Ok(()) };
    let (members, created): (String, i64) = db
        .query_row("SELECT members, created_ms FROM incident WHERE id=?1", [target], |r| Ok((r.get(0)?, r.get(1)?)))
        .map_err(|_| format!("no incident #{target}"))?;
    if limits.never_merge_across_groups {
        let m: Vec<Member> = serde_json::from_str(&members).unwrap_or_default();
        let theirs: BTreeSet<&str> = m.iter().map(|x| x.alert.action_group.as_str()).collect();
        let ours: BTreeSet<&str> = held.iter().map(|h| h.alert.action_group.as_str()).collect();
        if theirs.iter().any(|g| !ours.contains(g)) || ours.iter().any(|g| !theirs.contains(g)) {
            return Err(format!(
                "the incident guide never merges across action groups: incident #{target} holds other groups"
            ));
        }
    }
    if let Some(max) = limits.max_span_min {
        if now - created > max as i64 * 60_000 {
            return Err(format!(
                "the incident guide never merges into an incident older than {max} minutes (#{target})"
            ));
        }
    }
    Ok(())
}

/// What applying a decision leaves to do once the store is unlocked.
pub(super) enum After {
    Opened(i64),
    Rose(i64),
    Nothing,
}

/// Applies the agent's decision to its held alerts: open a new incident, merge into an open one, or
/// dismiss. `decision` is open | merge | dismiss; `target` the merge target.
#[allow(clippy::too_many_arguments)]
pub(super) fn apply(
    db: &Connection,
    held: &[Held],
    decision: &str,
    target: i64,
    title: &str,
    priority: i64,
    reason: &str,
    now: i64,
) -> anyhow::Result<After> {
    let Some(first) = held.first() else { return Ok(After::Nothing) };
    let base = base_key(&first.alert);
    let why = super::agent_loop::trim(reason, 300);
    match decision {
        "open" => {
            let mut m: Vec<Member> = Vec::new();
            for h in held {
                inc::merge(&mut m, h.alert.clone(), h.ms);
            }
            let title = if title.trim().is_empty() { inc::title(&m) } else { title.trim().to_string() };
            let last = held.iter().map(|h| h.ms).max().unwrap_or(now);
            db.execute(
                "INSERT INTO incident (name, group_key, by_values, attrs, title, max_severity, count, opened, opened_ms,
                                       root_id, prev_id, members, created_ms, last_alert_ms, session_start_ms, session_open, session_until_ms, priority)
                 VALUES ('agent',?1,?2,'{}',?3,?4,?5,1,?6,0,0,?7,?6,?8,?6,0,0,?9)",
                params![
                    base,
                    json!({"action_group": first.alert.action_group, "host": first.alert.host}).to_string(),
                    title,
                    inc::max_severity(&m).as_str(),
                    inc::count(&m) as i64,
                    now,
                    serde_json::to_string(&m)?,
                    last,
                    priority
                ],
            )?;
            let iid = db.last_insert_rowid();
            db.execute("UPDATE incident SET root_id=?1 WHERE id=?1", [iid])?;
            for x in &m {
                log(db, iid, "alert", &alert_line(x), now);
            }
            log(db, iid, "opened", &format!("opened by the incident agent (priority {priority}): {why}"), now);
            for h in held {
                db.execute(
                    "UPDATE alert_trace SET incident_id=?2, note='opened by the incident agent' WHERE item_id=?1",
                    params![h.item, iid],
                )?;
            }
            map_cluster(db, &base, iid, now);
            Ok(After::Opened(iid))
        }
        "merge" => {
            let pairs: Vec<(i64, &Alert)> = held.iter().map(|h| (h.ms, &h.alert)).collect();
            let rose = add_members(db, target, &pairs, now)?;
            log(db, target, "merged", &format!("{} alert(s) merged in by the incident agent: {why}", held.len()), now);
            for h in held {
                db.execute(
                    "UPDATE alert_trace SET incident_id=?2, note='merged by the incident agent' WHERE item_id=?1",
                    params![h.item, target],
                )?;
            }
            map_cluster(db, &base, target, now);
            Ok(if rose { After::Rose(target) } else { After::Nothing })
        }
        _ => {
            record_only(db, held, &format!("dismissed by the incident agent: {why}"));
            Ok(After::Nothing)
        }
    }
}

/// Notifies and responds once a decision's change is in the store.
pub(super) fn follow_up(s: &State, st: &Store, after: After, now: i64) {
    match after {
        After::Opened(iid) => {
            let _ = after_placed(s, st, &Placed { incident: iid, opened: true, ..Default::default() }, now);
        }
        After::Rose(iid) => {
            let _ = after_placed(s, st, &Placed { incident: iid, rose: true, ..Default::default() }, now);
        }
        After::Nothing => {}
    }
}

use std::collections::BTreeSet;

#[cfg(test)]
mod tests {
    use super::*;

    fn db() -> Connection {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(super::super::SCHEMA).unwrap();
        db.execute_batch(stg::SCHEMA).unwrap();
        db.execute_batch(policy::SCHEMA).unwrap();
        db
    }

    fn alert(host: &str, group: &str, fp: &str, sev: Severity) -> Alert {
        Alert {
            source: "s".into(),
            name: format!("disk {fp}"),
            status: "firing".into(),
            severity: sev,
            host: host.into(),
            action_group: group.into(),
            fingerprint: fp.into(),
            ..Default::default()
        }
    }

    fn held(item: i64, a: Alert) -> Held {
        Held { item, ms: 1_000, alert: a }
    }

    fn trace(db: &Connection, item: i64) -> (i64, String) {
        db.query_row("SELECT incident_id, note FROM alert_trace WHERE item_id=?1", [item], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .unwrap()
    }

    #[test]
    fn an_open_decision_makes_an_incident_with_the_agents_title_and_priority_and_later_alerts_join_it() {
        let db = db();
        for i in [1, 2, 3] {
            db.execute("INSERT INTO alert_trace (item_id, raw_id) VALUES (?1, 0)", [i]).unwrap();
        }
        let h = vec![
            held(1, alert("web-1", "web", "a", Severity::Major)),
            held(2, alert("web-1", "web", "b", Severity::Critical)),
        ];
        let After::Opened(iid) = apply(&db, &h, "open", 0, "Disk full on web-1", 2, "same disk", 5_000).unwrap() else {
            panic!()
        };
        let (title, prio, sev, count, opened, name): (String, i64, String, i64, i64, String) = db
            .query_row(
                "SELECT title, priority, max_severity, count, opened, name FROM incident WHERE id=?1",
                [iid],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
            )
            .unwrap();
        assert_eq!(
            (title.as_str(), prio, sev.as_str(), count, opened, name.as_str()),
            ("Disk full on web-1", 2, "critical", 2, 1, "agent")
        );
        assert_eq!(trace(&db, 1), (iid, "opened by the incident agent".into()));
        // A later alert of the same cluster joins it with no judgment.
        assert_eq!(joined(&db, "web|web-1", 6_000), Some(iid));
        assert_eq!(joined(&db, "web|web-1", 6_000 + stg::CLUSTER_GAP_MS), None, "after the cluster went quiet");
        let rose = add_members(&db, iid, &[(7_000, &alert("web-1", "web", "c", Severity::Critical))], 7_000).unwrap();
        assert!(!rose);
        let count: i64 = db.query_row("SELECT count FROM incident WHERE id=?1", [iid], |r| r.get(0)).unwrap();
        assert_eq!(count, 3);
    }

    #[test]
    fn merge_and_dismiss_decisions_and_the_guides_grouping_limits() {
        let db = db();
        for i in [1, 2] {
            db.execute("INSERT INTO alert_trace (item_id, raw_id) VALUES (?1, 0)", [i]).unwrap();
        }
        let first = vec![held(1, alert("db-1", "db", "x", Severity::Minor))];
        let After::Opened(iid) = apply(&db, &first, "open", 0, "", 4, "r", 1_000).unwrap() else { panic!() };
        let more = vec![held(2, alert("db-1", "db", "y", Severity::Critical))];
        assert!(check_merge(&db, &more, iid, 2_000).is_ok());
        assert!(matches!(apply(&db, &more, "merge", iid, "", 1, "same", 2_000).unwrap(), After::Rose(i) if i == iid));
        assert_eq!(trace(&db, 2).0, iid);
        // The guide: never across groups, never into an old incident.
        db.execute(
            "INSERT INTO incident_guide (scope, spec) VALUES ('global', ?1)",
            [json!({"grouping": {"never_merge_across_groups": true, "max_span_min": 10}}).to_string()],
        )
        .unwrap();
        let web = vec![held(3, alert("db-1", "web", "z", Severity::Major))];
        assert!(check_merge(&db, &web, iid, 3_000).unwrap_err().contains("across action groups"));
        assert!(check_merge(&db, &more, iid, 1_000 + 11 * 60_000).unwrap_err().contains("older than 10 minutes"));
        // Dismissed: recorded only, with the reason.
        db.execute("INSERT INTO alert_trace (item_id, raw_id) VALUES (4, 0)", []).unwrap();
        apply(&db, &[held(4, alert("db-1", "db", "w", Severity::Minor))], "dismiss", 0, "", 5, "noise", 4_000).unwrap();
        assert_eq!(trace(&db, 4), (0, "dismissed by the incident agent: noise".into()));
    }

    #[test]
    fn alerts_resolved_within_the_flap_window_are_left_out() {
        let db = db();
        let input = json!({"held": [held(1, alert("h", "g", "a", Severity::Major)), held(2, alert("h", "g", "b", Severity::Major))]});
        state_set(&db, "agent_resolved:s|a", "1500");
        let (firing, gone) = still_firing(&db, &input);
        assert_eq!((firing.len(), gone.len()), (1, 1));
        assert_eq!(gone[0].item, 1);
        state_set(&db, "agent_resolved:s|b", "500");
        assert_eq!(still_firing(&db, &input).0.len(), 1, "a resolve from before it fired does not count");
    }
}
