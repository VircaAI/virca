// SPDX-License-Identifier: AGPL-3.0-only

//! Response rules as records (see [`super::rulesets`]) and choosing them.
//!
//! - When an incident opens, the first enabled response rule whose `when` holds for the incident's
//!   name and attributes runs on it. Its `do` notify steps go with notification `incident.opened`
//!   (their destinations and level), which is always sent.
//! - When the incident's highest severity rises, the choice is made again: a rule that has not run on
//!   this incident yet runs too; each rule runs at most once per incident.
//! - When an incident closed automatically comes back, the rules that ran on it run their
//!   `on: recurred` steps (their `do` steps do not run again); then the choice is made again among
//!   the rules that have not run on it yet, with `recurred` true: the first whose `when` holds runs
//!   its `do` (so `when: {recurred: true}` takes the comebacks).
//! - An incident its sender reopened after we closed it is held: nothing runs on it.
//! - `record` only writes a step in the incident's response record; it does not stop
//!   notifications (incident.opened always goes out by the notification rules).
//!
//! The steps themselves run in [`super::actions`]. Seeing the rules needs `incident.view`; changing
//! them `incident.rules`. Every change is audited as `incident.response.<action>` with old -> new.

use virca_incident::response::{self as rsp, Defaults, Facts, Spec};

use super::grouping::{
    import_item, refused, yaml_or_object, ImportBody, MoveBody, OrderBody, Proposed, RuleBody, VersionBody,
    VersionQuery,
};
use super::rulesets::{self, Kind};
use super::*;

const K: Kind = Kind::Response;
const PERM: &str = "incident.rules";
const DEFAULTS_KEY: &str = "response_defaults";
const DEFAULTS_VERSION_KEY: &str = "response_defaults_version";

/// The response defaults and their version.
pub(super) fn defaults_in(db: &Connection) -> (Defaults, i64) {
    let d = state_get(db, DEFAULTS_KEY).and_then(|j| serde_json::from_str(&j).ok()).unwrap_or_default();
    let v = state_get(db, DEFAULTS_VERSION_KEY).and_then(|v| v.parse().ok()).unwrap_or(0);
    (d, v)
}

/// An enabled response rule, read for choosing.
#[derive(Debug, Clone)]
pub(crate) struct RespRule {
    pub id: i64,
    pub name: String,
    pub version: i64,
    pub spec: Spec,
}

/// The enabled response rules in order (a stored one that no longer reads is skipped and logged).
pub(super) fn enabled_rules(db: &Connection) -> Vec<RespRule> {
    rulesets::list(db, K)
        .unwrap_or_default()
        .into_iter()
        .filter(|r| r.enabled)
        .filter_map(|r| match serde_json::from_value(r.spec.clone()) {
            Ok(spec) => Some(RespRule { id: r.id, name: r.name, version: r.version, spec }),
            Err(e) => {
                tracing::warn!(target: "incident", rule = %r.name, error = %e, "stored response rule does not read; skipped");
                None
            }
        })
        .collect()
}

/// What a response rule sees of incident `iid`.
pub(crate) fn facts_in(db: &Connection, iid: i64) -> Option<Facts> {
    let (name, by, attrs, sev, count, members, opened_ms, created_ms, recurred): (String, String, String, String, i64, String, i64, i64, i64) = db
        .query_row(
            "SELECT name, by_values, attrs, max_severity, count, members, opened_ms, created_ms, recurred FROM incident WHERE id=?1",
            [iid],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?, r.get(8)?)),
        )
        .optional()
        .ok()
        .flatten()?;
    let members: Vec<Member> = serde_json::from_str(&members).unwrap_or_default();
    let at = if opened_ms > 0 { opened_ms } else { created_ms };
    let (minute, weekday) = {
        use chrono::{Datelike, TimeZone, Timelike};
        let t = chrono::Local.timestamp_millis_opt(at).single().unwrap_or_else(chrono::Local::now);
        (t.hour() * 60 + t.minute(), t.weekday().num_days_from_monday())
    };
    use virca_incident::incident::{common_labels, values};
    Some(Facts {
        name,
        by: serde_json::from_str(&by).unwrap_or_default(),
        attrs: serde_json::from_str(&attrs).unwrap_or_default(),
        severity: Severity::parse(&sev).unwrap_or_default(),
        count: count.max(0) as u64,
        action_groups: values(&members, "action_group"),
        hosts: values(&members, "host"),
        services: values(&members, "service"),
        sources: values(&members, "source"),
        labels: common_labels(&members),
        minute,
        weekday,
        recurred: recurred > 0,
    })
}

/// Starts response `r` on incident `iid` (once per incident): records the run and its rule as it
/// is now. `folded`: chosen when the incident opened, so its do notify steps went with
/// incident.opened.
fn start_run(db: &Connection, iid: i64, r: &RespRule, d: &Defaults, folded: bool, why: &str, now: i64) -> bool {
    let n = db
        .execute(
            "INSERT OR IGNORE INTO incident_response_run (incident_id, response, version, spec, defaults, folded, created_ms)
             VALUES (?1,?2,?3,?4,?5,?6,?7)",
            params![
                iid,
                r.name,
                r.version,
                serde_json::to_string(&r.spec).unwrap_or_default(),
                serde_json::to_string(d).unwrap_or_default(),
                folded as i64,
                now
            ],
        )
        .unwrap_or(0);
    if n == 0 {
        return false;
    }
    let names: Vec<String> = db
        .query_row("SELECT responses FROM incident WHERE id=?1", [iid], |x| x.get::<_, String>(0))
        .ok()
        .and_then(|j| serde_json::from_str(&j).ok())
        .unwrap_or_default();
    let mut names = names;
    names.push(r.name.clone());
    let _ = db.execute(
        "UPDATE incident SET responses=?2 WHERE id=?1",
        params![iid, serde_json::to_string(&names).unwrap_or_default()],
    );
    log_at(db, iid, "response", &format!("response {} v{} ({why})", r.name, r.version), now);
    rulesets::count_hit(db, K, r.id, true, now);
    true
}

/// The destinations and highest level of a rule's do notify steps (with the rule's and the
/// defaults' notify for steps that set none).
fn opened_notify(r: &RespRule, d: &Defaults) -> (Vec<crate::notify::Dest>, Option<String>) {
    let mut to: Vec<crate::notify::Dest> = Vec::new();
    let mut level: Option<String> = None;
    let rank = |x: &str| rsp::NOTIFY_LEVELS.iter().position(|y| *y == x);
    for st in &r.spec.steps {
        let Ok(rsp::Action::Notify(n)) = st.action() else { continue };
        let base = r.spec.notify.as_ref().or(d.notify.as_ref());
        let n = if n.to.is_empty() && n.level.is_none() { base.cloned().unwrap_or_default() } else { n };
        for (kind, target) in n.dests() {
            let dest = crate::notify::Dest { kind, target };
            if !to.contains(&dest) {
                to.push(dest);
            }
        }
        if let Some(l) = n.level {
            if level.as_deref().is_none_or(|cur| rank(&l) > rank(cur)) {
                level = Some(l);
            }
        }
    }
    (to, level)
}

/// An incident opened: choose its response, then send incident.opened.
/// Whether the incident's automatic response is held (its sender reopened it after we closed it).
pub(super) fn held(db: &Connection, iid: i64) -> bool {
    db.query_row("SELECT held FROM incident WHERE id=?1", [iid], |r| r.get::<_, i64>(0)).unwrap_or(0) == 1
}

pub(super) fn on_opened(s: &State, st: &Store, iid: i64, now: i64) {
    let (to, level) = {
        let db = st.db.lock().unwrap();
        let Some(f) = facts_in(&db, iid) else { return };
        let (d, _) = defaults_in(&db);
        let rules = enabled_rules(&db);
        match rsp::first_match(&rules, &f, |r| &r.spec) {
            Some(r) => {
                start_run(&db, iid, r, &d, true, "opened", now);
                opened_notify(r, &d)
            }
            None => {
                log_at(&db, iid, "response", "no response rule matched", now);
                (Vec::new(), None)
            }
        }
    };
    emit_opened(s, st, iid, to, level.as_deref());
    actions::wake();
}

/// The highest severity rose: choose again; a rule that has not run on this incident runs now.
pub(super) fn on_severity_rise(_s: &State, st: &Store, iid: i64, now: i64) {
    let db = st.db.lock().unwrap();
    if held(&db, iid) {
        log_at(&db, iid, "response", "severity rose: automatic response held", now);
        return;
    }
    let Some(f) = facts_in(&db, iid) else { return };
    let (d, _) = defaults_in(&db);
    let rules = enabled_rules(&db);
    if let Some(r) = rsp::first_match(&rules, &f, |r| &r.spec) {
        if start_run(&db, iid, r, &d, false, &format!("severity rose to {}", f.severity.as_str()), now) {
            drop(db);
            actions::wake();
        }
    }
}

/// An incident closed automatically came back: the rules that ran on it run `on: recurred`, then
/// the first rule that has not run on it yet and whose `when` holds now (recurred) runs its `do`.
pub(super) fn on_recurred(_s: &State, st: &Store, iid: i64, now: i64) {
    let db = st.db.lock().unwrap();
    if held(&db, iid) {
        log_at(&db, iid, "response", "recurred: automatic response held", now);
        return;
    }
    let runs: Vec<(i64, String, String)> = db
        .prepare("SELECT id, response, spec FROM incident_response_run WHERE incident_id=?1 ORDER BY id")
        .and_then(|mut q| {
            q.query_map([iid], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).map(|it| it.flatten().collect())
        })
        .unwrap_or_default();
    let mut any = false;
    let ran: Vec<String> = runs.iter().map(|r| r.1.clone()).collect();
    for (rid, name, spec) in runs {
        let spec: Spec = serde_json::from_str(&spec).unwrap_or_default();
        if spec.on.recurred.is_empty() {
            continue;
        }
        let _ = db.execute(
            "UPDATE incident_response_run SET round=round+1, phase='on:recurred', cursor=1, state='running', ended_ms=0 WHERE id=?1",
            [rid],
        );
        log_at(&db, iid, "response", &format!("response {name}: on recurred"), now);
        any = true;
    }
    if let Some(f) = facts_in(&db, iid) {
        let (d, _) = defaults_in(&db);
        let rules: Vec<RespRule> = enabled_rules(&db).into_iter().filter(|r| !ran.contains(&r.name)).collect();
        if let Some(r) = rsp::first_match(&rules, &f, |r| &r.spec) {
            any |= start_run(&db, iid, r, &d, false, "recurred", now);
        }
    }
    if !any {
        log_at(&db, iid, "response", "recurred: no on: recurred and no other rule matched", now);
    }
    drop(db);
    actions::wake();
}

// ---- references --------------------------------------------------------------------------------

/// Names of response rules whose `incident` condition takes incident name `name`.
pub(crate) fn referencing(name: &str) -> Vec<String> {
    let Ok(st) = store() else { return vec![] };
    let db = st.db.lock().unwrap();
    referencing_in(&db, name)
}

/// [`referencing`] on a connection the caller already holds.
pub(crate) fn referencing_in(db: &Connection, name: &str) -> Vec<String> {
    rulesets::list(db, K)
        .unwrap_or_default()
        .into_iter()
        .filter(|r| r.spec["when"]["incident"].as_str().is_some_and(|p| virca_incident::glob_match(p, name)))
        .map(|r| r.name)
        .collect()
}

/// Names of response rules with a `kind` step (book, flow) for `name`.
pub(crate) fn using(kind: &str, name: &str) -> Vec<String> {
    let Ok(st) = store() else { return vec![] };
    let db = st.db.lock().unwrap();
    rulesets::list(&db, K)
        .unwrap_or_default()
        .into_iter()
        .filter(|r| {
            let Ok(spec) = serde_json::from_value::<Spec>(r.spec.clone()) else { return false };
            spec.steps
                .iter()
                .chain(rsp::OUTCOMES.iter().flat_map(|o| spec.on.steps(*o).iter()))
                .filter_map(|s| s.action().ok())
                .any(|a| match a {
                    rsp::Action::Book(b) => kind == "book" && b.name.trim() == name,
                    rsp::Action::Flow(f) => kind == "flow" && f.name.trim() == name,
                    _ => false,
                })
        })
        .map(|r| r.name)
        .collect()
}

/// Names of response rules with a step that acts as token `token` (and "defaults" when the
/// defaults' run_as is it).
pub(crate) fn running_as(token: &str) -> Vec<String> {
    let Ok(st) = store() else { return vec![] };
    let db = st.db.lock().unwrap();
    let (d, _) = defaults_in(&db);
    let me = rsp::mcp_name(token);
    let mut out: Vec<String> = rulesets::list(&db, K)
        .unwrap_or_default()
        .into_iter()
        .filter(|r| {
            serde_json::from_value::<Spec>(r.spec.clone())
                .ok()
                .is_some_and(|spec| run_as::Act::of_rule(&spec, &d).iter().any(|a| a.run_as == me))
        })
        .map(|r| r.name)
        .collect();
    if d.run_as.as_deref().is_some_and(|x| rsp::mcp_name(x) == me) {
        out.push("defaults".into());
    }
    out
}

/// Renames incident `old` to `new` in response rules whose `incident` is exactly `old`.
pub(super) fn rename_incident(s: &State, p: &Principal, old: &str, new: &str) -> ApiResult<Vec<String>> {
    p.need(PERM)?;
    let rules: Vec<rulesets::Rule> = {
        let st = store()?;
        let db = st.db.lock().unwrap();
        rulesets::list(&db, K)
            .map_err(db_err)?
            .into_iter()
            .filter(|r| r.spec["when"]["incident"].as_str() == Some(old))
            .collect()
    };
    let mut done = Vec::new();
    for r in rules {
        let mut spec = r.spec.clone();
        spec["when"]["incident"] = json!(new);
        update(
            s,
            p,
            r.id,
            &RuleBody {
                name: r.name.clone(),
                spec,
                note: format!("incident {old} renamed to {new}"),
                version: r.version,
                ..Default::default()
            },
        )?;
        done.push(r.name);
    }
    Ok(done)
}

/// Moves every step (and the defaults) that acts as token `from` to token `to`.
pub(super) fn move_run_as(s: &State, p: &Principal, from: &str, to: &str) -> ApiResult<Value> {
    let (f, t) = (rsp::mcp_name(from), to.trim().trim_start_matches("mcp:").to_string());
    let swap = |v: &mut Value| -> bool {
        let mut changed = false;
        fn walk(v: &mut Value, f: &str, t: &str, changed: &mut bool) {
            match v {
                Value::Object(m) => {
                    for (k, x) in m.iter_mut() {
                        if k == "run_as" && x.as_str().is_some_and(|s| rsp::mcp_name(s) == f) {
                            *x = json!(t);
                            *changed = true;
                        } else {
                            walk(x, f, t, changed);
                        }
                    }
                }
                Value::Array(a) => a.iter_mut().for_each(|x| walk(x, f, t, changed)),
                _ => {}
            }
        }
        walk(v, &f, &t, &mut changed);
        changed
    };
    let (rules, defaults) = {
        let st = store()?;
        let db = st.db.lock().unwrap();
        (rulesets::list(&db, K).map_err(db_err)?, defaults_in(&db))
    };
    let mut moved = Vec::new();
    for r in rules {
        let mut spec = r.spec.clone();
        if swap(&mut spec) {
            update(
                s,
                p,
                r.id,
                &RuleBody {
                    name: r.name.clone(),
                    spec,
                    note: format!("run_as moved to {t}"),
                    version: r.version,
                    ..Default::default()
                },
            )?;
            moved.push(r.name);
        }
    }
    let mut d = serde_json::to_value(&defaults.0).unwrap_or(json!({}));
    if swap(&mut d) {
        put_defaults(s, p, &DefaultsBody { spec: d, version: defaults.1 })?;
        moved.push("defaults".into());
    }
    Ok(json!({"changed": !moved.is_empty(), "rules": moved}))
}

// ---- records ------------------------------------------------------------------------------------

/// Checks a rule as `p` saves it: its definition, notification routing (`to` or `level` needs
/// notify.manage) and who its steps act as. Returns the definition and warnings.
fn checked(
    s: &State,
    p: &Principal,
    name: &str,
    spec: &Value,
    before: Option<&Spec>,
) -> ApiResult<(Spec, Vec<String>)> {
    let spec: Spec = yaml_or_object(spec, "response rule").map_err(|e| err(StatusCode::BAD_REQUEST, e))?;
    let (d, _) = {
        let st = store()?;
        let db = st.db.lock().unwrap();
        defaults_in(&db)
    };
    let mut warnings =
        rsp::validate(name.trim(), &spec, &d).map_err(|e| err(StatusCode::BAD_REQUEST, format!("{name}: {e}")))?;
    let notifies = spec
        .steps
        .iter()
        .chain(rsp::OUTCOMES.iter().flat_map(|o| spec.on.steps(*o).iter()))
        .filter_map(|s| match s.action() {
            Ok(rsp::Action::Notify(n)) => Some(n),
            _ => None,
        })
        .chain(spec.notify.clone());
    for n in notifies {
        if n.to.is_empty() && n.level.is_none() {
            continue;
        }
        if !p.has("notify.manage") {
            return Err(err(StatusCode::FORBIDDEN, format!("{name}: notify to/level needs permission notify.manage")));
        }
        let mut to: Vec<crate::notify::Dest> =
            n.dests().into_iter().map(|(kind, target)| crate::notify::Dest { kind, target }).collect();
        crate::notify::check_dests(s, &mut to)
            .map_err(|e| err(StatusCode::BAD_REQUEST, format!("{name}: notify.to: {}", e.1)))?;
    }
    warnings.extend(run_as::check_rule(s, p, name, &spec, &d, before.map(|b| (b, &d)))?);
    warnings.extend(run_as_warnings(s, name, &spec, &d));
    warnings.extend(Known::read(s, store()?).unknown(&spec).into_iter().map(|w| format!("{name}: {w}")));
    Ok((spec, warnings))
}

/// What a rule's `when` may name: action groups, event sources (webhook and built-in, on or off)
/// and known hosts.
pub(super) struct Known {
    groups: Vec<String>,
    sources: Vec<String>,
    hosts: Vec<String>,
}

impl Known {
    /// Reads the VIRCA store first, then the incident store (never both locks at once).
    pub(super) fn read(s: &State, st: &Store) -> Known {
        let groups = s.store.groups().map(|g| g.into_iter().map(|g| g.name).collect()).unwrap_or_default();
        let hosts = s.store.list().map(|h| h.into_iter().map(|h| h.hostname).collect()).unwrap_or_default();
        let sources = Self::sources(&st.db.lock().unwrap());
        Known { groups, sources, hosts }
    }

    fn sources(db: &Connection) -> Vec<String> {
        let mut v: Vec<String> = db
            .prepare("SELECT name FROM event_source WHERE revoked=0 OR channel<>'webhook'")
            .and_then(|mut q| q.query_map([], |r| r.get(0)).map(|it| it.flatten().collect()))
            .unwrap_or_default();
        for b in [intake::book::SOURCE, intake::watcher::SOURCE] {
            if !v.iter().any(|x| x == b) {
                v.push(b.to_string());
            }
        }
        v
    }

    /// Names in `when` nothing here has (a glob is warned about only when it matches nothing).
    pub(super) fn unknown(&self, spec: &Spec) -> Vec<String> {
        let w = &spec.when;
        let none = |pat: &str, have: &[String]| !have.iter().any(|x| virca_incident::glob_match(pat, x));
        let mut out = Vec::new();
        for g in w.action_groups.iter().filter(|g| none(g, &self.groups)) {
            out.push(format!("no action group named {g}"));
        }
        for x in w.sources.iter().filter(|x| none(x, &self.sources)) {
            out.push(format!("no event source named {x}"));
        }
        for h in w.hosts.iter().filter(|h| none(h, &self.hosts)) {
            out.push(format!("no known host matches {h}"));
        }
        out
    }
}

/// Permissions an unattended Run-as token should not hold: deciding, or setting up and administering.
const RISKY_RUN_AS: &[&str] = &[
    "run.approve",
    "deploy.decide",
    "flow.review",
    "users.manage",
    "roles.manage",
    "tokens.manage",
    "approvers.manage",
    "settings.manage",
    "vpilot.manage",
    "pilot.manage",
];

/// A warning when MCP token `run_as` (`mcp:<name>` or a bare name) holds what an unattended step
/// should not: its steps act with all of the token's permissions.
pub(super) fn risky_run_as(s: &State, run_as: &str) -> Option<String> {
    let name = run_as.trim().trim_start_matches("mcp:");
    if name.is_empty() {
        return None;
    }
    let t = s.store.mcp_tokens().ok()?.into_iter().find(|t| t.name == name)?;
    let perms = s.store.perms_of(&t.role);
    let held: Vec<&str> = RISKY_RUN_AS.iter().copied().filter(|x| perms.has(x)).collect();
    if held.is_empty() && !perms.is_admin() {
        return None;
    }
    let what = if perms.is_admin() { "the admin role".to_string() } else { held.join(", ") };
    Some(format!(
        "run_as {name} ({}) holds {what}. Unattended steps act with this token's permissions; prefer a token whose role only runs (e.g. a custom role with run.execute, incident.view, incident.resolve).",
        t.role
    ))
}

/// [`risky_run_as`] for each token a rule's steps act as.
fn run_as_warnings(s: &State, name: &str, spec: &Spec, d: &Defaults) -> Vec<String> {
    let mut seen = Vec::new();
    let mut out = Vec::new();
    for a in run_as::Act::of_rule(spec, d).into_iter().filter(|a| a.kind != "ask" || a.run_as.starts_with("mcp:")) {
        if !seen.contains(&a.run_as) {
            if let Some(w) = risky_run_as(s, &a.run_as) {
                out.push(format!("{name}: {w}"));
            }
            seen.push(a.run_as);
        }
    }
    out
}

/// Where a step's Run as comes from: its own, the rule's, the defaults' (or none).
fn run_as_from(a: &rsp::Action, rule: &Spec, d: &Defaults) -> &'static str {
    if a.own_run_as().is_some() {
        "step"
    } else if rule.run_as.as_deref().is_some_and(|x| !x.trim().is_empty()) {
        "rule"
    } else if d.run_as.as_deref().is_some_and(|x| !x.trim().is_empty()) {
        "defaults"
    } else {
        ""
    }
}

/// What a rule's steps do as someone and where its notify steps send, read with the defaults: for
/// the rule list (who it runs as, where it notifies) and its own warnings.
fn rule_detail(spec: &Spec, d: &Defaults) -> (Vec<Value>, Vec<String>, Vec<String>) {
    let actions: Vec<rsp::Action> = spec
        .steps
        .iter()
        .chain(rsp::OUTCOMES.iter().flat_map(|o| spec.on.steps(*o).iter()))
        .filter_map(|s| s.action().ok())
        .collect();
    let mut runs = Vec::new();
    let mut notify = Vec::new();
    let mut warn = Vec::new();
    for a in &actions {
        if let Some(act) = run_as::Act::of(a, spec, d) {
            let from = run_as_from(a, spec, d);
            let shown = act.run_as.trim_start_matches("mcp:").to_string();
            if act.run_as.is_empty() && act.kind != "ask" {
                warn.push(format!(
                    "its {} step has no run_as and there is no default Run as: it fails when it runs",
                    act.kind
                ));
            }
            let row = json!({"kind": act.kind, "run_as": shown, "from": from});
            if !runs.contains(&row) {
                runs.push(row);
            }
        }
        if let rsp::Action::Notify(n) = a {
            let text = if !n.to.is_empty() || n.level.is_some() {
                let to: Vec<String> = n.dests().into_iter().map(|(k, v)| format!("{k}:{v}")).collect();
                format!("{} (step)", if to.is_empty() { "by level".into() } else { to.join(", ") })
            } else if let Some(rn) = spec.notify.as_ref().filter(|x| !x.to.is_empty() || x.level.is_some()) {
                let to: Vec<String> = rn.dests().into_iter().map(|(k, v)| format!("{k}:{v}")).collect();
                format!("{} (rule)", if to.is_empty() { "by level".into() } else { to.join(", ") })
            } else if let Some(dn) = d.notify.as_ref().filter(|x| !x.to.is_empty() || x.level.is_some()) {
                let to: Vec<String> = dn.dests().into_iter().map(|(k, v)| format!("{k}:{v}")).collect();
                format!("{} (defaults)", if to.is_empty() { "by level".into() } else { to.join(", ") })
            } else {
                "defaults: none set, uses notification rules".to_string()
            };
            if !notify.contains(&text) {
                notify.push(text);
            }
        }
    }
    (runs, notify, warn)
}

/// The incidents opened in the last 7 days, with what a response rule reads of each.
fn last_week(db: &Connection) -> Vec<(i64, Facts)> {
    let since = now_ms() - 7 * 86_400_000;
    let ids: Vec<i64> = db
        .prepare("SELECT id FROM incident WHERE opened=1 AND created_ms >= ?1 ORDER BY id")
        .and_then(|mut q| q.query_map([since], |r| r.get(0)).map(|it| it.flatten().collect()))
        .unwrap_or_default();
    ids.into_iter().filter_map(|id| facts_in(db, id).map(|f| (id, f))).collect()
}

/// For the rules in order (`(name, spec, enabled)`), over `facts`: how many each would be chosen for
/// now (first enabled match), and for each rule the incidents it matches that an enabled rule above
/// takes instead (by that rule).
fn order_effects(
    rules: &[(String, Spec, bool)],
    facts: &[(i64, Facts)],
) -> BTreeMap<String, (u64, BTreeMap<String, u64>)> {
    let mut out: BTreeMap<String, (u64, BTreeMap<String, u64>)> =
        rules.iter().map(|(n, _, _)| (n.clone(), (0, BTreeMap::new()))).collect();
    for (_, f) in facts {
        let chosen = rules.iter().position(|(_, s, on)| *on && s.when.matches(f));
        if let Some(c) = chosen {
            out.entry(rules[c].0.clone()).or_default().0 += 1;
        }
        for (i, (n, s, _)) in rules.iter().enumerate() {
            if let Some(c) = chosen.filter(|c| *c < i) {
                if s.when.matches(f) {
                    *out.entry(n.clone()).or_default().1.entry(rules[c].0.clone()).or_default() += 1;
                }
            }
        }
    }
    out
}

fn item(r: &rulesets::Rule, st: Option<&rulesets::Stats>, d: &Defaults) -> Value {
    let spec: Option<Spec> = serde_json::from_value(r.spec.clone()).ok();
    let stats = st.cloned().unwrap_or_default();
    let summary = spec.as_ref().map(|s| s.summary()).unwrap_or_else(|| "(does not read)".into());
    let run_as: Vec<String> =
        spec.as_ref().map(|s| run_as::Act::of_rule(s, d).into_iter().map(|a| a.run_as).collect()).unwrap_or_default();
    json!({
        "id": r.id, "name": r.name, "priority": r.priority, "enabled": r.enabled, "version": r.version, "note": r.note,
        "catch_all": r.catch_all(), "spec": r.spec, "yaml": rulesets::spec_yaml(rulesets::Kind::Response, &r.spec), "summary": summary, "stats": stats, "run_as": run_as,
        "created_by": r.created_by, "created_ms": r.created_ms, "updated_by": r.updated_by, "updated_ms": r.updated_ms,
    })
}

/// `GET /api/incidents/responses`: the rules in order with their counts, and the defaults.
pub(super) fn list(s: &State, p: &Principal) -> ApiResult<Value> {
    p.need("incident.view")?;
    let st = store()?;
    let known = Known::read(s, st);
    let db = st.db.lock().unwrap();
    let now = now_ms();
    let rules = rulesets::list(&db, K).map_err(db_err)?;
    let stats = rulesets::stats(&db, K, now);
    let (d, dv) = defaults_in(&db);
    let mut items: Vec<Value> = rules.iter().map(|r| item(r, stats.get(&r.id), &d)).collect();
    // How the order plays out on the last 7 days: chosen now, and taken by a rule above.
    let week = last_week(&db);
    let ordered: Vec<(String, Spec, bool)> = rules
        .iter()
        .filter_map(|r| serde_json::from_value::<Spec>(r.spec.clone()).ok().map(|s| (r.name.clone(), s, r.enabled)))
        .collect();
    let effects = order_effects(&ordered, &week);
    // Responses that name incidents no grouping rule makes.
    let grouping = rulesets::list(&db, Kind::Grouping).unwrap_or_default();
    // The incident names to pick from, by list: "" the shared rules, else a webhook source's own.
    let mut by_list: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for g in &grouping {
        by_list.entry(g.owner.clone()).or_default().push(g.name.clone());
    }
    let mut names: Vec<String> = grouping.into_iter().map(|r| r.name).collect();
    // Sources name incidents too: a group_default incident is named after its source; in incidents
    // mode the sender gives the name, so no name can be ruled out.
    let mut sender_names = false;
    let sources: Vec<String> = db
        .prepare("SELECT name FROM event_source WHERE revoked=0")
        .and_then(|mut q| q.query_map([], |r| r.get(0)).map(|it| it.flatten().collect()))
        .unwrap_or_default();
    for src in sources {
        let rcv = super::receive_of_source(&db, &src);
        if rcv.mode == virca_incident::adapter::Mode::Incidents {
            sender_names = true;
        }
        names.push(src);
    }
    let mut warnings = Vec::new();
    for r in &rules {
        if let Some(pat) = r.spec["when"]["incident"].as_str() {
            if !sender_names && !names.iter().any(|n| virca_incident::glob_match(pat, n)) {
                warnings.push(format!("{}: no grouping rule makes incidents named {pat}", r.name));
            }
        }
        if let Ok(spec) = serde_json::from_value::<Spec>(r.spec.clone()) {
            warnings.extend(known.unknown(&spec).into_iter().map(|w| format!("{}: {w}", r.name)));
        }
        // Steps that act as someone need a run_as: their own, the rule's or the defaults'.
        if let Ok(spec) = serde_json::from_value::<Spec>(r.spec.clone()) {
            let missing: Vec<&str> = run_as::Act::of_rule(&spec, &d)
                .into_iter()
                .filter(|a| a.run_as.is_empty() && a.kind != "ask")
                .map(|a| a.kind)
                .collect();
            if r.enabled && !missing.is_empty() {
                warnings.push(format!(
                    "{}: its {} step(s) have no run_as and there is no default Run as: they fail when they run",
                    r.name,
                    missing.join(", ")
                ));
            }
        }
    }
    for (v, r) in items.iter_mut().zip(&rules) {
        let own: Vec<String> =
            warnings.iter().filter_map(|w| w.strip_prefix(&format!("{}: ", r.name)).map(str::to_string)).collect();
        let mut row_warnings = own;
        if let Ok(spec) = serde_json::from_value::<Spec>(r.spec.clone()) {
            let (runs, notify, warn) = rule_detail(&spec, &d);
            v["runs_as"] = json!(runs);
            v["notify_to"] = json!(notify);
            // The run_as warning is listed for an off rule too (muted on screen).
            for w in warn {
                if !row_warnings.contains(&w) {
                    row_warnings.push(w);
                }
            }
        }
        let (chosen, above) = effects.get(&r.name).cloned().unwrap_or_default();
        v["would_choose_7d"] = json!(chosen);
        v["shadowed_by_7d"] = json!(above);
        v["warnings"] = json!(row_warnings);
    }
    Ok(
        json!({"rules": items, "order_version": rulesets::order_version(&db, K), "defaults_yaml": rulesets::spec_yaml(rulesets::SpecKind::Defaults, &serde_json::to_value(&d).unwrap_or_default()), "defaults": d, "defaults_version": dv, "warnings": warnings, "opened_7d": week.len(), "incident_names": by_list}),
    )
}

fn one(id: i64) -> ApiResult<Value> {
    let st = store()?;
    let db = st.db.lock().unwrap();
    let r = rulesets::get(&db, K, id)
        .map_err(db_err)?
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "no such response rule"))?;
    let stats = rulesets::stats(&db, K, now_ms());
    let (d, _) = defaults_in(&db);
    Ok(item(&r, stats.get(&id), &d))
}

fn audit(s: &State, p: &Principal, action: &str, name: &str, old: Option<&str>, new: &str) {
    s.store.audit_change(&p.who(), &format!("{}.{action}", K.audit()), name, "", old, new, false, now_ms());
}

fn text(v: &Value) -> String {
    serde_yaml::to_string(v).unwrap_or_else(|_| v.to_string())
}

pub(super) fn create(s: &State, p: &Principal, b: &RuleBody) -> ApiResult<Value> {
    p.need(PERM)?;
    let name = b.name.trim();
    let (spec, warnings) = checked(s, p, name, &b.spec, None)?;
    let st = store()?;
    let r = {
        let db = st.db.lock().unwrap();
        super::grouping::check_order(&db, K, "", b.order_version.filter(|_| b.priority.is_some()))?;
        rulesets::create(
            &db,
            K,
            name,
            &serde_json::to_value(&spec).unwrap_or_default(),
            b.note.trim(),
            b.place(),
            &p.who(),
            now_ms(),
        )
        .map_err(refused)?
    };
    audit(s, p, "create", &r.name, None, &text(&r.spec));
    let d = defaults_in(&st.db.lock().unwrap()).0;
    run_as::audit_changes(s, p, &r.name, None, (&spec, &d));
    let mut v = one(r.id)?;
    v["warnings"] = json!(warnings);
    Ok(v)
}

pub(super) fn update(s: &State, p: &Principal, id: i64, b: &RuleBody) -> ApiResult<Value> {
    p.need(PERM)?;
    let name = b.name.trim();
    let old = {
        let st = store()?;
        let db = st.db.lock().unwrap();
        rulesets::get(&db, K, id).map_err(db_err)?.ok_or_else(|| err(StatusCode::NOT_FOUND, "no such response rule"))?
    };
    let before: Option<Spec> = serde_json::from_value(old.spec.clone()).ok();
    let (spec, warnings) = checked(s, p, name, &b.spec, before.as_ref())?;
    let st = store()?;
    let new = {
        let db = st.db.lock().unwrap();
        rulesets::update(
            &db,
            K,
            id,
            b.version,
            name,
            &serde_json::to_value(&spec).unwrap_or_default(),
            b.note.trim(),
            &p.who(),
            now_ms(),
        )
        .map_err(refused)?
    };
    audit(s, p, "update", &new.name, Some(&text(&old.spec)), &text(&new.spec));
    if let Some(n) = b.priority {
        super::grouping::move_after_save(s, p, K, &new, n, b.order_version)?;
    }
    let d = defaults_in(&st.db.lock().unwrap()).0;
    run_as::audit_changes(s, p, &new.name, before.as_ref().map(|b| (b, &d)), (&spec, &d));
    let mut v = one(id)?;
    v["warnings"] = json!(warnings);
    Ok(v)
}

pub(super) fn set_enabled(s: &State, p: &Principal, id: i64, version: i64, on: bool) -> ApiResult<Value> {
    p.need(PERM)?;
    let st = store()?;
    let r = {
        let db = st.db.lock().unwrap();
        rulesets::set_enabled(&db, K, id, version, on, &p.who(), now_ms()).map_err(refused)?
    };
    audit(
        s,
        p,
        if on { "enable" } else { "disable" },
        &r.name,
        Some(if on { "off" } else { "on" }),
        if on { "on" } else { "off" },
    );
    one(id)
}

pub(super) fn delete(s: &State, p: &Principal, id: i64, version: i64) -> ApiResult<Value> {
    p.need(PERM)?;
    let st = store()?;
    let r = {
        let db = st.db.lock().unwrap();
        rulesets::delete(&db, K, id, version, &p.who(), now_ms()).map_err(refused)?
    };
    audit(s, p, "delete", &r.name, Some(&text(&r.spec)), "");
    Ok(json!({"deleted": r.name, "warnings": []}))
}

/// `POST /api/incidents/responses/:id/move`: one rule to a priority (push-in).
pub(super) fn move_one(s: &State, p: &Principal, id: i64, b: &MoveBody) -> ApiResult<Value> {
    p.need(PERM)?;
    super::grouping::move_rule(s, p, K, id, b)
}

pub(super) fn reorder(s: &State, p: &Principal, b: &OrderBody) -> ApiResult<Value> {
    p.need(PERM)?;
    let st = store()?;
    let (before, after, version) = {
        let db = st.db.lock().unwrap();
        let names = |db: &Connection| -> Vec<String> {
            rulesets::list(db, K).unwrap_or_default().into_iter().map(|r| r.name).collect()
        };
        let before = names(&db);
        let (v, _) = rulesets::reorder(&db, K, &b.ids, b.version, &p.who(), now_ms()).map_err(refused)?;
        (before, names(&db), v)
    };
    audit(s, p, "reorder", "order", Some(&before.join(", ")), &after.join(", "));
    Ok(json!({"order_version": version, "order": after}))
}

pub(super) fn history(p: &Principal, id: i64) -> ApiResult<Value> {
    p.need("incident.view")?;
    let st = store()?;
    let db = st.db.lock().unwrap();
    Ok(json!({"versions": rulesets::versions(&db, K, id).map_err(db_err)?}))
}

pub(super) fn revert(s: &State, p: &Principal, id: i64, to: i64) -> ApiResult<Value> {
    let (cur, (name, spec)) = {
        let st = store()?;
        let db = st.db.lock().unwrap();
        let cur = rulesets::get(&db, K, id)
            .map_err(db_err)?
            .ok_or_else(|| err(StatusCode::NOT_FOUND, "no such response rule"))?;
        let old = rulesets::spec_at(&db, K, id, to)
            .map_err(db_err)?
            .ok_or_else(|| err(StatusCode::NOT_FOUND, "no such version"))?;
        (cur, old)
    };
    update(
        s,
        p,
        id,
        &RuleBody { name, spec, note: format!("revert to v{to}"), version: cur.version, ..Default::default() },
    )
}

#[derive(Debug, Deserialize, Default)]
#[serde(default)]
pub(super) struct DefaultsBody {
    pub spec: Value,
    pub version: i64,
}

/// `PUT /api/incidents/responses/defaults`: run_as and notify for every rule that sets none.
pub(super) fn put_defaults(s: &State, p: &Principal, b: &DefaultsBody) -> ApiResult<Value> {
    p.need(PERM)?;
    let d: Defaults = yaml_or_object(&b.spec, "response defaults").map_err(|e| err(StatusCode::BAD_REQUEST, e))?;
    let st = store()?;
    let (old, ov) = defaults_in(&st.db.lock().unwrap());
    if ov != b.version {
        return Err(err(
            StatusCode::CONFLICT,
            format!("the response defaults changed meanwhile (now version {ov}); reload them"),
        ));
    }
    if let Some(n) = &d.notify {
        if (!n.to.is_empty() || n.level.is_some()) && !p.has("notify.manage") {
            return Err(err(StatusCode::FORBIDDEN, "defaults notify to/level needs permission notify.manage"));
        }
    }
    // Every rule that leans on the defaults now acts as their run_as: check each such rule.
    let rules = enabled_rules(&st.db.lock().unwrap());
    let mut warnings = Vec::new();
    if let Some(w) = d.run_as.as_deref().and_then(|x| risky_run_as(s, x)) {
        warnings.push(format!("defaults: {w}"));
    }
    for r in &rules {
        rsp::validate(&r.name, &r.spec, &d).map_err(|e| err(StatusCode::BAD_REQUEST, format!("{}: {e}", r.name)))?;
        warnings.extend(run_as::check_rule(s, p, &r.name, &r.spec, &d, Some((&r.spec, &old)))?);
    }
    {
        let db = st.db.lock().unwrap();
        state_set(&db, DEFAULTS_KEY, &serde_json::to_string(&d).unwrap_or_default());
        state_set(&db, DEFAULTS_VERSION_KEY, &(ov + 1).to_string());
    }
    audit(
        s,
        p,
        "defaults",
        "defaults",
        Some(&text(&serde_json::to_value(&old).unwrap_or_default())),
        &text(&serde_json::to_value(&d).unwrap_or_default()),
    );
    Ok(json!({"defaults": d, "defaults_version": ov + 1, "warnings": warnings}))
}

// ---- preview ------------------------------------------------------------------------------------

#[derive(Debug, Deserialize, Default)]
#[serde(default)]
pub(super) struct PreviewBody {
    pub rules: Option<Vec<Proposed>>,
    pub candidate: Option<Proposed>,
    pub before: Option<String>,
    /// The candidate at this 1-based priority instead (push-in).
    pub priority: Option<i64>,
}

/// `POST /api/incidents/responses/preview`: which response rule the incidents of the last 7 days
/// would choose (when they opened), with the stored rules and with the proposed ones, and for those
/// that came back, which rule would be chosen again then (among the others, recurred). Nothing runs.
pub(super) fn preview(p: &Principal, b: &PreviewBody) -> ApiResult<Value> {
    p.need("incident.view")?;
    let st = store()?;
    let since = now_ms() - 7 * 86_400_000;
    let (facts, stored) = {
        let db = st.db.lock().unwrap();
        let ids: Vec<i64> = db
            .prepare("SELECT id FROM incident WHERE opened=1 AND created_ms >= ?1 ORDER BY id")
            .and_then(|mut q| q.query_map([since], |r| r.get(0)).map(|it| it.flatten().collect()))
            .map_err(db_err)?;
        // As they were when they opened (not recurred yet); `back` keeps whether one came back.
        let facts: Vec<(i64, Facts)> = ids.into_iter().filter_map(|id| facts_in(&db, id).map(|f| (id, f))).collect();
        let stored: Vec<Proposed> = rulesets::list(&db, K)
            .unwrap_or_default()
            .into_iter()
            .map(|r| Proposed { name: r.name, spec: r.spec, enabled: r.enabled })
            .collect();
        (facts, stored)
    };
    let mut proposed = b.rules.clone().unwrap_or_else(|| stored.clone());
    if let Some(cand) = &b.candidate {
        super::grouping::place_candidate(&mut proposed, cand, b.before.as_deref(), b.priority);
    }

    let read = |list: &[Proposed]| -> ApiResult<Vec<(String, Spec)>> {
        list.iter()
            .filter(|r| r.enabled)
            .map(|r| {
                yaml_or_object::<Spec>(&r.spec, "response rule")
                    .map(|s| (r.name.trim().to_string(), s))
                    .map_err(|e| err(StatusCode::BAD_REQUEST, e))
            })
            .collect()
    };
    let (old, new) = (read(&stored)?, read(&proposed)?);
    let back: Vec<bool> = facts.iter().map(|(_, f)| f.recurred).collect();
    let facts: Vec<(i64, Facts)> = facts.into_iter().map(|(id, f)| (id, Facts { recurred: false, ..f })).collect();
    // A comeback: the first rule other than the one chosen at open whose `when` holds with recurred.
    let comeback = |rules: &[(String, Spec)], f: &Facts, first: &Option<String>| {
        let f = Facts { recurred: true, ..f.clone() };
        rules.iter().find(|(n, s)| Some(n) != first.as_ref() && s.when.matches(&f)).map(|(n, _)| n.clone())
    };
    let mut again: BTreeMap<String, u64> = BTreeMap::new();
    let choose =
        |rules: &[(String, Spec)], f: &Facts| rules.iter().find(|(_, s)| s.when.matches(f)).map(|(n, _)| n.clone());
    let mut per: BTreeMap<String, (u64, Vec<i64>)> = new.iter().map(|(n, _)| (n.clone(), (0, vec![]))).collect();
    let mut moves: BTreeMap<(String, String), u64> = BTreeMap::new();
    let mut none = 0u64;
    for (i, (id, f)) in facts.iter().enumerate() {
        let (a, b) = (choose(&old, f), choose(&new, f));
        if back[i] {
            if let Some(n) = comeback(&new, f, &b) {
                *again.entry(n).or_default() += 1;
            }
        }
        match &b {
            Some(n) => {
                let e = per.entry(n.clone()).or_default();
                e.0 += 1;
                if e.1.len() < 5 {
                    e.1.push(*id);
                }
            }
            None => none += 1,
        }
        if a != b {
            let name = |x: &Option<String>| x.clone().unwrap_or_else(|| "(none)".into());
            *moves.entry((name(&a), name(&b))).or_default() += 1;
        }
    }
    // For the rule being edited: what rules above take from it, and what it takes from rules below.
    let candidate = b.candidate.as_ref().map(|cand| {
        let name = cand.name.trim().to_string();
        let at = new.iter().position(|(n, _)| *n == name);
        let mut above: BTreeMap<String, u64> = BTreeMap::new();
        let mut below: BTreeMap<String, u64> = BTreeMap::new();
        let mut matches = 0u64;
        if let Some(at) = at {
            for (_, f) in &facts {
                if !new[at].1.when.matches(f) {
                    continue;
                }
                matches += 1;
                match new.iter().position(|(_, s)| s.when.matches(f)) {
                    Some(c) if c < at => *above.entry(new[c].0.clone()).or_default() += 1,
                    Some(c) if c == at => {
                        if let Some((n, _)) = new[at + 1..].iter().find(|(_, s)| s.when.matches(f)) {
                            *below.entry(n.clone()).or_default() += 1;
                        }
                    }
                    _ => {}
                }
            }
        }
        let on_comeback = again.get(&name).copied().unwrap_or(0);
        json!({"name": name, "would_match": matches, "to_rules_above": above, "from_rules_below": below, "on_comeback": on_comeback})
    });
    Ok(json!({
        "days": 7, "incidents": facts.len(), "came_back": back.iter().filter(|b| **b).count(), "candidate": candidate,
        "rules": new.iter().map(|(n, _)| { let (c, ex) = per.get(n).cloned().unwrap_or_default(); json!({"name": n, "incidents": c, "examples": ex, "on_comeback": again.get(n).copied().unwrap_or(0)}) }).collect::<Vec<_>>(),
        "moves": moves.into_iter().map(|((from, to), n)| json!({"from": from, "to": to, "incidents": n})).collect::<Vec<_>>(),
        "no_rule": none,
        "note": "Would be chosen now, for the incidents as they were when they opened, and again for those that came back (among the other rules); nothing runs. The list's \"ran on\" counts what actually ran.",
    }))
}

// ---- export / import ----------------------------------------------------------------------------

pub(super) fn export(p: &Principal) -> ApiResult<Value> {
    p.need("incident.view")?;
    let st = store()?;
    let db = st.db.lock().unwrap();
    let (d, _) = defaults_in(&db);
    let items: Vec<Value> = rulesets::list(&db, K)
        .map_err(db_err)?
        .iter()
        .map(|r| {
            let mut v = json!({"name": r.name});
            if !r.enabled {
                v["enabled"] = json!(false);
            }
            if !r.note.is_empty() {
                v["note"] = json!(r.note);
            }
            if let Value::Object(m) = &r.spec {
                for (k, x) in m {
                    v[k] = x.clone();
                }
            }
            v
        })
        .collect();
    let doc = json!({"defaults": d, "rules": items});
    Ok(json!({"yaml": serde_yaml::to_string(&doc).unwrap_or_default()}))
}

/// `POST /api/incidents/responses/import`: `{defaults?, rules: [...]}`; the diff, and with `apply`
/// all of it at once (each rule through the same checks as saving it).
pub(super) fn import(s: &State, p: &Principal, b: &ImportBody) -> ApiResult<Value> {
    p.need(if b.apply { PERM } else { "incident.view" })?;
    let doc: Value = serde_yaml::from_str(&b.yaml).map_err(|e| err(StatusCode::BAD_REQUEST, format!("import: {e}")))?;
    let items = doc.get("rules").and_then(Value::as_array).cloned().unwrap_or_default();
    let mut incoming = Vec::new();
    for v in &items {
        incoming.push(import_item(v).map_err(|e| err(StatusCode::BAD_REQUEST, e))?);
    }
    let cur = {
        let st = store()?;
        let db = st.db.lock().unwrap();
        rulesets::list(&db, K).map_err(db_err)?
    };
    let (mut added, mut changed, mut removed) = (vec![], vec![], vec![]);
    for (name, enabled, note, spec) in &incoming {
        match cur.iter().find(|r| &r.name == name) {
            None => added.push(name.clone()),
            Some(r) if &r.spec != spec || r.enabled != *enabled || &r.note != note => changed.push(name.clone()),
            _ => {}
        }
    }
    for r in &cur {
        if !incoming.iter().any(|(n, ..)| n == &r.name) {
            removed.push(r.name.clone());
        }
    }
    let order: Vec<String> = incoming.iter().map(|(n, ..)| n.clone()).collect();
    let diff = json!({"added": added, "changed": changed, "removed": removed, "order": order, "defaults": doc.get("defaults").is_some()});
    if !b.apply {
        return Ok(json!({"diff": diff, "applied": false}));
    }
    if let Some(d) = doc.get("defaults") {
        let v = defaults_in(&store()?.db.lock().unwrap()).1;
        put_defaults(s, p, &DefaultsBody { spec: d.clone(), version: v })?;
    }
    for r in &cur {
        if removed.contains(&r.name) {
            delete(s, p, r.id, r.version)?;
        }
    }
    for (name, enabled, note, spec) in &incoming {
        let existing = { rulesets::by_name(&store()?.db.lock().unwrap(), K, name).map_err(db_err)? };
        let v = match existing {
            Some(r) if &r.spec != spec || &r.note != note => update(
                s,
                p,
                r.id,
                &RuleBody {
                    name: name.clone(),
                    spec: spec.clone(),
                    note: note.clone(),
                    version: r.version,
                    ..Default::default()
                },
            )?,
            Some(r) => one(r.id)?,
            None => create(
                s,
                p,
                &RuleBody { name: name.clone(), spec: spec.clone(), note: note.clone(), ..Default::default() },
            )?,
        };
        if v["enabled"].as_bool() != Some(*enabled) {
            set_enabled(s, p, v["id"].as_i64().unwrap_or(0), v["version"].as_i64().unwrap_or(0), *enabled)?;
        }
    }
    let (ids, ov) = {
        let st = store()?;
        let db = st.db.lock().unwrap();
        let mut ids: Vec<i64> =
            order.iter().filter_map(|n| rulesets::by_name(&db, K, n).ok().flatten().map(|r| r.id)).collect();
        if let Some(c) = rulesets::list(&db, K).unwrap_or_default().iter().find(|r| r.catch_all()) {
            ids.retain(|x| *x != c.id);
            ids.push(c.id);
        }
        (ids, rulesets::order_version(&db, K))
    };
    reorder(s, p, &OrderBody { ids, version: ov, ..Default::default() })?;
    Ok(json!({"diff": diff, "applied": true}))
}

// ---- MCP ----------------------------------------------------------------------------------------

pub(super) fn mcp_tools() -> Vec<Value> {
    let s = json!({"type": "string"});
    let n = json!({"type": "integer"});
    let t = |name: &str, d: &str, props: Value, req: &[&str]| json!({"name": name, "description": d, "inputSchema": {"type": "object", "properties": props, "required": req}});
    vec![
        t("list_responses", "The response rules in the order they apply (first match on the incident's name and attributes wins, the catch-all when: {} last), with their steps, outcomes, who they act as, counts, order_version and the defaults (run_as, notify).", json!({}), &[]),
        t("propose_response", "Check a response rule without saving it: errors and warnings, and which incidents of the last 7 days it would be chosen for. spec: YAML or {when: {incident, by, attrs, severity, count, action_groups, hosts, services, sources, labels, time, recurred}, do: [steps], on: {resolved, unchanged, failed, refused, recurred}, run_as?, notify?}; steps: book {name, host?, params?}, flow {name, params?}, ai {guide}, ask {text?, to?, as?}, notify {to?, level?}, record (only writes a step in the response record; notifications still go out by the notification rules), close {note?} (only in on:), each with an optional if (one comparison). Values: {{incident.title}}, {{by.host}}, {{steps.1.report.used_pct}} ... The first matching rule runs when an incident opens; when its severity rises or it comes back after closing automatically (recurred true), the first rule that has not run on it yet and matches runs too (each rule once per incident), after the ran rules' on: recurred. Needs incident.view.", json!({"priority": n, "name": s, "spec": {}, "before": s}), &["name", "spec"]),
        t("save_response", "Save a response rule (new: just above the catch-all, above before, or at priority (1-based, push-in: the rules from there move down one; order_version from list_responses is checked when given); existing: pass the version you read, and priority to move it there). Take a book step's host from {{by.host}} or name it, never from event content (alert.*, labels, summary): the sender would pick the target; saving warns when it does. book, flow and ai run as their run_as token (yours or admin-issued, within your own level), above its level refused (then on: refused); ask goes through its requester's level and approver chain. record only writes a step in the response record: it does not stop notifications (incident.opened always goes out by the notification rules). A comeback (recurred) runs the ran rules' on: recurred, then chooses again among the rules that have not run. Needs incident.rules (notify to/level also notify.manage).", json!({"name": s, "spec": {}, "note": s, "version": n, "before": s, "priority": n, "order_version": n, "enabled": {"type": "boolean"}}), &["name", "spec"]),
        t("move_response", "Move one response rule to a priority (1 = first), push-in: the rules between its old and new place move by one, priorities stay 1, 2, 3, ... Past the end or at the catch-all = just above the catch-all (which never moves). order_version from list_responses (a stale one is refused). Returns the rules it shifted. Needs incident.rules.", json!({"name": s, "priority": n, "order_version": n}), &["name", "priority", "order_version"]),
        t("reorder_responses", "Set the whole order of the response rules at once (names: every rule, the catch-all last; version: order_version). Needs incident.rules.", json!({"names": {"type": "array", "items": s}, "version": n}), &["names", "version"]),
        t("put_response_defaults", "Set the response defaults {run_as?, notify?: {to?, level?}} used by rules that set none (version: defaults_version). Needs incident.rules.", json!({"spec": {}, "version": n}), &["spec", "version"]),
    ]
}

pub(super) fn mcp_call(s: &State, p: &Principal, name: &str, a: &Value) -> ApiResult<Value> {
    let st = |k: &str| a.get(k).and_then(Value::as_str).unwrap_or("").trim().to_string();
    let by_name = |n: &str| -> ApiResult<Option<rulesets::Rule>> {
        let stt = store()?;
        let db = stt.db.lock().unwrap();
        rulesets::by_name(&db, K, n).map_err(db_err)
    };
    match name {
        "list_responses" => list(s, p),
        "propose_response" => {
            p.need("incident.view")?;
            let spec = a.get("spec").cloned().unwrap_or(Value::Null);
            let d = defaults_in(&store()?.db.lock().unwrap()).0;
            let parsed: Result<Spec, String> = yaml_or_object(&spec, "response rule");
            let res = parsed.and_then(|sp| rsp::validate(&st("name"), &sp, &d).map(|w| (sp, w)));
            match res {
                Ok((sp, mut warnings)) => {
                    warnings.extend(run_as_warnings(s, &st("name"), &sp, &d));
                    warnings.extend(
                        Known::read(s, store()?).unknown(&sp).into_iter().map(|w| format!("{}: {w}", st("name"))),
                    );
                    let before = Some(st("before")).filter(|x| !x.is_empty());
                    let pv = preview(
                        p,
                        &PreviewBody {
                            rules: None,
                            candidate: Some(Proposed { name: st("name"), spec, enabled: true }),
                            before,
                            priority: a.get("priority").and_then(Value::as_i64),
                        },
                    )?;
                    Ok(json!({"valid": true, "warnings": warnings, "preview": pv, "saved": false}))
                }
                Err(e) => Ok(json!({"valid": false, "error": e, "saved": false})),
            }
        }
        "save_response" => {
            let before = match st("before") {
                b if b.is_empty() => None,
                b => Some(by_name(&b)?.ok_or_else(|| err(StatusCode::NOT_FOUND, format!("no response rule {b}")))?.id),
            };
            let body = RuleBody {
                name: st("name"),
                spec: a.get("spec").cloned().unwrap_or(Value::Null),
                note: st("note"),
                version: a.get("version").and_then(Value::as_i64).unwrap_or(0),
                before,
                update_responses: false,
                source: String::new(),
                priority: a.get("priority").and_then(Value::as_i64),
                order_version: a.get("order_version").and_then(Value::as_i64),
            };
            let mut v = match by_name(&body.name)? {
                Some(r) => {
                    if body.version == 0 {
                        return Err(err(
                            StatusCode::CONFLICT,
                            format!(
                                "response rule {} exists (version {}): pass version to change it",
                                r.name, r.version
                            ),
                        ));
                    }
                    update(s, p, r.id, &body)?
                }
                None => create(s, p, &body)?,
            };
            if let Some(on) = a.get("enabled").and_then(Value::as_bool) {
                if v["enabled"].as_bool() != Some(on) {
                    let w = v["warnings"].clone();
                    v = set_enabled(s, p, v["id"].as_i64().unwrap_or(0), v["version"].as_i64().unwrap_or(0), on)?;
                    v["warnings"] = w;
                }
            }
            Ok(v)
        }
        "move_response" => {
            let n = st("name");
            let r = by_name(&n)?.ok_or_else(|| err(StatusCode::NOT_FOUND, format!("no response rule {n}")))?;
            let b = MoveBody {
                priority: a.get("priority").and_then(Value::as_i64).unwrap_or(0),
                order_version: a.get("order_version").and_then(Value::as_i64).unwrap_or(0),
            };
            move_one(s, p, r.id, &b)
        }
        "reorder_responses" => {
            let names: Vec<String> = a
                .get("names")
                .and_then(Value::as_array)
                .map(|v| v.iter().filter_map(|x| x.as_str().map(String::from)).collect())
                .unwrap_or_default();
            let mut ids = Vec::new();
            for n in &names {
                ids.push(by_name(n)?.ok_or_else(|| err(StatusCode::NOT_FOUND, format!("no response rule {n}")))?.id);
            }
            reorder(
                s,
                p,
                &OrderBody {
                    ids,
                    version: a.get("version").and_then(Value::as_i64).unwrap_or(0),
                    ..Default::default()
                },
            )
        }
        "put_response_defaults" => put_defaults(
            s,
            p,
            &DefaultsBody {
                spec: a.get("spec").cloned().unwrap_or(Value::Null),
                version: a.get("version").and_then(Value::as_i64).unwrap_or(0),
            },
        ),
        _ => Err(err(StatusCode::NOT_FOUND, format!("unknown tool {name}"))),
    }
}

// ---- routes -------------------------------------------------------------------------------------

type S = AxState<Arc<State>>;

pub(super) fn routes() -> Router<Arc<State>> {
    Router::new()
        .route(
            "/api/incidents/responses",
            get(|AxState(s): S, a: Auth| async move { list(&s, &(&a).into()).map(Json) })
                .post(|AxState(s): S, a: Auth, Json(b): Json<RuleBody>| async move { create(&s, &(&a).into(), &b).map(Json) }),
        )
        .route(
            "/api/incidents/responses/defaults",
            put(|AxState(s): S, a: Auth, Json(b): Json<DefaultsBody>| async move { put_defaults(&s, &(&a).into(), &b).map(Json) }),
        )
        .route("/api/incidents/responses/export", get(|a: Auth| async move { export(&(&a).into()).map(Json) }))
        .route(
            "/api/incidents/responses/import",
            post(|AxState(s): S, a: Auth, Json(b): Json<ImportBody>| async move { import(&s, &(&a).into(), &b).map(Json) }),
        )
        .route("/api/incidents/responses/preview", post(|a: Auth, Json(b): Json<PreviewBody>| async move { preview(&(&a).into(), &b).map(Json) }))
        .route(
            "/api/incidents/responses/order",
            put(|AxState(s): S, a: Auth, Json(b): Json<OrderBody>| async move { reorder(&s, &(&a).into(), &b).map(Json) }),
        )
        .route(
            "/api/incidents/responses/:id/move",
            post(|AxState(s): S, a: Auth, Path(id): Path<i64>, Json(b): Json<MoveBody>| async move {
                move_one(&s, &(&a).into(), id, &b).map(Json)
            }),
        )
        .route(
            "/api/incidents/responses/:id",
            get(|a: Auth, Path(id): Path<i64>| async move {
                Principal::from(&a).need("incident.view")?;
                one(id).map(Json)
            })
            .put(|AxState(s): S, a: Auth, Path(id): Path<i64>, Json(b): Json<RuleBody>| async move { update(&s, &(&a).into(), id, &b).map(Json) })
            .delete(|AxState(s): S, a: Auth, Path(id): Path<i64>, Query(q): Query<VersionQuery>| async move {
                delete(&s, &(&a).into(), id, q.version).map(Json)
            }),
        )
        .route(
            "/api/incidents/responses/:id/enable",
            post(|AxState(s): S, a: Auth, Path(id): Path<i64>, Json(b): Json<VersionBody>| async move { set_enabled(&s, &(&a).into(), id, b.version, true).map(Json) }),
        )
        .route(
            "/api/incidents/responses/:id/disable",
            post(|AxState(s): S, a: Auth, Path(id): Path<i64>, Json(b): Json<VersionBody>| async move { set_enabled(&s, &(&a).into(), id, b.version, false).map(Json) }),
        )
        .route("/api/incidents/responses/:id/history", get(|a: Auth, Path(id): Path<i64>| async move { history(&(&a).into(), id).map(Json) }))
        .route(
            "/api/incidents/responses/:id/revert/:version",
            post(|AxState(s): S, a: Auth, Path((id, v)): Path<(i64, i64)>| async move { revert(&s, &(&a).into(), id, v).map(Json) }),
        )
}
