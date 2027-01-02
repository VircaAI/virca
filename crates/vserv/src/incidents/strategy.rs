// SPDX-License-Identifier: AGPL-3.0-only

//! Stages and strategies of the incident pipeline, and the decision log.
//!
//! The stages stay fixed (correlate, form, plan, ...); how each one decides is a strategy that can be
//! swapped. Every stage has one active strategy (what VIRCA really does) and any number of shadow
//! strategies (recorded only). Where the agent only shadows a group, the fixed key is the active
//! formation strategy (`fixed_key_open`: it only reads what happened) and the incident agent's LLM
//! judgments are the shadows (`llm_form`, `llm_plan`).
//!
//! Every judgment, active or shadow, goes to one table, `incident_decision`, with its stage,
//! strategy, version, mode, harness (prompt id, version, sha), what it judged (`input_key`) and what
//! it decided. Each output carries a `compare` value; agreement pairs the latest shadow and active
//! decision of the same stage and input, so a new strategy needs no new comparison code.

use std::collections::{BTreeMap, BTreeSet};

use super::*;

pub(crate) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS incident_decision (
  id                INTEGER PRIMARY KEY,
  stage             TEXT NOT NULL,                  -- correlate | prioritize | form | plan | verify
  strategy          TEXT NOT NULL,                  -- fixed_key_open, llm_form, llm_plan, ...
  strategy_version  INTEGER NOT NULL,
  mode              TEXT NOT NULL,                  -- active | shadow
  harness           TEXT NOT NULL DEFAULT '{}',     -- LLM strategies: {prompt_id, prompt_version, prompt_sha256, task_overlay_version}
  input_key         TEXT NOT NULL,                  -- what was judged: cluster:<key> | incident:<id>
  input_ref         TEXT NOT NULL DEFAULT '{}',     -- fingerprints, cluster key, incident ids
  output            TEXT NOT NULL DEFAULT '{}',     -- the decision; `compare` is what agreement compares
  reason            TEXT NOT NULL DEFAULT '',
  trace_ref         TEXT NOT NULL DEFAULT '',
  created_ms        INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS incident_decision_key ON incident_decision(stage, input_key, mode, id);
CREATE INDEX IF NOT EXISTS incident_decision_ms ON incident_decision(created_ms);
";

pub const FORM: &str = "form";
pub const PLAN: &str = "plan";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Active,
    Shadow,
    /// A trial of a proposed harness version next to the one that runs (never acts).
    Candidate,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Active => "active",
            Mode::Shadow => "shadow",
            Mode::Candidate => "candidate",
        }
    }
}

/// A way to make one stage's decision.
pub trait Strategy {
    fn name(&self) -> &'static str;
    fn version(&self) -> u32;
    fn mode(&self) -> Mode;
    /// The built-in prompt an LLM strategy runs with (its harness), if any.
    fn prompt_id(&self) -> Option<&'static str> {
        None
    }
}

/// The harness an LLM strategy decides with right now: prompt id, version, overlay version, sha.
pub fn harness_of(s: &State, st: &dyn Strategy) -> Value {
    match st.prompt_id() {
        Some(id) => {
            let h = crate::ai::prompt_store::compose_for_task(s, id);
            json!({"prompt_id": id, "prompt_version": h.builtin_ver, "task_overlay_version": h.task_ver,
                   "site_policy_version": h.site_policy_ver, "prompt_sha256": h.prompt_sha256})
        }
        None => json!({}),
    }
}

/// One judgment for the decision log.
#[derive(Debug, Clone)]
pub struct Decision {
    pub stage: &'static str,
    pub strategy: &'static str,
    pub version: u32,
    pub mode: Mode,
    pub harness: Value,
    pub input_key: String,
    pub input_ref: Value,
    /// Must carry `compare`: a string (form: open | merge_into:<id> | dismiss) or a list (plan).
    pub output: Value,
    pub reason: String,
    pub trace_ref: String,
}

impl Decision {
    pub fn by(st: &dyn Strategy, stage: &'static str, input_key: String, input_ref: Value, output: Value) -> Self {
        Decision {
            stage,
            strategy: st.name(),
            version: st.version(),
            mode: st.mode(),
            harness: json!({}),
            input_key,
            input_ref,
            output,
            reason: String::new(),
            trace_ref: String::new(),
        }
    }
}

pub fn log_decision(db: &Connection, d: &Decision, now: i64) -> i64 {
    let _ = db.execute(
        "INSERT INTO incident_decision (stage, strategy, strategy_version, mode, harness, input_key, input_ref, output, reason, trace_ref, created_ms)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
        params![
            d.stage,
            d.strategy,
            d.version,
            d.mode.as_str(),
            d.harness.to_string(),
            d.input_key,
            d.input_ref.to_string(),
            d.output.to_string(),
            d.reason,
            d.trace_ref,
            now
        ],
    );
    db.last_insert_rowid()
}

/// What a strategy did with its input: decided now, or queued an agent run that decides later.
#[derive(Debug)]
pub enum Judgment {
    Now(Box<Decision>),
    Queued(i64),
    Skipped,
}

// ---- enrich ------------------------------------------------------------------------------------

/// The context an agent gets about the hosts it looks at (`get_context`, and the formation and plan
/// inputs): each host's VIRCA match (group, tags, os), the ActionBook runs and approvals on those hosts
/// in the last 24 hours, the recent incidents there with their outcome and what ran for them, and the
/// playbooks filed under the alert names. Topology neighbours and recent changes plug in here later.
/// Locks the incident store and the memory itself: call it holding neither.
pub(super) fn enrich(s: &State, st: &Store, hosts: &[String], skip_incident: i64, alerts: &[String]) -> Value {
    let now = now_ms();
    let all = s.store.list().unwrap_or_default();
    let known: Vec<&crate::store::Host> = hosts
        .iter()
        .filter_map(|h| {
            all.iter().find(|x| {
                x.virca_id == *h
                    || x.hostname.eq_ignore_ascii_case(h)
                    || x.hostname.split('.').next().is_some_and(|s| s.eq_ignore_ascii_case(h))
            })
        })
        .collect();
    let host_rows: Vec<Value> = hosts
        .iter()
        .take(20)
        .map(|h| match all.iter().find(|x| x.virca_id == *h || x.hostname.eq_ignore_ascii_case(h)) {
            Some(x) => json!({"name": h, "vid": x.virca_id, "hostname": x.hostname, "group": x.action_group, "tags": x.tags, "os": x.os_type, "state": x.state}),
            None => json!({"name": h, "virca": Value::Null}),
        })
        .collect();
    let on_host =
        |id: &str, name: &str| known.iter().any(|h| h.virca_id == id || h.hostname.eq_ignore_ascii_case(name));
    let day_ago = now - 86_400_000;
    let runs: Vec<Value> = s
        .store
        .executions_page(0, 300, day_ago, 0)
        .map(|(v, _)| v)
        .unwrap_or_default()
        .into_iter()
        .filter(|e| on_host(&e.host_id, &e.hostname))
        .take(20)
        .map(|e| {
            json!({"br_exid": e.br_exid, "book": e.book, "version": e.version, "host": e.hostname, "status": e.status,
                        "requester": e.requester, "created_ms": e.created_ms, "err_code": e.err_code})
        })
        .collect();
    let approvals: Vec<Value> = s
        .store
        .approvals(false, 300)
        .unwrap_or_default()
        .into_iter()
        .filter(|a| a.created_ms >= day_ago && !a.host.is_empty() && known.iter().any(|h| h.hostname.eq_ignore_ascii_case(&a.host) || h.virca_id == a.host))
        .take(20)
        .map(|a| json!({"id": a.id, "kind": a.kind, "name": a.name, "host": a.host, "status": a.status, "created_ms": a.created_ms}))
        .collect();
    let recent = recent_on_hosts(hosts, now - 7 * 86_400_000);
    let recent: Vec<Value> = {
        let db = st.db.lock().unwrap();
        recent
            .into_iter()
            .filter(|(id, ..)| *id != skip_incident)
            .take(10)
            .map(|(id, title, sev, created, state)| {
                let runs: Vec<Value> = super::agent_loop::runs_of(s, &db, id).iter().map(super::agent_loop::brief_run).collect();
                let outcome: String = db
                    .query_row(
                        "SELECT CASE WHEN state='resolved' THEN 'resolved by ' || resolved_by ELSE state END FROM incident WHERE id=?1",
                        [id],
                        |r| r.get(0),
                    )
                    .unwrap_or(state);
                json!({"id": id, "title": title, "max_severity": sev, "created_ms": created, "outcome": outcome, "runs": runs})
            })
            .collect()
    };
    let playbooks = super::memory::mem()
        .map(|m| super::memory::candidate_playbooks(&m.db.lock().unwrap(), alerts))
        .unwrap_or_default();
    json!({"hosts": host_rows, "runs_24h": runs, "approvals_24h": approvals, "recent_on_hosts": recent, "playbooks": playbooks})
}

// ---- correlate ---------------------------------------------------------------------------------

/// One firing alert of a processor pass and where the fixed key put it.
#[derive(Debug, Clone)]
pub struct TickAlert {
    pub alert: Alert,
    /// The incident it went into (0: recorded only).
    pub incident: i64,
    /// That incident opened with this alert.
    pub opened_now: bool,
}

/// Alerts judged together.
#[derive(Debug, Clone)]
pub struct Cluster {
    /// `<group>|<host>@<start_ms>`: the same key within the gap is the same cluster.
    pub key: String,
    pub group: String,
    pub host: String,
    pub alerts: Vec<TickAlert>,
}

impl Cluster {
    pub fn max_severity(&self) -> Severity {
        self.alerts.iter().map(|a| a.alert.severity).max().unwrap_or_default()
    }

    pub fn fingerprints(&self) -> Vec<String> {
        let mut v: Vec<String> =
            self.alerts.iter().map(|a| format!("{}|{}", a.alert.source, a.alert.fingerprint)).collect();
        v.sort();
        v.dedup();
        v
    }

    pub fn input_key(&self) -> String {
        format!("cluster:{}", self.key)
    }
}

pub trait Correlator: Strategy {
    fn cluster(&self, db: &Connection, alerts: &[TickAlert], now: i64) -> Vec<Cluster>;
}

/// Groups by the alert's action group and host; a quiet gap of 10 minutes starts a new cluster.
pub struct FixedKey;

pub const CLUSTER_GAP_MS: i64 = 10 * 60_000;

impl Strategy for FixedKey {
    fn name(&self) -> &'static str {
        "fixed_key"
    }
    fn version(&self) -> u32 {
        1
    }
    fn mode(&self) -> Mode {
        Mode::Shadow
    }
}

impl Correlator for FixedKey {
    fn cluster(&self, db: &Connection, alerts: &[TickAlert], now: i64) -> Vec<Cluster> {
        let mut by: BTreeMap<(String, String), Vec<TickAlert>> = BTreeMap::new();
        for a in alerts {
            by.entry((a.alert.action_group.clone(), a.alert.host.to_lowercase())).or_default().push(a.clone());
        }
        by.into_iter()
            .map(|((group, host), alerts)| {
                let base = format!(
                    "{}|{}",
                    if group.is_empty() { "-" } else { &group },
                    if host.is_empty() { "-" } else { &host }
                );
                let state_key = format!("cluster:{base}");
                let (start, last) = state_get(db, &state_key)
                    .and_then(|v| {
                        v.split_once('|').and_then(|(a, b)| Some((a.parse::<i64>().ok()?, b.parse::<i64>().ok()?)))
                    })
                    .unwrap_or((0, 0));
                let start = if start > 0 && now - last < CLUSTER_GAP_MS { start } else { now };
                state_set(db, &state_key, &format!("{start}|{now}"));
                Cluster { key: format!("{base}@{start}"), group, host, alerts }
            })
            .collect()
    }
}

// ---- form --------------------------------------------------------------------------------------

/// What a former needs besides the cluster.
pub struct FormInput<'a> {
    pub cluster: &'a Cluster,
    pub shadow: &'a super::agent::ShadowConf,
}

pub trait Former: Strategy {
    fn judge(&self, db: &Connection, i: &FormInput<'_>, now: i64) -> Judgment;
}

/// What the fixed key did with the cluster's alerts where the agent only shadows (active; reads only).
pub struct FixedKeyOpen;

impl Strategy for FixedKeyOpen {
    fn name(&self) -> &'static str {
        "fixed_key_open"
    }
    fn version(&self) -> u32 {
        1
    }
    fn mode(&self) -> Mode {
        Mode::Active
    }
}

/// open (an incident opened with these alerts), merge_into:<id> (they joined an open incident), or
/// dismiss (recorded only, or a session that has not opened).
pub fn fixed_form_decision(db: &Connection, c: &Cluster) -> (String, Vec<i64>) {
    let mut ids: Vec<i64> = c.alerts.iter().map(|a| a.incident).filter(|i| *i > 0).collect();
    ids.sort();
    ids.dedup();
    if let Some(a) = c.alerts.iter().find(|a| a.opened_now) {
        return ("open".into(), vec![a.incident]);
    }
    let opened: Vec<i64> = ids
        .iter()
        .copied()
        .filter(|i| {
            db.query_row("SELECT opened FROM incident WHERE id=?1", [i], |r| r.get::<_, i64>(0)).unwrap_or(0) == 1
        })
        .collect();
    match opened.first() {
        Some(i) => (format!("merge_into:{i}"), opened),
        None => ("dismiss".into(), ids),
    }
}

impl Former for FixedKeyOpen {
    fn judge(&self, db: &Connection, i: &FormInput<'_>, _now: i64) -> Judgment {
        let (decision, incidents) = fixed_form_decision(db, i.cluster);
        let mut d = Decision::by(
            self,
            FORM,
            i.cluster.input_key(),
            json!({"cluster": i.cluster.key, "fingerprints": i.cluster.fingerprints()}),
            json!({"compare": decision, "incidents": incidents}),
        );
        d.reason = "what the fixed key did".into();
        Judgment::Now(Box::new(d))
    }
}

/// The incident agent's formation judgment (shadow): queues a run on the incident_triage route.
pub struct LlmForm;

impl Strategy for LlmForm {
    fn name(&self) -> &'static str {
        "llm_form"
    }
    fn version(&self) -> u32 {
        1
    }
    fn mode(&self) -> Mode {
        Mode::Shadow
    }
    fn prompt_id(&self) -> Option<&'static str> {
        Some(crate::ai::harness::INCIDENT_FORM.prompt_id)
    }
}

impl Former for LlmForm {
    fn judge(&self, db: &Connection, i: &FormInput<'_>, now: i64) -> Judgment {
        super::agent::queue_form(db, i.shadow, i.cluster, now)
    }
}

// ---- plan --------------------------------------------------------------------------------------

pub struct PlanInput<'a> {
    pub incident_id: i64,
    /// opened | severity | recurred for a shadow run; empty when reading what happened.
    pub trigger: &'a str,
    pub shadow: Option<&'a super::agent::ShadowConf>,
}

pub trait Planner: Strategy {
    fn judge(&self, db: &Connection, i: &PlanInput<'_>, now: i64) -> Judgment;
}

/// The incident agent's plan (shadow): queues a run on the incident_respond route.
pub struct LlmPlan;

impl Strategy for LlmPlan {
    fn name(&self) -> &'static str {
        "llm_plan"
    }
    fn version(&self) -> u32 {
        1
    }
    fn mode(&self) -> Mode {
        Mode::Shadow
    }
    fn prompt_id(&self) -> Option<&'static str> {
        Some(crate::ai::harness::INCIDENT_AGENT.prompt_id)
    }
}

impl Planner for LlmPlan {
    fn judge(&self, db: &Connection, i: &PlanInput<'_>, now: i64) -> Judgment {
        match i.shadow {
            Some(c) => super::agent::on_trigger(db, c, i.incident_id, i.trigger, now),
            None => Judgment::Skipped,
        }
    }
}

/// The operators' hard guide dropping alerts before clustering (active: it decides for the agent).
pub struct HardGuideDrop;

impl Strategy for HardGuideDrop {
    fn name(&self) -> &'static str {
        "hard_guide"
    }
    fn version(&self) -> u32 {
        1
    }
    fn mode(&self) -> Mode {
        Mode::Active
    }
}

pub const HARD_GUIDE: HardGuideDrop = HardGuideDrop;

/// When the agent cannot judge a cluster it holds (no Run as, over budget, the model failed, the
/// judgment took too long): the alerts are placed without it (active), and why is logged. In S4 this
/// becomes "open by the fixed key".
pub struct Fallback;

impl Strategy for Fallback {
    fn name(&self) -> &'static str {
        "fallback"
    }
    fn version(&self) -> u32 {
        1
    }
    fn mode(&self) -> Mode {
        Mode::Active
    }
}

pub const FALLBACK: Fallback = Fallback;

/// The strategies each stage runs, active first.
pub const CORRELATE: FixedKey = FixedKey;
pub const FORM_ACTIVE: FixedKeyOpen = FixedKeyOpen;
pub const FORM_SHADOW: LlmForm = LlmForm;
pub const PLAN_SHADOW: LlmPlan = LlmPlan;

/// Every strategy with its stage, for the tracking screen.
pub fn registry() -> Vec<(&'static str, &'static dyn Strategy)> {
    vec![
        ("correlate", &HARD_GUIDE),
        ("correlate", &CORRELATE),
        (FORM, &FORM_ACTIVE),
        (FORM, &FORM_SHADOW),
        (FORM, &FALLBACK),
        (PLAN, &PLAN_SHADOW),
    ]
}

// ---- agreement ---------------------------------------------------------------------------------

/// Exact match and Jaccard index of two `compare` values: lists compare as sets (both empty agree:
/// neither chose an action), anything else by equality.
pub fn agreement_of(a: &Value, b: &Value) -> (bool, f64) {
    match (a.as_array(), b.as_array()) {
        (Some(x), Some(y)) => {
            let x: BTreeSet<String> =
                x.iter().map(|v| v.as_str().map(String::from).unwrap_or_else(|| v.to_string())).collect();
            let y: BTreeSet<String> =
                y.iter().map(|v| v.as_str().map(String::from).unwrap_or_else(|| v.to_string())).collect();
            let union = x.union(&y).count();
            if union == 0 {
                return (true, 1.0);
            }
            (x == y, x.intersection(&y).count() as f64 / union as f64)
        }
        _ => {
            let same = a == b;
            (same, if same { 1.0 } else { 0.0 })
        }
    }
}

/// A shadow decision next to the active one for the same stage and input.
#[derive(Debug, Clone)]
pub struct Pair {
    pub shadow_id: i64,
    pub shadow: Value,
    pub active: Value,
    pub exact: bool,
    pub jaccard: f64,
    /// Both compare values are empty lists (neither chose an action).
    pub both_empty: bool,
}

fn pair_of(db: &Connection, stage: &str, key: &str, shadow_id: i64, shadow: Value) -> Option<Pair> {
    let active: String = db
        .query_row(
            "SELECT output FROM incident_decision WHERE stage=?1 AND input_key=?2 AND mode='active' ORDER BY id DESC LIMIT 1",
            params![stage, key],
            |r| r.get(0),
        )
        .optional()
        .ok()
        .flatten()?;
    let active: Value = serde_json::from_str(&active).unwrap_or(json!({}));
    let (exact, jaccard) = agreement_of(&shadow["compare"], &active["compare"]);
    let empty = |v: &Value| v.as_array().is_some_and(|l| l.is_empty());
    let both_empty = empty(&shadow["compare"]) && empty(&active["compare"]);
    Some(Pair { shadow_id, shadow, active, exact, jaccard, both_empty })
}

/// The latest shadow decision of `stage` for `key` paired with the latest active one.
pub fn pair_for(db: &Connection, stage: &str, key: &str) -> Option<Pair> {
    let (id, out): (i64, String) = db
        .query_row(
            "SELECT id, output FROM incident_decision WHERE stage=?1 AND input_key=?2 AND mode='shadow' ORDER BY id DESC LIMIT 1",
            params![stage, key],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .ok()
        .flatten()?;
    pair_of(db, stage, key, id, serde_json::from_str(&out).unwrap_or(json!({})))
}

/// Every input of `stage` with a shadow decision since `since_ms`, paired (latest of each).
pub fn pairs(db: &Connection, stage: &str, since_ms: i64) -> Vec<Pair> {
    let rows: Vec<(String, i64, String)> = db
        .prepare(
            "SELECT input_key, id, output FROM incident_decision d WHERE stage=?1 AND mode='shadow' AND created_ms>=?2
             AND id = (SELECT MAX(id) FROM incident_decision e WHERE e.stage=d.stage AND e.input_key=d.input_key AND e.mode='shadow')",
        )
        .and_then(|mut q| q.query_map(params![stage, since_ms], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).map(|it| it.flatten().collect()))
        .unwrap_or_default();
    rows.into_iter()
        .filter_map(|(k, id, out)| pair_of(db, stage, &k, id, serde_json::from_str(&out).unwrap_or(json!({}))))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn db() -> Connection {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(super::super::SCHEMA).unwrap();
        db.execute_batch(SCHEMA).unwrap();
        db.execute_batch(super::super::agent::SCHEMA).unwrap();
        db
    }

    fn alert(host: &str, group: &str, fp: &str, sev: Severity) -> Alert {
        Alert {
            source: "s".into(),
            name: "n".into(),
            status: "firing".into(),
            severity: sev,
            host: host.into(),
            action_group: group.into(),
            fingerprint: fp.into(),
            ..Default::default()
        }
    }

    #[test]
    fn agreement_compares_lists_as_sets_and_anything_else_by_equality() {
        assert_eq!(agreement_of(&json!([]), &json!([])), (true, 1.0), "neither chose an action");
        assert_eq!(agreement_of(&json!(["book:a", "flow:b"]), &json!(["book:a"])), (false, 0.5));
        assert_eq!(agreement_of(&json!(["book:a", "book:b"]), &json!(["book:b", "book:c"])), (false, 1.0 / 3.0));
        assert_eq!(agreement_of(&json!("open"), &json!("open")), (true, 1.0));
        assert_eq!(agreement_of(&json!("merge_into:3"), &json!("merge_into:4")), (false, 0.0));
    }

    #[test]
    fn the_fixed_key_groups_by_group_and_host_and_a_quiet_gap_starts_a_new_cluster() {
        let db = db();
        let t = |h: &str, g: &str, fp: &str| TickAlert {
            alert: alert(h, g, fp, Severity::Critical),
            incident: 0,
            opened_now: false,
        };
        let c = CORRELATE.cluster(&db, &[t("web-1", "web", "a"), t("WEB-1", "web", "b"), t("db-1", "db", "c")], 1_000);
        let keys: Vec<&str> = c.iter().map(|c| c.key.as_str()).collect();
        assert_eq!(keys, ["db|db-1@1000", "web|web-1@1000"]);
        assert_eq!(c[1].fingerprints(), ["s|a", "s|b"]);
        let again = CORRELATE.cluster(&db, &[t("web-1", "web", "d")], 1_000 + CLUSTER_GAP_MS - 1);
        assert_eq!(again[0].key, "web|web-1@1000", "within the gap: the same cluster");
        let later = CORRELATE.cluster(&db, &[t("web-1", "web", "e")], 1_000 + 3 * CLUSTER_GAP_MS);
        assert_eq!(later[0].key, format!("web|web-1@{}", 1_000 + 3 * CLUSTER_GAP_MS), "after a quiet gap: a new one");
    }

    #[test]
    fn the_rules_formation_decision_reads_where_the_alerts_went() {
        let db = db();
        db.execute("INSERT INTO incident (id, name, group_key, title, max_severity, count, opened, root_id, created_ms) VALUES (5,'n','g','t','critical',1,1,5,0)", []).unwrap();
        db.execute("INSERT INTO incident (id, name, group_key, title, max_severity, count, opened, root_id, created_ms) VALUES (6,'n','g2','t','minor',1,0,6,0)", []).unwrap();
        let cl =
            |alerts: Vec<TickAlert>| Cluster { key: "k".into(), group: String::new(), host: String::new(), alerts };
        let t = |inc: i64, opened_now: bool| TickAlert {
            alert: alert("h", "g", "f", Severity::Major),
            incident: inc,
            opened_now,
        };
        assert_eq!(fixed_form_decision(&db, &cl(vec![t(5, true)])).0, "open");
        assert_eq!(fixed_form_decision(&db, &cl(vec![t(5, false)])), ("merge_into:5".into(), vec![5]));
        assert_eq!(fixed_form_decision(&db, &cl(vec![t(6, false)])).0, "dismiss", "a session that has not opened");
        assert_eq!(fixed_form_decision(&db, &cl(vec![t(0, false)])).0, "dismiss", "recorded only");
    }

    #[test]
    fn decisions_pair_by_stage_and_input_and_use_the_latest_of_each() {
        let db = db();
        let log = |st: &dyn Strategy, stage: &'static str, key: &str, compare: Value, now: i64| {
            log_decision(&db, &Decision::by(st, stage, key.into(), json!({}), json!({"compare": compare})), now);
        };
        log(&FORM_SHADOW, FORM, "cluster:a", json!("open"), 1);
        assert!(pair_for(&db, FORM, "cluster:a").is_none(), "no active decision yet");
        log(&FORM_ACTIVE, FORM, "cluster:a", json!("merge_into:3"), 2);
        let p = pair_for(&db, FORM, "cluster:a").unwrap();
        assert!(!p.exact);
        log(&FORM_SHADOW, FORM, "cluster:a", json!("merge_into:3"), 3);
        assert!(pair_for(&db, FORM, "cluster:a").unwrap().exact, "the latest shadow decision");
        assert_eq!(pairs(&db, FORM, 0).len(), 1);
        assert_eq!(pairs(&db, FORM, 4).len(), 0, "outside the period");
        let strategy: String = db
            .query_row(
                "SELECT strategy || ' v' || strategy_version || ' ' || mode FROM incident_decision WHERE id=1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(strategy, "llm_form v1 shadow");
    }
}
