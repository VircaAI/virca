// SPDX-License-Identifier: AGPL-3.0-only

//! What operators decide for the incident agent, as records in `incidents.db`:
//!
//! - **Execution rules** (`incident_policy`, one row per action group plus the default `*`): who the
//!   agent acts as there (Run as), how far it goes (stage: shadow → investigate → propose →
//!   autonomous), what may run without a person (auto scope), quiet hours, a cap on actions and
//!   agent runs per incident, and whom to notify. Saving one checks the Run as the way schedules do:
//!   the saver's own token or an admin-issued one, within the saver's level.
//! - **Hard guide** (`incident_guide`, scopes `global`, `group:<g>`, `source:<s>`): settings the
//!   system enforces whatever the agent thinks: alerts to drop before any judgment, grouping limits,
//!   the plan scope (verify_only or remediate), reuse limits, hosts and services never acted on,
//!   freeze windows, and whom to always notify. The narrower scope wins field by field; with nothing
//!   written, the defaults apply (every group verify_only).
//!
//! The soft guide (how to judge) is prompt text in `incident_guide:*` overlays; the agent never
//! changes these rules.

use super::*;

pub const POLICY_PERM: &str = "incident.policy";
/// The execution rules row every group without its own uses.
pub const DEFAULT_GROUP: &str = "*";

pub(crate) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS incident_policy (
  action_group  TEXT PRIMARY KEY,               -- an action group, or * (the default)
  spec          TEXT NOT NULL,                  -- Policy as JSON
  version       INTEGER NOT NULL DEFAULT 1,
  updated_by    TEXT NOT NULL DEFAULT '',
  updated_ms    INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS incident_guide (
  scope         TEXT PRIMARY KEY,               -- global | group:<action group> | source:<event source>
  spec          TEXT NOT NULL,                  -- HardGuide as JSON
  version       INTEGER NOT NULL DEFAULT 1,
  updated_by    TEXT NOT NULL DEFAULT '',
  updated_ms    INTEGER NOT NULL DEFAULT 0
);
";

// ---- execution rules ---------------------------------------------------------------------------

/// How far the agent goes in a group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, serde::Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Stage {
    /// It judges and plans, recorded only; the fixed key opens incidents and nothing acts.
    Shadow,
    /// It forms incidents (open, merge, dismiss) and investigates read-only.
    Investigate,
    /// It plans the response and runs what the auto scope allows; the rest goes for approval. The
    /// default for a group without its own execution rules.
    #[default]
    Propose,
    /// As propose, and trusted playbooks run without a person.
    Autonomous,
}

impl Stage {
    pub fn as_str(self) -> &'static str {
        match self {
            Stage::Shadow => "shadow",
            Stage::Investigate => "investigate",
            Stage::Propose => "propose",
            Stage::Autonomous => "autonomous",
        }
    }
}

/// What may run without a person's approval (design D0): by default only trusted playbooks within
/// the group's level; ActionBooks the agent wrote, ActionFlows on several hosts and anything above
/// the level go for approval.
#[derive(Debug, Clone, PartialEq, serde::Serialize, Deserialize)]
pub struct AutoScope {
    #[serde(default = "yes")]
    pub trusted_playbooks_only: bool,
    #[serde(default)]
    pub agent_written_books: bool,
    #[serde(default)]
    pub multi_host_flows: bool,
}

fn yes() -> bool {
    true
}

impl Default for AutoScope {
    fn default() -> Self {
        AutoScope { trusted_playbooks_only: true, agent_written_books: false, multi_host_flows: false }
    }
}

#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, Deserialize)]
pub struct NotifyRule {
    /// Notification destinations (as notification rules name them).
    #[serde(default)]
    pub targets: Vec<String>,
    /// info | warning | critical
    #[serde(default)]
    pub level: String,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, Deserialize)]
pub struct Policy {
    /// `mcp:<token>`; empty on a group row: the `*` row's.
    #[serde(default)]
    pub run_as: String,
    #[serde(default)]
    pub stage: Stage,
    #[serde(default)]
    pub auto: AutoScope,
    /// "HH:MM-HH:MM" local time: no actions, notify only (empty: none).
    #[serde(default)]
    pub quiet_hours: String,
    #[serde(default = "default_max_actions")]
    pub max_actions: u32,
    /// Agent runs (formation, plan, retrospective) per incident.
    #[serde(default = "default_plan_budget")]
    pub plan_budget: u32,
    #[serde(default)]
    pub notify: NotifyRule,
    /// Default row only (D20): a soft guide in shadow is promoted without a person when its live eval
    /// passed, enough candidate incidents came out better and none worse, and none was harmful.
    #[serde(default)]
    pub auto_promote_guides: bool,
}

fn default_max_actions() -> u32 {
    5
}

fn default_plan_budget() -> u32 {
    3
}

impl Default for Policy {
    fn default() -> Self {
        Policy {
            run_as: String::new(),
            stage: Stage::Propose,
            auto: AutoScope::default(),
            quiet_hours: String::new(),
            max_actions: default_max_actions(),
            plan_budget: default_plan_budget(),
            notify: NotifyRule::default(),
            auto_promote_guides: false,
        }
    }
}

/// `HH:MM-HH:MM` as minutes of the day; the window may cross midnight.
pub fn parse_quiet_hours(s: &str) -> Result<Option<(u32, u32)>, String> {
    let s = s.trim();
    if s.is_empty() {
        return Ok(None);
    }
    let minutes = |t: &str| -> Option<u32> {
        let (h, m) = t.trim().split_once(':')?;
        let (h, m): (u32, u32) = (h.parse().ok()?, m.parse().ok()?);
        (h < 24 && m < 60).then_some(h * 60 + m)
    };
    let (a, b) = s.split_once('-').ok_or("quiet_hours is HH:MM-HH:MM")?;
    match (minutes(a), minutes(b)) {
        (Some(a), Some(b)) if a != b => Ok(Some((a, b))),
        _ => Err("quiet_hours is HH:MM-HH:MM (two different times)".into()),
    }
}

/// Whether `minute` of the day falls in the quiet window.
pub fn in_quiet_hours(window: Option<(u32, u32)>, minute: u32) -> bool {
    match window {
        None => false,
        Some((a, b)) if a < b => minute >= a && minute < b,
        Some((a, b)) => minute >= a || minute < b,
    }
}

fn policy_row(db: &Connection, group: &str) -> Option<(Policy, i64)> {
    db.query_row("SELECT spec, version FROM incident_policy WHERE action_group=?1", [group], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
    })
    .optional()
    .ok()
    .flatten()
    .and_then(|(spec, v)| serde_json::from_str(&spec).ok().map(|p| (p, v)))
}

/// The execution rules in force for `group`: its own row, else the default row, else the built-in
/// default (stage propose). Returns the policy and where it came from (the group, `*` or `built-in`).
pub fn policy_for(db: &Connection, group: &str) -> (Policy, String) {
    if !group.is_empty() {
        if let Some((p, _)) = policy_row(db, group) {
            return (p, group.to_string());
        }
    }
    match policy_row(db, DEFAULT_GROUP) {
        Some((p, _)) => (p, DEFAULT_GROUP.to_string()),
        None => (Policy::default(), "built-in".to_string()),
    }
}

/// Who the incident agent acts as for `group`: its row's Run as, else the `*` row's; empty when
/// neither names one (the agent then skips, saying so).
pub fn run_as_for(db: &Connection, group: &str) -> String {
    let own = if group.is_empty() { None } else { policy_row(db, group).map(|(p, _)| p.run_as) };
    let run_as = match own.filter(|r| !r.trim().is_empty()) {
        Some(r) => r,
        None => policy_row(db, DEFAULT_GROUP).map(|(p, _)| p.run_as).unwrap_or_default(),
    };
    mcp_name(&run_as)
}

// ---- hard guide --------------------------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, Deserialize)]
pub struct DropRules {
    /// Event sources whose alerts are dropped.
    #[serde(default)]
    pub sources: Vec<String>,
    /// Alert names dropped; `*` matches any run of characters.
    #[serde(default)]
    pub names: Vec<String>,
    /// Labels that drop an alert (all must match).
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    /// Alerts below this level are dropped.
    #[serde(default)]
    pub severity_floor: Option<Severity>,
    /// Alerts resolved within this many minutes of firing are recorded only.
    #[serde(default)]
    pub flap_min: Option<u32>,
}

#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, Deserialize)]
pub struct GroupingLimits {
    /// Never merge alerts of different action groups into one incident.
    #[serde(default)]
    pub never_merge_across_groups: bool,
    /// Never merge into an incident older than this.
    #[serde(default)]
    pub max_span_min: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanScope {
    /// Only checks (read-only ActionBooks and pages), notifications and questions.
    #[default]
    VerifyOnly,
    /// Remediation too.
    Remediate,
}

impl PlanScope {
    pub fn as_str(self) -> &'static str {
        match self {
            PlanScope::VerifyOnly => "verify_only",
            PlanScope::Remediate => "remediate",
        }
    }
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, Deserialize)]
pub struct ReuseLimits {
    /// An action that failed in an incident is not tried again in it.
    #[serde(default = "yes")]
    pub no_repeat_failed: bool,
    /// The same action at most this many times per incident.
    #[serde(default = "two")]
    pub max_repeats: u32,
}

fn two() -> u32 {
    2
}

impl Default for ReuseLimits {
    fn default() -> Self {
        ReuseLimits { no_repeat_failed: true, max_repeats: 2 }
    }
}

#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, Deserialize)]
pub struct NoAction {
    #[serde(default)]
    pub hosts: Vec<String>,
    #[serde(default)]
    pub services: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, Deserialize)]
pub struct Freeze {
    pub from_ms: i64,
    pub to_ms: i64,
    #[serde(default)]
    pub note: String,
}

/// When a fixed-key cluster opens as an incident by itself (the agent not forming it): at or above a
/// severity, with at least this many alerts. Default (global): warning, one alert. A narrower scope
/// may set one of the two and keep the other.
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, Deserialize)]
pub struct OpenRule {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at_least: Option<Severity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub count: Option<u64>,
}

/// One scope's hard guide. A field left out takes the wider scope's value.
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, Deserialize)]
pub struct HardGuide {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drop: Option<DropRules>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grouping: Option<GroupingLimits>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan_scope: Option<PlanScope>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reuse: Option<ReuseLimits>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub no_action: Option<NoAction>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub freeze: Option<Vec<Freeze>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub must_notify: Option<Vec<NotifyRule>>,
    /// Usually set per event source: when its alerts open an incident without the agent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub open: Option<OpenRule>,
}

impl HardGuide {
    /// What applies with nothing written (design §7.4): drop normal alerts, record alerts that
    /// resolve within 2 minutes, every group verify_only, never repeat a failed action, at most two
    /// repeats of one action.
    pub fn defaults() -> Self {
        HardGuide {
            drop: Some(DropRules { severity_floor: Some(Severity::Minor), flap_min: Some(2), ..Default::default() }),
            grouping: Some(GroupingLimits::default()),
            plan_scope: Some(PlanScope::VerifyOnly),
            reuse: Some(ReuseLimits::default()),
            no_action: Some(NoAction::default()),
            freeze: Some(Vec::new()),
            must_notify: Some(Vec::new()),
            open: Some(OpenRule { at_least: Some(Severity::Warning), count: Some(1) }),
        }
    }

    /// `self` with every field `narrower` sets replaced by it.
    pub fn overlaid(mut self, narrower: &HardGuide) -> Self {
        macro_rules! take {
            ($($f:ident),*) => { $( if narrower.$f.is_some() { self.$f = narrower.$f.clone(); } )* };
        }
        take!(drop, grouping, plan_scope, reuse, no_action, freeze, must_notify);
        if let Some(o) = &narrower.open {
            let wide = self.open.take().unwrap_or_default();
            self.open = Some(OpenRule { at_least: o.at_least.or(wide.at_least), count: o.count.or(wide.count) });
        }
        self
    }
}

fn guide_row(db: &Connection, scope: &str) -> Option<HardGuide> {
    db.query_row("SELECT spec FROM incident_guide WHERE scope=?1", [scope], |r| r.get::<_, String>(0))
        .optional()
        .ok()
        .flatten()
        .and_then(|s| serde_json::from_str(&s).ok())
}

/// The hard guide in force for alerts of `group` from `source`: the defaults, then global, then the
/// group's, then the source's (narrowest wins, field by field).
pub fn guide_for(db: &Connection, group: &str, source: &str) -> HardGuide {
    let mut g = HardGuide::defaults();
    for scope in ["global".to_string(), format!("group:{group}"), format!("source:{source}")] {
        if scope.ends_with(':') {
            continue;
        }
        if let Some(x) = guide_row(db, &scope) {
            g = g.overlaid(&x);
        }
    }
    g
}

/// `*` matches any run of characters (case-insensitive).
pub fn name_matches(pattern: &str, name: &str) -> bool {
    let (p, n) = (pattern.to_lowercase(), name.to_lowercase());
    let parts: Vec<&str> = p.split('*').collect();
    if parts.len() == 1 {
        return p == n;
    }
    let mut rest = n.as_str();
    for (i, part) in parts.iter().enumerate() {
        if part.is_empty() {
            continue;
        }
        match rest.find(part) {
            Some(at) if i > 0 || at == 0 => rest = &rest[at + part.len()..],
            _ => return false,
        }
    }
    parts.last().is_some_and(|l| l.is_empty()) || rest.is_empty()
}

/// Why the hard guide drops this alert before any judgment, if it does.
pub fn drop_reason(d: &DropRules, a: &Alert) -> Option<String> {
    if d.sources.iter().any(|s| s.eq_ignore_ascii_case(&a.source)) {
        return Some(format!("source {} is dropped", a.source));
    }
    if let Some(p) = d.names.iter().find(|p| name_matches(p, &a.name)) {
        return Some(format!("alert name matches {p}"));
    }
    if !d.labels.is_empty() && d.labels.iter().all(|(k, v)| a.labels.get(k).is_some_and(|x| x == v)) {
        return Some("its labels match the drop list".into());
    }
    if let Some(floor) = d.severity_floor {
        if a.severity < floor {
            return Some(format!("{} is below {}", a.severity.as_str(), floor.as_str()));
        }
    }
    None
}

// ---- API ---------------------------------------------------------------------------------------

fn valid_group(g: &str) -> bool {
    g == DEFAULT_GROUP
        || (!g.is_empty() && g.len() <= 64 && g.chars().all(|c| c.is_ascii_alphanumeric() || "_-.".contains(c)))
}

fn valid_scope(s: &str) -> bool {
    if s == "global" {
        return true;
    }
    let name = s.strip_prefix("group:").or_else(|| s.strip_prefix("source:")).unwrap_or("");
    !name.is_empty() && name.len() <= 64 && name.chars().all(|c| c.is_ascii_alphanumeric() || "_-.".contains(c))
}

/// `GET /api/incident-agent/policy` (incident.view): the default row and every action group's rules
/// as they apply now (own row or inherited).
pub(super) fn list_policy(s: &State, p: &Principal) -> ApiResult<Value> {
    p.need("incident.view")?;
    let st = store()?;
    let groups: Vec<String> = s.store.groups().unwrap_or_default().into_iter().map(|g| g.name).collect();
    let db = st.db.lock().unwrap();
    let mut rows = Vec::new();
    for g in std::iter::once(DEFAULT_GROUP.to_string()).chain(groups) {
        let own = policy_row(&db, &g);
        let (pol, from) = if g == DEFAULT_GROUP {
            own.clone().map(|(p, _)| (p, DEFAULT_GROUP.to_string())).unwrap_or((Policy::default(), "built-in".into()))
        } else {
            policy_for(&db, &g)
        };
        let run_as = run_as_for(&db, if g == DEFAULT_GROUP { "" } else { &g });
        rows.push(json!({"group": g, "policy": pol, "from": from, "version": own.map(|(_, v)| v).unwrap_or(0),
                         "run_as_effective": run_as}));
    }
    Ok(
        json!({"rows": rows, "stages": ["shadow", "investigate", "propose", "autonomous"], "can_edit": p.has(POLICY_PERM)}),
    )
}

#[derive(Deserialize)]
pub(super) struct PolicyBody {
    policy: Policy,
    /// The version being replaced (0: a new row).
    #[serde(default)]
    version: i64,
}

/// `PUT /api/incident-agent/policy/:group` (incident.policy): saves a group's (or the default's)
/// execution rules. The Run as must be the saver's own token or an admin-issued one, within the
/// saver's level on that group.
pub(super) fn put_policy(s: &State, p: &Principal, group: &str, b: &PolicyBody) -> ApiResult<Value> {
    p.need(POLICY_PERM)?;
    if !valid_group(group) {
        return Err(err(StatusCode::BAD_REQUEST, "group: an action group name or *"));
    }
    parse_quiet_hours(&b.policy.quiet_hours).map_err(|e| err(StatusCode::BAD_REQUEST, e))?;
    if !(1..=50).contains(&b.policy.max_actions) || !(1..=20).contains(&b.policy.plan_budget) {
        return Err(err(StatusCode::BAD_REQUEST, "max_actions is 1 to 50 and plan_budget 1 to 20"));
    }
    let mut pol = b.policy.clone();
    pol.run_as = mcp_name(&pol.run_as);
    if !pol.run_as.is_empty() {
        let scope = if group == DEFAULT_GROUP {
            crate::limits::Scope::Everywhere
        } else {
            crate::limits::Scope::Targets(vec![group.to_string()])
        };
        crate::schedules::check_run_as(s, p, &pol.run_as, &scope)?;
    }
    if group != DEFAULT_GROUP && !s.store.groups().unwrap_or_default().iter().any(|g| g.name == group) {
        return Err(err(StatusCode::BAD_REQUEST, format!("no action group {group}")));
    }
    let st = store()?;
    let db = st.db.lock().unwrap();
    let now = now_ms();
    let current = policy_row(&db, group).map(|(_, v)| v).unwrap_or(0);
    if current != b.version {
        return Err(err(StatusCode::CONFLICT, format!("the rules changed meanwhile (now version {current}); reload")));
    }
    db.execute(
        "INSERT INTO incident_policy (action_group, spec, version, updated_by, updated_ms) VALUES (?1,?2,1,?3,?4)
         ON CONFLICT(action_group) DO UPDATE SET spec=?2, version=version+1, updated_by=?3, updated_ms=?4",
        params![group, serde_json::to_string(&pol).unwrap_or_default(), p.who(), now],
    )
    .map_err(db_err)?;
    drop(db);
    s.store.audit(
        &p.who(),
        "incident.policy",
        group,
        &format!("stage {} run_as {}", pol.stage.as_str(), pol.run_as),
        now,
    );
    let warnings: Vec<String> = risky_run_as(s, &pol.run_as).into_iter().collect();
    Ok(json!({"group": group, "policy": pol, "version": current + 1, "warnings": warnings}))
}

/// `mcp:<name>` for a token name given with or without `mcp:` ("" stays "").
pub fn mcp_name(raw: &str) -> String {
    let raw = raw.trim();
    let name = raw.strip_prefix("mcp:").unwrap_or(raw).trim();
    if name.is_empty() {
        String::new()
    } else {
        format!("mcp:{name}")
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

/// A warning when the Run as can decide or administer (the agent acts unattended with its
/// permissions).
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
        "run_as {name} ({}) holds {what}. The incident agent acts unattended with this token's permissions; prefer a token whose role only runs (ai-responder, or a custom role with run.execute, incident.view, incident.resolve).",
        t.role
    ))
}

/// The groups whose execution rules act as token `token` ("*" is the default row).
pub fn running_as(token: &str) -> Vec<String> {
    let Ok(st) = store() else { return Vec::new() };
    let want = mcp_name(token);
    let db = st.db.lock().unwrap();
    db.prepare("SELECT action_group, spec FROM incident_policy ORDER BY action_group")
        .and_then(|mut q| {
            q.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
                .map(|it| it.flatten().collect::<Vec<_>>())
        })
        .unwrap_or_default()
        .into_iter()
        .filter(|(_, spec)| serde_json::from_str::<Policy>(spec).is_ok_and(|p| mcp_name(&p.run_as) == want))
        .map(|(g, _)| g)
        .collect()
}

/// Moves every group's execution rules that act as `from` to token `to`, each saved as a new version
/// by `p` with the usual checks.
pub fn move_run_as(s: &State, p: &Principal, from: &str, to: &str) -> ApiResult<Value> {
    let mut moved = Vec::new();
    for group in running_as(from) {
        let (pol, version) = {
            let st = store()?;
            let db = st.db.lock().unwrap();
            let (spec, v) =
                policy_row(&db, &group).ok_or_else(|| err(StatusCode::NOT_FOUND, format!("no rules for {group}")))?;
            (spec, v)
        };
        put_policy(s, p, &group, &PolicyBody { policy: Policy { run_as: to.to_string(), ..pol }, version })?;
        moved.push(group);
    }
    Ok(json!({"moved": moved}))
}

/// `DELETE /api/incident-agent/policy/:group` (incident.policy): the group goes back to the default.
pub(super) fn delete_policy(s: &State, p: &Principal, group: &str) -> ApiResult<Value> {
    p.need(POLICY_PERM)?;
    let st = store()?;
    let n =
        st.db.lock().unwrap().execute("DELETE FROM incident_policy WHERE action_group=?1", [group]).map_err(db_err)?;
    if n > 0 {
        s.store.audit(&p.who(), "incident.policy", group, "removed (back to the default)", now_ms());
    }
    Ok(json!({"removed": n > 0}))
}

/// `GET /api/incident-agent/guide` (incident.view): every written scope, the defaults, and what
/// applies to each action group.
pub(super) fn list_guide(s: &State, p: &Principal) -> ApiResult<Value> {
    p.need("incident.view")?;
    let st = store()?;
    let groups: Vec<String> = s.store.groups().unwrap_or_default().into_iter().map(|g| g.name).collect();
    let db = st.db.lock().unwrap();
    let scopes: Vec<Value> = db
        .prepare("SELECT scope, spec, version, updated_by, updated_ms FROM incident_guide ORDER BY scope")
        .and_then(|mut q| {
            q.query_map([], |r| {
                Ok(json!({"scope": r.get::<_, String>(0)?, "guide": serde_json::from_str::<Value>(&r.get::<_, String>(1)?).unwrap_or(json!({})),
                          "version": r.get::<_, i64>(2)?, "updated_by": r.get::<_, String>(3)?, "updated_ms": r.get::<_, i64>(4)?}))
            })
            .map(|it| it.flatten().collect())
        })
        .unwrap_or_default();
    let effective: Vec<Value> = groups.iter().map(|g| json!({"group": g, "guide": guide_for(&db, g, "")})).collect();
    Ok(
        json!({"scopes": scopes, "defaults": HardGuide::defaults(), "effective": effective, "can_edit": p.has(POLICY_PERM)}),
    )
}

#[derive(Deserialize)]
pub(super) struct GuideBody {
    pub(super) guide: HardGuide,
    #[serde(default)]
    pub(super) version: i64,
}

/// `PUT /api/incident-agent/guide/:scope` (incident.policy): one scope's hard guide.
pub(super) fn put_guide(s: &State, p: &Principal, scope: &str, b: &GuideBody) -> ApiResult<Value> {
    p.need(POLICY_PERM)?;
    if !valid_scope(scope) {
        return Err(err(StatusCode::BAD_REQUEST, "scope: global, group:<action group> or source:<event source>"));
    }
    if let Some(f) = &b.guide.freeze {
        if f.iter().any(|w| w.to_ms <= w.from_ms) {
            return Err(err(StatusCode::BAD_REQUEST, "a freeze window ends after it starts"));
        }
    }
    // Must-notify destinations are `kind:target` and must exist, as a notification rule's.
    for n in b.guide.must_notify.iter().flatten() {
        if !n.level.is_empty() && !["info", "warning", "critical"].contains(&n.level.as_str()) {
            return Err(err(StatusCode::BAD_REQUEST, "must_notify level: info, warning or critical"));
        }
        let mut dests = Vec::new();
        for t in &n.targets {
            let (kind, target) =
                t.split_once(':').filter(|(k, v)| !k.trim().is_empty() && !v.trim().is_empty()).ok_or_else(|| {
                    err(
                        StatusCode::BAD_REQUEST,
                        format!("must_notify target {t}: kind:target (slack:#ops, email:x@example.com)"),
                    )
                })?;
            dests.push(crate::notify::Dest { kind: kind.trim().to_string(), target: target.trim().to_string() });
        }
        crate::notify::check_dests(s, &mut dests)?;
    }
    let st = store()?;
    let db = st.db.lock().unwrap();
    let current: i64 =
        db.query_row("SELECT version FROM incident_guide WHERE scope=?1", [scope], |r| r.get(0)).unwrap_or(0);
    if current != b.version {
        return Err(err(StatusCode::CONFLICT, format!("the guide changed meanwhile (now version {current}); reload")));
    }
    let now = now_ms();
    db.execute(
        "INSERT INTO incident_guide (scope, spec, version, updated_by, updated_ms) VALUES (?1,?2,1,?3,?4)
         ON CONFLICT(scope) DO UPDATE SET spec=?2, version=version+1, updated_by=?3, updated_ms=?4",
        params![scope, serde_json::to_string(&b.guide).unwrap_or_default(), p.who(), now],
    )
    .map_err(db_err)?;
    drop(db);
    s.store.audit(&p.who(), "incident.guide", scope, "hard guide saved", now);
    Ok(json!({"scope": scope, "version": current + 1}))
}

pub(super) fn routes() -> Router<Arc<State>> {
    type S = AxState<Arc<State>>;
    Router::new()
        .route(
            "/api/incident-agent/policy",
            get(|AxState(s): S, a: Auth| async move { list_policy(&s, &(&a).into()).map(Json) }),
        )
        .route(
            "/api/incident-agent/policy/:group",
            put(|AxState(s): S, a: Auth, Path(g): Path<String>, Json(b): Json<PolicyBody>| async move {
                put_policy(&s, &(&a).into(), &g, &b).map(Json)
            })
            .delete(|AxState(s): S, a: Auth, Path(g): Path<String>| async move {
                delete_policy(&s, &(&a).into(), &g).map(Json)
            }),
        )
        .route(
            "/api/incident-agent/guide",
            get(|AxState(s): S, a: Auth| async move { list_guide(&s, &(&a).into()).map(Json) }),
        )
        .route(
            "/api/incident-agent/guide/:scope",
            put(|AxState(s): S, a: Auth, Path(sc): Path<String>, Json(b): Json<GuideBody>| async move {
                put_guide(&s, &(&a).into(), &sc, &b).map(Json)
            }),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn db() -> Connection {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(SCHEMA).unwrap();
        db
    }

    #[test]
    fn saving_execution_rules_needs_incident_policy_a_chosen_run_as_and_the_current_version() {
        init_for_test();
        let s = State::for_test();
        s.store.add_mcp_token("responder9", &crate::auth::token_hash("r9"), "ai-responder", "boss", 0).unwrap();
        let admin = Principal::for_test(&s, "boss", "admin", false);
        let viewer = Principal::for_test(&s, "vee", "viewer", false);
        let body = |run_as: &str, stage: Stage, version: i64| PolicyBody {
            policy: Policy { run_as: run_as.into(), stage, quiet_hours: "22:00-06:00".into(), ..Default::default() },
            version,
        };
        assert!(put_policy(&s, &viewer, "*", &body("", Stage::Propose, 0)).is_err(), "needs incident.policy");
        assert!(put_policy(&s, &admin, "no-such-group", &body("", Stage::Propose, 0)).is_err());
        assert!(put_policy(&s, &admin, "*", &body("mcp:nope", Stage::Propose, 0)).is_err(), "an unknown token");
        let mut bad = body("", Stage::Propose, 0);
        bad.policy.quiet_hours = "late".into();
        assert!(put_policy(&s, &admin, "*", &bad).is_err());
        let st = STORE.get().unwrap();
        let before = policy_row(&st.db.lock().unwrap(), "*").map(|(_, v)| v).unwrap_or(0);
        let v = put_policy(&s, &admin, "*", &body("responder9", Stage::Investigate, before)).unwrap();
        assert_eq!(v["policy"]["run_as"], "mcp:responder9", "a bare token name gets mcp:");
        assert!(put_policy(&s, &admin, "*", &body("responder9", Stage::Propose, before)).is_err(), "a stale version");
        let (p, from) = policy_for(&st.db.lock().unwrap(), "anything");
        assert_eq!((p.stage, from.as_str()), (Stage::Investigate, "*"));
        let looker = Principal::for_test(&s, "ai", "ai-operator", false);
        let list = list_policy(&s, &looker).unwrap();
        assert_eq!(list["rows"][0]["group"], "*");
        assert_eq!(list["can_edit"], false);
        // The hard guide saves per scope with the same version rule.
        let g =
            GuideBody { guide: HardGuide { plan_scope: Some(PlanScope::Remediate), ..Default::default() }, version: 0 };
        assert!(put_guide(&s, &admin, "team:x", &g).is_err());
        let cur: i64 = st
            .db
            .lock()
            .unwrap()
            .query_row("SELECT COALESCE(MAX(version),0) FROM incident_guide WHERE scope='group:test-g9'", [], |r| {
                r.get(0)
            })
            .unwrap();
        put_guide(&s, &admin, "group:test-g9", &GuideBody { version: cur, ..g }).unwrap();
        assert_eq!(guide_for(&st.db.lock().unwrap(), "test-g9", "").plan_scope, Some(PlanScope::Remediate));
        st.db.lock().unwrap().execute("DELETE FROM incident_policy", []).unwrap();
    }

    #[test]
    fn quiet_hours_read_and_may_cross_midnight() {
        assert_eq!(parse_quiet_hours(""), Ok(None));
        let w = parse_quiet_hours("22:00-06:30").unwrap();
        assert_eq!(w, Some((22 * 60, 6 * 60 + 30)));
        assert!(in_quiet_hours(w, 23 * 60) && in_quiet_hours(w, 60) && !in_quiet_hours(w, 12 * 60));
        let day = parse_quiet_hours("09:00-17:00").unwrap();
        assert!(in_quiet_hours(day, 10 * 60) && !in_quiet_hours(day, 18 * 60));
        assert!(
            parse_quiet_hours("25:00-01:00").is_err()
                && parse_quiet_hours("09:00-09:00").is_err()
                && parse_quiet_hours("9").is_err()
        );
    }

    #[test]
    fn a_group_uses_its_own_rules_else_the_default_row_else_shadow() {
        let db = db();
        assert_eq!(policy_for(&db, "web"), (Policy::default(), "built-in".into()));
        let put = |g: &str, stage: Stage| {
            let p = Policy { stage, ..Default::default() };
            db.execute(
                "INSERT OR REPLACE INTO incident_policy (action_group, spec) VALUES (?1,?2)",
                params![g, serde_json::to_string(&p).unwrap()],
            )
            .unwrap();
        };
        put("*", Stage::Investigate);
        assert_eq!(policy_for(&db, "web").0.stage, Stage::Investigate);
        assert_eq!(policy_for(&db, "web").1, "*");
        put("web", Stage::Propose);
        assert_eq!(policy_for(&db, "web"), (Policy { stage: Stage::Propose, ..Default::default() }, "web".into()));
        assert_eq!(policy_for(&db, "").0.stage, Stage::Investigate, "hosts outside any group use the default");
        assert!(
            Stage::Autonomous > Stage::Propose
                && Stage::Propose > Stage::Investigate
                && Stage::Investigate > Stage::Shadow
        );
    }

    #[test]
    fn the_run_as_is_the_groups_own_else_the_default_rows() {
        let db = db();
        let put = |g: &str, run_as: &str| {
            let p = Policy { run_as: run_as.into(), ..Default::default() };
            db.execute(
                "INSERT OR REPLACE INTO incident_policy (action_group, spec) VALUES (?1,?2)",
                params![g, serde_json::to_string(&p).unwrap()],
            )
            .unwrap();
        };
        assert_eq!(run_as_for(&db, "web"), "", "no execution rules: nobody");
        put("*", "agent_default");
        assert_eq!(run_as_for(&db, "web"), "mcp:agent_default");
        assert_eq!(run_as_for(&db, ""), "mcp:agent_default", "no group: the default row");
        put("web", "");
        assert_eq!(run_as_for(&db, "web"), "mcp:agent_default", "a group row without a Run as takes the default row's");
        put("web", "mcp:web_responder");
        assert_eq!(run_as_for(&db, "web"), "mcp:web_responder");
        assert_eq!(run_as_for(&db, "db"), "mcp:agent_default");
    }

    #[test]
    fn open_defaults_to_warning_and_one_alert_and_a_narrower_scope_may_change_one_of_the_two() {
        let db = db();
        let open = |g: &str, s: &str| guide_for(&db, g, s).open.unwrap();
        assert_eq!(open("web", "hook"), OpenRule { at_least: Some(Severity::Warning), count: Some(1) });
        let put = |scope: &str, o: OpenRule| {
            let g = HardGuide { open: Some(o), ..Default::default() };
            db.execute(
                "INSERT OR REPLACE INTO incident_guide (scope, spec) VALUES (?1,?2)",
                params![scope, serde_json::to_string(&g).unwrap()],
            )
            .unwrap();
        };
        put("global", OpenRule { at_least: None, count: Some(3) });
        put("source:hook", OpenRule { at_least: Some(Severity::Critical), count: None });
        assert_eq!(open("web", "hook"), OpenRule { at_least: Some(Severity::Critical), count: Some(3) });
        assert_eq!(open("web", "other"), OpenRule { at_least: Some(Severity::Warning), count: Some(3) });
    }

    #[test]
    fn the_hard_guide_starts_from_the_defaults_and_the_narrower_scope_wins_field_by_field() {
        let db = db();
        let g = guide_for(&db, "web", "hook");
        assert_eq!(g.plan_scope, Some(PlanScope::VerifyOnly), "every group starts verify_only");
        assert_eq!(g.drop.as_ref().unwrap().severity_floor, Some(Severity::Minor));
        let put = |scope: &str, g: HardGuide| {
            db.execute(
                "INSERT OR REPLACE INTO incident_guide (scope, spec) VALUES (?1,?2)",
                params![scope, serde_json::to_string(&g).unwrap()],
            )
            .unwrap();
        };
        put(
            "global",
            HardGuide {
                no_action: Some(NoAction { hosts: vec!["db-primary".into()], services: vec![] }),
                ..Default::default()
            },
        );
        put("group:web", HardGuide { plan_scope: Some(PlanScope::Remediate), ..Default::default() });
        put(
            "source:hook",
            HardGuide {
                drop: Some(DropRules { names: vec!["Test*".into()], ..Default::default() }),
                ..Default::default()
            },
        );
        let g = guide_for(&db, "web", "hook");
        assert_eq!(g.plan_scope, Some(PlanScope::Remediate), "the group's");
        assert_eq!(g.no_action.unwrap().hosts, ["db-primary"], "the global's");
        assert_eq!(g.drop.as_ref().unwrap().names, ["Test*"], "the source's replaces the whole drop list");
        assert_eq!(g.drop.unwrap().severity_floor, None);
        assert_eq!(guide_for(&db, "db", "other").plan_scope, Some(PlanScope::VerifyOnly));
    }

    #[test]
    fn drop_rules_match_sources_names_labels_and_the_severity_floor() {
        let a = |source: &str, name: &str, sev: Severity, labels: &[(&str, &str)]| Alert {
            source: source.into(),
            name: name.into(),
            severity: sev,
            labels: labels.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
            ..Default::default()
        };
        let d = DropRules {
            sources: vec!["noisy".into()],
            names: vec!["Test*".into(), "*heartbeat".into()],
            labels: [("env".to_string(), "dev".to_string())].into(),
            severity_floor: Some(Severity::Warning),
            flap_min: None,
        };
        assert!(drop_reason(&d, &a("NOISY", "x", Severity::Critical, &[])).is_some());
        assert!(drop_reason(&d, &a("s", "test disk", Severity::Critical, &[])).is_some());
        assert!(drop_reason(&d, &a("s", "db heartbeat", Severity::Critical, &[])).is_some());
        assert!(drop_reason(&d, &a("s", "disk", Severity::Critical, &[("env", "dev")])).is_some());
        assert!(drop_reason(&d, &a("s", "disk", Severity::Minor, &[])).is_some(), "below the floor");
        assert_eq!(drop_reason(&d, &a("s", "disk test", Severity::Major, &[("env", "prod")])), None);
        assert!(
            name_matches("a*c", "abc")
                && name_matches("*", "x")
                && !name_matches("a*c", "abd")
                && name_matches("ab", "AB")
        );
    }
}
