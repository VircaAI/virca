// SPDX-License-Identifier: AGPL-3.0-only

//! Grouping rules as records (see [`super::rulesets`]): the API, the checks shown before saving
//! (a rule hidden by one above it, rules unused for 30 days, response rules that use a name) and
//! the 7-day replay preview. Seeing them needs `incident.view`; changing them `incident.grouping`.
//! Every change is audited as `incident.grouping.<action>` with old -> new.
//!
//! There is one shared list (built-in sources and grouping across sources; the catch-all is its
//! last rule) and one list per webhook source (`source`): an alert from a webhook source goes to
//! that source's rules first, then its default grouping, then the shared rules.

use virca_incident::grouping::{self as g, Spec};

use super::rulesets::{self, Kind, Refused};
use super::*;

const K: Kind = Kind::Grouping;
const PERM: &str = "incident.grouping";

pub(super) fn refused(e: Refused) -> ApiError {
    match e {
        Refused::NotFound(m) => err(StatusCode::NOT_FOUND, m),
        Refused::Conflict(m) => err(StatusCode::CONFLICT, m),
        Refused::Bad(m) => err(StatusCode::BAD_REQUEST, m),
    }
}

/// A rule as the API takes it: `spec` is YAML text or an object.
#[derive(Debug, Deserialize, Default)]
#[serde(default)]
pub(super) struct RuleBody {
    pub name: String,
    pub spec: Value,
    pub note: String,
    /// The version edited (updates, enable, disable, delete).
    pub version: i64,
    /// New rules: put it above this rule (id) instead of just above the catch-all.
    pub before: Option<i64>,
    /// Rename: also change response rules whose `incident` is the old name.
    pub update_responses: bool,
    /// New rules: the webhook source whose own list it goes in ("" = the shared rules).
    pub source: String,
    /// The 1-based place in its list (push-in: the rules from there move down one). New rules:
    /// instead of `before`; existing ones: moved there after the save. Past the end or at the
    /// catch-all = just above the catch-all.
    pub priority: Option<i64>,
    /// The list's order version the priority was chosen from (checked when given).
    pub order_version: Option<i64>,
}

impl RuleBody {
    /// Where a new rule goes.
    pub(super) fn place(&self) -> rulesets::Place {
        match (self.priority, self.before) {
            (Some(n), _) => rulesets::Place::At(n),
            (None, Some(b)) => rulesets::Place::Before(b),
            _ => rulesets::Place::End,
        }
    }
}

/// `{priority, order_version}`: moves one rule to a place in its list.
#[derive(Debug, Deserialize, Default)]
#[serde(default)]
pub(super) struct MoveBody {
    pub priority: i64,
    pub order_version: i64,
}

/// A stale order version (when one is given) is refused before anything changes.
pub(super) fn check_order(db: &Connection, k: Kind, owner: &str, given: Option<i64>) -> ApiResult<()> {
    match given {
        Some(v) if v != rulesets::order_version_of(db, k, owner) => Err(err(
            StatusCode::CONFLICT,
            format!(
                "the order of the {}s changed meanwhile (now version {}, you had {v}); reload it",
                k.word(),
                rulesets::order_version_of(db, k, owner)
            ),
        )),
        _ => Ok(()),
    }
}

/// After a save with a priority: moves the rule there when it is not there yet.
pub(super) fn move_after_save(
    s: &State,
    p: &Principal,
    k: Kind,
    r: &rulesets::Rule,
    n: i64,
    given: Option<i64>,
) -> ApiResult<()> {
    let (at, version) = {
        let st = store()?;
        let db = st.db.lock().unwrap();
        (rulesets::position(&db, k, r), given.unwrap_or_else(|| rulesets::order_version_of(&db, k, &r.owner)))
    };
    if at != n {
        move_rule(s, p, k, r.id, &MoveBody { priority: n, order_version: version })?;
    }
    Ok(())
}

/// Moves rule `id` (push-in) and audits it with every rule it shifted. Shared by both kinds.
pub(super) fn move_rule(s: &State, p: &Principal, k: Kind, id: i64, b: &MoveBody) -> ApiResult<Value> {
    let st = store()?;
    let (name, from, version, shifts, order) = {
        let db = st.db.lock().unwrap();
        let r = rulesets::get(&db, k, id)
            .map_err(db_err)?
            .ok_or_else(|| err(StatusCode::NOT_FOUND, format!("no such {}", k.word())))?;
        let from = rulesets::position(&db, k, &r);
        let (v, shifts) =
            rulesets::move_to(&db, k, id, b.priority, b.order_version, &p.who(), now_ms()).map_err(refused)?;
        let order: Vec<String> =
            rulesets::list_owner(&db, k, &r.owner).unwrap_or_default().into_iter().map(|x| x.name).collect();
        (r.name, from, v, shifts, order)
    };
    let to = shifts.first().map(|x| x.to).unwrap_or(from);
    if !shifts.is_empty() {
        s.store.audit_change(
            &p.who(),
            &format!("{}.move", k.audit()),
            &name,
            "",
            Some(&format!("priority {from}")),
            &format!("priority {to}; shifted: {}", rulesets::shifts_text(&shifts[1..])),
            false,
            now_ms(),
        );
    }
    Ok(json!({
        "moved": name, "from": from, "priority": to, "order_version": version, "order": order,
        "shifted": shifts.iter().skip(1).map(|x| json!({"name": x.name, "from": x.from, "to": x.to})).collect::<Vec<_>>(),
    }))
}

/// `?source=`: one webhook source's own list ("" or absent = the shared rules).
#[derive(Debug, Deserialize, Default)]
#[serde(default)]
pub(super) struct SourceQuery {
    pub source: String,
}

/// The owner a request names: "" (the shared rules) or a webhook source that exists, with a warning
/// when that source is in incidents mode (its rules wait unused).
pub(super) fn owner_of(db: &Connection, source: &str) -> ApiResult<(String, Vec<String>)> {
    let s = source.trim();
    if s.is_empty() {
        return Ok((String::new(), vec![]));
    }
    let channel: Option<String> = db
        .query_row("SELECT channel FROM event_source WHERE name=?1 AND revoked=0", [s], |r| r.get(0))
        .optional()
        .map_err(db_err)?;
    match channel.as_deref() {
        None => Err(err(StatusCode::NOT_FOUND, format!("no event source {s}"))),
        Some(c) if c != "webhook" => {
            Err(err(StatusCode::BAD_REQUEST, format!("{s} is a built-in source: it is grouped by the shared rules")))
        }
        Some(_) => {
            let mut warn = Vec::new();
            if super::receive_of_source(db, s).mode == virca_incident::adapter::Mode::Incidents {
                warn.push(format!("{s} is in incidents mode: its grouping rules are not used while it stays so"));
            }
            Ok((s.to_string(), warn))
        }
    }
}

/// Reads a spec given as YAML text or as an object.
pub(super) fn yaml_or_object<T: serde::de::DeserializeOwned>(v: &Value, what: &str) -> Result<T, String> {
    match v {
        Value::String(text) => serde_yaml::from_str(text).map_err(|e| format!("{what}: {e}")),
        Value::Null => serde_json::from_value(json!({})).map_err(|e| format!("{what}: {e}")),
        other => serde_json::from_value(other.clone()).map_err(|e| format!("{what}: {e}")),
    }
}

fn spec_value(spec: &Spec) -> Value {
    serde_json::to_value(spec).unwrap_or(Value::Null)
}

fn checked(name: &str, spec: &Value) -> ApiResult<(Spec, Vec<String>)> {
    let spec: Spec = yaml_or_object(spec, "grouping rule").map_err(|e| err(StatusCode::BAD_REQUEST, e))?;
    let warnings = g::validate(name.trim(), &spec).map_err(|e| err(StatusCode::BAD_REQUEST, format!("{name}: {e}")))?;
    Ok((spec, warnings))
}

/// Each enabled rule hidden by an enabled rule above it whose `when` covers its own: (rule id,
/// the one above).
fn shadowed(rules: &[rulesets::Rule]) -> HashMap<i64, String> {
    let specs: Vec<(i64, &str, bool, Option<Spec>)> = rules
        .iter()
        .map(|r| (r.id, r.name.as_str(), r.enabled, serde_json::from_value::<Spec>(r.spec.clone()).ok()))
        .collect();
    let mut out = HashMap::new();
    for (i, (id, _, on, spec)) in specs.iter().enumerate() {
        let (true, Some(low)) = (on, spec) else { continue };
        if let Some((_, above, _, _)) =
            specs[..i].iter().find(|(_, _, on2, up)| *on2 && up.as_ref().is_some_and(|u| u.when.covers(&low.when)))
        {
            out.insert(*id, above.to_string());
        }
    }
    out
}

fn item(
    db: &Connection,
    r: &rulesets::Rule,
    st: Option<&rulesets::Stats>,
    hidden_by: Option<&String>,
    now: i64,
) -> Value {
    let spec: Option<Spec> = serde_json::from_value(r.spec.clone()).ok();
    let stats = st.cloned().unwrap_or_default();
    json!({
        "id": r.id, "name": r.name, "source": r.owner, "priority": r.priority, "enabled": r.enabled, "version": r.version, "note": r.note,
        "catch_all": r.catch_all(), "spec": r.spec, "yaml": rulesets::spec_yaml(rulesets::Kind::Grouping, &r.spec),
        "summary": spec.as_ref().map(|s| s.summary()).unwrap_or_else(|| "(does not read)".into()),
        "stats": stats,
        "shadowed_by": hidden_by,
        // A removal candidate: no alert in 30 days, and old enough to have had the chance.
        "unused_30d": stats.hits_30d == 0 && now - r.created_ms > 30 * 86_400_000,
        "used_by_responses": super::responses::referencing_in(db, &r.name),
        "created_by": r.created_by, "created_ms": r.created_ms, "updated_by": r.updated_by, "updated_ms": r.updated_ms,
    })
}

/// `GET /api/incidents/grouping?source=`: one list (the shared rules, or a webhook source's own) in
/// the order it applies, with counts and checks.
pub(super) fn list(p: &Principal, source: &str) -> ApiResult<Value> {
    p.need("incident.view")?;
    let st = store()?;
    let db = st.db.lock().unwrap();
    let (owner, mut warnings) = owner_of(&db, source)?;
    let now = now_ms();
    let rules = rulesets::list_owner(&db, K, &owner).map_err(db_err)?;
    let stats = rulesets::stats(&db, K, now);
    let hidden = shadowed(&rules);
    let items: Vec<Value> = rules.iter().map(|r| item(&db, r, stats.get(&r.id), hidden.get(&r.id), now)).collect();
    if owner.is_empty() && !rules.iter().any(|r| r.catch_all()) {
        warnings.push("no catch-all rule (when: {}): alerts no rule takes are only recorded".to_string());
    }
    // The shared list says which webhook sources have lists of their own (used before it).
    let owned: BTreeMap<String, i64> = rulesets::owned_counts(&db, K).into_iter().collect();
    Ok(json!({"source": owner, "rules": items, "order_version": rulesets::order_version_of(&db, K, &owner),
              "warnings": warnings, "source_rules": owned}))
}

fn one(id: i64) -> ApiResult<Value> {
    let st = store()?;
    let db = st.db.lock().unwrap();
    let now = now_ms();
    let r = rulesets::get(&db, K, id)
        .map_err(db_err)?
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "no such grouping rule"))?;
    let rules = rulesets::list_owner(&db, K, &r.owner).map_err(db_err)?;
    let stats = rulesets::stats(&db, K, now);
    let hidden = shadowed(&rules);
    let r = &r;
    Ok(item(&db, r, stats.get(&id), hidden.get(&id), now))
}

fn audit(s: &State, p: &Principal, action: &str, name: &str, old: Option<&str>, new: &str) {
    s.store.audit_change(&p.who(), &format!("{}.{action}", K.audit()), name, "", old, new, false, now_ms());
}

fn text(v: &Value) -> String {
    serde_yaml::to_string(v).unwrap_or_else(|_| v.to_string())
}

/// `POST /api/incidents/grouping`: a new rule, just above the catch-all (or above `before`).
pub(super) fn create(s: &State, p: &Principal, b: &RuleBody) -> ApiResult<Value> {
    p.need(PERM)?;
    let name = b.name.trim();
    let (spec, mut warnings) = checked(name, &b.spec)?;
    let st = store()?;
    let r = {
        let db = st.db.lock().unwrap();
        let (owner, w) = owner_of(&db, &b.source)?;
        warnings.extend(w);
        check_order(&db, K, &owner, b.order_version.filter(|_| b.priority.is_some()))?;
        rulesets::create_owned(&db, K, &owner, name, &spec_value(&spec), b.note.trim(), b.place(), &p.who(), now_ms())
            .map_err(refused)?
    };
    audit(s, p, "create", &r.name, None, &text(&r.spec));
    let mut v = one(r.id)?;
    v["warnings"] = json!(warnings);
    Ok(v)
}

/// `PUT /api/incidents/grouping/:id`: a new version. A rename warns about response rules that use
/// the old name, and changes them too with `update_responses`.
pub(super) fn update(s: &State, p: &Principal, id: i64, b: &RuleBody) -> ApiResult<Value> {
    p.need(PERM)?;
    let name = b.name.trim();
    let (spec, mut warnings) = checked(name, &b.spec)?;
    let st = store()?;
    let (old, new) = {
        let db = st.db.lock().unwrap();
        let old = rulesets::get(&db, K, id)
            .map_err(db_err)?
            .ok_or_else(|| err(StatusCode::NOT_FOUND, "no such grouping rule"))?;
        let new = rulesets::update(&db, K, id, b.version, name, &spec_value(&spec), b.note.trim(), &p.who(), now_ms())
            .map_err(refused)?;
        (old, new)
    };
    audit(s, p, "update", &new.name, Some(&text(&old.spec)), &text(&new.spec));
    if let Some(n) = b.priority {
        move_after_save(s, p, K, &new, n, b.order_version)?;
    }
    if old.name != new.name {
        let using = super::responses::referencing(&old.name);
        if b.update_responses {
            for r in super::responses::rename_incident(s, p, &old.name, &new.name)? {
                warnings.push(format!("response rule {r} now uses {}", new.name));
            }
        } else if !using.is_empty() {
            warnings.push(format!(
                "response rules still use the old name {}: {} (they no longer match these incidents)",
                old.name,
                using.join(", ")
            ));
        }
    }
    let mut v = one(id)?;
    v["warnings"] = json!(warnings);
    Ok(v)
}

#[derive(Debug, Deserialize, Default)]
#[serde(default)]
pub(super) struct VersionBody {
    pub version: i64,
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

/// `DELETE /api/incidents/grouping/:id?version=`: never the catch-all. Warns about response rules
/// that use its name.
pub(super) fn delete(s: &State, p: &Principal, id: i64, version: i64) -> ApiResult<Value> {
    p.need(PERM)?;
    let st = store()?;
    let r = {
        let db = st.db.lock().unwrap();
        rulesets::delete(&db, K, id, version, &p.who(), now_ms()).map_err(refused)?
    };
    audit(s, p, "delete", &r.name, Some(&text(&r.spec)), "");
    let using = super::responses::referencing(&r.name);
    let warnings: Vec<String> = if using.is_empty() {
        vec![]
    } else {
        vec![format!("response rules use {}: {} (nothing will match them now)", r.name, using.join(", "))]
    };
    Ok(json!({"deleted": r.name, "warnings": warnings}))
}

#[derive(Debug, Deserialize, Default)]
#[serde(default)]
pub(super) struct OrderBody {
    pub ids: Vec<i64>,
    pub version: i64,
    /// Whose list: "" the shared rules, else a webhook source.
    pub source: String,
}

/// `POST /api/incidents/grouping/:id/move`: one rule to a priority in its own list (push-in).
pub(super) fn move_one(s: &State, p: &Principal, id: i64, b: &MoveBody) -> ApiResult<Value> {
    p.need(PERM)?;
    move_rule(s, p, K, id, b)
}

/// `PUT /api/incidents/grouping/order`: the whole order at once (the catch-all last).
pub(super) fn reorder(s: &State, p: &Principal, b: &OrderBody) -> ApiResult<Value> {
    p.need(PERM)?;
    let st = store()?;
    let (before, after, version, owner) = {
        let db = st.db.lock().unwrap();
        let (owner, _) = owner_of(&db, &b.source)?;
        let names = |db: &Connection| -> Vec<String> {
            rulesets::list_owner(db, K, &owner).unwrap_or_default().into_iter().map(|r| r.name).collect()
        };
        let before = names(&db);
        let (v, _) = rulesets::reorder_owned(&db, K, &owner, &b.ids, b.version, &p.who(), now_ms()).map_err(refused)?;
        (before, names(&db), v, owner)
    };
    let target = if owner.is_empty() { "order".to_string() } else { format!("order of {owner}") };
    audit(s, p, "reorder", &target, Some(&before.join(", ")), &after.join(", "));
    Ok(json!({"order_version": version, "order": after}))
}

pub(super) fn history(p: &Principal, id: i64) -> ApiResult<Value> {
    p.need("incident.view")?;
    let st = store()?;
    let db = st.db.lock().unwrap();
    Ok(json!({"versions": rulesets::versions(&db, K, id).map_err(db_err)?}))
}

/// `POST /api/incidents/grouping/:id/revert/:version`: saves that version's definition again.
pub(super) fn revert(s: &State, p: &Principal, id: i64, to: i64) -> ApiResult<Value> {
    let (cur, (name, spec)) = {
        let st = store()?;
        let db = st.db.lock().unwrap();
        let cur = rulesets::get(&db, K, id)
            .map_err(db_err)?
            .ok_or_else(|| err(StatusCode::NOT_FOUND, "no such grouping rule"))?;
        let old = rulesets::spec_at(&db, K, id, to)
            .map_err(db_err)?
            .ok_or_else(|| err(StatusCode::NOT_FOUND, "no such version"))?;
        (cur, old)
    };
    let b = RuleBody { name, spec, note: format!("revert to v{to}"), version: cur.version, ..Default::default() };
    update(s, p, id, &b)
}

// ---- preview ------------------------------------------------------------------------------------

/// One rule in a preview: a stored one, or one being written.
#[derive(Debug, Clone, Deserialize)]
pub(super) struct Proposed {
    pub name: String,
    #[serde(default)]
    pub spec: Value,
    #[serde(default = "yes")]
    pub enabled: bool,
}

fn yes() -> bool {
    true
}

#[derive(Debug, Deserialize, Default)]
#[serde(default)]
pub(super) struct PreviewBody {
    /// The whole proposed list in order (a reorder, an import); absent: the stored rules.
    pub rules: Option<Vec<Proposed>>,
    /// One rule added or changed (by name) in the stored list, above `before` (a rule name) or
    /// just above the catch-all when new.
    pub candidate: Option<Proposed>,
    pub before: Option<String>,
    /// The candidate at this 1-based priority instead (push-in), to see a move before saving it.
    #[serde(default)]
    pub priority: Option<i64>,
    /// Whose list the proposal is: "" the shared rules, else a webhook source.
    #[serde(default)]
    pub source: String,
}

/// Puts `cand` in `list`: at `priority` (push-in, never below the catch-all), else in its own place
/// (same name), above `before`, or just above the catch-all.
pub(super) fn place_candidate(list: &mut Vec<Proposed>, cand: &Proposed, before: Option<&str>, priority: Option<i64>) {
    let catch_all =
        |r: &Proposed| rulesets::is_catch_all(&yaml_or_object::<Value>(&r.spec, "spec").unwrap_or(Value::Null));
    let name = cand.name.trim();
    if let Some(n) = priority {
        list.retain(|r| r.name.trim() != name);
        let movable = list.iter().filter(|r| !catch_all(r)).count();
        list.insert(((n.max(1) - 1) as usize).min(movable), cand.clone());
        return;
    }
    match list.iter().position(|r| r.name.trim() == name) {
        Some(i) => list[i] = cand.clone(),
        None => {
            let at = before
                .and_then(|n| list.iter().position(|r| r.name == n))
                .or_else(|| list.iter().position(catch_all))
                .unwrap_or(list.len());
            list.insert(at, cand.clone());
        }
    }
}

type Replay = (BTreeMap<String, (u64, u64)>, Vec<Option<String>>, u64);

/// Replays alerts in the order the processor uses: the alert's source's own rules, then its
/// default grouping (named after the source), then the shared rules (the catch-all last). `lists`
/// holds each owner's rules ("" = shared). Per rule (alerts, incidents), which rule took each alert,
/// and how many none took. Incidents follow the sessions and windows of each rule.
fn replay(
    alerts: &[(i64, Alert)],
    lists: &BTreeMap<String, Vec<(String, Spec)>>,
    defaults: &BTreeMap<String, Spec>,
    c: &Conf,
) -> Replay {
    let mut per: BTreeMap<String, (u64, u64)> = lists.values().flatten().map(|(n, _)| (n.clone(), (0, 0))).collect();
    let mut took = Vec::with_capacity(alerts.len());
    let mut none = 0u64;
    let mut sessions: HashMap<(String, String), (i64, i64)> = HashMap::new();
    for (ms, a) in alerts {
        let first = |owner: &str| {
            lists.get(owner).and_then(|l| l.iter().find(|(_, s)| s.matches(a))).map(|(n, s)| (n.clone(), s.clone()))
        };
        let pick = (if a.source.is_empty() { None } else { first(&a.source) })
            .or_else(|| defaults.get(&a.source).map(|s| (a.source.clone(), s.clone())))
            .or_else(|| first(""));
        let Some((name, spec)) = pick else {
            none += 1;
            took.push(None);
            continue;
        };
        let (name, spec) = (&name, &spec);
        let t = spec.time_rule(c.gap_ms(), c.max_ms());
        let key = spec.key(name, a, t, *ms);
        let e = per.entry(name.clone()).or_default();
        e.0 += 1;
        let joined = sessions
            .get(&(name.clone(), key.clone()))
            .is_some_and(|(start, last)| *ms < session_until(t, *start, *last));
        if joined {
            if let Some(x) = sessions.get_mut(&(name.clone(), key)) {
                x.1 = *ms;
            }
        } else {
            e.1 += 1;
            sessions.insert((name.clone(), key), (*ms, *ms));
        }
        took.push(Some(name.clone()));
    }
    (per, took, none)
}

fn read_specs(list: &[Proposed]) -> ApiResult<Vec<(String, Spec)>> {
    let mut out = Vec::new();
    for r in list.iter().filter(|r| r.enabled) {
        let (spec, _) = checked(&r.name, &r.spec)?;
        out.push((r.name.trim().to_string(), spec));
    }
    Ok(out)
}

/// The stored rules as preview lists, by owner ("" = shared).
fn stored(db: &Connection) -> BTreeMap<String, Vec<Proposed>> {
    let mut out: BTreeMap<String, Vec<Proposed>> = BTreeMap::new();
    for r in rulesets::list(db, K).unwrap_or_default() {
        out.entry(r.owner.clone()).or_default().push(Proposed { name: r.name, spec: r.spec, enabled: r.enabled });
    }
    out.entry(String::new()).or_default();
    out
}

fn read_lists(lists: &BTreeMap<String, Vec<Proposed>>) -> ApiResult<BTreeMap<String, Vec<(String, Spec)>>> {
    lists.iter().map(|(o, l)| Ok((o.clone(), read_specs(l)?))).collect()
}

/// `POST /api/incidents/grouping/preview`: the last 7 days of alerts grouped by the stored rules and
/// by the proposed ones (a whole list, or one candidate rule): per rule alerts and incidents, the
/// alerts that would move from one rule to another, and, for a candidate, the rules above it that
/// take alerts it would match.
pub(super) fn preview(p: &Principal, b: &PreviewBody) -> ApiResult<Value> {
    p.need("incident.view")?;
    let st = store()?;
    let c = st.conf.clone();
    let since = now_ms() - 7 * 86_400_000;
    let (alerts, now_lists, defaults, left_out, owner) = {
        let db = st.db.lock().unwrap();
        let (owner, _) = owner_of(&db, &b.source)?;
        let mut q = db
            .prepare("SELECT received_ms, alert FROM alert_item WHERE received_ms >= ?1 ORDER BY id")
            .map_err(db_err)?;
        let alerts: Vec<(i64, Alert)> = q
            .query_map([since], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))
            .map_err(db_err)?
            .flatten()
            .filter_map(|(ms, j)| serde_json::from_str::<Alert>(&j).ok().map(|a| (ms, a)))
            .filter(|(_, a)| a.status != "resolved")
            .collect();
        // Incidents-mode sources skip the grouping rules: their alerts are left out of the replay.
        let mut rcv: BTreeMap<String, super::Receive> = BTreeMap::new();
        for (_, a) in &alerts {
            rcv.entry(a.source.clone()).or_insert_with(|| super::receive_of_source(&db, &a.source));
        }
        let incidents_mode: Vec<String> = rcv
            .iter()
            .filter(|(_, r)| r.mode == virca_incident::adapter::Mode::Incidents)
            .map(|(n, _)| n.clone())
            .collect();
        let before = alerts.len();
        let alerts: Vec<(i64, Alert)> =
            alerts.into_iter().filter(|(_, a)| !incidents_mode.contains(&a.source)).collect();
        let defaults: BTreeMap<String, Spec> = rcv
            .into_iter()
            .filter_map(|(n, r)| {
                r.group_default.map(|g| {
                    let spec = Spec {
                        by: g.by,
                        time: g.time,
                        attrs: [("source".to_string(), n.clone())].into(),
                        ..Default::default()
                    };
                    (n, spec)
                })
            })
            .collect();
        let left_out = json!({"alerts": before - alerts.len(), "sources": incidents_mode});
        (alerts, stored(&db), defaults, left_out, owner)
    };
    let now_list = now_lists.get(&owner).cloned().unwrap_or_default();
    let mut proposed = b.rules.clone().unwrap_or_else(|| now_list.clone());
    if let Some(cand) = &b.candidate {
        place_candidate(&mut proposed, cand, b.before.as_deref(), b.priority);
    }
    let (old_per, old_took, old_none) = replay(&alerts, &read_lists(&now_lists)?, &defaults, &c);
    let new_specs = read_specs(&proposed)?;
    let mut new_lists = read_lists(&now_lists)?;
    new_lists.insert(owner.clone(), new_specs.clone());
    let (new_per, new_took, new_none) = replay(&alerts, &new_lists, &defaults, &c);
    let mut moves: BTreeMap<(String, String), u64> = BTreeMap::new();
    for (a, b) in old_took.iter().zip(&new_took) {
        if a != b {
            let name = |x: &Option<String>| x.clone().unwrap_or_else(|| "(no rule)".into());
            *moves.entry((name(a), name(b))).or_default() += 1;
        }
    }
    let rules: Vec<Value> = new_specs
        .iter()
        .map(|(n, _)| {
            let (alerts_n, inc) = new_per.get(n).copied().unwrap_or_default();
            let (old_a, old_i) = old_per.get(n).copied().unwrap_or_default();
            json!({"name": n, "alerts": alerts_n, "incidents": inc, "alerts_now": old_a, "incidents_now": old_i})
        })
        .collect();
    // For a candidate: what it would match on its own, and which rules above take those alerts.
    let candidate = b.candidate.as_ref().map(|cand| {
        let spec = new_specs.iter().find(|(n, _)| n == cand.name.trim()).map(|(_, s)| s.clone());
        let mut matches = 0u64;
        let mut taken_by: BTreeMap<String, u64> = BTreeMap::new();
        if let Some(spec) = &spec {
            for ((_, a), took) in alerts.iter().zip(&new_took) {
                if spec.matches(a) {
                    matches += 1;
                    if let Some(t) = took.as_ref().filter(|t| *t != cand.name.trim()) {
                        *taken_by.entry(t.clone()).or_default() += 1;
                    }
                }
            }
        }
        json!({"name": cand.name.trim(), "would_match": matches, "taken_by_rules_above": taken_by})
    });
    Ok(json!({
        "days": 7, "alerts": alerts.len(), "rules": rules,
        "moves": moves.into_iter().map(|((from, to), n)| json!({"from": from, "to": to, "alerts": n})).collect::<Vec<_>>(),
        "no_rule": {"now": old_none, "proposed": new_none},
        "candidate": candidate,
        // Incidents-mode sources do not go through grouping rules; their alerts are not replayed.
        "left_out": left_out,
    }))
}

// ---- export / import ----------------------------------------------------------------------------

/// One rule in an export: its record fields and its definition, flat.
fn export_item(r: &rulesets::Rule) -> Value {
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
}

/// `GET /api/incidents/grouping/export?source=`: one list in order, as YAML.
pub(super) fn export(p: &Principal, source: &str) -> ApiResult<Value> {
    p.need("incident.view")?;
    let st = store()?;
    let db = st.db.lock().unwrap();
    let (owner, _) = owner_of(&db, source)?;
    let items: Vec<Value> = rulesets::list_owner(&db, K, &owner).map_err(db_err)?.iter().map(export_item).collect();
    Ok(json!({"yaml": serde_yaml::to_string(&items).unwrap_or_default()}))
}

#[derive(Debug, Deserialize, Default)]
#[serde(default)]
pub(super) struct ImportBody {
    pub yaml: String,
    /// false: only the diff; true: apply it.
    pub apply: bool,
    /// Grouping: whose list it replaces ("" = the shared rules).
    pub source: String,
}

/// Splits an imported item into (name, enabled, note, spec).
pub(super) fn import_item(v: &Value) -> Result<(String, bool, String, Value), String> {
    let mut m = v.as_object().cloned().ok_or("each item is a mapping with a name")?;
    let name = m.remove("name").and_then(|x| x.as_str().map(String::from)).ok_or("each item needs a name")?;
    let enabled = m.remove("enabled").map(|x| x.as_bool().unwrap_or(true)).unwrap_or(true);
    let note = m.remove("note").and_then(|x| x.as_str().map(String::from)).unwrap_or_default();
    Ok((name, enabled, note, Value::Object(m)))
}

/// `POST /api/incidents/grouping/import`: the diff against the stored rules (added, changed,
/// removed, the new order) and, with `apply`, all of it at once.
pub(super) fn import(s: &State, p: &Principal, b: &ImportBody) -> ApiResult<Value> {
    p.need(if b.apply { PERM } else { "incident.view" })?;
    let items: Vec<Value> =
        serde_yaml::from_str(&b.yaml).map_err(|e| err(StatusCode::BAD_REQUEST, format!("import: {e}")))?;
    let mut incoming = Vec::new();
    for v in &items {
        let (name, enabled, note, spec) = import_item(v).map_err(|e| err(StatusCode::BAD_REQUEST, e))?;
        let (spec, _) = checked(&name, &spec)?;
        incoming.push((name, enabled, note, spec_value(&spec)));
    }
    let st = store()?;
    let mut db = st.db.lock().unwrap();
    let (owner, _) = owner_of(&db, &b.source)?;
    let cur = rulesets::list_owner(&db, K, &owner).map_err(db_err)?;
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
    let diff = json!({"added": added, "changed": changed, "removed": removed, "order": order});
    if !b.apply {
        return Ok(json!({"diff": diff, "applied": false}));
    }
    let who = p.who();
    let now = now_ms();
    let tx = db.transaction().map_err(db_err)?;
    for r in &cur {
        if removed.contains(&r.name) {
            rulesets::delete(&tx, K, r.id, r.version, &who, now).map_err(refused)?;
        }
    }
    for (name, enabled, note, spec) in &incoming {
        let found = rulesets::by_name(&tx, K, name).map_err(db_err)?;
        if found.as_ref().is_some_and(|r| r.owner != owner) {
            return Err(err(StatusCode::CONFLICT, format!("{name} is a rule of another list: rename it in the file")));
        }
        let r = match found {
            Some(r) if &r.spec != spec || &r.note != note => {
                rulesets::update(&tx, K, r.id, r.version, name, spec, note, &who, now).map_err(refused)?
            }
            Some(r) => r,
            None => rulesets::create_owned(&tx, K, &owner, name, spec, note, rulesets::Place::End, &who, now)
                .map_err(refused)?,
        };
        if r.enabled != *enabled {
            rulesets::set_enabled(&tx, K, r.id, r.version, *enabled, &who, now).map_err(refused)?;
        }
    }
    let ids: Vec<i64> =
        order.iter().filter_map(|n| rulesets::by_name(&tx, K, n).ok().flatten().map(|r| r.id)).collect();
    let mut ids_all = ids.clone();
    // The catch-all stays last whatever the file says.
    let all = rulesets::list_owner(&tx, K, &owner).map_err(db_err)?;
    if let Some(c) = all.iter().find(|r| r.catch_all()) {
        ids_all.retain(|x| *x != c.id);
        ids_all.push(c.id);
    }
    rulesets::reorder_owned(&tx, K, &owner, &ids_all, rulesets::order_version_of(&tx, K, &owner), &who, now)
        .map_err(refused)?;
    tx.commit().map_err(db_err)?;
    drop(db);
    s.store.audit(&who, &format!("{}.import", K.audit()), "all", &diff.to_string(), now);
    Ok(json!({"diff": diff, "applied": true}))
}

// ---- MCP ----------------------------------------------------------------------------------------

pub(super) fn mcp_tools() -> Vec<Value> {
    let s = json!({"type": "string"});
    let n = json!({"type": "integer"});
    let t = |name: &str, d: &str, props: Value, req: &[&str]| json!({"name": name, "description": d, "inputSchema": {"type": "object", "properties": props, "required": req}});
    vec![
        t("list_grouping", "One list of grouping rules in the order it applies (first match wins): source absent = the shared rules (built-in sources and grouping across sources; the catch-all when: {} last), source = a webhook source's own rules (used for that source's alerts before its default grouping and the shared rules). Each rule: name (= the incident name; unique across lists), enabled, version, summary, definition (when on alert fields incl. action_group, by, time {gap,max}|{window}, title, attrs, open), alerts and incidents in 7 and 30 days, a rule hidden by one above it in the same list, unused rules, response rules using the name; order_version for reorder_grouping; source_rules = how many rules each webhook source owns.", json!({"source": s}), &[]),
        t("propose_grouping", "Check a grouping rule without saving it: validation errors and warnings, and a replay of the last 7 days of alerts with it in place (per rule alerts and incidents, alerts that would move, the rules above that take its alerts). Anyone with incident.view may propose; saving needs incident.grouping. spec: YAML or an object {when, by, time, title, attrs, open}. source: the webhook source whose list it goes in (absent = the shared rules). before: put a new rule above this rule (name) instead of at the end of a source's list or just above the catch-all.", json!({"priority": n, "name": s, "spec": {}, "before": s, "source": s}), &["name", "spec"]),
        t("save_grouping", "Save a grouping rule: a new one in source's list (a webhook source; absent = the shared rules, just above the catch-all), or above before, or at priority (1-based, push-in: the rules from there move down one; past the end = just above the catch-all; order_version from list_grouping is checked when given); or a new version of the rule with this name, wherever it is (version = the version you read; a stale one is refused), moved to priority when given. Put rules for one tool on its source; shared rules are for built-in sources and grouping across sources. Same checks as the Web UI; audited. Needs incident.grouping. Check it with propose_grouping first.", json!({"name": s, "spec": {}, "note": s, "version": n, "before": s, "priority": n, "order_version": n, "enabled": {"type": "boolean"}, "source": s}), &["name", "spec"]),
        t("delete_grouping", "Delete one grouping rule by name: version is the version read with list_grouping (a stale one is refused); source = the webhook source whose list it is in (absent = shared). The shared catch-all cannot be deleted. Before deleting, check used_by_responses in list_grouping: response rules that match the name stop matching (the result warns). Turning a rule off (save_grouping with enabled: false) is the reversible choice; prefer it when unsure. Audited. Needs incident.grouping.", json!({"name": s, "version": n, "source": s}), &["name", "version"]),
        t("move_grouping", "Move one grouping rule to a priority (1 = first) in its own list, push-in: the rules between its old and new place move by one, priorities stay 1, 2, 3, ... Past the end or at the catch-all = just above the catch-all (which never moves). order_version from list_grouping (for that list; a stale one is refused). Returns the rules it shifted. source (optional) must be the rule's list. Needs incident.grouping.", json!({"name": s, "priority": n, "order_version": n, "source": s}), &["name", "priority", "order_version"]),
        t("reorder_grouping", "Set the whole order of one list at once: names lists every rule of it (the shared list keeps the catch-all last); source = the webhook source whose list it is (absent = shared); version is that list's order_version from list_grouping (a stale one is refused). Needs incident.grouping.", json!({"names": {"type": "array", "items": s}, "version": n, "source": s}), &["names", "version"]),
    ]
}

pub(super) fn mcp_call(s: &State, p: &Principal, name: &str, a: &Value) -> ApiResult<Value> {
    let st = |k: &str| a.get(k).and_then(Value::as_str).unwrap_or("").trim().to_string();
    let rule_id = |n: &str| -> ApiResult<Option<rulesets::Rule>> {
        let stt = store()?;
        let db = stt.db.lock().unwrap();
        rulesets::by_name(&db, K, n).map_err(db_err)
    };
    match name {
        "list_grouping" => list(p, &st("source")),
        "delete_grouping" => {
            p.need(PERM)?;
            let n = st("name");
            let source = st("source");
            {
                let stt = store()?;
                let db = stt.db.lock().unwrap();
                owner_of(&db, &source)?;
            }
            let r = rule_id(&n)?.filter(|r| r.owner == source).ok_or_else(|| {
                let list = if source.is_empty() { "the shared rules".to_string() } else { format!("{source}'s rules") };
                err(StatusCode::NOT_FOUND, format!("no grouping rule {n} in {list}"))
            })?;
            delete(s, p, r.id, a.get("version").and_then(Value::as_i64).unwrap_or(0))
        }
        "propose_grouping" => {
            p.need("incident.view")?;
            let spec = a.get("spec").cloned().unwrap_or(Value::Null);
            let checked = checked(&st("name"), &spec);
            let (valid, warnings, error) = match &checked {
                Ok((_, w)) => (true, w.clone(), None),
                Err(e) => (false, vec![], Some(e.1.clone())),
            };
            let preview = if valid {
                let before = Some(st("before")).filter(|x| !x.is_empty());
                Some(preview(
                    p,
                    &PreviewBody {
                        rules: None,
                        candidate: Some(Proposed { name: st("name"), spec, enabled: true }),
                        before,
                        priority: a.get("priority").and_then(Value::as_i64),
                        source: st("source"),
                    },
                )?)
            } else {
                None
            };
            Ok(json!({"valid": valid, "error": error, "warnings": warnings, "preview": preview, "saved": false}))
        }
        "save_grouping" => {
            let before = match st("before") {
                b if b.is_empty() => None,
                b => Some(rule_id(&b)?.ok_or_else(|| err(StatusCode::NOT_FOUND, format!("no grouping rule {b}")))?.id),
            };
            let body = RuleBody {
                name: st("name"),
                spec: a.get("spec").cloned().unwrap_or(Value::Null),
                note: st("note"),
                version: a.get("version").and_then(Value::as_i64).unwrap_or(0),
                before,
                update_responses: false,
                source: st("source"),
                priority: a.get("priority").and_then(Value::as_i64),
                order_version: a.get("order_version").and_then(Value::as_i64),
            };
            let mut v = match rule_id(&body.name)? {
                Some(r) => {
                    if body.version == 0 {
                        return Err(err(
                            StatusCode::CONFLICT,
                            format!(
                                "grouping rule {} exists (version {}): pass version to change it",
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
                    let id = v["id"].as_i64().unwrap_or(0);
                    let w = v["warnings"].clone();
                    v = set_enabled(s, p, id, v["version"].as_i64().unwrap_or(0), on)?;
                    v["warnings"] = w;
                }
            }
            Ok(v)
        }
        "move_grouping" => {
            let n = st("name");
            let r = rule_id(&n)?.ok_or_else(|| err(StatusCode::NOT_FOUND, format!("no grouping rule {n}")))?;
            let source = st("source");
            if !source.is_empty() && r.owner != source {
                return Err(err(StatusCode::BAD_REQUEST, format!("grouping rule {n} is not in {source}'s list")));
            }
            let b = MoveBody {
                priority: a.get("priority").and_then(Value::as_i64).unwrap_or(0),
                order_version: a.get("order_version").and_then(Value::as_i64).unwrap_or(0),
            };
            move_one(s, p, r.id, &b)
        }
        "reorder_grouping" => {
            let names: Vec<String> = a
                .get("names")
                .and_then(Value::as_array)
                .map(|v| v.iter().filter_map(|x| x.as_str().map(String::from)).collect())
                .unwrap_or_default();
            let mut ids = Vec::new();
            for n in &names {
                ids.push(rule_id(n)?.ok_or_else(|| err(StatusCode::NOT_FOUND, format!("no grouping rule {n}")))?.id);
            }
            reorder(
                s,
                p,
                &OrderBody {
                    ids,
                    version: a.get("version").and_then(Value::as_i64).unwrap_or(0),
                    source: st("source"),
                },
            )
        }
        _ => Err(err(StatusCode::NOT_FOUND, format!("unknown tool {name}"))),
    }
}

// ---- routes -------------------------------------------------------------------------------------

type S = AxState<Arc<State>>;

#[derive(Deserialize, Default)]
#[serde(default)]
pub(super) struct VersionQuery {
    pub version: i64,
}

pub(super) fn routes() -> Router<Arc<State>> {
    Router::new()
        .route(
            "/api/incidents/grouping",
            get(|a: Auth, Query(q): Query<SourceQuery>| async move { list(&(&a).into(), &q.source).map(Json) })
                .post(|AxState(s): S, a: Auth, Json(b): Json<RuleBody>| async move { create(&s, &(&a).into(), &b).map(Json) }),
        )
        .route(
            "/api/incidents/grouping/export",
            get(|a: Auth, Query(q): Query<SourceQuery>| async move { export(&(&a).into(), &q.source).map(Json) }),
        )
        .route(
            "/api/incidents/grouping/import",
            post(|AxState(s): S, a: Auth, Json(b): Json<ImportBody>| async move { import(&s, &(&a).into(), &b).map(Json) }),
        )
        .route(
            "/api/incidents/grouping/preview",
            post(|a: Auth, Json(b): Json<PreviewBody>| async move { preview(&(&a).into(), &b).map(Json) }),
        )
        .route(
            "/api/incidents/grouping/order",
            put(|AxState(s): S, a: Auth, Json(b): Json<OrderBody>| async move { reorder(&s, &(&a).into(), &b).map(Json) }),
        )
        .route(
            "/api/incidents/grouping/:id/move",
            post(|AxState(s): S, a: Auth, Path(id): Path<i64>, Json(b): Json<MoveBody>| async move {
                move_one(&s, &(&a).into(), id, &b).map(Json)
            }),
        )
        .route(
            "/api/incidents/grouping/:id",
            get(|a: Auth, Path(id): Path<i64>| async move {
                Principal::from(&a).need("incident.view")?;
                one(id).map(Json)
            })
            .put(|AxState(s): S, a: Auth, Path(id): Path<i64>, Json(b): Json<RuleBody>| async move {
                update(&s, &(&a).into(), id, &b).map(Json)
            })
            .delete(|AxState(s): S, a: Auth, Path(id): Path<i64>, Query(q): Query<VersionQuery>| async move {
                delete(&s, &(&a).into(), id, q.version).map(Json)
            }),
        )
        .route(
            "/api/incidents/grouping/:id/enable",
            post(|AxState(s): S, a: Auth, Path(id): Path<i64>, Json(b): Json<VersionBody>| async move {
                set_enabled(&s, &(&a).into(), id, b.version, true).map(Json)
            }),
        )
        .route(
            "/api/incidents/grouping/:id/disable",
            post(|AxState(s): S, a: Auth, Path(id): Path<i64>, Json(b): Json<VersionBody>| async move {
                set_enabled(&s, &(&a).into(), id, b.version, false).map(Json)
            }),
        )
        .route("/api/incidents/grouping/:id/history", get(|a: Auth, Path(id): Path<i64>| async move { history(&(&a).into(), id).map(Json) }))
        .route(
            "/api/incidents/grouping/:id/revert/:version",
            post(|AxState(s): S, a: Auth, Path((id, v)): Path<(i64, i64)>| async move { revert(&s, &(&a).into(), id, v).map(Json) }),
        )
}
