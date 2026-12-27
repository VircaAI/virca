// SPDX-License-Identifier: AGPL-3.0-only

//! Approval of incident rule actions that run as a Run-as token (`ai` and `flow`), as for AI
//! schedules: an action whose Run-as role runs anything without approval needs a person's approval
//! once, bound to the SHA-256 of (kind, rule, guide or flow name, run_as, flow params) and to that
//! role's run limit on the action's target groups (a flow's hosts params; an AI action has none, so
//! the role default). Saving rules asks for it; changing the guide, flow, params or run_as, or the
//! limit rising above the approved one, asks again. A lowered limit keeps the approval (the cap
//! simply shrinks). Until it is approved the action fails with a clear reason; afterwards its runs
//! up to the limit start without a per-run approval (recorded as `run.no_approval`), and runs above
//! it are refused.

use super::*;

/// One rule action that acts as a Run-as token: what approvals are bound to.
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

/// The hash an approval is bound to.
pub(crate) fn action_sha256(rule: &str, a: &Act) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    for part in [a.kind, rule, &a.subject, &a.run_as] {
        h.update(part.as_bytes());
        h.update(b"\0");
    }
    // Params (for example the hosts a flow touches) are part of what was approved. A BTreeMap
    // serializes with sorted keys; none adds nothing, so actions without params keep their hash.
    if !a.params.is_empty() {
        h.update(serde_json::to_string(&a.params).unwrap_or_default().as_bytes());
        h.update(b"\0");
    }
    hex::encode(h.finalize())
}

/// The action's target groups: a flow action's hosts params; none for an AI action.
fn groups(s: &State, a: &Act) -> Vec<String> {
    if a.kind != "flow" {
        return vec![];
    }
    let hosts: Vec<String> = a.params.values().flat_map(|v| v.split(',').map(|x| x.trim().to_string())).collect();
    crate::limits::groups_of_hosts(s, &hosts).into_iter().filter(|g| !g.is_empty()).collect()
}

/// The Run-as role's run limit on the action's groups, read now (`None`: it runs nothing without approval).
pub(crate) fn run_max(s: &State, a: &Act) -> Option<actionbook::Severity> {
    crate::schedules::role_run_max(s, &a.run_as, &groups(s, a))
}

/// Whether the action needs a person's approval once: its Run-as role runs something without approval.
pub(crate) fn needs_approval(s: &State, a: &Act) -> bool {
    run_max(s, a).is_some()
}

/// The highest run ceiling approved for this rule and hash, if any.
pub(crate) fn approved_max(db: &Connection, rule: &str, sha: &str) -> Option<actionbook::Severity> {
    let mut q = db
        .prepare("SELECT run_max FROM incident_action_approval WHERE rule=?1 AND sha256=?2 AND status='approved'")
        .ok()?;
    let rows = q.query_map(params![rule, sha], |r| r.get::<_, String>(0)).ok()?;
    rows.flatten().filter_map(|v| actionbook::Severity::parse(&v)).max()
}

/// Approved for `max`: an approval at or above that ceiling exists.
pub(crate) fn approved(db: &Connection, rule: &str, sha: &str, max: actionbook::Severity) -> bool {
    approved_max(db, rule, sha).is_some_and(|m| m >= max)
}

/// Why the action may not run yet ("waiting for approval" / "approval_expired"), or None.
pub(crate) fn missing(s: &State, db: &Connection, rule: &str, a: &Act) -> Option<String> {
    if !needs_approval(s, a) {
        return None;
    }
    let max = run_max(s, a)?;
    let what = if a.kind == "ai" { "AI action".to_string() } else { format!("flow {}", a.subject) };
    match approved_max(db, rule, &action_sha256(rule, a)) {
        Some(m) if m >= max => None,
        Some(m) => Some(format!(
            "approval_expired: the run limit of the Run-as role rose to {} (approved up to {}); a person approves it again on the Approvals screen",
            max.as_str(),
            m.as_str()
        )),
        None => Some(format!(
            "waiting for approval: the {what} of rule {rule} may run up to {} without a per-run approval (its Run-as role's run limit); a person approves it once on the Approvals screen",
            max.as_str()
        )),
    }
}

/// After rules are saved: checks each AI action's Run-as for `p` and asks for the approvals that
/// are missing. Returns the actions waiting for one.
pub(crate) fn check_actions(s: &State, p: &Principal, parsed: &[rules::Rule]) -> ApiResult<()> {
    for r in parsed {
        for a in Act::of_rule(r) {
            if !a.run_as.is_empty() {
                crate::schedules::check_run_as(s, p, &a.run_as)
                    .map_err(|e| err(e.0, format!("{}: {}", r.name, e.1)))?;
            }
        }
    }
    Ok(())
}

pub(crate) fn request_missing(s: &State, db: &Connection, p: &Principal, parsed: &[rules::Rule]) -> Vec<Value> {
    let now = now_ms();
    let mut out = Vec::new();
    for r in parsed {
        for a in Act::of_rule(r) {
            if !needs_approval(s, &a) {
                continue;
            }
            let Some(max) = run_max(s, &a) else { continue };
            let sha = action_sha256(&r.name, &a);
            if approved(db, &r.name, &sha, max) {
                continue;
            }
            if crate::schedules::within_registrar(s, p, max, &groups(s, &a)) {
                // Within the rule editor's own level: approved at registration, bound to that level.
                let _ = db.execute(
                    "INSERT OR REPLACE INTO incident_action_approval
                       (rule, sha256, kind, subject, run_as, run_max, status, requested_by, requested_ms, decided_by, decided_ms, note)
                     VALUES (?1,?2,?3,?4,?5,?6,'approved',?7,?8,?7,?8,'within the editor''s level (at registration)')",
                    params![r.name, sha, a.kind, a.subject, a.run_as, max.as_str(), p.who(), now],
                );
                s.store.audit(
                    &p.who(),
                    "incident.action.approved",
                    &r.name,
                    &format!(
                        "{} {} as {} up to {} within the editor's level (at registration)",
                        a.kind,
                        a.subject,
                        a.run_as,
                        max.as_str()
                    ),
                    now,
                );
                continue;
            }
            let _ = db.execute(
                "INSERT OR IGNORE INTO incident_action_approval
                   (rule, sha256, kind, subject, run_as, run_max, status, requested_by, requested_ms)
                 VALUES (?1,?2,?3,?4,?5,?6,'pending',?7,?8)",
                params![r.name, sha, a.kind, a.subject, a.run_as, max.as_str(), p.who(), now],
            );
            out.push(json!({"rule": r.name, "kind": a.kind, "subject": a.subject, "run_max": max.as_str(), "run_as": a.run_as}));
        }
    }
    out
}

fn row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Value> {
    Ok(json!({
        "id": r.get::<_, i64>(0)?, "rule": r.get::<_, String>(1)?, "sha256": r.get::<_, String>(2)?,
        "kind": r.get::<_, String>(3)?, "subject": r.get::<_, String>(4)?, "run_as": r.get::<_, String>(5)?,
        "run_max": r.get::<_, String>(6)?, "status": r.get::<_, String>(7)?, "requested_by": r.get::<_, String>(8)?,
        "requested_ms": r.get::<_, i64>(9)?, "decided_by": r.get::<_, String>(10)?, "decided_ms": r.get::<_, i64>(11)?,
        "note": r.get::<_, String>(12)?,
    }))
}

const COLS: &str =
    "id, rule, sha256, kind, subject, run_as, run_max, status, requested_by, requested_ms, decided_by, decided_ms, note";

/// `GET /api/incident-action-approvals`: pending ones first, then the last decided.
pub(crate) fn list(p: &Principal) -> ApiResult<Value> {
    p.need("incident.view")?;
    let st = store()?;
    let db = st.db.lock().unwrap();
    let mut q = db
        .prepare(&format!(
            "SELECT {COLS} FROM incident_action_approval ORDER BY status='pending' DESC, id DESC LIMIT 100"
        ))
        .map_err(db_err)?;
    let rows = q
        .query_map([], row)
        .map_err(db_err)?
        .flatten()
        .map(|mut v| {
            v["can_decide"] = json!(v["status"] == "pending" && may_decide(p, &v));
            v
        })
        .collect::<Vec<_>>();
    Ok(json!({"approvals": rows}))
}

/// Whether `p` may decide this approval: a person with `run.approve` up to its severity, their own
/// request only with `self.decide`.
fn may_decide(p: &Principal, a: &Value) -> bool {
    let cap = actionbook::Severity::parse(a["run_max"].as_str().unwrap_or("")).unwrap_or_default();
    !p.model_driven()
        && p.perms.may_decide("run.approve", cap)
        && (a["requested_by"] != p.who().as_str() || p.has("self.decide"))
}

/// `POST /api/incident-action-approvals/:id/decide`: a person with `run.approve` up to the cap decides;
/// their own request only with `self.decide`.
pub(crate) fn decide(s: &State, p: &Principal, id: i64, approve: bool, note: &str) -> ApiResult<Value> {
    if p.model_driven() {
        return Err(err(StatusCode::FORBIDDEN, "an incident rule action is approved by a person in the Web UI"));
    }
    let st = store()?;
    let db = st.db.lock().unwrap();
    let cur = db
        .query_row(&format!("SELECT {COLS} FROM incident_action_approval WHERE id=?1"), [id], row)
        .optional()
        .map_err(db_err)?
        .ok_or_else(|| err(StatusCode::NOT_FOUND, format!("no approval {id}")))?;
    if cur["status"] != "pending" {
        return Err(err(StatusCode::CONFLICT, format!("already {}", cur["status"].as_str().unwrap_or(""))));
    }
    let cap = actionbook::Severity::parse(cur["run_max"].as_str().unwrap_or("")).unwrap_or_default();
    if !p.perms.may_decide("run.approve", cap) {
        return Err(err(StatusCode::FORBIDDEN, format!("deciding needs run.approve up to {}", cap.as_str())));
    }
    if cur["requested_by"] == p.who().as_str() && !p.has("self.decide") {
        return Err(err(StatusCode::FORBIDDEN, "your own request needs self.decide"));
    }
    let status = if approve { "approved" } else { "rejected" };
    db.execute(
        "UPDATE incident_action_approval SET status=?2, decided_by=?3, decided_ms=?4, note=?5 WHERE id=?1",
        params![id, status, p.who(), now_ms(), note.trim()],
    )
    .map_err(db_err)?;
    drop(db);
    let rule = cur["rule"].as_str().unwrap_or("");
    s.store.audit(
        &p.who(),
        &format!("incident.action.{status}"),
        rule,
        &format!(
            "{} as {} up to {}",
            cur["kind"].as_str().unwrap_or(""),
            cur["run_as"].as_str().unwrap_or(""),
            cap.as_str()
        ),
        now_ms(),
    );
    Ok(json!({"id": id, "status": status}))
}
