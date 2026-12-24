// SPDX-License-Identifier: AGPL-3.0-only

//! Approval of incident AI actions, as for AI schedules: an `ai` action whose Run-as role's run
//! ceiling (`run_max`) is above the no-approval level needs a person's approval once, bound to the
//! SHA-256 of (rule, guide, run_as) and to that ceiling. Saving rules asks for it; changing the
//! guide or run_as, or the role's ceiling rising above the approved one, asks again. A lowered
//! ceiling keeps the approval (the cap simply shrinks). Until it is approved the action fails with a
//! clear reason; afterwards its runs up to the ceiling start without a per-run approval
//! (recorded as `run.no_approval`).

use super::*;

/// The hash an approval is bound to.
pub(crate) fn action_sha256(rule: &str, a: &rules::AiAction) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    for part in [rule, a.guide.trim(), &a.run_as()] {
        h.update(part.as_bytes());
        h.update(b"\0");
    }
    hex::encode(h.finalize())
}

/// The Run-as role's run ceiling, read now (`None`: the role cannot run).
pub(crate) fn run_max(s: &State, a: &rules::AiAction) -> Option<actionbook::Severity> {
    crate::schedules::role_run_max(s, &a.run_as())
}

/// Whether the Run-as role's run ceiling is above the no-approval level.
pub(crate) fn needs_approval(s: &State, a: &rules::AiAction) -> bool {
    run_max(s, a).is_some_and(|m| m > crate::approval::free_max(s))
}

/// The highest run ceiling approved for this rule and hash, if any.
pub(crate) fn approved_max(db: &Connection, rule: &str, sha: &str) -> Option<actionbook::Severity> {
    let mut q = db
        .prepare("SELECT run_max FROM incident_ai_approval WHERE rule=?1 AND sha256=?2 AND status='approved'")
        .ok()?;
    let rows = q.query_map(params![rule, sha], |r| r.get::<_, String>(0)).ok()?;
    rows.flatten().filter_map(|v| actionbook::Severity::parse(&v)).max()
}

/// Approved for `max`: an approval at or above that ceiling exists.
pub(crate) fn approved(db: &Connection, rule: &str, sha: &str, max: actionbook::Severity) -> bool {
    approved_max(db, rule, sha).is_some_and(|m| m >= max)
}

/// After rules are saved: checks each AI action's Run-as for `p` and asks for the approvals that
/// are missing. Returns the actions waiting for one.
pub(crate) fn check_actions(s: &State, p: &Principal, parsed: &[rules::Rule]) -> ApiResult<()> {
    for r in parsed {
        for a in r.actions.iter().filter_map(|a| a.ai_action()) {
            let run_as = a.run_as();
            if !run_as.is_empty() {
                crate::schedules::check_run_as(s, p, &run_as).map_err(|e| err(e.0, format!("{}: {}", r.name, e.1)))?;
            }
        }
    }
    Ok(())
}

pub(crate) fn request_missing(s: &State, db: &Connection, p: &Principal, parsed: &[rules::Rule]) -> Vec<Value> {
    let now = now_ms();
    let mut out = Vec::new();
    for r in parsed {
        for a in r.actions.iter().filter_map(|a| a.ai_action()) {
            if !needs_approval(s, &a) {
                continue;
            }
            let Some(max) = run_max(s, &a) else { continue };
            let sha = action_sha256(&r.name, &a);
            if approved(db, &r.name, &sha, max) {
                continue;
            }
            let _ = db.execute(
                "INSERT OR IGNORE INTO incident_ai_approval
                   (rule, sha256, guide, run_as, run_max, status, requested_by, requested_ms)
                 VALUES (?1,?2,?3,?4,?5,'pending',?6,?7)",
                params![r.name, sha, a.guide.trim(), a.run_as(), max.as_str(), p.who(), now],
            );
            out.push(json!({"rule": r.name, "run_max": max.as_str(), "run_as": a.run_as()}));
        }
    }
    out
}

fn row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Value> {
    Ok(json!({
        "id": r.get::<_, i64>(0)?, "rule": r.get::<_, String>(1)?, "sha256": r.get::<_, String>(2)?,
        "guide": r.get::<_, String>(3)?, "run_as": r.get::<_, String>(4)?, "run_max": r.get::<_, String>(5)?,
        "status": r.get::<_, String>(6)?, "requested_by": r.get::<_, String>(7)?, "requested_ms": r.get::<_, i64>(8)?,
        "decided_by": r.get::<_, String>(9)?, "decided_ms": r.get::<_, i64>(10)?, "note": r.get::<_, String>(11)?,
    }))
}

const COLS: &str =
    "id, rule, sha256, guide, run_as, run_max, status, requested_by, requested_ms, decided_by, decided_ms, note";

/// `GET /api/incident-ai-approvals`: pending ones first, then the last decided.
pub(crate) fn list(p: &Principal) -> ApiResult<Value> {
    p.need("incident.view")?;
    let st = store()?;
    let db = st.db.lock().unwrap();
    let mut q = db
        .prepare(&format!("SELECT {COLS} FROM incident_ai_approval ORDER BY status='pending' DESC, id DESC LIMIT 100"))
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

/// `POST /api/incident-ai-approvals/:id/decide`: a person with `run.approve` up to the cap decides;
/// their own request only with `self.decide`.
pub(crate) fn decide(s: &State, p: &Principal, id: i64, approve: bool, note: &str) -> ApiResult<Value> {
    if p.model_driven() {
        return Err(err(StatusCode::FORBIDDEN, "an incident AI action is approved by a person in the Web UI"));
    }
    let st = store()?;
    let db = st.db.lock().unwrap();
    let cur = db
        .query_row(&format!("SELECT {COLS} FROM incident_ai_approval WHERE id=?1"), [id], row)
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
        "UPDATE incident_ai_approval SET status=?2, decided_by=?3, decided_ms=?4, note=?5 WHERE id=?1",
        params![id, status, p.who(), now_ms(), note.trim()],
    )
    .map_err(db_err)?;
    drop(db);
    let rule = cur["rule"].as_str().unwrap_or("");
    s.store.audit(
        &p.who(),
        &format!("incident.ai_action.{status}"),
        rule,
        &format!("up to {}", cap.as_str()),
        now_ms(),
    );
    Ok(json!({"id": id, "status": status}))
}
