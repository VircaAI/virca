// SPDX-License-Identifier: AGPL-3.0-only

//! Flow review steps: an ActionFlow version cannot run until someone with `flow.review` reviews it
//! (`flow_not_reviewed`). When a valid version that is not reviewed yet is saved, a pending review
//! step is opened with assignees from the approval line for the review decision (the author's upline
//! that holds `flow.review` over the flow's severity, else the default approvers). The AI approver
//! picks it up like a run step when one of its tokens is assigned; the step timeout passes a step on
//! like anyone's, and a review by anyone closes it.

use actionbook::Severity;
use rusqlite::params;
use serde_json::{json, Value};
use virca_proto::now_ms;

use std::sync::Arc;

use axum::extract::{Path, State as AxState};
use axum::routing::get;
use axum::{Json, Router};

use crate::api::{err, ApiResult, Auth};
use crate::api_ops::Principal;
use crate::approvers::{assign_for, Decision};
use crate::registry::State;

pub const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS flow_review_request (
  id           TEXT PRIMARY KEY,           -- fr-<n>
  name         TEXT NOT NULL,
  version      INTEGER NOT NULL,
  sha256       TEXT NOT NULL,
  author       TEXT NOT NULL,
  severity     TEXT NOT NULL,              -- the flow's live severity when opened
  status       TEXT NOT NULL,              -- pending | reviewed | superseded
  assignees    TEXT NOT NULL DEFAULT '[]', -- JSON list of principals
  assign_reason TEXT NOT NULL DEFAULT '',
  created_ms   INTEGER NOT NULL,
  assigned_ms  INTEGER NOT NULL,
  decided_by   TEXT NOT NULL DEFAULT '',
  decided_ms   INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS flow_review_request_status ON flow_review_request(status, name);
";

#[derive(Debug, Clone, serde::Serialize)]
pub struct ReviewRequest {
    pub id: String,
    pub name: String,
    pub version: i64,
    pub sha256: String,
    pub author: String,
    pub severity: String,
    pub status: String,
    pub assignees: Vec<String>,
    pub assign_reason: String,
    pub created_ms: i64,
    pub assigned_ms: i64,
    pub decided_by: String,
    pub decided_ms: i64,
}

const COLS: &str =
    "id, name, version, sha256, author, severity, status, assignees, assign_reason, created_ms, assigned_ms, decided_by, decided_ms";

fn from_row(r: &rusqlite::Row) -> rusqlite::Result<ReviewRequest> {
    Ok(ReviewRequest {
        id: r.get(0)?,
        name: r.get(1)?,
        version: r.get(2)?,
        sha256: r.get(3)?,
        author: r.get(4)?,
        severity: r.get(5)?,
        status: r.get(6)?,
        assignees: serde_json::from_str(&r.get::<_, String>(7)?).unwrap_or_default(),
        assign_reason: r.get(8)?,
        created_ms: r.get(9)?,
        assigned_ms: r.get(10)?,
        decided_by: r.get(11)?,
        decided_ms: r.get(12)?,
    })
}

pub fn find(s: &State, id: &str) -> Option<ReviewRequest> {
    s.store
        .db
        .lock()
        .unwrap()
        .query_row(&format!("SELECT {COLS} FROM flow_review_request WHERE id=?1"), [id], from_row)
        .ok()
}

pub fn pending(s: &State) -> Vec<ReviewRequest> {
    let db = s.store.db.lock().unwrap();
    let Ok(mut st) =
        db.prepare(&format!("SELECT {COLS} FROM flow_review_request WHERE status='pending' ORDER BY created_ms"))
    else {
        return vec![];
    };
    st.query_map([], from_row).map(|it| it.flatten().collect()).unwrap_or_default()
}

/// A flow version was saved: open a review step when it is valid and not reviewed yet (older pending
/// steps of the same flow are superseded), then let the AI approver take it up when it is assigned.
pub fn open(s: &State, name: &str) -> Option<String> {
    let f = s.store.book("flow", name, None).ok().flatten()?;
    let now = now_ms();
    {
        let db = s.store.db.lock().unwrap();
        let _ = db.execute(
            "UPDATE flow_review_request SET status='superseded', decided_ms=?2 WHERE name=?1 AND status='pending' AND sha256 != ?3",
            params![name, now, f.sha256],
        );
    }
    if !f.valid || s.store.flow_review(name, &f.sha256).ok().flatten().is_some() {
        return None;
    }
    if pending(s).iter().any(|r| r.name == name && r.sha256 == f.sha256) {
        return None;
    }
    let sev = crate::flow::live_severity(s, &f).severity();
    let (assignees, why) = assign_for(s, &f.created_by, sev, Decision::Review);
    let id = format!("fr-{}", uuid::Uuid::new_v4());
    s.store
        .db
        .lock()
        .unwrap()
        .execute(
            &format!("INSERT INTO flow_review_request ({COLS}) VALUES (?1,?2,?3,?4,?5,?6,'pending',?7,?8,?9,?9,'',0)"),
            params![
                id,
                name,
                f.version,
                f.sha256,
                f.created_by,
                sev.as_str(),
                serde_json::to_string(&assignees).unwrap_or_default(),
                why,
                now
            ],
        )
        .ok()?;
    s.store.audit(&f.created_by, "flow_review.open", name, &format!("v{} -> {}", f.version, assignees.join(", ")), now);
    crate::ai_approver::notice(s, &id);
    Some(id)
}

/// Passes a pending review step on from `from` to their upline for reviews (or the default
/// approvers); returns the new assignees.
pub fn pass_on(s: &State, id: &str, from: &str, reason: &str, actor: &str) -> Vec<String> {
    let Some(r) = find(s, id) else { return vec![] };
    if r.status != "pending" {
        return vec![];
    }
    let sev = Severity::parse(&r.severity).unwrap_or_default();
    let (mut to, why) = assign_for(s, from, sev, Decision::Review);
    to.retain(|x| x != from && *x != r.author);
    let rest: Vec<String> = r.assignees.iter().filter(|x| *x != from).cloned().collect();
    for x in rest {
        if !to.contains(&x) {
            to.push(x);
        }
    }
    if to.is_empty() {
        s.store.audit(actor, "flow_review.escalate", &r.name, &format!("{reason}; nobody to pass it to"), now_ms());
        return vec![];
    }
    let _ = s.store.db.lock().unwrap().execute(
        "UPDATE flow_review_request SET assignees=?2, assign_reason=?3, assigned_ms=?4 WHERE id=?1",
        params![id, serde_json::to_string(&to).unwrap_or_default(), format!("passed on: {reason} ({why})"), now_ms()],
    );
    s.store.audit(actor, "flow_review.escalate", &r.name, &format!("{from} -> {} ({reason})", to.join(", ")), now_ms());
    crate::ai_approver::notice(s, id);
    to
}

/// Review steps waiting longer than the step timeout pass on, like run steps.
pub fn sweep_timeouts(s: &State, now: i64) -> usize {
    let min = crate::approvers::step_timeout_min(s);
    if min <= 0 {
        return 0;
    }
    let mut n = 0;
    for r in pending(s) {
        if now - r.assigned_ms < min * 60_000 {
            continue;
        }
        if let Some(from) = r.assignees.first() {
            if !pass_on(s, &r.id, from, &format!("no review within {min} min"), "system").is_empty() {
                n += 1;
            }
        }
    }
    n
}

/// The breakdown of the flow version under review.
pub fn breakdown(s: &State, r: &ReviewRequest) -> Value {
    let cat = crate::content::approved_catalog(s).unwrap_or_default();
    crate::breakdown::build(
        &crate::breakdown::Env { src: s, cat: &cat },
        "flow",
        &r.name,
        Some(r.version),
        &json!({}),
        &json!({}),
        &[],
    )
}

/// `GET /api/flow-reviews`: pending review steps with their assignees.
pub fn list(s: &State, p: &Principal) -> ApiResult<Value> {
    p.need("view")?;
    Ok(json!({"reviews": pending(s)}))
}

pub fn get_api(s: &State, p: &Principal, id: &str) -> ApiResult<ReviewRequest> {
    p.need("view")?;
    find(s, id).ok_or_else(|| err(axum::http::StatusCode::NOT_FOUND, "no such review step"))
}

type S = AxState<Arc<State>>;

pub fn routes() -> Router<Arc<State>> {
    Router::new()
        .route("/api/flow-reviews", get(|AxState(s): S, a: Auth| async move { list(&s, &(&a).into()).map(Json) }))
        .route(
            "/api/flow-reviews/:id",
            get(|AxState(s): S, a: Auth, Path(id): Path<String>| async move { get_api(&s, &(&a).into(), &id).map(Json) }),
        )
}
