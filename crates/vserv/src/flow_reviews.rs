// SPDX-License-Identifier: AGPL-3.0-only

//! Flow review steps: an ActionFlow version cannot run until someone with `flow.review` reviews it
//! (`flow_not_reviewed`). When a valid version that is not reviewed yet is saved, a pending review
//! step is opened with assignees from the approver chain for the review decision (the author's upline
//! that holds `flow.review` over the flow's severity, else the default approvers). The AI approver
//! does not take review steps (it decides run approvals only): a step assigned to a token waits for
//! someone to use that token over MCP, or for the step timeout to pass it on. A review by anyone
//! closes it. People see their steps on the Approvals screen
//! (approve = the same review as the flow screen; reject = close the step with a reason, the version
//! stays unreviewed, and the author is told).

use actionbook::Severity;
use rusqlite::params;
use serde_json::{json, Value};
use virca_proto::now_ms;

use std::sync::Arc;

use axum::extract::{Path, Query, State as AxState};
use axum::http::StatusCode;
use axum::routing::{get, post};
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
  status       TEXT NOT NULL,              -- pending | reviewed | rejected | superseded
  assignees    TEXT NOT NULL DEFAULT '[]', -- JSON list of principals
  assign_reason TEXT NOT NULL DEFAULT '',
  created_ms   INTEGER NOT NULL,
  assigned_ms  INTEGER NOT NULL,
  decided_by   TEXT NOT NULL DEFAULT '',
  decided_ms   INTEGER NOT NULL DEFAULT 0,
  note         TEXT NOT NULL DEFAULT ''    -- the reason, when rejected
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
    pub note: String,
}

const COLS: &str =
    "id, name, version, sha256, author, severity, status, assignees, assign_reason, created_ms, assigned_ms, decided_by, decided_ms, note";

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
        note: r.get(13)?,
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
    let (assignees, why) = assign_for(s, &f.created_by, sev, Decision::Review, &[]);
    let id = format!("fr-{}", uuid::Uuid::new_v4());
    s.store
        .db
        .lock()
        .unwrap()
        .execute(
            &format!(
                "INSERT INTO flow_review_request ({COLS}) VALUES (?1,?2,?3,?4,?5,?6,'pending',?7,?8,?9,?9,'',0,'')"
            ),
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
    notify(s, &id);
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
    let (mut to, why) = assign_for(s, from, sev, Decision::Review, &[]);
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
    notify(s, id);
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

/// Whether `p` may decide review step `r` now: an assignee or an assignee's delegate, holding
/// `flow.review` over its severity (the same rule as run steps); its own flow only with
/// `self.decide` (admin, the final approver), as for run approvals.
pub fn may_decide(s: &State, p: &Principal, r: &ReviewRequest) -> bool {
    let who = p.who();
    r.status == "pending"
        && (!p.is_author(&r.author) || p.has("self.decide"))
        && crate::approvers::may_decide_on(
            s,
            &who,
            Severity::parse(&r.severity).unwrap_or_default(),
            &r.assignees,
            Decision::Review,
            &[],
        )
}

/// The highest severity of the functions the flow version uses.
fn max_function_severity(s: &State, r: &ReviewRequest) -> String {
    breakdown(s, r)["summary"]["max_function_severity"].as_str().unwrap_or("normal").to_string()
}

fn row_json(s: &State, p: &Principal, r: &ReviewRequest) -> Value {
    let mut v = serde_json::to_value(r).unwrap_or_default();
    v["max_function_severity"] = json!(max_function_severity(s, r));
    v["ai_approver"] = crate::ai_approver::label(s, &r.id);
    v["can_decide"] = json!(may_decide(s, p, r));
    v["passed_on"] = json!(r.assign_reason.starts_with("passed on:"));
    v
}

#[derive(Debug, serde::Deserialize, Default)]
#[serde(default)]
pub struct ListQ {
    /// Only the steps the viewer may decide.
    pub mine: bool,
}

/// `GET /api/flow-reviews`: pending review steps (`?mine=true`: the ones the viewer may decide).
pub fn list(s: &State, p: &Principal, q: &ListQ) -> ApiResult<Value> {
    p.need("view")?;
    let rows: Vec<Value> =
        pending(s).iter().filter(|r| !q.mine || may_decide(s, p, r)).map(|r| row_json(s, p, r)).collect();
    Ok(json!({"reviews": rows}))
}

/// How many pending review steps `p` may decide (inbox badges).
pub fn count_for(s: &State, p: &Principal) -> usize {
    pending(s).iter().filter(|r| may_decide(s, p, r)).count()
}

/// The last reviewed version of `name` before `version`.
fn last_reviewed(s: &State, name: &str, version: i64) -> Option<crate::repo::Book> {
    s.store
        .book_versions("flow", name)
        .unwrap_or_default()
        .into_iter()
        .filter(|v| v.version < version)
        .find(|v| s.store.flow_review(name, &v.sha256).ok().flatten().is_some())
}

/// What a reviewer needs: the diff against the last reviewed version, the breakdown, and the state
/// of the books and functions the flow uses.
pub fn context(s: &State, r: &ReviewRequest) -> Value {
    let bd = breakdown(s, r);
    let f = s.store.book("flow", &r.name, Some(r.version)).ok().flatten();
    let diff = match (last_reviewed(s, &r.name, r.version), f.as_ref()) {
        (Some(old), Some(cur)) => {
            let o: Vec<&str> = old.content.lines().collect();
            let n: Vec<&str> = cur.content.lines().collect();
            json!({"base_version": old.version,
                   "removed": o.iter().filter(|x| !n.contains(x)).take(200).map(|x| format!("- {x}")).collect::<Vec<_>>(),
                   "added": n.iter().filter(|x| !o.contains(x)).take(200).map(|x| format!("+ {x}")).collect::<Vec<_>>()})
        }
        _ => json!({"base_version": Value::Null, "note": "no earlier reviewed version"}),
    };
    let cat = crate::content::approved_catalog(s).unwrap_or_default();
    let deployed = crate::content::deployed_names(s).unwrap_or_default();
    let mut books = vec![];
    for b in f.as_ref().and_then(|x| actionbook::parse(&x.content).ok()).map(|sc| sc.book_refs()).unwrap_or_default() {
        let bk = s.store.book("book", &b, None).ok().flatten();
        let imports =
            bk.as_ref().and_then(|x| actionbook::parse(&x.content).ok()).map(|sc| sc.imports()).unwrap_or_default();
        books.push(json!({"name": b, "exists": bk.is_some(), "version": bk.as_ref().map(|x| x.version),
                          "valid": bk.as_ref().map(|x| x.valid), "imports_deployed": imports.iter().all(|i| deployed.contains(i))}));
    }
    let functions: Vec<Value> = bd["functions"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .map(|fun| {
            let name = fun["name"].as_str().unwrap_or("");
            let import = cat.get(name).map(|d| d.import.clone()).unwrap_or_default();
            json!({"name": name, "severity": fun["severity"], "approved": cat.get(name).is_some(),
                   "deployed": !import.is_empty() && deployed.contains(&import)})
        })
        .collect();
    json!({"diff": diff, "breakdown": bd, "references": {"books": books, "functions": functions}})
}

/// `GET /api/flow-reviews/:id`: the step, whether the viewer may decide it, and its context.
pub fn get_api(s: &State, p: &Principal, id: &str) -> ApiResult<Value> {
    p.need("view")?;
    let r = find(s, id).ok_or_else(|| err(StatusCode::NOT_FOUND, "no such review step"))?;
    let mut v = row_json(s, p, &r);
    v["context"] = context(s, &r);
    Ok(v)
}

#[derive(Debug, serde::Deserialize, Default)]
#[serde(default)]
pub struct DecideBody {
    pub note: String,
}

/// `POST /api/flow-reviews/:id/approve`: reviews the flow version through the same path as the flow
/// screen (`review_flow`), by an assignee of the step.
pub fn approve(s: &State, p: &Principal, id: &str, note: &str) -> ApiResult<Value> {
    let r = find(s, id).ok_or_else(|| err(StatusCode::NOT_FOUND, "no such review step"))?;
    if r.status != "pending" {
        return Err(err(StatusCode::CONFLICT, format!("this review step is {}", r.status)));
    }
    if !may_decide(s, p, &r) && !p.perms.is_admin() {
        return Err(err(StatusCode::FORBIDDEN, "you are not an assignee of this review step"));
    }
    crate::api_ops::review_flow(s, p, &r.name, &r.sha256, note)
}

/// `POST /api/flow-reviews/:id/reject`: closes the step as rejected with a reason; the flow version
/// stays unreviewed (a new version opens a new step) and the author is told why.
pub fn reject(s: &State, p: &Principal, id: &str, note: &str) -> ApiResult<Value> {
    p.need("flow.review")?;
    let r = find(s, id).ok_or_else(|| err(StatusCode::NOT_FOUND, "no such review step"))?;
    if r.status != "pending" {
        return Err(err(StatusCode::CONFLICT, format!("this review step is {}", r.status)));
    }
    let note = note.trim();
    if note.is_empty() {
        return Err(err(StatusCode::BAD_REQUEST, "a reason is required to reject"));
    }
    let who = p.who();
    let own = p.check_not_self(&r.author)?;
    if !may_decide(s, p, &r) && !p.perms.is_admin() {
        return Err(err(StatusCode::FORBIDDEN, "you are not an assignee of this review step"));
    }
    let n = s.store.db.lock().unwrap().execute(
        "UPDATE flow_review_request SET status='rejected', decided_by=?2, decided_ms=?3, note=?4 WHERE id=?1 AND status='pending'",
        params![id, who, now_ms(), note],
    )?;
    if n == 0 {
        return Err(err(StatusCode::CONFLICT, "this review step was decided meanwhile"));
    }
    s.store.audit(
        &who,
        "flow.review.reject",
        &r.name,
        &format!("v{}{}: {note}", r.version, if own { " self_reviewed" } else { "" }),
        now_ms(),
    );
    notify(s, id);
    Ok(json!({"rejected": true}))
}

/// Tells the people on a pending step (not tokens: the AI approver takes its own) or, when it was
/// rejected, the author.
pub fn notify(s: &State, id: &str) {
    let Some(r) = find(s, id) else { return };
    let (kind, title, people, text) = match r.status.as_str() {
        "pending" => {
            let people: Vec<String> = r.assignees.iter().filter(|x| !x.starts_with("mcp:")).cloned().collect();
            if people.is_empty() {
                return;
            }
            (
                "approval.requested",
                format!("Review needed: ActionFlow {} v{} by {}", r.name, r.version, r.author),
                people,
                String::new(),
            )
        }
        "rejected" => (
            "approval.decided",
            format!("ActionFlow {} v{} review rejected by {}", r.name, r.version, r.decided_by),
            vec![r.author.clone()],
            r.note.clone(),
        ),
        _ => return,
    };
    crate::notify::emit(
        s,
        crate::notify::Event {
            kind: kind.into(),
            title,
            text,
            link: format!("approvals/review/{}", r.id),
            people,
            key: format!("{kind}:{}:{}:{}", r.id, r.status, r.assignees.join(",")),
            ..Default::default()
        },
    );
}

/// The review state of a flow's current version, for the Workflows list and the flow screen.
pub fn state_of(s: &State, f: &crate::repo::Book) -> Value {
    if let Ok(Some(rv)) = s.store.flow_review(&f.name, &f.sha256) {
        let ai = rv.review_by.starts_with("mcp:")
            && s.store.mcp_tokens().ok().is_some_and(|t| {
                t.iter().any(|x| format!("mcp:{}", x.name) == rv.review_by && crate::ai_approver::has_role(&x.role))
            });
        return json!({"state": "reviewed", "by": rv.review_by, "ms": rv.review_ms, "ai_approver": ai});
    }
    let latest = {
        let db = s.store.db.lock().unwrap();
        db.query_row(
            &format!(
                "SELECT {COLS} FROM flow_review_request WHERE name=?1 AND sha256=?2 ORDER BY created_ms DESC LIMIT 1"
            ),
            params![f.name, f.sha256],
            from_row,
        )
        .ok()
    };
    match latest {
        Some(r) if r.status == "rejected" => {
            json!({"state": "rejected", "by": r.decided_by, "ms": r.decided_ms, "reason": r.note, "step": r.id})
        }
        Some(r) if r.status == "pending" => {
            let ai =
                r.assignees.iter().filter_map(|x| x.strip_prefix("mcp:")).find(|t| crate::ai_approver::is_on(s, t));
            let passed = r.assign_reason.starts_with("passed on:");
            json!({"state": if passed { "passed_on" } else { "needs_review" }, "assignees": r.assignees, "ai_approver": ai,
                   "since_ms": r.assigned_ms, "opened_ms": r.created_ms, "reason": if passed { r.assign_reason.clone() } else { String::new() },
                   "step": r.id})
        }
        _ => json!({"state": "needs_review", "assignees": [], "step": Value::Null}),
    }
}

/// Every review step of a flow, newest first (the flow screen's review history).
pub fn history(s: &State, name: &str) -> Vec<ReviewRequest> {
    let db = s.store.db.lock().unwrap();
    let Ok(mut st) =
        db.prepare(&format!("SELECT {COLS} FROM flow_review_request WHERE name=?1 ORDER BY created_ms DESC LIMIT 100"))
    else {
        return vec![];
    };
    st.query_map([name], from_row).map(|it| it.flatten().collect()).unwrap_or_default()
}

type S = AxState<Arc<State>>;

pub fn routes() -> Router<Arc<State>> {
    Router::new()
        .route(
            "/api/flow-reviews",
            get(|AxState(s): S, a: Auth, Query(q): Query<ListQ>| async move { list(&s, &(&a).into(), &q).map(Json) }),
        )
        .route(
            "/api/flow-reviews/:id",
            get(|AxState(s): S, a: Auth, Path(id): Path<String>| async move { get_api(&s, &(&a).into(), &id).map(Json) }),
        )
        .route(
            "/api/flow-reviews/:id/approve",
            post(|AxState(s): S, a: Auth, Path(id): Path<String>, Json(b): Json<DecideBody>| async move {
                approve(&s, &(&a).into(), &id, &b.note).map(Json)
            }),
        )
        .route(
            "/api/flow-reviews/:id/reject",
            post(|AxState(s): S, a: Auth, Path(id): Path<String>, Json(b): Json<DecideBody>| async move {
                reject(&s, &(&a).into(), &id, &b.note).map(Json)
            }),
        )
}
