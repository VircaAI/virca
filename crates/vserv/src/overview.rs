// SPDX-License-Identifier: AGPL-3.0-only

//! `GET /api/overview`: one call for the Overview screen - what is set up, what runs, and what is
//! waiting for the person looking.

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::extract::State as AxState;
use axum::routing::get;
use axum::{Json, Router};
use serde_json::{json, Value};
use virca_proto::now_ms;

use crate::api::{ApiResult, Auth};
use crate::api_ops::Principal;
use crate::registry::State;

const DAY_MS: i64 = 86_400_000;

pub fn overview(s: &State, p: &Principal) -> ApiResult<Value> {
    p.need("view")?;
    let now = now_ms();

    let hosts = s.store.list()?;
    let accepted: Vec<_> = hosts.iter().filter(|h| h.state == "accepted").collect();
    let active = accepted.iter().filter(|h| s.is_active(h, now)).count();
    let lib_issues = accepted.iter().filter(|h| !h.lib_state.is_empty() && h.lib_state != "ok").count();
    let mismatch = accepted.iter().filter(|h| !crate::groups::host_matches(s, h)).count();

    let groups = s.store.groups()?;
    let files = s.store.function_files()?;
    let deployed: std::collections::BTreeSet<String> =
        s.store.deployments(None, None)?.into_iter().map(|d| d.name).collect();
    let books = s.store.books("book")?;
    let flows = s.store.books("flow")?;
    let reviewed_flows =
        flows.iter().filter(|f| s.store.flow_review(&f.name, &f.sha256).ok().flatten().is_some()).count();

    // Counted in the database: a busy day can have far more runs than any list we would load.
    let runs_24h: BTreeMap<String, i64> = s.store.execution_status_counts(now - DAY_MS)?.into_iter().collect();
    let flow_runs_24h = s.store.flow_run_count(now - DAY_MS)?;
    let execs = s.store.executions(None, 8)?;
    let recent: Vec<Value> = execs
        .iter()
        .take(8)
        .map(|e| json!({"br_exid": e.br_exid, "book": e.book, "hostname": e.hostname, "status": e.status, "requester": e.requester, "created_ms": e.created_ms}))
        .collect();

    let approvals_for_me = crate::approval::list(s, p, true, true)?["approvals"].as_array().map(Vec::len).unwrap_or(0);
    let deploys_for_me =
        crate::requests::list_deploy_requests(s, p, "pending")?["requests"].as_array().map(Vec::len).unwrap_or(0);
    let fr = s.store.function_requests()?;
    let open_function_requests = fr.iter().filter(|f| matches!(f.status.as_str(), "open" | "claimed")).count();
    let fulfilled_function_requests = fr.iter().filter(|f| f.status == "fulfilled").count();

    let users = s.store.users()?;
    let live_users: Vec<_> = users.iter().filter(|u| u.live(now)).collect();
    let tokens = s.store.mcp_tokens()?;
    let live_tokens: Vec<_> = tokens.iter().filter(|t| s.store.token_live(t, now)).collect();

    Ok(json!({
        "hosts": {"total": hosts.len(), "accepted": accepted.len(), "active": active,
                  "pending": hosts.iter().filter(|h| h.state == "pending").count(),
                  "lib_issues": lib_issues, "os_mismatch": mismatch},
        "groups": {"total": groups.len(), "described": groups.iter().filter(|g| !g.description.is_empty() || !g.tags.is_empty()).count()},
        "functions": {"files": files.len(), "deployed": deployed.len(),
                      "in_review": files.iter().filter(|f| f.state == "review").count()},
        "books": books.len(),
        "flows": {"total": flows.len(), "reviewed": reviewed_flows},
        "runs_24h": runs_24h,
        "flow_runs_24h": flow_runs_24h,
        "recent_runs": recent,
        "waiting": {"approvals_for_me": approvals_for_me,
                    "flow_reviews_for_me": crate::flow_reviews::count_for(s, p), "deploy_requests_for_me": deploys_for_me,
                    "open_function_requests": open_function_requests, "fulfilled_function_requests": fulfilled_function_requests},
        "people": {"users": live_users.len(),
                   "supervisors": live_users.iter().filter(|u| has_role(&u.role, "supervisor")).count(),
                   "ai_tokens": live_tokens.len(),
                   "ai_operator_tokens": live_tokens.iter().filter(|t| has_role(&t.role, "operator")).count(),
                   "ai_supervisor_tokens": live_tokens.iter().filter(|t| has_role(&t.role, "supervisor") || has_role(&t.role, "ai-supervisor")).count()},
        "ai_configured": crate::llm::configured(s),
        "ai_enabled": crate::ai::profiles::ai_enabled(s),
        "run_limit": crate::approval::limit_text(crate::limits::effective(s, &p.perms.roles, &[]).run),
        "me": {"name": p.display_name(), "role": p.role, "permissions": p.perms.set},
    }))
}

fn has_role(roles: &str, r: &str) -> bool {
    crate::perms::split_roles(roles).iter().any(|x| x == r)
}

type S = AxState<Arc<State>>;

pub fn routes() -> Router<Arc<State>> {
    Router::new()
        .route("/api/overview", get(|AxState(s): S, a: Auth| async move { overview(&s, &(&a).into()).map(Json) }))
}
