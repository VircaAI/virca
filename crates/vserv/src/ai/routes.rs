// SPDX-License-Identifier: AGPL-3.0-only
//! AI HTTP API of the Web UI.
//!
//! - **AI settings** (keys, profiles, routes, budgets, the AI switch) are VPILOT's and changed in the
//!   VPILOT console (`/pilot/`, forwarded by [`crate::pilot_host`]); VSERV has no endpoint for them.
//! - Prompts are VSERV's. Web AI chat ([`crate::ai::threads`]) and run traces are VPILOT's, served
//!   through VSERV.

use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Path, State as AxState};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use virca_proto::pilot::method;

use crate::api::{err, ApiResult, Auth};
use crate::api_ops::Principal;
use crate::registry::State;

/// Permissions VPILOT checks for settings calls.
const SETTINGS_PERMS: &[&str] = &["view", "settings.manage"];

/// A run's trace (or eval export): traces are VPILOT's.
pub(crate) async fn trace(s: &State, p: &Principal, id: &str, export: bool) -> ApiResult<Value> {
    let m = if export { method::TRACE_EXPORT } else { method::TRACE_GET };
    // A run's trace is kept by the VPILOT that ran it: ask each until one has it.
    let pool = crate::pilot_host::pool(s).map_err(|e| err(StatusCode::SERVICE_UNAVAILABLE, e))?.clone();
    let names = pool.names();
    if names.len() <= 1 {
        return forward(s, p, m, id, Value::Null).await;
    }
    let caller = vpilot::caller::Principal {
        name: p.who(),
        perms: SETTINGS_PERMS.iter().filter(|x| p.has(x)).map(|x| x.to_string()).collect(),
    };
    let body = serde_json::to_string(&vpilot::wire::Caller { caller, name: id.to_string(), body: Value::Null })
        .unwrap_or_default();
    let mut last = err(StatusCode::NOT_FOUND, format!("no trace {id}"));
    for n in names {
        let Some(Ok(raw)) = pool.call_on(&n, m, body.clone(), Some(Duration::from_secs(30))).await else { continue };
        match serde_json::from_str::<vpilot::wire::Answer>(&raw) {
            Ok(a) if a.status == 200 => return Ok(a.body),
            Ok(a) if a.status != 404 => {
                last = err(StatusCode::from_u16(a.status).unwrap_or(StatusCode::BAD_GATEWAY), a.error)
            }
            _ => {}
        }
    }
    Err(last)
}

/// Sends a settings call to VPILOT for `p`; VPILOT's HTTP status becomes the answer's.
async fn forward(s: &State, p: &Principal, m: &str, name: &str, body: Value) -> ApiResult<Value> {
    let pool = crate::pilot_host::pool(s).map_err(|e| err(StatusCode::SERVICE_UNAVAILABLE, e))?;
    let caller = vpilot::caller::Principal {
        name: p.who(),
        perms: SETTINGS_PERMS.iter().filter(|x| p.has(x)).map(|x| x.to_string()).collect(),
    };
    let req = vpilot::wire::Caller { caller, name: name.to_string(), body };
    let raw = pool
        .call(m, serde_json::to_string(&req).unwrap_or_default(), Some(Duration::from_secs(90)))
        .await
        .map_err(|e| err(StatusCode::SERVICE_UNAVAILABLE, format!("{}: {e}", crate::ai::profiles::AI_UNAVAILABLE)))?;
    let a: vpilot::wire::Answer =
        serde_json::from_str(&raw).map_err(|e| err(StatusCode::BAD_GATEWAY, format!("bad VPILOT answer: {e}")))?;
    if a.status == 200 {
        Ok(a.body)
    } else {
        Err(err(StatusCode::from_u16(a.status).unwrap_or(StatusCode::BAD_GATEWAY), a.error))
    }
}

/// `GET /api/ai/status`: what VSERV's screens show about AI (the switch, which kinds of work can
/// run), from the cached VPILOT summary. Settings themselves are in the VPILOT console.
pub fn status(s: &State, p: &Principal) -> ApiResult<Value> {
    p.need("view")?;
    let info = crate::ai::profiles::info(s);
    let ready = |task: &str| info.as_ref().is_some_and(|i| i.routes.get(task).is_some_and(|r| r.ready));
    Ok(json!({
        "reachable": info.is_some(),
        "ai_enabled": crate::ai::profiles::ai_enabled(s),
        "configured": info.as_ref().is_some_and(|i| i.configured),
        "ask_configured": ready("ask_ticket"),
        "incident_configured": ready("incident_respond"),
        "schedule_configured": ready("schedule"),
    }))
}

pub fn routes() -> Router<Arc<State>> {
    type S = AxState<Arc<State>>;
    Router::new()
        .merge(crate::ai::harness::routes())
        .route("/api/ai/status", get(|AxState(s): S, a: Auth| async move { status(&s, &(&a).into()).map(Json) }))
        .route(
            "/api/ai/prompts",
            get(|AxState(s): S, a: Auth| async move {
                crate::ai::prompt_store::list_prompts(&s, &(&a).into()).map(Json)
            }),
        )
        .route(
            "/api/ai/prompts/overlays/:scope",
            put(|AxState(s): S, a: Auth, Path(scope): Path<String>, Json(b): Json<OverlayUpdate>| async move {
                crate::ai::prompt_store::put_overlay(&s, &(&a).into(), &scope, &b.content, &b.note).map(Json)
            }),
        )
        .route(
            "/api/ai/prompts/overlays/:scope/history",
            get(|AxState(s): S, a: Auth, Path(scope): Path<String>| async move {
                crate::ai::prompt_store::history(&s, &(&a).into(), &scope).map(Json)
            }),
        )
        .route(
            "/api/ai/prompts/overlays/:scope/revert",
            post(|AxState(s): S, a: Auth, Path(scope): Path<String>, Json(b): Json<OverlayRevert>| async move {
                crate::ai::prompt_store::revert_overlay(&s, &(&a).into(), &scope, b.version, &b.note).map(Json)
            }),
        )
        .route(
            "/api/ai/threads",
            get(|AxState(s): S, a: Auth| async move {
                crate::ai::threads::forward(&s, &(&a).into(), method::THREAD_LIST, "", Value::Null).await.map(Json)
            })
            .post(|AxState(s): S, a: Auth, b: Option<Json<Value>>| async move {
                let body = b.map(|j| j.0).unwrap_or_else(|| json!({}));
                crate::ai::threads::forward(&s, &(&a).into(), method::THREAD_CREATE, "", body).await.map(Json)
            }),
        )
        .route(
            "/api/ai/threads/:id",
            get(|AxState(s): S, a: Auth, Path(id): Path<String>| async move {
                crate::ai::threads::forward(&s, &(&a).into(), method::THREAD_GET, &id, Value::Null).await.map(Json)
            }),
        )
        .route(
            "/api/ai/threads/:id/messages",
            post(|AxState(s): S, a: Auth, Path(id): Path<String>, Json(b): Json<Value>| async move {
                crate::ai::threads::post_message(&s, &(&a).into(), &id, b).await.map(|v| (StatusCode::ACCEPTED, Json(v)))
            }),
        )
        .route(
            "/api/ai/threads/:id/interrupt-reply",
            post(|AxState(s): S, a: Auth, Path(id): Path<String>, Json(b): Json<Value>| async move {
                crate::ai::threads::reply_interrupt(&s, &(&a).into(), &id, b).await.map(|v| (StatusCode::ACCEPTED, Json(v)))
            }),
        )
        .route(
            "/api/ai/runs/:id/stream",
            get(|AxState(s): S, a: Auth, Path(id): Path<String>, headers: HeaderMap| async move {
                let last_id: u64 = headers
                    .get("last-event-id")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| v.trim().parse().ok())
                    .unwrap_or(0);
                crate::ai::threads::stream_run(&s, &(&a).into(), &id, last_id).await
            }),
        )
        .route(
            "/api/ai/runs/:id/cancel",
            post(|AxState(s): S, a: Auth, Path(id): Path<String>| async move {
                crate::ai::threads::cancel_run(&s, &(&a).into(), &id).await.map(Json)
            }),
        )
        .route(
            "/api/ai/runs/:id/trace",
            get(|AxState(s): S, a: Auth, Path(id): Path<String>| async move {
                trace(&s, &(&a).into(), &id, false).await.map(Json)
            }),
        )
        .route(
            "/api/ai/runs/:id/export-eval",
            get(|AxState(s): S, a: Auth, Path(id): Path<String>| async move {
                trace(&s, &(&a).into(), &id, true).await.map(Json)
            }),
        )
}

#[derive(Deserialize)]
pub struct OverlayUpdate {
    pub content: String,
    #[serde(default)]
    pub note: String,
}

#[derive(Deserialize)]
pub struct OverlayRevert {
    pub version: i64,
    #[serde(default)]
    pub note: String,
}
