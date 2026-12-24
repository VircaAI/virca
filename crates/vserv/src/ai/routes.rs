// SPDX-License-Identifier: AGPL-3.0-only
//! AI HTTP API of the Web UI.
//!
//! - **Settings** (`/api/settings/llm*`, `/api/ai/profiles*`, `/api/ai/routes`): VPILOT keeps them.
//!   VSERV authenticates the person, passes their name and permissions to VPILOT (which checks them
//!   again) and records the change in its audit log. Only the admin switch `ai_enabled` is VSERV's.
//! - Prompts, Web AI chat threads and run traces are still served here.

use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Path, State as AxState};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use virca_proto::now_ms;
use virca_proto::pilot::method;

use crate::api::{err, ApiResult, Auth};
use crate::api_ops::Principal;
use crate::registry::State;

/// Permissions VPILOT checks for settings calls.
const SETTINGS_PERMS: &[&str] = &["view", "settings.manage"];

/// A run's trace (or eval export): VSERV's own (Incident and Web AI chat runs) or, when it has none,
/// VPILOT's (ask and AI schedule runs).
async fn trace(s: &State, p: &Principal, id: &str, export: bool) -> ApiResult<Value> {
    let local = if export {
        crate::ai::trace_store::export_run_eval(s, p, id)
    } else {
        crate::ai::trace_store::get_run_trace(s, p, id)
    };
    match local {
        Err(e) if e.0 == StatusCode::NOT_FOUND => {
            let m = if export { method::TRACE_EXPORT } else { method::TRACE_GET };
            forward(s, p, m, id, Value::Null).await
        }
        r => r,
    }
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

/// After a change: fresh summary, and queued requests may now run.
async fn changed(s: &State, p: &Principal, what: &str) {
    crate::ai::profiles::refresh(s).await;
    s.store.audit(&p.who(), "ai.settings", what, "", now_ms());
    crate::ask::wake();
}

/// Settings as shown to people (never a key), with VSERV's own `ai_enabled`.
pub async fn view(s: &State, p: &Principal) -> ApiResult<Value> {
    p.need("view")?;
    let mut v = match forward(s, p, method::SETTINGS_VIEW, "", Value::Null).await {
        Ok(v) => v,
        Err(e) if e.0 == StatusCode::SERVICE_UNAVAILABLE => json!({"configured": false, "pilot_error": e.1}),
        Err(e) => return Err(e),
    };
    v["ai_enabled"] = json!(crate::ai::profiles::ai_enabled(s));
    Ok(v)
}

/// Changes settings: `ai_enabled` here, the rest in VPILOT.
pub async fn update(s: &State, p: &Principal, mut body: Value) -> ApiResult<Value> {
    p.need("settings.manage")?;
    if let Some(on) = body.as_object_mut().and_then(|o| o.remove("ai_enabled")) {
        let on = on.as_bool().ok_or_else(|| err(StatusCode::BAD_REQUEST, "ai_enabled must be true or false"))?;
        s.store.set_setting(crate::ai::profiles::AI_ENABLED, &on.to_string(), &p.who(), now_ms())?;
        s.store.audit(&p.who(), "ai.enabled", "llm", if on { "on" } else { "off" }, now_ms());
    }
    if body.as_object().is_some_and(|o| !o.is_empty()) {
        forward(s, p, method::SETTINGS_UPDATE, "", body).await?;
    }
    changed(s, p, "llm").await;
    view(s, p).await
}

pub fn routes() -> Router<Arc<State>> {
    type S = AxState<Arc<State>>;
    Router::new()
        .route(
            "/api/settings/llm",
            get(|AxState(s): S, a: Auth| async move { view(&s, &(&a).into()).await.map(Json) })
                .put(|AxState(s): S, a: Auth, Json(b): Json<Value>| async move {
                    update(&s, &(&a).into(), b).await.map(Json)
                }),
        )
        .route(
            "/api/settings/llm/test",
            post(|AxState(s): S, a: Auth, b: Option<Json<Value>>| async move {
                let p: Principal = (&a).into();
                let body = b.map(|j| j.0).unwrap_or_else(|| json!({}));
                forward(&s, &p, method::SETTINGS_TEST, "", body).await.map(Json)
            }),
        )
        .route(
            "/api/settings/llm/models",
            post(|AxState(s): S, a: Auth, b: Option<Json<Value>>| async move {
                let p: Principal = (&a).into();
                let body = b.map(|j| j.0).unwrap_or_else(|| json!({}));
                forward(&s, &p, method::SETTINGS_MODELS, "", body).await.map(Json)
            }),
        )
        .route(
            "/api/ai/profiles",
            get(|AxState(s): S, a: Auth| async move {
                forward(&s, &(&a).into(), method::PROFILES_LIST, "", Value::Null).await.map(Json)
            }),
        )
        .route(
            "/api/ai/profiles/:name",
            put(|AxState(s): S, a: Auth, Path(name): Path<String>, Json(b): Json<Value>| async move {
                let p: Principal = (&a).into();
                let v = forward(&s, &p, method::PROFILES_UPSERT, &name, b).await?;
                changed(&s, &p, &format!("profile:{name}")).await;
                Ok::<_, crate::api::ApiError>(Json(v))
            })
            .delete(|AxState(s): S, a: Auth, Path(name): Path<String>| async move {
                let p: Principal = (&a).into();
                let v = forward(&s, &p, method::PROFILES_DELETE, &name, Value::Null).await?;
                changed(&s, &p, &format!("profile:{name}")).await;
                Ok::<_, crate::api::ApiError>(Json(v))
            }),
        )
        .route(
            "/api/ai/routes",
            put(|AxState(s): S, a: Auth, Json(b): Json<Value>| async move {
                let p: Principal = (&a).into();
                let v = forward(&s, &p, method::ROUTES_UPDATE, "", b).await?;
                changed(&s, &p, "routes").await;
                Ok::<_, crate::api::ApiError>(Json(v))
            }),
        )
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
                crate::ai::thread_store::list_threads(&s, &(&a).into()).map(Json)
            })
            .post(|AxState(s): S, a: Auth, b: Option<Json<crate::ai::thread_store::CreateThreadReq>>| async move {
                crate::ai::thread_store::create_thread(&s, &(&a).into(), &b.map(|j| j.0).unwrap_or_default()).map(Json)
            }),
        )
        .route(
            "/api/ai/threads/:id",
            get(|AxState(s): S, a: Auth, Path(id): Path<String>| async move {
                crate::ai::thread_store::get_thread(&s, &(&a).into(), &id).map(Json)
            }),
        )
        .route(
            "/api/ai/threads/:id/messages",
            post(|AxState(s): S, a: Auth, Path(id): Path<String>, Json(b): Json<crate::ai::thread_store::PostMessageReq>| async move {
                crate::ai::thread_store::post_message(s, &(&a).into(), &id, &b)
                    .map(|v| (StatusCode::ACCEPTED, Json(v)))
            }),
        )
        .route(
            "/api/ai/threads/:id/interrupt-reply",
            post(|AxState(s): S, a: Auth, Path(id): Path<String>, Json(b): Json<crate::ai::thread_store::InterruptReplyReq>| async move {
                crate::ai::thread_store::reply_interrupt(s, &(&a).into(), &id, &b)
                    .map(|v| (StatusCode::ACCEPTED, Json(v)))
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
                crate::ai::thread_store::stream_run(&s, &(&a).into(), &id, last_id)
            }),
        )
        .route(
            "/api/ai/runs/:id/cancel",
            post(|AxState(s): S, a: Auth, Path(id): Path<String>| async move {
                crate::ai::thread_store::cancel_run(&s, &(&a).into(), &id).map(Json)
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
