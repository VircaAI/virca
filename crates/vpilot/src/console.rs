// SPDX-License-Identifier: AGPL-3.0-only
//! The VPILOT console: the HTTP side of the pilot API port (7802), next to gRPC.
//!
//! - **Who reaches it:** only VSERV. Every request, the static files included, must carry
//!   `pilot.secret` in `x-pilot-secret` (compared in constant time); anything else is 401. VSERV
//!   checks the person's session, permissions (`pilot.view` / `pilot.manage`) and CSRF token, then
//!   forwards `/pilot/*` here with the person in `x-pilot-caller` (see [`virca_proto::pilot`]).
//! - **What it serves:** `/pilot/healthz`, the web app (`/pilot/`, built from `web/pilot` into
//!   `web/dist-pilot` and embedded at build time) and its JSON API under `/pilot/api/`. The API calls
//!   the same handlers as the pilot API's `settings.*`, `profiles.*`, `routes.*` and `trace.*`
//!   methods, so permissions are checked again here and changes land in `pilot_audit` with the
//!   person's name.
//! - **Audit for VSERV:** an answer that changed settings names what changed (never values) in
//!   `x-pilot-audit`; VSERV records those names in its own audit log.

use std::sync::Arc;

use axum::body::Body;
use axum::extract::{Path, Query, Request, State as AxState};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde_json::{json, Value};
use virca_proto::pilot::{AUDIT_HEADER, CALLER_HEADER, NODE_HEADER, SECRET_HEADER};

use crate::ai;
use crate::app::App;
use crate::app::Call;
use crate::caller::Principal;
use crate::wire::Answer;

mod web_assets {
    include!(concat!(env!("OUT_DIR"), "/pilot_web_assets.rs"));
}

/// Whether this binary carries the console web app (`vpilot version` says so).
pub const WEB_EMBEDDED: bool = web_assets::WEB_EMBEDDED;

/// The largest console request body.
const BODY_MAX: usize = 256 * 1024;

#[derive(Clone)]
struct Ctx {
    app: Arc<App>,
    secret: Arc<str>,
}

/// The console router. `secret` is `pilot.secret`; an empty one refuses everything.
pub fn router(app: Arc<App>, secret: &str) -> Router {
    let ctx = Ctx { app, secret: Arc::from(secret) };
    Router::new()
        .route("/pilot/healthz", get(healthz))
        .route("/pilot/api/info", get(info))
        .route("/pilot/api/settings", get(settings_view).put(settings_update))
        .route("/pilot/api/settings/test", post(settings_test))
        .route("/pilot/api/settings/models", post(settings_models))
        .route("/pilot/api/profiles", get(profiles_list))
        .route("/pilot/api/profiles/:name", put(profile_upsert).delete(profile_delete))
        .route("/pilot/api/routes", put(routes_update))
        .route("/pilot/api/traces", get(traces_list))
        .route("/pilot/api/traces/:id", get(trace_get))
        .route("/pilot/api/admin/db", get(db_list))
        .route("/pilot/api/admin/db/:db/:table/rows", get(db_rows))
        .route("/pilot/api/usage", get(usage))
        .route("/pilot/api/runs", get(runs_now))
        .route("/pilot/api/runs/live", get(runs_live))
        .route("/pilot/api/health", get(health))
        .route("/pilot/api/settings/history", get(history))
        .route("/pilot/api/audit", get(audit_list))
        .route("/pilot/api/audit/actions", get(audit_actions))
        .route("/pilot/api/logs", get(logs_page))
        .route("/pilot/api/logs/follow", get(logs_follow))
        .route("/pilot/api/*rest", axum::routing::any(|| async { not_found() }))
        .route("/pilot", get(|| async { redirect_to_app() }))
        .route("/pilot/", get(index))
        .route("/pilot/*path", get(asset))
        .fallback(|| async { not_found() })
        // Console request bodies are small settings forms; anything larger is refused before decoding.
        .layer(axum::extract::DefaultBodyLimit::max(BODY_MAX))
        .layer(axum::middleware::from_fn_with_state(ctx.clone(), require_secret))
        .with_state(ctx)
}

/// Constant-time comparison, so the secret is not guessed byte by byte from timing.
pub(crate) fn same(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

async fn require_secret(AxState(ctx): AxState<Ctx>, req: Request, next: Next) -> Response {
    let sent = req.headers().get(SECRET_HEADER).and_then(|v| v.to_str().ok()).unwrap_or("");
    if ctx.secret.is_empty() || !same(sent, &ctx.secret) {
        return (StatusCode::UNAUTHORIZED, Json(json!({"error": "pilot.secret does not match"}))).into_response();
    }
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    h.insert("x-content-type-options", HeaderValue::from_static("nosniff"));
    h.insert("referrer-policy", HeaderValue::from_static("same-origin"));
    h.insert("x-frame-options", HeaderValue::from_static("DENY"));
    res
}

fn not_found() -> Response {
    (StatusCode::NOT_FOUND, Json(json!({"error": "not found"}))).into_response()
}

fn redirect_to_app() -> Response {
    // Relative, so it works under VSERV's node prefix (`/pilot/1`) and behind a path proxy.
    (StatusCode::TEMPORARY_REDIRECT, [(header::LOCATION, "pilot/")]).into_response()
}

/// The person VSERV forwarded (no permissions when the header is missing or unreadable).
fn caller(h: &HeaderMap) -> Principal {
    h.get(CALLER_HEADER)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| hex::decode(v.trim()).ok())
        .and_then(|raw| serde_json::from_slice(&raw).ok())
        .unwrap_or_default()
}

fn node(h: &HeaderMap) -> String {
    h.get(NODE_HEADER).and_then(|v| v.to_str().ok()).unwrap_or("").to_string()
}

/// One handler call for the forwarded person; `audit` names what a successful change touched.
/// Runs one typed call as the forwarded person. Request bodies arrive through typed extractors
/// (`Json<T>` with the router's body limit), so no handler turns raw request JSON into a value here.
async fn call(ctx: &Ctx, h: &HeaderMap, c: Call, audit: Option<String>) -> Response {
    answer(ctx.app.settings(caller(h), c).await, audit)
}

fn answer(a: Answer, audit: Option<String>) -> Response {
    let status = StatusCode::from_u16(a.status).unwrap_or(StatusCode::BAD_GATEWAY);
    if !status.is_success() {
        return (status, Json(json!({"error": a.error}))).into_response();
    }
    let mut res = (status, Json(a.body)).into_response();
    if let Some(v) = audit.filter(|v| !v.is_empty()).and_then(|v| HeaderValue::from_str(&v).ok()) {
        res.headers_mut().insert(AUDIT_HEADER, v);
    }
    res
}

/// Names (never values) for the audit header: letters, digits and `._:-` only.
fn audit_names<'a>(names: impl IntoIterator<Item = &'a str>) -> String {
    names
        .into_iter()
        .map(|n| n.chars().filter(|c| c.is_ascii_alphanumeric() || "._:-".contains(*c)).take(80).collect::<String>())
        .filter(|n| !n.is_empty())
        .take(40)
        .collect::<Vec<_>>()
        .join(",")
}

async fn healthz(AxState(ctx): AxState<Ctx>) -> Response {
    let app = &ctx.app;
    Json(json!({
        "ok": true,
        "version": env!("CARGO_PKG_VERSION"),
        "running": app.running(),
        "max_running": app.max_running,
        "web": WEB_EMBEDDED,
    }))
    .into_response()
}

/// Who is looking and at which VPILOT, for the console header.
async fn info(AxState(ctx): AxState<Ctx>, h: HeaderMap) -> Response {
    let p = caller(&h);
    if !p.has("view") {
        return (StatusCode::FORBIDDEN, Json(json!({"error": "missing permission view"}))).into_response();
    }
    Json(json!({
        "node": node(&h),
        "version": env!("CARGO_PKG_VERSION"),
        "name": p.name,
        "can_manage": p.has("settings.manage"),
        "running": ctx.app.running(),
        "max_running": ctx.app.max_running,
    }))
    .into_response()
}

async fn settings_view(AxState(ctx): AxState<Ctx>, h: HeaderMap) -> Response {
    call(&ctx, &h, Call::View, None).await
}

/// The audit header lists the setting keys the save really changed (none: no header).
async fn settings_update(AxState(ctx): AxState<Ctx>, h: HeaderMap, Json(b): Json<ai::Update>) -> Response {
    let a = ctx.app.settings(caller(&h), Call::Update(b)).await;
    let names =
        a.body["changed_keys"].as_array().map(|v| audit_names(v.iter().filter_map(|k| k.as_str()))).unwrap_or_default();
    answer(a, Some(names))
}

async fn settings_test(AxState(ctx): AxState<Ctx>, h: HeaderMap, b: Option<Json<ai::TestRequest>>) -> Response {
    call(&ctx, &h, Call::Test(b.map(|j| j.0).unwrap_or_default()), None).await
}

async fn settings_models(AxState(ctx): AxState<Ctx>, h: HeaderMap, b: Option<Json<ai::ModelsRequest>>) -> Response {
    call(&ctx, &h, Call::Models(b.map(|j| j.0).unwrap_or_default()), None).await
}

async fn profiles_list(AxState(ctx): AxState<Ctx>, h: HeaderMap) -> Response {
    call(&ctx, &h, Call::ProfilesList, None).await
}

async fn profile_upsert(
    AxState(ctx): AxState<Ctx>,
    h: HeaderMap,
    Path(name): Path<String>,
    Json(b): Json<ai::profiles::ProfileUpsert>,
) -> Response {
    let audit = audit_names([format!("profile:{name}").as_str()]);
    call(&ctx, &h, Call::ProfileUpsert(name, b), Some(audit)).await
}

async fn profile_delete(AxState(ctx): AxState<Ctx>, h: HeaderMap, Path(name): Path<String>) -> Response {
    let audit = audit_names([format!("profile:{name}").as_str()]);
    call(&ctx, &h, Call::ProfileDelete(name), Some(audit)).await
}

async fn routes_update(
    AxState(ctx): AxState<Ctx>,
    h: HeaderMap,
    Json(b): Json<std::collections::BTreeMap<String, String>>,
) -> Response {
    let names = audit_names(b.keys().map(String::as_str));
    let audit = if names.is_empty() { "routes".to_string() } else { format!("routes,{names}") };
    call(&ctx, &h, Call::RoutesUpdate(b), Some(audit)).await
}

async fn traces_list(
    AxState(ctx): AxState<Ctx>,
    h: HeaderMap,
    Query(q): Query<std::collections::HashMap<String, String>>,
) -> Response {
    let num = |k: &str| q.get(k).and_then(|v| v.parse::<i64>().ok());
    let text = |k: &str| q.get(k).cloned().unwrap_or_default();
    let query = ai::trace_store::TraceQuery {
        since_ms: num("since_ms"),
        until_ms: num("until_ms"),
        kind: text("kind"),
        model: text("model"),
        result: text("result"),
        reference: text("ref"),
        limit: q.get("limit").and_then(|v| v.parse::<u32>().ok()),
        before: text("before"),
    };
    call(&ctx, &h, Call::TraceList(query), None).await
}

async fn trace_get(AxState(ctx): AxState<Ctx>, h: HeaderMap, Path(id): Path<String>) -> Response {
    call(&ctx, &h, Call::TraceGet(id), None).await
}

fn api_result(r: crate::api::ApiResult<Value>) -> Response {
    match r {
        Ok(v) => Json(v).into_response(),
        Err(e) => (e.0, Json(json!({"error": e.1}))).into_response(),
    }
}

async fn db_list(AxState(ctx): AxState<Ctx>, h: HeaderMap) -> Response {
    api_result(crate::dbview::list(&ctx.app.state, &caller(&h)))
}

async fn db_rows(
    AxState(ctx): AxState<Ctx>,
    h: HeaderMap,
    Path((db, table)): Path<(String, String)>,
    Query(q): Query<crate::dbview::RowsQuery>,
) -> Response {
    if db != crate::dbview::DB {
        return not_found();
    }
    api_result(crate::dbview::rows(&ctx.app.state, &caller(&h), &table, &q))
}

async fn usage(AxState(ctx): AxState<Ctx>, h: HeaderMap, Query(q): Query<crate::ai::usage::UsageQuery>) -> Response {
    api_result(crate::ai::usage::report(&ctx.app.state, &caller(&h), &q))
}

async fn health(AxState(ctx): AxState<Ctx>, h: HeaderMap) -> Response {
    api_result(crate::health::report(&ctx.app, &caller(&h)).await)
}

async fn history(AxState(ctx): AxState<Ctx>, h: HeaderMap, Query(q): Query<crate::history::HistoryQuery>) -> Response {
    api_result(crate::history::list(&ctx.app.state, &caller(&h), &q))
}

async fn audit_list(AxState(ctx): AxState<Ctx>, h: HeaderMap, Query(q): Query<crate::history::AuditQuery>) -> Response {
    api_result(crate::history::audit(&ctx.app.state, &caller(&h), &q))
}

async fn audit_actions(AxState(ctx): AxState<Ctx>, h: HeaderMap) -> Response {
    api_result(crate::history::actions(&ctx.app.state, &caller(&h)))
}

/// Runs in progress now, with the run limit.
fn runs_snapshot(app: &App) -> Value {
    let mut v = app.state.live.snapshot();
    v["running_slots"] = json!(app.running());
    v["max_running"] = json!(app.max_running);
    v
}

async fn runs_now(AxState(ctx): AxState<Ctx>, h: HeaderMap) -> Response {
    if let Err(e) = caller(&h).need("view") {
        return (e.0, Json(json!({"error": e.1}))).into_response();
    }
    Json(runs_snapshot(&ctx.app)).into_response()
}

/// Longest a Runs follow stays open; the page reconnects after it.
const RUNS_FOLLOW_MAX: std::time::Duration = std::time::Duration::from_secs(30 * 60);

/// Server-Sent Events of the Runs snapshot: one at once, then one whenever a run starts, moves
/// (turn, tool, tokens) or ends, checked twice a second, with a refresh every 15 s for elapsed times.
async fn runs_live(AxState(ctx): AxState<Ctx>, h: HeaderMap) -> Response {
    use axum::response::sse::{Event, KeepAlive, Sse};
    if let Err(e) = caller(&h).need("view") {
        return (e.0, Json(json!({"error": e.1}))).into_response();
    }
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Event, std::convert::Infallible>>(16);
    let app = ctx.app.clone();
    tokio::spawn(async move {
        let started = std::time::Instant::now();
        let mut last = (u64::MAX, std::time::Instant::now());
        let mut tick = tokio::time::interval(std::time::Duration::from_millis(500));
        while started.elapsed() < RUNS_FOLLOW_MAX && !tx.is_closed() {
            tick.tick().await;
            let v = app.state.live.version();
            if v == last.0 && last.1.elapsed() < std::time::Duration::from_secs(15) {
                continue;
            }
            last = (v, std::time::Instant::now());
            let ev = Event::default().event("runs").data(runs_snapshot(&app).to_string());
            if tx.send(Ok(ev)).await.is_err() {
                return;
            }
        }
        let _ = tx.send(Ok(Event::default().event("end").data("{}"))).await;
    });
    Sse::new(tokio_stream::wrappers::ReceiverStream::new(rx)).keep_alive(KeepAlive::default()).into_response()
}

async fn logs_page(AxState(ctx): AxState<Ctx>, h: HeaderMap, Query(q): Query<virca_log::reader::LogQuery>) -> Response {
    api_result(crate::logview::page(&caller(&h), ctx.app.log_files(), &q))
}

/// Server-Sent Events of new log lines (`data:` one JSON line each), ending after
/// [`crate::logview::FOLLOW_MAX`] or when the browser goes away.
async fn logs_follow(
    AxState(ctx): AxState<Ctx>,
    h: HeaderMap,
    Query(q): Query<virca_log::reader::LogQuery>,
) -> Response {
    use axum::response::sse::{Event, KeepAlive, Sse};
    let mut follow = match crate::logview::Follow::start(&caller(&h), ctx.app.log_files(), q) {
        Ok(f) => f,
        Err(e) => return (e.0, Json(json!({"error": e.1}))).into_response(),
    };
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Event, std::convert::Infallible>>(64);
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(1));
        while !follow.expired() && !tx.is_closed() {
            tick.tick().await;
            let (f, lines) = tokio::task::spawn_blocking(move || {
                let lines = follow.poll();
                (follow, lines)
            })
            .await
            .expect("log poll");
            follow = f;
            for l in lines {
                let ev = Event::default().data(serde_json::to_string(&l).unwrap_or_default());
                if tx.send(Ok(ev)).await.is_err() {
                    return;
                }
            }
        }
        let _ = tx.send(Ok(Event::default().event("end").data("{}"))).await;
    });
    Sse::new(tokio_stream::wrappers::ReceiverStream::new(rx)).keep_alive(KeepAlive::default()).into_response()
}

// ---- web app ---------------------------------------------------------------------------------

async fn index(m: Method) -> Response {
    serve_file(&m, "index.html")
}

async fn asset(m: Method, Path(path): Path<String>) -> Response {
    // The node prefix VSERV keeps in the browser's URL (`/pilot/1/assets/..`) is not part of the
    // file name; VSERV removes it before forwarding, so only plain names arrive here.
    serve_file(&m, &path)
}

fn serve_file(m: &Method, rel: &str) -> Response {
    if m != Method::GET && m != Method::HEAD {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    let rel = if rel.is_empty() { "index.html" } else { rel };
    let Some((_, mime, bytes)) = web_assets::FILES.iter().find(|(p, _, _)| *p == rel) else {
        if rel == "index.html" {
            return (
                StatusCode::OK,
                [(header::CONTENT_TYPE, "text/html; charset=utf-8"), (header::CACHE_CONTROL, "no-cache")],
                web_assets::PLACEHOLDER,
            )
                .into_response();
        }
        return not_found();
    };
    let cache = if rel.starts_with("assets/") { "public, max-age=31536000, immutable" } else { "no-cache" };
    let mut res = Response::new(Body::from(*bytes));
    let h = res.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(mime));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static(cache));
    if rel == "index.html" {
        h.insert(
            "content-security-policy",
            HeaderValue::from_static(
                "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; font-src 'self' data:; \
                 connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
            ),
        );
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use tower::ServiceExt;

    const SECRET: &str = "0123456789abcdef0123";

    fn app() -> Router {
        crate::secrets::init_for_test();
        let app = Arc::new(App::new(Arc::new(crate::state::State::for_test()), 2));
        router(app, SECRET)
    }

    fn who(name: &str, perms: &[&str]) -> String {
        let p = Principal { name: name.into(), perms: perms.iter().map(|s| s.to_string()).collect() };
        hex::encode(serde_json::to_vec(&p).unwrap())
    }

    async fn send(
        r: &Router,
        m: &str,
        uri: &str,
        secret: Option<&str>,
        caller: Option<String>,
        body: Option<Value>,
    ) -> (StatusCode, HeaderMap, Value) {
        let mut b = axum::http::Request::builder().method(m).uri(uri);
        if let Some(s) = secret {
            b = b.header(SECRET_HEADER, s);
        }
        if let Some(c) = caller {
            b = b.header(CALLER_HEADER, c);
        }
        let req = match body {
            Some(v) => b.header("content-type", "application/json").body(Body::from(v.to_string())).unwrap(),
            None => b.body(Body::empty()).unwrap(),
        };
        let res = r.clone().oneshot(req).await.unwrap();
        let (st, h) = (res.status(), res.headers().clone());
        let bytes = axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap();
        (st, h, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }

    #[tokio::test]
    async fn every_console_request_needs_the_pilot_secret() {
        let r = app();
        for uri in ["/pilot/healthz", "/pilot/", "/pilot/api/settings", "/pilot/assets/x.js", "/other"] {
            assert_eq!(send(&r, "GET", uri, None, None, None).await.0, StatusCode::UNAUTHORIZED, "{uri}");
            assert_eq!(send(&r, "GET", uri, Some("wrong"), None, None).await.0, StatusCode::UNAUTHORIZED, "{uri}");
        }
        let (st, _, v) = send(&r, "GET", "/pilot/healthz", Some(SECRET), None, None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(v["ok"], true);
        assert_eq!(send(&r, "GET", "/pilot/", Some(SECRET), None, None).await.0, StatusCode::OK);
    }

    #[tokio::test]
    async fn console_settings_follow_the_forwarded_person_and_name_the_change_for_vserv() {
        let r = app();
        let viewer = who("vee", &["view", "trace.all"]);
        let admin = who("ada", &["view", "trace.all", "settings.manage"]);
        let (st, _, v) = send(&r, "GET", "/pilot/api/settings", Some(SECRET), Some(viewer.clone()), None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(v["can_edit"], json!(false));
        assert!(v.get("ai_enabled").is_none(), "the AI switch is VIRCA's, not VPILOT's");
        assert_eq!(send(&r, "GET", "/pilot/api/settings", Some(SECRET), None, None).await.0, StatusCode::FORBIDDEN);

        let change = json!({"daily_max_tokens": 5000, "api_key": "sk-test-secret-value-1234"});
        let (st, _, _) = send(&r, "PUT", "/pilot/api/settings", Some(SECRET), Some(viewer), Some(change.clone())).await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        let (st, h, v) =
            send(&r, "PUT", "/pilot/api/settings", Some(SECRET), Some(admin.clone()), Some(change.clone())).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["key_hint"], "1234");
        let audit = h.get(AUDIT_HEADER).unwrap().to_str().unwrap();
        assert_eq!(audit, "llm.api_key,llm.api_key.hint,llm.daily.max_tokens", "the keys that changed, never values");
        // The same value again changes nothing: no header, so VSERV writes no pilot.setting line.
        let same = json!({"daily_max_tokens": 5000});
        let (st, h, _) = send(&r, "PUT", "/pilot/api/settings", Some(SECRET), Some(admin.clone()), Some(same)).await;
        assert_eq!(st, StatusCode::OK);
        assert!(h.get(AUDIT_HEADER).is_none());
        let (_, _, info) = send(&r, "GET", "/pilot/api/info", Some(SECRET), Some(admin), None).await;
        assert_eq!((info["name"].clone(), info["can_manage"].clone()), (json!("ada"), json!(true)));
    }

    /// Console bodies are decoded by typed extractors: a wrong type or an oversized body is refused
    /// before any handler runs, and route changes are named in the audit.
    #[tokio::test]
    async fn console_bodies_are_typed_and_bounded() {
        let r = app();
        let admin = who("ada", &["view", "settings.manage"]);
        let wrong = json!({"daily_max_tokens": "lots"});
        let (st, _, _) = send(&r, "PUT", "/pilot/api/settings", Some(SECRET), Some(admin.clone()), Some(wrong)).await;
        assert!(st.is_client_error(), "{st}");
        let big = json!({"model": "x".repeat(BODY_MAX)});
        let (st, _, _) = send(&r, "PUT", "/pilot/api/settings", Some(SECRET), Some(admin.clone()), Some(big)).await;
        assert_eq!(st, StatusCode::PAYLOAD_TOO_LARGE);
        let (st, h, v) =
            send(&r, "PUT", "/pilot/api/routes", Some(SECRET), Some(admin), Some(json!({"schedule": ""}))).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(h.get(AUDIT_HEADER).unwrap().to_str().unwrap(), "routes,schedule");
    }

    #[tokio::test]
    async fn trace_pages_have_no_duplicates_or_gaps_with_equal_start_times_and_keep_filters() {
        crate::secrets::init_for_test();
        let state = Arc::new(crate::state::State::for_test());
        {
            let db = state.store.db.lock().unwrap();
            // 12 asks (5 share one start time) and 4 schedule runs mixed in.
            for i in 0..12 {
                let at = if i < 5 { 5000 } else { 1000 + i * 10 };
                let err = if i % 3 == 0 { "boom" } else { "" };
                db.execute(
                    "INSERT INTO ai_turn (run_id, turn_no, consumer, owner, provider, model, error, created_ms)
                     VALUES (?1, 1, 'ask', 'kim', 'openai', 'm', ?2, ?3)",
                    rusqlite::params![format!("ask_{i}_1"), err, at],
                )
                .unwrap();
            }
            for i in 0..4 {
                db.execute(
                    "INSERT INTO ai_turn (run_id, turn_no, consumer, owner, provider, model, created_ms)
                     VALUES (?1, 1, 'schedule', 'kim', 'openai', 'm', 5000)",
                    [format!("sched_{i}_1")],
                )
                .unwrap();
            }
        }
        let r = router(Arc::new(App::new(state, 2)), SECRET);
        let viewer = who("vee", &["view", "trace.all"]);
        let walk = |filters: &'static str| {
            let (r, viewer) = (r.clone(), viewer.clone());
            async move {
                let mut seen: Vec<String> = Vec::new();
                let mut before = String::new();
                let mut pages = 0;
                loop {
                    let uri = format!("/pilot/api/traces?limit=3{filters}&before={before}");
                    let (st, _, v) = send(&r, "GET", &uri, Some(SECRET), Some(viewer.clone()), None).await;
                    assert_eq!(st, StatusCode::OK, "{v}");
                    pages += 1;
                    let runs = v["runs"].as_array().unwrap();
                    assert!(runs.len() <= 3);
                    seen.extend(runs.iter().map(|r| r["run_id"].as_str().unwrap().to_string()));
                    match v["next"].as_str() {
                        Some(n) => before = n.replace(':', "%3A"),
                        None => break,
                    }
                }
                (seen, pages)
            }
        };
        let (all, pages) = walk("").await;
        assert_eq!((all.len(), pages), (16, 6), "{all:?}");
        let mut uniq = all.clone();
        uniq.sort();
        uniq.dedup();
        assert_eq!(uniq.len(), 16, "no duplicates: {all:?}");
        let (asks, _) = walk("&kind=ask").await;
        assert_eq!(asks.len(), 12);
        assert!(asks.iter().all(|r| r.starts_with("ask_")));
        let (failed, _) = walk("&kind=ask&result=error").await;
        assert_eq!(failed.len(), 4, "{failed:?}");
        let (window, _) = walk("&since_ms=1000&until_ms=5000").await;
        assert_eq!(window.len(), 7, "a custom period: {window:?}");
        let (st, _, _) = send(&r, "GET", "/pilot/api/traces?before=nope", Some(SECRET), Some(viewer), None).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
    }

    /// The next whole Server-Sent Event of a streaming body.
    async fn next_event(b: &mut Body) -> String {
        use http_body_util::BodyExt;
        let mut seen = String::new();
        while !seen.contains("\n\n") {
            let f = tokio::time::timeout(std::time::Duration::from_secs(5), b.frame()).await.unwrap().unwrap().unwrap();
            if let Ok(d) = f.into_data() {
                seen.push_str(&String::from_utf8_lossy(&d));
            }
        }
        seen
    }

    #[tokio::test]
    async fn runs_stream_sends_a_snapshot_and_each_change() {
        crate::secrets::init_for_test();
        let state = Arc::new(crate::state::State::for_test());
        let r = router(Arc::new(App::new(state.clone(), 2)), SECRET);
        assert_eq!(send(&r, "GET", "/pilot/api/runs/live", Some(SECRET), None, None).await.0, StatusCode::FORBIDDEN);
        let req = axum::http::Request::get("/pilot/api/runs/live")
            .header(SECRET_HEADER, SECRET)
            .header(CALLER_HEADER, who("vee", &["view"]))
            .body(Body::empty())
            .unwrap();
        let res = r.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let mut body = res.into_body();
        let first = next_event(&mut body).await;
        assert!(
            first.contains("event: runs") && first.contains("\"running\":[]") && first.contains("\"max_running\":2"),
            "{first}"
        );
        let g = state.live.start("ask_7_1", "kim", "m1");
        let second = next_event(&mut body).await;
        assert!(second.contains("ask_7_1") && second.contains("\"ref\":\"ask:7\""), "{second}");
        state.live.tool("ask_7_1", Some("inspect_host"));
        assert!(next_event(&mut body).await.contains("inspect_host"));
        drop(g);
        let done = next_event(&mut body).await;
        assert!(done.contains("\"running\":[]") && done.contains("\"recent\":[{"), "{done}");
    }

    #[tokio::test]
    async fn console_lists_traces_by_source_reference() {
        crate::secrets::init_for_test();
        let state = Arc::new(crate::state::State::for_test());
        {
            let db = state.store.db.lock().unwrap();
            for (run, err) in [("ask_12_1", ""), ("ask_123_1", ""), ("sched_4_9", "boom")] {
                db.execute(
                    "INSERT INTO ai_turn (run_id, turn_no, consumer, owner, provider, model, input_tokens, output_tokens, cost_micros, error, created_ms)
                     VALUES (?1, 1, 'ask', 'alice', 'openai', 'm1', 10, 5, 7, ?2, 1000)",
                    rusqlite::params![run, err],
                )
                .unwrap();
            }
        }
        let r = router(Arc::new(App::new(state, 2)), SECRET);
        let viewer = who("vee", &["view", "trace.all"]);
        let (st, _, v) =
            send(&r, "GET", "/pilot/api/traces?ref=ask:12", Some(SECRET), Some(viewer.clone()), None).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        let runs = v["runs"].as_array().unwrap();
        assert_eq!(runs.len(), 1, "ask:12 is not ask:123: {v}");
        assert_eq!((runs[0]["kind"].clone(), runs[0]["ref"].clone()), (json!("ask"), json!("ask:12")));
        let (_, _, v) =
            send(&r, "GET", "/pilot/api/traces?result=error", Some(SECRET), Some(viewer.clone()), None).await;
        assert_eq!(v["runs"][0]["kind"], "schedule");
        let (st, _, v) = send(&r, "GET", "/pilot/api/traces/ask_12_1", Some(SECRET), Some(viewer), None).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["summary"]["turns"], 1);
        // Without trace.all a person sees only their own runs.
        let (_, _, v) = send(&r, "GET", "/pilot/api/traces", Some(SECRET), Some(who("bob", &["view"])), None).await;
        assert_eq!(v["runs"].as_array().unwrap().len(), 0);
    }
}
