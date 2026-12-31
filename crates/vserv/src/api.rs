// SPDX-License-Identifier: AGPL-3.0-only

//! REST API and Web UI.
//!
//! Every route needs a session cookie, and every state-changing one also the session's CSRF token
//! in `x-csrf-token`, except: the Web UI files, `/legal/:name`, health, setup and login (public);
//! invite links (the one-time invite token); Slack callbacks (Slack's signature); the ask runner and
//! ask/event hooks (bearer tokens, plus HMAC where configured); and `/mcp` (an MCP token).
//! `tests::every_route_enforces_auth_or_is_allowlisted` checks every registered route against this list.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::{ConnectInfo, FromRequestParts, Path, State as AxState};
use axum::http::{header, request::Parts, HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::json;
use serde_json::Value;
use virca_proto::{kind, msg, now_ms};

use crate::auth;
use crate::registry::State;
use crate::store::{Host, User};

const COOKIE: &str = "vserv_session";

mod web_assets {
    include!(concat!(env!("OUT_DIR"), "/web_assets.rs"));
}

pub const WEB_EMBEDDED: bool = web_assets::WEB_EMBEDDED;
/// `<version>+<web source fingerprint>`; packaging greps release binaries for it.
pub const WEB_STAMP: &str = web_assets::WEB_STAMP;

/// Whether `Accept-Encoding` allows gzip: an explicit `gzip`/`x-gzip` entry wins over `*`, and a
/// zero (or unreadable) q-value refuses it.
fn accepts_gzip(headers: &HeaderMap) -> bool {
    let mut gzip = None;
    let mut any = None;
    for entry in
        headers.get_all(header::ACCEPT_ENCODING).iter().filter_map(|v| v.to_str().ok()).flat_map(|v| v.split(','))
    {
        let mut parts = entry.split(';');
        let coding = parts.next().unwrap_or("").trim().to_ascii_lowercase();
        let q = parts
            .filter_map(|p| p.split_once('='))
            .find(|(k, _)| k.trim().eq_ignore_ascii_case("q"))
            .map_or(Some(1.0), |(_, v)| v.trim().parse::<f32>().ok().filter(|q| (0.0..=1.0).contains(q)))
            .unwrap_or(0.0);
        match coding.as_str() {
            "gzip" | "x-gzip" => gzip = Some(gzip.map_or(q, |g: f32| g.max(q))),
            "*" => any = Some(q),
            _ => {}
        }
    }
    gzip.or(any).is_some_and(|q| q > 0.0)
}

/// Whether `If-None-Match` names `etag` (quoted) or is `*`. If-None-Match uses the weak
/// comparison, so `W/"x"` matches `"x"` (RFC 9110 13.1.2).
fn none_match(headers: &HeaderMap, etag: &str) -> bool {
    headers
        .get_all(header::IF_NONE_MATCH)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(str::trim)
        .any(|t| t == "*" || t.strip_prefix("W/").unwrap_or(t) == etag)
}

/// Serves an embedded file with a validator per representation: `"<hash>"` for the identity bytes
/// and `"<hash>-gzip"` for the gzip stream, so a cache never pairs one encoding's body with the
/// other's tag. A matching `If-None-Match` gets 304 with the same caching headers and no body.
fn serve_embedded(headers: &HeaderMap, key: &str, cache: &'static str) -> Response {
    let Some(asset) = web_assets::get(key) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let gzip = asset.gzipped && accepts_gzip(headers);
    let etag = if gzip { format!("\"{}-gzip\"", asset.etag) } else { format!("\"{}\"", asset.etag) };
    let mut h = HeaderMap::new();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static(cache));
    h.insert(header::ETAG, HeaderValue::from_str(&etag).expect("hex etag"));
    if asset.gzipped {
        h.insert(header::VARY, HeaderValue::from_static("Accept-Encoding"));
    }
    if none_match(headers, &etag) {
        return (StatusCode::NOT_MODIFIED, h).into_response();
    }
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(asset.mime));
    if !asset.gzipped {
        return (StatusCode::OK, h, asset.bytes).into_response();
    }
    if gzip {
        h.insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
        return (StatusCode::OK, h, asset.bytes).into_response();
    }
    let mut raw = Vec::new();
    match std::io::Read::read_to_end(&mut flate2::read::GzDecoder::new(asset.bytes), &mut raw) {
        Ok(_) => (StatusCode::OK, h, raw).into_response(),
        Err(e) => {
            tracing::error!(target: "api", asset = key, error = %e, "embedded asset does not inflate");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

async fn serve_asset(Path(rel): Path<String>, headers: HeaderMap) -> Response {
    if rel.is_empty()
        || rel.starts_with('/')
        || rel.contains('\\')
        || rel.split('/').any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return StatusCode::NOT_FOUND.into_response();
    }
    serve_embedded(&headers, &format!("assets/{rel}"), "public, max-age=31536000, immutable")
}

/// Headers every HTTP response carries. Framing and CSP stay unset until their policy is decided.
/// `no-referrer`: the UI never relies on `Referer`, and its external links already use `noreferrer`.
async fn common_headers(req: axum::extract::Request, next: axum::middleware::Next) -> Response {
    let api = req.uri().path() == "/api" || req.uri().path().starts_with("/api/");
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    if api {
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    res
}

/// Errors under `/api` are always `{"error": "..."}` JSON: Axum's extractor rejections (bad JSON
/// 400, wrong content type 415, wrong shape 422, bad query or path 400) and unknown routes or
/// methods otherwise answer in plain text or with an empty body.
async fn json_api_errors(req: axum::extract::Request, next: axum::middleware::Next) -> Response {
    let api = req.uri().path() == "/api" || req.uri().path().starts_with("/api/");
    let res = next.run(req).await;
    let status = res.status();
    let is_json = res
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.starts_with("application/json"));
    if !api || !(status.is_client_error() || status.is_server_error()) || is_json {
        return res;
    }
    let (mut parts, body) = res.into_parts();
    let text = axum::body::to_bytes(body, 64 * 1024).await.unwrap_or_default();
    let text = String::from_utf8_lossy(&text);
    let msg = match text.trim() {
        "" => status.canonical_reason().unwrap_or("error").to_lowercase(),
        t => t.to_string(),
    };
    parts.headers.remove(header::CONTENT_LENGTH);
    parts.headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    Response::from_parts(parts, axum::body::Body::from(json!({ "error": msg }).to_string()))
}

mod license_files {
    include!(concat!(env!("OUT_DIR"), "/license_files.rs"));
}

/// License and notice files shipped inside the binary, served at `/legal/<name>`. The license texts
/// that THIRD_PARTY_NOTICES names (`LICENSES/*.txt`) are served at `/legal/LICENSES/<file>`.
const LEGAL: &[(&str, &str)] = &[
    ("LICENSE", include_str!("../../../LICENSE")),
    ("COMMERCIAL.md", include_str!("../../../COMMERCIAL.md")),
    ("NOTICE", include_str!("../../../NOTICE")),
    ("Apache-2.0.txt", include_str!("../../../LICENSES/Apache-2.0.txt")),
    // Generated by scripts/generate-third-party-notices.mjs; scripts/check.sh fails on drift.
    ("THIRD_PARTY_NOTICES", include_str!("../../../THIRD_PARTY_NOTICES")),
];

pub fn router(state: Arc<State>) -> Router {
    Router::new()
        .route("/", get(|h: HeaderMap| async move { serve_embedded(&h, "index.html", "no-cache") }))
        .route("/assets/*path", get(serve_asset))
        .route(
            "/favicon.svg",
            get(|h: HeaderMap| async move { serve_embedded(&h, "favicon.svg", "public, max-age=3600") }),
        )
        .route(
            "/favicon.ico",
            get(|h: HeaderMap| async move { serve_embedded(&h, "favicon.ico", "public, max-age=3600") }),
        )
        .route("/api/health", get(|| async { "ok" }))
        .route("/api/setup", get(setup_status).post(setup))
        .route("/api/login", post(login))
        .route("/api/logout", post(logout))
        .route("/api/me", get(me))
        .route(
            "/api/me/welcome-seen",
            post(|AxState(s): AxState<Arc<State>>, a: Auth| async move {
                s.store.set_setting(&welcome_key(&a.user.username), "1", &a.user.username, now_ms())?;
                Ok::<_, ApiError>(StatusCode::NO_CONTENT)
            }),
        )
        .route("/api/about", get(about))
        .route("/legal/:name", get(legal))
        .route("/legal/LICENSES/:name", get(legal_license))
        .route("/api/me/password", put(change_own_password))
        .route("/api/invite/:token", get(peek_invite).post(accept_invite))
        .route("/api/hosts", get(list_hosts))
        .route("/api/hosts/:id/accept", post(accept))
        .route("/api/hosts/:id/reject", post(reject))
        .route("/api/hosts/:id/config", put(set_config))
        .route("/api/hosts/:id", axum::routing::delete(remove_host))
        .route("/api/hosts/remove-inactive", post(remove_inactive))
        .route("/api/users", get(list_users).post(create_user))
        .route(
            "/api/users/:name",
            put(update_user).delete(|AxState(s): AxState<Arc<State>>, a: Auth, Path(n): Path<String>| async move {
                crate::user_delete::delete(&s, &(&a).into(), &n).map(Json)
            }),
        )
        .route("/api/users/:name/invite", post(send_user_invite))
        .route("/api/users/:name/unlock", post(unlock_user))
        .route("/api/audit", get(audit))
        .route("/api/audit/actions", get(audit_actions))
        .merge(crate::api_ops::routes())
        .merge(crate::approval::routes())
        .merge(crate::ai_approver::routes())
        .merge(crate::flow_reviews::routes())
        .merge(crate::approvers::routes())
        .merge(crate::requests::routes())
        .merge(crate::groups::routes())
        .merge(crate::reference::routes())
        .merge(crate::inspect::routes())
        .merge(crate::llm::routes())
        .merge(crate::pilot_host::routes())
        .merge(crate::vpilots::routes())
        .merge(crate::overview::routes())
        .merge(crate::action_logs::routes())
        .merge(crate::server_log::routes())
        .merge(crate::schedules::routes())
        .merge(crate::perms::routes())
        .merge(crate::proposals::routes())
        .merge(crate::setup::routes())
        .merge(crate::chat::routes())
        .merge(crate::ask::routes())
        .merge(crate::incidents::routes())
        .merge(crate::notify::routes())
        .merge(crate::mcp::routes())
        .merge(crate::starter::routes())
        .merge(crate::limits::routes())
        .merge(crate::user_delete::routes())
        .merge(crate::deactivate::routes())
        .merge(crate::pages::routes())
        .merge(crate::dbadmin::routes())
        .layer(axum::middleware::from_fn(json_api_errors))
        .layer(axum::middleware::from_fn(common_headers))
        .with_state(state)
}

// ---- errors ----------------------------------------------------------------

#[derive(Debug)]
pub struct ApiError(pub StatusCode, pub String);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "error": self.1 }))).into_response()
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(e: anyhow::Error) -> Self {
        tracing::error!(target: "api", error = %e, "internal error");
        ApiError(StatusCode::INTERNAL_SERVER_ERROR, "internal error".into())
    }
}

impl From<rusqlite::Error> for ApiError {
    fn from(e: rusqlite::Error) -> Self {
        anyhow::Error::from(e).into()
    }
}

pub fn err(code: StatusCode, msg: impl Into<String>) -> ApiError {
    ApiError(code, msg.into())
}

pub type ApiResult<T> = Result<T, ApiError>;

// ---- session extractor -------------------------------------------------------

pub struct Auth {
    pub user: User,
    pub token_hash: String,
    pub csrf: String,
    pub perms: crate::perms::Perms,
}

impl Auth {
    pub fn need(&self, perm: &str) -> ApiResult<()> {
        crate::perms::need(&self.perms, perm)
    }

    pub fn has(&self, perm: &str) -> bool {
        self.perms.has(perm)
    }
}

fn cookie_token(headers: &HeaderMap) -> Option<String> {
    headers.get_all(header::COOKIE).iter().filter_map(|v| v.to_str().ok()).flat_map(|v| v.split(';')).find_map(|c| {
        let (k, v) = c.trim().split_once('=')?;
        (k == COOKIE && !v.is_empty()).then(|| v.to_string())
    })
}

#[axum::async_trait]
impl FromRequestParts<Arc<State>> for Auth {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, s: &Arc<State>) -> Result<Self, Self::Rejection> {
        let unauth = || err(StatusCode::UNAUTHORIZED, "login required");
        let token = cookie_token(&parts.headers).ok_or_else(unauth)?;
        let th = auth::token_hash(&token);
        let sess = s.store.session(&th)?.ok_or_else(unauth)?;
        let now = now_ms();
        if now - sess.last_ms > s.auth.session_idle_ms || now - sess.created_ms > s.auth.session_max_ms {
            s.store.delete_session(&th)?;
            return Err(unauth());
        }
        let user = s.store.user(&sess.username)?.filter(|u| u.live(now)).ok_or_else(unauth)?;
        if parts.method != Method::GET && parts.method != Method::HEAD {
            let sent = parts.headers.get("x-csrf-token").and_then(|v| v.to_str().ok()).unwrap_or("");
            if sent != sess.csrf {
                return Err(err(StatusCode::FORBIDDEN, "missing or wrong CSRF token"));
            }
        }
        let perms = s.store.perms_of(&user.role);
        if let Some(why) = perms.turned_off() {
            return Err(err(StatusCode::FORBIDDEN, format!("{}: {why}", user.username)));
        }
        s.store.touch_session(&th, now)?;
        Ok(Auth { user, token_hash: th, csrf: sess.csrf, perms })
    }
}

fn session_cookie(s: &State, value: &str, max_age_sec: i64) -> HeaderValue {
    let secure = if s.auth.secure_cookie { "; Secure" } else { "" };
    HeaderValue::from_str(&format!(
        "{COOKIE}={value}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age_sec}{secure}"
    ))
    .expect("valid cookie")
}

// ---- setup / login -----------------------------------------------------------

/// `GET /api/setup`: whether the first administrator still has to be created.
#[derive(Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub(crate) struct SetupStatusResponse {
    needs_setup: bool,
    /// Creating the first administrator needs the one-time code printed in the server log, from
    /// every address.
    code_required: bool,
    min_password_length: usize,
}

async fn setup_status(AxState(s): AxState<Arc<State>>) -> ApiResult<Json<SetupStatusResponse>> {
    let needs = s.store.user_count()? == 0;
    Ok(Json(SetupStatusResponse {
        needs_setup: needs,
        code_required: needs,
        min_password_length: s.auth.policy.min_length,
    }))
}

#[derive(Deserialize)]
struct SetupBody {
    username: String,
    password: String,
    #[serde(default)]
    code: String,
}

async fn setup(
    AxState(s): AxState<Arc<State>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Json(b): Json<SetupBody>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    if s.store.user_count()? > 0 {
        return Err(err(StatusCode::CONFLICT, "setup is already done"));
    }
    // Asked of every client, loopback too: behind a reverse proxy on this machine every remote browser
    // connects from loopback, and a proxy does not always add headers that tell them apart.
    let expected = s.setup_code.lock().unwrap().clone();
    if b.code.trim().is_empty() || expected.as_deref() != Some(b.code.trim()) {
        return Err(err(
            StatusCode::FORBIDDEN,
            "setup code is wrong; vserv prints it on its console (stdout, vserv.out or the journal) at startup",
        ));
    }
    auth::check_username(&b.username).map_err(|m| err(StatusCode::BAD_REQUEST, m))?;
    s.auth.policy.check(&b.password).map_err(|m| err(StatusCode::BAD_REQUEST, m))?;
    let hash = s.keys.hash_password(&b.password)?;
    if !s.store.create_first_user(&b.username, &hash, now_ms())? {
        return Err(err(StatusCode::CONFLICT, "setup is already done"));
    }
    *s.setup_code.lock().unwrap() = None;
    s.store.audit(&b.username, "setup.admin_created", &b.username, &peer.ip().to_string(), now_ms());
    tracing::info!(target: "auth", user = %b.username, "first admin created");
    Ok((StatusCode::CREATED, Json(json!({}))))
}

#[derive(Deserialize)]
struct LoginBody {
    username: String,
    password: String,
}

pub async fn verify_user_credentials(
    s: Arc<State>,
    username: &str,
    password: &str,
    source: &str,
) -> Result<User, (StatusCode, String)> {
    static HASH_SEM: std::sync::OnceLock<tokio::sync::Semaphore> = std::sync::OnceLock::new();
    let now = now_ms();
    let bad = || (StatusCode::UNAUTHORIZED, "wrong username or password".to_string());
    let internal = |e: anyhow::Error| {
        tracing::error!(target: "api", error = %e, "internal error");
        (StatusCode::INTERNAL_SERVER_ERROR, "internal error".to_string())
    };
    if username.len() > 256 || password.len() > 1024 {
        return Err(bad());
    }
    let Some(user) = s.store.user(username).map_err(internal)? else {
        let _permit = HASH_SEM
            .get_or_init(|| tokio::sync::Semaphore::new(8))
            .acquire()
            .await
            .map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "shutting down".to_string()))?;
        let (st, pw) = (s.clone(), password.to_string());
        let _ = tokio::task::spawn_blocking(move || st.keys.burn_time(&pw)).await;
        let who: String = username.chars().take(64).collect();
        s.store.audit(&who, "login.failed", &who, source, now);
        return Err(bad());
    };
    if user.locked_until_ms > now {
        s.store.audit(&user.username, "login.locked", &user.username, source, now);
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "account is locked after repeated failures; try again later".to_string(),
        ));
    }
    if !user.live(now) {
        let _permit = HASH_SEM
            .get_or_init(|| tokio::sync::Semaphore::new(8))
            .acquire()
            .await
            .map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "shutting down".to_string()))?;
        let (st, pw) = (s.clone(), password.to_string());
        let _ = tokio::task::spawn_blocking(move || st.keys.burn_time(&pw)).await;
        s.store.audit(&user.username, "login.failed", &user.username, source, now);
        return Err(bad());
    }
    let ok = {
        let _permit = HASH_SEM
            .get_or_init(|| tokio::sync::Semaphore::new(8))
            .acquire()
            .await
            .map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "shutting down".to_string()))?;
        let (st, pw, hash) = (s.clone(), password.to_string(), user.password_hash.clone());
        tokio::task::spawn_blocking(move || st.keys.verify_password(&pw, &hash)).await.unwrap_or(false)
    };
    if !ok {
        let locked =
            s.store.login_failed(&user.username, s.auth.lockout_attempts, s.auth.lockout_ms, now).map_err(internal)?;
        s.store.audit(
            &user.username,
            if locked { "login.lockout" } else { "login.failed" },
            &user.username,
            source,
            now,
        );
        if locked {
            crate::notify::security(
                &s,
                "security.locked",
                &user.username,
                format!("Account {} locked after repeated failed logins", user.username),
            );
        }
        return Err(bad());
    }
    s.store.login_ok(&user.username).map_err(internal)?;
    s.store.audit(&user.username, "login.ok", &user.username, source, now);
    Ok(user)
}

async fn login(
    AxState(s): AxState<Arc<State>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Json(b): Json<LoginBody>,
) -> ApiResult<Response> {
    let ip = peer.ip().to_string();
    let user = verify_user_credentials(s.clone(), &b.username, &b.password, &ip)
        .await
        .map_err(|(code, msg)| err(code, msg))?;
    let perms = s.store.perms_of(&user.role);
    if let Some(why) = perms.turned_off() {
        return Err(err(StatusCode::FORBIDDEN, format!("{}: {why}; an admin turns it back on", user.username)));
    }
    let now = now_ms();
    let token = auth::token(32);
    let csrf = auth::token(16);
    s.store.create_session(&auth::token_hash(&token), &user.username, &csrf, now)?;
    let mut res = Json(MeResponse::new(&s, &user, perms, csrf)).into_response();
    res.headers_mut().insert(header::SET_COOKIE, session_cookie(&s, &token, s.auth.session_max_ms / 1000));
    Ok(res)
}

async fn logout(AxState(s): AxState<Arc<State>>, a: Auth) -> ApiResult<Response> {
    s.store.delete_session(&a.token_hash)?;
    s.store.audit(&a.user.username, "logout", &a.user.username, "", now_ms());
    let mut res = match &s.auth.signed_out_path {
        Some(path) => Json(json!({ "signed_out_path": path })).into_response(),
        None => StatusCode::NO_CONTENT.into_response(),
    };
    res.headers_mut().insert(header::SET_COOKIE, session_cookie(&s, "", 0));
    Ok(res)
}

/// The signed-in person, from login and `GET /api/me`.
#[derive(Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub(crate) struct MeResponse {
    username: String,
    role: String,
    roles: Vec<String>,
    permissions: Vec<String>,
    /// The person's default level (runs without approval and decides up to it); "" = none.
    level: String,
    csrf: String,
    welcome_seen: bool,
    /// The port VGENT agents connect to (`server.port` in the vserv config).
    vgent_port: u16,
}

impl MeResponse {
    fn new(s: &State, user: &User, perms: crate::perms::Perms, csrf: String) -> Self {
        MeResponse {
            welcome_seen: welcome_seen(s, &user.username),
            username: user.username.clone(),
            role: user.role.clone(),
            roles: perms.roles,
            permissions: perms.set.into_iter().collect(),
            level: perms.run_max.map(|m| m.as_str()).unwrap_or("").to_string(),
            csrf,
            vgent_port: s.settings.vgent_port,
        }
    }
}

async fn me(AxState(s): AxState<Arc<State>>, a: Auth) -> Json<MeResponse> {
    Json(MeResponse::new(&s, &a.user, a.perms, a.csrf))
}

fn welcome_key(user: &str) -> String {
    format!("welcome.seen.{user}")
}

/// Whether this person has already been shown Getting Started (shown once, on their first visit).
fn welcome_seen(s: &State, user: &str) -> bool {
    s.store.setting(&welcome_key(user)).ok().flatten().is_some()
}

async fn about(AxState(s): AxState<Arc<State>>, _a: Auth) -> ApiResult<Json<serde_json::Value>> {
    use virca_proto::about as ab;
    let mut vgent: std::collections::BTreeMap<String, usize> = Default::default();
    for h in s.store.list()? {
        *vgent.entry(h.version).or_default() += 1;
    }
    Ok(Json(json!({
        "product": ab::PRODUCT,
        "vserv": { "version": crate::VERSION, "platform": ab::platform() },
        "vgent_versions": vgent,
        "copyright": ab::COPYRIGHT,
        "license": ab::LICENSE,
        "license_text": ab::LICENSE_TEXT,
        "library_license": ab::LIBRARY_LICENSE,
        "homepage": ab::HOMEPAGE,
        "source": ab::SOURCE,
        "source_rev": ab::source_rev(),
        "legal": LEGAL.iter().map(|(n, _)| *n).collect::<Vec<_>>(),
    })))
}

/// Public on purpose: AGPL users must be able to read the license and find the source.
async fn legal(Path(name): Path<String>) -> Response {
    match LEGAL.iter().find(|(n, _)| *n == name) {
        Some((_, text)) => ([(axum::http::header::CONTENT_TYPE, "text/plain; charset=utf-8")], *text).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

/// One license text from `LICENSES/`, public like [`legal`].
async fn legal_license(Path(name): Path<String>) -> Response {
    match license_files::LICENSE_FILES.iter().find(|(n, _)| *n == name) {
        Some((_, text)) => ([(axum::http::header::CONTENT_TYPE, "text/plain; charset=utf-8")], *text).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

#[derive(Deserialize)]
struct OwnPassword {
    current: String,
    new: String,
}

async fn change_own_password(
    AxState(s): AxState<Arc<State>>,
    a: Auth,
    Json(b): Json<OwnPassword>,
) -> ApiResult<StatusCode> {
    if !s.keys.verify_password(&b.current, &a.user.password_hash) {
        return Err(err(StatusCode::FORBIDDEN, "current password is wrong"));
    }
    s.auth.policy.check(&b.new).map_err(|m| err(StatusCode::BAD_REQUEST, m))?;
    s.store.update_user(&a.user.username, Some(&s.keys.hash_password(&b.new)?), None, None)?;
    s.store.audit_change(
        &a.user.username,
        "user.password_changed",
        &a.user.username,
        "self",
        Some(""),
        "",
        true,
        now_ms(),
    );
    Ok(StatusCode::NO_CONTENT)
}

// ---- hosts ---------------------------------------------------------------------

#[derive(Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub(crate) struct HostView {
    #[serde(flatten)]
    host: Host,
    active: bool,
    connected: bool,
    config_synced: bool,
}

async fn list_hosts(AxState(s): AxState<Arc<State>>, a: Auth) -> ApiResult<Json<Vec<HostView>>> {
    a.need("view")?;
    let now = now_ms();
    let hosts = s.store.list()?;
    Ok(Json(
        hosts
            .into_iter()
            .map(|h| HostView {
                active: s.is_active(&h, now),
                connected: s.connected(&h.virca_id),
                config_synced: h.applied_version >= h.config_version,
                host: h,
            })
            .collect(),
    ))
}

/// Accepts or rejects a host (`host.accept`), from the Web UI or the MCP tool `accept_host`.
pub(crate) async fn change_state(
    s: &State,
    p: &crate::api_ops::Principal,
    id: &str,
    state: &str,
) -> ApiResult<StatusCode> {
    p.need("host.accept")?;
    if !s.store.set_state(id, state)? {
        return Err(err(StatusCode::NOT_FOUND, format!("host {id} not found")));
    }
    s.store.audit(&p.who(), &format!("host.{state}"), id, "", now_ms());
    if let Some(tx) = s.sender(id) {
        let ack = msg::HelloAck {
            accepted: state == "accepted",
            state: state.into(),
            message: format!("host {state} by an administrator"),
            sign_key: virca_proto::sign::public_hex(&s.keys.sign),
        };
        if let Ok(env) = virca_proto::envelope(kind::HELLO_ACK, uuid::Uuid::new_v4().to_string(), String::new(), &ack) {
            let _ = tx.send(Ok(env)).await;
        }
    }
    if state == "accepted" {
        // Write the server's group and tags into vgent.conf right away (vgent may have reported none).
        if let (Some(tx), Ok(Some(h))) = (s.sender(id), s.store.get(id)) {
            let set = msg::ConfigSet {
                version: h.config_version,
                action_group: h.action_group,
                tags: h.tags,
                heartbeat_interval_sec: h.hb_target_sec,
            };
            if let Ok(env) =
                virca_proto::envelope(kind::CONFIG_SET, uuid::Uuid::new_v4().to_string(), String::new(), &set)
            {
                let _ = tx.send(Ok(env)).await;
            }
        }
        let _ = crate::deploy::push(s, id).await;
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn remove_host(AxState(s): AxState<Arc<State>>, a: Auth, Path(id): Path<String>) -> ApiResult<StatusCode> {
    a.need("host.remove")?;
    if s.store.get(&id)?.is_none() {
        return Err(err(StatusCode::NOT_FOUND, format!("host {id} not found")));
    }
    if !s.remove_host(&id, &a.user.username, "host.remove")? {
        return Err(err(StatusCode::CONFLICT, "only inactive hosts can be removed"));
    }
    Ok(StatusCode::NO_CONTENT)
}

/// Removes every host that is neither connected nor heartbeating.
async fn remove_inactive(AxState(s): AxState<Arc<State>>, a: Auth) -> ApiResult<Json<serde_json::Value>> {
    a.need("host.remove")?;
    let now = now_ms();
    let mut removed = Vec::new();
    for h in s.store.list()? {
        if s.removable(&h, now) && s.remove_host(&h.virca_id, &a.user.username, "host.remove")? {
            removed.push(h.hostname);
        }
    }
    Ok(Json(json!({ "removed": removed.len(), "hostnames": removed })))
}

async fn accept(AxState(s): AxState<Arc<State>>, a: Auth, Path(id): Path<String>) -> ApiResult<StatusCode> {
    change_state(&s, &(&a).into(), &id, "accepted").await
}

async fn reject(AxState(s): AxState<Arc<State>>, a: Auth, Path(id): Path<String>) -> ApiResult<StatusCode> {
    change_state(&s, &(&a).into(), &id, "rejected").await
}

#[derive(Deserialize)]
struct ConfigBody {
    action_group: String,
    tags: Vec<String>,
    /// Seconds between heartbeats (1-3600); 0 hands it back to vgent.conf; absent = unchanged.
    heartbeat_interval: Option<u64>,
}

async fn set_config(
    AxState(s): AxState<Arc<State>>,
    a: Auth,
    Path(id): Path<String>,
    Json(b): Json<ConfigBody>,
) -> ApiResult<Json<serde_json::Value>> {
    configure_host(&s, &(&a).into(), &id, &b.action_group, b.tags, b.heartbeat_interval).await.map(Json)
}

fn hb_label(n: u64) -> String {
    if n == 0 {
        "vgent".into()
    } else {
        format!("{n}s")
    }
}

/// Sets a host's action group, tags and optionally its heartbeat interval (Web UI and MCP).
/// Operators manage tags; moving a host between groups drops its function files, so it needs
/// the supervisor role.
pub async fn configure_host(
    s: &Arc<State>,
    p: &crate::api_ops::Principal,
    id: &str,
    group: &str,
    tags: Vec<String>,
    heartbeat: Option<u64>,
) -> ApiResult<serde_json::Value> {
    if heartbeat.is_some_and(|n| n > 3600) {
        return Err(err(StatusCode::BAD_REQUEST, "heartbeat_interval must be 1-3600 seconds, or 0 for vgent's own"));
    }
    p.need("host.tags")?;
    let who = p.who();
    let group = group.trim().to_string();
    if group.is_empty() {
        return Err(err(StatusCode::BAD_REQUEST, "action_group must not be empty"));
    }
    let tags = crate::groups::clean_tags(&tags)?;
    let before = s.store.get(id)?.ok_or_else(|| err(StatusCode::NOT_FOUND, format!("host {id} not found")))?;
    let id = before.virca_id.clone();
    let group_changed = before.action_group != group;
    if group_changed {
        p.need("host.move")?;
        let g =
            s.store.group(&group)?.ok_or_else(|| err(StatusCode::BAD_REQUEST, format!("no action group {group}")))?;
        let os = crate::content::fn_os(&before.os_type);
        if g.os != os {
            return Err(err(StatusCode::BAD_REQUEST, format!("group {group} is for {}, this host runs {os}", g.os)));
        }
        // A person decided what runs without approval in each group; a token or a built-in AI
        // thread moving a host into a group where some role runs more without approval would widen
        // that decision on its own.
        if p.model_driven() {
            let looser: Vec<String> = s
                .store
                .roles()?
                .into_iter()
                .filter(|r| {
                    let roles = std::slice::from_ref(&r.name);
                    crate::limits::effective(s, roles, std::slice::from_ref(&group)).run
                        > crate::limits::effective(s, roles, std::slice::from_ref(&before.action_group)).run
                })
                .map(|r| r.name)
                .collect();
            if !looser.is_empty() {
                return Err(err(
                    StatusCode::FORBIDDEN,
                    format!(
                        "a token or AI cannot move a host into {group}: role {} runs more there without approval, so a person moves it (Hosts -> Edit)",
                        looser.join(", ")
                    ),
                ));
            }
        }
    }
    let hb = heartbeat.unwrap_or(before.hb_target_sec);
    let Some(version) = s.store.set_config(&id, &group, &tags, hb)? else {
        return Err(err(StatusCode::NOT_FOUND, format!("host {id} not found")));
    };
    s.store.audit(
        &who,
        "host.config",
        &id,
        &format!(
            "group {} -> {}; tags [{}] -> [{}]; heartbeat {} -> {}",
            before.action_group,
            group,
            before.tags.join(","),
            tags.join(","),
            hb_label(before.hb_target_sec),
            hb_label(hb)
        ),
        now_ms(),
    );
    if group_changed {
        // Files of the old group are no longer valid; vgent deletes them when it applies the config.
        s.store.set_lib_state(&id, "invalid", Some(""))?;
    }
    let mut pushed = false;
    if let Some(tx) = s.sender(&id) {
        let set = msg::ConfigSet { version, action_group: group, tags, heartbeat_interval_sec: hb };
        if let Ok(env) = virca_proto::envelope(kind::CONFIG_SET, uuid::Uuid::new_v4().to_string(), String::new(), &set)
        {
            pushed = tx.send(Ok(env)).await.is_ok();
        }
    }
    // The group decides which function files the host gets.
    let _ = crate::deploy::push(s, &id).await;
    Ok(json!({ "version": version, "pushed": pushed }))
}

// ---- users -----------------------------------------------------------------------

async fn list_users(AxState(s): AxState<Arc<State>>, a: Auth) -> ApiResult<Json<Vec<User>>> {
    a.need("users.manage")?;
    Ok(Json(s.store.users()?))
}

#[derive(Deserialize)]
struct NewUser {
    username: String,
    password: String,
    /// Comma separated roles; empty = operator + supervisor.
    #[serde(default)]
    role: String,
    /// Temporary account (e.g. a contractor): hours until it stops working; 0 or absent = no end.
    #[serde(default)]
    expires_hours: Option<i64>,
}

async fn create_user(AxState(s): AxState<Arc<State>>, a: Auth, Json(b): Json<NewUser>) -> ApiResult<StatusCode> {
    let expires = crate::mcp::expiry_from(b.expires_hours)?;
    crate::guard::may_outlive(&s, &(&a).into(), expires)?;
    add_user(&s, &(&a).into(), &b.username, &b.password, &b.role)?;
    if expires != 0 {
        s.store.set_user_expiry(&b.username, expires)?;
        let (o, n) = crate::store::field_diff(&[("expires", "no end".into(), crate::store::fmt_end(expires))]);
        s.store.audit_change(
            &a.user.username,
            "user.expiry",
            &b.username,
            &format!("{}h", b.expires_hours.unwrap_or(0)),
            Some(&o),
            &n,
            false,
            now_ms(),
        );
    }
    Ok(StatusCode::CREATED)
}

/// Creates a user account (empty roles = operator + supervisor).
pub fn add_user(
    s: &State,
    p: &crate::api_ops::Principal,
    username: &str,
    password: &str,
    role: &str,
) -> ApiResult<String> {
    p.need("users.manage")?;
    auth::check_username(username).map_err(|m| err(StatusCode::BAD_REQUEST, m))?;
    let roles = if role.trim().is_empty() { "operator,supervisor".to_string() } else { role.to_string() };
    let roles = s.store.normalize_roles(&roles).map_err(|m| err(StatusCode::BAD_REQUEST, m))?;
    crate::mcp::roles_within(s, &p.perms, &roles).map_err(|m| err(StatusCode::FORBIDDEN, m))?;
    s.auth.policy.check(password).map_err(|m| err(StatusCode::BAD_REQUEST, m))?;
    if !s.store.create_user(username, &s.keys.hash_password(password)?, &roles, now_ms())? {
        return Err(err(StatusCode::CONFLICT, format!("user {username} already exists")));
    }
    s.store.audit_change(&p.who(), "user.created", username, &roles, None, &format!("roles={roles}"), false, now_ms());
    Ok(roles)
}

/// Creates a user account in invited state (no initial password; login blocked until the one-time
/// invite link is used or an admin sets a password).
pub fn add_invited_user(s: &State, p: &crate::api_ops::Principal, username: &str, role: &str) -> ApiResult<String> {
    p.need("users.manage")?;
    auth::check_username(username).map_err(|m| err(StatusCode::BAD_REQUEST, m))?;
    let roles = if role.trim().is_empty() { "operator,supervisor".to_string() } else { role.to_string() };
    let roles = s.store.normalize_roles(&roles).map_err(|m| err(StatusCode::BAD_REQUEST, m))?;
    crate::mcp::roles_within(s, &p.perms, &roles).map_err(|m| err(StatusCode::FORBIDDEN, m))?;
    if !s.store.create_user(username, crate::store::INVITED_PASSWORD_SENTINEL, &roles, now_ms())? {
        return Err(err(StatusCode::CONFLICT, format!("user {username} already exists")));
    }
    s.store.audit_change(
        &p.who(),
        "user.created",
        username,
        &format!("{roles} (invited)"),
        None,
        &format!("roles={roles} · invited"),
        false,
        now_ms(),
    );
    Ok(roles)
}

/// The account an invite or a Slack link would hand to someone, read in the transaction that
/// writes it: it exists, and its roles are within the caller's own.
pub(crate) fn grantable_user_on(
    db: &rusqlite::Connection,
    p: &crate::api_ops::Principal,
    username: &str,
) -> ApiResult<crate::store::User> {
    let Some(u) = crate::store::user_in(db, username).map_err(anyhow::Error::from)? else {
        return Err(err(StatusCode::NOT_FOUND, format!("user {username} not found")));
    };
    crate::mcp::roles_within_on(db, &p.perms, &u.role).map_err(|m| err(StatusCode::FORBIDDEN, m))?;
    Ok(u)
}

/// Issues a 24-hour one-time password setup link for an active user and sends it by Slack DM when
/// Slack is connected, the user is linked, and `chat.web_url` is configured. Whoever holds the link
/// signs in as that user, so the user's roles must be within the caller's own.
pub fn issue_invite_and_notify(
    s: &State,
    p: &crate::api_ops::Principal,
    username: &str,
) -> ApiResult<serde_json::Value> {
    p.need("users.manage")?;
    crate::guard::may_change_user(s, p, username)?;
    let actor = &p.who();
    let now = now_ms();
    // One transaction from the role check to the invite: no role change slips between them.
    let (token, expires_ms) = {
        let mut db = s.store.db.lock().unwrap();
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate).map_err(anyhow::Error::from)?;
        if !grantable_user_on(&tx, p, username)?.live(now) {
            return Err(err(StatusCode::CONFLICT, format!("user {username} is not active")));
        }
        let ttl = crate::store::PASSWORD_INVITE_TTL_MS;
        let invite =
            crate::store::insert_password_invite(&tx, username, actor, ttl, now).map_err(anyhow::Error::from)?;
        tx.commit().map_err(anyhow::Error::from)?;
        invite
    };
    let invite_path = format!("/#invite/{token}");
    let invite_url = crate::chat::web_url(s).map(|base| format!("{}{}", base.trim_end_matches('/'), invite_path));
    let slack_user = crate::chat::link_of(s, username).map(|x| x.0);
    let mut dm_sent = false;
    if let (Some(su), Some(url)) = (slack_user.as_deref(), invite_url.as_deref()) {
        if crate::chat::configured(s) {
            let msg = format!(
                "{actor} sent you a one-time VIRCA password setup link for account *{username}* (valid for 24 hours):\n<{url}|Set your VIRCA password>"
            );
            if crate::chat::post_dm(s, su, &msg).is_ok() {
                dm_sent = true;
            }
        }
    }
    s.store.audit(actor, "user.invite", username, if dm_sent { "slack_dm" } else { "link" }, now);
    Ok(json!({
        "username": username,
        "invite_path": invite_path,
        "invite_url": invite_url,
        "expires_ms": expires_ms,
        "dm_sent": dm_sent,
        "slack_user": slack_user,
    }))
}

async fn send_user_invite(
    AxState(s): AxState<Arc<State>>,
    a: Auth,
    Path(name): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    Ok(Json(issue_invite_and_notify(&s, &(&a).into(), &name)?))
}

/// Clears a login lockout (too many wrong passwords) before it runs out. Sessions, password and
/// role stay as they are.
async fn unlock_user(
    AxState(s): AxState<Arc<State>>,
    a: Auth,
    Path(name): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    a.need("users.manage")?;
    crate::guard::may_change_user(&s, &(&a).into(), &name)?;
    s.store.login_ok(&name)?;
    s.store.audit(&a.user.username, "user.unlocked", &name, "", now_ms());
    Ok(Json(json!({ "ok": true })))
}

async fn peek_invite(AxState(s): AxState<Arc<State>>, Path(token): Path<String>) -> ApiResult<Json<serde_json::Value>> {
    let Some((username, expires_ms)) = s.store.peek_password_invite(&token, now_ms())? else {
        return Err(err(
            StatusCode::NOT_FOUND,
            "This invite link is invalid or has expired. Ask an admin to send a new one.",
        ));
    };
    Ok(Json(json!({
        "username": username,
        "expires_ms": expires_ms,
        "min_password_length": s.auth.policy.min_length,
    })))
}

#[derive(Deserialize)]
struct AcceptInviteBody {
    password: String,
}

async fn accept_invite(
    AxState(s): AxState<Arc<State>>,
    Path(token): Path<String>,
    Json(b): Json<AcceptInviteBody>,
) -> ApiResult<Json<serde_json::Value>> {
    if b.password.len() > 1024 {
        return Err(err(StatusCode::BAD_REQUEST, "password is too long"));
    }
    s.auth.policy.check(&b.password).map_err(|m| err(StatusCode::BAD_REQUEST, m))?;
    let now = now_ms();
    if s.store.peek_password_invite(&token, now)?.is_none() {
        return Err(err(
            StatusCode::NOT_FOUND,
            "This invite link is invalid or has expired. Ask an admin to send a new one.",
        ));
    }
    let st = s.clone();
    let pw = b.password.clone();
    let hash = tokio::task::spawn_blocking(move || st.keys.hash_password(&pw))
        .await
        .map_err(|e| anyhow::anyhow!("hash task failed: {e}"))??;
    let Some(username) = s.store.consume_password_invite(&token, &hash, now_ms())? else {
        return Err(err(
            StatusCode::NOT_FOUND,
            "This invite link is invalid or has expired. Ask an admin to send a new one.",
        ));
    };
    s.store.audit(&username, "user.invite.accept", &username, "password set", now_ms());
    Ok(Json(json!({ "ok": true, "username": username })))
}

#[derive(Deserialize)]
struct UserChange {
    password: Option<String>,
    role: Option<String>,
    disabled: Option<bool>,
    /// Hours from now until the account stops working; 0 = no end.
    #[serde(default)]
    expires_hours: Option<i64>,
}

async fn update_user(
    AxState(s): AxState<Arc<State>>,
    a: Auth,
    Path(name): Path<String>,
    Json(b): Json<UserChange>,
) -> ApiResult<StatusCode> {
    a.need("users.manage")?;
    let p: crate::api_ops::Principal = (&a).into();
    change_user(&s, &p, &name, b.password.as_deref(), b.role.as_deref(), b.disabled, b.expires_hours)?;
    Ok(StatusCode::NO_CONTENT)
}

/// Ensures a user edit or proposal does not remove or disable the last live admin.
pub(crate) fn check_not_last_admin(
    s: &State,
    target: &User,
    new_roles: Option<&str>,
    disabled: Option<bool>,
) -> ApiResult<()> {
    let is_admin = |r: &str| crate::perms::split_roles(r).iter().any(|x| x == "admin");
    let loses_admin = is_admin(&target.role)
        && target.live(now_ms())
        && !target.invited
        && (new_roles.is_some_and(|r| !is_admin(r)) || disabled == Some(true));
    if loses_admin && s.store.admin_count()? <= 1 {
        return Err(err(StatusCode::CONFLICT, "at least one active admin must remain"));
    }
    Ok(())
}

/// Changes a user's password, roles, disabled flag or expiry. The caller checks `users.manage`.
pub fn change_user(
    s: &State,
    p: &crate::api_ops::Principal,
    name: &str,
    password: Option<&str>,
    role: Option<&str>,
    disabled: Option<bool>,
    expires_hours: Option<i64>,
) -> ApiResult<()> {
    let by = p.who();
    let target = s.store.user(name)?.ok_or_else(|| err(StatusCode::NOT_FOUND, format!("user {name} not found")))?;
    crate::guard::may_change_principal(s, p, name, &target.role)?;
    let role = match role {
        Some(r) => {
            let norm = s.store.normalize_roles(r).map_err(|m| err(StatusCode::BAD_REQUEST, m))?;
            crate::mcp::roles_within(s, &p.perms, &norm).map_err(|m| err(StatusCode::FORBIDDEN, m))?;
            Some(norm)
        }
        None => None,
    };
    check_not_last_admin(s, &target, role.as_deref(), disabled)?;
    if disabled == Some(true) && !target.is_disabled_flag() {
        // Nothing is disabled silently: what depends on the account is moved first.
        crate::deactivate::refuse_if_blocked(&crate::deactivate::user_blockers(s, name)?, name)?;
    }
    let hash = match password {
        Some(pw) => {
            s.auth.policy.check(pw).map_err(|m| err(StatusCode::BAD_REQUEST, m))?;
            Some(s.keys.hash_password(pw)?)
        }
        None => None,
    };
    let expiry = match expires_hours {
        Some(h) => {
            let e = crate::mcp::expiry_from(Some(h))?;
            crate::guard::may_outlive(s, p, e)?;
            Some(e)
        }
        None => None,
    };
    s.store.update_user(name, hash.as_deref(), role.as_deref(), disabled)?;
    if let Some(r) = role.as_deref().filter(|r| *r != target.role) {
        crate::notify::security(
            s,
            "security.roles",
            name,
            format!("Roles of {name} changed by {by}: {} -> {r}", target.role),
        );
    }
    if let Some(e) = expiry {
        s.store.set_user_expiry(name, e)?;
    }
    if disabled == Some(true) && !target.is_disabled_flag() {
        crate::approvers::on_user_disabled(s, name, &by)?;
    }
    crate::chat::on_user_changed(s, name);
    let mut what = Vec::new();
    if password.is_some() {
        what.push("password".to_string());
    }
    if let Some(r) = &role {
        what.push(format!("roles {} -> {r}", target.role));
    }
    if let Some(d) = disabled {
        what.push(if d { "disabled".into() } else { "enabled".into() });
    }
    if let Some(e) = expiry {
        what.push(format!("expiry {}", crate::store::fmt_end(e)));
    }
    // One row: the fields that changed, old -> new; a password only as changed.
    let state = |d: bool| if d { "disabled" } else { "enabled" }.to_string();
    let (mut old, mut new) = crate::store::field_diff(&[
        ("roles", target.role.clone(), role.clone().unwrap_or_else(|| target.role.clone())),
        ("state", state(target.is_disabled_flag()), state(disabled.unwrap_or(target.is_disabled_flag()))),
        (
            "expires",
            crate::store::fmt_end(target.expires_ms),
            crate::store::fmt_end(expiry.unwrap_or(target.expires_ms)),
        ),
    ]);
    let only_password = password.is_some() && new.is_empty();
    if password.is_some() && !only_password {
        new.push_str(" · password changed");
        old.push_str(" · password");
    }
    if new.is_empty() && !only_password {
        return Ok(());
    }
    s.store.audit_change(&by, "user.changed", name, &what.join("; "), Some(&old), &new, only_password, now_ms());
    Ok(())
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct AuditQuery {
    offset: i64,
    limit: i64,
    from_ms: i64,
    to_ms: i64,
    actor: String,
    action: String,
    target: String,
    q: String,
    /// One entry by id (a link from Settings history).
    id: i64,
}

const AUDIT_PAGE_DEFAULT: i64 = 50;
const AUDIT_PAGE_MAX: i64 = 500;

/// One page of the audit log, newest first: {items, total, offset, limit}.
async fn audit(
    AxState(s): AxState<Arc<State>>,
    a: Auth,
    axum::extract::Query(q): axum::extract::Query<AuditQuery>,
) -> ApiResult<Json<serde_json::Value>> {
    a.need("audit.read")?;
    let limit = if q.limit <= 0 { AUDIT_PAGE_DEFAULT } else { q.limit.min(AUDIT_PAGE_MAX) };
    let offset = q.offset.max(0);
    let f = crate::store::AuditFilter {
        from_ms: q.from_ms,
        to_ms: q.to_ms,
        actor: q.actor,
        action: q.action,
        target: q.target,
        q: q.q,
        id: q.id,
        ..Default::default()
    };
    let (items, total) = s.store.audit_page(&f, offset, limit)?;
    Ok(Json(json!({ "items": items, "total": total, "offset": offset, "limit": limit })))
}

/// Distinct actions with counts, for the Audit page filter.
async fn audit_actions(AxState(s): AxState<Arc<State>>, a: Auth) -> ApiResult<Json<serde_json::Value>> {
    a.need("audit.read")?;
    let actions: Vec<_> = s
        .store
        .audit_actions()?
        .into_iter()
        .map(|(action, count)| json!({ "action": action, "count": count }))
        .collect();
    Ok(Json(json!({ "actions": actions })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    struct Client {
        app: Router,
        cookie: Option<String>,
        csrf: Option<String>,
        peer: SocketAddr,
    }

    const SETUP_CODE: &str = "test-setup-code";

    impl Client {
        fn new(state: Arc<State>, peer: &str) -> Self {
            state.setup_code.lock().unwrap().get_or_insert_with(|| SETUP_CODE.into());
            Self { app: router(state), cookie: None, csrf: None, peer: peer.parse().unwrap() }
        }

        async fn call(
            &mut self,
            method: &str,
            uri: &str,
            body: Option<serde_json::Value>,
        ) -> (StatusCode, serde_json::Value) {
            let (status, _, v) = self.exchange(method, uri, body).await;
            (status, v)
        }

        async fn exchange(
            &mut self,
            method: &str,
            uri: &str,
            body: Option<serde_json::Value>,
        ) -> (StatusCode, axum::http::HeaderMap, serde_json::Value) {
            let mut req = Request::builder().method(method).uri(uri);
            if let Some(c) = &self.cookie {
                req = req.header(header::COOKIE, c);
            }
            if let Some(t) = &self.csrf {
                req = req.header("x-csrf-token", t);
            }
            let body = match body {
                Some(mut v) => {
                    // The first admin always needs the setup code; tests about the code itself pass their own.
                    if uri == "/api/setup" && v.get("code").is_none() {
                        v["code"] = json!(SETUP_CODE);
                    }
                    req = req.header(header::CONTENT_TYPE, "application/json");
                    Body::from(v.to_string())
                }
                None => Body::empty(),
            };
            let mut req = req.body(body).unwrap();
            req.extensions_mut().insert(ConnectInfo(self.peer));
            let res = self.app.clone().oneshot(req).await.unwrap();
            let status = res.status();
            let headers = res.headers().clone();
            if let Some(sc) = headers.get(header::SET_COOKIE) {
                self.cookie = Some(sc.to_str().unwrap().split(';').next().unwrap().to_string());
            }
            let bytes = res.into_body().collect().await.unwrap().to_bytes();
            (status, headers, serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null))
        }

        async fn login(&mut self, user: &str, pw: &str) -> StatusCode {
            let (st, v) = self.call("POST", "/api/login", Some(json!({"username": user, "password": pw}))).await;
            self.csrf = v["csrf"].as_str().map(String::from);
            st
        }
    }

    /// Web AI chat over HTTP: VSERV starts the run with its token, VPILOT keeps and runs the thread
    /// (a tool call over MCP, the answer saved), and the trace is read back through VSERV.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_web_ai_chat_runs_in_vpilot_with_a_vserv_token_and_answers() {
        use crate::llm::Provider;
        use crate::test_llm::{provider_text_resp, provider_tool_calls_resp, spawn_mock_llm};
        crate::secrets::init_for_test();
        let (base, mock) = spawn_mock_llm(2, |turn, _, _| match turn {
            0 => (200, provider_tool_calls_resp(Provider::OpenAi, &[("t1", "list_hosts", json!({}))], 10, 5)),
            _ => (200, provider_text_resp(Provider::OpenAi, "you have no hosts yet", 12, 6)),
        });
        let state = Arc::new(State::for_test());
        state.store.set_pilot_setting("llm.provider", "openai", "t", 1).unwrap();
        state.store.set_pilot_setting("llm.base_url", &base, "t", 1).unwrap();
        let mut admin = Client::new(state.clone(), "127.0.0.1:5000");
        admin.call("POST", "/api/setup", Some(json!({"username":"admin","password":"password"}))).await;
        assert_eq!(admin.login("admin", "password").await, StatusCode::OK);

        let (st, t) = admin.call("POST", "/api/ai/threads", Some(json!({}))).await;
        assert_eq!(st, StatusCode::OK, "{t}");
        let tid = t["thread"]["id"].as_str().unwrap().to_string();
        let (st, m) = admin
            .call("POST", &format!("/api/ai/threads/{tid}/messages"), Some(json!({"text": "list my hosts"})))
            .await;
        assert_eq!(st, StatusCode::ACCEPTED, "{m}");
        let run_id = m["run_id"].as_str().unwrap().to_string();

        let mut thread = Value::Null;
        for _ in 0..100 {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            thread = admin.call("GET", &format!("/api/ai/threads/{tid}"), None).await.1;
            if thread["latest_run"]["status"] == "completed" || thread["latest_run"]["status"] == "failed" {
                break;
            }
        }
        assert_eq!(thread["latest_run"]["status"], "completed", "{thread}");
        let answer = thread["messages"].as_array().unwrap().iter().find(|m| m["role"] == "assistant").unwrap();
        assert_eq!(answer["text"], "you have no hosts yet");
        assert_eq!(mock.join().unwrap().len(), 2);
        // The tool call went through VSERV's MCP with the run's token (actor: the owner).
        let audit = state.store.audit_recent(50).unwrap();
        assert!(audit.iter().any(|e| e.action == "ai.call" && e.target == run_id && e.actor == "admin"), "{audit:?}");
        // The trace is VPILOT's, read through VSERV.
        let (st, tr) = admin.call("GET", &format!("/api/ai/runs/{run_id}/trace"), None).await;
        assert_eq!(st, StatusCode::OK, "{tr}");
        assert_eq!(tr["summary"]["turns"], 2);
        // The token ends with the run, without anyone canceling it.
        assert!(chat_token_ended(&state, &run_id).await);
        // A cancel after the run ended still answers.
        let (st, _) = admin.call("POST", &format!("/api/ai/runs/{run_id}/cancel"), None).await;
        assert_eq!(st, StatusCode::OK);
    }

    async fn chat_token_ended(state: &State, run_id: &str) -> bool {
        for _ in 0..100 {
            let expires: i64 = state
                .store
                .db
                .lock()
                .unwrap()
                .query_row("SELECT expires_ms FROM run_token WHERE kind='thread' AND ref=?1", [run_id], |r| r.get(0))
                .unwrap();
            if expires == 0 {
                return true;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        false
    }

    /// The thread once its newest run is in one of `statuses` (or after five seconds).
    async fn thread_when(c: &mut Client, tid: &str, statuses: &[&str]) -> Value {
        let mut thread = Value::Null;
        for _ in 0..100 {
            thread = c.call("GET", &format!("/api/ai/threads/{tid}"), None).await.1;
            if statuses.iter().any(|w| thread["latest_run"]["status"] == *w) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        thread
    }

    async fn chat_admin(state: &Arc<State>, llm: &str) -> (Client, String) {
        state.store.set_pilot_setting("llm.provider", "openai", "t", 1).unwrap();
        state.store.set_pilot_setting("llm.base_url", llm, "t", 1).unwrap();
        let mut admin = Client::new(state.clone(), "127.0.0.1:5000");
        admin.call("POST", "/api/setup", Some(json!({"username":"admin","password":"password"}))).await;
        assert_eq!(admin.login("admin", "password").await, StatusCode::OK);
        let (st, t) = admin.call("POST", "/api/ai/threads", Some(json!({}))).await;
        assert_eq!(st, StatusCode::OK, "{t}");
        let tid = t["thread"]["id"].as_str().unwrap().to_string();
        (admin, tid)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_waiting_chat_run_holds_no_token_takes_no_new_message_and_can_be_canceled() {
        use crate::llm::Provider;
        use crate::test_llm::{provider_text_resp, provider_tool_calls_resp, spawn_mock_llm};
        crate::secrets::init_for_test();
        let (base, mock) = spawn_mock_llm(2, |turn, _, _| match turn {
            0 => {
                let ask = json!({"question": "Restart web-1?"});
                (200, provider_tool_calls_resp(Provider::OpenAi, &[("t1", "ask_user", ask)], 10, 5))
            }
            _ => (200, provider_text_resp(Provider::OpenAi, "left as it is", 12, 6)),
        });
        let state = Arc::new(State::for_test());
        let (mut admin, tid) = chat_admin(&state, &base).await;
        let messages = format!("/api/ai/threads/{tid}/messages");
        let (st, m) = admin.call("POST", &messages, Some(json!({"text": "web-1 is slow"}))).await;
        assert_eq!(st, StatusCode::ACCEPTED, "{m}");
        let run_id = m["run_id"].as_str().unwrap().to_string();

        let thread = thread_when(&mut admin, &tid, &["waiting_user"]).await;
        assert_eq!(thread["latest_run"]["status"], "waiting_user", "{thread}");
        assert!(chat_token_ended(&state, &run_id).await);
        let (st, v) = admin.call("POST", &messages, Some(json!({"text": "never mind"}))).await;
        assert_eq!(st, StatusCode::CONFLICT, "{v}");

        let (st, v) = admin.call("POST", &format!("/api/ai/runs/{run_id}/cancel"), None).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        let thread = thread_when(&mut admin, &tid, &["canceled"]).await;
        assert_eq!(thread["latest_run"]["status"], "canceled", "{thread}");
        let (st, v) = admin.call("POST", &messages, Some(json!({"text": "never mind"}))).await;
        assert_eq!(st, StatusCode::ACCEPTED, "{v}");
        let thread = thread_when(&mut admin, &tid, &["completed", "failed"]).await;
        assert_eq!(thread["latest_run"]["status"], "completed", "{thread}");
        assert_eq!(mock.join().unwrap().len(), 2);
    }

    /// The model's answer arrives after the run's token ended: the tools VPILOT answers itself are
    /// refused like the server's, so the run neither waits for a person nor shows a card.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_virtual_tool_after_the_run_token_ended_neither_waits_nor_shows_a_card() {
        use crate::llm::Provider;
        use crate::test_llm::{provider_tool_calls_resp, spawn_mock_llm};
        crate::secrets::init_for_test();
        let state = Arc::new(State::for_test());
        let revoke = state.clone();
        let (base, mock) = spawn_mock_llm(1, move |_, _, _| {
            revoke.store.db.lock().unwrap().execute("UPDATE run_token SET expires_ms=0", []).unwrap();
            let table = json!({"title": "secret rows", "columns": ["a"], "rows": [["1"]]});
            let ask = json!({"question": "Restart web-1?"});
            let calls = [("t1", "emit_table", table), ("t2", "ask_user", ask)];
            (200, provider_tool_calls_resp(Provider::OpenAi, &calls, 10, 5))
        });
        let (mut admin, tid) = chat_admin(&state, &base).await;
        let messages = format!("/api/ai/threads/{tid}/messages");
        let (st, m) = admin.call("POST", &messages, Some(json!({"text": "web-1 is slow"}))).await;
        assert_eq!(st, StatusCode::ACCEPTED, "{m}");

        let thread = thread_when(&mut admin, &tid, &["completed", "failed", "waiting_user"]).await;
        let run = &thread["latest_run"];
        assert_eq!(
            (run["status"].as_str(), run["error"].as_str()),
            (Some("failed"), Some("the run this token was issued for has ended")),
            "{thread}"
        );
        assert!(!thread["messages"].to_string().contains("secret rows"), "{thread}");
        assert_eq!(mock.join().unwrap().len(), 1);
    }

    /// VPILOT cannot list the tools, so the run fails before its loop: the run's event stream still
    /// ends, and with it the run's token.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_run_that_cannot_list_tools_ends_its_stream_and_its_token() {
        struct NoTools(crate::pilot_host::InProcessMcp);
        impl vpilot::mcp::McpTransport for NoTools {
            fn send<'a>(
                &'a self,
                token: &'a str,
                request: Value,
            ) -> virca_ai::BoxFuture<'a, Result<Value, vpilot::mcp::McpError>> {
                if request["method"] == "tools/list" {
                    return Box::pin(async { Err(vpilot::mcp::McpError::Transport("tools are unavailable".into())) });
                }
                self.0.send(token, request)
            }
        }
        crate::secrets::init_for_test();
        let state = Arc::new(State::for_test());
        let app = Arc::new(vpilot::app::App::new(state.store.test_pilot.clone(), 4));
        app.set_mcp(Arc::new(NoTools(crate::pilot_host::InProcessMcp { state: state.clone() })));
        state.pilot.get().unwrap().replace(vec![("local".into(), crate::pilot_host::Node::Local(app))]);
        let (mut admin, tid) = chat_admin(&state, "http://127.0.0.1:9").await;
        let body = json!({"text": "list my hosts"});
        let (st, m) = admin.call("POST", &format!("/api/ai/threads/{tid}/messages"), Some(body)).await;
        assert_eq!(st, StatusCode::ACCEPTED, "{m}");
        let run_id = m["run_id"].as_str().unwrap().to_string();

        let events = format!("/api/ai/runs/{run_id}/stream");
        let wait = std::time::Duration::from_secs(10);
        let (st, _) = tokio::time::timeout(wait, admin.call("GET", &events, None)).await.expect("the stream ends");
        assert_eq!(st, StatusCode::OK);
        let thread = thread_when(&mut admin, &tid, &["failed"]).await;
        assert_eq!(thread["latest_run"]["status"], "failed", "{thread}");
        assert!(chat_token_ended(&state, &run_id).await);
    }

    /// The token ends on a cancel even when VPILOT cannot stop the run, for those who may cancel it.
    #[tokio::test]
    async fn a_cancel_vpilot_cannot_serve_still_ends_the_token_of_the_callers_run() {
        let state = Arc::new(State::for_test());
        state.store.create_user("kim", "h", "operator", 1).unwrap();
        state.store.create_user("lee", "h", "operator", 1).unwrap();
        let kim = crate::api_ops::Principal::for_test(&state, "kim", "operator", false);
        let lee = crate::api_ops::Principal::for_test(&state, "lee", "operator", false);
        let token = crate::run_token::issue(
            &state,
            crate::run_token::RunRef::Thread { run_id: "run_gone", owner: "kim" },
            crate::run_token::TTL_MS,
        )
        .unwrap();
        assert!(crate::ai::threads::cancel_run(&state, &lee, "run_gone").await.is_err());
        assert!(crate::run_token::principal(&state, &token).is_ok(), "someone else's run");
        assert!(crate::ai::threads::cancel_run(&state, &kim, "run_gone").await.is_err());
        assert!(crate::run_token::principal(&state, &token).is_err());
    }

    /// Someone who manages users with fewer permissions than an admin gets no account above their
    /// own through Slack linking or an invite link.
    #[tokio::test]
    async fn slack_invites_and_links_stay_within_the_callers_own_roles() {
        let state = Arc::new(State::for_test());
        let mut admin = Client::new(state.clone(), "127.0.0.1:5000");
        admin.call("POST", "/api/setup", Some(json!({"username":"admin","password":"password"}))).await;
        assert_eq!(admin.login("admin", "password").await, StatusCode::OK);
        let role = json!({"name":"onboarder","description":"adds users","permissions":["view","users.manage"]});
        assert_eq!(admin.call("POST", "/api/roles", Some(role)).await.0, StatusCode::OK);
        let body = json!({"username":"olly","password":"password1","role":"onboarder"});
        assert_eq!(admin.call("POST", "/api/users", Some(body)).await.0, StatusCode::CREATED);
        let mut olly = Client::new(state.clone(), "127.0.0.1:5001");
        assert_eq!(olly.login("olly", "password1").await, StatusCode::OK);

        let invite = |role: &str| json!({"slack_user":"UNEW","username":"eve","create_user":true,"send_invite":true,"role":role});
        for role in ["admin", "supervisor", ""] {
            let (st, v) = olly.call("POST", "/api/chat/links", Some(invite(role))).await;
            assert_eq!(st, StatusCode::FORBIDDEN, "{role:?}: {v}");
            assert!(state.store.user("eve").unwrap().is_none(), "{role:?}");
        }
        // Nor a Slack member acting as a higher account, or that account's password link.
        let link = json!({"slack_user":"UME","username":"admin"});
        assert_eq!(olly.call("POST", "/api/chat/links", Some(link)).await.0, StatusCode::FORBIDDEN);
        assert!(crate::chat::link_of(&state, "admin").is_none());
        assert_eq!(olly.call("POST", "/api/users/admin/invite", None).await.0, StatusCode::FORBIDDEN);

        let (st, v) = olly.call("POST", "/api/chat/links", Some(invite("onboarder"))).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(olly.call("POST", "/api/users/eve/invite", None).await.0, StatusCode::OK);
        let link = json!({"slack_user":"UOLLY","username":"olly"});
        assert_eq!(olly.call("POST", "/api/chat/links", Some(link)).await.0, StatusCode::OK);
    }

    /// An admin and a user manager (`onboarder`: users.manage, nothing to run) with their clients.
    async fn admin_and_onboarder(state: &Arc<State>) -> (Client, Client) {
        let mut admin = Client::new(state.clone(), "127.0.0.1:5000");
        admin.call("POST", "/api/setup", Some(json!({"username":"admin","password":"password"}))).await;
        assert_eq!(admin.login("admin", "password").await, StatusCode::OK);
        let role = json!({"name":"onboarder","description":"adds users","permissions":["view","users.manage"]});
        assert_eq!(admin.call("POST", "/api/roles", Some(role)).await.0, StatusCode::OK);
        let body = json!({"username":"olly","password":"password1","role":"onboarder"});
        assert_eq!(admin.call("POST", "/api/users", Some(body)).await.0, StatusCode::CREATED);
        let mut olly = Client::new(state.clone(), "127.0.0.1:5001");
        assert_eq!(olly.login("olly", "password1").await, StatusCode::OK);
        (admin, olly)
    }

    /// Route handlers follow the no-escalation guard: a temporary ai-setup person cannot unlock an
    /// admin, make a token last longer than itself, unlink an admin's Slack account or remove a host.
    #[tokio::test]
    async fn route_handlers_keep_a_temporary_setup_person_within_its_reach() {
        let state = Arc::new(State::for_test());
        let (mut admin, _olly) = admin_and_onboarder(&state).await;
        let body = json!({"username":"sam","password":"password1","role":"ai-setup","expires_hours":24});
        assert_eq!(admin.call("POST", "/api/users", Some(body)).await.0, StatusCode::CREATED);
        let mut sam = Client::new(state.clone(), "127.0.0.1:5002");
        assert_eq!(sam.login("sam", "password1").await, StatusCode::OK);
        let (st, v) = sam.call("POST", "/api/users/admin/unlock", None).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{v}");
        let (st, v) = admin.call("POST", "/api/mcp-tokens", Some(json!({"name":"helper","role":"onboarder"}))).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        let id = state.store.mcp_tokens().unwrap().into_iter().find(|t| t.name == "helper").unwrap().id;
        let (st, v) = sam.call("PUT", &format!("/api/mcp-tokens/{id}/expiry"), Some(json!({"expires_hours": 0}))).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{v}");
        assert!(v.to_string().contains("temporary"), "{v}");
        let (st, v) = sam.call("DELETE", "/api/chat/links/admin", None).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{v}");
        let (st, v) = sam.call("DELETE", "/api/hosts/vid-x", None).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{v}");
        assert!(v.to_string().contains("host.remove"), "{v}");
    }

    #[tokio::test]
    async fn a_role_change_revokes_the_unused_invite_of_that_account() {
        let state = Arc::new(State::for_test());
        let (mut admin, mut olly) = admin_and_onboarder(&state).await;
        let body = json!({"username":"eve","password":"password1","role":"onboarder"});
        assert_eq!(admin.call("POST", "/api/users", Some(body)).await.0, StatusCode::CREATED);
        let (st, v) = olly.call("POST", "/api/users/eve/invite", None).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        let link = v["invite_path"].as_str().unwrap().replace("/#invite/", "/api/invite/");
        assert_eq!(olly.call("GET", &link, None).await.0, StatusCode::OK);

        // Saying the same roles again keeps it.
        let same = json!({"role":"onboarder"});
        assert_eq!(admin.call("PUT", "/api/users/eve", Some(same)).await.0, StatusCode::NO_CONTENT);
        assert_eq!(olly.call("GET", &link, None).await.0, StatusCode::OK);

        let promote = json!({"role":"admin"});
        assert_eq!(admin.call("PUT", "/api/users/eve", Some(promote)).await.0, StatusCode::NO_CONTENT);
        assert_eq!(olly.call("GET", &link, None).await.0, StatusCode::NOT_FOUND);
        let password = json!({"password":"taken-over-1"});
        assert_eq!(olly.call("POST", &link, Some(password)).await.0, StatusCode::NOT_FOUND);
        let mut thief = Client::new(state.clone(), "127.0.0.1:5002");
        assert_eq!(thief.login("eve", "taken-over-1").await, StatusCode::UNAUTHORIZED);
    }

    /// Whichever of a promotion and an invite comes first, no usable invite for an account above the
    /// inviter is left: the role check and the invite share one transaction.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_invite_racing_a_promotion_never_survives_it() {
        let state = Arc::new(State::for_test());
        admin_and_onboarder(&state).await;
        state.store.create_user("eve", "h", "onboarder", 1).unwrap();
        let olly = crate::api_ops::Principal::for_test(&state, "olly", "onboarder", false);
        for round in 0..200 {
            state.store.update_user("eve", None, Some("onboarder"), None).unwrap();
            let start = Arc::new(std::sync::Barrier::new(2));
            let (s, go) = (state.clone(), start.clone());
            let promote = std::thread::spawn(move || {
                go.wait();
                s.store.update_user("eve", None, Some("admin"), None).unwrap();
            });
            start.wait();
            let _ = issue_invite_and_notify(&state, &olly, "eve");
            promote.join().unwrap();
            let open: i64 = state
                .store
                .db
                .lock()
                .unwrap()
                .query_row("SELECT COUNT(*) FROM password_invite WHERE username='eve' AND used_ms=0", [], |r| r.get(0))
                .unwrap();
            assert_eq!(open, 0, "round {round}");
        }
    }

    /// An invite was allowed by what the account's role could do then: editing the role's
    /// permissions or levels ends it, so its holder cannot sign in with more than the inviter has.
    #[tokio::test]
    async fn editing_a_role_revokes_the_unused_invites_of_its_holders() {
        let state = Arc::new(State::for_test());
        let (mut admin, mut olly) = admin_and_onboarder(&state).await;
        let boss = crate::api_ops::Principal::for_test(&state, "admin", "admin", false);
        let group = crate::groups::GroupBody {
            name: "prod".into(),
            os: "linux".into(),
            description: String::new(),
            tags: vec![],
        };
        crate::groups::create(&state, &boss, &group).unwrap();
        let team = |perms: &[&str]| json!({"name":"team","description":"a team","permissions":perms});
        assert_eq!(admin.call("POST", "/api/roles", Some(team(&["view"]))).await.0, StatusCode::OK);
        let body = json!({"username":"eve","password":"password1","role":"team"});
        assert_eq!(admin.call("POST", "/api/users", Some(body)).await.0, StatusCode::CREATED);
        async fn invite(olly: &mut Client) -> String {
            let (st, v) = olly.call("POST", "/api/users/eve/invite", None).await;
            assert_eq!(st, StatusCode::OK, "{v}");
            v["invite_path"].as_str().unwrap().replace("/#invite/", "/api/invite/")
        }

        let link = invite(&mut olly).await;
        assert_eq!(admin.call("PUT", "/api/roles/team", Some(team(&["view"]))).await.0, StatusCode::OK);
        assert_eq!(olly.call("GET", &link, None).await.0, StatusCode::OK, "nothing changed");
        let more = team(&["view", "settings.manage"]);
        assert_eq!(admin.call("PUT", "/api/roles/team", Some(more)).await.0, StatusCode::OK);
        assert_eq!(olly.call("GET", &link, None).await.0, StatusCode::NOT_FOUND);
        let password = json!({"password":"taken-over-1"});
        assert_eq!(olly.call("POST", &link, Some(password)).await.0, StatusCode::NOT_FOUND);

        assert_eq!(admin.call("PUT", "/api/roles/team", Some(team(&["view"]))).await.0, StatusCode::OK);
        let link = invite(&mut olly).await;
        let limits = json!({"limits": [{"action_group": "prod", "level": "major"}]});
        let (st, v) = admin.call("PUT", "/api/roles/team/group-limits", Some(limits)).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(olly.call("GET", &link, None).await.0, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn a_turned_off_higher_role_still_counts_against_the_ceiling() {
        let state = Arc::new(State::for_test());
        let (mut admin, mut olly) = admin_and_onboarder(&state).await;
        let body = json!({"username":"eve","password":"password1","role":"supervisor"});
        assert_eq!(admin.call("POST", "/api/users", Some(body)).await.0, StatusCode::CREATED);
        let off = json!({"enabled": false});
        let (st, v) = admin.call("PUT", "/api/roles/supervisor/enabled", Some(off)).await;
        assert_eq!(st, StatusCode::OK, "{v}");

        let (st, v) = olly.call("POST", "/api/users/eve/invite", None).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{v}");
        let link = json!({"slack_user":"UME","username":"eve"});
        let (st, v) = olly.call("POST", "/api/chat/links", Some(link)).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{v}");
        assert!(crate::chat::link_of(&state, "eve").is_none());
        let body = json!({"username":"mallory","password":"password1","role":"supervisor"});
        let (st, v) = olly.call("POST", "/api/users", Some(body)).await;
        assert!(st.is_client_error(), "{st}: {v}");
        assert!(state.store.user("mallory").unwrap().is_none());
    }

    /// The approver dialog reads the stored assignment over this route, so it must be served.
    #[tokio::test]
    async fn the_stored_upper_approver_is_read_over_http() {
        let state = Arc::new(State::for_test());
        let mut c = Client::new(state.clone(), "127.0.0.1:5000");
        let first = json!({"username": "admin", "password": "password"});
        assert_eq!(c.call("POST", "/api/setup", Some(first)).await.0, StatusCode::CREATED);
        assert_eq!(c.login("admin", "password").await, StatusCode::OK);
        for (name, role) in [("boss", "supervisor"), ("op", "operator")] {
            let body = json!({"username": name, "password": "operator1", "role": role});
            assert_eq!(c.call("POST", "/api/users", Some(body)).await.0, StatusCode::CREATED);
        }
        let (st, v) = c.call("POST", "/api/approvers/for/op", Some(json!({"approvers": ["boss"]}))).await;
        assert!(st.is_success(), "{st}: {v}");
        let (st, v) = c.call("GET", "/api/approvers/for/op", None).await;
        assert_eq!((st, v), (StatusCode::OK, json!({"principal": "op", "approvers": ["boss"], "upper": "boss"})));
        assert_eq!(c.call("GET", "/api/approvers/for/ghost", None).await.0, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn setup_login_csrf_and_roles() {
        let state = Arc::new(State::for_test());
        let mut c = Client::new(state.clone(), "127.0.0.1:5000");

        assert_eq!(c.call("GET", "/api/hosts", None).await.0, StatusCode::UNAUTHORIZED);
        let (_, v) = c.call("GET", "/api/setup", None).await;
        assert_eq!(v["needs_setup"], true);
        assert_eq!(v["code_required"], true);
        let first = json!({"username":"admin","password":"password"});
        let (st, v) = c.call("POST", "/api/setup", Some(first)).await;
        assert_eq!(st, StatusCode::CREATED);
        assert!(v.get("setup_token").is_none(), "no token comes with the first admin: {v}");
        assert!(state.store.mcp_tokens().unwrap().is_empty());
        let again = json!({"username":"x","password":"password"});
        assert_eq!(c.call("POST", "/api/setup", Some(again)).await.0, StatusCode::CONFLICT);

        assert_eq!(c.login("admin", "nope-nope").await, StatusCode::UNAUTHORIZED);
        assert_eq!(c.login("admin", "password").await, StatusCode::OK);
        assert_eq!(c.call("GET", "/api/hosts", None).await.0, StatusCode::OK);

        let saved = c.csrf.take();
        let body = json!({"username":"op","password":"operator1","role":"operator"});
        assert_eq!(c.call("POST", "/api/users", Some(body.clone())).await.0, StatusCode::FORBIDDEN, "no CSRF token");
        c.csrf = saved;
        assert_eq!(c.call("POST", "/api/users", Some(body)).await.0, StatusCode::CREATED);
        let demote = json!({"role":"viewer"});
        assert_eq!(c.call("PUT", "/api/users/admin", Some(demote)).await.0, StatusCode::CONFLICT, "last admin stays");

        let mut op = Client::new(state.clone(), "127.0.0.1:5001");
        assert_eq!(op.login("op", "operator1").await, StatusCode::OK);
        assert_eq!(op.call("GET", "/api/users", None).await.0, StatusCode::FORBIDDEN);
        assert_eq!(op.call("GET", "/api/hosts", None).await.0, StatusCode::OK);

        // An admin clears a lockout; others may not.
        assert!(state.store.login_failed("op", 1, 60_000, now_ms()).unwrap(), "op is locked");
        assert_eq!(op.call("POST", "/api/users/op/unlock", None).await.0, StatusCode::FORBIDDEN);
        assert_eq!(c.call("POST", "/api/users/nobody/unlock", None).await.0, StatusCode::NOT_FOUND);
        assert_eq!(c.call("POST", "/api/users/op/unlock", None).await.0, StatusCode::OK);
        assert_eq!(state.store.user("op").unwrap().unwrap().locked_until_ms, 0);

        let (_, audit) = c.call("GET", "/api/audit", None).await;
        let actions: Vec<&str> =
            audit["items"].as_array().unwrap().iter().map(|e| e["action"].as_str().unwrap()).collect();
        assert!(
            actions.contains(&"login.failed")
                && actions.contains(&"user.created")
                && actions.contains(&"user.unlocked")
        );

        assert_eq!(c.call("POST", "/api/logout", None).await.0, StatusCode::NO_CONTENT);
        assert_eq!(c.call("GET", "/api/me", None).await.0, StatusCode::UNAUTHORIZED);
    }

    /// Without `auth.signed_out_path` the answer has no body; with it, the body carries the path.
    #[tokio::test]
    async fn logout_carries_the_signed_out_path_only_when_set() {
        for path in [None, Some("/start")] {
            let mut state = State::for_test();
            state.auth.signed_out_path = path.map(String::from);
            let mut c = Client::new(Arc::new(state), "127.0.0.1:5000");
            c.call("POST", "/api/setup", Some(json!({"username":"admin","password":"password"}))).await;
            assert_eq!(c.login("admin", "password").await, StatusCode::OK);
            let want = match path {
                None => (StatusCode::NO_CONTENT, serde_json::Value::Null),
                Some(p) => (StatusCode::OK, json!({ "signed_out_path": p })),
            };
            assert_eq!(c.call("POST", "/api/logout", None).await, want);
            assert_eq!(c.cookie.as_deref().and_then(|v| v.split_once('=')).map(|(_, v)| v), Some(""), "cookie cleared");
            assert_eq!(c.call("GET", "/api/me", None).await.0, StatusCode::UNAUTHORIZED);
        }
    }

    /// Audit paging: newest first, each filter, limit clamping, the actions list, and audit.read.
    #[tokio::test]
    async fn audit_paging_and_filters() {
        let state = Arc::new(State::for_test());
        let mut admin = Client::new(state.clone(), "127.0.0.1:5000");
        admin.call("POST", "/api/setup", Some(json!({"username":"admin","password":"password"}))).await;
        admin.login("admin", "password").await;
        let vee = json!({"username":"vee","password":"password1","role":"viewer"});
        assert_eq!(admin.call("POST", "/api/users", Some(vee)).await.0, StatusCode::CREATED);
        let base = state.store.audit_recent(1000).unwrap().len() as i64;
        for i in 0..30i64 {
            let (actor, action) = match i % 3 {
                0 => ("Alice", "ai.call"),
                1 => ("bob", "ai.enabled"),
                _ => ("carol", "exec.run"),
            };
            state.store.audit(actor, action, &format!("Host-{i}"), &format!("note {i} Needle"), 1_000_000 + i * 1000);
        }

        let (st, v) = admin.call("GET", "/api/audit", None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(v["total"], json!(base + 30));
        assert_eq!((v["offset"].clone(), v["limit"].clone()), (json!(0), json!(50)));
        let ids: Vec<i64> = v["items"].as_array().unwrap().iter().map(|e| e["id"].as_i64().unwrap()).collect();
        assert!(ids.windows(2).all(|w| w[0] > w[1]), "newest first");

        let (_, v) = admin.call("GET", "/api/audit?offset=5&limit=10&action=ai.", None).await;
        assert_eq!((v["total"].clone(), v["items"].as_array().unwrap().len()), (json!(20), 10));
        assert_eq!(v["offset"], json!(5));
        let (_, v) = admin.call("GET", "/api/audit?limit=100000", None).await;
        assert_eq!(v["limit"], json!(500), "limit clamps");
        let (_, v) = admin.call("GET", "/api/audit?limit=-3&offset=-9", None).await;
        assert_eq!((v["limit"].clone(), v["offset"].clone()), (json!(50), json!(0)));

        let total = |v: &Value| v["total"].as_i64().unwrap();
        assert_eq!(total(&admin.call("GET", "/api/audit?action=ai.call", None).await.1), 10, "exact");
        assert_eq!(total(&admin.call("GET", "/api/audit?action=ai.ca", None).await.1), 0, "no implicit prefix");
        assert_eq!(total(&admin.call("GET", "/api/audit?action=ai.*", None).await.1), 20);
        assert_eq!(total(&admin.call("GET", "/api/audit?action=ai.call,exec.run", None).await.1), 20, "comma list");
        assert_eq!(total(&admin.call("GET", "/api/audit?actor=ALI", None).await.1), 10, "actor contains, any case");
        assert_eq!(total(&admin.call("GET", "/api/audit?target=host-1", None).await.1), 11, "Host-1, Host-10..19");
        assert_eq!(total(&admin.call("GET", "/api/audit?q=needle", None).await.1), 30, "q searches detail");
        assert_eq!(total(&admin.call("GET", "/api/audit?q=EXEC.R", None).await.1), 10, "q searches action");
        assert_eq!(
            total(&admin.call("GET", "/api/audit?from_ms=1010000&to_ms=1020000", None).await.1),
            10,
            "time range"
        );
        let injected = admin.call("GET", "/api/audit?actor=%27%20OR%201%3D1%20--", None).await.1;
        assert_eq!(total(&injected), 0, "values are bound, not spliced");

        let (st, v) = admin.call("GET", "/api/audit/actions", None).await;
        assert_eq!(st, StatusCode::OK);
        let acts = v["actions"].as_array().unwrap();
        assert!(acts.iter().any(|a| a["action"] == "ai.call" && a["count"] == 10));

        let mut viewer = Client::new(state.clone(), "127.0.0.1:5001");
        viewer.login("vee", "password1").await;
        assert_eq!(viewer.call("GET", "/api/audit", None).await.0, StatusCode::FORBIDDEN);
        assert_eq!(viewer.call("GET", "/api/audit/actions", None).await.0, StatusCode::FORBIDDEN);
    }

    /// Model pickers in the VPILOT console (forwarded by VSERV): the suggested catalog comes with the
    /// settings, the live list from the provider, both for pilot.view / pilot.manage only, and no key
    /// ever comes back.
    #[tokio::test]
    async fn llm_model_catalog_and_live_list_through_the_vpilot_console() {
        use std::io::{Read, Write};
        crate::secrets::init_for_test();
        let state = Arc::new(State::for_test());
        let mut admin = Client::new(state.clone(), "127.0.0.1:5000");
        admin.call("POST", "/api/setup", Some(json!({"username":"admin","password":"password"}))).await;
        admin.login("admin", "password").await;
        let vee = json!({"username":"vee","password":"password1","role":"viewer"});
        assert_eq!(admin.call("POST", "/api/users", Some(vee)).await.0, StatusCode::CREATED);
        let mut viewer = Client::new(state.clone(), "127.0.0.1:5001");
        assert_eq!(viewer.login("vee", "password1").await, StatusCode::OK);

        assert_eq!(viewer.call("GET", "/pilot/api/settings", None).await.0, StatusCode::FORBIDDEN);
        let (st, v) = admin.call("GET", "/pilot/api/settings", None).await;
        assert_eq!(st, StatusCode::OK);
        let defaults = &v["provider_defaults"];
        assert_eq!(defaults["anthropic"]["models"][0], "claude-opus-5-5");
        assert!(defaults["openai"]["models"].as_array().unwrap().contains(&json!("gpt-4o")));
        assert!(defaults["gemini"]["models"].as_array().unwrap().contains(&json!("gemini-2.5-flash")));

        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://127.0.0.1:{}", l.local_addr().unwrap().port());
        let srv = std::thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            let mut buf = [0u8; 8192];
            let n = c.read(&mut buf).unwrap();
            let body = r#"{"data":[{"id":"gpt-5"},{"id":"gpt-5-mini"}]}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
                body.len()
            );
            c.write_all(resp.as_bytes()).unwrap();
            String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase()
        });
        let prof = json!({"provider":"openai","model":"gpt-5","base_url": base,"api_key":"sk-http-profile-4242","tier":"strong"});
        assert_eq!(admin.call("PUT", "/pilot/api/profiles/oa", Some(prof)).await.0, StatusCode::OK);

        let ask = json!({"profile":"oa"});
        assert_eq!(viewer.call("POST", "/pilot/api/settings/models", Some(ask.clone())).await.0, StatusCode::FORBIDDEN);
        let (st, v) = admin.call("POST", "/pilot/api/settings/models", Some(ask)).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v, json!({"provider":"openai","models":["gpt-5","gpt-5-mini"],"source":"live"}));
        let req = srv.join().unwrap();
        assert!(req.starts_with("get /v1/models ") && req.contains("authorization: bearer sk-http-profile-4242"));

        let (_, profiles) = admin.call("GET", "/pilot/api/profiles", None).await;
        assert!(!profiles.to_string().contains("sk-http-profile"));
        assert_eq!(profiles["profiles"][0]["inherits_default_key"], false);
        assert_eq!(profiles["routes"]["ask_ticket"]["effective_profile"], "oa");
        assert_eq!(profiles["routes"]["ask_ticket"]["effective_model"], "gpt-5");
        assert_eq!(profiles["routes"]["ask_ticket"]["effective_configured"], true);
    }

    async fn mcp(state: &Arc<State>, token: &str, tool: &str, args: serde_json::Value) -> (bool, serde_json::Value) {
        let body =
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": args}});
        let mut req = Request::builder()
            .method("POST")
            .uri("/mcp")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::from(body.to_string()))
            .unwrap();
        req.extensions_mut().insert(ConnectInfo("127.0.0.1:6000".parse::<SocketAddr>().unwrap()));
        let res = router(state.clone()).oneshot(req).await.unwrap();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or_default();
        let r = &v["result"];
        let text = r["content"][0]["text"].as_str().unwrap_or("").to_string();
        let parsed = serde_json::from_str(&text).unwrap_or(json!(text));
        (!r["isError"].as_bool().unwrap_or(true), parsed)
    }

    #[tokio::test]
    async fn a_run_token_calls_tools_over_mcp_as_its_role_allows_and_stops_with_its_run() {
        let state = Arc::new(State::for_test());
        state.store.create_user("alice", "h", "admin", 1).unwrap();
        state.store.create_user("vee", "h", "viewer", 1).unwrap();
        // A viewer's run: the viewer role's tools, nothing more, nothing less.
        let ro = crate::run_token::issue(
            &state,
            crate::run_token::RunRef::Thread { run_id: "run_ro", owner: "vee" },
            60_000,
        )
        .unwrap();
        let listed = rpc(&state, &ro, "tools/list", json!({})).await;
        let names: Vec<&str> =
            listed["result"]["tools"].as_array().unwrap().iter().filter_map(|t| t["name"].as_str()).collect();
        let viewer = crate::api_ops::Principal::for_test(&state, "vee", "viewer", true);
        let role_tools: Vec<String> =
            crate::mcp::tools_for(&state, &viewer).iter().map(|t| t["name"].as_str().unwrap().to_string()).collect();
        assert_eq!(names, role_tools, "a run token lists exactly its role's tools");
        assert!(names.contains(&"list_hosts"), "{names:?}");
        assert!(!names.contains(&"create_action_group"), "a viewer has no write tools");
        let (ok, v) = mcp(&state, &ro, "create_action_group", json!({"name": "g1", "os": "linux"})).await;
        assert!(!ok && v.to_string().contains("tool_not_allowed"), "{v}");
        assert!(state.store.groups().unwrap().is_empty());

        let full = crate::run_token::Held::issue(
            &state,
            crate::run_token::RunRef::Thread { run_id: "run_full", owner: "alice" },
        )
        .unwrap();
        let (ok, v) = mcp(&state, &full.token, "create_action_group", json!({"name": "g2", "os": "linux"})).await;
        assert!(ok, "{v}");
        let token = full.token.clone();
        drop(full);
        let gone = rpc(&state, &token, "tools/list", json!({})).await;
        assert!(gone.to_string().contains("has ended"), "{gone}");
    }

    #[tokio::test]
    async fn a_run_token_reads_its_context_card_reports_its_own_ai_calls_and_gets_full_prompts() {
        let state = Arc::new(State::for_test());
        state.store.create_user("alice", "h", "operator", 1).unwrap();
        let (ask_id, _) = crate::ask::create(
            &state,
            crate::ask::NewRequest {
                source: "web",
                requester: "alice",
                text: "check the disk",
                payload: json!(null),
                reply_to: json!({}),
                dedup_key: "",
            },
        )
        .unwrap();
        let c = crate::ask::claim(&state, "runner", None).unwrap().unwrap();
        assert_eq!(c.id, ask_id);

        let (ok, v) = mcp(&state, &c.token, "get_context_card", json!({})).await;
        assert!(ok && v["card"].as_str().unwrap().contains("<context_card"), "{v}");

        let own = format!("ask_{ask_id}_{}", c.run_id);
        let call = json!({"run_id": own, "consumer": "ask", "provider": "anthropic", "model": "m1",
                          "input_tokens": 120, "output_tokens": 30, "cost_micros": 900});
        let (ok, v) = mcp(&state, &c.token, "report_ai_call", call).await;
        assert!(ok, "{v}");
        let audit = state.store.audit_recent(20).unwrap();
        let e = audit.iter().find(|e| e.action == "ai.call").expect("ai.call recorded");
        assert_eq!(
            (e.actor.as_str(), e.target.as_str()),
            (format!("alice (ask #{ask_id}, ai agent)").as_str(), own.as_str())
        );
        assert!(e.detail.contains("in=120") && e.detail.contains("out=30"), "{}", e.detail);
        assert!(!audit.iter().any(|e| e.action == "mcp.call" && e.target == "report_ai_call"), "not audited twice");

        let other = json!({"run_id": "ask_999_1", "provider": "anthropic", "model": "m1"});
        let (ok, v) = mcp(&state, &c.token, "report_ai_call", other).await;
        assert!(!ok && v.to_string().contains("not a run of this token"), "{v}");

        // Both are open to any run token, whatever its role.
        let ro = crate::run_token::issue(
            &state,
            crate::run_token::RunRef::Thread { run_id: "run_ro2", owner: "alice" },
            60_000,
        )
        .unwrap();
        assert!(mcp(&state, &ro, "get_context_card", json!({})).await.0);
        assert!(
            mcp(&state, &ro, "report_ai_call", json!({"run_id": "run_ro2", "provider": "p", "model": "m"})).await.0
        );

        // prompts/get with full=true: the same system prompt the built-in runner sends, and its hash.
        let full =
            rpc(&state, &c.token, "prompts/get", json!({"name": "work_ask", "arguments": {"full": "true"}})).await;
        let want = crate::ai::prompt_store::compose_for_task(&state, "work_ask");
        assert_eq!(full["result"]["messages"][0]["content"]["text"], json!(want.system));
        assert_eq!(full["result"]["_meta"]["prompt_sha256"], json!(want.prompt_sha256));
        let short = rpc(&state, &c.token, "prompts/get", json!({"name": "work_ask"})).await;
        assert_ne!(short["result"]["messages"][0]["content"]["text"], json!(want.system), "unchanged without full");
        let base = rpc(&state, &c.token, "prompts/get", json!({"name": "base", "arguments": {"full": "true"}})).await;
        assert!(base["error"].is_object(), "base is not a task prompt: {base}");
    }

    async fn rpc(state: &Arc<State>, token: &str, method: &str, params: serde_json::Value) -> serde_json::Value {
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
        let mut req = Request::builder()
            .method("POST")
            .uri("/mcp")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::from(body.to_string()))
            .unwrap();
        req.extensions_mut().insert(ConnectInfo("127.0.0.1:6000".parse::<SocketAddr>().unwrap()));
        let res = router(state.clone()).oneshot(req).await.unwrap();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice(&bytes).unwrap_or_default()
    }

    /// A setup token is told to lead setup when it connects; the setup prompt and checklist work over MCP.
    #[tokio::test]
    async fn a_setup_token_is_led_into_setup_over_mcp() {
        let state = Arc::new(State::for_test());
        let mut admin = Client::new(state.clone(), "127.0.0.1:5000");
        admin.call("POST", "/api/setup", Some(json!({"username":"admin","password":"password"}))).await;
        admin.login("admin", "password").await;
        let (_, t) = admin
            .call("POST", "/api/mcp-tokens", Some(json!({"name":"ai_setup","role":"ai-setup","expires_hours":24})))
            .await;
        let setup_tok = t["token"].as_str().unwrap().to_string();
        let (_, t) = admin.call("POST", "/api/mcp-tokens", Some(json!({"name":"ai_op","role":"operator"}))).await;
        let op_tok = t["token"].as_str().unwrap().to_string();

        let init = rpc(&state, &setup_tok, "initialize", json!({})).await;
        let text = init["result"]["instructions"].as_str().unwrap_or("");
        assert!(text.contains("SETUP IS NOT FINISHED") && text.contains("get_setup_status"), "{text}");
        assert!(init["result"]["capabilities"]["prompts"].is_object());
        let init = rpc(&state, &op_tok, "initialize", json!({})).await;
        assert!(!init["result"]["instructions"].as_str().unwrap_or("").contains("SETUP IS NOT FINISHED"));

        let prompts = rpc(&state, &setup_tok, "prompts/list", json!({})).await;
        assert_eq!(prompts["result"]["prompts"][0]["name"], json!("setup"));
        let got = rpc(&state, &setup_tok, "prompts/get", json!({"name": "setup"})).await;
        assert!(got["result"]["messages"][0]["content"]["text"].as_str().unwrap().contains("get_setup_status"));
        // The three incident setup prompts: listed, and each returns its text from library/prompts.
        let names: Vec<&str> =
            prompts["result"]["prompts"].as_array().unwrap().iter().filter_map(|p| p["name"].as_str()).collect();
        for (name, must) in [
            ("setup_incident_source", "create_event_source"),
            ("setup_incident_grouping", "propose_grouping"),
            ("setup_incident_response", "propose_response"),
        ] {
            assert!(names.contains(&name), "{name} in {names:?}");
            let got = rpc(&state, &setup_tok, "prompts/get", json!({"name": name})).await;
            let text = got["result"]["messages"][0]["content"]["text"].as_str().unwrap_or("");
            assert!(text.contains(must) && !text.contains("---"), "{name}: {text}");
        }

        let (ok, v) = mcp(&state, &setup_tok, "get_setup_status", json!({})).await;
        assert!(ok, "{v}");
        assert_eq!((v["complete"].clone(), v["next_step"].clone()), (json!(false), json!("hosts")));
        let (ok, g) = mcp(&state, &setup_tok, "get_reference", json!({"topic": "setup"})).await;
        assert!(ok && g["text"].as_str().unwrap().contains("match_library(host)"), "{g}");
        let (st, h) = admin.call("GET", "/api/setup-status", None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(h["steps"].as_array().unwrap().len(), 16);
    }

    /// Temporary accounts and tokens stop working at their expiry, for people and tokens alike;
    /// an ai-setup token proposes settings and an admin confirms them.
    #[tokio::test]
    async fn temporary_accounts_and_ai_setup_end_to_end() {
        let state = Arc::new(State::for_test());
        let mut admin = Client::new(state.clone(), "127.0.0.1:5000");
        admin.call("POST", "/api/setup", Some(json!({"username":"admin","password":"password"}))).await;
        admin.login("admin", "password").await;

        // A temporary contractor account works until it expires.
        let c = json!({"username":"contractor","password":"password1","role":"operator","expires_hours":8});
        assert_eq!(admin.call("POST", "/api/users", Some(c)).await.0, StatusCode::CREATED);
        let mut con = Client::new(state.clone(), "127.0.0.1:5001");
        con.login("contractor", "password1").await;
        assert_eq!(con.call("GET", "/api/me", None).await.0, StatusCode::OK);
        state.store.set_user_expiry("contractor", now_ms() - 1).unwrap();
        assert_eq!(con.call("GET", "/api/me", None).await.0, StatusCode::UNAUTHORIZED, "session ends");
        let (st, _) =
            con.call("POST", "/api/login", Some(json!({"username":"contractor","password":"password1"}))).await;
        assert_ne!(st, StatusCode::OK, "no new login");
        let bad = json!({"username":"x2","password":"password1","expires_hours":100000});
        assert_eq!(admin.call("POST", "/api/users", Some(bad)).await.0, StatusCode::BAD_REQUEST);

        // An ai-setup token, temporary for 8 hours .
        let (_, t) = admin
            .call("POST", "/api/mcp-tokens", Some(json!({"name":"ai_setup_2","role":"ai-setup","expires_hours":8})))
            .await;
        let tok = t["token"].as_str().unwrap().to_string();
        let (ok, v) =
            mcp(&state, &tok, "create_action_group", json!({"name":"web","os":"linux","description":"web servers"}))
                .await;
        assert!(ok, "ai-setup manages groups: {v}");
        // It decides nothing and changes no settings directly; it proposes.
        let (ok, _) = mcp(&state, &tok, "review_actionflow", json!({"name":"x","sha256":"y"})).await;
        assert!(!ok);
        let (ok, v) = mcp(
            &state,
            &tok,
            "propose_change",
            json!({"kind":"settings","payload":{"language":"ko"},"reason":"team writes Korean"}),
        )
        .await;
        assert!(ok, "{v}");
        let id = v["proposal_id"].as_i64().unwrap();
        let (st, _) = admin.call("POST", &format!("/api/proposals/{id}/apply"), Some(json!({"note":"ok"}))).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(crate::approval::content_language(&state), "ko");

        // Expired: MCP refuses with the reason; extending brings it back.
        let tid = state.store.mcp_tokens().unwrap().into_iter().find(|t| t.name == "ai_setup_2").unwrap().id;
        state.store.set_token_expiry(tid, now_ms() - 1).unwrap();
        let (ok, _) = mcp(&state, &tok, "list_action_groups", json!({})).await;
        assert!(!ok, "expired token refused");
        let (st, _) =
            admin.call("PUT", &format!("/api/mcp-tokens/{tid}/expiry"), Some(json!({"expires_hours":8}))).await;
        assert_eq!(st, StatusCode::OK);
        let (ok, _) = mcp(&state, &tok, "list_action_groups", json!({})).await;
        assert!(ok, "extended");
    }

    /// Roles end to end: people and tokens get roles through the API, a custom role grants exactly
    /// its permissions, and tokens are judged by the same permission rules over MCP.
    #[tokio::test]
    async fn roles_and_permissions_end_to_end() {
        let state = Arc::new(State::for_test());
        let mut admin = Client::new(state.clone(), "127.0.0.1:5000");
        admin.call("POST", "/api/setup", Some(json!({"username":"admin","password":"password"}))).await;
        admin.login("admin", "password").await;

        // A person gets operator + supervisor by default.
        let (st, _) = admin.call("POST", "/api/users", Some(json!({"username":"kim","password":"password1"}))).await;
        assert_eq!(st, StatusCode::CREATED);
        let mut kim = Client::new(state.clone(), "127.0.0.1:5001");
        kim.login("kim", "password1").await;
        let (_, me) = kim.call("GET", "/api/me", None).await;
        assert_eq!(me["roles"], json!(["operator", "supervisor"]));
        // Getting Started is shown once per person.
        assert_eq!(me["welcome_seen"], json!(false));
        assert_eq!(kim.call("POST", "/api/me/welcome-seen", None).await.0, StatusCode::NO_CONTENT);
        assert_eq!(kim.call("GET", "/api/me", None).await.1["welcome_seen"], json!(true));
        assert!(me["permissions"].as_array().unwrap().iter().any(|p| p == "run.approve"));
        assert!(!me["permissions"].as_array().unwrap().iter().any(|p| p == "self.decide"));
        assert_eq!(kim.call("GET", "/api/users", None).await.0, StatusCode::FORBIDDEN);

        // Unknown roles and permissions are refused.
        let bad = json!({"username":"x1","password":"password1","role":"ghost"});
        assert_eq!(admin.call("POST", "/api/users", Some(bad)).await.0, StatusCode::BAD_REQUEST);
        let badrole = json!({"name":"weird","permissions":["view","fly"]});
        assert_eq!(admin.call("POST", "/api/roles", Some(badrole)).await.0, StatusCode::BAD_REQUEST);

        // A custom role: read the audit log, nothing else of admin's.
        let auditor = json!({"name":"auditor","description":"reads audit","permissions":["view","audit.read"]});
        assert_eq!(admin.call("POST", "/api/roles", Some(auditor)).await.0, StatusCode::OK);
        admin.call("POST", "/api/users", Some(json!({"username":"aud","password":"password1","role":"auditor"}))).await;
        let mut aud = Client::new(state.clone(), "127.0.0.1:5002");
        aud.login("aud", "password1").await;
        assert_eq!(aud.call("GET", "/api/audit", None).await.0, StatusCode::OK);
        assert_eq!(aud.call("GET", "/api/users", None).await.0, StatusCode::FORBIDDEN);
        assert_eq!(admin.call("DELETE", "/api/roles/auditor", None).await.0, StatusCode::CONFLICT, "still held");
        assert_eq!(admin.call("DELETE", "/api/roles/operator", None).await.0, StatusCode::BAD_REQUEST, "built-in");
        // The level must be a severity or empty.
        let runner = json!({"name":"runner","permissions":["view","run.execute"],"run_max":"minor"});
        assert_eq!(admin.call("POST", "/api/roles", Some(runner)).await.0, StatusCode::OK);
        assert_eq!(state.store.role("runner").unwrap().unwrap().run_max, "minor");
        assert_eq!(state.store.perms_of("runner").run_max, Some(actionbook::Severity::Minor));
        let bad_run = json!({"name":"runner","permissions":["view"],"run_max":"extreme"});
        assert_eq!(admin.call("PUT", "/api/roles/runner", Some(bad_run)).await.0, StatusCode::BAD_REQUEST);
        let none = json!({"name":"runner","permissions":["view","run.execute"],"run_max":""});
        assert_eq!(admin.call("PUT", "/api/roles/runner", Some(none)).await.0, StatusCode::OK);
        assert_eq!(state.store.perms_of("runner").run_max, None, "'' = cannot run");

        // AI tools: separate operator and supervisor tokens.
        let (st, _) = admin.call("POST", "/api/mcp-tokens", Some(json!({"name":"no_role","role":""}))).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "a token needs at least one role");
        let (_, op) = admin.call("POST", "/api/mcp-tokens", Some(json!({"name":"ai_op","role":"operator"}))).await;
        let (_, sup) = admin.call("POST", "/api/mcp-tokens", Some(json!({"name":"ai_sup","role":"supervisor"}))).await;
        let (op, sup) = (op["token"].as_str().unwrap().to_string(), sup["token"].as_str().unwrap().to_string());
        let flow = "/**\n * @description = test flow\n */\nACTION \"F1\" {\n  STEP \"s\" {\n    report({ok: 1});\n    ok();\n  }\n}\n";
        let (ok, v) = mcp(&state, &op, "create_actionflow", json!({"name":"f1","content":flow})).await;
        assert!(ok, "operator token writes flows: {v}");
        let (ok, _) =
            mcp(&state, &sup, "create_actionflow", json!({"name":"f2","content":flow.replace("f1","f2")})).await;
        assert!(!ok, "supervisor token does not write");
        let (_, f) = mcp(&state, &op, "get_actionflow", json!({"name":"f1"})).await;
        let sha = f["item"]["sha256"].as_str().unwrap_or_default().to_string();
        assert!(!sha.is_empty(), "sha256 in {f}");
        let (ok, v) = mcp(&state, &op, "review_actionflow", json!({"name":"f1","sha256":sha,"note":"x"})).await;
        assert!(!ok, "operator token has no flow.review: {v}");
        // Give the operator token supervisor too: it may review, but not its own flow.
        let id = state.store.mcp_tokens().unwrap().into_iter().find(|t| t.name == "ai_op").unwrap().id;
        let (st, _) = admin
            .call("PUT", &format!("/api/mcp-tokens/{id}/roles"), Some(json!({"role":"operator,supervisor"})))
            .await;
        assert_eq!(st, StatusCode::OK);
        let (ok, v) = mcp(&state, &op, "review_actionflow", json!({"name":"f1","sha256":sha,"note":"x"})).await;
        assert!(!ok && v.to_string().contains("self_decision"), "own flow needs self.decide: {v}");
        let (ok, v) =
            mcp(&state, &sup, "review_actionflow", json!({"name":"f1","sha256":sha,"note":"looks fine"})).await;
        assert!(ok, "the supervisor token reviews someone else's flow: {v}");
        // The person (operator + supervisor) follows the same rule as the token.
        let (st, _) = kim.call("POST", "/api/flows/f1/review", Some(json!({"sha256": sha, "note": "x"}))).await;
        assert_ne!(st, StatusCode::FORBIDDEN, "kim may review others' flows");
        // Roles reference lists the custom role as a column.
        let (_, r) = mcp(&state, &sup, "get_reference", json!({"topic":"roles"})).await;
        assert!(r["role_names"].as_array().unwrap().iter().any(|n| n == "auditor"));
    }

    #[tokio::test]
    async fn setup_needs_code_from_loopback_too() {
        // A reverse proxy on the same machine makes every remote browser look like loopback.
        for peer in ["127.0.0.1:5000", "[::1]:5000", "10.0.0.9:5000"] {
            let state = Arc::new(State::for_test());
            *state.setup_code.lock().unwrap() = Some("abc123".into());
            let mut c = Client::new(state.clone(), peer);
            let (_, v) = c.call("GET", "/api/setup", None).await;
            assert_eq!(v["code_required"], true, "{peer}");
            let b = |code: &str| json!({"username":"admin","password":"password","code":code});
            for bad in ["", "  ", "wrong"] {
                assert_eq!(c.call("POST", "/api/setup", Some(b(bad))).await.0, StatusCode::FORBIDDEN, "{peer} {bad:?}");
            }
            assert_eq!(state.store.user_count().unwrap(), 0, "{peer}");
            assert_eq!(c.call("POST", "/api/setup", Some(b("abc123"))).await.0, StatusCode::CREATED, "{peer}");
            let (_, v) = c.call("GET", "/api/setup", None).await;
            assert_eq!(v["code_required"], false, "{peer}");
        }
    }

    #[tokio::test]
    async fn remote_setup_needs_code_and_lockout_works() {
        let state = Arc::new(State::for_test());
        *state.setup_code.lock().unwrap() = Some("abc123".into());
        let mut c = Client::new(state.clone(), "10.0.0.9:5000");
        let (_, v) = c.call("GET", "/api/setup", None).await;
        assert_eq!(v["code_required"], true);
        let b = |code: &str| json!({"username":"admin","password":"password","code":code});
        assert_eq!(c.call("POST", "/api/setup", Some(b("wrong"))).await.0, StatusCode::FORBIDDEN);
        assert_eq!(c.call("POST", "/api/setup", Some(b("abc123"))).await.0, StatusCode::CREATED);

        for _ in 0..5 {
            assert_eq!(c.login("admin", "bad-password").await, StatusCode::UNAUTHORIZED);
        }
        assert_eq!(c.login("admin", "password").await, StatusCode::TOO_MANY_REQUESTS);
    }

    /// A decided deploy request keeps showing what it changed, not a diff against itself.
    #[tokio::test]
    async fn a_deployed_request_still_shows_its_change() {
        let state = Arc::new(State::for_test());
        let mut c = Client::new(state.clone(), "127.0.0.1:5000");
        c.call("POST", "/api/setup", Some(json!({"username":"admin","password":"password"}))).await;
        c.login("admin", "password").await;
        let (st, v) = c.call("POST", "/api/action-groups", Some(json!({"name":"g1","os":"linux"}))).await;
        assert!(st.is_success(), "group: {v}");
        let file = "up:\n  description: \"Uptime\"\n  type: shell\n  severity: normal\n  command: uptime\n";
        let (st, v) =
            c.call("POST", "/api/functions", Some(json!({"name":"sys","os":"linux","content":file,"note":"v1"}))).await;
        assert!(st.is_success(), "save: {v}");
        let body = json!({"name":"sys","os":"linux","version":1,"base_version":0,"action_group":"g1","purpose":"t"});
        let (st, v) = c.call("POST", "/api/deploy-requests", Some(body)).await;
        assert!(st.is_success(), "request: {v}");
        let id = v["id"].as_str().unwrap().to_string();
        let (st, v) =
            c.call("POST", &format!("/api/deploy-requests/{id}/decide"), Some(json!({"approve":true,"note":""}))).await;
        assert!(st.is_success(), "decide: {v}");

        let (_, d) = c.call("GET", &format!("/api/deploy-requests/{id}"), None).await;
        assert_eq!(d["status"], json!("deployed"));
        assert_eq!(d["impact"]["kind"], json!("add"), "{}", d["impact"]);
        assert_eq!(d["impact"]["change"]["added"], json!(["up"]));
        assert_eq!(d["impact"]["old_content"], json!(""));
        assert_eq!(d["impact"]["deployed_version"], json!(1), "the group runs v1 now");
    }

    /// Several files leave a group at once; a file an ActionBook imports stays and says who uses it.
    #[tokio::test]
    async fn undeploy_several_files_from_a_group() {
        let state = Arc::new(State::for_test());
        let mut c = Client::new(state.clone(), "127.0.0.1:5000");
        c.call("POST", "/api/setup", Some(json!({"username":"admin","password":"password"}))).await;
        c.login("admin", "password").await;
        c.call("POST", "/api/action-groups", Some(json!({"name":"g1","os":"linux"}))).await;
        for n in ["sys", "net", "dsk"] {
            let file =
                format!("{n}_up:\n  description: \"Uptime\"\n  type: shell\n  severity: normal\n  command: uptime\n");
            let (st, v) =
                c.call("POST", "/api/functions", Some(json!({"name":n,"os":"linux","content":file,"note":"v1"}))).await;
            assert!(st.is_success(), "save {n}: {v}");
            let body = json!({"name":n,"os":"linux","version":1,"base_version":0,"action_group":"g1","purpose":"t"});
            let (_, v) = c.call("POST", "/api/deploy-requests", Some(body)).await;
            let id = v["id"].as_str().unwrap().to_string();
            let (st, v) = c
                .call("POST", &format!("/api/deploy-requests/{id}/decide"), Some(json!({"approve":true,"note":""})))
                .await;
            assert!(st.is_success(), "decide {n}: {v}");
        }
        let book = "/**\n * @description = test\n */\nimport sys;\nACTION \"B1\" {\n  STEP \"s\" {\n    report({up: sys_up()});\n    ok();\n  }\n}\n";
        let (st, v) = c.call("POST", "/api/scripts/book", Some(json!({"name":"b1","content":book}))).await;
        assert!(st.is_success(), "book: {v}");

        let (st, v) = c.call("POST", "/api/action-groups/g1/undeploy", Some(json!({"dry_run":true}))).await;
        assert!(st.is_success(), "{v}");
        let ok =
            |v: &Value, n: &str| v["files"].as_array().unwrap().iter().find(|f| f["name"] == n).unwrap()["ok"].clone();
        assert_eq!(ok(&v, "sys"), json!(false), "{v}");
        assert_eq!(ok(&v, "net"), json!(true));
        assert_eq!(v["removed"], json!(0), "a dry run removes nothing");
        assert_eq!(c.call("POST", "/api/action-groups/g1/undeploy", Some(json!({}))).await.0, StatusCode::BAD_REQUEST);

        let (_, v) = c.call("POST", "/api/action-groups/g1/undeploy", Some(json!({"names":["sys","net"]}))).await;
        assert_eq!(v["removed"], json!(1), "{v}");
        let left: Vec<String> =
            state.store.deployments(Some("g1"), None).unwrap().into_iter().map(|d| d.name).collect();
        assert_eq!(left, vec!["dsk".to_string(), "sys".to_string()]);

        // force takes it out anyway, and Audit says which books still import it.
        let (st, v) = c.call("POST", "/api/functions/linux/sys/undeploy", Some(json!({"action_group":"g1"}))).await;
        assert_eq!(st, StatusCode::CONFLICT, "{v}");
        let (_, v) =
            c.call("POST", "/api/action-groups/g1/undeploy", Some(json!({"names":["sys"],"force":true}))).await;
        assert_eq!(v["removed"], json!(1), "{v}");
        let a = state.store.audit_recent(50).unwrap();
        assert!(a.iter().any(|x| x.detail.contains("forced, still imported by b1")), "audit");

        // Delete from VSERV: only when no group has it; a book import needs force.
        let (st, v) = c.call("DELETE", "/api/functions/linux/dsk", None).await;
        assert_eq!(st, StatusCode::CONFLICT, "dsk is still deployed: {v}");
        let (st, _) = c.call("DELETE", "/api/functions/linux/net", None).await;
        assert!(st.is_success(), "net is deployed nowhere");
        assert!(state.store.function_versions("net", "linux").unwrap().is_empty());
        let (_, v) = c.call("DELETE", "/api/functions/linux/sys?dry_run=true", None).await;
        assert_eq!(v["used_by"], json!(["b1"]), "{v}");
        assert_eq!(c.call("DELETE", "/api/functions/linux/sys", None).await.0, StatusCode::CONFLICT);
        assert!(c.call("DELETE", "/api/functions/linux/sys?force=true", None).await.0.is_success());
    }

    /// A book a workflow uses is not deleted without force; the dry run names the workflow.
    #[tokio::test]
    async fn deleting_a_book_a_workflow_uses_needs_force() {
        let state = Arc::new(State::for_test());
        let mut c = Client::new(state.clone(), "127.0.0.1:5000");
        c.call("POST", "/api/setup", Some(json!({"username":"admin","password":"password"}))).await;
        c.login("admin", "password").await;
        let book = "/**\n * @description = test\n */\nACTION \"B1\" {\n  STEP \"s\" {\n    report({ok: 1});\n    ok();\n  }\n}\n";
        assert!(c.call("POST", "/api/scripts/book", Some(json!({"name":"b1","content":book}))).await.0.is_success());
        let book2 = book.replace("b1", "b2").replace("B1", "B2");
        assert!(c.call("POST", "/api/scripts/book", Some(json!({"name":"b2","content":book2}))).await.0.is_success());
        let flow = "/**\n * @description = test\n * @param = hosts: hosts, required, \"Hosts\"\n */\nACTION \"F\" {\n  STEP \"run\" {\n    for h in params.hosts {\n      book_run(h, \"b1\");\n    }\n    ok();\n  }\n}\n";
        let (st, v) = c.call("POST", "/api/scripts/flow", Some(json!({"name":"f1","content":flow}))).await;
        assert!(st.is_success(), "flow: {v}");

        let (_, v) = c.call("DELETE", "/api/scripts/book/b1?dry_run=true", None).await;
        assert_eq!(v["flows"], json!(["f1"]), "{v}");
        assert_eq!(c.call("DELETE", "/api/scripts/book/b1", None).await.0, StatusCode::CONFLICT);
        assert!(c.call("DELETE", "/api/scripts/book/b2", None).await.0.is_success(), "b2 is used by nothing");
        assert!(c.call("DELETE", "/api/scripts/book/b1?force=true", None).await.0.is_success());
    }

    /// Before a run the host count is unknown; the summary says so in words, not a placeholder.
    #[tokio::test]
    async fn book_summary_has_no_placeholder_before_a_run() {
        let state = Arc::new(State::for_test());
        let mut c = Client::new(state.clone(), "127.0.0.1:5000");
        c.call("POST", "/api/setup", Some(json!({"username":"admin","password":"password"}))).await;
        c.login("admin", "password").await;
        let book = "/**\n * @description = test\n */\nACTION \"B1\" {\n  STEP \"s\" {\n    report({ok: 1});\n    ok();\n  }\n}\n";
        let (st, v) = c.call("POST", "/api/scripts/book", Some(json!({"name":"b1","content":book}))).await;
        assert!(st.is_success(), "save: {v}");
        let (_, b) = c.call("GET", "/api/scripts/book/b1", None).await;
        let summary = b["analysis"]["summary"].to_string();
        assert!(!summary.contains("<N>"), "{summary}");
        assert!(summary.contains("on the chosen host(s)"), "{summary}");
    }

    #[tokio::test]
    async fn every_person_makes_their_own_ai_tokens_within_their_roles() {
        let state = Arc::new(State::for_test());
        let mut admin = Client::new(state.clone(), "127.0.0.1:5000");
        admin.call("POST", "/api/setup", Some(json!({"username":"admin","password":"password"}))).await;
        admin.login("admin", "password").await;
        for (u, r) in [("kim", "operator,supervisor"), ("lee", "viewer")] {
            let b = json!({"username": u, "password": "password1", "role": r});
            assert_eq!(admin.call("POST", "/api/users", Some(b)).await.0, StatusCode::CREATED);
        }
        let mut kim = Client::new(state.clone(), "127.0.0.1:5001");
        assert_eq!(kim.login("kim", "password1").await, StatusCode::OK);

        // Offered roles are only those within kim's: no admin, no ai-setup.
        let (_, v) = kim.call("GET", "/api/me/tokens", None).await;
        let offered: Vec<&str> = v["roles"].as_array().unwrap().iter().map(|r| r["name"].as_str().unwrap()).collect();
        assert!(offered.contains(&"operator") && offered.contains(&"ai-supervisor"), "{offered:?}");
        assert!(!offered.contains(&"admin") && !offered.contains(&"ai-setup"), "{offered:?}");
        assert_eq!(v["prefix"], "kim_");

        let (st, t) = kim.call("POST", "/api/me/tokens", Some(json!({"name":"op","role":"operator"}))).await;
        assert_eq!(st, StatusCode::OK, "{t}");
        assert_eq!(t["name"], "kim_op");
        assert_eq!(t["upper_approver"], "kim");
        let tok = t["token"].as_str().unwrap().to_string();
        assert_eq!(state.store.approvers_of("mcp:kim_op").unwrap(), vec!["kim".to_string()]);
        let (ok, _) = mcp(&state, &tok, "list_hosts", json!({})).await;
        assert!(ok, "the own token works over MCP");

        for role in ["admin", "ai-setup"] {
            let (st, _) = kim.call("POST", "/api/me/tokens", Some(json!({"name":"x","role":role}))).await;
            assert_eq!(st, StatusCode::FORBIDDEN, "{role} is beyond kim");
        }

        // A viewer can make one too, but only a viewer token.
        let mut lee = Client::new(state.clone(), "127.0.0.1:5002");
        lee.login("lee", "password1").await;
        let (st, _) = lee.call("POST", "/api/me/tokens", Some(json!({"name":"ai","role":"viewer"}))).await;
        assert_eq!(st, StatusCode::OK);
        let (st, _) = lee.call("POST", "/api/me/tokens", Some(json!({"name":"op","role":"operator"}))).await;
        assert_eq!(st, StatusCode::FORBIDDEN);

        // Each sees and revokes only their own.
        let (_, v) = lee.call("GET", "/api/me/tokens", None).await;
        assert_eq!(v["tokens"].as_array().unwrap().len(), 1);
        let kid = state.store.mcp_tokens().unwrap().into_iter().find(|t| t.name == "kim_op").unwrap().id;
        assert_eq!(lee.call("POST", &format!("/api/me/tokens/{kid}/revoke"), None).await.0, StatusCode::NOT_FOUND);
        assert_eq!(kim.call("POST", &format!("/api/me/tokens/{kid}/revoke"), None).await.0, StatusCode::OK);
        let (ok, _) = mcp(&state, &tok, "list_hosts", json!({})).await;
        assert!(!ok, "a revoked token stops working");
    }

    /// A personal token is its own account: it keeps working when its owner is disabled (who must
    /// first stop being its upper approver), and never outlasts a temporary owner.
    #[tokio::test]
    async fn own_token_outlives_its_disabled_owner_but_not_a_temporary_one() {
        let state = Arc::new(State::for_test());
        let mut admin = Client::new(state.clone(), "127.0.0.1:5000");
        admin.call("POST", "/api/setup", Some(json!({"username":"admin","password":"password"}))).await;
        admin.login("admin", "password").await;
        let b = json!({"username":"kim","password":"password1","role":"operator"});
        assert_eq!(admin.call("POST", "/api/users", Some(b)).await.0, StatusCode::CREATED);
        let b = json!({"username":"temp","password":"password1","role":"operator","expires_hours":8});
        assert_eq!(admin.call("POST", "/api/users", Some(b)).await.0, StatusCode::CREATED);

        let mut kim = Client::new(state.clone(), "127.0.0.1:5001");
        kim.login("kim", "password1").await;
        let (_, t) = kim.call("POST", "/api/me/tokens", Some(json!({"name":"op","role":"operator"}))).await;
        let kim_tok = t["token"].as_str().unwrap().to_string();
        assert!(mcp(&state, &kim_tok, "list_hosts", json!({})).await.0);

        // The owner is the token's upper approver, so disabling them is refused until that moves.
        let (st, v) = admin.call("PUT", "/api/users/kim", Some(json!({"disabled":true}))).await;
        assert_eq!(st, StatusCode::CONFLICT, "{v}");
        assert!(v["error"].as_str().unwrap().contains("upper approver of mcp:kim_op"), "{v}");
        let mv = json!({"upper_approver": "admin"});
        let (st, v) = admin.call("POST", "/api/users/kim/transfer", Some(mv)).await;
        assert_eq!((st, v["blockers"].clone()), (StatusCode::OK, json!([])), "{v}");
        assert_eq!(admin.call("PUT", "/api/users/kim", Some(json!({"disabled":true}))).await.0, StatusCode::NO_CONTENT);
        // A token is its own account: it keeps working; the list only notes its creator is inactive.
        assert!(mcp(&state, &kim_tok, "list_hosts", json!({})).await.0, "owner disabled, token still works");
        assert!(crate::api_ops::Principal::load(&state, "mcp:kim_op").is_ok());
        let (_, v) = admin.call("GET", "/api/mcp-tokens", None).await;
        let listed = v["tokens"].as_array().unwrap().iter().find(|t| t["name"] == "kim_op").unwrap().clone();
        assert_eq!(listed["owner_inactive"], true, "shown as information: {listed}");

        // A temporary person's token ends no later than they do, whatever end was asked for.
        let mut temp = Client::new(state.clone(), "127.0.0.1:5002");
        temp.login("temp", "password1").await;
        let owner_end = state.store.user("temp").unwrap().unwrap().expires_ms;
        for (name, hours) in [("forever", json!(0)), ("long", json!(2000)), ("short", json!(1))] {
            let b = json!({"name": name, "role": "operator", "expires_hours": hours});
            let (st, t) = temp.call("POST", "/api/me/tokens", Some(b)).await;
            assert_eq!(st, StatusCode::OK, "{t}");
        }
        let end = |n: &str| state.store.mcp_tokens().unwrap().into_iter().find(|t| t.name == n).unwrap().expires_ms;
        assert_eq!(end("temp_forever"), owner_end);
        assert_eq!(end("temp_long"), owner_end);
        assert!(end("temp_short") > 0 && end("temp_short") < owner_end);

        // A token keeps its own end date: with it cleared by hand, the owner's end does not stop it.
        let (_, t) = temp.call("POST", "/api/me/tokens", Some(json!({"name":"late","role":"operator"}))).await;
        let temp_tok = t["token"].as_str().unwrap().to_string();
        let id = state.store.mcp_tokens().unwrap().into_iter().find(|t| t.name == "temp_late").unwrap().id;
        state.store.set_token_expiry(id, 0).unwrap();
        assert!(mcp(&state, &temp_tok, "list_hosts", json!({})).await.0);
        state.store.set_user_expiry("temp", now_ms() - 1).unwrap();
        assert!(mcp(&state, &temp_tok, "list_hosts", json!({})).await.0, "a token is its own account");

        // A token an admin issued has no owner and is not tied to that admin's account.
        let (st, t) = admin.call("POST", "/api/mcp-tokens", Some(json!({"name":"ops_ai","role":"ai-operator"}))).await;
        assert_eq!(st, StatusCode::OK, "{t}");
        assert!(mcp(&state, t["token"].as_str().unwrap(), "list_hosts", json!({})).await.0);
    }

    #[tokio::test]
    async fn setup_adds_library_addons_through_deploy_requests() {
        let state = Arc::new(State::for_test());
        let mut admin = Client::new(state.clone(), "127.0.0.1:5000");
        admin.call("POST", "/api/setup", Some(json!({"username":"admin","password":"password"}))).await;
        admin.login("admin", "password").await;
        let (_, t) = admin
            .call("POST", "/api/mcp-tokens", Some(json!({"name":"ai_setup","role":"ai-setup","expires_hours":24})))
            .await;
        let tok = t["token"].as_str().unwrap().to_string();

        let (ok, v) = mcp(&state, &tok, "list_library", json!({"os":"linux"})).await;
        assert!(ok && v["addons"].as_array().unwrap().len() >= 10, "{v}");
        assert_eq!(v["base"]["addon"], "base");

        // An add-on needs an existing group: no group is made from software.
        let (ok, v) = mcp(&state, &tok, "install_library", json!({"addon":"nginx","group":"order-web-linux"})).await;
        assert!(!ok && v.as_str().unwrap_or("").contains("create_action_group"), "{v}");

        // Creating an OS + business group asks to deploy base; the admin decides.
        let (ok, v) = mcp(&state, &tok, "create_action_group", json!({"name":"order-web-linux","os":"linux"})).await;
        assert!(ok, "{v}");
        let files: Vec<&str> = v["base"]["function_files"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["function_file"].as_str().unwrap())
            .collect();
        assert!(files.contains(&"os_basic") && !files.contains(&"nginx"), "{v}");
        assert!(!files.contains(&"brew"), "darwin-only files stay out of a linux group: {files:?}");
        let n_base = files.len();

        // Adding nginx: only its files, its tag on the group.
        let (ok, v) = mcp(&state, &tok, "install_library", json!({"addon":"nginx","group":"order-web-linux"})).await;
        assert!(ok, "{v}");
        assert_eq!(v["group"]["state"], "existing; add-on tags added");
        assert_eq!(v["group"]["tags"], json!(["role=web"]));
        let files: Vec<&str> =
            v["function_files"].as_array().unwrap().iter().map(|f| f["function_file"].as_str().unwrap()).collect();
        assert!(
            files.contains(&"nginx_basic") && files.contains(&"nginx") && !files.contains(&"os_basic"),
            "{files:?}"
        );
        assert!(
            v["function_files"]
                .as_array()
                .unwrap()
                .iter()
                .all(|f| f["state"] == "deploy requested" && f["assignees"] == json!(["admin"])),
            "{v}"
        );
        assert_eq!(v["actionbooks"][0]["state"], "waits until its function files are deployed");
        let n = files.len();

        // Again before the decision: nothing new.
        let (_, v) = mcp(&state, &tok, "install_library", json!({"addon":"nginx","group":"order-web-linux"})).await;
        assert_eq!(v["group"]["state"], "existing");
        assert_eq!(v["function_files"][0]["state"], "waiting for a decision", "{v}");
        assert_eq!(state.store.deploy_requests().unwrap().len(), n_base + n);

        // The setup token decides nothing; the admin deploys.
        let id = v["function_files"][0]["request_id"].as_str().unwrap().to_string();
        let (ok, _) = mcp(&state, &tok, "decide_deploy_request", json!({"request_id": id, "approve": true})).await;
        assert!(!ok);
        let decide_all = |admin: &mut Client| {
            let pending: Vec<_> =
                state.store.deploy_requests().unwrap().into_iter().filter(|d| d.status == "pending").collect();
            let mut admin = std::mem::replace(admin, Client::new(state.clone(), "127.0.0.1:5000"));
            async move {
                for d in pending {
                    let (st, v) = admin
                        .call(
                            "POST",
                            &format!("/api/deploy-requests/{}/decide", d.id),
                            Some(json!({"approve": true, "note": ""})),
                        )
                        .await;
                    assert_eq!(st, StatusCode::OK, "{}: {v}", d.name);
                }
                admin
            }
        };
        // The files of one install come as one bundle; the admin deploys them all at once, naming
        // the requests the list showed and the bundle version it carried.
        let bundle = v["bundle"].as_str().unwrap().to_string();
        let (_, list) = admin.call("GET", "/api/deploy-requests?scope=pending", None).await;
        let shown: Vec<&Value> =
            list["requests"].as_array().unwrap().iter().filter(|r| r["bundle"] == json!(bundle)).collect();
        assert_eq!(shown.len(), n, "{list}");
        let ids: Vec<&Value> = shown.iter().map(|r| &r["id"]).collect();
        let version = &shown[0]["bundle_version"];
        let path = format!("/api/deploy-requests/bundle/{bundle}/decide");
        let (st, _) = admin.call("POST", &path, Some(json!({"approve": true, "note": ""}))).await;
        assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "a bundle decision must say what was shown");
        let part = json!({"approve": true, "note": "", "expected_ids": ids[1..], "bundle_version": version});
        let (st, v) = admin.call("POST", &path, Some(part)).await;
        assert_eq!(st, StatusCode::CONFLICT, "{v}");
        assert!(v["error"].as_str().unwrap().starts_with("bundle_scope_mismatch:"), "{v}");
        assert!(state.store.bundle_requests(&bundle).unwrap().iter().all(|d| d.status == "pending"));
        let all = json!({"approve": true, "note": "", "expected_ids": ids, "bundle_version": version});
        let (st, v) = admin.call("POST", &path, Some(all.clone())).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["results"].as_array().unwrap().len(), n, "{v}");
        assert!(v["results"].as_array().unwrap().iter().all(|r| r["status"] == "deployed"), "{v}");
        // Sent again, it finds the bundle decided: changed since it was shown, so the list is read again.
        let (st, v) = admin.call("POST", &path, Some(all)).await;
        assert_eq!(st, StatusCode::CONFLICT, "{v}");
        assert!(
            v["error"].as_str().unwrap().starts_with("bundle_scope_mismatch: nothing in this bundle is pending"),
            "{v}"
        );
        let none = json!({"approve": true, "note": "", "expected_ids": [], "bundle_version": ""});
        let (st, _) = admin.call("POST", "/api/deploy-requests/bundle/no-such-bundle/decide", Some(none)).await;
        assert_eq!(st, StatusCode::NOT_FOUND, "a bundle that never was");
        admin = decide_all(&mut admin).await;

        // Then the add-on's ActionBooks are saved, valid; a third call changes nothing.
        let (_, v) = mcp(&state, &tok, "install_library", json!({"addon":"nginx","group":"order-web-linux"})).await;
        assert!(v["function_files"].as_array().unwrap().iter().all(|f| f["state"] == "deployed"), "{v}");
        let books: Vec<&str> =
            v["actionbooks"].as_array().unwrap().iter().map(|b| b["actionbook"].as_str().unwrap()).collect();
        assert_eq!(books, ["nginx_check"]);
        assert!(
            v["actionbooks"].as_array().unwrap().iter().all(|b| b["state"] == "saved" && b["valid"] != false),
            "{v}"
        );
        let (_, v) = mcp(&state, &tok, "install_library", json!({"addon":"nginx","group":"order-web-linux"})).await;
        assert_eq!(v["actionbooks"][0]["version"], 1, "{v}");

        // Several add-ons on one group; optional files that change the host only on purpose.
        let (_, v) = mcp(&state, &tok, "install_library", json!({"addon":"docker","group":"order-web-linux"})).await;
        assert_eq!(v["optional_not_deployed"], json!(["docker_change"]), "{v}");
        assert_eq!(v["group"]["tags"], json!(["role=web", "role=container"]), "{v}");
        // security has no clues and no tags: added on purpose, tags unchanged.
        let (ok, v) = mcp(&state, &tok, "install_library", json!({"addon":"security","group":"order-web-linux"})).await;
        assert!(ok, "{v}");
        assert_eq!(v["group"]["tags"], json!(["role=web", "role=container"]), "{v}");
        // Installing scanners is a separate book that needs the optional change files.
        let inst = v["actionbooks"].as_array().unwrap().iter().find(|b| b["actionbook"] == "security_install").unwrap();
        assert_eq!(inst["state"], "needs optional files: call again with optional: true", "{v}");

        // Unknown add-on, or no group: refused with a reason.
        let (ok, v) = mcp(&state, &tok, "install_library", json!({"addon":"nope","group":"order-web-linux"})).await;
        assert!(!ok && v.as_str().unwrap_or("").contains("choose from:"), "{v}");
        let (ok, _) = mcp(&state, &tok, "install_library", json!({"addon":"apache"})).await;
        assert!(!ok);

        // Every add-on on every OS it supports, in one group per OS, with optional files: requests
        // decided, then every ActionBook saves valid.
        let lib = crate::library::Library::load();
        for os in crate::content::OSES {
            let group = format!("all-{os}");
            let (ok, v) = mcp(&state, &tok, "create_action_group", json!({"name": group, "os": os})).await;
            assert!(ok, "{os}: {v}");
            let names: Vec<&str> =
                lib.addons.iter().filter(|t| lib.oses(t).contains(os)).map(|t| t.name.as_str()).collect();
            for t in &names {
                let (ok, v) =
                    mcp(&state, &tok, "install_library", json!({"addon": t, "group": group, "optional": true})).await;
                assert!(ok, "{t} on {os}: {v}");
            }
            admin = decide_all(&mut admin).await;
            for t in &names {
                let (_, v) =
                    mcp(&state, &tok, "install_library", json!({"addon": t, "group": group, "optional": true})).await;
                for b in v["actionbooks"].as_array().unwrap() {
                    assert_eq!(b["state"], "saved", "{t} on {os}: {v}");
                    assert_ne!(b["valid"], false, "{t} on {os}: {v}");
                }
            }
        }

        // A scan's severity grows with what it reads; preflight is light, installing changes the host.
        for (book, want) in [
            ("security_preflight", "normal"),
            ("security_scan", "minor"),
            ("security_scan_paths", "warning"),
            ("security_scan_full", "major"),
            ("security_install", "warning"),
        ] {
            let b = state.store.book("book", book, None).unwrap().unwrap_or_else(|| panic!("{book} not saved"));
            let sev = crate::content::live_book_severity(&state, &b, Some(("all-linux", "linux")));
            assert_eq!(sev.as_str(), want, "{book}");
        }

        // The security setup step sees the groups with scanners and which of them still lack a schedule.
        let (_, st) = admin.call("GET", "/api/setup-status", None).await;
        let sec = st["steps"].as_array().unwrap().iter().find(|x| x["key"] == "security").unwrap().clone();
        assert_eq!(sec["state"], "partial", "{sec}");
        let facts = sec["facts"].as_str().unwrap();
        assert!(facts.contains("not scheduled: all-darwin, all-linux, order-web-linux"), "{sec}");
        assert!(!facts.contains("all-windows"), "no scanners on Windows: {sec}");
    }

    async fn bearer_call(
        state: &Arc<State>,
        method: &str,
        uri: &str,
        token: &str,
        body: Option<&str>,
        extra: &[(&str, String)],
    ) -> (StatusCode, serde_json::Value) {
        let mut b = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, format!("Bearer {token}"));
        for (k, v) in extra {
            b = b.header(*k, v);
        }
        let mut req = b.body(Body::from(body.unwrap_or("").to_string())).unwrap();
        req.extensions_mut().insert(ConnectInfo("127.0.0.1:6001".parse::<SocketAddr>().unwrap()));
        let res = router(state.clone()).oneshot(req).await.unwrap();
        let st = res.status();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        (st, serde_json::from_slice(&bytes).unwrap_or_default())
    }

    /// An ask request is handled for the person who sent it: the request token acts as them, waits
    /// for their approver, comes back when the decision is done, and finishes.
    #[tokio::test]
    async fn ask_requests_run_as_the_requester() {
        let state = Arc::new(State::for_test());
        let mut admin = Client::new(state.clone(), "127.0.0.1:5000");
        admin.call("POST", "/api/setup", Some(json!({"username":"admin","password":"password"}))).await;
        admin.login("admin", "password").await;
        admin.call("POST", "/api/users", Some(json!({"username":"kim","password":"password1"}))).await;
        state.store.set_approvers("kim", &["admin".to_string()], "admin", now_ms()).unwrap();
        admin.call("POST", "/api/action-groups", Some(json!({"name":"g1","os":"linux"}))).await;
        let file = "up:\n  description: \"Uptime\"\n  type: shell\n  severity: normal\n  command: uptime\n";
        admin.call("POST", "/api/functions", Some(json!({"name":"sys","os":"linux","content":file,"note":"v1"}))).await;

        let mut kim = Client::new(state.clone(), "127.0.0.1:5001");
        kim.login("kim", "password1").await;
        // Without an AI API profile a request is refused with the reason, never queued.
        let (st, v) = kim.call("POST", "/api/ask", Some(json!({"text":"deploy sys to g1"}))).await;
        assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE, "{v}");
        assert!(v["error"].as_str().unwrap_or("").contains("ai not configured"), "{v}");
        assert!(crate::ask::recent_for_user(&state, "kim", 10).unwrap().is_empty());
        crate::ask::enable_builtin_for_test(&state);
        let (st, v) = kim.call("POST", "/api/ask", Some(json!({"text":"deploy sys to g1"}))).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        let id = v["id"].as_i64().unwrap();

        // vserv claims it and makes a token owned by kim, for this request only.
        let c = crate::ask::claim(&state, "external:t", None).unwrap().expect("claimed");
        assert_eq!(c.id, id);
        assert!(crate::ask::claim(&state, "external:t", None).unwrap().is_none(), "one runner per request");
        let init = rpc(&state, &c.token, "initialize", json!({})).await;
        assert!(init["result"]["instructions"].as_str().unwrap().contains(&format!("ASK REQUEST #{id}")), "{init}");
        let tools = rpc(&state, &c.token, "tools/list", json!({})).await;
        assert!(tools.to_string().contains("complete_ask"));
        let (ok, v) = mcp(&state, &c.token, "get_ask", json!({})).await;
        assert!(ok && v["request"] == "deploy sys to g1" && v["you_act_as"] == "kim", "{v}");

        // Work is done as kim: the deploy request is kim's and goes to kim's approver.
        let body = json!({"name":"sys","os":"linux","version":1,"base_version":0,"action_group":"g1","purpose":"ask"});
        let (ok, v) = mcp(&state, &c.token, "request_deploy", body).await;
        assert!(ok, "{v}");
        let rid = v["id"].as_str().unwrap().to_string();
        let d = state.store.deploy_request(&rid).unwrap().unwrap();
        assert_eq!(d.requester, "kim");
        assert_eq!(d.assignees, vec!["admin".to_string()]);
        let (ok, v) = mcp(&state, &c.token, "decide_deploy_request", json!({"request_id": rid, "approve": true})).await;
        assert!(!ok, "kim's own request needs someone else: {v}");
        assert!(state
            .store
            .audit_recent(50)
            .unwrap()
            .iter()
            .any(|a| a.actor == format!("kim (ask #{id}, external agent)")));

        // Waiting ends the run; the token stops working.
        let (ok, v) = mcp(&state, &c.token, "wait_ask", json!({"request_id": rid})).await;
        assert!(ok, "{v}");
        let (ok, _) = mcp(&state, &c.token, "get_ask", json!({})).await;
        assert!(!ok, "the request token is gone");
        crate::ask::sweep(&state);
        assert_eq!(crate::ask::load(&state, id).unwrap().unwrap().status, "waiting");

        // The admin deploys; the request comes back and a runner finishes it.
        let (st, _) = admin
            .call("POST", &format!("/api/deploy-requests/{rid}/decide"), Some(json!({"approve":true,"note":""})))
            .await;
        assert_eq!(st, StatusCode::OK);
        crate::ask::sweep(&state);
        let i = crate::ask::load(&state, id).unwrap().unwrap();
        assert_eq!(i.status, "new");
        assert!(i.log.to_string().contains("deployed"), "{}", i.log);
        let c = crate::ask::claim(&state, "external:t", None).unwrap().unwrap();
        let (ok, v) = mcp(&state, &c.token, "complete_ask", json!({"result":"sys v1 is deployed to g1"})).await;
        assert!(ok, "{v}");
        let (_, v) = kim.call("GET", &format!("/api/ask/{id}"), None).await;
        assert_eq!(v["item"]["status"], "done", "{v}");
        assert_eq!(v["item"]["result"], "sys v1 is deployed to g1");
        assert_eq!(v["runs"].as_array().unwrap().len(), 2);
    }

    /// Everyone who can ask sees today's LLM budget before asking, without any provider secret.
    #[tokio::test]
    async fn ask_views_carry_the_daily_budget_for_every_role() {
        crate::secrets::init_for_test();
        let state = Arc::new(State::for_test());
        let key = "sk-ant-test-budget-0000000000009876";
        state.store.set_pilot_setting("llm.api_key", &vpilot::secrets::seal(key).unwrap(), "t", 1).unwrap();
        state.store.set_pilot_setting("llm.daily.max_tokens", "1000", "t", 1).unwrap();
        state.store.set_pilot_setting("llm.daily.max_cost_usd", "0", "t", 1).unwrap();
        // Budgets are VPILOT's (here: the one in this process).
        let pilot = &state.store.test_pilot;
        let id = vpilot::ai::reserve_budget(pilot, crate::ai::Provider::Anthropic, "m", "ask", "ask:1", "admin", 0, 0)
            .unwrap();
        let usage =
            crate::ai::Usage { input_tokens: 900, output_tokens: 100, cost_micros: 20_000, ..Default::default() };
        vpilot::ai::settle_budget(pilot, id, &usage);

        let mut admin = Client::new(state.clone(), "127.0.0.1:5000");
        admin.call("POST", "/api/setup", Some(json!({"username":"admin","password":"password"}))).await;
        admin.login("admin", "password").await;
        let user = json!({"username":"vee","password":"password1","role":"viewer"});
        assert_eq!(admin.call("POST", "/api/users", Some(user)).await.0, StatusCode::CREATED);
        let mut viewer = Client::new(state.clone(), "127.0.0.1:5001");
        assert_eq!(viewer.login("vee", "password1").await, StatusCode::OK);
        let (st, v) = viewer.call("POST", "/api/ask", Some(json!({"text":"how are the hosts?"}))).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        let ask_id = v["id"].as_i64().unwrap();

        for c in [&mut admin, &mut viewer] {
            let (st, list) = c.call("GET", "/api/ask", None).await;
            assert_eq!(st, StatusCode::OK, "{list}");
            let (st, one) = c.call("GET", &format!("/api/ask/{ask_id}"), None).await;
            assert_eq!(st, StatusCode::OK, "{one}");
            for b in [&list["runner"]["budget"], &one["budget"]] {
                assert_eq!(b["used_tokens"], 1000, "{b}");
                assert_eq!(b["used_cost_usd"], 0.02);
                assert_eq!(b["daily_max_tokens"], 1000);
                assert_eq!(b["remaining_tokens"], 0);
                assert!(b["remaining_cost_usd"].is_null());
                assert_eq!((b["tokens_exhausted"].as_bool(), b["cost_exhausted"].as_bool()), (Some(true), Some(false)));
                assert_eq!(b["exhausted"], true);
                assert_eq!(b["reset_at"], "00:00");
                assert!(b["timezone"].is_string());
            }
            let body = format!("{list}{one}");
            assert!(!body.contains(key) && !body.contains("api_key"), "secret leaked: {body}");
        }
    }

    /// Webhooks act as their source's owner; signatures and duplicates are checked; external runners
    /// never get requests from people with more permissions than their token.
    #[tokio::test]
    async fn ask_webhooks_and_external_runners() {
        crate::secrets::init_for_test();
        let state = Arc::new(State::for_test());
        crate::ask::enable_builtin_for_test(&state);
        let mut admin = Client::new(state.clone(), "127.0.0.1:5000");
        admin.call("POST", "/api/setup", Some(json!({"username":"admin","password":"password"}))).await;
        admin.login("admin", "password").await;
        admin
            .call("POST", "/api/users", Some(json!({"username":"mon","password":"password1","role":"operator"})))
            .await;

        let (st, v) = admin.call("POST", "/api/ask-sources", Some(json!({"name":"slack","owner":"mon"}))).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "reserved: {v}");
        let (st, v) = admin
            .call("POST", "/api/ask-sources", Some(json!({"name":"alerts","owner":"mon","secret":"s3cret"})))
            .await;
        assert_eq!(st, StatusCode::OK, "{v}");
        let tok = v["token"].as_str().unwrap().to_string();

        let body = r#"{"text":"disk full on web1","dedup_key":"web1-disk","callback_url":"ftp://x"}"#;
        let sig = |b: &str| format!("sha256={}", hex::encode(crate::chat::hmac_sha256(b"s3cret", b.as_bytes())));
        let (st, _) = bearer_call(&state, "POST", "/api/hook/ask/alerts", &tok, Some(body), &[]).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED, "unsigned");
        let (st, _) = bearer_call(
            &state,
            "POST",
            "/api/hook/ask/alerts",
            "vsrc_wrong",
            Some(body),
            &[("x-virca-signature", sig(body))],
        )
        .await;
        assert_eq!(st, StatusCode::UNAUTHORIZED, "wrong token");
        let (st, _) =
            bearer_call(&state, "POST", "/api/hook/ask/alerts", &tok, Some(body), &[("x-virca-signature", sig(body))])
                .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "callback must be http(s)");
        let body = r#"{"text":"disk full on web1","dedup_key":"web1-disk"}"#;
        let (st, v) =
            bearer_call(&state, "POST", "/api/hook/ask/alerts", &tok, Some(body), &[("x-virca-signature", sig(body))])
                .await;
        assert_eq!(st, StatusCode::ACCEPTED, "{v}");
        let id = v["id"].as_i64().unwrap();
        let (_, v) =
            bearer_call(&state, "POST", "/api/hook/ask/alerts", &tok, Some(body), &[("x-virca-signature", sig(body))])
                .await;
        assert_eq!((v["id"].as_i64(), v["duplicate"].as_bool()), (Some(id), Some(true)));
        let i = crate::ask::load(&state, id).unwrap().unwrap();
        assert_eq!((i.requester.as_str(), i.count), ("mon", 2));
        let (st, v) = bearer_call(&state, "GET", &format!("/api/hook/ask/alerts/{id}"), &tok, None, &[]).await;
        assert_eq!((st, v["status"].as_str()), (StatusCode::OK, Some("new")));

        // An external runner whose token has fewer permissions than mon gets nothing.
        admin.call("POST", "/api/roles", Some(json!({"name":"runner","permissions":["view","ask.work"]}))).await;
        let (_, t) = admin.call("POST", "/api/mcp-tokens", Some(json!({"name":"ext","role":"runner"}))).await;
        let ext = t["token"].as_str().unwrap().to_string();
        let (st, v) = bearer_call(&state, "GET", "/api/ask/count", &ext, None, &[]).await;
        assert_eq!((st, v["new"].as_i64()), (StatusCode::OK, Some(1)));
        let (_, v) = bearer_call(&state, "POST", "/api/ask/claim", &ext, None, &[]).await;
        assert!(v["id"].is_null(), "the runner token would widen mon: {v}");
        let (_, t) = admin.call("POST", "/api/mcp-tokens", Some(json!({"name":"ext2","role":"operator,runner"}))).await;
        let ext2 = t["token"].as_str().unwrap().to_string();
        let (_, v) = bearer_call(&state, "POST", "/api/ask/claim", &ext2, None, &[]).await;
        assert_eq!(v["id"].as_i64(), Some(id), "{v}");
        let rt = v["token"].as_str().unwrap().to_string();
        let (st, _) = bearer_call(&state, "POST", "/api/ask/claim", &rt, None, &[]).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "a request token claims nothing");
        let (ok, v) = mcp(&state, &rt, "complete_ask", json!({"result":"cleaned /var/log","status":"done"})).await;
        assert!(ok, "{v}");

        // A revoked source is closed; people without ask.manage cannot make sources.
        assert_eq!(admin.call("POST", "/api/ask-sources/alerts/revoke", None).await.0, StatusCode::OK);
        let (st, _) =
            bearer_call(&state, "POST", "/api/hook/ask/alerts", &tok, Some(body), &[("x-virca-signature", sig(body))])
                .await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);
        let mut mon = Client::new(state.clone(), "127.0.0.1:5002");
        mon.login("mon", "password1").await;
        assert_eq!(
            mon.call("POST", "/api/ask-sources", Some(json!({"name":"x","owner":"mon"}))).await.0,
            StatusCode::FORBIDDEN
        );
        let (_, v) = mon.call("GET", "/api/ask", None).await;
        assert_eq!(v["items"].as_array().unwrap().len(), 1, "mon sees their own: {v}");
    }

    #[test]
    fn web_ui_invariants() {
        let raw = include_str!("../../../web/src/contracts/ui-contract.json");
        let contract: Value = serde_json::from_str(raw).expect("parse ui-contract.json");

        // 1. Every permission string referenced in ui-contract.json must exist in perms::CATALOG.
        let mut checked_perms = 0usize;
        let mut check_perm = |p: &str, ctx: &str| {
            assert!(
                crate::perms::known(p),
                "ui-contract.json references unknown permission '{p}' in {ctx}; add it to crates/vserv/src/perms.rs::CATALOG or fix the typo"
            );
            checked_perms += 1;
        };

        for p in contract["permissions"].as_array().expect("permissions array") {
            check_perm(p.as_str().expect("permission string"), "permissions");
        }
        for pillar in contract["pillars"].as_array().expect("pillars array") {
            let pid = pillar["id"].as_str().unwrap_or("?");
            for item in pillar["items"].as_array().expect("pillar items") {
                let view = item["view"].as_str().unwrap_or("?");
                if view == "settings" {
                    assert_eq!(
                        item["derivedFromSettings"].as_bool(),
                        Some(true),
                        "settings nav item must derive visibility from settingsPages"
                    );
                    assert!(
                        item["permissions"].as_array().is_none_or(|a| a.is_empty()),
                        "do not hand-sync permissions on sidebar settings item"
                    );
                }
                for p in item["permissions"].as_array().into_iter().flatten() {
                    check_perm(p.as_str().expect("nav permission"), &format!("pillars.{pid}.{view}"));
                }
            }
        }
        let mut settings_count = 0usize;
        for group in contract["settingsPages"].as_array().expect("settingsPages array") {
            let gname = group["group"].as_str().unwrap_or("?");
            for item in group["items"].as_array().expect("settings group items") {
                settings_count += 1;
                let key = item["key"].as_str().unwrap_or("?");
                for p in item["permissions"].as_array().expect("settings item permissions") {
                    check_perm(p.as_str().expect("settings permission"), &format!("settingsPages.{gname}.{key}"));
                }
            }
        }
        assert!(checked_perms >= 20, "expected >=20 permission checks in ui-contract.json, got {checked_perms}");
        assert_eq!(settings_count, 11, "ui-contract.json must declare all 11 settings pages");

        // 2. Button labels referenced in backend guidance constants must exist in ui-contract.json.
        let labels: Vec<&str> = contract["requiredButtonLabels"]
            .as_array()
            .expect("requiredButtonLabels array")
            .iter()
            .filter_map(|v| v["label"].as_str())
            .collect();
        let declared: Vec<(&str, &str)> = contract["requiredButtonLabels"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| (v["source"].as_str().unwrap_or(""), v["label"].as_str().unwrap_or("")))
            .collect();
        let used = [
            ("approval::RUN_PERSON_STEP", "Approve and run"),
            ("approval::RUN_PERSON_STEP", "Reject"),
            ("requests::DEPLOY_PERSON_STEP", "Deploy"),
            ("requests::DEPLOY_PERSON_STEP", "Deploy all"),
        ];
        for (src, label) in used {
            assert!(
                labels.contains(&label),
                "ui-contract.json is missing UI button text '{label}' referenced by {src}"
            );
        }
        assert_eq!(declared, used, "ui-contract.json requiredButtonLabels must name the Rust source of each label");
        assert!(crate::approval::RUN_PERSON_STEP.contains("Approve and run"));
        assert!(crate::requests::DEPLOY_PERSON_STEP.contains("Deploy"));
        assert!(crate::requests::DEPLOY_PERSON_STEP.contains("Deploy all"));

        // 2b. Every Web UI link the server sends (notifications, Slack cards, incident runs, invites)
        // is declared in ui-contract.json, which the Web UI test resolves to a registered route.
        let links: Vec<&str> = contract["serverDeepLinks"]
            .as_array()
            .expect("serverDeepLinks array")
            .iter()
            .map(|v| v["link"].as_str().expect("link"))
            .collect();
        let sent = [
            "approvals",              // chat_cards: approval list
            "approvals/{id}",         // notify approval events, chat_ingest, chat_cards, incidents::actions::runs_of
            "ask/{id}",               // chat_cards Ask card, chat_ingest
            "books/{name}",           // notify script events
            "flows/{name}",           // notify script events
            "hosts/{vid}",            // notify host events
            "invite/{token}",         // invite links (api.rs, chat.rs)
            "mcp",                    // notify token events
            "requests",               // chat_cards deploy bundles
            "requests/deploy/{id}",   // notify deploy events, chat_ingest, chat_cards
            "runs/exec/{id}",         // notify run events, chat_ingest, incidents::actions::runs_of
            "runs/flow/{id}",         // notify run events, chat_ingest, incidents::actions::runs_of
            "schedules/{id}",         // notify schedule events, chat_cards
            "settings/alert",         // incident source events (alias of settings/event)
            "settings/notifications", // notify delivery failures
            "settings/proposals",     // notify proposal events
            "users",                  // notify user events, chat_cards link requests
        ];
        assert_eq!(links, sent, "ui-contract.json serverDeepLinks must list exactly the links vserv sends, sorted");
        for (src, needle) in [
            ("chat_cards.rs", "/#approvals\""),
            ("chat_cards.rs", "/#ask/{}"),
            ("chat_cards.rs", "/#users\""),
            ("chat_cards.rs", "\"requests\""),
            ("notify.rs", "\"settings/notifications\""),
            ("notify.rs", "\"settings/proposals\""),
            ("notify.rs", "format!(\"hosts/{vid}\")"),
            ("notify.rs", "format!(\"schedules/{}\""),
            ("notify.rs", "\"flows\" } else { \"books\" }"),
            ("chat.rs", "/#invite/{tok}"),
        ] {
            let text = match src {
                "chat_cards.rs" => include_str!("chat_cards.rs"),
                "notify.rs" => include_str!("notify.rs"),
                _ => include_str!("chat.rs"),
            };
            assert!(text.contains(needle), "{src} no longer sends {needle}; update serverDeepLinks");
        }

        // 3. The Proposals settings page must be visible to every permission proposals::needs() can require.
        let prop_perms: Vec<&str> = contract["settingsPages"]
            .as_array()
            .expect("settingsPages array")
            .iter()
            .flat_map(|g| g["items"].as_array().into_iter().flatten())
            .find(|i| i["key"].as_str() == Some("proposals"))
            .expect("proposals entry missing in ui-contract.json settingsPages")["permissions"]
            .as_array()
            .expect("proposals permissions")
            .iter()
            .filter_map(Value::as_str)
            .collect();
        for kind in ["setting", "role_limits", "upper_approver", "default_approvers", "invite_user", "change_user"] {
            let need = crate::proposals::needs(kind);
            assert!(
                prop_perms.contains(&need),
                "ui-contract.json settingsPages proposals entry is missing `{need}` required for proposal kind `{kind}`"
            );
        }
    }

    #[tokio::test]
    async fn levels_are_compared_on_every_group_when_granting_roles_or_setting_a_default() {
        let state = Arc::new(State::for_test());
        let mut admin = Client::new(state.clone(), "127.0.0.1:5110");
        assert_eq!(
            admin.call("POST", "/api/setup", Some(json!({"username":"boss","password":"password"}))).await.0,
            StatusCode::CREATED
        );
        assert_eq!(admin.login("boss", "password").await, StatusCode::OK);
        let boss = crate::api_ops::Principal::for_test(&state, "boss", "admin", false);
        let g = crate::groups::GroupBody {
            name: "prod".into(),
            os: "linux".into(),
            description: String::new(),
            tags: vec![],
        };
        crate::groups::create(&state, &boss, &g).unwrap();
        // lead: major by default, minor on prod. wide: minor by default, major on prod.
        let roles = [
            json!({"name": "lead-role", "permissions": ["view", "run.execute", "users.manage", "roles.manage"], "run_max": "major"}),
            json!({"name": "wide", "permissions": ["view", "run.execute"], "run_max": "minor"}),
        ];
        for r in roles {
            assert_eq!(admin.call("POST", "/api/roles", Some(r)).await.0, StatusCode::OK);
        }
        for (role, level) in [("lead-role", "minor"), ("wide", "major")] {
            let body = json!({"limits": [{"action_group": "prod", "level": level}]});
            let (st, v) = admin.call("PUT", &format!("/api/roles/{role}/group-limits"), Some(body)).await;
            assert_eq!(st, StatusCode::OK, "{v}");
        }
        let lead_user = json!({"username": "lead", "password": "password1", "role": "lead-role"});
        assert_eq!(admin.call("POST", "/api/users", Some(lead_user)).await.0, StatusCode::CREATED);
        let mut lead = Client::new(state.clone(), "127.0.0.1:5111");
        assert_eq!(lead.login("lead", "password1").await, StatusCode::OK);
        // wide runs more than lead on prod: lead cannot give it to anyone, though its default is lower.
        let (st, v) = lead
            .call("POST", "/api/users", Some(json!({"username": "w", "password": "password2", "role": "wide"})))
            .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{v}");
        // A default applies on prod too: lead cannot set one above its own level there.
        let (st, v) = lead
            .call("POST", "/api/roles", Some(json!({"name": "mine", "permissions": ["view"], "run_max": "warning"})))
            .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{v}");
        let (st, v) = lead
            .call("POST", "/api/roles", Some(json!({"name": "mine", "permissions": ["view"], "run_max": "minor"})))
            .await;
        assert_eq!(st, StatusCode::OK, "{v}");
    }

    #[tokio::test]
    async fn privilege_escalation_is_blocked_across_users_roles_and_tokens() {
        let state = Arc::new(State::for_test());
        let mut admin = Client::new(state.clone(), "127.0.0.1:5100");
        assert_eq!(
            admin.call("POST", "/api/setup", Some(json!({"username":"boss","password":"password"}))).await.0,
            StatusCode::CREATED
        );
        assert_eq!(admin.login("boss", "password").await, StatusCode::OK);

        // Create a limited custom role that can manage users, roles, and tokens, but lacks `admin` / `run.execute`.
        let limited_role = json!({
            "name": "delegated-mgr",
            "description": "limited manager",
            "permissions": ["view", "users.manage", "roles.manage", "tokens.manage"],
            "run_max": "minor"
        });
        assert_eq!(admin.call("POST", "/api/roles", Some(limited_role)).await.0, StatusCode::OK);
        assert_eq!(
            admin
                .call(
                    "POST",
                    "/api/users",
                    Some(json!({"username":"mgr","password":"password1","role":"delegated-mgr"}))
                )
                .await
                .0,
            StatusCode::CREATED
        );
        assert_eq!(
            admin
                .call("POST", "/api/users", Some(json!({"username":"bob","password":"password2","role":"viewer"})))
                .await
                .0,
            StatusCode::CREATED
        );
        let (_, tok) = admin.call("POST", "/api/mcp-tokens", Some(json!({"name":"bot_v","role":"viewer"}))).await;
        assert!(tok["token"].as_str().is_some());
        let tok_id = state.store.mcp_tokens().unwrap().into_iter().find(|t| t.name == "bot_v").unwrap().id;

        let mut mgr = Client::new(state.clone(), "127.0.0.1:5101");
        assert_eq!(mgr.login("mgr", "password1").await, StatusCode::OK);

        // Cannot create an admin user or elevate an existing user to admin/operator.
        assert_eq!(
            mgr.call("POST", "/api/users", Some(json!({"username":"evil","password":"password3","role":"admin"})))
                .await
                .0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(mgr.call("PUT", "/api/users/bob", Some(json!({"role":"admin"}))).await.0, StatusCode::FORBIDDEN);
        // Cannot create a role with permissions or a level above own.
        assert_eq!(
            mgr.call(
                "POST",
                "/api/roles",
                Some(json!({"name":"esc-perm","permissions":["view","run.execute"],"run_max":""}))
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            mgr.call(
                "POST",
                "/api/roles",
                Some(json!({"name":"esc-ceil","permissions":["view"],"run_max":"critical"}))
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
        // Cannot create or escalate an MCP token above own permissions.
        assert_eq!(
            mgr.call("POST", "/api/mcp-tokens", Some(json!({"name":"bot_admin","role":"admin"}))).await.0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            mgr.call("PUT", &format!("/api/mcp-tokens/{tok_id}/roles"), Some(json!({"role":"admin"}))).await.0,
            StatusCode::FORBIDDEN
        );
    }

    /// An agent acting for someone never decides: a webhook Ask of a requester with an approver role
    /// cannot approve, not someone else's run and not its own; a person decides.
    #[tokio::test]
    async fn a_webhook_ask_never_decides_even_when_its_requester_could() {
        let state = Arc::new(State::for_test());
        let mut admin = Client::new(state.clone(), "127.0.0.1:5110");
        assert_eq!(
            admin.call("POST", "/api/setup", Some(json!({"username":"boss","password":"password"}))).await.0,
            StatusCode::CREATED
        );
        assert_eq!(admin.login("boss", "password").await, StatusCode::OK);
        state.store.create_user("sup", "h", "supervisor", 1).unwrap();
        // sup is the approver runs are assigned to.
        state.store.set_setting(crate::approvers::DEFAULT_KEY, r#"["sup"]"#, "boss", 1).unwrap();
        let (st, src) = admin.call("POST", "/api/ask-sources", Some(json!({"name":"ticket_hook","owner":"sup"}))).await;
        assert_eq!(st, StatusCode::OK, "{src}");
        let (ask_id, _) = crate::ask::create(
            &state,
            crate::ask::NewRequest {
                source: "ticket_hook",
                requester: "sup",
                text: "approve what is waiting",
                payload: json!(null),
                reply_to: json!({}),
                dedup_key: "",
            },
        )
        .unwrap();
        let claimed = crate::ask::claim(&state, "runner", None).unwrap().unwrap();
        assert_eq!(claimed.id, ask_id);
        let principal = crate::run_token::principal(&state, &claimed.token).unwrap();
        assert!(principal.has("run.approve") && principal.perms.run_max == Some(actionbook::Severity::Major));

        let flow_src = "/**\n * @description = Hook flow\n */\nACTION \"Go\" { STEP \"s\" { ok(\"ok\"); } }\n";
        crate::content::save_script(&state, "flow", "f_hook", flow_src, "boss").unwrap();
        let flow = state.store.book("flow", "f_hook", None).unwrap().unwrap();
        let boss_p = crate::api_ops::Principal::for_test(&state, "boss", "admin", false);
        crate::api_ops::review_flow(&state, &boss_p, "f_hook", &flow.sha256, "ok").unwrap();
        let sev = crate::content::LiveSeverity::for_test(actionbook::Severity::Warning);
        let none = std::collections::BTreeMap::new();
        // Someone else's run, within the ceiling: approved, like the person could.
        let op_p = crate::api_ops::Principal::for_test(&state, "op_req", "operator", false);
        let ap = crate::approval::request(&state, &op_p, "flow", &flow, sev, "", &none, "go").unwrap();
        let ap_id = ap["approval_id"].as_str().unwrap().to_string();
        let (ok, res) = mcp(&state, &claimed.token, "approve_run", json!({"approval_id": ap_id})).await;
        assert!(!ok && res.to_string().contains("decision tools are for a direct caller"), "{res}");
        assert_eq!(state.store.approval(&ap_id).unwrap().unwrap().status, "pending");
        // Its own request: refused, as for the person (supervisor has no self.decide).
        let sup_p = crate::api_ops::Principal::for_test(&state, "sup", "supervisor", false);
        let own = crate::approval::request(&state, &sup_p, "flow", &flow, sev, "", &none, "go").unwrap();
        let own_id = own["approval_id"].as_str().unwrap().to_string();
        let (ok, res) = mcp(&state, &claimed.token, "approve_run", json!({"approval_id": own_id})).await;
        assert!(!ok, "own request: {res}");
        assert_eq!(state.store.approval(&own_id).unwrap().unwrap().status, "pending");
    }

    #[tokio::test]
    async fn passwords_never_leak_to_responses_or_audit_log() {
        let state = Arc::new(State::for_test());
        let mut c = Client::new(state.clone(), "127.0.0.1:5120");
        let sentinels = ["S3ntinelSetupPass!", "S3ntinelUserPass!", "S3ntinelNewPass!", "S3ntinelBadPass!"];

        let (_, r1) = c.call("POST", "/api/setup", Some(json!({"username":"boss","password": sentinels[0]}))).await;
        let _ = c.login("boss", sentinels[3]).await; // failed login
        assert_eq!(c.login("boss", sentinels[0]).await, StatusCode::OK);
        let (_, r2) = c
            .call("POST", "/api/users", Some(json!({"username":"u1","password": sentinels[1],"role":"operator"})))
            .await;
        let (_, r3) =
            c.call("POST", "/api/me/password", Some(json!({"current": sentinels[0], "new": sentinels[2]}))).await;

        let audit_json = serde_json::to_string(&state.store.audit_recent(100).unwrap()).unwrap();
        let joined = format!("{r1}\n{r2}\n{r3}\n{audit_json}");
        for s in sentinels {
            assert!(!joined.contains(s), "password sentinel leaked into response or audit log");
        }
    }

    #[tokio::test]
    async fn book_and_group_execution_preflight_params_host_and_group_condition_scoping() {
        let state = Arc::new(State::for_test());
        state.store.create_user("boss", "h", "admin", 1).unwrap();
        let boss = crate::api_ops::Principal::for_test(&state, "boss", "admin", false);

        // Two groups with different OS / hosts sharing tag `env=prod`.
        crate::groups::create(
            &state,
            &boss,
            &crate::groups::GroupBody {
                name: "g-web".into(),
                os: "linux".into(),
                description: "web".into(),
                tags: vec![],
            },
        )
        .unwrap();
        crate::groups::create(
            &state,
            &boss,
            &crate::groups::GroupBody {
                name: "g-db".into(),
                os: "linux".into(),
                description: "db".into(),
                tags: vec![],
            },
        )
        .unwrap();
        let mk_host = |id: &str, name: &str, group: &str, st: &str| {
            let h = virca_proto::msg::Hello {
                virca_id: id.into(),
                version: "0.1".into(),
                hostname: name.into(),
                os_type: "linux".into(),
                os_name: "linux".into(),
                os_version: "1".into(),
                os_arch: "x86_64".into(),
                action_group: group.into(),
                tags: vec!["env=prod".into()],
                fingerprint: format!("fp-{id}"),
                cores: 2,
                heartbeat_interval_sec: 5,
                started_ms: 0,
                run_user: String::new(),
            };
            state.store.upsert_hello(&h, st, 1).unwrap();
        };
        mk_host("h-web", "web-1", "g-web", "accepted");
        mk_host("h-db", "db-1", "g-db", "accepted");
        mk_host("h-pend", "pend-1", "g-web", "pending");

        // Deploy a warning function to g-web only.
        let yaml =
            "restart_it:\n  description: \"Restart\"\n  type: shell\n  severity: warning\n  command: \"echo ok\"\n";
        let f = crate::content::save_function_file(&state, "svc", "linux", yaml, "boss", "").unwrap();
        state.store.set_function_state("svc", "linux", f.version, &["draft"], "approved", "boss", "", 1).unwrap();
        state.store.deploy("g-web", "svc", "linux", f.version, "boss", 1).unwrap();

        let book_src = "/**\n * @description = Restart service\n * @param = mode: enum(fast|safe), required, \"Mode\"\n * @param = dry: bool=false, \"Dry run\"\n */\nimport svc;\nACTION \"Restart\" { STEP \"go\" { restart_it(); ok(\"done\"); } }\n";
        crate::content::save_script(&state, "book", "svc_act", book_src, "boss").unwrap();

        // 1. Invalid enum or missing required param on execute_book fails before creating any approval row.
        let mut bad_p = std::collections::BTreeMap::new();
        bad_p.insert("mode".into(), "bogus".into());
        let err = crate::api_ops::execute_book(&state, &boss, "h-web", "svc_act", bad_p, 0, "test").await.unwrap_err();
        assert_eq!(err.0, StatusCode::BAD_REQUEST);
        assert!(err.1.contains("invalid_params"), "{}", err.1);
        assert!(state.store.approvals(false, 20).unwrap().is_empty(), "must not create approval on bad params");

        // 2. Unaccepted host fails before creating an approval row.
        let mut ok_p = std::collections::BTreeMap::new();
        ok_p.insert("mode".into(), "safe".into());
        let err = crate::api_ops::execute_book(&state, &boss, "h-pend", "svc_act", ok_p.clone(), 0, "test")
            .await
            .unwrap_err();
        assert_eq!(err.0, StatusCode::BAD_REQUEST);
        assert!(err.1.contains("host_not_accepted"), "{}", err.1);

        // 3. Host in g-db (missing deployed import) fails before creating an approval row.
        let err =
            crate::api_ops::execute_book(&state, &boss, "h-db", "svc_act", ok_p.clone(), 0, "test").await.unwrap_err();
        assert_eq!(err.0, StatusCode::BAD_REQUEST);
        assert!(err.1.contains("function_not_deployed"), "{}", err.1);
        assert!(state.store.approvals(false, 20).unwrap().is_empty());

        // 4. group_targets with `tag:env=prod` scopes to g-web even though g-db also has tag `env=prod`.
        let (_, vids, _, _) = crate::api_ops::group_targets(&state, "g-web", "tag:env=prod", "svc_act").unwrap();
        assert_eq!(vids, vec!["h-web".to_string()]);
        // Explicit foreign group in condition is rejected.
        assert!(crate::api_ops::group_targets(&state, "g-web", "group:g-db&tag:env=prod", "svc_act").is_err());
        // 5. The role's Runs up to, for people and AI alike: above it a person's run is sent for
        //    approval (not refused); an AI schedule's run within it starts without a per-run
        //    approval and the schedule's rule is recorded, and above it is refused.
        let role = |name: &str, max: &str| {
            state
                .store
                .db
                .lock()
                .unwrap()
                .execute(
                    "INSERT INTO role_def (name, permissions, run_max) VALUES (?1, '[\"view\",\"run.execute\"]', ?2)",
                    rusqlite::params![name, max],
                )
                .unwrap();
        };
        role("cap_normal", "normal");
        role("cap_warning", "warning");
        state.store.create_user("capper", "x", "cap_normal", 0).unwrap();
        let person = crate::api_ops::Principal::for_test(&state, "capper", "cap_normal", false);
        let r = crate::api_ops::execute_book(&state, &person, "h-web", "svc_act", ok_p.clone(), 0, "t").await.unwrap();
        assert_eq!(r["status"], "pending_approval", "above the limit: sent for approval, not refused");
        assert_eq!(r["run_limit"], "normal");
        let capped = |role: &str| {
            crate::api_ops::Principal::for_test(&state, "capper", role, false)
                .with_unattended(Some(crate::api_ops::Trigger::schedule("nightly", "capper")))
        };
        let low = capped("cap_normal");
        let at = |sev| crate::content::LiveSeverity::for_test(sev);
        assert!(
            matches!(
                low.run_gate(&state, "b", at(actionbook::Severity::Normal), &[]).unwrap(),
                crate::api_ops::RunGate::Start(Some(_))
            ),
            "normal allows normal"
        );
        let e = low.run_gate(&state, "b", at(actionbook::Severity::Minor), &[]).unwrap_err();
        assert_eq!(e.1, "above the run limit of role cap_normal (normal): b is minor");
        let before = state.store.approvals(false, 50).unwrap().len();
        let err = crate::api_ops::execute_in_group(&state, &low, "g-web", "", "svc_act", ok_p.clone(), "t")
            .await
            .unwrap_err();
        assert_eq!(err.0, StatusCode::FORBIDDEN, "{}", err.1);
        let high = capped("cap_warning");
        let _ = crate::api_ops::execute_book(&state, &high, "h-web", "svc_act", ok_p.clone(), 0, "t").await;
        assert_eq!(state.store.approvals(false, 50).unwrap().len(), before, "no per-run approval within the cap");
        let audited: i64 = state
            .store
            .db
            .lock()
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM audit_log WHERE action='run.no_approval' AND detail LIKE '%schedule nightly as capper within its Run-as level warning%'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(audited, 1);
    }

    #[test]
    fn invited_admin_without_password_does_not_count_as_last_admin() {
        crate::secrets::init_for_test();
        let st = State::for_test();
        st.store.create_user("boss", "x", "admin", 0).unwrap();
        let boss = crate::api_ops::Principal::for_test(&st, "boss", "admin", false);
        add_invited_user(&st, &boss, "ghost", "admin").unwrap();
        assert_eq!(st.store.admin_count().unwrap(), 1, "an invited admin cannot sign in yet");

        let demote = change_user(&st, &boss, "boss", None, Some("viewer"), None, None).unwrap_err();
        assert_eq!(demote.0, StatusCode::CONFLICT);
        let disable = change_user(&st, &boss, "boss", None, None, Some(true), None).unwrap_err();
        assert_eq!(disable.0, StatusCode::CONFLICT);
        assert!(change_user(&st, &boss, "ghost", None, None, Some(true), None).is_ok(), "the invite itself may go");
    }

    #[tokio::test]
    async fn syntax_endpoint_returns_valid_starter_templates() {
        let state = Arc::new(State::for_test());
        let mut admin = Client::new(state.clone(), "127.0.0.1:5001");
        admin.call("POST", "/api/setup", Some(json!({"username":"admin","password":"password"}))).await;
        admin.login("admin", "password").await;
        let (st, v) = admin.call("GET", "/api/syntax", None).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(v["templates"]["book"].as_str(), Some(crate::templates::STARTER_BOOK));
        assert_eq!(v["templates"]["flow"].as_str(), Some(crate::templates::STARTER_FLOW));
    }

    #[tokio::test]
    async fn static_web_asset_serving_and_cache_headers() {
        let state = Arc::new(State::for_test());
        let app = router(state);

        let send = |uri: &str| {
            let app = app.clone();
            let uri = uri.to_string();
            async move {
                app.oneshot(axum::http::Request::builder().uri(&uri).body(axum::body::Body::empty()).unwrap())
                    .await
                    .unwrap()
            }
        };

        let root_res = send("/").await;
        assert_eq!(root_res.status(), StatusCode::OK);
        assert!(root_res.headers().get(header::CONTENT_TYPE).unwrap().to_str().unwrap().contains("text/html"));
        assert_eq!(root_res.headers().get(header::CACHE_CONTROL).unwrap().to_str().unwrap(), "no-cache");

        if WEB_EMBEDDED {
            let asset_key = web_assets::ASSETS
                .iter()
                .find(|(p, ..)| p.starts_with("assets/") && p.ends_with(".js"))
                .map(|(p, ..)| *p)
                .expect("at least one embedded JS asset under assets/");
            let asset_res = send(&format!("/{asset_key}")).await;
            assert_eq!(asset_res.status(), StatusCode::OK);
            assert!(asset_res.headers().get(header::CONTENT_TYPE).unwrap().to_str().unwrap().contains("javascript"));
            assert_eq!(
                asset_res.headers().get(header::CACHE_CONTROL).unwrap().to_str().unwrap(),
                "public, max-age=31536000, immutable"
            );
        }

        assert_eq!(send("/assets/does-not-exist.js").await.status(), StatusCode::NOT_FOUND);
        assert_eq!(send("/assets/../secret").await.status(), StatusCode::NOT_FOUND);
        assert_eq!(send("/api/health").await.status(), StatusCode::OK);
        assert_eq!(send("/legal/LICENSE").await.status(), StatusCode::OK);
        assert_eq!(send("/legal/THIRD_PARTY_NOTICES").await.status(), StatusCode::OK);
        // Every license text the notice names is served, and nothing outside LICENSES/.
        for rel in include_str!("../../../THIRD_PARTY_NOTICES").split(|c: char| c.is_whitespace() || c == ',') {
            let Some(file) = rel.strip_prefix("LICENSES/") else { continue };
            // The notice's own explanation names patterns (LICENSES/<SPDX-ID>.txt), not files.
            if file.ends_with(".txt") && file.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-') {
                assert_eq!(send(&format!("/legal/{rel}")).await.status(), StatusCode::OK, "{file}");
            }
        }
        assert_eq!(send("/legal/LICENSES/NOPE.txt").await.status(), StatusCode::NOT_FOUND);
    }

    /// The JSON the Web UI reads has exactly the shape of the TypeScript types generated from the
    /// Rust handlers: required fields present, null only where the type says so, nothing extra.
    /// (Incidents live in their own store; incidents.rs checks IncidentList.)
    #[tokio::test]
    async fn responses_match_their_generated_types() {
        use crate::ts_bindings::assert_shape;
        let state = Arc::new(State::for_test());
        let mut c = Client::new(state.clone(), "127.0.0.1:5010");
        let (st, h, v) = c.exchange("GET", "/api/setup", None).await;
        assert_eq!((st, hdr_of(&h, "content-type")), (StatusCode::OK, "application/json".into()));
        assert_shape(&v, "SetupStatusResponse");
        c.call("POST", "/api/setup", Some(json!({"username":"admin","password":"password"}))).await;
        let (st, _, v) =
            c.exchange("POST", "/api/login", Some(json!({"username":"admin","password":"password"}))).await;
        assert_eq!(st, StatusCode::OK);
        assert_shape(&v, "MeResponse");
        c.csrf = v["csrf"].as_str().map(String::from);
        let (st, h, v) = c.exchange("GET", "/api/me", None).await;
        assert_eq!((st, hdr_of(&h, "cache-control")), (StatusCode::OK, "no-store".into()));
        assert_shape(&v, "MeResponse");

        let hello = virca_proto::msg::Hello {
            virca_id: "h-1".into(),
            version: "0.1".into(),
            hostname: "web-1".into(),
            os_type: "linux".into(),
            os_name: "linux".into(),
            os_version: "1".into(),
            os_arch: "x86_64".into(),
            action_group: "g".into(),
            tags: vec![],
            fingerprint: "fp".into(),
            cores: 2,
            heartbeat_interval_sec: 5,
            started_ms: 0,
            run_user: "svc".into(),
        };
        state.store.upsert_hello(&hello, "accepted", 1).unwrap();
        let (_, v) = c.call("GET", "/api/hosts", None).await;
        assert_eq!(v.as_array().map(Vec::len), Some(1), "{v}");
        assert_shape(&v[0], "HostView");
        let (_, v) = c.call("GET", "/api/users", None).await;
        assert_shape(&v[0], "User");

        let (_, v) = c.call("GET", "/api/syntax", None).await;
        assert_shape(&v, "SyntaxResponse");
        assert_shape(&v["templates"], "SyntaxTemplates");
        for f in v["functions"].as_array().unwrap() {
            assert_shape(f, "SyntaxFunction");
        }

        let (_, v) = c.call("GET", "/api/action-logs?q=zz", None).await;
        assert_shape(&v, "LogSearch");
        assert_eq!((v["has_more"].as_bool(), v["next_cursor"].is_null()), (Some(false), true), "{v}");

        // Without the permission each of these answers 403 in JSON.
        c.call("POST", "/api/roles", Some(json!({"name":"linesonly","permissions":["roles.manage"]}))).await;
        c.call("POST", "/api/users", Some(json!({"username":"lo","password":"password1","role":"linesonly"}))).await;
        let mut lo = Client::new(state.clone(), "127.0.0.1:5011");
        lo.login("lo", "password1").await;
        for (method, uri, body) in [
            ("GET", "/api/syntax", None),
            ("GET", "/api/hosts", None),
            ("GET", "/api/action-logs?q=zz", None),
            ("GET", "/api/incidents", None),
            ("POST", "/api/executions", Some(json!({"host": "h-1", "book": "x"}))),
            ("POST", "/api/flows/x/run", Some(json!({}))),
        ] {
            let (st, h, v) = lo.exchange(method, uri, body).await;
            assert_eq!(st, StatusCode::FORBIDDEN, "{method} {uri}: {v}");
            assert_eq!(hdr_of(&h, "content-type"), "application/json", "{uri}");
            assert!(v["error"].as_str().is_some_and(|e| e.starts_with("missing permission")), "{uri}: {v}");
        }
    }

    /// A page's `reads` in ui-contract.json (settings pages and sidebar pages) work for each of its
    /// permissions alone.
    #[tokio::test]
    async fn settings_page_reads_work_for_each_listed_permission() {
        let contract: Value =
            serde_json::from_str(include_str!("../../../web/src/contracts/ui-contract.json")).unwrap();
        let state = Arc::new(State::for_test());
        let mut admin = Client::new(state.clone(), "127.0.0.1:5020");
        admin.call("POST", "/api/setup", Some(json!({"username":"admin","password":"password"}))).await;
        admin.login("admin", "password").await;
        let mut checked = 0;
        // Settings pages, and sidebar pages that list their reads.
        let items = contract["settingsPages"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|g| g["items"].as_array().unwrap())
            .chain(contract["pillars"].as_array().unwrap().iter().flat_map(|p| p["items"].as_array().unwrap()));
        for item in items.filter(|i| i.get("reads").is_some()) {
            for (n, perm) in item["permissions"].as_array().unwrap().iter().filter_map(Value::as_str).enumerate() {
                let (role, user) = (format!("only_{}", perm.replace('.', "_")), format!("u{checked}x{n}"));
                admin.call("POST", "/api/roles", Some(json!({"name": role, "permissions": [perm]}))).await;
                let body = json!({"username": user, "password": "password1", "role": role});
                assert_eq!(admin.call("POST", "/api/users", Some(body)).await.0, StatusCode::CREATED);
                let mut c = Client::new(state.clone(), "127.0.0.1:5021");
                c.login(&user, "password1").await;
                for uri in item["reads"].as_array().unwrap().iter().filter_map(Value::as_str) {
                    let (st, v) = c.call("GET", uri, None).await;
                    assert_eq!(
                        st,
                        StatusCode::OK,
                        "{} with only {perm}: GET {uri} -> {v}",
                        item.get("key").unwrap_or(&item["view"])
                    );
                    checked += 1;
                }
            }
        }
        assert!(checked > 0, "expected at least one listed read, checked {checked}");
    }

    fn hdr_of(h: &axum::http::HeaderMap, name: &str) -> String {
        h.get(name).and_then(|v| v.to_str().ok()).unwrap_or("").to_string()
    }

    #[tokio::test]
    async fn extractor_rejections_and_unknown_api_routes_answer_in_json() {
        let state = Arc::new(State::for_test());
        let mut admin = Client::new(state.clone(), "127.0.0.1:5001");
        admin.call("POST", "/api/setup", Some(json!({"username":"admin","password":"password"}))).await;
        admin.login("admin", "password").await;
        let raw = |method: &str, uri: &str, ct: Option<&str>, body: &str| {
            let mut req = Request::builder()
                .method(method)
                .uri(uri)
                .header(header::COOKIE, admin.cookie.clone().unwrap())
                .header("x-csrf-token", admin.csrf.clone().unwrap());
            if let Some(ct) = ct {
                req = req.header(header::CONTENT_TYPE, ct);
            }
            let mut req = req.body(Body::from(body.to_string())).unwrap();
            req.extensions_mut().insert(ConnectInfo(admin.peer));
            let app = admin.app.clone();
            async move {
                let res = app.oneshot(req).await.unwrap();
                let status = res.status();
                let ct = res.headers().get(header::CONTENT_TYPE).map(|v| v.to_str().unwrap().to_string());
                let bytes = res.into_body().collect().await.unwrap().to_bytes();
                (status, ct, serde_json::from_slice::<serde_json::Value>(&bytes).unwrap_or(serde_json::Value::Null))
            }
        };
        let json_ct = Some("application/json");
        for (method, uri, ct, body, want) in [
            ("PUT", "/api/roles/operator/group-limits", json_ct, "{not json", StatusCode::BAD_REQUEST),
            ("PUT", "/api/roles/operator/group-limits", Some("text/plain"), "{}", StatusCode::UNSUPPORTED_MEDIA_TYPE),
            ("PUT", "/api/roles/operator/group-limits", json_ct, r#"{"limits": 5}"#, StatusCode::UNPROCESSABLE_ENTITY),
            ("GET", "/api/action-logs?days=soon", None, "", StatusCode::BAD_REQUEST),
            ("GET", "/api/no-such-route", None, "", StatusCode::NOT_FOUND),
            ("DELETE", "/api/health", None, "", StatusCode::METHOD_NOT_ALLOWED),
        ] {
            let (status, ct, v) = raw(method, uri, ct, body).await;
            assert_eq!(status, want, "{method} {uri}");
            assert_eq!(ct.as_deref(), Some("application/json"), "{method} {uri}");
            assert!(v["error"].as_str().is_some_and(|e| !e.is_empty()), "{method} {uri}: {v}");
        }
        // Handler errors keep their own message, and pages outside /api are untouched.
        let bad = r#"{"limits":[{"action_group":"no-such-group","level":"minor"}]}"#;
        let (status, _, v) = raw("PUT", "/api/roles/operator/group-limits", json_ct, bad).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(v["error"].as_str().unwrap().contains("no-such-group"), "{v}");
        let (res, _) = get_with(&admin.app, "/legal/NOPE", None).await;
        assert_eq!(res.status(), StatusCode::NOT_FOUND);
        assert_ne!(hdr(&res, header::CONTENT_TYPE), Some("application/json"));
    }

    /// AGPL-3.0 notices: the unified third-party notice is public like LICENSE and NOTICE, and
    /// /api/about names it together with the Corresponding Source URL and revision of this build.
    #[tokio::test]
    async fn legal_third_party_notices_and_about_source() {
        let state = Arc::new(State::for_test());
        let app = router(state.clone());
        let (res, body) = get_with(&app, "/legal/THIRD_PARTY_NOTICES", None).await;
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(hdr(&res, header::CONTENT_TYPE), Some("text/plain; charset=utf-8"));
        let text = String::from_utf8(body).expect("utf-8 notices");
        assert!(text.starts_with("THIRD-PARTY SOFTWARE NOTICES\n"), "{}", &text[..80.min(text.len())]);
        for needle in [
            "Inter Project Authors",
            "\nlucide-react ",
            "LICENSES/LicenseRef-fontsource-variable-inter-",
            "Rust crates: ",
            "npm packages in the Web UI: ",
            "\ntokio ",
            "\naxum ",
            "\nreact ",
            "LICENSES/Apache-2.0.txt",
        ] {
            assert!(text.contains(needle), "THIRD_PARTY_NOTICES lacks {needle:?}");
        }
        // The Inter font's own license file is served verbatim from LICENSES/.
        let inter = text
            .split(|c: char| c.is_whitespace() || c == ',')
            .find(|w| w.starts_with("LICENSES/LicenseRef-fontsource-variable-inter-"))
            .unwrap();
        let (res, body) = get_with(&app, &format!("/legal/{inter}"), None).await;
        assert_eq!(res.status(), StatusCode::OK);
        assert!(String::from_utf8(body).unwrap().contains("SIL OPEN FONT LICENSE Version 1.1"));
        let (res, _) = get_with(&app, "/legal/NOTICE", None).await;
        assert_eq!(res.status(), StatusCode::OK);
        assert!(include_str!("../../../NOTICE").contains("THIRD_PARTY_NOTICES"), "NOTICE points at the full notices");

        let mut admin = Client::new(state.clone(), "127.0.0.1:5011");
        admin.call("POST", "/api/setup", Some(json!({"username":"admin","password":"password"}))).await;
        admin.login("admin", "password").await;
        let (st, v) = admin.call("GET", "/api/about", None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(v["source"], virca_proto::about::SOURCE);
        assert_eq!(v["source_rev"], json!(virca_proto::about::source_rev()));
        let legal: Vec<&str> = v["legal"].as_array().unwrap().iter().filter_map(|n| n.as_str()).collect();
        assert_eq!(legal, ["LICENSE", "COMMERCIAL.md", "NOTICE", "Apache-2.0.txt", "THIRD_PARTY_NOTICES"]);
    }

    async fn get_with(app: &Router, uri: &str, accept_encoding: Option<&str>) -> (Response, Vec<u8>) {
        let mut req = Request::builder().uri(uri);
        if let Some(ae) = accept_encoding {
            req = req.header(header::ACCEPT_ENCODING, ae);
        }
        let res = app.clone().oneshot(req.body(Body::empty()).unwrap()).await.unwrap();
        let (parts, body) = res.into_parts();
        let bytes = body.collect().await.unwrap().to_bytes().to_vec();
        (Response::from_parts(parts, Body::empty()), bytes)
    }

    async fn get_if(app: &Router, uri: &str, ae: Option<&str>, inm: Option<&str>) -> (Response, Vec<u8>) {
        let mut req = Request::builder().uri(uri);
        if let Some(v) = ae {
            req = req.header(header::ACCEPT_ENCODING, v);
        }
        if let Some(v) = inm {
            req = req.header(header::IF_NONE_MATCH, v);
        }
        let res = app.clone().oneshot(req.body(Body::empty()).unwrap()).await.unwrap();
        let (parts, body) = res.into_parts();
        let bytes = body.collect().await.unwrap().to_bytes().to_vec();
        (Response::from_parts(parts, Body::empty()), bytes)
    }

    #[tokio::test]
    async fn embedded_files_carry_etags_and_answer_304_per_encoding() {
        let app = router(Arc::new(State::for_test()));
        let mut uris = vec!["/".to_string()];
        if WEB_EMBEDDED {
            uris.push("/favicon.svg".into());
            if web_assets::get("favicon.ico").is_some() {
                uris.push("/favicon.ico".into());
            }
            let js = web_assets::ASSETS.iter().find(|(p, ..)| p.starts_with("assets/") && p.ends_with(".js")).unwrap();
            uris.push(format!("/{}", js.0));
        }
        for uri in &uris {
            let key = if uri == "/" { "index.html" } else { &uri[1..] };
            let asset = web_assets::get(key).unwrap();
            let mut tags = Vec::new();
            for ae in [Some("gzip, br"), Some("identity"), None] {
                let (full, body) = get_if(&app, uri, ae, None).await;
                assert_eq!(full.status(), StatusCode::OK, "{uri} {ae:?}");
                assert!(!body.is_empty());
                let etag = hdr(&full, header::ETAG).unwrap_or_else(|| panic!("{uri} has no ETag")).to_string();
                let gzip = asset.gzipped && ae == Some("gzip, br");
                assert_eq!(
                    etag,
                    if gzip { format!("\"{}-gzip\"", asset.etag) } else { format!("\"{}\"", asset.etag) },
                    "{uri} {ae:?}"
                );
                tags.push(etag.clone());
                for inm in [etag.clone(), format!("W/{etag}"), format!("\"other\", {etag}"), "*".to_string()] {
                    let (res, body) = get_if(&app, uri, ae, Some(&inm)).await;
                    assert_eq!(res.status(), StatusCode::NOT_MODIFIED, "{uri} {ae:?} If-None-Match: {inm}");
                    assert!(body.is_empty(), "304 has no body");
                    for name in [header::ETAG, header::CACHE_CONTROL, header::VARY] {
                        assert_eq!(hdr(&res, name.clone()), hdr(&full, name.clone()), "{uri}: {name} kept on 304");
                    }
                    assert_eq!(hdr(&res, header::X_CONTENT_TYPE_OPTIONS), Some("nosniff"));
                    assert_eq!(hdr(&res, header::REFERRER_POLICY), Some("no-referrer"));
                    assert_eq!(hdr(&res, header::CONTENT_ENCODING), None);
                }
                let (res, body) = get_if(&app, uri, ae, Some("\"stale\"")).await;
                assert_eq!((res.status(), body.is_empty()), (StatusCode::OK, false), "{uri}: other tag gets the file");
            }
            if asset.gzipped {
                assert_ne!(tags[0], tags[1], "{uri}: gzip and identity have different tags");
                assert_eq!(tags[1], tags[2]);
                // A cached gzip tag does not validate an identity request, and the other way round.
                let (res, _) = get_if(&app, uri, Some("identity"), Some(&tags[0])).await;
                assert_eq!(res.status(), StatusCode::OK, "{uri}");
                let (res, _) = get_if(&app, uri, Some("gzip"), Some(&tags[1])).await;
                assert_eq!(res.status(), StatusCode::OK, "{uri}");
            }
        }
        // Build metadata, including Vite's manifest, is never embedded or served.
        for meta in [".vite/manifest.json", ".vite/virca-web-fingerprint.json"] {
            assert!(web_assets::get(meta).is_none(), "{meta}");
            let (res, _) = get_if(&app, &format!("/{meta}"), None, None).await;
            assert_ne!(res.status(), StatusCode::OK, "{meta}");
        }
    }

    fn hdr(res: &Response, name: header::HeaderName) -> Option<&str> {
        res.headers().get(name).map(|v| v.to_str().unwrap())
    }

    #[test]
    fn accept_encoding_q_values_decide_gzip() {
        let accepts = |v: &str| {
            let mut h = HeaderMap::new();
            h.insert(header::ACCEPT_ENCODING, HeaderValue::from_str(v).unwrap());
            accepts_gzip(&h)
        };
        assert!(!accepts_gzip(&HeaderMap::new()), "no header: identity");
        for yes in [
            "gzip",
            "GZIP",
            "br, gzip",
            "gzip;q=0.5",
            "gzip; q=1.0",
            "x-gzip",
            "*",
            "br;q=1, *;q=0.1",
            "gzip;q=0, gzip;q=1",
        ] {
            assert!(accepts(yes), "{yes}");
        }
        for no in [
            "identity",
            "gzip;q=0",
            "gzip;q=0.0",
            "gzip;q=0.000, identity",
            "gzip;q=0, identity",
            "br",
            "*;q=0",
            "gzip;q=0, *",
            "gzip;q=bogus",
            "gzip;q=2",
        ] {
            assert!(!accepts(no), "{no}");
        }
    }

    #[tokio::test]
    async fn embedded_text_assets_are_gzip_or_inflated_identically() {
        let app = router(Arc::new(State::for_test()));
        let mut keys = vec!["index.html"];
        if WEB_EMBEDDED {
            for ext in [".js", ".css"] {
                keys.push(
                    web_assets::ASSETS
                        .iter()
                        .find(|(p, ..)| p.starts_with("assets/") && p.ends_with(ext))
                        .expect(ext)
                        .0,
                );
            }
        }
        for key in keys {
            let web_assets::Asset { mime, gzipped, bytes: stored, .. } = web_assets::get(key).unwrap();
            assert_eq!(
                gzipped, WEB_EMBEDDED,
                "{key}: text assets are stored gzipped only when the real UI is embedded"
            );
            let uri = if key == "index.html" { "/".to_string() } else { format!("/{key}") };

            let (gz_res, gz_body) = get_with(&app, &uri, Some("gzip, deflate, br")).await;
            let (id_res, id_body) = get_with(&app, &uri, Some("gzip;q=0, identity")).await;
            let (none_res, none_body) = get_with(&app, &uri, None).await;
            assert_eq!(gz_res.status(), StatusCode::OK, "{key}");
            assert_eq!(id_res.status(), StatusCode::OK, "{key}");
            assert_eq!(hdr(&gz_res, header::CONTENT_TYPE), Some(mime));
            assert_eq!(hdr(&id_res, header::CONTENT_ENCODING), None, "{key}");
            assert_eq!(hdr(&none_res, header::CONTENT_ENCODING), None, "{key}");
            assert_eq!(id_body, none_body);

            if gzipped {
                assert_eq!(hdr(&gz_res, header::CONTENT_ENCODING), Some("gzip"), "{key}");
                for r in [&gz_res, &id_res, &none_res] {
                    assert_eq!(hdr(r, header::VARY), Some("Accept-Encoding"), "{key}");
                }
                assert_eq!(gz_body, stored, "{key}: the embedded gzip stream is sent as is");
                let mut inflated = Vec::new();
                std::io::Read::read_to_end(&mut flate2::read::GzDecoder::new(&gz_body[..]), &mut inflated).unwrap();
                assert_eq!(inflated, id_body, "{key}: gzip and identity carry the same bytes");
                let on_disk = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../web/dist").join(key);
                if let Ok(src) = std::fs::read(on_disk) {
                    assert_eq!(id_body, src, "{key}: identity body equals web/dist");
                }
            } else {
                assert_eq!(hdr(&gz_res, header::CONTENT_ENCODING), None, "{key}");
                assert_eq!(gz_body, id_body);
            }
        }
    }

    #[tokio::test]
    async fn binary_assets_are_raw_and_build_metadata_is_not_served() {
        let app = router(Arc::new(State::for_test()));
        for (path, ..) in web_assets::ASSETS {
            assert!(!path.split('/').any(|seg| seg.starts_with('.')), "{path} must not be embedded");
        }
        let woff2 = web_assets::ASSETS.iter().find(|(p, ..)| p.ends_with(".woff2"));
        assert_eq!(woff2.is_some(), WEB_EMBEDDED, "the embedded UI bundles Inter as .woff2");
        if let Some((key, mime, ..)) = woff2 {
            let (res, body) = get_with(&app, &format!("/{key}"), Some("gzip")).await;
            assert_eq!(res.status(), StatusCode::OK);
            assert_eq!(hdr(&res, header::CONTENT_TYPE), Some(*mime));
            assert_eq!(hdr(&res, header::CONTENT_ENCODING), None);
            assert_eq!(hdr(&res, header::VARY), None);
            assert_eq!(body.get(..4), Some(&b"wOF2"[..]));
        }
        for uri in [
            "/.vite/virca-web-fingerprint.json",
            "/assets/../.vite/virca-web-fingerprint.json",
            "/assets/.vite/virca-web-fingerprint.json",
        ] {
            assert_eq!(get_with(&app, uri, None).await.0.status(), StatusCode::NOT_FOUND, "{uri}");
        }
    }

    #[tokio::test]
    async fn common_security_headers_and_api_no_store() {
        let app = router(Arc::new(State::for_test()));
        for (uri, status, cache) in [
            ("/api/health", StatusCode::OK, Some("no-store")),
            ("/api/me", StatusCode::UNAUTHORIZED, Some("no-store")),
            ("/api/about", StatusCode::UNAUTHORIZED, Some("no-store")),
            ("/api/no-such-route", StatusCode::NOT_FOUND, Some("no-store")),
            ("/", StatusCode::OK, Some("no-cache")),
            ("/legal/LICENSE", StatusCode::OK, None),
            ("/assets/missing.js", StatusCode::NOT_FOUND, None),
            ("/no-such-page", StatusCode::NOT_FOUND, None),
        ] {
            let (res, _) = get_with(&app, uri, None).await;
            assert_eq!(res.status(), status, "{uri}");
            assert_eq!(hdr(&res, header::X_CONTENT_TYPE_OPTIONS), Some("nosniff"), "{uri}");
            assert_eq!(hdr(&res, header::REFERRER_POLICY), Some("no-referrer"), "{uri}");
            assert_eq!(hdr(&res, header::CACHE_CONTROL), cache, "{uri}");
            assert_eq!(hdr(&res, header::X_FRAME_OPTIONS), None, "{uri}: framing policy is not decided yet");
            assert_eq!(hdr(&res, header::CONTENT_SECURITY_POLICY), None, "{uri}: CSP is not decided yet");
        }
    }

    // ---- every route is authenticated or deliberately public -----------------------------------

    /// One literal route registration in the source.
    #[derive(Debug)]
    struct SrcRoute {
        file: String,
        line: usize,
        path: String,
        methods: Vec<String>,
        test: bool,
    }

    /// `src` with comments and the insides of string and char literals blanked out (same length in
    /// chars, newlines kept), so code-only searches never match text.
    fn code_only(src: &[char]) -> Vec<char> {
        let mut out = src.to_vec();
        let blank = |out: &mut Vec<char>, i: usize| {
            if out[i] != '\n' {
                out[i] = ' ';
            }
        };
        let ident = |c: char| c.is_alphanumeric() || c == '_';
        let mut i = 0;
        while i < src.len() {
            let c = src[i];
            let next = src.get(i + 1).copied();
            if c == '/' && next == Some('/') {
                while i < src.len() && src[i] != '\n' {
                    blank(&mut out, i);
                    i += 1;
                }
            } else if c == '/' && next == Some('*') {
                let mut depth = 0;
                while i < src.len() {
                    if src[i] == '/' && src.get(i + 1) == Some(&'*') {
                        depth += 1;
                        blank(&mut out, i);
                        i += 1;
                    } else if src[i] == '*' && src.get(i + 1) == Some(&'/') {
                        depth -= 1;
                        blank(&mut out, i);
                        i += 1;
                        if depth == 0 {
                            blank(&mut out, i);
                            i += 1;
                            break;
                        }
                    }
                    blank(&mut out, i);
                    i += 1;
                }
            } else if c == 'r' && (i == 0 || !ident(src[i - 1])) && matches!(next, Some('#') | Some('"')) {
                let mut j = i + 1;
                while src.get(j) == Some(&'#') {
                    j += 1;
                }
                if src.get(j) != Some(&'"') {
                    i += 1;
                    continue;
                }
                let hashes = j - i - 1;
                let close: Vec<char> = std::iter::once('"').chain(std::iter::repeat_n('#', hashes)).collect();
                let mut k = j + 1;
                while k < src.len() && src[k..].iter().take(close.len()).ne(close.iter()) {
                    blank(&mut out, k);
                    k += 1;
                }
                i = k + close.len();
            } else if c == '"' {
                let mut k = i + 1;
                while k < src.len() && src[k] != '"' {
                    if src[k] == '\\' {
                        blank(&mut out, k);
                        k += 1;
                    }
                    blank(&mut out, k);
                    k += 1;
                }
                i = k + 1;
            } else if c == '\'' && (next == Some('\\') || src.get(i + 2) == Some(&'\'')) {
                let mut k = i + 1;
                while k < src.len() && src[k] != '\'' {
                    if src[k] == '\\' {
                        blank(&mut out, k);
                        k += 1;
                    }
                    blank(&mut out, k);
                    k += 1;
                }
                i = k + 1;
            } else {
                i += 1;
            }
        }
        out
    }

    /// Char ranges of `#[cfg(test)] mod tests { ... }` blocks.
    fn test_modules(code: &[char]) -> Vec<(usize, usize)> {
        let text: String = code.iter().collect();
        let re = regex::Regex::new(r"#\[cfg\(test\)\]\s*mod\s+tests\s*\{").unwrap();
        let mut out = Vec::new();
        for m in re.find_iter(&text) {
            let start = text[..m.start()].chars().count();
            let open = text[..m.end()].chars().count() - 1;
            let mut depth = 0;
            let mut end = code.len();
            for (k, c) in code.iter().enumerate().skip(open) {
                match c {
                    '{' => depth += 1,
                    '}' => {
                        depth -= 1;
                        if depth == 0 {
                            end = k;
                            break;
                        }
                    }
                    _ => {}
                }
            }
            out.push((start, end));
        }
        out
    }

    /// Every literal route registration in one file. Panics on anything it cannot read: a path that
    /// is not a string literal, a call other than get/post/put/patch/delete inside the route, or a
    /// nested router or service registration.
    fn routes_in(file: &str, src: &str) -> Vec<SrcRoute> {
        let chars: Vec<char> = src.chars().collect();
        let code = code_only(&chars);
        let tests = test_modules(&code);
        let line_of = |at: usize| chars[..at].iter().filter(|c| **c == '\n').count() + 1;
        let ident = |c: char| c.is_alphanumeric() || c == '_';
        let mut out = Vec::new();
        let mut i = 0;
        while i < code.len() {
            if code[i] != '.' {
                i += 1;
                continue;
            }
            // `.route(` may be split across lines: `.\n    route(`.
            let mut n = i + 1;
            while n < code.len() && code[n].is_whitespace() {
                n += 1;
            }
            let mut j = n;
            while j < code.len() && ident(code[j]) {
                j += 1;
            }
            let name: String = code[n..j].iter().collect();
            let mut k = j;
            while k < code.len() && code[k].is_whitespace() {
                k += 1;
            }
            if code.get(k) != Some(&'(') {
                i = j.max(i + 1);
                continue;
            }
            assert!(
                !["nest", "nest_service", "route_service"].contains(&name.as_str()),
                "{file}:{}: .{name}(...) registrations are not covered by this test; list their routes here",
                line_of(i)
            );
            if name != "route" {
                i = j;
                continue;
            }
            let at = line_of(i);
            // The path: a plain string literal.
            let mut p = k + 1;
            while p < code.len() && code[p].is_whitespace() {
                p += 1;
            }
            assert_eq!(chars.get(p), Some(&'"'), "{file}:{at}: route path is not a string literal");
            let mut q = p + 1;
            let mut path = String::new();
            while chars[q] != '"' {
                assert_ne!(chars[q], '\\', "{file}:{at}: escaped route path");
                path.push(chars[q]);
                q += 1;
            }
            assert!(path.starts_with('/') && !path.contains('{'), "{file}:{at}: unexpected route path {path:?}");
            // The method router: calls at the top level of the route's arguments.
            let mut depth = 1;
            let mut methods = Vec::new();
            let mut r = q + 1;
            while depth > 0 {
                let c = code[r];
                match c {
                    '(' | '[' | '{' => depth += 1,
                    ')' | ']' | '}' => depth -= 1,
                    _ if depth == 1 && ident(c) && !ident(code[r - 1]) => {
                        let mut e = r;
                        while ident(code[e]) {
                            e += 1;
                        }
                        let word: String = code[r..e].iter().collect();
                        let mut f = e;
                        while code[f].is_whitespace() {
                            f += 1;
                        }
                        if code[f] == '(' {
                            assert!(
                                ["get", "post", "put", "patch", "delete"].contains(&word.as_str()),
                                "{file}:{at}: unexpected {word}(...) in route {path}"
                            );
                            methods.push(word.to_uppercase());
                        }
                        r = e;
                        continue;
                    }
                    _ => {}
                }
                r += 1;
            }
            assert!(!methods.is_empty(), "{file}:{at}: no method for route {path}");
            let test = tests.iter().any(|(a, b)| (*a..*b).contains(&i));
            out.push(SrcRoute { file: file.into(), line: at, path, methods, test });
            i = r;
        }
        out
    }

    /// Every route registration under `src/`, read file by file.
    fn source_routes() -> Vec<SrcRoute> {
        fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            for e in std::fs::read_dir(dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display())) {
                let p = e.unwrap().path();
                if p.is_dir() {
                    walk(&p, out);
                } else if p.extension().is_some_and(|x| x == "rs") {
                    out.push(p);
                }
            }
        }
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = Vec::new();
        walk(&root, &mut files);
        files.sort();
        let mut out = Vec::new();
        for f in files {
            let src = std::fs::read_to_string(&f).unwrap_or_else(|e| panic!("{}: {e}", f.display()));
            let rel = f.strip_prefix(&root).unwrap().to_string_lossy().replace('\\', "/");
            out.extend(routes_in(&rel, &src));
        }
        out
    }

    /// Mock servers in unit tests; they never join the real router.
    const TEST_FIXTURE_ROUTES: &[(&str, &str, usize)] = &[
        ("chat.rs", "/api/:method", 6),
        ("chat.rs", "/api/auth.test", 1),
        ("chat.rs", "/api/chat.postMessage", 1),
        ("chat.rs", "/api/conversations.list", 1),
        ("chat.rs", "/api/users.info", 1),
        ("chat.rs", "/api/users.list", 1),
        ("chat_ingest.rs", "/api/:method", 3),
        ("chat_ingest.rs", "/api/conversations.replies", 1),
        ("chat_socket.rs", "/api/:method", 4),
        ("notify.rs", "/hook", 1),
    ];

    #[test]
    fn route_scanner_reads_what_it_must_and_refuses_the_rest() {
        let src = "fn routes() -> R {\n    R::new()\n        .route(\n            \"/a/:id\",\n            get(|x| async move { s.get(1).post(2) }).post(h),\n        )\n        // .route(\"/commented\", get(h))\n        .route(\"/b\", axum::routing::delete(h))\n        .\n        route(\"/c\", get(h))\n}\n#[cfg(test)]\nmod tests {\n    fn t() { R::new().route(\"/mock\", post(m)); }\n}\n";
        let r = routes_in("x.rs", src);
        let got: Vec<(&str, usize, Vec<&str>, bool)> = r
            .iter()
            .map(|r| (r.path.as_str(), r.line, r.methods.iter().map(String::as_str).collect(), r.test))
            .collect();
        assert_eq!(
            got,
            vec![
                ("/a/:id", 3, vec!["GET", "POST"], false),
                ("/b", 8, vec!["DELETE"], false),
                ("/c", 9, vec!["GET"], false),
                ("/mock", 14, vec!["POST"], true)
            ]
        );
        for bad in [
            "R::new().route(PATH, get(h))",
            "R::new().route(\"/x\", any(h))",
            "R::new().route(\"/x\", get(h).layer(l))",
            "R::new().nest(\"/x\", other())",
            "R::new().route_service(\"/x\", svc)",
        ] {
            let r = std::panic::catch_unwind(|| routes_in("bad.rs", bad));
            assert!(r.is_err(), "accepted: {bad}");
        }
    }

    #[test]
    fn param_probes_never_land_on_a_static_route() {
        let set = |ps: &[&str]| ps.iter().map(|p| p.to_string()).collect::<std::collections::BTreeSet<_>>();
        let all = set(&["/x/1", "/x/2/a", "/x/:id", "/y/:id/:n"]);
        assert_eq!(concrete("/x/:id", &all), "/x/3");
        assert_eq!(concrete("/y/:id/:n", &all), "/y/3/1");
        assert_eq!(concrete("/x/1", &all), "/x/1");
        let fixed = set(&["/legal/:name", "/legal/LICENSE"]);
        assert!(std::panic::catch_unwind(|| concrete("/legal/:name", &fixed)).is_err());
    }

    /// What an anonymous request to a route outside the session rule must get.
    struct Exception {
        method: &'static str,
        path: &'static str,
        body: Option<fn() -> serde_json::Value>,
        status: StatusCode,
    }

    const fn exc(method: &'static str, path: &'static str, status: StatusCode) -> Exception {
        Exception { method, path, body: None, status }
    }

    /// Public and bootstrap routes, then routes with their own credential. Everything else needs a
    /// session (and CSRF for writes). Web UI files depend on the embedded bundle, so for them `OK`
    /// only means "not 401 or 403".
    fn exceptions() -> Vec<Exception> {
        use StatusCode as S;
        vec![
            exc("GET", "/", S::OK),
            exc("GET", "/assets/*path", S::OK),
            exc("GET", "/favicon.svg", S::OK),
            exc("GET", "/favicon.ico", S::OK),
            exc("GET", "/legal/:name", S::OK),
            exc("GET", "/legal/LICENSES/:name", S::OK),
            exc("GET", "/api/health", S::OK),
            // The VPILOT console: a page load without a session goes to the login page.
            exc("GET", "/pilot", S::SEE_OTHER),
            exc("GET", "/pilot/", S::SEE_OTHER),
            exc("GET", "/pilot/*rest", S::SEE_OTHER),
            exc("GET", "/api/setup", S::OK),
            Exception {
                body: Some(|| json!({"username": "admin", "password": "password", "code": "wrong-code"})),
                ..exc("POST", "/api/setup", S::FORBIDDEN)
            },
            Exception {
                body: Some(|| json!({"username": "admin", "password": "not-the-password"})),
                ..exc("POST", "/api/login", S::UNAUTHORIZED)
            },
            exc("GET", "/api/invite/:token", S::NOT_FOUND),
            Exception {
                body: Some(|| json!({"password": "Plenty-long-passphrase-42"})),
                ..exc("POST", "/api/invite/:token", S::NOT_FOUND)
            },
            exc("POST", "/api/chat/slack/interact", S::UNAUTHORIZED),
            exc("POST", "/api/chat/slack/command", S::UNAUTHORIZED),
            exc("POST", "/api/chat/slack/events", S::UNAUTHORIZED),
            exc("GET", "/api/ask/count", S::UNAUTHORIZED),
            exc("POST", "/api/ask/claim", S::UNAUTHORIZED),
            exc("POST", "/api/hook/ask/:source", S::UNAUTHORIZED),
            exc("GET", "/api/hook/ask/:source/:id", S::UNAUTHORIZED),
            exc("POST", "/api/hook/event/:source", S::UNAUTHORIZED),
            Exception { body: Some(|| json!({})), ..exc("POST", "/mcp", S::UNAUTHORIZED) },
            exc("GET", "/mcp", S::METHOD_NOT_ALLOWED),
        ]
    }

    /// A request path for a route pattern. A `:param` gets a number that no registered path uses as
    /// a static segment at that position, so the request cannot land on a static route instead of
    /// the pattern (the router prefers `/x/1` over `/x/:id`).
    fn concrete(path: &str, all: &std::collections::BTreeSet<String>) -> String {
        let taken = |at: usize, v: &str| all.iter().any(|p| p.split('/').nth(at) == Some(v));
        let uri = path
            .split('/')
            .enumerate()
            .map(|(at, seg)| match seg {
                ":name" if path.starts_with("/legal/LICENSES/") => "MIT.txt".to_string(),
                ":name" if path.starts_with("/legal/") => "LICENSE".to_string(),
                ":token" => "no-such-invite".to_string(),
                s if s.starts_with(':') => (1..).map(|n: u32| n.to_string()).find(|v| !taken(at, v)).unwrap(),
                s if s.starts_with('*') => "no-such-file.js".to_string(),
                s => s.to_string(),
            })
            .collect::<Vec<_>>()
            .join("/");
        assert!(uri == path || !all.contains(&uri), "probe {uri} for {path} is another route's static path");
        uri
    }

    async fn probe(
        app: &Router,
        method: &str,
        uri: &str,
        cookie: Option<&str>,
        body: Option<serde_json::Value>,
    ) -> (StatusCode, axum::http::HeaderMap, serde_json::Value) {
        let mut req = Request::builder().method(method).uri(uri);
        if let Some(c) = cookie {
            req = req.header(header::COOKIE, c);
        }
        let body = match body {
            Some(v) => {
                req = req.header(header::CONTENT_TYPE, "application/json");
                Body::from(v.to_string())
            }
            None => Body::empty(),
        };
        let mut req = req.body(body).unwrap();
        req.extensions_mut().insert(ConnectInfo::<SocketAddr>("127.0.0.1:5999".parse().unwrap()));
        let res = app.clone().oneshot(req).await.unwrap();
        let (status, headers) = (res.status(), res.headers().clone());
        // Only error answers are read: a successful stream may never end.
        let v = if status.is_client_error() || status.is_server_error() {
            let bytes = res.into_body().collect().await.unwrap().to_bytes();
            serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null)
        } else {
            serde_json::Value::Null
        };
        (status, headers, v)
    }

    /// Every registered method and path, found by reading every source file, answers an anonymous
    /// request with 401 "login required" and a cookie-only write with 403 (CSRF), unless it is one
    /// of the listed exceptions, each of which must be registered and answer as listed.
    #[tokio::test]
    async fn every_route_enforces_auth_or_is_allowlisted() {
        let all = source_routes();
        // Test-only mock routes must be exactly the known ones, so a production route cannot hide there.
        let mut fixtures: std::collections::BTreeMap<(String, String), usize> = Default::default();
        for r in all.iter().filter(|r| r.test) {
            *fixtures.entry((r.file.clone(), r.path.clone())).or_default() += 1;
        }
        let want: std::collections::BTreeMap<(String, String), usize> =
            TEST_FIXTURE_ROUTES.iter().map(|(f, p, n)| ((f.to_string(), p.to_string()), *n)).collect();
        assert_eq!(fixtures, want, "test-only route registrations changed");

        let mut paths: std::collections::BTreeMap<String, std::collections::BTreeSet<String>> = Default::default();
        let mut origin: std::collections::BTreeMap<(String, String), String> = Default::default();
        for r in all.iter().filter(|r| !r.test) {
            for m in &r.methods {
                assert!(
                    paths.entry(r.path.clone()).or_default().insert(m.clone()),
                    "{} {} registered twice",
                    m,
                    r.path
                );
                origin.insert((m.clone(), r.path.clone()), format!("{}:{}", r.file, r.line));
            }
        }
        assert!(
            all.iter().any(|r| !r.test && r.file == "ai/routes.rs")
                && all.iter().any(|r| !r.test && r.file == "incidents.rs"),
            "the source walk missed nested route files"
        );

        crate::incidents::init_for_test();
        let state = Arc::new(State::for_test());
        state.setup_code.lock().unwrap().get_or_insert_with(|| SETUP_CODE.into());
        let app = router(state.clone());
        let all: std::collections::BTreeSet<String> = paths.keys().cloned().collect();

        // 1. The router serves exactly the methods the source registers, path by path.
        for (path, methods) in &paths {
            let uri = concrete(path, &all);
            let (st, h, _) = probe(&app, "OPTIONS", &uri, None, None).await;
            assert_eq!(st, StatusCode::METHOD_NOT_ALLOWED, "OPTIONS {path} is registered or not routed");
            let allow: std::collections::BTreeSet<String> = h
                .get(header::ALLOW)
                .and_then(|v| v.to_str().ok())
                .unwrap_or_else(|| panic!("{path}: no Allow header"))
                .split(',')
                .map(|m| m.trim().to_string())
                .filter(|m| !m.is_empty())
                .collect();
            let mut served = allow.clone();
            if served.remove("HEAD") {
                assert!(methods.contains("GET"), "{path}: HEAD without GET");
            }
            assert_eq!(&served, methods, "{path}: methods served differ from the source ({allow:?})");
            for m in ["GET", "POST", "PUT", "PATCH", "DELETE"].iter().filter(|m| !methods.contains(**m)) {
                let (st, _, _) = probe(&app, m, &uri, None, None).await;
                assert_eq!(st, StatusCode::METHOD_NOT_ALLOWED, "{m} {path} is answered though not registered");
            }
        }

        // 2. The exceptions, before setup (a wrong setup code is refused, not "already set up").
        let exceptions = exceptions();
        let mut hit = std::collections::BTreeSet::new();
        for e in &exceptions {
            assert!(
                paths.get(e.path).is_some_and(|m| m.contains(e.method)),
                "listed exception {} {} is not registered",
                e.method,
                e.path
            );
            if e.path == "/api/login" {
                continue;
            }
            let (st, _, v) = probe(&app, e.method, &concrete(e.path, &all), None, e.body.map(|f| f())).await;
            if e.path.starts_with("/assets/") || e.path.starts_with("/favicon") {
                assert!(st != StatusCode::UNAUTHORIZED && st != StatusCode::FORBIDDEN, "{} {}: {st}", e.method, e.path);
            } else {
                assert_eq!(st, e.status, "{} {}: {v}", e.method, e.path);
            }
            assert_ne!(v["error"], "login required", "{} {} uses the session check", e.method, e.path);
            hit.insert((e.method, e.path));
        }
        let mut admin = Client::new(state.clone(), "127.0.0.1:5000");
        let first = json!({"username": "admin", "password": "password"});
        assert_eq!(admin.call("POST", "/api/setup", Some(first)).await.0, StatusCode::CREATED);
        let login = exceptions.iter().find(|e| e.path == "/api/login").unwrap();
        let (st, _, v) = probe(&app, "POST", "/api/login", None, login.body.map(|f| f())).await;
        assert_eq!(st, login.status, "POST /api/login: {v}");
        assert_ne!(v["error"], "login required");
        hit.insert((login.method, login.path));
        assert_eq!(hit.len(), exceptions.len(), "every exception is checked once");

        // 3. Everything else needs a session; writes need the CSRF token as well.
        assert_eq!(admin.login("admin", "password").await, StatusCode::OK);
        let cookie = admin.cookie.clone().unwrap();
        let mut session_pairs = 0;
        for (path, methods) in &paths {
            let uri = concrete(path, &all);
            for m in methods.iter().filter(|m| !hit.contains(&(m.as_str(), path.as_str()))) {
                let at = &origin[&(m.clone(), path.clone())];
                session_pairs += 1;
                let (st, _, v) = probe(&app, m, &uri, None, None).await;
                assert_eq!(
                    (st, v["error"].as_str()),
                    (StatusCode::UNAUTHORIZED, Some("login required")),
                    "anonymous {m} {path} ({at}) is not refused by the session check"
                );
                if m == "GET" {
                    let (st, _, _) = probe(&app, "HEAD", &uri, None, None).await;
                    assert_eq!(st, StatusCode::UNAUTHORIZED, "anonymous HEAD {path} ({at})");
                } else {
                    let (st, _, v) = probe(&app, m, &uri, Some(&cookie), None).await;
                    assert_eq!(
                        (st, v["error"].as_str()),
                        (StatusCode::FORBIDDEN, Some("missing or wrong CSRF token")),
                        "{m} {path} ({at}) with a session cookie but no CSRF token"
                    );
                }
            }
        }
        let total: usize = paths.values().map(|m| m.len()).sum();
        assert_eq!(total, session_pairs + exceptions.len());
        eprintln!(
            "route auth: {} paths, {total} method/path pairs, {session_pairs} session, {} exceptions",
            paths.len(),
            exceptions.len()
        );
    }
}
