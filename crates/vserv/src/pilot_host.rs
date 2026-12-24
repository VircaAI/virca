// SPDX-License-Identifier: AGPL-3.0-only
//! VSERV's side of the VPILOT boundary (M0: same process).
//!
//! - [`Pool`]: the VPILOTs VSERV sends AI work to over the pilot API (`pilot.addrs`, or the VPILOT in
//!   this home: `conf/vpilot.conf`), round robin, the next one when one is down or busy.
//! - [`InProcessMcp`]: the MCP transport VPILOT code uses inside vserv. It answers through the same
//!   function as `POST /mcp` ([`crate::mcp::rpc`]), so tokens, tool policies and audit are exactly
//!   those an external MCP client gets.

use std::sync::Arc;

use serde_json::Value;
use virca_ai::BoxFuture;
use vpilot::mcp::{McpError, McpTransport};

use crate::registry::State;

pub struct Pool {
    nodes: Vec<Node>,
    next: std::sync::atomic::AtomicUsize,
}

/// One VPILOT: over the pilot API, or in this process (tests; no network, same handler).
enum Node {
    Remote(Box<vpilot::client::Client>),
    #[cfg_attr(not(test), allow(dead_code))]
    Local(Arc<vpilot::app::App>),
}

impl Node {
    fn addr(&self) -> String {
        match self {
            Node::Remote(c) => c.addr.clone(),
            Node::Local(_) => "in-process".into(),
        }
    }
}

/// Answer bodies of a streaming call, in order; an item error ends the stream.
pub type BodyStream = std::pin::Pin<Box<dyn tokio_stream::Stream<Item = Result<String, String>> + Send>>;

fn status_error(s: tonic::Status) -> vpilot::client::CallError {
    match s.code() {
        tonic::Code::ResourceExhausted => vpilot::client::CallError::Busy,
        code => vpilot::client::CallError::Failed { code, message: s.message().to_string() },
    }
}

/// Where VSERV finds its VPILOTs: `pilot.addrs` / `pilot.secret` / `pilot.tls.fingerprint` (one
/// fingerprint per address, same order) in vserv.conf, or, when `pilot.addrs` is empty, the VPILOT
/// of this home (`conf/vpilot.conf`: `listen`, `pilot.secret`). None: no VPILOT, AI is unavailable.
pub fn pool_from_conf(conf: &virca_conf::Conf, home: &std::path::Path, conf_path: &std::path::Path) -> Option<Pool> {
    let mut addrs: Vec<String> =
        conf.get_list("pilot.addrs").iter().map(|a| vpilot::tls::bare_addr(a).to_string()).collect();
    let mut secret = conf.get_or("pilot.secret", "").trim().to_string();
    if addrs.is_empty() {
        let local = virca_conf::Conf::load(home.join("conf").join("vpilot.conf")).ok()?;
        addrs = vec![local.get_or("listen", "127.0.0.1:7802").trim().to_string()];
        if secret.is_empty() {
            secret = local.get_or("pilot.secret", "").trim().to_string();
        }
    }
    if addrs.is_empty() || secret.is_empty() {
        return None;
    }
    let pins = conf.get_list("pilot.tls.fingerprint");
    // A CA (pilot.tls.ca) instead of pinned fingerprints, for VPILOTs with their own certificates.
    let ca = conf.get_or("pilot.tls.ca", "").trim().to_string();
    let trust = if ca.is_empty() {
        vpilot::tls::Trust::Pin
    } else {
        let path = if std::path::Path::new(&ca).is_absolute() { ca.clone().into() } else { home.join(&ca) };
        match vpilot::tls::load_ca(&path) {
            Ok(t) => t,
            Err(e) => {
                tracing::error!(target: "pilot", error = %format!("{e:#}"), "pilot.tls.ca cannot be read: no VPILOT is used");
                return None;
            }
        }
    };
    let n = addrs.len();
    let nodes = addrs
        .iter()
        .enumerate()
        .map(|(i, a)| {
            let path = conf_path.to_path_buf();
            let all = addrs.clone();
            Node::Remote(Box::new(
                vpilot::client::Client::new(
                    a,
                    &secret,
                    pins.get(i).cloned(),
                    Box::new(move |addr, fp| save_pin(&path, &all, n, addr, fp)),
                )
                .with_trust(trust.clone()),
            ))
        })
        .collect();
    Some(Pool { nodes, next: Default::default() })
}

/// Pins the fingerprint a VPILOT presented on first contact in vserv.conf (`pilot.tls.fingerprint`,
/// one per address), keeping the file's comments.
fn save_pin(conf_path: &std::path::Path, addrs: &[String], n: usize, addr: &str, fp: &str) {
    let text = std::fs::read_to_string(conf_path).unwrap_or_default();
    let cur =
        virca_conf::Conf::parse(&text, "vserv.conf").map(|c| c.get_list("pilot.tls.fingerprint")).unwrap_or_default();
    let mut pins: Vec<String> = (0..n).map(|i| cur.get(i).cloned().unwrap_or_default()).collect();
    if let Some(i) = addrs.iter().position(|a| a == addr) {
        pins[i] = fp.to_string();
    }
    let out = crate::setup_cli::set_key(&text, "pilot.tls.fingerprint", &pins.join(","));
    match std::fs::write(conf_path, out) {
        Ok(()) => {
            tracing::info!(target: "pilot", %addr, fingerprint = %fp, "pinned the VPILOT certificate (pilot.tls.fingerprint)")
        }
        Err(e) => tracing::warn!(target: "pilot", %addr, error = %e, "could not save pilot.tls.fingerprint"),
    }
}

impl Pool {
    /// A pool of one VPILOT in this process (tests).
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn local(app: Arc<vpilot::app::App>) -> Pool {
        Pool { nodes: vec![Node::Local(app)], next: Default::default() }
    }

    pub fn addrs(&self) -> Vec<String> {
        self.nodes.iter().map(Node::addr).collect()
    }

    /// Gives a VPILOT in this process the way back into this VSERV's MCP (a remote VPILOT has its
    /// own `vserv.mcp.url`). Weak, so the state and its pool do not keep each other alive.
    pub fn ensure_local_mcp(&self, s: &Arc<State>) {
        for n in &self.nodes {
            if let Node::Local(app) = n {
                if !app.has_mcp() {
                    app.set_mcp(Arc::new(WeakMcp(Arc::downgrade(s))));
                }
            }
        }
    }

    /// The AI summary now, when the VPILOT is in this process (no cache needed).
    pub fn local_info(&self) -> Option<vpilot::wire::AiInfo> {
        match self.nodes.first() {
            Some(Node::Local(app)) => Some(app.ai_info()),
            _ => None,
        }
    }

    async fn call_node(
        node: &Node,
        method: &str,
        body: String,
        timeout: Option<std::time::Duration>,
    ) -> Result<String, vpilot::client::CallError> {
        use vpilot::server::Handler;
        match node {
            Node::Remote(c) => c.call(method, body, timeout).await,
            Node::Local(app) => vpilot::app::Pilot(app.clone()).call(method, &body).await.map_err(status_error),
        }
    }

    /// A streaming call to the next VPILOT that takes it.
    pub async fn stream(&self, method: &str, body: String) -> Result<BodyStream, vpilot::client::CallError> {
        use tokio_stream::StreamExt;
        use vpilot::client::CallError;
        use vpilot::server::Handler;
        let n = self.nodes.len();
        let start = self.next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut last = CallError::Unavailable("no VPILOT configured".into());
        for k in 0..n {
            let r: Result<BodyStream, CallError> = match &self.nodes[(start + k) % n] {
                Node::Remote(c) => c
                    .stream(method, body.clone())
                    .await
                    .map(|s| Box::pin(s.map(|m| m.map(|m| m.body).map_err(|e| e.message().to_string()))) as BodyStream),
                Node::Local(app) => vpilot::app::Pilot(app.clone())
                    .stream(method, &body)
                    .await
                    .map(|s| Box::pin(s.map(|m| m.map(|m| m.body).map_err(|e| e.message().to_string()))) as BodyStream)
                    .map_err(status_error),
            };
            match r {
                Err(e @ (CallError::Unavailable(_) | CallError::Busy)) => last = e,
                r => return r,
            }
        }
        Err(last)
    }

    /// One call to the next VPILOT that answers: a down or busy one is skipped for the next.
    pub async fn call(
        &self,
        method: &str,
        body: String,
        timeout: Option<std::time::Duration>,
    ) -> Result<String, vpilot::client::CallError> {
        use vpilot::client::CallError;
        let n = self.nodes.len();
        let start = self.next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut last = CallError::Unavailable("no VPILOT configured".into());
        for k in 0..n {
            let node = &self.nodes[(start + k) % n];
            match Self::call_node(node, method, body.clone(), timeout).await {
                Err(e @ (CallError::Unavailable(_) | CallError::Busy)) => {
                    tracing::debug!(target: "pilot", addr = %node.addr(), error = %e, "trying the next VPILOT");
                    last = e;
                }
                r => return r,
            }
        }
        Err(last)
    }

    /// Health of every VPILOT, for the status screen.
    pub async fn health(&self) -> Vec<(String, Result<virca_proto::pilot::HealthResp, String>)> {
        let mut out = Vec::new();
        for node in &self.nodes {
            let r = Self::call_node(
                node,
                virca_proto::pilot::method::HEALTH,
                "{}".into(),
                Some(std::time::Duration::from_secs(3)),
            )
            .await
            .map_err(|e| e.to_string())
            .and_then(|b| serde_json::from_str(&b).map_err(|e| e.to_string()));
            out.push((node.addr(), r));
        }
        out
    }
}

/// The VPILOT pool, or why AI work cannot be sent anywhere.
pub fn pool(s: &State) -> Result<&Arc<Pool>, String> {
    s.pilot
        .get()
        .ok_or_else(|| "ai_unavailable: no VPILOT is configured (pilot.addrs, or conf/vpilot.conf in this home)".into())
}

/// `GET /api/pilot/status`: each VPILOT and whether it answers (version, runs, limit).
async fn status(s: Arc<State>, p: crate::api_ops::Principal) -> crate::api::ApiResult<serde_json::Value> {
    p.need("view")?;
    let Ok(pool) = pool(&s) else {
        return Ok(serde_json::json!({"configured": false, "vpilots": []}));
    };
    let list: Vec<serde_json::Value> = pool
        .health()
        .await
        .into_iter()
        .map(|(addr, r)| match r {
            Ok(h) => serde_json::json!({"addr": addr, "ok": true, "version": h.version, "running": h.running,
                                        "max_running": h.max_running, "ai_configured": h.ai_configured}),
            Err(e) => serde_json::json!({"addr": addr, "ok": false, "error": e}),
        })
        .collect();
    Ok(serde_json::json!({"configured": true, "vpilots": list}))
}

pub fn routes() -> axum::Router<Arc<State>> {
    use axum::extract::State as AxState;
    use axum::routing::get;
    axum::Router::new()
        .route(
            "/api/pilot/status",
            axum::routing::get(|AxState(s): AxState<Arc<State>>, a: crate::api::Auth| async move {
                status(s, (&a).into()).await.map(axum::Json)
            }),
        )
        .route(
            "/api/pilot/nodes",
            axum::routing::get(|AxState(s): AxState<Arc<State>>, a: crate::api::Auth| async move {
                a.need("pilot.view")?;
                let addrs = pool(&s).map(|p| p.addrs()).unwrap_or_default();
                let nodes: Vec<_> =
                    addrs.iter().enumerate().map(|(i, a)| serde_json::json!({"index": i, "addr": a})).collect();
                Ok::<_, crate::api::ApiError>(axum::Json(serde_json::json!({ "nodes": nodes })))
            }),
        )
        .route("/pilot", get(console).post(console).put(console).delete(console))
        .route("/pilot/", get(console).post(console).put(console).delete(console))
        .route("/pilot/*rest", get(console).post(console).put(console).delete(console))
}

// ---- VPILOT console (/pilot/*) ---------------------------------------------------------------

/// Request headers passed on to VPILOT; everything else (Cookie, Authorization, any `x-pilot-*`
/// the browser sent) is dropped, and VSERV sets the secret and the caller itself.
const FORWARD_REQUEST: &[&str] = &[
    "accept",
    "accept-language",
    "cache-control",
    "content-type",
    "if-modified-since",
    "if-none-match",
    "last-event-id",
];
/// Answer headers VSERV does not pass back to the browser.
const DROP_RESPONSE: &[&str] =
    &["connection", "keep-alive", "transfer-encoding", "set-cookie", virca_proto::pilot::AUDIT_HEADER];
/// Largest request body forwarded (settings and profiles are small JSON).
const MAX_CONSOLE_BODY: usize = 2 << 20;
/// The console secret of a VPILOT in this process (tests): never leaves the process.
const LOCAL_SECRET: &str = "in-process-console-secret";

/// The path after `/pilot`: which VPILOT (`/pilot/<n>/…`, else the first) and the path to ask it.
/// None: the address needs a trailing slash first (`/pilot` and `/pilot/<n>`).
fn console_target(rest: &str) -> Option<(usize, String)> {
    let rest = rest.strip_prefix('/')?;
    let (first, tail) = rest.split_once('/').map(|(a, b)| (a, Some(b))).unwrap_or((rest, None));
    if !first.is_empty() && first.len() <= 3 && first.bytes().all(|b| b.is_ascii_digit()) {
        let tail = tail?;
        return Some((first.parse().ok()?, format!("/pilot/{tail}")));
    }
    Some((0, format!("/pilot/{rest}")))
}

fn console_error(code: axum::http::StatusCode, msg: impl Into<String>) -> axum::response::Response {
    use axum::response::IntoResponse;
    (code, axum::Json(serde_json::json!({"error": msg.into()}))).into_response()
}

/// `/pilot/*`: the VPILOT console. VSERV checks the session (the browser is sent to the login page
/// without one), `pilot.view` (and `pilot.manage` plus the CSRF token for changes), then streams the
/// request to VPILOT with the secret and the person, and the answer back unbuffered (SSE works).
async fn console(
    axum::extract::State(s): axum::extract::State<Arc<State>>,
    req: axum::extract::Request,
) -> axum::response::Response {
    use axum::http::{header, HeaderValue, Method, StatusCode};
    use axum::response::IntoResponse;
    use virca_proto::pilot::{AUDIT_HEADER, CALLER_HEADER, NODE_HEADER, SECRET_HEADER};

    let (mut parts, body) = req.into_parts();
    let path = parts.uri.path().to_string();
    let rest = path.strip_prefix("/pilot").unwrap_or("");
    let read = parts.method == Method::GET || parts.method == Method::HEAD;
    let auth =
        match <crate::api::Auth as axum::extract::FromRequestParts<Arc<State>>>::from_request_parts(&mut parts, &s)
            .await
        {
            Ok(a) => a,
            Err(e) if e.0 == StatusCode::UNAUTHORIZED && read && !rest.starts_with("/api/") => {
                // A page load without a session: to VSERV's login, relative so a path proxy works.
                let up = "../".repeat(path.matches('/').count().saturating_sub(1));
                let to = if up.is_empty() { "./".to_string() } else { up };
                return (StatusCode::SEE_OTHER, [(header::LOCATION, to)]).into_response();
            }
            Err(e) => return e.into_response(),
        };
    if !auth.has("pilot.view") {
        return console_error(StatusCode::FORBIDDEN, "missing permission pilot.view");
    }
    if !read && !auth.has("pilot.manage") {
        return console_error(StatusCode::FORBIDDEN, "missing permission pilot.manage");
    }
    let Some((index, target)) = console_target(rest) else {
        let last = path.rsplit('/').next().unwrap_or("pilot");
        return (StatusCode::TEMPORARY_REDIRECT, [(header::LOCATION, format!("{last}/"))]).into_response();
    };
    let Ok(pool) = pool(&s) else {
        return console_error(StatusCode::SERVICE_UNAVAILABLE, "no VPILOT is configured");
    };
    let Some(node) = pool.nodes.get(index) else {
        return console_error(
            StatusCode::NOT_FOUND,
            format!("no VPILOT #{index} (pilot.addrs has {})", pool.nodes.len()),
        );
    };
    let mut perms: Vec<String> = vec!["view".into(), "trace.all".into()];
    if auth.has("pilot.manage") {
        perms.push("settings.manage".into());
    }
    let who = vpilot::caller::Principal { name: auth.user.username.clone(), perms };
    let caller = hex::encode(serde_json::to_vec(&who).unwrap_or_default());
    let node_label = format!("{index} {}", node.addr());
    let body = match axum::body::to_bytes(body, MAX_CONSOLE_BODY).await {
        Ok(b) => b,
        Err(_) => return console_error(StatusCode::PAYLOAD_TOO_LARGE, "request body too large"),
    };
    let path_q = match parts.uri.query() {
        Some(q) => format!("{target}?{q}"),
        None => target,
    };
    let mut headers = axum::http::HeaderMap::new();
    for name in FORWARD_REQUEST {
        if let Some(v) = parts.headers.get(*name) {
            headers.insert(*name, v.clone());
        }
    }
    headers.insert(CALLER_HEADER, HeaderValue::from_str(&caller).expect("hex"));
    if let Ok(v) = HeaderValue::from_str(&node_label) {
        headers.insert(NODE_HEADER, v);
    }

    let res: axum::response::Response = match node {
        Node::Remote(c) => {
            let (http, base) = match c.http().await {
                Ok(h) => h,
                Err(e) => return console_error(StatusCode::BAD_GATEWAY, e.to_string()),
            };
            let Ok(secret) = HeaderValue::from_str(c.secret()) else {
                return console_error(StatusCode::INTERNAL_SERVER_ERROR, "pilot.secret is not a header value");
            };
            headers.insert(SECRET_HEADER, secret);
            let sent =
                http.request(parts.method.clone(), format!("{base}{path_q}")).headers(headers).body(body).send().await;
            let r = match sent {
                Ok(r) => r,
                Err(e) => {
                    tracing::warn!(target: "pilot", addr = %c.addr, error = %e, "VPILOT console request failed");
                    return console_error(StatusCode::BAD_GATEWAY, format!("VPILOT {} did not answer", c.addr));
                }
            };
            let mut out = axum::response::Response::builder().status(r.status());
            for (k, v) in r.headers() {
                out = out.header(k, v);
            }
            out.body(axum::body::Body::from_stream(r.bytes_stream()))
                .unwrap_or_else(|_| console_error(StatusCode::BAD_GATEWAY, "bad VPILOT answer"))
        }
        Node::Local(app) => {
            use tower::ServiceExt;
            headers.insert(SECRET_HEADER, HeaderValue::from_static(LOCAL_SECRET));
            let mut fwd = axum::http::Request::builder().method(parts.method.clone()).uri(path_q);
            if let Some(h) = fwd.headers_mut() {
                *h = headers;
            }
            let fwd = fwd.body(axum::body::Body::from(body)).expect("request");
            match vpilot::console::router(app.clone(), LOCAL_SECRET).oneshot(fwd).await {
                Ok(r) => r,
                Err(e) => match e {},
            }
        }
    };

    let (mut rp, rb) = res.into_parts();
    if rp.status.is_success() {
        if let Some(names) = rp.headers.get(AUDIT_HEADER).and_then(|v| v.to_str().ok()).filter(|v| !v.is_empty()) {
            s.store.audit(&auth.user.username, "pilot.setting", names, &node.addr(), virca_proto::now_ms());
            crate::ai::profiles::refresh(&s).await;
            crate::ask::wake();
        }
    }
    for h in DROP_RESPONSE {
        rp.headers.remove(*h);
    }
    axum::response::Response::from_parts(rp, rb)
}

/// The in-process MCP transport through a weak handle (see `Pool::ensure_local_mcp`).
struct WeakMcp(std::sync::Weak<State>);

impl McpTransport for WeakMcp {
    fn send<'a>(&'a self, token: &'a str, request: Value) -> BoxFuture<'a, Result<Value, McpError>> {
        Box::pin(async move {
            let state = self.0.upgrade().ok_or_else(|| McpError::Transport("VSERV stopped".into()))?;
            InProcessMcp { state }.send(token, request).await
        })
    }
}

/// An MCP client for a run token, over the in-process transport.
#[cfg(test)]
pub fn mcp_client(state: &Arc<State>, token: &str) -> vpilot::mcp::McpClient {
    vpilot::mcp::McpClient::new(Arc::new(InProcessMcp { state: state.clone() }), token)
}

pub struct InProcessMcp {
    pub state: Arc<State>,
}

impl McpTransport for InProcessMcp {
    fn send<'a>(&'a self, token: &'a str, request: Value) -> BoxFuture<'a, Result<Value, McpError>> {
        Box::pin(async move {
            let p = crate::mcp::token_principal(&self.state, token).map_err(|why| {
                crate::mcp::audit_refused_call(&self.state, token, &request);
                McpError::Unauthorized(why)
            })?;
            crate::mcp::rpc(&self.state, &p, &request)
                .await
                .ok_or_else(|| McpError::Transport("a notification has no answer".into()))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// A VPILOT pilot API server on a free loopback port, in this process.
    async fn start_vpilot(secret: &str) -> (String, String, tokio::sync::oneshot::Sender<()>, std::path::PathBuf) {
        let keys = std::env::temp_dir().join(format!("vpilot-keys-{}", uuid::Uuid::new_v4()));
        let cert = vpilot::tls::load_or_create(&keys).unwrap();
        let fp = cert.fingerprint.clone();
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap().to_string();
        let inner = Arc::new(vpilot::app::App::new(Arc::new(vpilot::state::State::for_test()), 4));
        let logs = keys.join("logs");
        std::fs::create_dir_all(&logs).unwrap();
        inner.set_log_files(Some((logs.clone(), "vpilot".into())));
        let app = Arc::new(vpilot::app::Pilot(inner.clone()));
        let console = vpilot::console::router(inner, secret);
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let secret = secret.to_string();
        tokio::spawn(async move {
            vpilot::server::serve(l, &cert, &secret, app, console, async {
                let _ = rx.await;
            })
            .await
            .unwrap();
        });
        (addr, fp, tx, logs)
    }

    #[tokio::test]
    async fn vserv_reaches_vpilot_with_the_secret_pins_its_certificate_and_skips_a_dead_one() {
        let secret = "0123456789abcdef0123";
        let (addr, fp, _stop, _) = start_vpilot(secret).await;
        let dir = std::env::temp_dir().join(format!("vserv-pilot-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(dir.join("conf")).unwrap();
        let conf_path = dir.join("conf/vserv.conf");
        // A dead VPILOT first, then the live one.
        let text = format!("# keep me\npilot.addrs=127.0.0.1:1,{addr}\npilot.secret={secret}\n");
        std::fs::write(&conf_path, &text).unwrap();
        let conf = virca_conf::Conf::load(&conf_path).unwrap();
        let pool = pool_from_conf(&conf, &dir, &conf_path).unwrap();
        for _ in 0..2 {
            let r = pool.call(virca_proto::pilot::method::HEALTH, "{}".into(), None).await.unwrap();
            let h: virca_proto::pilot::HealthResp = serde_json::from_str(&r).unwrap();
            assert_eq!((h.api_version, h.max_running), (virca_proto::pilot::API_VERSION, 4));
        }
        let saved = std::fs::read_to_string(&conf_path).unwrap();
        assert!(saved.starts_with("# keep me"), "comments kept: {saved}");
        assert!(saved.contains(&format!("pilot.tls.fingerprint=,{fp}")), "pinned on first contact: {saved}");
        let health = pool.health().await;
        assert!(health[0].1.is_err() && health[1].1.is_ok(), "{health:?}");

        // A wrong secret is refused, not skipped.
        let bad = vpilot::client::Client::new(&addr, "wrong-secret-0000000", Some(fp.clone()), Box::new(|_, _| {}));
        let e = bad.call(virca_proto::pilot::method::HEALTH, "{}".into(), None).await.unwrap_err();
        assert!(matches!(e, vpilot::client::CallError::Failed { code: tonic::Code::Unauthenticated, .. }), "{e:?}");
        // Another certificate than the pinned one is refused.
        let other = vpilot::client::Client::new(&addr, secret, Some("00".repeat(32)), Box::new(|_, _| {}));
        let e = other.call(virca_proto::pilot::method::HEALTH, "{}".into(), None).await.unwrap_err();
        assert!(matches!(e, vpilot::client::CallError::Unavailable(ref m) if m.contains("pinned")), "{e:?}");
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn console_paths_pick_the_vpilot_by_index() {
        assert_eq!(console_target("/"), Some((0, "/pilot/".into())));
        assert_eq!(console_target("/api/settings"), Some((0, "/pilot/api/settings".into())));
        assert_eq!(console_target("/1/"), Some((1, "/pilot/".into())));
        assert_eq!(console_target("/2/api/traces"), Some((2, "/pilot/api/traces".into())));
        assert_eq!(console_target("/1"), None, "needs a trailing slash");
        assert_eq!(console_target(""), None);
    }

    /// VSERV with a pool of a dead VPILOT and a live one over the network, and its router.
    async fn console_setup(secret: &str) -> (Arc<State>, axum::Router, String, std::path::PathBuf) {
        crate::secrets::init_for_test();
        let (addr, _fp, stop, logs) = start_vpilot(secret).await;
        std::mem::forget(stop);
        let dir = std::env::temp_dir().join(format!("vserv-console-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(dir.join("conf")).unwrap();
        let conf_path = dir.join("conf/vserv.conf");
        std::fs::write(&conf_path, format!("pilot.addrs=127.0.0.1:1,https://{addr}\npilot.secret={secret}\n")).unwrap();
        let conf = virca_conf::Conf::load(&conf_path).unwrap();
        let mut st = State::for_test();
        st.pilot.take();
        let _ = st.pilot.set(Arc::new(pool_from_conf(&conf, &dir, &conf_path).unwrap()));
        let s = Arc::new(st);
        let app = crate::api::router(s.clone());
        (s, app, addr, logs)
    }

    /// A session for a new user with `role`: (cookie, CSRF token).
    async fn login(_app: &axum::Router, s: &State, user: &str, role: &str) -> (String, String) {
        s.store.create_user(user, "h", role, 1).unwrap();
        let token = crate::auth::token(16);
        let csrf = crate::auth::token(16);
        s.store.create_session(&crate::auth::token_hash(&token), user, &csrf, virca_proto::now_ms()).unwrap();
        (format!("vserv_session={token}"), csrf)
    }

    async fn send(
        app: &axum::Router,
        m: &str,
        uri: &str,
        cookie: Option<&str>,
        extra: &[(&str, &str)],
        body: Option<Value>,
    ) -> (axum::http::StatusCode, axum::http::HeaderMap, Value) {
        use tower::ServiceExt;
        let mut b = axum::http::Request::builder()
            .method(m)
            .uri(uri)
            .extension(axum::extract::ConnectInfo("127.0.0.1:9".parse::<std::net::SocketAddr>().unwrap()));
        if let Some(c) = cookie {
            b = b.header("cookie", c);
        }
        for (k, v) in extra {
            b = b.header(*k, *v);
        }
        let req = match body {
            Some(v) => b.header("content-type", "application/json").body(axum::body::Body::from(v.to_string())),
            None => b.body(axum::body::Body::empty()),
        }
        .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        let (st, h) = (res.status(), res.headers().clone());
        let bytes = axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap();
        (st, h, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }

    #[tokio::test]
    async fn the_vpilot_console_is_forwarded_only_for_pilot_permissions_with_csrf_and_audited_by_key_name() {
        let secret = "0123456789abcdef0123";
        let (s, app, addr, _) = console_setup(secret).await;
        let (admin, csrf) = login(&app, &s, "ada", "admin").await;
        let (viewer, _) = login(&app, &s, "vee", "viewer").await;
        let (setup, setup_csrf) = login(&app, &s, "sam", "ai-setup").await;

        // No session: a page load goes to the login page, an API call is 401.
        let (st, h, _) = send(&app, "GET", "/pilot/", None, &[], None).await;
        assert_eq!((st, h["location"].to_str().unwrap()), (axum::http::StatusCode::SEE_OTHER, "../"));
        assert_eq!(send(&app, "GET", "/pilot/api/info", None, &[], None).await.0, axum::http::StatusCode::UNAUTHORIZED);
        // A viewer has no pilot.view.
        assert_eq!(
            send(&app, "GET", "/pilot/1/api/info", Some(&viewer), &[], None).await.0,
            axum::http::StatusCode::FORBIDDEN
        );

        // An admin reaches VPILOT #1 over TLS; the browser's own x-pilot-* headers do not get through.
        let spoof = [("x-pilot-caller", "7b7d"), ("x-pilot-secret", "nope"), ("authorization", "Bearer x")];
        let (st, _, v) = send(&app, "GET", "/pilot/1/api/info", Some(&admin), &spoof, None).await;
        assert_eq!(st, axum::http::StatusCode::OK, "{v}");
        assert_eq!(v["name"], "ada");
        assert_eq!(v["node"], format!("1 {addr}"));
        let (st, _, v) = send(&app, "GET", "/pilot/1/healthz", Some(&admin), &[], None).await;
        assert_eq!((st, v["ok"].clone()), (axum::http::StatusCode::OK, json!(true)));
        // VPILOT #0 is down: a clear 502, not a hang.
        assert_eq!(
            send(&app, "GET", "/pilot/api/info", Some(&admin), &[], None).await.0,
            axum::http::StatusCode::BAD_GATEWAY
        );
        assert_eq!(
            send(&app, "GET", "/pilot/7/api/info", Some(&admin), &[], None).await.0,
            axum::http::StatusCode::NOT_FOUND
        );
        let (st, h, _) = send(&app, "GET", "/pilot/1", Some(&admin), &[], None).await;
        assert_eq!((st, h["location"].to_str().unwrap()), (axum::http::StatusCode::TEMPORARY_REDIRECT, "1/"));

        // ai-setup may look but not change; a change needs the CSRF token.
        let (st, _, v) = send(&app, "GET", "/pilot/1/api/settings", Some(&setup), &[], None).await;
        assert_eq!((st, v["can_edit"].clone()), (axum::http::StatusCode::OK, json!(false)));
        let change = json!({"ask_wait_timeout_hours": 5, "api_key": "sk-test-never-in-vserv-9876"});
        let put = |c: &'static str| [("x-csrf-token", c)];
        let setup_csrf: &'static str = Box::leak(setup_csrf.into_boxed_str());
        let st =
            send(&app, "PUT", "/pilot/1/api/settings", Some(&setup), &put(setup_csrf), Some(change.clone())).await.0;
        assert_eq!(st, axum::http::StatusCode::FORBIDDEN);
        let st = send(&app, "PUT", "/pilot/1/api/settings", Some(&admin), &[], Some(change.clone())).await.0;
        assert_eq!(st, axum::http::StatusCode::FORBIDDEN, "no CSRF token");
        let csrf: &'static str = Box::leak(csrf.into_boxed_str());
        let (st, h, v) = send(&app, "PUT", "/pilot/1/api/settings", Some(&admin), &put(csrf), Some(change)).await;
        assert_eq!(st, axum::http::StatusCode::OK, "{v}");
        assert_eq!((v["ask_wait_timeout_hours"].clone(), v["key_hint"].clone()), (json!(5), json!("9876")));
        assert!(h.get(virca_proto::pilot::AUDIT_HEADER).is_none(), "the audit header stays in VSERV");
        let audit = s.store.audit_recent(20).unwrap();
        let line = audit.iter().find(|e| e.action == "pilot.setting").expect("audited");
        assert_eq!(line.actor, "ada");
        assert!(line.target.contains("api_key") && line.target.contains("ask_wait_timeout_hours"), "{line:?}");
        assert!(!format!("{audit:?}").contains("sk-test-never"), "no value in VSERV's audit");
        assert!(s.store.setting("llm.api_key").unwrap().is_none(), "VSERV keeps no LLM key");
    }

    #[tokio::test]
    async fn vpilot_logs_and_database_reach_admins_through_the_console_and_follow_streams() {
        use http_body_util::BodyExt;
        use tower::ServiceExt;
        let secret = "0123456789abcdef0123";
        let (s, app, _addr, logs) = console_setup(secret).await;
        let day = logs.join("vpilot.log.2026-12-24");
        std::fs::write(&day, "2026-12-24T00:00:00Z  INFO boot: started\n").unwrap();
        let (admin, _) = login(&app, &s, "ada", "admin").await;
        let (setup, _) = login(&app, &s, "sam", "ai-setup").await;
        for uri in ["/pilot/1/api/logs", "/pilot/1/api/admin/db", "/pilot/1/api/logs/follow"] {
            assert_eq!(
                send(&app, "GET", uri, Some(&setup), &[], None).await.0,
                axum::http::StatusCode::FORBIDDEN,
                "{uri}"
            );
        }
        let (st, _, v) = send(&app, "GET", "/pilot/1/api/logs", Some(&admin), &[], None).await;
        assert_eq!((st, v["lines"][0]["text"].clone()), (axum::http::StatusCode::OK, json!("started")));
        let (st, _, v) = send(&app, "GET", "/pilot/1/api/admin/db", Some(&admin), &[], None).await;
        assert_eq!((st, v["databases"][0]["name"].clone()), (axum::http::StatusCode::OK, json!("pilot")));

        // Follow: the forwarder streams each event as VPILOT writes it.
        let req = axum::http::Request::get("/pilot/1/api/logs/follow")
            .header("cookie", &admin)
            .header("accept", "text/event-stream")
            .extension(axum::extract::ConnectInfo("127.0.0.1:9".parse::<std::net::SocketAddr>().unwrap()))
            .body(axum::body::Body::empty())
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), axum::http::StatusCode::OK);
        assert!(res.headers()["content-type"].to_str().unwrap().starts_with("text/event-stream"));
        let mut body = res.into_body();
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        use std::io::Write;
        std::fs::OpenOptions::new()
            .append(true)
            .open(&day)
            .unwrap()
            .write_all(b"2026-12-24T00:00:05Z  WARN pilot: followed line\n")
            .unwrap();
        let mut seen = String::new();
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        while !seen.contains("followed line") {
            let frame = tokio::time::timeout_at(deadline, body.frame()).await.expect("event in time").unwrap().unwrap();
            if let Ok(d) = frame.into_data() {
                seen.push_str(&String::from_utf8_lossy(&d));
            }
        }
        assert!(seen.contains("data:"), "{seen}");
    }

    #[tokio::test]
    async fn vpilot_reaches_vserv_over_http_mcp_with_a_run_token() {
        let s = Arc::new(State::for_test());
        s.store.create_user("alice", "h", "operator", 1).unwrap();
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/mcp", l.local_addr().unwrap());
        let app = crate::api::router(s.clone()).into_make_service_with_connect_info::<std::net::SocketAddr>();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        let held = crate::run_token::Held::issue(
            &s,
            crate::run_token::RunRef::Thread { run_id: "run_http", owner: "alice" },
            crate::mcp::TaskToolPolicy::Full,
        )
        .unwrap();
        let http = Arc::new(vpilot::mcp_http::HttpMcp::new(&url).unwrap());
        let c = vpilot::mcp::McpClient::new(http.clone(), held.token.clone());
        assert!(c.tools_list().await.unwrap().iter().any(|t| t.name == "list_hosts"));
        assert!(!c.call_tool("list_hosts", &json!({})).await.unwrap().is_error);
        assert!(c.context_card().await.unwrap().contains("<context_card"));
        let token = held.token.clone();
        drop(held);
        let gone = vpilot::mcp::McpClient::new(http, token);
        assert!(matches!(gone.tools_list().await, Err(McpError::Unauthorized(m)) if m.contains("has ended")));
    }

    #[test]
    fn the_vpilot_of_this_home_is_found_without_settings_in_vserv_conf() {
        let dir = std::env::temp_dir().join(format!("vserv-pilot-home-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(dir.join("conf")).unwrap();
        std::fs::write(dir.join("conf/vpilot.conf"), "listen=127.0.0.1:7999\npilot.secret=abcdefabcdefabcdef\n")
            .unwrap();
        std::fs::write(dir.join("conf/vserv.conf"), "http.port=7801\n").unwrap();
        let conf = virca_conf::Conf::load(dir.join("conf/vserv.conf")).unwrap();
        let pool = pool_from_conf(&conf, &dir, &dir.join("conf/vserv.conf")).unwrap();
        assert_eq!(pool.addrs(), ["127.0.0.1:7999"]);
        std::fs::remove_file(dir.join("conf/vpilot.conf")).unwrap();
        assert!(pool_from_conf(&conf, &dir, &dir.join("conf/vserv.conf")).is_none(), "no VPILOT: AI unavailable");
        std::fs::remove_dir_all(dir).ok();
    }

    #[tokio::test]
    async fn vpilot_reaches_vserv_in_process_with_the_same_checks_as_http() {
        let s = Arc::new(State::for_test());
        s.store.create_user("alice", "h", "operator", 1).unwrap();
        let held = crate::run_token::Held::issue(
            &s,
            crate::run_token::RunRef::Thread { run_id: "run_ip", owner: "alice" },
            crate::mcp::TaskToolPolicy::ReadOnlyAsk,
        )
        .unwrap();
        let c = mcp_client(&s, &held.token);
        let tools = c.tools_list().await.unwrap();
        assert!(tools.iter().any(|t| t.name == "list_hosts"));
        assert!(!tools.iter().any(|t| t.name == "create_action_group"), "the token's policy applies");
        assert!(!c.call_tool("list_hosts", &json!({})).await.unwrap().is_error);
        let refused = c.call_tool("create_action_group", &json!({"name": "g", "os": "linux"})).await.unwrap();
        assert!(refused.is_error && refused.text.contains("tool_not_allowed"));
        assert!(c.context_card().await.unwrap().contains("<context_card"));
        assert!(c.task_prompt("work_ask").await.unwrap().text.contains("complete_ask"));

        let token = held.token.clone();
        drop(held);
        assert!(matches!(mcp_client(&s, &token).tools_list().await, Err(McpError::Unauthorized(_))));
    }
}
