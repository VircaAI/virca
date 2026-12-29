// SPDX-License-Identifier: AGPL-3.0-only
//! VSERV's side of the VPILOT boundary (M0: same process).
//!
//! - [`Pool`]: the VPILOTs VSERV sends AI work to over the pilot API, the enabled rows
//!   of the `vpilot_node` table ([`crate::vpilots`]), round robin, the next one when one is down or
//!   busy. Reloaded when the table changes, without a restart.
//! - [`InProcessMcp`]: the MCP transport VPILOT code uses inside vserv. It answers through the same
//!   function as `POST /mcp` ([`crate::mcp::rpc`]), so tokens, tool policies and audit are exactly
//!   those an external MCP client gets.

use std::sync::Arc;

use serde_json::Value;
use virca_ai::BoxFuture;
use vpilot::mcp::{McpError, McpTransport};

use crate::registry::State;

pub struct Pool {
    nodes: std::sync::RwLock<Vec<Arc<Named>>>,
    next: std::sync::atomic::AtomicUsize,
    /// Calls that would reach a runner (not counting the AI summary and health), for tests that
    /// prove a path refused before contacting one.
    #[cfg(test)]
    pub work_calls: std::sync::atomic::AtomicUsize,
}

/// A VPILOT of the pool with its name in the VPILOTs table (conversation affinity uses it).
pub(crate) struct Named {
    pub name: String,
    pub node: Node,
}

/// One VPILOT: over the pilot API, or in this process (tests; no network, same handler).
pub(crate) enum Node {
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

/// A runner node over the pilot API. `on_pin` is told the fingerprint a runner presented on first
/// contact when nothing was pinned.
pub(crate) fn remote_node(
    addr: &str,
    secret: &str,
    pinned: Option<String>,
    trust: vpilot::tls::Trust,
    on_pin: vpilot::client::OnPin,
) -> Node {
    Node::Remote(Box::new(
        vpilot::client::Client::new(vpilot::tls::bare_addr(addr), secret, pinned, on_pin).with_trust(trust),
    ))
}

impl Pool {
    /// A pool of one VPILOT in this process (tests).
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn local(app: Arc<vpilot::app::App>) -> Pool {
        Pool::of(vec![("local".to_string(), Node::Local(app))])
    }

    pub(crate) fn of(nodes: Vec<(String, Node)>) -> Pool {
        Pool {
            nodes: std::sync::RwLock::new(
                nodes.into_iter().map(|(name, node)| Arc::new(Named { name, node })).collect(),
            ),
            next: Default::default(),
            #[cfg(test)]
            work_calls: Default::default(),
        }
    }

    /// Replaces the runners (after the `vpilot_node` table changed); calls already running finish.
    pub(crate) fn replace(&self, nodes: Vec<(String, Node)>) {
        *self.nodes.write().unwrap() = nodes.into_iter().map(|(name, node)| Arc::new(Named { name, node })).collect();
    }

    pub(crate) fn snapshot(&self) -> Vec<Arc<Named>> {
        self.nodes.read().unwrap().clone()
    }

    /// The names of the VPILOTs in the pool, in order.
    pub fn names(&self) -> Vec<String> {
        self.snapshot().iter().map(|n| n.name.clone()).collect()
    }

    /// One call to the named VPILOT; None when it is not in the pool (disabled or removed).
    pub async fn call_on(
        &self,
        name: &str,
        method: &str,
        body: String,
        timeout: Option<std::time::Duration>,
    ) -> Option<Result<String, vpilot::client::CallError>> {
        let n = self.snapshot().into_iter().find(|n| n.name == name)?;
        #[cfg(test)]
        self.count(method);
        Some(Self::call_node(&n.node, method, body, timeout).await)
    }

    /// One call to the next VPILOT that answers, skipping `exclude`: the answer and who gave it. A
    /// down or busy one is skipped, as is one too old to know the method; when none takes the call, a
    /// down or busy one is reported first, since it may take it later.
    pub async fn call_pick(
        &self,
        exclude: Option<&str>,
        method: &str,
        body: String,
        timeout: Option<std::time::Duration>,
    ) -> (Result<String, vpilot::client::CallError>, String) {
        use vpilot::client::CallError;
        #[cfg(test)]
        self.count(method);
        let nodes: Vec<Arc<Named>> = self.snapshot().into_iter().filter(|n| Some(n.name.as_str()) != exclude).collect();
        let n = nodes.len();
        let start = self.next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let (mut down, mut too_old) = (None, None);
        for k in 0..n {
            let named = &nodes[(start + k) % n];
            match Self::call_node(&named.node, method, body.clone(), timeout).await {
                Err(e @ (CallError::Unavailable(_) | CallError::Busy)) => down = Some((Err(e), named.name.clone())),
                Err(e @ CallError::Failed { code: tonic::Code::Unimplemented, .. }) => {
                    too_old = Some((Err(e), named.name.clone()))
                }
                r => return (r, named.name.clone()),
            }
        }
        down.or(too_old).unwrap_or_else(|| (Err(CallError::Unavailable("no VPILOT is enabled".into())), String::new()))
    }

    /// A streaming call to the named VPILOT; None when it is not in the pool.
    pub async fn stream_on(
        &self,
        name: &str,
        method: &str,
        body: String,
    ) -> Option<Result<BodyStream, vpilot::client::CallError>> {
        use tokio_stream::StreamExt;
        use vpilot::server::Handler;
        let n = self.snapshot().into_iter().find(|n| n.name == name)?;
        Some(match &n.node {
            Node::Remote(c) => c
                .stream(method, body)
                .await
                .map(|s| Box::pin(s.map(|m| m.map(|m| m.body).map_err(|e| e.message().to_string()))) as BodyStream),
            Node::Local(app) => vpilot::app::Pilot(app.clone())
                .stream(method, &body)
                .await
                .map(|s| Box::pin(s.map(|m| m.map(|m| m.body).map_err(|e| e.message().to_string()))) as BodyStream)
                .map_err(status_error),
        })
    }

    pub fn is_empty(&self) -> bool {
        self.nodes.read().unwrap().is_empty()
    }

    pub fn addrs(&self) -> Vec<String> {
        self.snapshot().iter().map(|n| n.node.addr()).collect()
    }

    /// Gives a VPILOT in this process the way back into this VSERV's MCP (a remote VPILOT has its
    /// own `vserv.mcp.url`). Weak, so the state and its pool do not keep each other alive.
    pub fn ensure_local_mcp(&self, s: &Arc<State>) {
        for n in self.snapshot() {
            if let Node::Local(app) = &n.node {
                if !app.has_mcp() {
                    app.set_mcp(Arc::new(WeakMcp(Arc::downgrade(s))));
                }
            }
        }
    }

    /// The AI summary now, when the VPILOT is in this process (no cache needed).
    pub fn local_info(&self) -> Option<vpilot::wire::AiInfo> {
        match self.snapshot().first().map(|n| &n.node) {
            Some(Node::Local(app)) => Some(app.ai_info()),
            _ => None,
        }
    }

    #[cfg(test)]
    fn count(&self, method: &str) {
        use virca_proto::pilot::method as m;
        if method != m::AI_INFO && method != m::HEALTH {
            self.work_calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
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
        #[cfg(test)]
        self.count(method);
        let nodes = self.snapshot();
        let n = nodes.len();
        let start = self.next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut last = CallError::Unavailable("no VPILOT is enabled".into());
        for k in 0..n {
            let r: Result<BodyStream, CallError> = match &nodes[(start + k) % n].node {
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
        #[cfg(test)]
        self.count(method);
        let nodes = self.snapshot();
        let n = nodes.len();
        let start = self.next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut last = CallError::Unavailable("no VPILOT is enabled".into());
        for k in 0..n {
            let node = &nodes[(start + k) % n].node;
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
        for named in self.snapshot() {
            let node = &named.node;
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

/// The runner pool, or why AI work cannot be sent anywhere.
pub fn pool(s: &State) -> Result<&Arc<Pool>, String> {
    s.pilot
        .get()
        .filter(|p| !p.is_empty())
        .ok_or_else(|| "ai_unavailable: no VPILOT is enabled (Settings -> VPILOT instances)".into())
}

/// Health of one node (the runners page's Test button).
pub(crate) async fn node_health(node: &Node) -> Result<virca_proto::pilot::HealthResp, String> {
    Pool::call_node(node, virca_proto::pilot::method::HEALTH, "{}".into(), Some(std::time::Duration::from_secs(3)))
        .await
        .map_err(|e| e.to_string())
        .and_then(|b| serde_json::from_str(&b).map_err(|e| e.to_string()))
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
                let sticky = crate::vpilot_affinity::counts(&s);
                let nodes: Vec<_> = pool(&s)
                    .map(|p| p.snapshot())
                    .unwrap_or_default()
                    .iter()
                    .enumerate()
                    .map(|(i, n)| {
                        serde_json::json!({"index": i, "addr": n.node.addr(), "name": n.name,
                                                    "sticky": sticky.get(&n.name).copied().unwrap_or(0)})
                    })
                    .collect();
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

/// Where a path after `/pilot` leads.
#[derive(Debug, PartialEq)]
enum ConsoleTarget {
    /// Which VPILOT (`/pilot/<n>/…`, else the first) and the path to ask it.
    To(usize, String),
    /// The address needs a trailing slash first (`/pilot` and `/pilot/<n>`).
    NeedsSlash,
    /// A path VPILOT could read as leaving `/pilot/` (see [`unsafe_console_path`]).
    Refused,
}

fn console_target(rest: &str) -> ConsoleTarget {
    if unsafe_console_path(rest) {
        return ConsoleTarget::Refused;
    }
    let Some(rest) = rest.strip_prefix('/') else { return ConsoleTarget::NeedsSlash };
    let (first, tail) = rest.split_once('/').map(|(a, b)| (a, Some(b))).unwrap_or((rest, None));
    if !first.is_empty() && first.len() <= 3 && first.bytes().all(|b| b.is_ascii_digit()) {
        return match (first.parse(), tail) {
            (Ok(index), Some(tail)) => ConsoleTarget::To(index, format!("/pilot/{tail}")),
            _ => ConsoleTarget::NeedsSlash,
        };
    }
    ConsoleTarget::To(0, format!("/pilot/{rest}"))
}

/// A segment that is `.` or `..` once percent-decoded (`%2e`, `%2E`, mixed), or that holds an
/// encoded slash or a backslash: the path is forwarded as it is, and VPILOT or a proxy in between
/// might resolve it outside `/pilot/`. Dots inside a name (`app.js`, `a..b`) are fine.
///
/// A proxy may decode more than once, so every decoding of a segment is checked (`%252e%252e`
/// is `%2e%2e` after one round and `..` after two). A segment still changing after
/// [`MAX_DECODE_ROUNDS`] is refused: nothing legitimate is encoded that deep.
fn unsafe_console_path(rest: &str) -> bool {
    let unsafe_segment = |seg: &[u8]| seg == b"." || seg == b".." || seg.contains(&b'/') || seg.contains(&b'\\');
    rest.split('/').any(|seg| {
        let mut cur = seg.as_bytes().to_vec();
        for _ in 0..MAX_DECODE_ROUNDS {
            if unsafe_segment(&cur) {
                return true;
            }
            let next = percent_decode_once(&cur);
            if next == cur {
                return false;
            }
            cur = next;
        }
        true
    })
}

const MAX_DECODE_ROUNDS: usize = 4;

/// One round of percent-decoding; a `%` not followed by two hex digits stays as it is.
fn percent_decode_once(b: &[u8]) -> Vec<u8> {
    let hex = |c: u8| (c as char).to_digit(16);
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match (b[i], b.get(i + 1).copied().and_then(hex), b.get(i + 2).copied().and_then(hex)) {
            (b'%', Some(h), Some(l)) => {
                out.push((h * 16 + l) as u8);
                i += 3;
            }
            (c, _, _) => {
                out.push(c);
                i += 1;
            }
        }
    }
    out
}

#[cfg(test)]
pub(crate) fn console_index_for_test(rest: &str) -> Option<usize> {
    match console_target(rest) {
        ConsoleTarget::To(i, _) => Some(i),
        _ => None,
    }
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
    let (index, target) = match console_target(rest) {
        ConsoleTarget::To(index, target) => (index, target),
        ConsoleTarget::Refused => return console_error(StatusCode::NOT_FOUND, "not found"),
        ConsoleTarget::NeedsSlash => {
            let last = path.rsplit('/').next().unwrap_or("pilot");
            return (StatusCode::TEMPORARY_REDIRECT, [(header::LOCATION, format!("{last}/"))]).into_response();
        }
    };
    // VPILOT's program log and database are admin tools: log.read and db.manage, as in VSERV
    // (pilot.manage changes the AI settings only).
    if target.starts_with("/pilot/api/logs") && !auth.has("log.read") {
        return console_error(StatusCode::FORBIDDEN, "missing permission log.read");
    }
    if target.starts_with("/pilot/api/admin") && !auth.has("db.manage") {
        return console_error(StatusCode::FORBIDDEN, "missing permission db.manage");
    }
    let Ok(pool) = pool(&s) else {
        return console_error(StatusCode::SERVICE_UNAVAILABLE, "no VPILOT is configured");
    };
    let nodes = pool.snapshot();
    let Some(node) = nodes.get(index).cloned() else {
        return console_error(
            StatusCode::NOT_FOUND,
            format!("no VPILOT #{index} (Settings -> VPILOT instances has {} enabled)", nodes.len()),
        );
    };
    let mut perms: Vec<String> = vec!["view".into(), "trace.all".into()];
    if auth.has("pilot.manage") {
        perms.push("settings.manage".into());
    }
    let who = vpilot::caller::Principal { name: auth.user.username.clone(), perms };
    let caller = hex::encode(serde_json::to_vec(&who).unwrap_or_default());
    let node_label = format!("{index} {}", node.node.addr());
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

    let res: axum::response::Response = match &node.node {
        Node::Remote(c) => {
            let (http, base) = match c.http().await {
                Ok(h) => h,
                Err(e) => return console_error(StatusCode::BAD_GATEWAY, e.to_string()),
            };
            let Ok(secret) = HeaderValue::from_str(c.secret()) else {
                return console_error(StatusCode::INTERNAL_SERVER_ERROR, "the runner's secret is not a header value");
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
            // Names only, no values: the change itself (old -> new) is in that VPILOT's own audit,
            // which this line links to (its console Audit Log).
            let detail = format!("{} · pilot/{index}/#audit", node.node.addr());
            s.store.audit(&auth.user.username, "pilot.setting", names, &detail, virca_proto::now_ms());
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
pub(crate) mod tests {
    use super::*;
    use serde_json::json;

    /// A VPILOT from before restarted requests had a method of their own.
    struct BeforeRestarts(vpilot::app::Pilot);

    impl vpilot::server::Handler for BeforeRestarts {
        fn call<'a>(&'a self, m: &'a str, body: &'a str) -> BoxFuture<'a, Result<String, tonic::Status>> {
            if m == virca_proto::pilot::method::RUN_ASK_RESTARTED {
                return Box::pin(async move { Err(tonic::Status::unimplemented(format!("unknown method {m}"))) });
            }
            self.0.call(m, body)
        }
    }

    /// A server that answers with `handler`, and the node that reaches it (for other modules' tests).
    pub(crate) async fn serve_fake(
        handler: Arc<dyn vpilot::server::Handler>,
    ) -> (Node, tokio::sync::oneshot::Sender<()>) {
        let secret = "0123456789abcdef0123";
        let keys = std::env::temp_dir().join(format!("vpilot-keys-{}", uuid::Uuid::new_v4()));
        let cert = vpilot::tls::load_or_create(&keys).unwrap();
        let fp = cert.fingerprint.clone();
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap().to_string();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            vpilot::server::serve(l, &cert, secret, handler, axum::Router::new(), async {
                let _ = rx.await;
            })
            .await
            .unwrap();
        });
        (remote_node(&addr, secret, Some(fp), Default::default(), Box::new(|_, _| {})), tx)
    }

    /// A VPILOT pilot API server on a free loopback port, in this process.
    async fn start_vpilot(secret: &str) -> (String, String, tokio::sync::oneshot::Sender<()>, std::path::PathBuf) {
        start_vpilot_as(secret, false).await
    }

    async fn start_vpilot_as(
        secret: &str,
        before_restarts: bool,
    ) -> (String, String, tokio::sync::oneshot::Sender<()>, std::path::PathBuf) {
        let keys = std::env::temp_dir().join(format!("vpilot-keys-{}", uuid::Uuid::new_v4()));
        let cert = vpilot::tls::load_or_create(&keys).unwrap();
        let fp = cert.fingerprint.clone();
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap().to_string();
        let inner = Arc::new(vpilot::app::App::new(Arc::new(vpilot::state::State::for_test()), 4));
        let logs = keys.join("logs");
        std::fs::create_dir_all(&logs).unwrap();
        inner.set_log_files(Some((logs.clone(), "vpilot".into())));
        let app: Arc<dyn vpilot::server::Handler> = if before_restarts {
            Arc::new(BeforeRestarts(vpilot::app::Pilot(inner.clone())))
        } else {
            Arc::new(vpilot::app::Pilot(inner.clone()))
        };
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

    /// A restarted request never reaches a VPILOT that would resume its earlier conversation: it goes
    /// to one that knows the generation, or waits for that one.
    #[tokio::test]
    async fn a_restarted_request_skips_a_vpilot_too_old_to_start_it_over() {
        use crate::vpilot_affinity::{call_or_hand_over, get, record};
        use virca_proto::pilot::method::RUN_ASK_RESTARTED;
        use vpilot::client::CallError;
        crate::secrets::init_for_test();
        let secret = "0123456789abcdef0123";
        let (addr, fp, _stop, _) = start_vpilot_as(secret, true).await;
        let s = State::for_test();
        let pool = s.pilot.get().unwrap().clone();
        let remote =
            |addr: &str, fp: Option<String>| remote_node(addr, secret, fp, Default::default(), Box::new(|_, _| {}));
        let send = |key: &'static str| call_or_hand_over(&s, key, 0, RUN_ASK_RESTARTED, "{}".into(), None, None);

        pool.replace(vec![("old".into(), remote(&addr, Some(fp.clone())))]);
        let r = send("ask:1").await;
        let unimplemented = |a: &Result<String, CallError>| {
            matches!(a, Err(CallError::Failed { code: tonic::Code::Unimplemented, .. }))
        };
        assert!(unimplemented(&r.answer), "{:?}", r.answer);
        assert!(get(&s, "ask:1").is_none());

        // Its own VPILOT is too old: a current one takes it.
        record(&s, "ask:1", "old", "", 0);
        let current = Arc::new(vpilot::app::App::new(Arc::new(vpilot::state::State::for_test()), 4));
        pool.replace(vec![("old".into(), remote(&addr, Some(fp.clone()))), ("current".into(), Node::Local(current))]);
        let r = send("ask:1").await;
        assert_eq!(r.vpilot, "current");
        assert!(!unimplemented(&r.answer), "{:?}", r.answer);

        // Its own VPILOT is down and only an old one is left: try again later rather than fail.
        record(&s, "ask:2", "down", "", 0);
        let pinned = fp.clone();
        pool.replace(vec![("down".into(), remote("127.0.0.1:1", None)), ("old".into(), remote(&addr, Some(fp)))]);
        let r = send("ask:2").await;
        assert!(matches!(r.answer, Err(CallError::Unavailable(_))), "{:?}", r.answer);
        assert_eq!(get(&s, "ask:2").unwrap().0, "down");

        // Its own VPILOT is too old and there is no other: say so, so the request does not queue forever.
        record(&s, "ask:3", "old", "", 0);
        pool.replace(vec![("old".into(), remote(&addr, Some(pinned)))]);
        let r = send("ask:3").await;
        assert!(unimplemented(&r.answer), "{:?}", r.answer);
        assert_eq!((r.vpilot.as_str(), get(&s, "ask:3").unwrap().0.as_str()), ("old", "old"));
    }

    #[tokio::test]
    async fn vserv_reaches_vpilot_with_the_secret_pins_its_certificate_and_skips_a_dead_one() {
        crate::secrets::init_for_test();
        let secret = "0123456789abcdef0123";
        let (addr, fp, _stop, _) = start_vpilot(secret).await;
        // Two runners from the table: a dead one first, then the live one.
        let s = Arc::new(State::for_test());
        let _ = s.store.create_user("boss", "x", "admin", 0);
        let admin = crate::api_ops::Principal::for_test(&s, "boss", "admin", false);
        let body =
            |a: &str| crate::vpilots::VpilotBody { addr: a.into(), secret: Some(secret.into()), ..Default::default() };
        crate::vpilots::put_vpilot(&s, &admin, "dead", &body("127.0.0.1:1")).unwrap();
        crate::vpilots::put_vpilot(&s, &admin, "live", &body(&addr)).unwrap();
        let pool = s.pilot.get().unwrap().clone();
        for _ in 0..2 {
            let r = pool.call(virca_proto::pilot::method::HEALTH, "{}".into(), None).await.unwrap();
            let h: virca_proto::pilot::HealthResp = serde_json::from_str(&r).unwrap();
            assert_eq!((h.api_version, h.max_running), (virca_proto::pilot::API_VERSION, 4));
        }
        let pinned: String = s
            .store
            .db
            .lock()
            .unwrap()
            .query_row("SELECT fingerprint FROM vpilot_node WHERE name='live'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(pinned, fp, "pinned on first contact, in the runner table");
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
    }

    #[test]
    fn console_paths_pick_the_vpilot_by_index() {
        assert_eq!(console_target("/"), ConsoleTarget::To(0, "/pilot/".into()));
        assert_eq!(console_target("/api/settings"), ConsoleTarget::To(0, "/pilot/api/settings".into()));
        assert_eq!(console_target("/1/"), ConsoleTarget::To(1, "/pilot/".into()));
        assert_eq!(console_target("/2/api/traces"), ConsoleTarget::To(2, "/pilot/api/traces".into()));
        assert_eq!(console_target("/1"), ConsoleTarget::NeedsSlash);
        assert_eq!(console_target(""), ConsoleTarget::NeedsSlash);
    }

    #[test]
    fn console_paths_with_dot_segments_are_refused() {
        for p in [
            "/..",
            "/../api",
            "/api/../../x",
            "/1/../x",
            "/./api",
            "/%2e%2e/x",
            "/%2E%2E/x",
            "/%2e./x",
            "/.%2E/x",
            "/%2e/x",
            "/api/..%2fx",
            "/api/..%2Fx",
            "/api/..%5cx",
            "/api/a\\..",
            // Encoded more than once: a proxy that decodes again would see the forms above.
            "/%252e%252e/x",
            "/%252E%252e/x",
            "/%25252e%25252e/x",
            "/.%252e/x",
            "/%252e/x",
            "/api/..%252fx",
            "/api/x%255cy",
            // Deeper than anything decodes to in MAX_DECODE_ROUNDS.
            "/%25252525252e/x",
        ] {
            assert_eq!(console_target(p), ConsoleTarget::Refused, "{p}");
        }
        assert_eq!(console_target("/assets/app.js"), ConsoleTarget::To(0, "/pilot/assets/app.js".into()));
        assert_eq!(console_target("/a..b/c.d.e"), ConsoleTarget::To(0, "/pilot/a..b/c.d.e".into()));
        assert_eq!(console_target("/1/x%20y"), ConsoleTarget::To(1, "/pilot/x%20y".into()));
        // A literal percent sign that decodes to nothing dangerous stays allowed.
        assert_eq!(console_target("/assets/100%25.png"), ConsoleTarget::To(0, "/pilot/assets/100%25.png".into()));
        assert_eq!(console_target("/a%252eb/x"), ConsoleTarget::To(0, "/pilot/a%252eb/x".into()));
    }

    /// VSERV with a pool of a dead VPILOT and a live one over the network, and its router.
    async fn console_setup(secret: &str) -> (Arc<State>, axum::Router, String, std::path::PathBuf) {
        crate::secrets::init_for_test();
        let (addr, _fp, stop, logs) = start_vpilot(secret).await;
        std::mem::forget(stop);
        let s = Arc::new(State::for_test());
        let _ = s.store.create_user("root", "x", "admin", 0);
        let admin = crate::api_ops::Principal::for_test(&s, "root", "admin", false);
        for (name, a) in [("dead", "127.0.0.1:1".to_string()), ("live", format!("https://{addr}"))] {
            let b = crate::vpilots::VpilotBody { addr: a, secret: Some(secret.into()), ..Default::default() };
            crate::vpilots::put_vpilot(&s, &admin, name, &b).unwrap();
        }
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
        // The picker's list is VSERV's own answer under the console prefix (not forwarded), in the
        // forwarder's order: #0 the dead VPILOT, #1 the live one.
        let (st, _, v) = send(&app, "GET", "/pilot/_nodes", Some(&admin), &[], None).await;
        assert_eq!(st, axum::http::StatusCode::OK, "{v}");
        let picked: Vec<(Value, Value, Value)> = v["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|n| (n["index"].clone(), n["name"].clone(), n["reachable"].clone()))
            .collect();
        assert_eq!(picked, vec![(json!(0), json!("dead"), json!(false)), (json!(1), json!("live"), json!(true))]);
        assert_eq!(
            send(&app, "GET", "/pilot/_nodes", Some(&viewer), &[], None).await.0,
            axum::http::StatusCode::FORBIDDEN
        );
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

        // ai-setup changes the AI settings too (pilot.manage); a change needs the CSRF token.
        let (st, _, v) = send(&app, "GET", "/pilot/1/api/settings", Some(&setup), &[], None).await;
        assert_eq!((st, v["can_edit"].clone()), (axum::http::StatusCode::OK, json!(true)));
        let change = json!({"ask_wait_timeout_hours": 5, "api_key": "sk-test-never-in-vserv-9876"});
        let put = |c: &'static str| [("x-csrf-token", c)];
        let setup_csrf: &'static str = Box::leak(setup_csrf.into_boxed_str());
        let st =
            send(&app, "PUT", "/pilot/1/api/settings", Some(&setup), &[], Some(json!({"ask_wait_timeout_hours": 4})))
                .await
                .0;
        assert_eq!(st, axum::http::StatusCode::FORBIDDEN, "no CSRF token");
        let st = send(
            &app,
            "PUT",
            "/pilot/1/api/settings",
            Some(&setup),
            &put(setup_csrf),
            Some(json!({"ask_wait_timeout_hours": 4})),
        )
        .await
        .0;
        assert_eq!(st, axum::http::StatusCode::OK);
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
        assert!(line.target.contains("llm.api_key") && line.target.contains("ask.wait_timeout_hours"), "{line:?}");
        assert!(line.detail.ends_with("pilot/1/#audit"), "links that console's Audit Log: {line:?}");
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
        let held =
            crate::run_token::Held::issue(&s, crate::run_token::RunRef::Thread { run_id: "run_http", owner: "alice" })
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

    #[tokio::test]
    async fn vpilot_reaches_vserv_in_process_with_the_same_checks_as_http() {
        let s = Arc::new(State::for_test());
        s.store.create_user("vee", "h", "viewer", 1).unwrap();
        let held =
            crate::run_token::Held::issue(&s, crate::run_token::RunRef::Thread { run_id: "run_ip", owner: "vee" })
                .unwrap();
        let c = mcp_client(&s, &held.token);
        let tools = c.tools_list().await.unwrap();
        assert!(tools.iter().any(|t| t.name == "list_hosts"));
        assert!(!tools.iter().any(|t| t.name == "create_action_group"), "the run's role applies");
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
