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
    let mut addrs = conf.get_list("pilot.addrs");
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
    let n = addrs.len();
    let nodes = addrs
        .iter()
        .enumerate()
        .map(|(i, a)| {
            let path = conf_path.to_path_buf();
            let all = addrs.clone();
            Node::Remote(Box::new(vpilot::client::Client::new(
                a,
                &secret,
                pins.get(i).cloned(),
                Box::new(move |addr, fp| save_pin(&path, &all, n, addr, fp)),
            )))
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
    axum::Router::new().route(
        "/api/pilot/status",
        axum::routing::get(|AxState(s): AxState<Arc<State>>, a: crate::api::Auth| async move {
            status(s, (&a).into()).await.map(axum::Json)
        }),
    )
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
    async fn start_vpilot(secret: &str) -> (String, String, tokio::sync::oneshot::Sender<()>) {
        let keys = std::env::temp_dir().join(format!("vpilot-keys-{}", uuid::Uuid::new_v4()));
        let cert = vpilot::tls::load_or_create(&keys).unwrap();
        let fp = cert.fingerprint.clone();
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap().to_string();
        let app = Arc::new(vpilot::app::Pilot(Arc::new(vpilot::app::App::new(
            Arc::new(vpilot::state::State::for_test()),
            4,
        ))));
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let secret = secret.to_string();
        tokio::spawn(async move {
            vpilot::server::serve(l, &cert, &secret, app, async {
                let _ = rx.await;
            })
            .await
            .unwrap();
        });
        (addr, fp, tx)
    }

    #[tokio::test]
    async fn vserv_reaches_vpilot_with_the_secret_pins_its_certificate_and_skips_a_dead_one() {
        let secret = "0123456789abcdef0123";
        let (addr, fp, _stop) = start_vpilot(secret).await;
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
