// SPDX-License-Identifier: AGPL-3.0-only
//! VSERV's side of the VPILOT boundary (M0: same process).
//!
//! - [`Pool`]: the VPILOTs VSERV sends AI work to over the pilot API, the enabled rows
//!   of the `vpilot_node` table ([`crate::vpilots`]), round robin among those ready for the work, the
//!   next one when one is down or busy. A call that was sent and lost is not sent again unless it
//!   only reads. Paid work goes only to a VPILOT on VSERV's budget ledger. Reloaded when the table
//!   changes, without a restart.
//! - [`InProcessMcp`]: the MCP transport VPILOT code uses inside vserv. It answers through the same
//!   function as `POST /mcp` ([`crate::mcp::rpc`]), so tokens, tool policies and audit are exactly
//!   those an external MCP client gets.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::Value;
use virca_ai::BoxFuture;
use virca_proto::pilot::method;
use vpilot::client::CallError;
use vpilot::mcp::{McpError, McpTransport};
use vpilot::wire::AiInfo;

use crate::registry::State;

pub struct Pool {
    nodes: std::sync::RwLock<Vec<Arc<Named>>>,
    next: std::sync::atomic::AtomicUsize,
    /// What each VPILOT in the pool last answered to `ai.info`, by [`Named::id`].
    infos: std::sync::RwLock<HashMap<u64, AiInfo>>,
    /// Calls that would reach a runner (not counting the AI summary and health), for tests that
    /// prove a path refused before contacting one.
    #[cfg(test)]
    pub work_calls: std::sync::atomic::AtomicUsize,
}

/// A VPILOT of the pool with its name in the VPILOTs table (conversation affinity uses it).
pub(crate) struct Named {
    /// Tells this VPILOT from another put under the same name: what was learned of one is not
    /// taken for the other.
    id: u64,
    pub name: String,
    pub node: Node,
}

/// One VPILOT: over the pilot API, or in this process (tests; no network, same handler).
pub(crate) enum Node {
    Remote(Box<vpilot::client::Client>),
    #[cfg_attr(not(test), allow(dead_code))]
    Local(Arc<vpilot::app::App>),
}

fn named(id: Option<u64>, name: String, node: Node) -> Arc<Named> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let id = id.unwrap_or_else(|| NEXT.fetch_add(1, Ordering::Relaxed));
    Arc::new(Named { id, name, node })
}

impl Node {
    fn same_target(&self, other: &Node) -> bool {
        match (self, other) {
            (Node::Remote(a), Node::Remote(b)) => a.same_target(b),
            (Node::Local(a), Node::Local(b)) => Arc::ptr_eq(a, b),
            _ => false,
        }
    }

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
        tonic::Code::ResourceExhausted => vpilot::client::exhausted(&s),
        code => vpilot::client::CallError::Failed { code, message: s.message().to_string() },
    }
}

/// Calls that only read: asking another VPILOT again costs nothing and changes nothing.
fn read_only(m: &str) -> bool {
    matches!(
        m,
        method::HEALTH
            | method::AI_INFO
            | method::SETTINGS_VIEW
            | method::SETTINGS_MODELS
            | method::PROFILES_LIST
            | method::USAGE_REF
            | method::BUDGET_DAILY
            | method::TRACE_GET
            | method::TRACE_EXPORT
            | method::TRACE_LIST
            | method::THREAD_LIST
            | method::THREAD_GET
            | method::THREAD_WAITING
            | method::THREAD_EVENTS
    )
}

/// Whether `m` may go to another VPILOT after this error: the first took nothing, or nothing is at
/// stake. A model call whose answer was lost may still be running and billed.
fn try_next(m: &str, e: &CallError) -> bool {
    match e {
        CallError::Unavailable(_) | CallError::Busy => true,
        CallError::Lost(_) => read_only(m),
        CallError::Failed { .. } => false,
    }
}

/// Calls that spend on a model, or choose where that will happen (a new chat thread stays with its
/// VPILOT).
fn paid(m: &str) -> bool {
    matches!(
        m,
        method::RUN_ASK
            | method::RUN_INCIDENT
            | method::COMPLETE
            | method::CHAT
            | method::CHAT_STREAM
            | method::SETTINGS_TEST
            | method::THREAD_CREATE
            | method::THREAD_POST
            | method::THREAD_REPLY
            | method::THREAD_RESUME
    )
}

/// How long a VPILOT has to say what it can run.
const ASK_INFO_TIMEOUT: Duration = Duration::from_secs(5);

/// The caller's time ran out before the call was sent.
fn expired() -> CallError {
    CallError::Failed {
        code: tonic::Code::DeadlineExceeded,
        message: "deadline exceeded before the call was sent to a VPILOT".into(),
    }
}

/// Why paid work found no VPILOT although some are enabled.
const NO_LEDGER: &str = "no VPILOT that counts its spend on VSERV's budget ledger is available (upgrade it, or check \
                         its connection to VSERV)";

/// What is left to `until` (None: no limit); None once it has passed.
pub(crate) fn time_left(until: Option<Instant>) -> Option<Option<Duration>> {
    match until.map(|u| u.saturating_duration_since(Instant::now())) {
        Some(left) if left.is_zero() => None,
        left => Some(left),
    }
}

/// What a call needs of the VPILOT that takes it.
enum Needs {
    Route(String),
    Profile(String),
    Tier(String),
    /// Names no profile, tier or task: the default profile.
    Default,
    Nothing,
}

impl Needs {
    /// Read from the call's body, the way VPILOT picks the model.
    fn of(m: &str, body: &str) -> Needs {
        let v: Value = match m {
            method::COMPLETE
            | method::CHAT
            | method::CHAT_STREAM
            | method::RUN_ASK
            | method::THREAD_CREATE
            | method::THREAD_POST => serde_json::from_str(body).unwrap_or(Value::Null),
            _ => Value::Null,
        };
        let named = |v: &Value| v.as_str().map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
        // Model choices by name or tier: in `opts` for COMPLETE, at the top for CHAT.
        let picks = if m == method::COMPLETE { &v["opts"] } else { &v };
        let profile = |p: String| if p == "default" { Needs::Default } else { Needs::Profile(p) };
        match m {
            method::COMPLETE | method::CHAT | method::CHAT_STREAM => {
                if let Some(p) = named(&picks["profile"]) {
                    profile(p)
                } else if let Some(t) = named(&picks["tier"]) {
                    Needs::Tier(t)
                } else if let Some(task) = named(&picks["task"]) {
                    Needs::Route(task)
                } else if m == method::COMPLETE {
                    Needs::Route("book_ai".into())
                } else {
                    Needs::Default
                }
            }
            method::RUN_ASK => named(&v["task_route"]).map_or(Needs::Default, Needs::Route),
            method::RUN_INCIDENT => Needs::Route("incident_remediate".into()),
            // A message may name its profile (`body` of the person's call), and so may the thread
            // made to carry such a message on. "default" named that way is that profile too: the
            // VPILOT has to say it can run it.
            method::THREAD_CREATE | method::THREAD_POST => {
                named(&v["body"]["profile"]).map_or_else(|| Needs::Route("ask_interactive".into()), Needs::Profile)
            }
            method::THREAD_REPLY | method::THREAD_RESUME => Needs::Route("ask_interactive".into()),
            _ => Needs::Nothing,
        }
    }

    fn met_by(&self, i: &AiInfo) -> bool {
        match self {
            Needs::Route(task) => i.routes.get(task).is_some_and(|r| r.ready),
            Needs::Profile(name) => i.profiles.iter().any(|p| p.name == *name && p.usable),
            Needs::Tier(tier) => i.tiers.get(tier).copied().unwrap_or(false),
            Needs::Default => i.shared_configured,
            Needs::Nothing => true,
        }
    }
}

/// Calls that write to a chat thread: one naming a profile goes only to a VPILOT that said it can
/// run it.
fn writes_thread(m: &str) -> bool {
    matches!(m, method::THREAD_CREATE | method::THREAD_POST)
}

/// Whether a VPILOT can take a message that names a profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Takes {
    Yes,
    /// It answered that it cannot run the profile.
    No,
    /// It takes no work now: not in the pool, not reachable, or off the shared ledger.
    Away,
    /// It did not say: the profile is neither taken for granted nor refused.
    Unconfirmed,
}

/// One view of several VPILOTs' summaries: a task or profile can run when it can on any of them,
/// and the limits are those of the first configured one.
fn merged(infos: Vec<AiInfo>) -> Option<AiInfo> {
    let base = infos.iter().position(|i| i.configured).unwrap_or(0);
    let mut out = infos.get(base)?.clone();
    for i in infos {
        out.configured |= i.configured;
        out.shared_configured |= i.shared_configured;
        out.central_budget |= i.central_budget;
        for (tier, ready) in i.tiers {
            *out.tiers.entry(tier).or_default() |= ready;
        }
        for (task, route) in i.routes {
            match out.routes.get(&task) {
                Some(have) if have.ready || !route.ready => {}
                _ => {
                    out.routes.insert(task, route);
                }
            }
        }
        for profile in i.profiles {
            match out.profiles.iter_mut().find(|p| p.name == profile.name) {
                Some(have) if have.usable || !profile.usable => {}
                Some(have) => *have = profile,
                None => out.profiles.push(profile),
            }
        }
    }
    Some(out)
}

/// What a VPILOT that may take no paid work says can run.
fn can_run_nothing(i: &mut AiInfo) {
    i.shared_configured = false;
    i.tiers.clear();
    i.routes.values_mut().for_each(|r| r.ready = false);
    i.profiles.iter_mut().for_each(|p| p.usable = false);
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
            nodes: std::sync::RwLock::new(nodes.into_iter().map(|(name, node)| named(None, name, node)).collect()),
            next: Default::default(),
            infos: Default::default(),
            #[cfg(test)]
            work_calls: Default::default(),
        }
    }

    /// Replaces the runners (after the `vpilot_node` table changed); calls already running finish.
    pub(crate) fn replace(&self, nodes: Vec<(String, Node)>) {
        let mut current = self.nodes.write().unwrap();
        let next = nodes
            .into_iter()
            .map(|(name, node)| {
                let kept = current.iter().find(|n| n.name == name && n.node.same_target(&node)).map(|n| n.id);
                named(kept, name, node)
            })
            .collect();
        *current = next;
    }

    pub(crate) fn snapshot(&self) -> Vec<Arc<Named>> {
        self.nodes.read().unwrap().clone()
    }

    /// The names of the VPILOTs in the pool, in order.
    pub fn names(&self) -> Vec<String> {
        self.snapshot().iter().map(|n| n.name.clone()).collect()
    }

    /// One call to the named VPILOT; None when it is not in the pool (disabled or removed).
    /// `timeout` bounds it, asking whether the VPILOT may take it included.
    pub async fn call_on(
        &self,
        name: &str,
        method: &str,
        body: String,
        timeout: Option<std::time::Duration>,
    ) -> Option<Result<String, vpilot::client::CallError>> {
        let until = timeout.map(|t| Instant::now() + t);
        let n = self.snapshot().into_iter().find(|n| n.name == name)?;
        let refused = paid(method) && !self.may_bill(&n, until).await;
        let Some(left) = time_left(until) else { return Some(Err(expired())) };
        if refused {
            return Some(Err(CallError::Unavailable(format!("{name}: {NO_LEDGER}"))));
        }
        #[cfg(test)]
        self.count(method);
        Some(Self::call_node(&n.node, method, body, left).await)
    }

    /// One call to the next VPILOT that answers, skipping `exclude`: the answer and who gave it.
    pub async fn call_pick(
        &self,
        exclude: Option<&str>,
        method: &str,
        body: String,
        timeout: Option<std::time::Duration>,
    ) -> (Result<String, vpilot::client::CallError>, String) {
        #[cfg(test)]
        self.count(method);
        let until = timeout.map(|t| Instant::now() + t);
        self.learn_who_may_bill(exclude, method, &body, until).await;
        if time_left(until).is_none() {
            return (Err(expired()), String::new());
        }
        let mut last = (Err(self.none_for(method, &body)), String::new());
        for named in self.order(exclude, method, &body) {
            let Some(left) = time_left(until) else { return (Err(expired()), last.1) };
            match Self::call_node(&named.node, method, body.clone(), left).await {
                Err(e) if try_next(method, &e) => last = (Err(e), named.name.clone()),
                r => return (r, named.name.clone()),
            }
        }
        last
    }

    /// Whether `n` last said it counts its spend on VSERV's budget ledger.
    fn counts_centrally(&self, n: &Named) -> bool {
        self.info_of(n).is_some_and(|i| i.central_budget)
    }

    /// [`Pool::counts_centrally`], asking `n` again when it has not said so.
    async fn may_bill(&self, n: &Named, until: Option<Instant>) -> bool {
        if !self.counts_centrally(n) {
            if let Some(info) = Self::ask_info(&n.node, until).await {
                self.infos.write().unwrap().insert(n.id, info);
            }
        }
        self.counts_centrally(n)
    }

    /// Before paid work: unless a VPILOT other than `exclude` is already known to count centrally
    /// and to have what the call needs, asks them now instead of waiting for the next refresh
    /// (just started, just upgraded, a profile just added), until one that can take the call
    /// answers, all have, or `until` comes.
    async fn learn_who_may_bill(&self, exclude: Option<&str>, method: &str, body: &str, until: Option<Instant>) {
        if !paid(method) {
            return;
        }
        let needs = Needs::of(method, body);
        let mut nodes = self.snapshot();
        nodes.retain(|n| Some(n.name.as_str()) != exclude);
        if nodes.iter().any(|n| self.info_of(n).is_some_and(|i| i.central_budget && needs.met_by(&i))) {
            return;
        }
        let mut asks = tokio::task::JoinSet::new();
        for n in nodes {
            asks.spawn(async move { (n.id, Self::ask_info(&n.node, until).await) });
        }
        while let Some(r) = asks.join_next().await {
            let Ok((id, Some(info))) = r else { continue };
            let enough = info.central_budget && needs.met_by(&info);
            self.infos.write().unwrap().insert(id, info);
            if enough {
                return;
            }
        }
    }

    /// The VPILOTs to try for a call, in order: those that say they are ready for what it needs,
    /// round robin, then those not heard from. One that says it cannot is tried only when none says
    /// it can, so it can say why not. Paid work skips every VPILOT off the shared budget ledger,
    /// and a thread write naming a profile every one that has not said it can run it.
    fn order(&self, exclude: Option<&str>, method: &str, body: &str) -> Vec<Arc<Named>> {
        let needs = Needs::of(method, body);
        let (mut ready, mut unknown, mut unready) = (Vec::new(), Vec::new(), Vec::new());
        for n in self.snapshot() {
            if Some(n.name.as_str()) == exclude || (paid(method) && !self.counts_centrally(&n)) {
                continue;
            }
            match self.info_of(&n).map(|i| needs.met_by(&i)) {
                Some(true) => ready.push(n),
                None => unknown.push(n),
                Some(false) => unready.push(n),
            }
        }
        if !ready.is_empty() {
            unready.clear();
        }
        if writes_thread(method) && matches!(needs, Needs::Profile(_)) {
            unknown.clear();
            unready.clear();
        }
        let turn = self.next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        for group in [&mut ready, &mut unknown, &mut unready] {
            if !group.is_empty() {
                let start = turn % group.len();
                group.rotate_left(start);
            }
        }
        ready.append(&mut unknown);
        ready.append(&mut unready);
        ready
    }

    /// Why [`Pool::order`] gave no VPILOT.
    fn none_for(&self, method: &str, body: &str) -> CallError {
        if writes_thread(method) && self.snapshot().iter().any(|n| self.counts_centrally(n)) {
            if let Needs::Profile(profile) = Needs::of(method, body) {
                return CallError::Unavailable(format!("no VPILOT confirmed that it can run profile {profile}"));
            }
        }
        let why = if paid(method) && !self.is_empty() { NO_LEDGER } else { "no VPILOT is enabled" };
        CallError::Unavailable(why.into())
    }

    /// A VPILOT's AI summary, asked now; None when it does not answer in time.
    async fn ask_info(node: &Node, until: Option<Instant>) -> Option<AiInfo> {
        Self::try_info(node, until).await.ok()
    }

    /// [`Pool::ask_info`], keeping why there is no summary.
    async fn try_info(node: &Node, until: Option<Instant>) -> Result<AiInfo, CallError> {
        let left = time_left(until).ok_or_else(expired)?;
        let left = left.map_or(ASK_INFO_TIMEOUT, |left| left.min(ASK_INFO_TIMEOUT));
        let body = Self::call_node(node, method::AI_INFO, "{}".into(), Some(left)).await?;
        serde_json::from_str::<AiInfo>(&body)
            .map_err(|e| CallError::Failed { code: tonic::Code::Internal, message: format!("ai.info: {e}") })
    }

    /// A VPILOT's AI summary: read now from one in this process, else what it last answered.
    fn info_of(&self, n: &Named) -> Option<AiInfo> {
        match &n.node {
            Node::Local(app) => Some(app.ai_info()),
            Node::Remote(_) => self.infos.read().unwrap().get(&n.id).cloned(),
        }
    }

    /// The pool's AI summary ([`merged`]); None while no VPILOT has answered. Paid work goes only
    /// to a VPILOT on the shared budget ledger, so only those say what can run.
    pub fn ai_info(&self) -> Option<AiInfo> {
        let mut infos: Vec<AiInfo> = self.snapshot().iter().filter_map(|n| self.info_of(n)).collect();
        for i in infos.iter_mut().filter(|i| !i.central_budget) {
            can_run_nothing(i);
        }
        // The limits come from one that takes work.
        infos.sort_by_key(|i| !i.central_budget);
        merged(infos)
    }

    /// Whether the named VPILOT can take a message that names `profile`.
    pub(crate) async fn takes_profile(&self, name: &str, profile: &str) -> Takes {
        let Some(n) = self.snapshot().into_iter().find(|n| n.name == name) else { return Takes::Away };
        let needs = Needs::Profile(profile.into());
        if self.info_of(&n).is_some_and(|i| i.central_budget && needs.met_by(&i)) {
            return Takes::Yes;
        }
        // Asked again: the profile may be newer than what it last said.
        let info = match &n.node {
            Node::Local(app) => app.ai_info(),
            Node::Remote(_) => match Self::try_info(&n.node, None).await {
                Ok(info) => {
                    self.infos.write().unwrap().insert(n.id, info.clone());
                    info
                }
                // Never connected: nothing is there to take it.
                Err(CallError::Unavailable(_)) => return Takes::Away,
                Err(_) => return Takes::Unconfirmed,
            },
        };
        match (info.central_budget, needs.met_by(&info)) {
            (false, _) => Takes::Away,
            (true, true) => Takes::Yes,
            (true, false) => Takes::No,
        }
    }

    /// Asks every VPILOT for its summary; one that does not answer drops out.
    pub async fn refresh_info(&self) {
        let mut asks = tokio::task::JoinSet::new();
        for n in self.snapshot() {
            asks.spawn(async move { (n.id, Self::ask_info(&n.node, None).await) });
        }
        let mut got = Vec::new();
        while let Some(r) = asks.join_next().await {
            got.extend(r.ok());
        }
        let current: HashSet<u64> = self.snapshot().iter().map(|n| n.id).collect();
        let mut infos = self.infos.write().unwrap();
        for (id, info) in got {
            match info {
                Some(info) => infos.insert(id, info),
                None => infos.remove(&id),
            };
        }
        // What a VPILOT replaced while it was asked had answered is dropped.
        infos.retain(|id, _| current.contains(id));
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
        if paid(method) && !self.may_bill(&n, None).await {
            return Some(Err(CallError::Unavailable(format!("{name}: {NO_LEDGER}"))));
        }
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
    pub async fn stream(&self, method: &str, body: String) -> Result<BodyStream, CallError> {
        use tokio_stream::StreamExt;
        use vpilot::server::Handler;
        #[cfg(test)]
        self.count(method);
        self.learn_who_may_bill(None, method, &body, None).await;
        let mut last = self.none_for(method, &body);
        for named in self.order(None, method, &body) {
            let r: Result<BodyStream, CallError> = match &named.node {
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
                Err(e) if try_next(method, &e) => last = e,
                r => return r,
            }
        }
        Err(last)
    }

    /// One call to the next VPILOT that answers: a down or busy one is skipped for the next.
    /// `timeout` bounds all the tries together, and finding out who may take the call.
    pub async fn call(&self, method: &str, body: String, timeout: Option<Duration>) -> Result<String, CallError> {
        #[cfg(test)]
        self.count(method);
        let until = timeout.map(|t| Instant::now() + t);
        self.learn_who_may_bill(None, method, &body, until).await;
        if time_left(until).is_none() {
            return Err(expired());
        }
        let mut last = self.none_for(method, &body);
        for named in self.order(None, method, &body) {
            let Some(left) = time_left(until) else { return Err(expired()) };
            match Self::call_node(&named.node, method, body.clone(), left).await {
                Err(e) if try_next(method, &e) => {
                    tracing::debug!(target: "pilot", addr = %named.node.addr(), error = %e, "trying the next VPILOT");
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
    // A change may set the shared limits or spend on a model: only a VPILOT on the shared ledger
    // takes one. Listing a provider's models only reads.
    if !read && target != "/pilot/api/settings/models" && !pool.may_bill(&node, None).await {
        return console_error(
            StatusCode::CONFLICT,
            format!(
                "VPILOT {} does not count its spend on VSERV's budget ledger, so its settings are read-only here and \
                 paid tests are off (upgrade it, or check its connection to VSERV)",
                node.name
            ),
        );
    }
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
        // A current VPILOT: on a shared ledger (a scratch one here).
        let state = vpilot::state::State::for_test();
        state.set_ledger(Arc::new(crate::ai::budget::VservBudgetLedger(State::for_test().store.db.clone())));
        state.mark_attached();
        let inner = Arc::new(vpilot::app::App::new(Arc::new(state), 4));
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
        crate::secrets::init_for_test();
        let secret = "0123456789abcdef0123";
        let (addr, fp, _stop, _) = start_vpilot(secret).await;
        // Two runners from the table: a dead one first, then the live one.
        let s = Arc::new(State::for_test());
        let _ = s.store.create_user("boss", "x", "admin", 0);
        let admin = crate::api_ops::Principal::for_test(&s, "boss", "admin", false);
        let body = |a: &str, secret: &str| crate::vpilots::VpilotBody {
            addr: a.into(),
            secret: Some(secret.into()),
            ..Default::default()
        };
        crate::vpilots::put_vpilot(&s, &admin, "dead", &body("127.0.0.1:1", "pilot-secret-of-the-dead-one")).unwrap();
        crate::vpilots::put_vpilot(&s, &admin, "live", &body(&addr, secret)).unwrap();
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
        let dead = ("dead", "127.0.0.1:1".to_string(), "pilot-secret-of-the-dead-one");
        for (name, a, secret) in [dead, ("live", format!("https://{addr}"), secret)] {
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

    const SECRET: &str = "0123456789abcdef0123";

    /// A pilot API server for `handler` on a loopback port.
    async fn serving(handler: Arc<dyn vpilot::server::Handler>) -> (String, tokio::sync::oneshot::Sender<()>) {
        let keys = std::env::temp_dir().join(format!("vpilot-keys-{}", uuid::Uuid::new_v4()));
        let cert = vpilot::tls::load_or_create(&keys).unwrap();
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap().to_string();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            let stopped = async {
                let _ = stopped.await;
            };
            vpilot::server::serve(l, &cert, SECRET, handler, axum::Router::new(), stopped).await.unwrap();
        });
        (addr, stop)
    }

    fn pool_of(nodes: &[(&str, &str)]) -> Pool {
        let node = |addr: &str| remote_node(addr, SECRET, None, vpilot::tls::Trust::Pin, Box::new(|_, _| {}));
        Pool::of(nodes.iter().map(|(name, addr)| (name.to_string(), node(addr))).collect())
    }

    /// The summary of a VPILOT on the shared budget ledger with nothing set up.
    fn on_ledger() -> AiInfo {
        AiInfo { central_budget: true, ..Default::default() }
    }

    /// A VPILOT that records the calls it takes, and then refuses them, drops the connection or
    /// answers. It tells its `ai.info` without recording it.
    #[derive(Default)]
    struct Scripted {
        calls: std::sync::Mutex<Vec<String>>,
        /// What it answers to `ai.info`; [`on_ledger`] when not set.
        info: Option<AiInfo>,
        /// How long `ai.info` takes.
        info_slow: Duration,
        busy: bool,
        /// Refuses as the HTTP/2 layer does: `RESOURCE_EXHAUSTED` without the admission mark.
        reset: bool,
        /// How long it takes before it does anything with a call.
        slow: Duration,
        /// Never answers.
        silent: bool,
        /// Fails the call with this `UNKNOWN` status.
        unknown: Option<&'static str>,
        /// Cuts the connection once a call has arrived; no answer is ever sent.
        cut: Option<Arc<tokio::sync::Notify>>,
    }

    impl Scripted {
        fn calls(&self) -> Vec<String> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl vpilot::server::Handler for Scripted {
        fn call<'a>(&'a self, m: &'a str, _: &'a str) -> BoxFuture<'a, Result<String, tonic::Status>> {
            Box::pin(async move {
                if m == method::AI_INFO {
                    tokio::time::sleep(self.info_slow).await;
                    let info = self.info.clone().unwrap_or_else(on_ledger);
                    return Ok(serde_json::to_string(&info).unwrap());
                }
                self.calls.lock().unwrap().push(m.to_string());
                tokio::time::sleep(self.slow).await;
                if self.busy {
                    return Err(vpilot::app::busy("full"));
                }
                if let Some(why) = self.unknown {
                    return Err(tonic::Status::unknown(why));
                }
                if self.reset {
                    return Err(tonic::Status::resource_exhausted("h2 protocol error: ENHANCE_YOUR_CALM"));
                }
                if self.silent {
                    std::future::pending::<()>().await;
                }
                if let Some(cut) = &self.cut {
                    cut.notify_waiters();
                    std::future::pending::<()>().await;
                }
                Ok("{}".into())
            })
        }
    }

    /// A TCP relay to `upstream`. `cut` drops its open connections; aborting the task as well closes
    /// its port, which is how a VPILOT process that died looks.
    async fn relay(upstream: String, cut: Arc<tokio::sync::Notify>) -> (String, tokio::task::JoinHandle<()>) {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap().to_string();
        let accepting = tokio::spawn(async move {
            loop {
                let (mut down, _) = l.accept().await.unwrap();
                let (upstream, cut) = (upstream.clone(), cut.clone());
                tokio::spawn(async move {
                    let mut up = tokio::net::TcpStream::connect(upstream).await.unwrap();
                    tokio::select! {
                        _ = tokio::io::copy_bidirectional(&mut down, &mut up) => {}
                        _ = cut.notified() => {}
                    }
                });
            }
        });
        (addr, accepting)
    }

    /// The next call starts at the first VPILOT again.
    fn from_the_first(pool: &Pool) {
        pool.next.store(0, std::sync::atomic::Ordering::SeqCst);
    }

    /// A call that may cost money, sent and then lost, is not sent to another VPILOT.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_paid_call_lost_after_it_was_sent_is_not_sent_again() {
        let cut = Arc::new(tokio::sync::Notify::new());
        let one = Arc::new(Scripted { cut: Some(cut.clone()), ..Default::default() });
        let two = Arc::new(Scripted::default());
        let (addr1, _s1) = serving(one.clone()).await;
        let (addr2, _s2) = serving(two.clone()).await;
        let pool = pool_of(&[("one", &relay(addr1, cut).await.0), ("two", &addr2)]);

        let paid = [method::COMPLETE, method::CHAT, method::RUN_ASK, method::RUN_INCIDENT, method::THREAD_POST];
        for m in paid {
            from_the_first(&pool);
            let e = pool.call(m, "{}".into(), None).await.unwrap_err();
            assert!(matches!(e, CallError::Lost(_)), "{m}: {e:?}");
        }
        from_the_first(&pool);
        let (answer, who) = pool.call_pick(None, method::RUN_ASK, "{}".into(), None).await;
        assert!(matches!(answer, Err(CallError::Lost(_))), "{answer:?}");
        assert_eq!(who, "one");
        assert_eq!(one.calls().len(), paid.len() + 1);
        assert_eq!(two.calls(), Vec::<String>::new(), "nothing was sent again");

        // Only reading: asking the next one is harmless.
        from_the_first(&pool);
        assert_eq!(pool.call(method::USAGE_REF, "{}".into(), None).await.unwrap(), "{}");
        assert_eq!(two.calls(), [method::USAGE_REF]);
    }

    /// A call a VPILOT never took (it is full, unreachable, or gone) goes to the next.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_paid_call_a_vpilot_did_not_take_goes_to_the_next() {
        let full = Arc::new(Scripted { busy: true, ..Default::default() });
        let gone = Arc::new(Scripted::default());
        let two = Arc::new(Scripted::default());
        let (full_addr, _s1) = serving(full.clone()).await;
        let (gone_upstream, _s2) = serving(gone.clone()).await;
        let cut = Arc::new(tokio::sync::Notify::new());
        let (gone_addr, gone_port) = relay(gone_upstream, cut.clone()).await;
        let (addr2, _s3) = serving(two.clone()).await;

        for first in [full_addr.as_str(), "127.0.0.1:1"] {
            let pool = pool_of(&[("first", first), ("two", &addr2)]);
            // Both were on the shared ledger when last heard from.
            pool.infos.write().unwrap().extend(pool.snapshot().iter().map(|n| (n.id, on_ledger())));
            assert_eq!(pool.call(method::COMPLETE, "{}".into(), None).await.unwrap(), "{}", "{first}");
        }
        // One that was reached before and has died since.
        let pool = pool_of(&[("first", &gone_addr), ("two", &addr2)]);
        pool.refresh_info().await;
        pool.call(method::HEALTH, "{}".into(), None).await.unwrap();
        gone_port.abort();
        let _ = gone_port.await;
        cut.notify_waiters();
        tokio::time::sleep(Duration::from_millis(300)).await;
        from_the_first(&pool);
        assert_eq!(pool.call(method::COMPLETE, "{}".into(), None).await.unwrap(), "{}");
        assert_eq!(gone.calls(), [method::HEALTH]);
        assert_eq!(two.calls(), [method::COMPLETE; 3]);
    }

    /// With one VPILOT set up and one not, AI stays ready and the work goes to the one that is,
    /// whichever answered last.
    #[tokio::test(flavor = "multi_thread")]
    async fn work_goes_to_the_vpilot_that_is_ready_for_it() {
        use crate::llm::Provider;
        use crate::test_llm::{provider_text_resp, spawn_mock_llm};
        crate::secrets::init_for_test();
        vpilot::secrets::init_for_test();
        let (base, mock) = spawn_mock_llm(4, |_, _, _| (200, provider_text_resp(Provider::Anthropic, "from a", 3, 2)));
        let ready = vpilot::state::State::for_test();
        let key = vpilot::secrets::seal("sk-ant-test-0000000000001234").unwrap();
        ready.store.set_setting("llm.api_key", &key, "t", 1).unwrap();
        ready.store.set_setting("llm.base_url", &base, "t", 1).unwrap();
        let s = Arc::new(State::for_test());
        let handler = |state: vpilot::state::State| {
            state.set_ledger(Arc::new(crate::ai::budget::VservBudgetLedger(s.store.db.clone())));
            state.mark_attached();
            Arc::new(vpilot::app::Pilot(Arc::new(vpilot::app::App::new(Arc::new(state), 4))))
        };
        let (unset_addr, _s1) = serving(handler(vpilot::state::State::for_test())).await;
        let (ready_addr, _s2) = serving(handler(ready)).await;

        let pool = s.pilot.get().unwrap().clone();
        let node = |addr: &str| remote_node(addr, SECRET, None, vpilot::tls::Trust::Pin, Box::new(|_, _| {}));
        pool.replace(vec![("unset".into(), node(&unset_addr)), ("ready".into(), node(&ready_addr))]);

        for _ in 0..4 {
            crate::ai::profiles::refresh(&s).await;
            assert_eq!(crate::ai::profiles::ai_gate(&s, "book_ai"), Ok(()));
            assert_eq!(crate::ai::profiles::ai_gate(&s, "ask_ticket"), Ok(()));
            let (value, _) = crate::ai::complete(&s, "ask", "q", &json!({}), "book", "br-1", "system").await.unwrap();
            assert_eq!(value, "from a");
        }
        assert_eq!(mock.join().unwrap().len(), 4);
    }

    /// What one VPILOT said of itself is not taken for another put under its name, not even when
    /// it answers late.
    #[tokio::test(flavor = "multi_thread")]
    async fn replacing_a_vpilot_forgets_what_the_old_one_said() {
        let current = Arc::new(Scripted { info_slow: Duration::from_millis(300), ..Default::default() });
        let older = Arc::new(Scripted { info: Some(AiInfo::default()), ..Default::default() });
        let (current_addr, _s1) = serving(current.clone()).await;
        let (older_addr, _s2) = serving(older.clone()).await;
        let node = |addr: &str| remote_node(addr, SECRET, None, vpilot::tls::Trust::Pin, Box::new(|_, _| {}));
        let pool = Arc::new(pool_of(&[("n", &current_addr)]));
        let paid_call = || async { pool.call_on("n", method::COMPLETE, "{}".into(), None).await.unwrap() };

        pool.refresh_info().await;
        // The same target, as reloaded with the certificate pinned on first contact, keeps what it
        // said.
        let pin = match &pool.snapshot()[0].node {
            Node::Remote(c) => c.pinned(),
            Node::Local(_) => None,
        };
        let same = remote_node(&current_addr, SECRET, pin, vpilot::tls::Trust::Pin, Box::new(|_, _| {}));
        pool.replace(vec![("n".into(), same)]);
        assert!(pool.ai_info().is_some_and(|i| i.central_budget));

        pool.replace(vec![("n".into(), node(&older_addr))]);
        assert!(pool.ai_info().is_none(), "nothing is known of the new one");
        assert!(matches!(paid_call().await, Err(CallError::Unavailable(_))));

        // An answer of the old one that arrives after it was replaced.
        pool.replace(vec![("n".into(), node(&current_addr))]);
        let asking = tokio::spawn({
            let pool = pool.clone();
            async move { pool.refresh_info().await }
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        pool.replace(vec![("n".into(), node(&older_addr))]);
        asking.await.unwrap();
        assert!(pool.ai_info().is_none(), "{:?}", pool.ai_info().map(|i| i.central_budget));
        assert!(matches!(paid_call().await, Err(CallError::Unavailable(_))));
        assert_eq!(older.calls(), Vec::<String>::new());
    }

    /// What a VPILOT off the shared ledger can run opens no task: the work would go to another,
    /// which may not be set up for it.
    #[tokio::test(flavor = "multi_thread")]
    async fn only_a_vpilot_that_takes_paid_work_says_what_can_run() {
        use crate::ai::profiles::{ai_gate, refresh, AI_NOT_CONFIGURED, AI_OFF_LEDGER};
        crate::secrets::init_for_test();
        let info = |central_budget, ready| {
            let route = vpilot::wire::RouteInfo { provider: "anthropic".into(), model: "m".into(), ready };
            let routes = [("book_ai".to_string(), route)].into();
            Some(AiInfo { configured: ready, central_budget, routes, ..Default::default() })
        };
        let older = Arc::new(Scripted { info: info(false, true), ..Default::default() });
        let unset = Arc::new(Scripted { info: info(true, false), ..Default::default() });
        let (older_addr, _s1) = serving(older).await;
        let (unset_addr, _s2) = serving(unset).await;
        let node = |addr: &str| remote_node(addr, SECRET, None, vpilot::tls::Trust::Pin, Box::new(|_, _| {}));
        let s = State::for_test();
        let pool = s.pilot.get().unwrap();

        pool.replace(vec![("older".into(), node(&older_addr))]);
        refresh(&s).await;
        assert_eq!(ai_gate(&s, "book_ai"), Err(AI_OFF_LEDGER));
        pool.replace(vec![("older".into(), node(&older_addr)), ("unset".into(), node(&unset_addr))]);
        refresh(&s).await;
        assert_eq!(ai_gate(&s, "book_ai"), Err(AI_NOT_CONFIGURED));
    }

    /// A VPILOT off the shared ledger would keep a limit to itself and spend outside the cap: the
    /// console only reads from it.
    #[tokio::test]
    async fn the_console_changes_nothing_on_a_vpilot_that_is_not_on_the_shared_ledger() {
        crate::secrets::init_for_test();
        vpilot::secrets::init_for_test();
        let s = Arc::new(State::for_test());
        let older = Arc::new(vpilot::app::App::new(Arc::new(vpilot::state::State::for_test()), 4));
        s.pilot.get().unwrap().replace(vec![("older".into(), Node::Local(older.clone()))]);
        let app = crate::api::router(s.clone());
        let (admin, csrf) = login(&app, &s, "ada", "admin").await;
        let headers = [("x-csrf-token", csrf.as_str())];
        let writes = [
            ("PUT", "/pilot/api/settings", json!({"daily_max_cost_usd": 100.0})),
            ("POST", "/pilot/api/settings/test", json!({})),
            ("PUT", "/pilot/api/profiles/x", json!({"provider": "anthropic", "model": "m"})),
            ("DELETE", "/pilot/api/profiles/x", json!({})),
            ("PUT", "/pilot/api/routes", json!({})),
        ];
        for (verb, uri, body) in writes {
            let (status, _, v) = send(&app, verb, uri, Some(&admin), &headers, Some(body)).await;
            assert_eq!(status, axum::http::StatusCode::CONFLICT, "{verb} {uri}: {v}");
            assert!(v["error"].as_str().unwrap().contains("read-only"), "{v}");
        }
        assert_eq!(older.state.store.setting("llm.daily.max_cost_usd").unwrap(), None);
        // What only reads still goes through.
        for uri in ["/pilot/api/settings", "/pilot/api/health", "/pilot/api/info"] {
            let (status, _, v) = send(&app, "GET", uri, Some(&admin), &[], None).await;
            assert_eq!(status, axum::http::StatusCode::OK, "{uri}: {v}");
        }
        let models = "/pilot/api/settings/models";
        let (status, _, v) = send(&app, "POST", models, Some(&admin), &headers, Some(json!({}))).await;
        assert_ne!(status, axum::http::StatusCode::CONFLICT, "{v}");
    }

    /// Finding out who may take paid work is part of the caller's time, not before it; a VPILOT
    /// that does not say holds up no call another one can take.
    #[tokio::test(flavor = "multi_thread")]
    async fn asking_who_may_take_paid_work_counts_against_the_callers_time() {
        let mute = Arc::new(Scripted { info_slow: Duration::from_secs(30), ..Default::default() });
        // Set up for the call below, so there is nothing more to wait for once it has said so.
        let route = vpilot::wire::RouteInfo { provider: "anthropic".into(), model: "m".into(), ready: true };
        let info = Some(AiInfo { routes: [("book_ai".to_string(), route)].into(), ..on_ledger() });
        let current = Arc::new(Scripted { info, ..Default::default() });
        let (mute_addr, _s1) = serving(mute.clone()).await;
        let (current_addr, _s2) = serving(current.clone()).await;
        let short = Some(Duration::from_millis(500));
        let timed_out = |r: &Result<String, CallError>| {
            matches!(r, Err(CallError::Failed { code: tonic::Code::DeadlineExceeded, .. }))
        };

        let pool = pool_of(&[("mute", &mute_addr)]);
        let started = Instant::now();
        let r = pool.call(method::COMPLETE, "{}".into(), short).await;
        assert!(timed_out(&r), "{r:?}");
        let (r, _) = pool.call_pick(None, method::COMPLETE, "{}".into(), short).await;
        assert!(timed_out(&r), "{r:?}");
        let r = pool.call_on("mute", method::COMPLETE, "{}".into(), short).await.unwrap();
        assert!(timed_out(&r), "{r:?}");
        assert!(started.elapsed() < Duration::from_millis(2500), "{:?}", started.elapsed());
        assert_eq!(mute.calls(), Vec::<String>::new(), "nothing was sent with no time left");

        let pool = pool_of(&[("mute", &mute_addr), ("current", &current_addr)]);
        let started = Instant::now();
        pool.call(method::COMPLETE, "{}".into(), Some(Duration::from_secs(3))).await.unwrap();
        assert!(started.elapsed() < Duration::from_secs(2), "{:?}", started.elapsed());
        assert_eq!(current.calls(), [method::COMPLETE]);
    }

    /// An older VPILOT counts on its own, outside the shared daily cap: it gets no paid work, and
    /// can still be asked how it is.
    #[tokio::test(flavor = "multi_thread")]
    async fn paid_work_skips_a_vpilot_that_is_not_on_the_shared_ledger() {
        let older = Arc::new(Scripted { info: Some(AiInfo::default()), ..Default::default() });
        let current = Arc::new(Scripted::default());
        let (older_addr, _s1) = serving(older.clone()).await;
        let (current_addr, _s2) = serving(current.clone()).await;
        let pool = pool_of(&[("older", &older_addr), ("current", &current_addr)]);

        let paid = [
            method::RUN_ASK,
            method::RUN_INCIDENT,
            method::COMPLETE,
            method::CHAT,
            method::SETTINGS_TEST,
            method::THREAD_CREATE,
            method::THREAD_POST,
            method::THREAD_REPLY,
            method::THREAD_RESUME,
        ];
        for m in paid {
            from_the_first(&pool);
            pool.call(m, "{}".into(), None).await.unwrap();
            // Its own conversation does not take it there either.
            let pinned = pool.call_on("older", m, "{}".into(), None).await.unwrap();
            assert!(matches!(pinned, Err(CallError::Unavailable(_))), "{m}: {pinned:?}");
        }
        for m in [method::CHAT_STREAM] {
            let pinned = pool.stream_on("older", m, "{}".into()).await.unwrap();
            assert!(matches!(pinned, Err(CallError::Unavailable(_))));
        }
        assert_eq!(older.calls(), Vec::<String>::new());
        assert_eq!(current.calls(), paid);
        pool.call_on("older", method::HEALTH, "{}".into(), None).await.unwrap().unwrap();
        assert_eq!(older.calls(), [method::HEALTH]);

        let alone = pool_of(&[("older", &older_addr)]);
        let e = alone.call(method::COMPLETE, "{}".into(), None).await.unwrap_err();
        assert!(e.to_string().contains("budget ledger"), "{e}");
    }

    /// A summary on the shared ledger whose default profile and `profiles` are usable.
    fn with_profiles(profiles: &[&str]) -> AiInfo {
        let profiles = profiles
            .iter()
            .map(|name| vpilot::wire::ProfileInfo {
                name: name.to_string(),
                provider: "openai".into(),
                model: "m".into(),
                usable: true,
            })
            .collect();
        AiInfo { shared_configured: true, profiles, ..on_ledger() }
    }

    /// A VPILOT on `s`'s budget ledger, its own pilot.db.
    fn sharing(s: &State) -> Arc<vpilot::state::State> {
        let v = vpilot::state::State::for_test();
        v.set_ledger(Arc::new(crate::ai::budget::VservBudgetLedger(s.store.db.clone())));
        v.mark_attached();
        Arc::new(v)
    }

    /// `kim`, and a conversation kept by VPILOT `a`, which then leaves the pool.
    async fn conversation_on_a(s: &Arc<State>) -> (crate::api_ops::Principal, String) {
        crate::secrets::init_for_test();
        s.store.create_user("kim", "x", "operator", 0).unwrap();
        let kim = crate::api_ops::Principal::for_test(s, "kim", "operator", false);
        let a = Arc::new(vpilot::app::App::new(sharing(s), 4));
        s.pilot.get().unwrap().replace(vec![("a".into(), Node::Local(a))]);
        let t = crate::ai::threads::forward(s, &kim, method::THREAD_CREATE, "", serde_json::json!({})).await.unwrap();
        (kim, t["thread"]["id"].as_str().unwrap().to_string())
    }

    fn only_b(s: &State, addr: &str) {
        let node = remote_node(addr, SECRET, None, vpilot::tls::Trust::Pin, Box::new(|_, _| {}));
        s.pilot.get().unwrap().replace(vec![("b".into(), node)]);
    }

    fn threads_kept(s: &State) -> Vec<(String, String)> {
        let db = s.store.db.lock().unwrap();
        let mut q = db.prepare("SELECT key, vpilot FROM vpilot_affinity WHERE key LIKE 'thread:%'").unwrap();
        q.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap().flatten().collect()
    }

    /// The last summary of a VPILOT may list a profile it no longer has: it then makes no thread,
    /// and the conversation stays where it was.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_profile_gone_since_the_last_summary_moves_no_conversation() {
        vpilot::secrets::init_for_test();
        let s = Arc::new(State::for_test());
        let (kim, id) = conversation_on_a(&s).await;
        let b = sharing(&s);
        let admin = vpilot::caller::Principal::for_test(&(), "root", "admin", false);
        let oa = vpilot::ai::profiles::ProfileUpsert {
            provider: "openai".into(),
            model: "llama3".into(),
            base_url: "http://127.0.0.1:9".into(),
            ..Default::default()
        };
        vpilot::ai::profiles::upsert_profile(&b, &admin, "oa", &oa).unwrap();
        let app = vpilot::app::App::new(b.clone(), 4);
        let (addr, _stop) = serving(Arc::new(vpilot::app::Pilot(Arc::new(app)))).await;
        only_b(&s, &addr);
        s.pilot.get().unwrap().refresh_info().await;
        vpilot::ai::profiles::delete_profile(&b, &admin, "oa").unwrap();

        let message = serde_json::json!({"text": "hi", "profile": "oa"});
        let e = crate::ai::threads::post_message(&s, &kim, &id, message).await.unwrap_err();
        assert_eq!(e.0, axum::http::StatusCode::CONFLICT, "{}", e.1);
        assert!(e.1.contains("'oa' is not available"), "{}", e.1);
        let made: i64 =
            b.store.db.lock().unwrap().query_row("SELECT COUNT(*) FROM ai_thread", [], |r| r.get(0)).unwrap();
        assert_eq!(made, 0);
        assert_eq!(threads_kept(&s), [(format!("thread:{id}"), "a".to_string())]);
    }

    /// "default" named by a message is a profile like any other: a VPILOT that has not said it can
    /// run it gets no thread for it, even one ready for work that names none.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_named_default_profile_needs_a_vpilot_that_can_run_it() {
        let s = Arc::new(State::for_test());
        let (kim, id) = conversation_on_a(&s).await;
        let mut info = with_profiles(&["default"]);
        info.profiles[0].usable = false;
        let b = Arc::new(Scripted { info: Some(info), ..Default::default() });
        let (addr, _stop) = serving(b.clone()).await;
        only_b(&s, &addr);
        s.pilot.get().unwrap().refresh_info().await;

        let message = serde_json::json!({"text": "hi", "profile": "default"});
        let e = crate::ai::threads::post_message(&s, &kim, &id, message).await.unwrap_err();
        assert_eq!(e.0, axum::http::StatusCode::CONFLICT, "{}", e.1);
        assert!(e.1.contains("profile default cannot run"), "{}", e.1);
        let new = serde_json::json!({"profile": "default"});
        let e = crate::ai::threads::forward(&s, &kim, method::THREAD_CREATE, "", new).await.unwrap_err();
        assert!(e.1.contains("no VPILOT confirmed that it can run profile default"), "{}", e.1);
        assert_eq!(b.calls(), Vec::<String>::new());
        assert_eq!(threads_kept(&s), [(format!("thread:{id}"), "a".to_string())]);
    }

    /// Discovery stops at the first VPILOT that can take a call; a later call that one cannot take
    /// asks the others before giving up on them.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_profile_only_a_slower_vpilot_has_is_still_found() {
        let a = Arc::new(Scripted { info: Some(with_profiles(&[])), ..Default::default() });
        let info = Some(with_profiles(&["oa"]));
        let b = Arc::new(Scripted { info, info_slow: Duration::from_millis(500), ..Default::default() });
        let (a_addr, _s1) = serving(a.clone()).await;
        let (b_addr, _s2) = serving(b.clone()).await;
        let pool = pool_of(&[("a", &a_addr), ("b", &b_addr)]);
        pool.call(method::CHAT, "{}".into(), None).await.unwrap();
        assert_eq!((a.calls().len(), b.calls().len()), (1, 0), "b had not said anything yet");

        pool.call(method::CHAT, r#"{"profile":"oa"}"#.into(), None).await.unwrap();
        assert_eq!(b.calls(), [method::CHAT]);
        let create = |profile: &str| format!(r#"{{"body":{{"profile":"{profile}"}}}}"#);
        let (r, took) = pool.call_pick(Some("a"), method::THREAD_CREATE, create("oa"), None).await;
        assert!(r.is_ok() && took == "b", "{r:?} {took}");

        // A profile none of them has: no thread is written anywhere.
        let e = pool.call(method::THREAD_CREATE, create("nowhere"), None).await.unwrap_err();
        assert!(e.to_string().contains("confirmed that it can run profile nowhere"), "{e}");
        assert_eq!((a.calls().len(), b.calls().len()), (1, 2));
    }

    /// A VPILOT that does not say in time whether it has the profile a message names is sent
    /// nothing, and the conversation does not move either.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_profile_the_threads_vpilot_does_not_confirm_in_time_sends_nothing() {
        let s = Arc::new(State::for_test());
        s.store.create_user("kim", "x", "operator", 0).unwrap();
        let kim = crate::api_ops::Principal::for_test(&s, "kim", "operator", false);
        let pinned = Arc::new(Scripted { info_slow: Duration::from_secs(60), ..Default::default() });
        let other = Arc::new(Scripted { info: Some(with_profiles(&["oa"])), ..Default::default() });
        let (pinned_addr, _s1) = serving(pinned.clone()).await;
        let (other_addr, _s2) = serving(other.clone()).await;
        let pool = s.pilot.get().unwrap();
        let node = |addr: &str| remote_node(addr, SECRET, None, vpilot::tls::Trust::Pin, Box::new(|_, _| {}));
        pool.replace(vec![("pinned".into(), node(&pinned_addr)), ("other".into(), node(&other_addr))]);
        // What the thread's VPILOT said before had no such profile.
        let id = pool.snapshot()[0].id;
        pool.infos.write().unwrap().insert(id, with_profiles(&[]));
        let key = "thread:thr_1";
        crate::vpilot_affinity::record(&s, key, "pinned", "", crate::vpilot_affinity::THREAD_TTL_MS);

        let message = serde_json::json!({"text": "hi", "profile": "oa"});
        let e = crate::ai::threads::post_message(&s, &kim, "thr_1", message).await.unwrap_err();
        assert_eq!(e.0, axum::http::StatusCode::SERVICE_UNAVAILABLE, "{}", e.1);
        assert!(e.1.contains("did not confirm"), "{}", e.1);
        assert_eq!((pinned.calls(), other.calls()), (Vec::new(), Vec::new()));
        assert_eq!(crate::vpilot_affinity::get(&s, key).unwrap().0, "pinned");
    }

    /// A VPILOT that answers every call with response headers and nothing after them: its address,
    /// and how many calls reached it.
    async fn stalling() -> (String, Arc<AtomicU64>) {
        let keys = std::env::temp_dir().join(format!("vpilot-keys-{}", uuid::Uuid::new_v4()));
        let cert = vpilot::tls::load_or_create(&keys).unwrap();
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap().to_string();
        let reached = Arc::new(AtomicU64::new(0));
        let count = reached.clone();
        let answer = move || {
            count.fetch_add(1, Ordering::SeqCst);
            async {
                let never = tokio_stream::pending::<Result<Vec<u8>, std::io::Error>>();
                let body = axum::body::Body::from_stream(never);
                ([(axum::http::header::CONTENT_TYPE, "application/grpc")], body)
            }
        };
        let routes = tonic::service::Routes::from(axum::Router::new().fallback(answer));
        let incoming = vpilot::tls::incoming(l, &cert).unwrap();
        tokio::spawn(tonic::transport::Server::builder().add_routes(routes).serve_with_incoming(incoming));
        (addr, reached)
    }

    /// The caller's deadline holds past the response headers, for discovery and for work: a call
    /// still unanswered then is lost, and one that costs money is not sent to another VPILOT.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_deadline_holds_after_the_response_headers_and_the_call_is_lost() {
        let (stall, reached) = stalling().await;
        let good = Arc::new(Scripted::default());
        let (good_addr, _s) = serving(good.clone()).await;
        let pool = pool_of(&[("stall", &stall), ("good", &good_addr)]);
        let short = Some(Duration::from_secs(1));
        // Bounds the test itself: without the deadline these calls never return.
        let in_time = |limit| Duration::from_secs(limit);

        let info = tokio::time::timeout(in_time(5), pool.call_on("stall", method::AI_INFO, "{}".into(), short));
        let info = info.await.expect("discovery hung").unwrap();
        assert!(matches!(info, Err(CallError::Lost(_))), "{info:?}");
        // Paid work does not wait for it past the deadline either, to learn whether it may bill.
        let asked = tokio::time::timeout(in_time(5), pool.call_on("stall", method::COMPLETE, "{}".into(), short));
        let asked = asked.await.expect("asking who may bill hung").unwrap();
        assert!(matches!(asked, Err(CallError::Failed { code: tonic::Code::DeadlineExceeded, .. })), "{asked:?}");

        // Both say they can take it; the stalling one has its turn.
        let route = vpilot::wire::RouteInfo { provider: "anthropic".into(), model: "m".into(), ready: true };
        let ready = AiInfo { routes: [("book_ai".to_string(), route)].into(), ..on_ledger() };
        for n in pool.snapshot() {
            pool.infos.write().unwrap().insert(n.id, ready.clone());
        }
        from_the_first(&pool);
        let before = reached.load(Ordering::SeqCst);
        let call = tokio::time::timeout(in_time(5), pool.call(method::COMPLETE, "{}".into(), short));
        let call = call.await.expect("the call hung");
        assert!(matches!(call, Err(CallError::Lost(_))), "{call:?}");
        assert_eq!(reached.load(Ordering::SeqCst), before + 1);
        assert_eq!(good.calls(), Vec::<String>::new(), "not sent again");
    }

    /// Work that names a tier, a profile or nothing, and a new chat thread, go to a VPILOT that
    /// says it can do it, whoever's turn it is.
    #[tokio::test(flavor = "multi_thread")]
    async fn tier_default_and_new_threads_go_to_a_ready_vpilot() {
        let mut ready = on_ledger();
        ready.shared_configured = true;
        ready.tiers.insert("strong".into(), true);
        let route = vpilot::wire::RouteInfo { ready: true, ..Default::default() };
        ready.routes.insert("ask_interactive".into(), route);
        let unset = Arc::new(Scripted::default());
        let set_up = Arc::new(Scripted { info: Some(ready), ..Default::default() });
        let (unset_addr, _s1) = serving(unset.clone()).await;
        let (ready_addr, _s2) = serving(set_up.clone()).await;
        let pool = pool_of(&[("unset", &unset_addr), ("ready", &ready_addr)]);
        pool.refresh_info().await;

        let work = [
            (method::COMPLETE, r#"{"opts":{"tier":"strong"}}"#),
            (method::COMPLETE, r#"{"opts":{"profile":"default"}}"#),
            (method::CHAT, "{}"),
            (method::RUN_ASK, "{}"),
            (method::THREAD_CREATE, "{}"),
        ];
        for (m, body) in work {
            for _ in 0..3 {
                pool.call(m, body.into(), None).await.unwrap();
            }
        }
        assert_eq!(unset.calls(), Vec::<String>::new());
        assert_eq!(set_up.calls().len(), 3 * work.len());
    }

    /// `RESOURCE_EXHAUSTED` says a VPILOT took nothing only when VPILOT marked it: otherwise the call
    /// may be at work, and is not made again.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_unmarked_resource_exhausted_is_a_lost_call() {
        let one = Arc::new(Scripted { reset: true, ..Default::default() });
        let two = Arc::new(Scripted::default());
        let (addr1, _s1) = serving(one.clone()).await;
        let (addr2, _s2) = serving(two.clone()).await;
        let pool = pool_of(&[("one", &addr1), ("two", &addr2)]);
        pool.refresh_info().await;
        for m in [method::COMPLETE, method::RUN_ASK, method::THREAD_POST] {
            from_the_first(&pool);
            let e = pool.call(m, "{}".into(), None).await.unwrap_err();
            assert!(matches!(e, CallError::Lost(_)), "{m}: {e:?}");
        }
        assert_eq!(two.calls(), Vec::<String>::new(), "nothing was sent again");
    }

    /// INV-05: a VPILOT whose clock runs behind VSERV's reads the deadline as far off. The call's
    /// own timeout still ends the model call in time.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_vpilot_clock_that_runs_behind_adds_no_time() {
        use std::io::Read;
        // A model API that never answers, and notes when its caller hangs up.
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://127.0.0.1:{}", l.local_addr().unwrap().port());
        let (hung_up, hang_up) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            let mut buf = [0; 4096];
            while c.read(&mut buf).is_ok_and(|n| n > 0) {}
            let _ = hung_up.send(Instant::now());
        });
        let s = Arc::new(State::for_test());
        let v = vpilot::state::State::for_test();
        let key = vpilot::secrets::seal("sk-ant-test-0000000000001234").unwrap();
        v.store.set_setting("llm.api_key", &key, "t", 1).unwrap();
        v.store.set_setting("llm.base_url", &base, "t", 1).unwrap();
        v.set_ledger(Arc::new(crate::ai::budget::VservBudgetLedger(s.store.db.clone())));
        v.mark_attached();
        let app = vpilot::app::App::new(Arc::new(v), 4);
        let (addr, _stop) = serving(Arc::new(vpilot::app::Pilot(Arc::new(app)))).await;
        let pool = pool_of(&[("behind", &addr)]);
        pool.refresh_info().await;

        let body = serde_json::json!({"kind": "ask", "prompt": "q", "opts": {}, "consumer": "book",
            "ref_id": "br-1", "requester": "system", "deadline_ms": virca_proto::now_ms() + 60_000});
        let started = Instant::now();
        let timeout = virca_proto::pilot::DEADLINE_GRACE + Duration::from_secs(1);
        let answer = pool.call(method::COMPLETE, body.to_string(), Some(timeout)).await;
        let hung_up = hang_up.recv_timeout(Duration::from_secs(10)).expect("the model call was given up");
        assert!(hung_up - started < Duration::from_millis(2500), "{:?}: {answer:?}", hung_up - started);
    }

    /// What a VPILOT writes in an error never reads as "nothing was sent": it had the call.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_error_worded_like_an_unsent_call_is_not_sent_again() {
        let one = Arc::new(Scripted { unknown: Some("Service was not ready: later"), ..Default::default() });
        let two = Arc::new(Scripted::default());
        let (addr1, _s1) = serving(one.clone()).await;
        let (addr2, _s2) = serving(two.clone()).await;
        let pool = pool_of(&[("one", &addr1), ("two", &addr2)]);
        pool.refresh_info().await;
        from_the_first(&pool);
        let r = pool.call(method::COMPLETE, "{}".into(), None).await;
        assert!(matches!(r, Err(CallError::Failed { code: tonic::Code::Unknown, .. })), "{r:?}");
        assert_eq!((one.calls().len(), two.calls().len()), (1, 0));
    }

    /// INV-05: moving to the next VPILOT does not start the caller's time over.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_tries_of_one_call_share_its_timeout() {
        let slow = Duration::from_millis(700);
        let one = Arc::new(Scripted { busy: true, slow, ..Default::default() });
        let two = Arc::new(Scripted { silent: true, ..Default::default() });
        let (addr1, _s1) = serving(one.clone()).await;
        let (addr2, _s2) = serving(two.clone()).await;
        let pool = pool_of(&[("one", &addr1), ("two", &addr2)]);
        pool.refresh_info().await;
        from_the_first(&pool);
        let started = Instant::now();
        pool.call(method::HEALTH, "{}".into(), Some(Duration::from_secs(1))).await.unwrap_err();
        let took = started.elapsed();
        assert!(took < Duration::from_millis(1500), "one second in all, not one more for the second: {took:?}");
        assert_eq!(two.calls(), [method::HEALTH]);
    }
}
