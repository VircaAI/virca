// SPDX-License-Identifier: AGPL-3.0-only
//! VPILOT's answers to the pilot API, by method.

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

use serde_json::Value;
use tonic::Status;
use virca_ai::BoxFuture;
use virca_proto::pilot::{method, HealthResp, API_VERSION};

use crate::ai::{self, profiles, ChatRequest};
use crate::api::ApiResult;
use crate::server::{EventStream, Handler};
use crate::state::State;
use crate::wire::{
    provider_name, AiInfo, Answer, Caller, ChatEvent, ChatReq, ChatResult, CompleteReq, CompleteResult, ProfileInfo,
    RouteInfo,
};

pub struct App {
    pub state: Arc<State>,
    pub max_running: u32,
    running: AtomicU32,
    /// How VPILOT reaches VSERV's MCP (HTTP to `vserv.mcp.url`; in-process in VSERV's tests).
    mcp: std::sync::Mutex<Option<Arc<dyn crate::mcp::McpTransport>>>,
    /// Folder and stem of VPILOT's daily log files, for the console's log viewer (None: no file log).
    log_files: std::sync::Mutex<Option<(std::path::PathBuf, String)>>,
    /// When this VPILOT started (ms), for the console's Health.
    pub started_ms: i64,
    meta: std::sync::Mutex<NodeMeta>,
}

/// What the console's Health shows about this node besides its state.
#[derive(Debug, Clone, Default)]
pub struct NodeMeta {
    pub listen: String,
    pub mcp_url: String,
    pub cert_pem: String,
    pub cert_fingerprint: String,
}

impl App {
    pub fn new(state: Arc<State>, max_running: u32) -> Self {
        App {
            state,
            max_running: max_running.max(1),
            running: AtomicU32::new(0),
            mcp: Default::default(),
            log_files: Default::default(),
            started_ms: virca_proto::now_ms(),
            meta: Default::default(),
        }
    }

    pub fn set_mcp(&self, t: Arc<dyn crate::mcp::McpTransport>) {
        *self.mcp.lock().unwrap() = Some(t);
    }

    pub fn set_meta(&self, meta: NodeMeta) {
        *self.meta.lock().unwrap() = meta;
    }

    pub fn meta(&self) -> NodeMeta {
        self.meta.lock().unwrap().clone()
    }

    pub fn set_log_files(&self, files: Option<(std::path::PathBuf, String)>) {
        *self.log_files.lock().unwrap() = files;
    }

    pub fn log_files(&self) -> Option<(std::path::PathBuf, String)> {
        self.log_files.lock().unwrap().clone()
    }

    pub fn has_mcp(&self) -> bool {
        self.mcp.lock().unwrap().is_some()
    }

    #[allow(clippy::result_large_err)]
    fn mcp_for(&self, token: &str) -> Result<crate::mcp::McpClient, Status> {
        let t = self.mcp.lock().unwrap().clone().ok_or_else(|| Status::failed_precondition("no VSERV MCP address"))?;
        Ok(crate::mcp::McpClient::new(t, token))
    }

    pub fn running(&self) -> u32 {
        self.running.load(Ordering::SeqCst)
    }

    fn health(&self) -> HealthResp {
        HealthResp {
            api_version: API_VERSION,
            version: env!("CARGO_PKG_VERSION").to_string(),
            running: self.running(),
            max_running: self.max_running,
            ai_configured: profiles::shared_configured(&self.state),
        }
    }

    pub fn ai_info(&self) -> AiInfo {
        let s = &self.state;
        let routes = profiles::KNOWN_TASKS
            .iter()
            .map(|t| {
                let (p, m, ready) = profiles::route_status(s, t);
                (t.to_string(), RouteInfo { provider: provider_name(p), model: m, ready })
            })
            .collect();
        AiInfo {
            configured: ai::configured(s),
            shared_configured: profiles::shared_configured(s),
            routes,
            provider: provider_name(ai::provider(s)),
            model: ai::model(s),
            ask_max_turns: ai::ask_max_turns(s),
            ask_max_tokens: ai::ask_max_tokens(s),
            ask_max_cost_micros: ai::ask_max_cost_micros(s),
            max_tool_output_bytes: ai::max_tool_output_bytes(s) as u64,
            max_calls_per_run: ai::max_calls_per_run(s),
            ask_wait_timeout_hours: ai::ask_wait_timeout_hours(s),
            profiles: profiles::profile_names(s)
                .into_iter()
                .map(|name| match profiles::resolve_profile_override(s, None, Some(&name), None) {
                    Ok(r) => ProfileInfo { name, provider: provider_name(r.provider), model: r.model, usable: true },
                    Err(_) => ProfileInfo { name, provider: String::new(), model: String::new(), usable: false },
                })
                .collect(),
        }
    }

    /// A model call takes a run slot; past the limit VSERV is told busy and tries another VPILOT.
    #[allow(clippy::result_large_err)]
    fn slot(&self) -> Result<Slot<'_>, Status> {
        let n = self.running.fetch_add(1, Ordering::SeqCst);
        if n >= self.max_running {
            self.running.fetch_sub(1, Ordering::SeqCst);
            self.state.live.busy();
            return Err(Status::resource_exhausted("VPILOT is at run.max.concurrent"));
        }
        Ok(Slot(&self.running))
    }

    /// Settings, profiles, routes, traces and Web AI chat calls for a person: the pilot API decodes
    /// them with [`Call::decode`], the console with typed request extractors.
    pub(crate) async fn settings(&self, p: crate::caller::Principal, call: Call) -> Answer {
        let s = self.state.clone();
        let r: ApiResult<Value> = match call {
            Call::View => ai::view(&s, &p),
            Call::Update(b) => ai::update(&s, &p, &b),
            Call::Test(b) => ai::test_connection(s.clone(), p, b).await,
            Call::Models(b) => ai::list_models(s.clone(), p, b).await,
            Call::ProfilesList => profiles::list_profiles(&s, &p),
            Call::ProfileUpsert(name, b) => {
                profiles::upsert_profile(&s, &p, &name, &b).map(|v| serde_json::to_value(v).unwrap_or(Value::Null))
            }
            Call::ProfileDelete(name) => profiles::delete_profile(&s, &p, &name),
            Call::RoutesUpdate(b) => profiles::update_routes(&s, &p, &b),
            Call::ThreadList => crate::threads::list_threads(&s, &p),
            Call::ThreadCreate(b) => crate::threads::create_thread(&s, &p, &b),
            Call::ThreadGet(name) => crate::threads::get_thread(&s, &p, &name),
            Call::ThreadCancel(name) => crate::threads::cancel_run(&s, &p, &name),
            Call::ThreadPost(name, b, start) => {
                let Some(mcp) = self.mcp.lock().unwrap().clone() else { return no_mcp() };
                crate::threads::post_message(&s, mcp, &p, &name, &b, start)
            }
            Call::ThreadReply(name, b, start) => {
                let Some(mcp) = self.mcp.lock().unwrap().clone() else { return no_mcp() };
                crate::threads::reply_interrupt(&s, mcp, &p, &name, &b, start)
            }
            Call::TraceGet(name) => ai::trace_store::get_run_trace(&s, &p, &name),
            Call::TraceExport(name) => ai::trace_store::export_run_eval(&s, &p, &name),
            Call::TraceList(q) => ai::trace_store::list_runs(&s, &p, &q),
        };
        match r {
            Ok(body) => Answer { status: 200, body, error: String::new() },
            Err(e) => Answer { status: e.0.as_u16(), body: Value::Null, error: e.1 },
        }
    }
}

/// One settings, profiles, routes, traces or Web AI chat call, already decoded into its typed body.
pub(crate) enum Call {
    View,
    Update(ai::routes::Update),
    Test(ai::routes::TestRequest),
    Models(ai::routes::ModelsRequest),
    ProfilesList,
    ProfileUpsert(String, profiles::ProfileUpsert),
    ProfileDelete(String),
    RoutesUpdate(std::collections::BTreeMap<String, String>),
    ThreadList,
    ThreadCreate(crate::threads::CreateThreadReq),
    ThreadGet(String),
    ThreadCancel(String),
    ThreadPost(String, crate::threads::PostMessageReq, crate::threads::RunStart),
    ThreadReply(String, crate::threads::InterruptReplyReq, crate::threads::RunStart),
    TraceGet(String),
    TraceExport(String),
    TraceList(ai::trace_store::TraceQuery),
}

impl Call {
    /// Decodes a pilot API call (method, name, JSON body) into its typed form.
    #[allow(clippy::result_large_err)]
    pub(crate) fn decode(m: &str, name: String, body: Value) -> Result<Call, Answer> {
        fn typed<T: serde::de::DeserializeOwned>(v: Value) -> Result<T, Answer> {
            serde_json::from_value(v).map_err(bad)
        }
        Ok(match m {
            method::SETTINGS_VIEW => Call::View,
            method::SETTINGS_UPDATE => Call::Update(typed(body)?),
            method::SETTINGS_TEST => Call::Test(typed(body)?),
            method::SETTINGS_MODELS => Call::Models(typed(body)?),
            method::PROFILES_LIST => Call::ProfilesList,
            method::PROFILES_UPSERT => Call::ProfileUpsert(name, typed(body)?),
            method::PROFILES_DELETE => Call::ProfileDelete(name),
            method::ROUTES_UPDATE => Call::RoutesUpdate(typed(body)?),
            method::THREAD_LIST => Call::ThreadList,
            method::THREAD_CREATE => Call::ThreadCreate(typed(body)?),
            method::THREAD_GET => Call::ThreadGet(name),
            method::THREAD_CANCEL => Call::ThreadCancel(name),
            method::THREAD_POST => Call::ThreadPost(name, typed(body.clone())?, typed(body)?),
            method::THREAD_REPLY => Call::ThreadReply(name, typed(body.clone())?, typed(body)?),
            method::TRACE_GET => Call::TraceGet(name),
            method::TRACE_EXPORT => Call::TraceExport(name),
            method::TRACE_LIST => Call::TraceList(typed(body)?),
            _ => return Err(Answer { status: 404, body: Value::Null, error: format!("unknown method {m}") }),
        })
    }
}

struct Slot<'a>(&'a AtomicU32);
impl Drop for Slot<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

struct OwnedSlot(Arc<App>);
impl Drop for OwnedSlot {
    fn drop(&mut self) {
        self.0.running.fetch_sub(1, Ordering::SeqCst);
    }
}

fn no_mcp() -> Answer {
    Answer { status: 503, body: Value::Null, error: "no VSERV MCP address".into() }
}

fn bad(e: serde_json::Error) -> Answer {
    Answer { status: 400, body: Value::Null, error: format!("bad request body: {e}") }
}

#[allow(clippy::result_large_err)] // tonic::Status is what the gRPC handlers answer
fn json<T: serde::Serialize>(v: &T) -> Result<String, Status> {
    serde_json::to_string(v).map_err(|e| Status::internal(e.to_string()))
}

#[allow(clippy::result_large_err)]
fn parse<T: serde::de::DeserializeOwned>(body: &str) -> Result<T, Status> {
    serde_json::from_str(if body.is_empty() { "{}" } else { body })
        .map_err(|e| Status::invalid_argument(format!("bad request body: {e}")))
}

fn chat_request(r: ChatReq) -> ChatRequest {
    ChatRequest {
        system: r.system,
        messages: r.messages,
        tools: r.tools,
        max_tokens: r.max_tokens,
        json_schema: r.json_schema,
        consumer: r.consumer,
        ref_id: r.ref_id,
        requester: r.requester,
        task: r.task,
        profile: r.profile,
        tier: r.tier,
    }
}

/// The pilot API handler: `App` behind an `Arc`, so streaming work can outlive the call.
pub struct Pilot(pub Arc<App>);

impl Handler for Pilot {
    fn call<'a>(&'a self, m: &'a str, body: &'a str) -> BoxFuture<'a, Result<String, Status>> {
        let app = &self.0;
        Box::pin(async move {
            match m {
                method::HEALTH => json(&app.health()),
                method::AI_INFO => json(&app.ai_info()),
                method::CHAT => {
                    let req = chat_request(parse::<ChatReq>(body)?);
                    let _slot = app.slot()?;
                    let _live = app.state.live.start_call(&req.consumer, &req.ref_id, &req.requester);
                    let s = app.state.clone();
                    let r = tokio::task::spawn_blocking(move || ai::chat(&s, &req))
                        .await
                        .map_err(|e| Status::internal(e.to_string()))?;
                    json(&match r {
                        Ok(v) => ChatResult::Ok(v),
                        Err(e) => ChatResult::Err(e),
                    })
                }
                method::COMPLETE => {
                    let r: CompleteReq = parse(body)?;
                    let _slot = app.slot()?;
                    let _live = app.state.live.start_call("ai_ask", &r.ref_id, &r.requester);
                    let s = app.state.clone();
                    let out = tokio::task::spawn_blocking(move || {
                        ai::call_for(&s, &r.kind, &r.prompt, &r.opts, &r.consumer, &r.ref_id, &r.requester)
                    })
                    .await
                    .map_err(|e| Status::internal(e.to_string()))?;
                    json(&match out {
                        Ok((value, usage)) => CompleteResult::Ok { value, usage },
                        Err(e) => CompleteResult::Err(e),
                    })
                }
                method::USAGE_REF => {
                    let c: Caller = parse(body)?;
                    let consumer = c.body["consumer"].as_str().unwrap_or("").to_string();
                    json(&ai::usage_for_ref(&app.state, &consumer, &c.name))
                }
                method::BUDGET_DAILY => json(&ai::daily_budget_status(&app.state)),
                method::RUN_ASK | method::RUN_ASK_RESTARTED => {
                    let r: crate::runs::RunAskReq = parse(body)?;
                    let mcp = app.mcp_for(&r.token)?;
                    let _slot = app.slot()?;
                    json(&crate::runs::run_ask(app.state.clone(), mcp, r).await)
                }
                method::THREAD_WAITING => json(&crate::threads::waiting_runs(&app.state)),
                method::THREAD_RUN_STATUS => {
                    let c: Caller = parse(body)?;
                    json(&serde_json::json!({ "status": crate::threads::run_status(&app.state, &c.name) }))
                }
                method::THREAD_FAIL_WAITING => {
                    let c: Caller = parse(body)?;
                    crate::threads::fail_waiting(&app.state, &c.name, c.body["reason"].as_str().unwrap_or("failed"));
                    json(&Value::Null)
                }
                method::THREAD_RESUME => {
                    let c: Caller = parse(body)?;
                    let start: crate::threads::RunStart =
                        serde_json::from_value(c.body.clone()).map_err(|e| Status::invalid_argument(e.to_string()))?;
                    let mcp = app
                        .mcp
                        .lock()
                        .unwrap()
                        .clone()
                        .ok_or_else(|| Status::failed_precondition("no VSERV MCP address"))?;
                    let outcome = c.body["outcome"].as_str().unwrap_or("").to_string();
                    let r = crate::threads::resume_waiting(&app.state, mcp, &c.name, &outcome, start);
                    json(&match r {
                        Ok(body) => Answer { status: 200, body, error: String::new() },
                        Err(e) => Answer { status: e.0.as_u16(), body: Value::Null, error: e.1 },
                    })
                }
                method::RUN_EVAL => {
                    let r: crate::runs::RunEvalReq = parse(body)?;
                    let _slot = app.slot()?;
                    json(&crate::runs::run_eval(app.state.clone(), r).await)
                }
                method::RUN_INCIDENT => {
                    let r: crate::runs::RunIncidentReq = parse(body)?;
                    let mcp = app.mcp_for(&r.token)?;
                    let _slot = app.slot()?;
                    json(&crate::runs::run_incident(app.state.clone(), mcp, r).await)
                }
                m if m.starts_with("settings.")
                    || m.starts_with("profiles.")
                    || m.starts_with("routes.")
                    || m.starts_with("trace.")
                    || matches!(
                        m,
                        "thread.list"
                            | "thread.create"
                            | "thread.get"
                            | "thread.cancel"
                            | "thread.post"
                            | "thread.reply"
                    ) =>
                {
                    let c: Caller = parse(body)?;
                    match Call::decode(m, c.name, c.body) {
                        Ok(call) => json(&app.settings(c.caller, call).await),
                        Err(a) => json(&a),
                    }
                }
                other => Err(Status::unimplemented(format!("unknown pilot method {other}"))),
            }
        })
    }

    fn stream<'a>(&'a self, m: &'a str, body: &'a str) -> BoxFuture<'a, Result<EventStream, Status>> {
        let app = self.0.clone();
        Box::pin(async move {
            if m == method::THREAD_EVENTS {
                let c: Caller = parse(body)?;
                let last = c.body["last_id"].as_u64().unwrap_or(0);
                let mut rx = crate::threads::run_events(&app.state, &c.caller, &c.name, last).map_err(|e| {
                    Status::new(
                        if e.0.as_u16() == 404 { tonic::Code::NotFound } else { tonic::Code::PermissionDenied },
                        e.1,
                    )
                })?;
                let (tx, out) = tokio::sync::mpsc::channel::<Result<virca_proto::pilot::pb::PilotMsg, Status>>(256);
                tokio::spawn(async move {
                    while let Some(ev) = rx.recv().await {
                        let msg = virca_proto::pilot::pb::PilotMsg {
                            method: method::THREAD_EVENTS.into(),
                            body: serde_json::to_string(&ev).unwrap_or_default(),
                        };
                        if tx.send(Ok(msg)).await.is_err() {
                            break;
                        }
                    }
                });
                return Ok(Box::pin(tokio_stream::wrappers::ReceiverStream::new(out)) as EventStream);
            }
            if m != method::CHAT_STREAM {
                return Err(Status::unimplemented(format!("no streaming method {m}")));
            }
            let req = chat_request(parse::<ChatReq>(body)?);
            // Take the slot before answering, so a busy VPILOT says so instead of starting.
            if app.running.fetch_add(1, Ordering::SeqCst) >= app.max_running {
                app.running.fetch_sub(1, Ordering::SeqCst);
                app.state.live.busy();
                return Err(Status::resource_exhausted("VPILOT is at run.max.concurrent"));
            }
            let (tx, rx) = tokio::sync::mpsc::channel::<Result<virca_proto::pilot::pb::PilotMsg, Status>>(256);
            tokio::spawn(async move {
                let slot = OwnedSlot(app.clone());
                let msg = |ev: &ChatEvent| virca_proto::pilot::pb::PilotMsg {
                    method: method::CHAT_STREAM.into(),
                    body: serde_json::to_string(ev).unwrap_or_default(),
                };
                // VSERV dropping the stream (the person canceled) cancels the model call.
                let (cancel_tx, mut cancel_rx) = tokio::sync::watch::channel(false);
                let delta_tx = tx.clone();
                let on_delta = move |t: &str| {
                    if delta_tx.try_send(Ok(msg(&ChatEvent::Delta(t.to_string())))).is_err() && delta_tx.is_closed() {
                        let _ = cancel_tx.send(true);
                    }
                };
                let r = ai::chat_stream(&slot.0.state, &req, &mut cancel_rx, &on_delta).await;
                let done = ChatEvent::Done(match r {
                    Ok(v) => ChatResult::Ok(v),
                    Err(e) => ChatResult::Err(e),
                });
                let _ = tx.send(Ok(msg(&done))).await;
            });
            Ok(Box::pin(tokio_stream::wrappers::ReceiverStream::new(rx)) as EventStream)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn settings_change_through_the_pilot_api_for_a_permitted_caller_and_show_in_ai_info() {
        crate::secrets::init_for_test();
        let pilot = Pilot(Arc::new(App::new(Arc::new(State::for_test()), 2)));
        let info: AiInfo = serde_json::from_str(&pilot.call(method::AI_INFO, "").await.unwrap()).unwrap();
        assert!(!info.routes["ask_ticket"].ready, "nothing configured yet");

        let call = |who: &str, role: &str| {
            let caller = crate::caller::Principal::for_test(&(), who, role, false);
            serde_json::to_string(&Caller {
                caller,
                name: String::new(),
                body: json!({"provider": "openai", "model": "llama3", "base_url": "http://127.0.0.1:11434"}),
            })
            .unwrap()
        };
        let a: Answer =
            serde_json::from_str(&pilot.call(method::SETTINGS_UPDATE, &call("vee", "viewer")).await.unwrap()).unwrap();
        assert_eq!(a.status, 403, "{a:?}");
        let a: Answer =
            serde_json::from_str(&pilot.call(method::SETTINGS_UPDATE, &call("admin", "admin")).await.unwrap()).unwrap();
        assert_eq!(a.status, 200, "{a:?}");
        let info: AiInfo = serde_json::from_str(&pilot.call(method::AI_INFO, "").await.unwrap()).unwrap();
        assert!(info.routes["ask_ticket"].ready && info.model == "llama3", "{info:?}");
        let audit = pilot.0.state.store.audit_recent(10).unwrap();
        assert!(audit.iter().any(|e| e.actor == "admin"), "VPILOT records who changed it");
    }
}
