// SPDX-License-Identifier: AGPL-3.0-only
//! VPILOT's answers to the pilot API, by method.

use std::sync::Arc;
use std::time::Instant;

use serde_json::Value;
use tonic::metadata::MetadataValue;
use tonic::Status;
use virca_ai::BoxFuture;
use virca_proto::pilot::{method, HealthResp, ADMISSION_BUSY, ADMISSION_HEADER, API_VERSION, DEADLINE_GRACE};

use crate::ai::{self, profiles, ChatRequest};
use crate::api::{err, ApiResult, StatusCode};
use crate::server::{EventStream, Handler};
use crate::slots::Slot;
use crate::state::State;
use crate::wire::{
    provider_name, AiInfo, Answer, Caller, ChatEvent, ChatReq, ChatResult, CompleteReq, CompleteResult, ProfileInfo,
    RouteInfo,
};

pub struct App {
    pub state: Arc<State>,
    pub max_running: u32,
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

/// Model calls in flight without `llm.max.concurrent`: at least this many, so calls a run waits
/// for are served beside it.
const MIN_LLM_SLOTS: u32 = 4;

impl App {
    pub fn new(state: Arc<State>, max_running: u32) -> Self {
        let max_running = max_running.max(1);
        state.run_slots.set_capacity(max_running);
        state.llm_slots.set_capacity(max_running.max(MIN_LLM_SLOTS));
        App {
            state,
            max_running,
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

    /// Run slots in use.
    pub fn running(&self) -> u32 {
        self.state.run_slots.used()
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
            tiers: ["fast", "strong"].into_iter().map(|t| (t.to_string(), profiles::tier_ready(s, t))).collect(),
            central_budget: s.ledger().is_some() && s.is_attached(),
        }
    }

    /// An AI session takes a run slot; past the limit VSERV is told busy and tries another VPILOT.
    #[allow(clippy::result_large_err)]
    fn slot(&self) -> Result<Slot, Status> {
        self.state.run_slots.try_acquire().ok_or_else(|| {
            self.state.live.busy();
            busy("VPILOT is at run.max.concurrent")
        })
    }

    /// Settings, profiles, routes, traces and Web AI chat calls for a person: the pilot API decodes
    /// them with [`Call::decode`], the console with typed request extractors.
    pub(crate) async fn settings(&self, p: crate::caller::Principal, call: Call) -> Answer {
        let s = self.state.clone();
        let r: ApiResult<Value> = match call {
            Call::View => ai::routes::view_shared(&s, ai::view(&s, &p)).await,
            Call::Update(b) => {
                let saved = match ai::routes::share_limits(&s, &p, &b).await {
                    Ok(shared) => ai::update(&s, &p, &b).map_err(|e| match shared {
                        true => err(
                            e.0,
                            format!(
                                "VSERV's shared daily limits are saved, but this VPILOT's own settings were not: {}",
                                e.1
                            ),
                        ),
                        false => e,
                    }),
                    Err(e) => Err(e),
                };
                match saved {
                    // The save stands even when the shared totals cannot be read back for the view.
                    Ok(v) => Ok(ai::routes::view_shared(&s, Ok(v.clone()))
                        .await
                        .unwrap_or_else(|e| ai::routes::unconfirmed(v, &b, &e.1))),
                    Err(e) => Err(e),
                }
            }
            Call::Test(b) => ai::test_connection(s.clone(), p, b).await,
            Call::Models(b) => ai::list_models(s.clone(), p, b).await,
            Call::ProfilesList => profiles::list_profiles(&s, &p),
            Call::ProfileUpsert(name, b) => {
                profiles::upsert_profile(&s, &p, &name, &b).map(|v| serde_json::to_value(v).unwrap_or(Value::Null))
            }
            Call::ProfileDelete(name) => profiles::delete_profile(&s, &p, &name),
            Call::RoutesUpdate(b) => profiles::update_routes(&s, &p, &b),
            Call::ThreadList => crate::threads::list_threads(&s, &p),
            Call::ThreadCreate(b) => {
                runs_here(&s, &p, b.profile.as_deref()).and_then(|()| crate::threads::create_thread(&s, &p, &b))
            }
            Call::ThreadDiscard(name) => crate::threads::discard_thread(&s, &p, &name),
            Call::ThreadGet(name) => crate::threads::get_thread(&s, &p, &name),
            Call::ThreadCancel(name) => crate::threads::cancel_run(&s, &p, &name),
            Call::ThreadPost(name, b, start) => {
                let Some(mcp) = self.mcp.lock().unwrap().clone() else { return no_mcp() };
                runs_here(&s, &p, b.profile.as_deref())
                    .and_then(|()| crate::threads::post_message(&s, mcp, &p, &name, &b, start))
            }
            Call::ThreadReply(name, b, start) => {
                let Some(mcp) = self.mcp.lock().unwrap().clone() else { return no_mcp() };
                // Whose thread it is comes first: a refusal of its profile names it.
                crate::threads::check_owner(&s, &p, &name)
                    .and_then(|()| runs_here(&s, &p, picked_profile(&s, &name).as_deref()))
                    .and_then(|()| crate::threads::reply_interrupt(&s, mcp, &p, &name, &b, start))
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

/// Refuses a run naming a `profile` this VPILOT cannot run, before anything of the conversation
/// changes.
fn runs_here(s: &State, p: &crate::caller::Principal, profile: Option<&str>) -> ApiResult<()> {
    p.need("view")?;
    let Some(profile) = profile.map(str::trim).filter(|v| !v.is_empty()) else { return Ok(()) };
    profiles::resolve_profile_override(s, None, Some(profile), None)
        .map(|_| ())
        .map_err(|e| err(StatusCode::CONFLICT, format!("ai profile '{profile}' is not available: {e}")))
}

/// The profile picked for the thread's latest run, which an answer to it runs with.
fn picked_profile(s: &State, thread: &str) -> Option<String> {
    let db = s.store.db.lock().unwrap();
    db.query_row(
        "SELECT requested_profile FROM ai_run WHERE thread_id=?1 ORDER BY started_ms DESC LIMIT 1",
        [thread],
        |r| r.get::<_, String>(0),
    )
    .ok()
}

/// The refusal of a call VPILOT did not take ([`ADMISSION_HEADER`]).
pub fn busy(why: &str) -> Status {
    let mut status = Status::resource_exhausted(why);
    status.metadata_mut().insert(ADMISSION_HEADER, MetadataValue::from_static(ADMISSION_BUSY));
    status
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
    ThreadDiscard(String),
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
            method::THREAD_DISCARD => Call::ThreadDiscard(name),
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
        deadline_ms: r.deadline_ms,
    }
}

/// The deadline a caller sent, on its own clock, but no later than the end of its call's timeout
/// less the grace, on this machine's: a clock that runs behind the caller's adds no time.
fn within_caller(deadline_ms: i64) -> i64 {
    let Some(gives_up) = crate::server::caller_gives_up() else { return deadline_ms };
    let left = gives_up.saturating_duration_since(Instant::now()).saturating_sub(DEADLINE_GRACE);
    deadline_ms.min(virca_proto::now_ms().saturating_add(left.as_millis() as i64))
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
                    let slot = app.slot()?;
                    let _live = app.state.live.start_call(&req.consumer, &req.ref_id, &req.requester);
                    let s = app.state.clone();
                    // The slot goes with the work: a caller that hangs up drops this future, and
                    // the model call runs on.
                    let r = tokio::task::spawn_blocking(move || {
                        let _slot = slot;
                        ai::chat(&s, &req)
                    })
                    .await
                    .map_err(|e| Status::internal(e.to_string()))?;
                    json(&match r {
                        Ok(v) => ChatResult::Ok(v),
                        Err(e) => ChatResult::Err(e),
                    })
                }
                method::COMPLETE => {
                    let mut r: CompleteReq = parse(body)?;
                    r.deadline_ms = r.deadline_ms.map(within_caller);
                    // No run slot (see `call_for`): it waits for a model-call slot until its deadline.
                    let _live = app.state.live.start_call("ai_ask", &r.ref_id, &r.requester);
                    let s = app.state.clone();
                    let out = tokio::task::spawn_blocking(move || ai::call_for(&s, &r))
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
                    json(&ai::usage_for_ref(&app.state, &consumer, &c.name).await)
                }
                method::BUDGET_DAILY => json(&ai::daily_budget_status(&app.state).await),
                method::RUN_ASK => {
                    let r: crate::runs::RunAskReq = parse(body)?;
                    let mcp = app.mcp_for(&r.token)?;
                    let _slot = app.slot()?;
                    json(&crate::runs::run_ask(app.state.clone(), mcp, r).await)
                }
                method::THREAD_WAITING => json(&crate::threads::waiting_runs(&app.state)),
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
                            | "thread.discard"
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
            let slot = app.slot()?;
            let (tx, rx) = tokio::sync::mpsc::channel::<Result<virca_proto::pilot::pb::PilotMsg, Status>>(256);
            tokio::spawn(async move {
                let _slot = slot;
                let msg = |ev: &ChatEvent| virca_proto::pilot::pb::PilotMsg {
                    method: method::CHAT_STREAM.into(),
                    body: serde_json::to_string(ev).unwrap_or_default(),
                };
                // VSERV dropping the stream (the person canceled) cancels the model call.
                let (cancel_tx, mut cancel_rx) = tokio::sync::watch::channel(false);
                // Watched on its own: the call may be queued, backing off or waiting for the first
                // word, with nothing to send. It still settles its budget before it ends.
                let gone = tx.clone();
                let watch = tokio::spawn(async move {
                    gone.closed().await;
                    let _ = cancel_tx.send(true);
                });
                let delta_tx = tx.clone();
                let on_delta = move |t: &str| {
                    let _ = delta_tx.try_send(Ok(msg(&ChatEvent::Delta(t.to_string()))));
                };
                let r = ai::chat_stream(&app.state, &req, &mut cancel_rx, &on_delta).await;
                watch.abort();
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

    use crate::ai::tests::{fake_api_seq, read_http_request, state_with};
    use crate::mcp::{McpError, McpTransport};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;
    use std::time::Duration;

    const TEXT_REPLY: &str = r#"{"model":"claude-test","stop_reason":"end_turn","content":[{"type":"text","text":"nested answer"}],"usage":{"input_tokens":3,"output_tokens":2}}"#;

    fn caller(name: &str, body: serde_json::Value) -> String {
        let caller = crate::caller::Principal::for_test(&(), "ada", "admin", false);
        serde_json::to_string(&Caller { caller, name: name.into(), body }).unwrap()
    }

    async fn answer(pilot: &Pilot, m: &str, body: String) -> serde_json::Value {
        let a: Answer = serde_json::from_str(&pilot.call(m, &body).await.unwrap()).unwrap();
        assert_eq!(a.status, 200, "{m}: {a:?}");
        a.body
    }

    /// A new thread with one message, run as `run_id`.
    async fn post(pilot: &Pilot, run_id: &str) {
        let t = answer(pilot, method::THREAD_CREATE, caller("", json!({}))).await;
        let body = json!({"text": "hi", "run_id": run_id, "token": "vrun_x", "actor": "ada", "prompt_id": "work_ask"});
        answer(pilot, method::THREAD_POST, caller(t["thread"]["id"].as_str().unwrap(), body)).await;
    }

    fn run_status(app: &App, run_id: &str) -> String {
        let db = app.state.store.db.lock().unwrap();
        db.query_row("SELECT status FROM ai_run WHERE id=?1", [run_id], |r| r.get(0)).unwrap()
    }

    async fn until(what: &str, done: impl Fn() -> bool) {
        for _ in 0..500 {
            if done() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("{what} did not happen");
    }

    type Nested = (u32, Result<(), tonic::Code>, Result<String, String>);

    /// A run's MCP whose first call arrives while the run holds its slot and asks the same VPILOT
    /// for a model call, as an ActionBook's `ai_ask` under that run does.
    struct NestedAsk {
        app: Arc<App>,
        seen: Mutex<Option<Nested>>,
    }

    impl McpTransport for NestedAsk {
        fn send<'a>(&'a self, _: &'a str, _: serde_json::Value) -> BoxFuture<'a, Result<serde_json::Value, McpError>> {
            Box::pin(async move {
                let pilot = Pilot(self.app.clone());
                let running = self.app.running();
                let chat = json!({"system": "", "messages": [], "tools": [], "max_tokens": 10, "json_schema": null,
                    "consumer": "ask", "ref_id": "ask:2", "requester": "ada", "task": null, "profile": null,
                    "tier": null});
                let chat = pilot.call(method::CHAT, &chat.to_string()).await.map(|_| ()).map_err(|s| s.code());
                let complete = json!({"kind": "ask", "prompt": "q", "opts": {}, "consumer": "book", "ref_id": "br-1",
                    "requester": "system"});
                let complete = pilot.call(method::COMPLETE, &complete.to_string()).await.map_err(|s| s.to_string());
                *self.seen.lock().unwrap() = Some((running, chat, complete));
                Err(McpError::Transport("end the run".into()))
            })
        }
    }

    /// INV-04: with one run slot, the run holding it still gets its nested `ai_ask` answered, while
    /// another run is refused.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_run_holding_the_only_slot_gets_its_nested_ai_ask_answered() {
        let (base, mock) = fake_api_seq(vec![(200, "", TEXT_REPLY)]);
        let app = Arc::new(App::new(Arc::new(state_with(&base)), 1));
        let mcp = Arc::new(NestedAsk { app: app.clone(), seen: Mutex::new(None) });
        app.set_mcp(mcp.clone());
        post(&Pilot(app.clone()), "run_parent").await;
        until("the nested call", || mcp.seen.lock().unwrap().is_some()).await;

        let (running, chat, complete) = mcp.seen.lock().unwrap().take().unwrap();
        assert_eq!(running, 1, "the parent holds the only run slot");
        assert_eq!(chat, Err(tonic::Code::ResourceExhausted), "another run does not fit");
        let complete: CompleteResult = serde_json::from_str(&complete.unwrap()).unwrap();
        assert!(matches!(&complete, CompleteResult::Ok { value, .. } if value == "nested answer"), "{complete:?}");
        assert_eq!(mock.join().unwrap().len(), 1);
    }

    /// An MCP that holds every run at its first call until let through.
    struct Held {
        entered: AtomicUsize,
        open: tokio::sync::Semaphore,
    }

    impl McpTransport for Held {
        fn send<'a>(&'a self, _: &'a str, _: serde_json::Value) -> BoxFuture<'a, Result<serde_json::Value, McpError>> {
            Box::pin(async move {
                self.entered.fetch_add(1, Ordering::SeqCst);
                self.open.acquire().await.unwrap().forget();
                Err(McpError::Transport("end the run".into()))
            })
        }
    }

    /// INV-04: Web AI chat runs are held to `run.max.concurrent`.
    #[tokio::test(flavor = "multi_thread")]
    async fn thread_runs_wait_for_a_run_slot_and_a_queued_one_can_be_canceled() {
        let app = Arc::new(App::new(Arc::new(state_with("http://127.0.0.1:9")), 1));
        let mcp = Arc::new(Held { entered: AtomicUsize::new(0), open: tokio::sync::Semaphore::new(0) });
        app.set_mcp(mcp.clone());
        let pilot = Pilot(app.clone());
        for run in ["run_a", "run_b", "run_c"] {
            post(&pilot, run).await;
        }
        until("the first run", || mcp.entered.load(Ordering::SeqCst) == 1).await;
        let statuses = || ["run_a", "run_b", "run_c"].map(|r| run_status(&app, r));
        assert_eq!(statuses(), ["running", "queued", "queued"]);
        assert_eq!(app.running(), 1);

        answer(&pilot, method::THREAD_CANCEL, caller("run_c", json!({}))).await;
        until("the cancel", || run_status(&app, "run_c") == "canceled").await;

        mcp.open.add_permits(1);
        until("the second run", || mcp.entered.load(Ordering::SeqCst) == 2).await;
        assert_eq!(statuses(), ["failed", "running", "canceled"]);
        mcp.open.add_permits(1);
        until("the last run", || app.running() == 0).await;
        assert_eq!(statuses(), ["failed", "failed", "canceled"]);
        assert_eq!(mcp.entered.load(Ordering::SeqCst), 2, "the canceled run never started");
    }

    /// A shared ledger that refuses every step with a `status` (or, with none, does not answer),
    /// counting what was asked of it.
    struct RefusingLedger(AtomicUsize, Option<u16>);

    impl crate::ai::budget::BudgetLedger for RefusingLedger {
        fn call<'a>(
            &'a self,
            _: crate::ai::budget::LedgerOp,
        ) -> BoxFuture<'a, Result<serde_json::Value, virca_ai::LlmError>> {
            self.0.fetch_add(1, Ordering::SeqCst);
            let status = self.1;
            Box::pin(async move {
                Err(match status {
                    Some(status) => virca_ai::LlmError::Http { status, message: "VSERV refused".into() },
                    None => virca_ai::LlmError::Transport("VSERV is down".into()),
                })
            })
        }
    }

    /// Local settings never get ahead of the shared cap: a save the ledger does not take changes
    /// nothing here, and the reply says whether the ledger refused it or did not answer. A save
    /// refused for another value never reaches the ledger.
    #[tokio::test]
    async fn a_settings_save_the_shared_ledger_does_not_take_changes_nothing() {
        crate::secrets::init_for_test();
        for (refusal, asked, says) in [
            (Some(403), 1, "so nothing was saved"),
            // The save, then what the ledger holds: neither is answered.
            (None, 2, "whether it took the daily limits is not known"),
        ] {
            let app = Arc::new(App::new(Arc::new(State::for_test()), 1));
            let ledger = Arc::new(RefusingLedger(AtomicUsize::new(0), refusal));
            app.state.set_ledger(ledger.clone());
            let pilot = Pilot(app.clone());
            let save = |body: serde_json::Value| {
                let body = caller("", body);
                let pilot = &pilot;
                async move {
                    serde_json::from_str::<Answer>(&pilot.call(method::SETTINGS_UPDATE, &body).await.unwrap()).unwrap()
                }
            };
            let limits = json!({"model": "llama3", "daily_max_tokens": 0, "daily_max_cost_usd": 1.0});
            let a = save(limits).await;
            assert_eq!(a.status, 502, "{a:?}");
            assert!(a.error.contains(says), "{a:?}");
            assert_eq!(ledger.0.load(Ordering::SeqCst), asked);
            for key in ["llm.model", "llm.daily.max_tokens", "llm.daily.max_cost_usd"] {
                assert_eq!(app.state.store.setting(key).unwrap(), None, "{key}");
            }

            let a = save(json!({"model": "no such model!", "daily_max_cost_usd": 1.0})).await;
            assert_eq!(a.status, 400, "{a:?}");
            assert_eq!(ledger.0.load(Ordering::SeqCst), asked, "refused before the shared ledger");
        }
    }

    /// An Ask run's MCP whose `run_book` tool makes a model call on the same VPILOT, noting the
    /// model-call slots in use when it starts.
    struct BookTool {
        app: Arc<App>,
        seen: Mutex<Vec<(u32, CompleteResult)>>,
    }

    impl McpTransport for BookTool {
        fn send<'a>(
            &'a self,
            _: &'a str,
            req: serde_json::Value,
        ) -> BoxFuture<'a, Result<serde_json::Value, McpError>> {
            Box::pin(async move {
                let text = |t: &str| json!({"content": [{"type": "text", "text": t}], "isError": false});
                let result = match req["method"].as_str().unwrap_or("") {
                    "prompts/get" => json!({"messages": [{"content": {"text": "SYS"}}]}),
                    "tools/list" => json!({"tools": [{"name": "run_book", "description": "d"}]}),
                    "tools/call" if req["params"]["name"] == "run_book" => {
                        let used = self.app.state.llm_slots.used();
                        let complete = json!({"kind": "ask", "prompt": "q", "opts": {}, "consumer": "book",
                            "ref_id": "br-1", "requester": "system", "deadline_ms": virca_proto::now_ms() + 5_000});
                        let out = Pilot(self.app.clone()).call(method::COMPLETE, &complete.to_string()).await;
                        let out: CompleteResult = serde_json::from_str(&out.unwrap()).unwrap();
                        self.seen.lock().unwrap().push((used, out));
                        text("the book ran")
                    }
                    "tools/call" => text(r#"{"card":"card"}"#),
                    _ => json!({}),
                };
                Ok(json!({"jsonrpc": "2.0", "id": req["id"], "result": result}))
            })
        }
    }

    /// INV-04: with one run slot and one model-call slot, a run's tool gets its own model call
    /// answered: the run gives the slot up after each turn and takes it again for the next.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_run_gives_up_its_model_slot_while_its_tool_calls_the_model() {
        use std::io::Write;
        let tool_use = r#"{"stop_reason":"tool_use","content":[{"type":"tool_use","id":"t1","name":"run_book","input":{}}],"usage":{"input_tokens":5,"output_tokens":3}}"#;
        let nested = r#"{"stop_reason":"end_turn","content":[{"type":"text","text":"nested answer"}],"usage":{"input_tokens":5,"output_tokens":3}}"#;
        let done = r#"{"stop_reason":"end_turn","content":[{"type":"text","text":"all done"}],"usage":{"input_tokens":5,"output_tokens":3}}"#;
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://127.0.0.1:{}", l.local_addr().unwrap().port());
        let app = Arc::new(App::new(Arc::new(state_with(&base)), 1));
        app.state.llm_slots.set_capacity(1);
        let slots = app.state.llm_slots.clone();
        let provider = std::thread::spawn(move || {
            [tool_use, nested, done].map(|body| {
                let (mut c, _) = l.accept().unwrap();
                read_http_request(&mut c);
                // Whoever is on the wire holds the one model-call slot.
                let used = slots.used();
                let head = format!(
                    "HTTP/1.1 200 OK\r\nconnection: close\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n",
                    body.len()
                );
                c.write_all(format!("{head}{body}").as_bytes()).unwrap();
                used
            })
        });
        let mcp = Arc::new(BookTool { app: app.clone(), seen: Default::default() });
        app.set_mcp(mcp.clone());
        let ask = json!({"ask_id": 1, "run_id": 1, "token": "vrun_x", "request_text": "check the disk",
            "prompt_id": "work_ask", "task_route": "ask_ticket", "consumer": "ask", "requester": "ada",
            "actor": "ada (ask #1, ai agent)", "trace_run_id": "run_ask1", "max_turns": 4, "max_tokens": 100000,
            "max_cost_micros": 0, "max_tool_output_bytes": 4096, "resume": null});
        let out = Pilot(app.clone()).call(method::RUN_ASK, &ask.to_string()).await.unwrap();

        let seen = mcp.seen.lock().unwrap();
        assert_eq!(seen.len(), 1, "{out}");
        let (held_during_tool, complete) = &seen[0];
        assert_eq!(*held_during_tool, 0, "the run released its model-call slot before the tool ran");
        assert!(matches!(complete, CompleteResult::Ok { value, .. } if value == "nested answer"), "{complete:?}");
        assert_eq!(provider.join().unwrap(), [1, 1, 1], "each request went out under the one slot");
        assert!(out.contains("all done"), "{out}");
        assert_eq!((app.state.llm_slots.used(), app.running()), (0, 0));
    }

    /// A model provider that reads one request and answers only when told to, with `body`.
    fn held_provider(body: &'static str) -> (String, std::sync::mpsc::Receiver<()>, std::sync::mpsc::Sender<()>) {
        use std::io::Write;
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://127.0.0.1:{}", l.local_addr().unwrap().port());
        let (got_tx, got_rx) = std::sync::mpsc::channel();
        let (answer_tx, answer_rx) = std::sync::mpsc::channel::<()>();
        std::thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            read_http_request(&mut c);
            got_tx.send(()).unwrap();
            if answer_rx.recv_timeout(Duration::from_secs(30)).is_ok() {
                let head = format!(
                    "HTTP/1.1 200 OK\r\nconnection: close\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n",
                    body.len()
                );
                c.write_all(format!("{head}{body}").as_bytes()).unwrap();
            }
        });
        (base, got_rx, answer_tx)
    }

    fn chat_body() -> String {
        json!({"system": "", "messages": [{"role": "user", "text": "hi"}], "tools": [], "max_tokens": 10,
            "json_schema": null, "consumer": "ask", "ref_id": "ask:9", "requester": "ada", "task": null,
            "profile": null, "tier": null})
        .to_string()
    }

    /// A caller that hangs up does not free the slot of a model call that is still running.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_hung_up_chat_holds_its_slot_until_the_call_ends() {
        let (base, got, send_answer) = held_provider(r#"{"content":[{"type":"text","text":"ok"}]}"#);
        let app = Arc::new(App::new(Arc::new(state_with(&base)), 1));
        let pilot = Pilot(app.clone());
        let call = tokio::spawn(async move { pilot.call(method::CHAT, &chat_body()).await.map(drop) });
        tokio::task::spawn_blocking(move || got.recv_timeout(Duration::from_secs(10))).await.unwrap().unwrap();
        call.abort();
        assert!(call.await.unwrap_err().is_cancelled());
        assert_eq!(app.running(), 1, "the provider is still working on it");
        send_answer.send(()).unwrap();
        until("the end of the call", || app.running() == 0).await;
    }

    /// Dropping a stream cancels the call at once, even before the provider has said anything.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_dropped_stream_cancels_a_silent_call() {
        let (base, got, _never) = held_provider("");
        let app = Arc::new(App::new(Arc::new(state_with(&base)), 1));
        let pilot = Pilot(app.clone());
        let stream = pilot.stream(method::CHAT_STREAM, &chat_body()).await.unwrap();
        tokio::task::spawn_blocking(move || got.recv_timeout(Duration::from_secs(10))).await.unwrap().unwrap();
        drop(stream);
        until("the cancel", || app.running() == 0).await;
        let status: String = {
            let db = app.state.store.db.lock().unwrap();
            db.query_row("SELECT status FROM llm_usage", [], |r| r.get(0)).unwrap()
        };
        assert_eq!(status, "uncertain", "the request was sent, so it stays counted");
    }

    /// A queued message that is canceled leaves the conversation as it was, also when the cancel
    /// comes together with the slot it was waiting for.
    #[tokio::test]
    async fn a_canceled_queued_run_keeps_the_conversation() {
        let app = Arc::new(App::new(Arc::new(state_with("http://127.0.0.1:9")), 1));
        let mcp = Arc::new(Held { entered: AtomicUsize::new(0), open: tokio::sync::Semaphore::new(0) });
        app.set_mcp(mcp.clone());
        let pilot = Pilot(app.clone());
        let thread = answer(&pilot, method::THREAD_CREATE, caller("", json!({}))).await;
        let thread = thread["thread"]["id"].as_str().unwrap().to_string();
        let history = r#"[{"role":"user","text":"the disk on web-1 is full"}]"#;
        app.state
            .store
            .db
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO ai_run (id, thread_id, trigger, status, started_ms, messages_json)
                 VALUES ('run_old', ?1, 'user', 'completed', 1, ?2)",
                [&thread, history],
            )
            .unwrap();
        let checkpoint = |run: &str| -> String {
            let db = app.state.store.db.lock().unwrap();
            db.query_row("SELECT messages_json FROM ai_run WHERE id=?1", [run], |r| r.get(0)).unwrap()
        };

        // Several rounds: which of the two arrives first is picked at random.
        for round in 0..8 {
            let held = app.state.run_slots.try_acquire().unwrap();
            let run = format!("run_{round}");
            let body = json!({"text": "and now?", "run_id": run, "token": "vrun_x", "actor": "ada",
                "prompt_id": "work_ask"});
            answer(&pilot, method::THREAD_POST, caller(&thread, body)).await;
            assert_eq!(run_status(&app, &run), "queued");
            tokio::task::yield_now().await; // It is waiting for the slot.
            let who = crate::caller::Principal::for_test(&(), "ada", "admin", false);
            crate::threads::cancel_run(&app.state, &who, &run).unwrap();
            drop(held);
            until("the cancel", || run_status(&app, &run) == "canceled" && app.running() == 0).await;
            assert_eq!(checkpoint(&run), history, "round {round}");
        }
        assert_eq!(mcp.entered.load(Ordering::SeqCst), 0, "no canceled run started");
    }

    const HISTORY: &str = r#"[{"role":"user","text":"the disk on web-1 is full"}]"#;

    /// A thread whose last run left [`HISTORY`].
    async fn thread_with_history(app: &Arc<App>) -> String {
        let thread = answer(&Pilot(app.clone()), method::THREAD_CREATE, caller("", json!({}))).await;
        let thread = thread["thread"]["id"].as_str().unwrap().to_string();
        app.state
            .store
            .db
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO ai_run (id, thread_id, trigger, status, started_ms, messages_json)
                 VALUES (?1, ?2, 'user', 'completed', 1, ?3)",
                [&format!("old_{thread}"), &thread, HISTORY],
            )
            .unwrap();
        thread
    }

    async fn say(app: &Arc<App>, thread: &str, run: &str) {
        let body = json!({"text": "and now?", "run_id": run, "token": "vrun_x", "actor": "ada",
            "prompt_id": "work_ask"});
        answer(&Pilot(app.clone()), method::THREAD_POST, caller(thread, body)).await;
    }

    fn checkpoint(app: &App, run: &str) -> String {
        let db = app.state.store.db.lock().unwrap();
        db.query_row("SELECT messages_json FROM ai_run WHERE id=?1", [run], |r| r.get(0)).unwrap()
    }

    /// A run naming a profile this VPILOT cannot run is refused before the conversation changes: a
    /// message, and an answer to a run that had picked it.
    #[tokio::test]
    async fn a_run_naming_an_unavailable_profile_changes_nothing() {
        let app = Arc::new(App::new(Arc::new(state_with("http://127.0.0.1:9")), 1));
        app.set_mcp(Arc::new(Held { entered: AtomicUsize::new(0), open: tokio::sync::Semaphore::new(0) }));
        let thread = thread_with_history(&app).await;
        let send = |m: &'static str, mut body: serde_json::Value| {
            for (key, value) in [("run_id", "r1"), ("token", "vrun_x"), ("actor", "ada"), ("prompt_id", "work_ask")] {
                body[key] = json!(value);
            }
            let (app, body) = (app.clone(), caller(&thread, body));
            async move { serde_json::from_str::<Answer>(&Pilot(app).call(m, &body).await.unwrap()).unwrap() }
        };
        let count = |sql: &str| -> i64 { app.state.store.db.lock().unwrap().query_row(sql, [], |r| r.get(0)).unwrap() };

        let a = send(method::THREAD_POST, json!({"text": "hi", "profile": "nowhere"})).await;
        assert_eq!(a.status, 409, "{a:?}");
        assert!(a.error.contains("'nowhere' is not available"), "{a:?}");

        app.state
            .store
            .db
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO ai_run (id, thread_id, trigger, status, started_ms, requested_profile, waiting_ref)
                 VALUES ('asked', ?1, 'user', 'waiting_user', 2, 'gone', 'interrupt:q1')",
                [&thread],
            )
            .unwrap();
        let a = send(method::THREAD_REPLY, json!({"interrupt_id": "q1", "answer": "yes"})).await;
        assert_eq!(a.status, 409, "{a:?}");
        assert!(a.error.contains("'gone' is not available"), "{a:?}");

        assert_eq!(count("SELECT COUNT(*) FROM ai_message"), 0);
        assert_eq!(count("SELECT COUNT(*) FROM ai_run"), 2);
        assert_eq!(count("SELECT COUNT(*) FROM ai_run WHERE status='waiting_user'"), 1);
    }

    /// What `ada` or another person is answered for one call on `name`.
    async fn answered_to(app: &Arc<App>, who: &str, m: &str, name: &str, body: serde_json::Value) -> Answer {
        let caller = crate::caller::Principal::for_test(&(), who, "admin", false);
        let call = serde_json::to_string(&Caller { caller, name: name.into(), body }).unwrap();
        serde_json::from_str(&Pilot(app.clone()).call(m, &call).await.unwrap()).unwrap()
    }

    fn rows(app: &App, sql: &str) -> i64 {
        app.state.store.db.lock().unwrap().query_row(sql, [], |r| r.get(0)).unwrap()
    }

    /// Another person answering a thread is told it is not theirs and nothing else about it, the
    /// name of a profile its run had picked included.
    #[tokio::test]
    async fn another_persons_reply_learns_nothing_of_the_threads_profile() {
        let app = Arc::new(App::new(Arc::new(state_with("http://127.0.0.1:9")), 1));
        app.set_mcp(Arc::new(Held { entered: AtomicUsize::new(0), open: tokio::sync::Semaphore::new(0) }));
        let thread = thread_with_history(&app).await;
        app.state
            .store
            .db
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO ai_run (id, thread_id, trigger, status, started_ms, requested_profile, waiting_ref)
                 VALUES ('asked', ?1, 'user', 'waiting_user', 2, 'adas-old-profile', 'interrupt:q1')",
                [&thread],
            )
            .unwrap();
        let body = json!({"interrupt_id": "q1", "answer": "yes", "run_id": "run_other", "token": "vrun_x",
            "actor": "bob", "prompt_id": "work_ask"});
        let a = answered_to(&app, "bob", method::THREAD_REPLY, &thread, body.clone()).await;
        assert_eq!(a.status, 403, "{a:?}");
        assert!(a.error.contains("only the thread's owner"), "{a:?}");
        assert!(!a.error.contains("adas-old-profile"), "{a:?}");
        assert_eq!(rows(&app, "SELECT COUNT(*) FROM ai_run WHERE status='waiting_user'"), 1);
        // Its owner is told why.
        let a = answered_to(&app, "ada", method::THREAD_REPLY, &thread, body).await;
        assert_eq!(a.status, 409, "{a:?}");
        assert!(a.error.contains("'adas-old-profile' is not available"), "{a:?}");
    }

    /// A thread is made only for a profile that can run, and only one that stayed empty is dropped
    /// again, by its owner.
    #[tokio::test]
    async fn a_thread_is_made_for_a_usable_profile_and_dropped_only_while_empty() {
        let app = Arc::new(App::new(Arc::new(state_with("http://127.0.0.1:9")), 1));
        let threads = "SELECT COUNT(*) FROM ai_thread";
        let a = answered_to(&app, "ada", method::THREAD_CREATE, "", json!({"profile": "nowhere"})).await;
        assert_eq!(a.status, 409, "{a:?}");
        assert!(a.error.contains("'nowhere' is not available"), "{a:?}");
        assert_eq!(rows(&app, threads), 0);
        let a = answered_to(&app, "ada", method::THREAD_CREATE, "", json!({"profile": "default"})).await;
        assert_eq!(a.status, 200, "{a:?}");
        let empty = a.body["thread"]["id"].as_str().unwrap().to_string();
        let used = thread_with_history(&app).await;

        let discard = |who: &'static str, thread: String| {
            let app = app.clone();
            async move { answered_to(&app, who, method::THREAD_DISCARD, &thread, json!(null)).await }
        };
        assert_eq!(discard("bob", empty.clone()).await.status, 403);
        let a = discard("ada", used).await;
        assert_eq!((a.status, a.body["discarded"].clone()), (200, json!(false)), "{a:?}");
        assert_eq!(rows(&app, threads), 2);
        let a = discard("ada", empty).await;
        assert_eq!((a.status, a.body["discarded"].clone()), (200, json!(true)), "{a:?}");
        assert_eq!(rows(&app, threads), 1);
    }

    /// A VPILOT that stops while a message waits for a run slot keeps the conversation.
    #[test]
    fn a_restart_while_a_message_is_queued_keeps_the_conversation() {
        let app = Arc::new(App::new(Arc::new(state_with("http://127.0.0.1:9")), 1));
        app.set_mcp(Arc::new(Held { entered: AtomicUsize::new(0), open: tokio::sync::Semaphore::new(0) }));
        let _held = app.state.run_slots.try_acquire().unwrap();
        let process = || tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let before = process();
        let thread = before.block_on(async {
            let thread = thread_with_history(&app).await;
            say(&app, &thread, "run_queued").await;
            tokio::task::yield_now().await;
            thread
        });
        assert_eq!(run_status(&app, "run_queued"), "queued");
        // The waiting task goes with the process; the next start closes its run.
        drop(before);
        crate::threads::abandon_open_runs(&app.state).unwrap();
        assert_eq!(run_status(&app, "run_queued"), "failed");
        assert_eq!(checkpoint(&app, "run_queued"), HISTORY);

        let after = process();
        after.block_on(say(&app, &thread, "run_next"));
        assert_eq!(checkpoint(&app, "run_next"), HISTORY, "the next turn continues from it");
    }

    /// A run queued but stopped before it saved the conversation (a crash, a failed write) does not
    /// stand for it with nothing: the next message reads past it, restarted or not.
    #[tokio::test]
    async fn a_queued_run_left_without_its_checkpoint_keeps_the_conversation() {
        let app = Arc::new(App::new(Arc::new(state_with("http://127.0.0.1:9")), 1));
        app.set_mcp(Arc::new(Held { entered: AtomicUsize::new(0), open: tokio::sync::Semaphore::new(0) }));
        let _held = app.state.run_slots.try_acquire().unwrap();
        let thread = thread_with_history(&app).await;
        let db = |sql: &str| app.state.store.db.lock().unwrap().execute_batch(sql).unwrap();
        // As queued, with nothing saved yet.
        let stopped = |run: &str, started: i64| {
            db(&format!(
                "INSERT INTO ai_run (id, thread_id, trigger, status, started_ms)
                 VALUES ('{run}', '{thread}', 'user', 'queued', {started})"
            ))
        };

        stopped("run_crashed", 2);
        assert_eq!(crate::threads::abandon_open_runs(&app.state).unwrap(), Some(1));
        assert_eq!((run_status(&app, "run_crashed"), checkpoint(&app, "run_crashed")), ("failed".into(), "[]".into()));

        // Without a restart: the next message reads past the empty row.
        stopped("run_unsaved", 3);
        db("UPDATE ai_run SET status='failed' WHERE id='run_unsaved'");
        assert_eq!(checkpoint(&app, "run_unsaved"), "[]");
        // A save that fails ends the run instead of going on without the history.
        db("CREATE TRIGGER full BEFORE UPDATE OF messages_json ON ai_run WHEN NEW.id='run_full'
            BEGIN SELECT RAISE(ABORT, 'disk full'); END");
        say(&app, &thread, "run_full").await;
        let error: String = app
            .state
            .store
            .db
            .lock()
            .unwrap()
            .query_row("SELECT error FROM ai_run WHERE id='run_full'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(run_status(&app, "run_full"), "failed");
        assert!(error.contains("could not be saved") && error.contains("disk full"), "{error}");

        say(&app, &thread, "run_next").await;
        assert_eq!(run_status(&app, "run_next"), "queued");
        assert_eq!(checkpoint(&app, "run_next"), HISTORY, "the next turn continues from it");
    }

    /// Closing the runs a stopped VPILOT left open copies no conversation, so a full database does
    /// not undo it, and the next turn still continues from the saved one.
    #[tokio::test]
    async fn a_full_database_still_closes_the_runs_left_open() {
        let app = Arc::new(App::new(Arc::new(state_with("http://127.0.0.1:9")), 1));
        app.set_mcp(Arc::new(Held { entered: AtomicUsize::new(0), open: tokio::sync::Semaphore::new(0) }));
        let _held = app.state.run_slots.try_acquire().unwrap();
        let (a, b) = (thread_with_history(&app).await, thread_with_history(&app).await);
        let long = json!([{"role": "user", "text": "x".repeat(32 * 1024)}]).to_string();
        let db = || app.state.store.db.lock().unwrap();
        db().execute("UPDATE ai_run SET messages_json=?2 WHERE thread_id=?1", [&a, &long]).unwrap();
        for (run, thread, status) in [("run_a", &a, "queued"), ("run_b", &b, "running")] {
            db().execute(
                "INSERT INTO ai_run (id, thread_id, trigger, status, started_ms) VALUES (?1, ?2, 'user', ?3, 2)",
                [run, thread, status],
            )
            .unwrap();
        }
        let pages: i64 = db().query_row("PRAGMA page_count", [], |r| r.get(0)).unwrap();
        db().execute_batch(&format!("PRAGMA max_page_count={pages}")).unwrap();
        let copy = "UPDATE ai_run SET messages_json=(SELECT messages_json FROM ai_run WHERE id=?1) WHERE id='run_a'";
        let e = db().execute(copy, [format!("old_{a}")]).unwrap_err().to_string();
        assert!(e.contains("full"), "no room for a copy: {e}");

        assert_eq!(crate::threads::abandon_open_runs(&app.state).unwrap(), Some(2));
        assert_eq!((run_status(&app, "run_a"), run_status(&app, "run_b")), ("failed".into(), "failed".into()));

        db().execute_batch("PRAGMA max_page_count=1000000").unwrap();
        say(&app, &a, "run_next").await;
        assert_eq!(checkpoint(&app, "run_next"), long, "the next turn continues from it");
    }

    /// Refused when the VPILOT starts, the closing is tried again, for the runs kept then only.
    #[tokio::test]
    async fn closing_the_runs_left_open_is_tried_again_until_it_goes_through() {
        let app = Arc::new(App::new(Arc::new(state_with("http://127.0.0.1:9")), 1));
        let thread = thread_with_history(&app).await;
        let db = |sql: &str| app.state.store.db.lock().unwrap().execute_batch(sql).unwrap();
        let open = |run: &str| {
            db(&format!(
                "INSERT INTO ai_run (id, thread_id, trigger, status, started_ms)
                 VALUES ('{run}', '{thread}', 'user', 'running', 2)"
            ))
        };
        open("run_left");
        db("CREATE TRIGGER held BEFORE UPDATE OF status ON ai_run BEGIN SELECT RAISE(ABORT, 'disk full'); END");
        assert_eq!(crate::threads::abandon_open_runs(&app.state).unwrap(), None);
        assert_eq!(run_status(&app, "run_left"), "running");

        open("run_new");
        db("DROP TRIGGER held");
        until("the next try", || run_status(&app, "run_left") == "failed").await;
        assert_eq!(run_status(&app, "run_new"), "running", "this process's own");
    }

    /// A message queued past its run token's safe age fails, and keeps the conversation.
    #[tokio::test]
    async fn a_message_queued_too_long_fails_and_keeps_the_conversation() {
        let mut state = state_with("http://127.0.0.1:9");
        state.queue_wait = Duration::from_millis(50);
        let app = Arc::new(App::new(Arc::new(state), 1));
        let mcp = Arc::new(Held { entered: AtomicUsize::new(0), open: tokio::sync::Semaphore::new(0) });
        app.set_mcp(mcp.clone());
        let thread = thread_with_history(&app).await;
        let held = app.state.run_slots.try_acquire().unwrap();
        say(&app, &thread, "run_late").await;
        until("the end of the wait", || run_status(&app, "run_late") == "failed").await;
        assert_eq!(checkpoint(&app, "run_late"), HISTORY);
        drop(held);
        assert_eq!(mcp.entered.load(Ordering::SeqCst), 0, "it never started");
        assert!(app.state.run_slots.try_acquire().is_some(), "it left the line");
    }
}
