// SPDX-License-Identifier: AGPL-3.0-only

//! Web AI chat, as VSERV serves it. VPILOT keeps the threads and runs them; VSERV authenticates the
//! person and passes them on, and starts every run itself: it makes the run id and issues the run
//! token the run acts with (a new message, an `ask_user` answer, an approval resume). A cancel ends
//! that token here and stops the run in VPILOT. The run's event stream is relayed as SSE.
//!
//! Runs waiting on an approval or deploy request resume when VSERV, which keeps those, sees them
//! decided ([`sweep_waiting`]).

use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;
use axum::response::sse::{Event, KeepAlive, Sse};
use serde_json::{json, Value};
use tokio_stream::StreamExt;
use virca_proto::now_ms;
use virca_proto::pilot::method;

use crate::api::{err, ApiResult};
use crate::api_ops::Principal;
use crate::registry::State;

fn caller(p: &Principal) -> vpilot::caller::Principal {
    vpilot::caller::Principal {
        name: p.who(),
        perms: ["view", "settings.manage"].iter().filter(|x| p.has(x)).map(|x| x.to_string()).collect(),
    }
}

/// A chat call to VPILOT for `p`; VPILOT's status becomes the answer's.
pub async fn forward(s: &Arc<State>, p: &Principal, m: &str, name: &str, body: Value) -> ApiResult<Value> {
    let pool = crate::pilot_host::pool(s).map_err(|e| err(StatusCode::SERVICE_UNAVAILABLE, e))?;
    pool.ensure_local_mcp(s);
    let req = vpilot::wire::Caller { caller: caller(p), name: name.to_string(), body };
    let raw = pool
        .call(m, serde_json::to_string(&req).unwrap_or_default(), Some(Duration::from_secs(30)))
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

fn new_run_id() -> String {
    format!("run_{}", &uuid::Uuid::new_v4().simple().to_string()[..12])
}

/// Starts a run for the thread's owner `p`: a new run id and its token go to VPILOT with `body`.
async fn start_run(s: &Arc<State>, p: &Principal, m: &str, thread_id: &str, mut body: Value) -> ApiResult<Value> {
    p.need("view")?;
    if !crate::ai::profiles::ai_enabled(s) {
        return Err(err(StatusCode::SERVICE_UNAVAILABLE, crate::ai::profiles::AI_DISABLED));
    }
    let run_id = new_run_id();
    let owner = p.who();
    let token = crate::run_token::issue(
        s,
        crate::run_token::RunRef::Thread { run_id: &run_id, owner: &owner },
        crate::run_token::TTL_MS,
    )?;
    if let Some(o) = body.as_object_mut() {
        o.insert("run_id".into(), json!(run_id));
        o.insert("token".into(), json!(token));
        o.insert("actor".into(), json!(owner));
        o.insert("prompt_id".into(), json!(crate::ai::harness::INTERACTIVE.prompt_id));
    }
    let r = forward(s, p, m, thread_id, body).await;
    if r.is_err() {
        crate::run_token::revoke_thread(s, &run_id);
    }
    r
}

pub async fn post_message(s: &Arc<State>, p: &Principal, thread_id: &str, body: Value) -> ApiResult<Value> {
    start_run(s, p, method::THREAD_POST, thread_id, body).await
}

pub async fn reply_interrupt(s: &Arc<State>, p: &Principal, thread_id: &str, body: Value) -> ApiResult<Value> {
    start_run(s, p, method::THREAD_REPLY, thread_id, body).await
}

/// Cancels a run: its token ends here (no further tool call), and VPILOT stops it.
pub async fn cancel_run(s: &Arc<State>, p: &Principal, run_id: &str) -> ApiResult<Value> {
    let v = forward(s, p, method::THREAD_CANCEL, run_id, Value::Null).await?;
    crate::run_token::revoke_thread(s, run_id);
    Ok(v)
}

type SseStream = std::pin::Pin<Box<dyn tokio_stream::Stream<Item = Result<Event, Infallible>> + Send>>;

/// A run's events as SSE, replayed after `last_event_id` (`Last-Event-ID`).
pub async fn stream_run(s: &State, p: &Principal, run_id: &str, last_event_id: u64) -> ApiResult<Sse<SseStream>> {
    let pool = crate::pilot_host::pool(s).map_err(|e| err(StatusCode::SERVICE_UNAVAILABLE, e))?;
    let req =
        vpilot::wire::Caller { caller: caller(p), name: run_id.to_string(), body: json!({"last_id": last_event_id}) };
    let events = pool.stream(method::THREAD_EVENTS, serde_json::to_string(&req).unwrap_or_default()).await.map_err(
        |e| match e {
            vpilot::client::CallError::Failed { code: tonic::Code::NotFound, message } => {
                err(StatusCode::NOT_FOUND, message)
            }
            vpilot::client::CallError::Failed { code: tonic::Code::PermissionDenied, message } => {
                err(StatusCode::FORBIDDEN, message)
            }
            other => err(StatusCode::SERVICE_UNAVAILABLE, other.to_string()),
        },
    )?;
    let sse = events.filter_map(|item| {
        let body = item.ok()?;
        let ev: virca_ai::SequencedRunEvent = serde_json::from_str(&body).ok()?;
        let data = serde_json::to_string(&ev.data).unwrap_or_else(|_| "{}".into());
        Some(Ok(Event::default().id(ev.seq.to_string()).event(ev.data.event_name()).data(data)))
    });
    Ok(Sse::new(Box::pin(sse) as SseStream).keep_alive(KeepAlive::new().interval(Duration::from_secs(15)).text("ping")))
}

/// Resumes chat runs whose approval or deploy request was decided, and fails those that timed out or
/// whose owner can no longer act. Runs from the request loop.
pub async fn sweep_waiting(s: Arc<State>) -> usize {
    let Ok(pool) = crate::pilot_host::pool(&s).cloned() else { return 0 };
    pool.ensure_local_mcp(&s);
    let Ok(raw) = pool.call(method::THREAD_WAITING, "{}".into(), Some(Duration::from_secs(10))).await else {
        return 0;
    };
    let waiting: Vec<vpilot::threads::WaitingRun> = serde_json::from_str(&raw).unwrap_or_default();
    let now = now_ms();
    let timeout_ms = (crate::ai::ask_wait_timeout_hours(&s) as i64).saturating_mul(3_600_000);
    let call = |m: &'static str, name: String, body: Value| {
        let pool = pool.clone();
        async move {
            let req = vpilot::wire::Caller { caller: vpilot::caller::Principal::system(), name, body };
            pool.call(m, serde_json::to_string(&req).unwrap_or_default(), Some(Duration::from_secs(30))).await
        }
    };
    let mut resumed = 0;
    for w in waiting {
        let Some(outcome) = crate::ask::wait_outcome(&s, &w.waiting_ref) else {
            if timeout_ms > 0 && now.saturating_sub(w.since_ms) > timeout_ms {
                let reason = format!("timed out waiting for {}", w.waiting_ref);
                let _ = call(method::THREAD_FAIL_WAITING, w.run_id, json!({"reason": reason})).await;
            }
            continue;
        };
        if !s.store.user(&w.owner).ok().flatten().is_some_and(|u| u.can_act(now)) {
            let reason = format!("{} is not an active VIRCA user", w.owner);
            let _ = call(method::THREAD_FAIL_WAITING, w.run_id, json!({"reason": reason})).await;
            continue;
        }
        let run_id = new_run_id();
        let Ok(token) = crate::run_token::issue(
            &s,
            crate::run_token::RunRef::Thread { run_id: &run_id, owner: &w.owner },
            crate::run_token::TTL_MS,
        ) else {
            continue;
        };
        let body = json!({"outcome": outcome, "run_id": run_id, "token": token, "actor": w.owner,
                          "prompt_id": crate::ai::harness::INTERACTIVE.prompt_id});
        match call(method::THREAD_RESUME, w.run_id, body).await {
            Ok(raw) if serde_json::from_str::<vpilot::wire::Answer>(&raw).is_ok_and(|a| a.status == 200) => {
                resumed += 1
            }
            _ => crate::run_token::revoke_thread(&s, &run_id),
        }
    }
    resumed
}
