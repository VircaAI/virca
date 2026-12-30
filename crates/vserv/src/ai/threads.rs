// SPDX-License-Identifier: AGPL-3.0-only

//! Web AI chat, as VSERV serves it. VPILOT keeps the threads and runs them; VSERV authenticates the
//! person and passes them on, and starts every run itself: it makes the run id and issues the run
//! token the run acts with (a new message, an `ask_user` answer, an approval resume). A cancel ends
//! that token here and stops the run in VPILOT. The run's event stream is relayed as SSE.
//!
//! Runs waiting on an approval or deploy request resume when VSERV, which keeps those, sees them
//! decided ([`sweep_waiting`]).
//!
//! With several VPILOTs a thread lives on one of them ([`crate::vpilot_affinity`], keys
//! `thread:<id>` and `run:<id>`): its calls and runs go there. The list asks every VPILOT. When a
//! thread's VPILOT is gone, its next message starts a new thread on another one (kept under the
//! same id for the person) with a note that the earlier context is not available there.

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
use crate::pilot_host::Takes;
use crate::registry::State;

fn caller(p: &Principal) -> vpilot::caller::Principal {
    vpilot::caller::Principal {
        name: p.who(),
        perms: ["view", "settings.manage"].iter().filter(|x| p.has(x)).map(|x| x.to_string()).collect(),
    }
}

fn answer(raw: Result<String, vpilot::client::CallError>) -> ApiResult<Value> {
    let raw =
        raw.map_err(|e| err(StatusCode::SERVICE_UNAVAILABLE, format!("{}: {e}", crate::ai::profiles::AI_UNAVAILABLE)))?;
    let a: vpilot::wire::Answer =
        serde_json::from_str(&raw).map_err(|e| err(StatusCode::BAD_GATEWAY, format!("bad VPILOT answer: {e}")))?;
    if a.status == 200 {
        Ok(a.body)
    } else {
        Err(err(StatusCode::from_u16(a.status).unwrap_or(StatusCode::BAD_GATEWAY), a.error))
    }
}

/// Whether a call was certainly not taken: it was not sent, or VPILOT answered that it refuses.
fn refused(sent: &Result<String, vpilot::client::CallError>) -> bool {
    use vpilot::client::CallError;
    match sent {
        Ok(raw) => serde_json::from_str::<vpilot::wire::Answer>(raw).is_ok_and(|a| a.status != 200),
        Err(e) => matches!(e, CallError::Unavailable(_) | CallError::Busy),
    }
}

fn req(c: vpilot::caller::Principal, name: &str, body: Value) -> String {
    serde_json::to_string(&vpilot::wire::Caller { caller: c, name: name.to_string(), body }).unwrap_or_default()
}

const TIMEOUT: Option<Duration> = Some(Duration::from_secs(30));

// A run that waited for one of VPILOT's run slots still has time to act with its token.
const _: () = assert!((vpilot::threads::MAX_QUEUE_WAIT.as_millis() as i64) < crate::run_token::TTL_MS);

/// A chat call to VPILOT for `p`; VPILOT's status becomes the answer's. Thread calls go to the
/// thread's VPILOT, the list to every VPILOT, a new thread to the next one (and stays there).
pub async fn forward(s: &Arc<State>, p: &Principal, m: &str, name: &str, body: Value) -> ApiResult<Value> {
    use crate::vpilot_affinity as aff;
    let pool = crate::pilot_host::pool(s).map_err(|e| err(StatusCode::SERVICE_UNAVAILABLE, e))?.clone();
    pool.ensure_local_mcp(s);
    match m {
        method::THREAD_LIST => {
            // Every VPILOT's threads; a moved thread shows under the id the person knows.
            let aliases = moved_threads(s);
            let mut all: Vec<Value> = Vec::new();
            let mut last_err = None;
            for n in pool.names() {
                match pool.call_on(&n, m, req(caller(p), name, body.clone()), TIMEOUT).await.map(answer) {
                    Some(Ok(v)) => all.extend(v["threads"].as_array().cloned().unwrap_or_default()),
                    Some(Err(e)) => last_err = Some(e),
                    None => {}
                }
            }
            if all.is_empty() {
                if let Some(e) = last_err {
                    return Err(e);
                }
            }
            for t in all.iter_mut() {
                if let Some(old) = aliases.iter().find(|(_, new)| t["id"] == new.as_str()).map(|(o, _)| o.clone()) {
                    t["id"] = json!(old);
                }
            }
            all.sort_by_key(|t| std::cmp::Reverse(t["updated_ms"].as_i64().unwrap_or(0)));
            all.truncate(50);
            Ok(json!({"threads": all}))
        }
        method::THREAD_CREATE => {
            let (raw, vp) = pool.call_pick(None, m, req(caller(p), name, body), TIMEOUT).await;
            let v = answer(raw)?;
            if let Some(id) = v["thread"]["id"].as_str() {
                aff::record(s, &format!("thread:{id}"), &vp, "", aff::THREAD_TTL_MS);
            }
            Ok(v)
        }
        method::THREAD_GET => {
            let key = format!("thread:{name}");
            match aff::get(s, &key) {
                Some((vp, alias)) => {
                    let target = if alias.is_empty() { name } else { alias.as_str() };
                    match pool.call_on(&vp, m, req(caller(p), target, body.clone()), TIMEOUT).await {
                        Some(raw) => {
                            let mut v = answer(raw)?;
                            if !alias.is_empty() {
                                v["thread"]["id"] = json!(name);
                                v["moved"] = json!(true);
                            }
                            Ok(v)
                        }
                        None => answer(pool.call(m, req(caller(p), name, body), TIMEOUT).await),
                    }
                }
                None => {
                    let r = aff::call(s, &key, aff::THREAD_TTL_MS, m, req(caller(p), name, body), TIMEOUT).await;
                    answer(r.answer)
                }
            }
        }
        method::THREAD_CANCEL => {
            let r =
                aff::call(s, &format!("run:{name}"), aff::THREAD_TTL_MS, m, req(caller(p), name, body), TIMEOUT).await;
            answer(r.answer)
        }
        _ => answer(pool.call(m, req(caller(p), name, body), TIMEOUT).await),
    }
}

/// Moved threads: (the id the person knows, its id on the VPILOT it moved to).
fn moved_threads(s: &State) -> Vec<(String, String)> {
    let db = s.store.db.lock().unwrap();
    let Ok(mut q) = db.prepare("SELECT key, alias FROM vpilot_affinity WHERE key LIKE 'thread:%' AND alias<>''") else {
        return vec![];
    };
    q.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
        .map(|it| it.flatten().map(|(k, a)| (k.trim_start_matches("thread:").to_string(), a)).collect())
        .unwrap_or_default()
}

/// The note a moved thread's next message carries, so the person and the model know.
pub const MOVED_NOTE: &str =
    "[Continued on another VPILOT: the earlier context of this conversation is not available here.]";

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
    let r = run_on_thread(s, p, m, thread_id, &run_id, body).await;
    if r.is_err() {
        crate::run_token::revoke_thread(s, &run_id);
    }
    r
}

/// Sends a run to the thread's VPILOT; when that one is gone, starts the conversation again on
/// another VPILOT as a new thread kept under the same id, and says so in the message.
async fn run_on_thread(
    s: &Arc<State>,
    p: &Principal,
    m: &str,
    thread_id: &str,
    run_id: &str,
    mut body: Value,
) -> ApiResult<Value> {
    use crate::vpilot_affinity as aff;
    let pool = crate::pilot_host::pool(s).map_err(|e| err(StatusCode::SERVICE_UNAVAILABLE, e))?.clone();
    pool.ensure_local_mcp(s);
    let key = format!("thread:{thread_id}");
    let had = aff::get(s, &key);
    // A message that names a profile changes a conversation only on a VPILOT that can run it.
    let profile = body["profile"].as_str().map(str::trim).filter(|v| !v.is_empty()).map(str::to_string);
    let not_here = |profile: &str| {
        err(
            StatusCode::CONFLICT,
            format!(
                "profile {profile} cannot run on this conversation's VPILOT; pick another profile or start a new one"
            ),
        )
    };
    if let Some((vp, alias)) = &had {
        let takes = match &profile {
            Some(profile) => pool.takes_profile(vp, profile).await,
            None => Takes::Yes,
        };
        let answered = match (takes, &profile) {
            (Takes::No, Some(profile)) => return Err(not_here(profile)),
            (Takes::Unconfirmed, Some(profile)) => {
                return Err(err(
                    StatusCode::SERVICE_UNAVAILABLE,
                    format!(
                        "this conversation's VPILOT did not confirm that it can run profile {profile}; \
                         nothing was sent, try again"
                    ),
                ))
            }
            // It takes nothing now: the conversation moves, below.
            (Takes::Away, Some(_)) => None,
            _ => {
                let target = if alias.is_empty() { thread_id } else { alias.as_str() };
                pool.call_on(vp, m, req(caller(p), target, body.clone()), TIMEOUT).await
            }
        };
        match answered {
            Some(Err(vpilot::client::CallError::Unavailable(_) | vpilot::client::CallError::Busy)) | None => {}
            Some(raw) => {
                aff::record(s, &key, vp, alias, aff::THREAD_TTL_MS);
                let v = answer(raw)?;
                aff::record(s, &format!("run:{run_id}"), vp, "", aff::THREAD_TTL_MS);
                return Ok(v);
            }
        }
    } else {
        // A thread with no record yet (made before affinity): wherever it answers, it stays.
        let r = aff::call(s, &key, aff::THREAD_TTL_MS, m, req(caller(p), thread_id, body.clone()), TIMEOUT).await;
        if !matches!(r.answer, Err(vpilot::client::CallError::Unavailable(_) | vpilot::client::CallError::Busy)) {
            let v = answer(r.answer)?;
            aff::record(s, &format!("run:{run_id}"), &r.vpilot, "", aff::THREAD_TTL_MS);
            return Ok(v);
        }
    }
    // Its VPILOT is gone: a new thread on another one, under the same id for the person.
    let from = had.map(|(v, _)| v).unwrap_or_default();
    let exclude = (!from.is_empty()).then_some(from.as_str());
    let mut carried = json!({"title": "(continued)"});
    if let Some(profile) = &profile {
        let mut elsewhere = false;
        for name in pool.names() {
            elsewhere |= name != from && pool.takes_profile(&name, profile).await == Takes::Yes;
        }
        if !elsewhere {
            return Err(not_here(profile));
        }
        carried["profile"] = json!(profile);
    }
    let (raw, vp) = pool.call_pick(exclude, method::THREAD_CREATE, req(caller(p), "", carried), TIMEOUT).await;
    let created = answer(raw)?;
    let new_id = created["thread"]["id"].as_str().unwrap_or("").to_string();
    if new_id.is_empty() {
        return Err(err(StatusCode::BAD_GATEWAY, "the other VPILOT made no thread"));
    }
    if let Some(t) = body.get("text").and_then(Value::as_str).map(str::to_string) {
        body["text"] = json!(format!("{MOVED_NOTE}\n\n{t}"));
    }
    let sent = pool
        .call_on(&vp, m, req(caller(p), &new_id, body), TIMEOUT)
        .await
        .unwrap_or_else(|| Err(vpilot::client::CallError::Unavailable("the VPILOT left the pool".into())));
    // Refused for certain: the conversation stays where it was, and the thread made for it holds
    // nothing. Without such an answer it may have been taken, so it is neither sent again nor
    // dropped.
    if refused(&sent) {
        let drop = req(caller(p), &new_id, Value::Null);
        if let Some(Err(e)) = pool.call_on(&vp, method::THREAD_DISCARD, drop, TIMEOUT).await {
            tracing::warn!(target: "pilot", vpilot = %vp, thread = %new_id, error = %e, "empty thread left behind");
        }
    }
    let mut v = answer(sent)?;
    aff::record(s, &key, &vp, &new_id, aff::THREAD_TTL_MS);
    aff::record(s, &format!("run:{run_id}"), &vp, "", aff::THREAD_TTL_MS);
    aff::moved(s, &key, if from.is_empty() { "?" } else { &from }, &vp);
    v["moved"] = json!(true);
    v["note"] = json!(MOVED_NOTE);
    Ok(v)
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
    let body = serde_json::to_string(&req).unwrap_or_default();
    let events = match crate::vpilot_affinity::get(s, &format!("run:{run_id}")) {
        Some((vp, _)) => match pool.stream_on(&vp, method::THREAD_EVENTS, body.clone()).await {
            Some(r) => r,
            None => pool.stream(method::THREAD_EVENTS, body).await,
        },
        None => pool.stream(method::THREAD_EVENTS, body).await,
    };
    let events = events.map_err(|e| match e {
        vpilot::client::CallError::Failed { code: tonic::Code::NotFound, message } => {
            err(StatusCode::NOT_FOUND, message)
        }
        vpilot::client::CallError::Failed { code: tonic::Code::PermissionDenied, message } => {
            err(StatusCode::FORBIDDEN, message)
        }
        other => err(StatusCode::SERVICE_UNAVAILABLE, other.to_string()),
    })?;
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
    let mut resumed = 0;
    // Each VPILOT's waiting runs, resumed on the VPILOT that keeps them.
    for vp in pool.names() {
        let Some(Ok(raw)) = pool.call_on(&vp, method::THREAD_WAITING, "{}".into(), Some(Duration::from_secs(10))).await
        else {
            continue;
        };
        let waiting: Vec<vpilot::threads::WaitingRun> = serde_json::from_str(&raw).unwrap_or_default();
        resumed += resume_waiting(&s, &pool, &vp, waiting).await;
    }
    resumed
}

async fn resume_waiting(
    s: &Arc<State>,
    pool: &Arc<crate::pilot_host::Pool>,
    vp: &str,
    waiting: Vec<vpilot::threads::WaitingRun>,
) -> usize {
    let now = now_ms();
    let timeout_ms = (crate::ai::ask_wait_timeout_hours(s) as i64).saturating_mul(3_600_000);
    let call = |m: &'static str, name: String, body: Value| {
        let pool = pool.clone();
        let vp = vp.to_string();
        async move {
            let req = vpilot::wire::Caller { caller: vpilot::caller::Principal::system(), name, body };
            pool.call_on(&vp, m, serde_json::to_string(&req).unwrap_or_default(), Some(Duration::from_secs(30)))
                .await
                .unwrap_or_else(|| Err(vpilot::client::CallError::Unavailable("left the pool".into())))
        }
    };
    let mut resumed = 0;
    for w in waiting {
        let Some(outcome) = crate::ask::wait_outcome(s, &w.waiting_ref) else {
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
            s,
            crate::run_token::RunRef::Thread { run_id: &run_id, owner: &w.owner },
            crate::run_token::TTL_MS,
        ) else {
            continue;
        };
        let body = json!({"outcome": outcome, "run_id": run_id, "token": token, "actor": w.owner,
                          "prompt_id": crate::ai::harness::INTERACTIVE.prompt_id});
        match call(method::THREAD_RESUME, w.run_id, body).await {
            Ok(raw) if serde_json::from_str::<vpilot::wire::Answer>(&raw).is_ok_and(|a| a.status == 200) => {
                crate::vpilot_affinity::record(
                    s,
                    &format!("run:{run_id}"),
                    vp,
                    "",
                    crate::vpilot_affinity::THREAD_TTL_MS,
                );
                resumed += 1
            }
            _ => crate::run_token::revoke_thread(s, &run_id),
        }
    }
    resumed
}

#[cfg(test)]
mod tests {
    use super::*;
    use vpilot::client::CallError;

    /// Only a call that was not sent, or that VPILOT answered with a refusal, is certainly not
    /// taken: anything else may be at work.
    #[test]
    fn only_an_unsent_or_refused_call_is_certainly_not_taken() {
        let answered = |status| {
            let a = vpilot::wire::Answer { status, body: Value::Null, error: String::new() };
            Ok(serde_json::to_string(&a).unwrap())
        };
        let failed = CallError::Failed { code: tonic::Code::Internal, message: String::new() };
        for sent in [answered(400), answered(409), Err(CallError::Unavailable(String::new())), Err(CallError::Busy)] {
            assert!(refused(&sent), "{sent:?}");
        }
        for sent in [answered(200), Ok("{".into()), Err(CallError::Lost(String::new())), Err(failed)] {
            assert!(!refused(&sent), "{sent:?}");
        }
    }
}
