// SPDX-License-Identifier: AGPL-3.0-only

//! Web AI chat, as VSERV serves it. VPILOT keeps the threads and runs them; VSERV authenticates the
//! person and passes them on, and starts every run itself: it makes the run id and issues the run
//! token the run acts with (a new message, an `ask_user` answer, an approval resume). That token ends
//! as soon as VPILOT reports the run stopped (done, failed, canceled, waiting), on a cancel, which
//! also stops the run in VPILOT, and when VSERV can no longer tell that the run is still going
//! ([`reconcile_run_tokens`]). The run's event stream is relayed as SSE.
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
use tokio::time::{timeout_at, Instant};
use tokio_stream::StreamExt;
use virca_ai::{RunEvent, SequencedRunEvent};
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

fn req(c: vpilot::caller::Principal, name: &str, body: Value) -> String {
    serde_json::to_string(&vpilot::wire::Caller { caller: c, name: name.to_string(), body }).unwrap_or_default()
}

const TIMEOUT: Option<Duration> = Some(Duration::from_secs(30));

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
            // Only the VPILOT running it can cancel it: no handing over, and the record stays.
            let body = req(caller(p), name, body);
            let raw = match aff::get(s, &format!("run:{name}")) {
                Some((vp, _)) => pool.call_on(&vp, m, body, TIMEOUT).await.unwrap_or_else(|| {
                    Err(vpilot::client::CallError::Unavailable("the run's VPILOT is not enabled".into()))
                }),
                None => pool.call(m, body, TIMEOUT).await,
            };
            answer(raw)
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
    // Claimed before its token exists, so the reconciliation leaves a run that is starting alone.
    let tended = Tended::claim(s, &run_id);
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
    match (&r, tended) {
        (Ok(_), Some(tended)) => end_token_when_stopped(s, tended),
        _ => crate::run_token::revoke_thread(s, &run_id),
    }
    r
}

/// A chat run whose token this process ends once the run stops; released when dropped.
struct Tended {
    state: Arc<State>,
    run_id: String,
}

impl Tended {
    /// None when the run is being followed already.
    fn claim(s: &Arc<State>, run_id: &str) -> Option<Self> {
        let new = s.tended_runs.lock().unwrap().insert(run_id.to_string());
        new.then(|| Tended { state: s.clone(), run_id: run_id.to_string() })
    }
}

impl Drop for Tended {
    fn drop(&mut self) {
        self.state.tended_runs.lock().unwrap().remove(&self.run_id);
    }
}

/// Follows the run's events and ends its token when it stopped, or when that cannot be told.
fn end_token_when_stopped(s: &Arc<State>, tended: Tended) {
    let s = s.clone();
    tokio::spawn(async move {
        follow_run(&s, &tended.run_id).await;
        crate::run_token::revoke_thread(&s, &tended.run_id);
    });
}

/// How often in a row the run's events may fail to open, or close without a new one, before its
/// VPILOT is asked whether the run still goes.
const STREAM_TRIES: u32 = 3;
const STREAM_RETRY: Duration = Duration::from_millis(500);
/// How long the events may take to open, or go without a new one, before the same question.
const STREAM_IDLE: Duration = if cfg!(test) { Duration::from_millis(500) } else { Duration::from_secs(120) };

/// Returns once VPILOT reports that the run stopped (done, failed, canceled, or waiting for an answer
/// or approval: the run that continues it gets its own token), or once it can no longer be confirmed
/// to run: no record of its VPILOT, or events that tell nothing new while VPILOT does not call it
/// running.
async fn follow_run(s: &Arc<State>, run_id: &str) {
    let Ok(pool) = crate::pilot_host::pool(s).cloned() else { return };
    pool.ensure_local_mcp(s);
    let Some((vp, _)) = crate::vpilot_affinity::get(s, &format!("run:{run_id}")) else { return };
    // A reconnect continues after the last event seen, so a replayed one is not progress.
    let mut last_seq = 0;
    let mut misses = 0;
    loop {
        let body = req(vpilot::caller::Principal::system(), run_id, json!({"last_id": last_seq}));
        let mut idle_at = Instant::now() + STREAM_IDLE;
        let opened = timeout_at(idle_at, pool.stream_on(&vp, method::THREAD_EVENTS, body)).await;
        if let Ok(Some(Ok(mut events))) = opened {
            while let Ok(Some(Ok(event))) = timeout_at(idle_at, events.next()).await {
                let Ok(event) = serde_json::from_str::<SequencedRunEvent>(&event) else { continue };
                if matches!(
                    event.data,
                    RunEvent::RunDone { .. } | RunEvent::RunPaused { .. } | RunEvent::RunError { .. }
                ) {
                    return;
                }
                if event.seq > last_seq {
                    last_seq = event.seq;
                    misses = 0;
                    idle_at = Instant::now() + STREAM_IDLE;
                }
            }
        }
        misses += 1;
        if misses >= STREAM_TRIES || Instant::now() >= idle_at {
            if !still_running(&pool, &vp, run_id).await {
                break;
            }
            misses = 0;
        }
        tokio::time::sleep(STREAM_RETRY).await;
    }
    tracing::warn!(target: "ai", run_id, vpilot = %vp, "cannot confirm that a chat run still runs: ending its token");
}

/// Whether the run's VPILOT says it still goes. Anything else is no confirmation: it ended, there is
/// no such run, no answer, or a VPILOT too old to say.
async fn still_running(pool: &crate::pilot_host::Pool, vpilot: &str, run_id: &str) -> bool {
    let body = req(vpilot::caller::Principal::system(), run_id, Value::Null);
    let Some(Ok(raw)) = pool.call_on(vpilot, method::THREAD_RUN_STATUS, body, TIMEOUT).await else { return false };
    serde_json::from_str::<Value>(&raw).is_ok_and(|a| matches!(a["status"].as_str(), Some("queued" | "running")))
}

/// Picks up every live chat-run token nothing follows (after a VSERV restart, or a follower that
/// ended): each one's run is checked with its VPILOT, and its token ends unless the run still runs.
/// Runs from the request loop.
pub fn reconcile_run_tokens(s: &Arc<State>) {
    for run_id in crate::run_token::live_thread_runs(s) {
        if let Some(tended) = Tended::claim(s, &run_id) {
            end_token_when_stopped(s, tended);
        }
    }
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
    if let Some((vp, alias)) = &had {
        let target = if alias.is_empty() { thread_id } else { alias.as_str() };
        match pool.call_on(vp, m, req(caller(p), target, body.clone()), TIMEOUT).await {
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
    let (raw, vp) = pool
        .call_pick(exclude, method::THREAD_CREATE, req(caller(p), "", json!({"title": "(continued)"})), TIMEOUT)
        .await;
    let created = answer(raw)?;
    let new_id = created["thread"]["id"].as_str().unwrap_or("").to_string();
    if new_id.is_empty() {
        return Err(err(StatusCode::BAD_GATEWAY, "the other VPILOT made no thread"));
    }
    aff::record(s, &key, &vp, &new_id, aff::THREAD_TTL_MS);
    aff::moved(s, &key, if from.is_empty() { "?" } else { &from }, &vp);
    if let Some(t) = body.get("text").and_then(Value::as_str).map(str::to_string) {
        body["text"] = json!(format!("{MOVED_NOTE}\n\n{t}"));
    }
    let mut v = answer(
        pool.call_on(&vp, m, req(caller(p), &new_id, body), TIMEOUT)
            .await
            .unwrap_or_else(|| Err(vpilot::client::CallError::Unavailable("the VPILOT left the pool".into()))),
    )?;
    aff::record(s, &format!("run:{run_id}"), &vp, "", aff::THREAD_TTL_MS);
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

/// Cancels a run: its token ends here (no further tool call), and VPILOT stops it. The token also
/// ends when VPILOT cannot be told, for a caller who may cancel the run (its owner, or
/// `settings.manage`).
pub async fn cancel_run(s: &Arc<State>, p: &Principal, run_id: &str) -> ApiResult<Value> {
    let v = forward(s, p, method::THREAD_CANCEL, run_id, Value::Null).await;
    if v.is_ok() || p.has("settings.manage") || crate::run_token::thread_owner(s, run_id) == Some(p.who()) {
        crate::run_token::revoke_thread(s, run_id);
    }
    v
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
        let ev: SequencedRunEvent = serde_json::from_str(&body).ok()?;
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
        let tended = Tended::claim(s, &run_id);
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
                if let Some(tended) = tended {
                    end_token_when_stopped(s, tended);
                }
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
    use crate::llm::Provider;
    use crate::run_token::{principal, RunRef};
    use crate::test_llm::{provider_text_resp, spawn_mock_llm};
    use tonic::Status;

    async fn ended(s: &State, run_id: &str) -> bool {
        for _ in 0..200 {
            if !crate::run_token::live_thread_runs(s).iter().any(|r| r == run_id) {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        false
    }

    fn chat_state() -> (Arc<State>, Principal) {
        crate::secrets::init_for_test();
        let s = Arc::new(State::for_test());
        s.store.create_user("kim", "h", "operator", 1).unwrap();
        let kim = Principal::for_test(&s, "kim", "operator", false);
        (s, kim)
    }

    fn token_for(s: &State, run_id: &str) -> String {
        crate::run_token::issue(s, RunRef::Thread { run_id, owner: "kim" }, crate::run_token::TTL_MS).unwrap()
    }

    /// A VSERV that restarted follows nothing: the token of a run still going is kept, and ends once
    /// the run does.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_reconciled_chat_token_lives_exactly_as_long_as_its_run() {
        let (s, kim) = chat_state();
        let (release, held) = std::sync::mpsc::channel::<()>();
        let (base, mock) = spawn_mock_llm(1, move |_, _, _| {
            held.recv().unwrap();
            (200, provider_text_resp(Provider::OpenAi, "done", 1, 1))
        });
        s.store.set_pilot_setting("llm.provider", "openai", "t", 1).unwrap();
        s.store.set_pilot_setting("llm.base_url", &base, "t", 1).unwrap();
        let t = forward(&s, &kim, method::THREAD_CREATE, "", json!({})).await.unwrap();
        let tid = t["thread"]["id"].as_str().unwrap();
        let token = token_for(&s, "run_restart");
        let body = json!({"text": "hi", "run_id": "run_restart", "token": token, "actor": "kim",
                          "prompt_id": crate::ai::harness::INTERACTIVE.prompt_id});
        run_on_thread(&s, &kim, method::THREAD_POST, tid, "run_restart", body).await.unwrap();

        reconcile_run_tokens(&s);
        tokio::time::sleep(STREAM_RETRY * (STREAM_TRIES + 1)).await;
        assert!(principal(&s, &token).is_ok(), "the run still runs");
        release.send(()).unwrap();
        assert!(ended(&s, "run_restart").await);
        assert!(principal(&s, &token).is_err());
        assert_eq!(mock.join().unwrap().len(), 1);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_chat_token_whose_run_cannot_be_confirmed_is_ended() {
        use crate::vpilot_affinity::{record, THREAD_TTL_MS};
        let (s, kim) = chat_state();
        let t = forward(&s, &kim, method::THREAD_CREATE, "", json!({})).await.unwrap();
        // A run its VPILOT still calls running while the events close without an end: it keeps its token.
        s.store
            .test_pilot
            .store
            .db
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO ai_run (id, thread_id, status, started_ms) VALUES ('run_silent', ?1, 'running', 1)",
                [t["thread"]["id"].as_str().unwrap()],
            )
            .unwrap();
        record(&s, "run:run_silent", "local", "", THREAD_TTL_MS);
        record(&s, "run:run_unknown", "local", "", THREAD_TTL_MS);
        record(&s, "run:run_gone", "disabled-vpilot", "", THREAD_TTL_MS);
        let runs = ["run_silent", "run_unknown", "run_gone", "run_unrecorded"];
        let tokens: Vec<String> = runs.iter().map(|r| token_for(&s, r)).collect();

        reconcile_run_tokens(&s);
        for (run, token) in runs.iter().zip(&tokens).skip(1) {
            assert!(ended(&s, run).await, "{run}");
            assert!(principal(&s, token).is_err(), "{run}");
        }
        tokio::time::sleep(STREAM_RETRY * (STREAM_TRIES + 1)).await;
        assert!(principal(&s, &tokens[0]).is_ok(), "run_silent");
    }

    /// A VPILOT whose chat-run events never say a run stopped: `run_replay` repeats its first event
    /// and closes, the others stay silent. It calls only `run_busy` running and is too old to say
    /// anything about `run_old`.
    #[derive(Default)]
    struct Mute {
        replay_asked_after: Arc<std::sync::Mutex<Vec<u64>>>,
    }

    impl vpilot::server::Handler for Mute {
        fn call<'a>(
            &'a self,
            m: &'a str,
            body: &'a str,
        ) -> futures_util::future::BoxFuture<'a, Result<String, Status>> {
            Box::pin(async move {
                let c: vpilot::wire::Caller = serde_json::from_str(body).unwrap();
                match (m, c.name.as_str()) {
                    (method::THREAD_RUN_STATUS, "run_old") => Err(Status::unimplemented("unknown pilot method")),
                    (method::THREAD_RUN_STATUS, "run_busy") => Ok(json!({"status": "running"}).to_string()),
                    (method::THREAD_RUN_STATUS, _) => Ok(json!({"status": "completed"}).to_string()),
                    _ => Err(Status::unimplemented("not faked")),
                }
            })
        }

        fn stream<'a>(
            &'a self,
            m: &'a str,
            body: &'a str,
        ) -> futures_util::future::BoxFuture<'a, Result<vpilot::server::EventStream, Status>> {
            Box::pin(async move {
                let c: vpilot::wire::Caller = serde_json::from_str(body).unwrap();
                if c.name != "run_replay" {
                    return Ok(Box::pin(tokio_stream::pending()) as vpilot::server::EventStream);
                }
                self.replay_asked_after.lock().unwrap().push(c.body["last_id"].as_u64().unwrap());
                let status = RunEvent::RunStatus {
                    run_id: c.name,
                    status: "running".into(),
                    profile: String::new(),
                    model: String::new(),
                };
                let event = serde_json::to_string(&SequencedRunEvent { seq: 1, data: status }).unwrap();
                let msg = virca_proto::pilot::pb::PilotMsg { method: m.to_string(), body: event };
                Ok(Box::pin(tokio_stream::iter([Ok(msg)])) as vpilot::server::EventStream)
            })
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_chat_token_ends_when_repeated_or_silent_events_leave_its_run_unconfirmed() {
        use crate::vpilot_affinity::{record, THREAD_TTL_MS};
        let (s, _) = chat_state();
        let mute = Mute::default();
        let asked = mute.replay_asked_after.clone();
        let (node, _stop) = crate::pilot_host::tests::serve_fake(Arc::new(mute)).await;
        s.pilot.get().unwrap().replace(vec![("mute".into(), node)]);
        let runs = ["run_replay", "run_quiet", "run_old", "run_busy"];
        let tokens: Vec<String> = runs
            .iter()
            .map(|r| {
                record(&s, &format!("run:{r}"), "mute", "", THREAD_TTL_MS);
                token_for(&s, r)
            })
            .collect();

        reconcile_run_tokens(&s);
        for (run, token) in runs.iter().zip(&tokens).take(3) {
            assert!(ended(&s, run).await, "{run}");
            assert!(principal(&s, token).is_err(), "{run}");
        }
        assert_eq!(asked.lock().unwrap()[..3], [0, 1, 1], "a reconnect continues after what it saw");
        tokio::time::sleep(STREAM_IDLE * 3).await;
        assert!(principal(&s, &tokens[3]).is_ok(), "silent but running");
    }

    #[tokio::test]
    async fn a_cancel_stays_with_the_runs_vpilot_and_never_moves_its_record() {
        use crate::vpilot_affinity::{get, record, tests::two, THREAD_TTL_MS};
        let (s, kim) = chat_state();
        two(&s);
        let pool = s.pilot.get().unwrap();
        // Its VPILOT left the pool: the other one, which does not know the run, is not asked.
        record(&s, "run:run_x", "a", "", THREAD_TTL_MS);
        let b = crate::pilot_host::Node::Local(Arc::new(vpilot::app::App::new(
            Arc::new(vpilot::state::State::for_test()),
            8,
        )));
        pool.replace(vec![("b".into(), b)]);
        let e = cancel_run(&s, &kim, "run_x").await.unwrap_err();
        assert_eq!(e.0, StatusCode::SERVICE_UNAVAILABLE, "{}", e.1);
        assert_eq!(get(&s, "run:run_x").unwrap().0, "a");
    }
}
