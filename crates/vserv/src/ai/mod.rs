// SPDX-License-Identifier: AGPL-3.0-only

//! `vserv` AI integration layer. Model calls, keys, profiles, routes and budgets are VPILOT's
//! (crates/vpilot): [`chat`], [`chat_stream`] and [`complete`] send the call over the pilot API, and
//! [`profiles`] holds VSERV's admin switch plus the cached summary of VPILOT's settings. Prompts,
//! the context card, Web AI chat threads and traces are still kept here.

pub mod book_ai;
pub mod bridge;
pub mod budget;
pub mod context;
pub mod profiles;
pub mod prompt_store;
pub mod routes;
pub mod stream;
pub mod thread_store;
pub mod trace_store;

use std::sync::Arc;

use serde_json::Value;
use tokio_stream::StreamExt;
use virca_proto::pilot::method;
use vpilot::wire::{ChatEvent, ChatResult, CompleteResult};

#[allow(unused_imports)]
pub use virca_ai::{
    builtin_prices_per_1m, compute_cost_micros, estimate_input_tokens, https_or_loopback, is_loopback, micros_to_usd,
    strip_fence, usd_to_micros, CanonicalMsg, ChatResponse, LlmError, Provider, ProviderRequest, StopReason, ToolCall,
    ToolDef, ToolResult, Usage, DEFAULT_BASE_URL, DEFAULT_MODEL,
};

#[allow(unused_imports)]
pub use book_ai::answer;
#[allow(unused_imports)]
pub use budget::{daily_budget_status, usage_for_ref};
#[allow(unused_imports)]
pub use profiles::{
    ask_max_cost_micros, ask_max_tokens, ask_max_turns, ask_wait_timeout_hours, configured, max_calls_per_run,
    max_tool_output_bytes, model, provider,
};
pub use routes::routes;

use crate::registry::State;

#[derive(Debug, Clone)]
pub struct ChatRequest {
    pub system: String,
    pub messages: Vec<CanonicalMsg>,
    pub tools: Vec<ToolDef>,
    pub max_tokens: u64,
    pub json_schema: Option<Value>,
    pub consumer: String,
    pub ref_id: String,
    pub requester: String,
    pub task: Option<String>,
    /// Caller-chosen `ai_profile` name; wins over `tier` and the task route.
    pub profile: Option<String>,
    /// Caller-chosen `fast`/`strong` tier; wins over the task route.
    pub tier: Option<String>,
}

impl ChatRequest {
    fn wire(&self) -> String {
        serde_json::to_string(&vpilot::wire::ChatReq {
            system: self.system.clone(),
            messages: self.messages.clone(),
            tools: self.tools.clone(),
            max_tokens: self.max_tokens,
            json_schema: self.json_schema.clone(),
            consumer: self.consumer.clone(),
            ref_id: self.ref_id.clone(),
            requester: self.requester.clone(),
            task: self.task.clone(),
            profile: self.profile.clone(),
            tier: self.tier.clone(),
        })
        .unwrap_or_default()
    }
}

/// The VPILOT pool when AI may be called: the admin switch first, then a configured VPILOT.
fn pilot(s: &State) -> Result<&Arc<crate::pilot_host::Pool>, String> {
    if !profiles::ai_enabled(s) {
        return Err(profiles::AI_DISABLED.into());
    }
    crate::pilot_host::pool(s).map_err(|_| profiles::AI_UNAVAILABLE.to_string())
}

fn unavailable(e: vpilot::client::CallError) -> LlmError {
    LlmError::Transport(format!("{}: {e}", profiles::AI_UNAVAILABLE))
}

/// One model call through VPILOT (it resolves the profile, reserves and settles the budget).
pub async fn chat(s: &State, req: &ChatRequest) -> Result<ChatResponse, LlmError> {
    let pool = pilot(s).map_err(LlmError::NotConfigured)?;
    let raw = pool.call(method::CHAT, req.wire(), None).await.map_err(unavailable)?;
    match serde_json::from_str::<ChatResult>(&raw) {
        Ok(ChatResult::Ok(r)) => Ok(r),
        Ok(ChatResult::Err(e)) => Err(e),
        Err(e) => Err(LlmError::Protocol(format!("bad VPILOT answer: {e}"))),
    }
}

/// One streaming model call through VPILOT: `on_delta` gets the answer text as it arrives. A cancel
/// drops the stream, which cancels the call in VPILOT (it settles what the provider billed).
pub async fn chat_stream(
    s: &State,
    req: &ChatRequest,
    cancel: &mut tokio::sync::watch::Receiver<bool>,
    on_delta: &(dyn Fn(&str) + Send + Sync),
) -> Result<ChatResponse, LlmError> {
    let pool = pilot(s).map_err(LlmError::NotConfigured)?;
    if *cancel.borrow() {
        return Err(LlmError::Canceled);
    }
    let mut events = pool.stream(method::CHAT_STREAM, req.wire()).await.map_err(unavailable)?;
    loop {
        tokio::select! {
            changed = cancel.changed() => {
                if changed.is_err() || *cancel.borrow() {
                    return Err(LlmError::Canceled);
                }
            }
            item = events.next() => match item {
                Some(Ok(body)) => match serde_json::from_str::<ChatEvent>(&body) {
                    Ok(ChatEvent::Delta(t)) => on_delta(&t),
                    Ok(ChatEvent::Done(ChatResult::Ok(r))) => return Ok(r),
                    Ok(ChatEvent::Done(ChatResult::Err(e))) => return Err(e),
                    Err(e) => return Err(LlmError::Protocol(format!("bad VPILOT event: {e}"))),
                },
                Some(Err(e)) => return Err(LlmError::Transport(format!("VPILOT stream: {e}"))),
                None => return Err(LlmError::Transport("VPILOT stream ended before the answer".into())),
            }
        }
    }
}

/// One `ai_ask` (`kind` "ask": text) or `ai_struct` ("struct": JSON) call through VPILOT: the value
/// and its usage summary (provider, model, tokens, cost).
pub async fn complete(
    s: &State,
    kind: &str,
    prompt: &str,
    opts: &Value,
    consumer: &str,
    ref_id: &str,
    requester: &str,
) -> Result<(Value, Value), String> {
    let pool = pilot(s)?;
    let body = serde_json::to_string(&vpilot::wire::CompleteReq {
        kind: kind.into(),
        prompt: prompt.into(),
        opts: opts.clone(),
        consumer: consumer.into(),
        ref_id: ref_id.into(),
        requester: requester.into(),
    })
    .unwrap_or_default();
    let raw =
        pool.call(method::COMPLETE, body, None).await.map_err(|e| format!("{}: {e}", profiles::AI_UNAVAILABLE))?;
    match serde_json::from_str::<CompleteResult>(&raw) {
        Ok(CompleteResult::Ok { value, usage }) => Ok((value, usage)),
        Ok(CompleteResult::Err(e)) => Err(e),
        Err(e) => Err(format!("bad VPILOT answer: {e}")),
    }
}
