// SPDX-License-Identifier: AGPL-3.0-only

//! `vserv` AI integration layer. Model calls, keys, profiles, routes, budgets and every AI run are
//! VPILOT's (crates/vpilot). VSERV starts runs over the pilot API, sends book/flow `ai_ask` with
//! [`complete`], and [`profiles`] holds its admin switch plus the cached summary of VPILOT's settings. Prompts and
//! the context card are kept here; Web AI chat ([`threads`]) and run traces are VPILOT's.

pub mod assist;
pub mod book_ai;
pub mod budget;
pub mod context;
pub mod harness;
pub mod profiles;
pub mod prompt_store;
pub mod routes;
pub mod threads;
pub mod trace_store;

use std::sync::Arc;

use serde_json::Value;
use virca_proto::pilot::method;
use vpilot::wire::CompleteResult;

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
    max_tool_output_bytes,
};
pub use routes::routes;

use crate::registry::State;

/// The VPILOT pool when AI may be called: the admin switch first, then a configured VPILOT.
fn pilot(s: &State) -> Result<&Arc<crate::pilot_host::Pool>, String> {
    if !profiles::ai_enabled(s) {
        return Err(profiles::AI_DISABLED.into());
    }
    crate::pilot_host::pool(s).map_err(|_| profiles::AI_UNAVAILABLE.to_string())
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
    complete_within(s, kind, prompt, opts, consumer, ref_id, requester, None).await
}

/// As [`complete`], for a caller that stops waiting at `deadline_ms` (epoch ms): VPILOT makes no
/// attempt past it, and the call to VPILOT ends shortly after.
#[allow(clippy::too_many_arguments)]
pub async fn complete_within(
    s: &State,
    kind: &str,
    prompt: &str,
    opts: &Value,
    consumer: &str,
    ref_id: &str,
    requester: &str,
    deadline_ms: Option<i64>,
) -> Result<(Value, Value), String> {
    let pool = pilot(s)?;
    let timeout = match deadline_ms {
        None => None,
        Some(d) => {
            let left = d - virca_proto::now_ms();
            if left <= 0 {
                return Err(LlmError::DeadlineExceeded("no time left for the model call".into()).to_string());
            }
            // VPILOT answers with the deadline error at the deadline; the grace lets it arrive.
            Some(std::time::Duration::from_millis(left as u64) + virca_proto::pilot::DEADLINE_GRACE)
        }
    };
    let body = serde_json::to_string(&vpilot::wire::CompleteReq {
        kind: kind.into(),
        prompt: prompt.into(),
        opts: opts.clone(),
        consumer: consumer.into(),
        ref_id: ref_id.into(),
        requester: requester.into(),
        deadline_ms,
    })
    .unwrap_or_default();
    let raw =
        pool.call(method::COMPLETE, body, timeout).await.map_err(|e| format!("{}: {e}", profiles::AI_UNAVAILABLE))?;
    match serde_json::from_str::<CompleteResult>(&raw) {
        Ok(CompleteResult::Ok { value, usage }) => Ok((value, usage)),
        Ok(CompleteResult::Err(e)) => Err(e),
        Err(e) => Err(format!("bad VPILOT answer: {e}")),
    }
}
