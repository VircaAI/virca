// SPDX-License-Identifier: AGPL-3.0-only
//! AI settings as VSERV sees them. The one AI switch (`ai.enabled`) is VSERV's own setting
//! (Settings -> AI runners); everything else is VPILOT's, changed in the VPILOT console (`/pilot/`).
//! VSERV keeps a summary of VPILOT's settings
//! (`ai.info`): the switch, limits, which task routes can run, the shared provider and model, the
//! profiles.
//!
//! The summary is refreshed in the background ([`spawn_refresh`]) and right after a settings change,
//! so the many places that decide before starting AI work read it without waiting on VPILOT. With
//! the VPILOT in this process (tests) it is read fresh each time.

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use virca_ai::Provider;
use virca_proto::pilot::method;
use vpilot::wire::AiInfo;

use crate::registry::State;

/// The one "no key" reason, everywhere AI is refused for it.
pub const AI_NOT_CONFIGURED: &str = "ai not configured: an admin sets the LLM API key in VPILOT console -> AI settings";
/// The one "an admin turned AI off" reason, checked before anything contacts an AI runner.
pub const AI_DISABLED: &str = "ai disabled: AI is turned off in VIRCA (Settings -> AI runners)";
/// VSERV's setting for the one AI switch (default on).
pub const AI_ENABLED_KEY: &str = "ai.enabled";
/// VSERV cannot reach a VPILOT, so no AI work can run.
pub const AI_UNAVAILABLE: &str = "ai unavailable: VPILOT is not reachable (bin/virca.sh status vpilot)";
/// Whether AI is on in VIRCA. Every path that would call a model checks it first and refuses
/// without contacting a runner.
pub fn ai_enabled(s: &State) -> bool {
    s.store.setting(AI_ENABLED_KEY).ok().flatten().as_deref() != Some("false")
}

/// Turns all AI on or off (`ai.runners.manage`), audited as `ai.enabled`.
pub fn set_ai_enabled(s: &State, p: &crate::api_ops::Principal, on: bool) -> crate::api::ApiResult<serde_json::Value> {
    p.need("ai.runners.manage")?;
    let now = virca_proto::now_ms();
    s.store.set_setting(AI_ENABLED_KEY, if on { "true" } else { "false" }, &p.who(), now)?;
    s.store.audit(&p.who(), "ai.enabled", "", if on { "on" } else { "off" }, now);
    if on {
        crate::ask::wake();
    }
    Ok(serde_json::json!({"ai_enabled": on}))
}

/// VPILOT's AI summary now: fresh from a VPILOT in this process, else the last one fetched (None:
/// VPILOT unreachable or not configured).
pub fn info(s: &State) -> Option<AiInfo> {
    if let Ok(p) = crate::pilot_host::pool(s) {
        if let Some(i) = p.local_info() {
            return Some(i);
        }
    }
    s.ai_info.lock().unwrap().clone()
}

/// Limits and defaults while VPILOT has not answered yet: VPILOT's own defaults.
fn defaults() -> &'static AiInfo {
    static D: OnceLock<AiInfo> = OnceLock::new();
    D.get_or_init(|| vpilot::app::App::new(Arc::new(vpilot::state::State::for_test()), 1).ai_info())
}

fn with_info<T>(s: &State, f: impl Fn(&AiInfo) -> T) -> T {
    match info(s) {
        Some(i) => f(&i),
        None => f(defaults()),
    }
}

/// Fetches the summary from VPILOT (after a settings change, and every few seconds).
pub async fn refresh(s: &State) {
    let Ok(pool) = crate::pilot_host::pool(s) else {
        *s.ai_info.lock().unwrap() = None;
        return;
    };
    let got = pool
        .call(method::AI_INFO, "{}".into(), Some(Duration::from_secs(5)))
        .await
        .ok()
        .and_then(|b| serde_json::from_str::<AiInfo>(&b).ok());
    *s.ai_info.lock().unwrap() = got;
}

/// Keeps the summary fresh.
pub fn spawn_refresh(s: Arc<State>) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(10));
        loop {
            tick.tick().await;
            refresh(&s).await;
        }
    });
}

/// Whether AI may run `task` now: `AI_DISABLED` first, then `AI_UNAVAILABLE` without a VPILOT,
/// then `AI_NOT_CONFIGURED` when the task's route has no usable profile.
pub fn ai_gate(s: &State, task: &str) -> Result<(), &'static str> {
    if !ai_enabled(s) {
        return Err(AI_DISABLED);
    }
    let Some(i) = info(s) else {
        return Err(AI_UNAVAILABLE);
    };
    if !i.routes.get(task).is_some_and(|r| r.ready) {
        return Err(AI_NOT_CONFIGURED);
    }
    Ok(())
}

/// (provider, model, can run) of a task's route.
pub fn route_status(s: &State, task: &str) -> (Provider, String, bool) {
    with_info(s, |i| match i.routes.get(task) {
        Some(r) => (Provider::parse(&r.provider).unwrap_or(Provider::Anthropic), r.model.clone(), r.ready),
        None => (Provider::Anthropic, String::new(), false),
    })
}

/// A key is set for the shared provider or some profile.
pub fn configured(s: &State) -> bool {
    info(s).is_some_and(|i| i.configured)
}

pub fn max_calls_per_run(s: &State) -> i64 {
    with_info(s, |i| i.max_calls_per_run)
}

pub fn max_tool_output_bytes(s: &State) -> usize {
    with_info(s, |i| i.max_tool_output_bytes as usize)
}

pub fn ask_max_turns(s: &State) -> u32 {
    with_info(s, |i| i.ask_max_turns)
}

pub fn ask_max_tokens(s: &State) -> u64 {
    with_info(s, |i| i.ask_max_tokens)
}

pub fn ask_max_cost_micros(s: &State) -> u64 {
    with_info(s, |i| i.ask_max_cost_micros)
}

pub fn ask_wait_timeout_hours(s: &State) -> u64 {
    with_info(s, |i| i.ask_wait_timeout_hours)
}

/// Tests: profiles are VPILOT's; these write them into the VPILOT in this process.
#[cfg(test)]
pub use vpilot::ai::profiles::ProfileUpsert;

#[cfg(test)]
pub fn upsert_profile(
    s: &State,
    p: &crate::api_ops::Principal,
    name: &str,
    b: &ProfileUpsert,
) -> Result<vpilot::ai::profiles::AiProfileView, String> {
    let caller = vpilot::caller::Principal::for_test(&(), &p.who(), "admin", false);
    vpilot::ai::profiles::upsert_profile(&s.store.test_pilot, &caller, name, b).map_err(|e| e.1)
}
