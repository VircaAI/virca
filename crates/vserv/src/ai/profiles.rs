// SPDX-License-Identifier: AGPL-3.0-only
//! AI settings as VSERV sees them. The one AI switch (`ai.enabled`) is VSERV's own setting
//! (Settings -> VPILOT instances); everything else is VPILOT's, changed in the VPILOT console (`/pilot/`).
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
/// The one "an admin turned AI off" reason, checked before anything contacts a VPILOT.
pub const AI_DISABLED: &str = "ai disabled: AI is turned off in VIRCA (Settings → VPILOT instances)";
/// VSERV's setting for the one AI switch (default on).
pub const AI_ENABLED_KEY: &str = "ai.enabled";
/// VSERV cannot reach a VPILOT, so no AI work can run.
pub const AI_UNAVAILABLE: &str = "ai unavailable: VPILOT is not reachable (bin/virca.sh status vpilot)";
/// Whether AI is on in VIRCA. Every path that would call a model checks it first and refuses
/// without contacting a runner.
pub fn ai_enabled(s: &State) -> bool {
    s.store.setting(AI_ENABLED_KEY).ok().flatten().as_deref() != Some("false")
}

/// Turns all AI on or off (`vpilot.manage`), audited as the setting change `ai.enabled`.
pub fn set_ai_enabled(s: &State, p: &crate::api_ops::Principal, on: bool) -> crate::api::ApiResult<serde_json::Value> {
    p.need("vpilot.manage")?;
    let now = virca_proto::now_ms();
    s.store.set_setting(AI_ENABLED_KEY, if on { "true" } else { "false" }, &p.who(), now)?;
    if on {
        crate::ask::wake();
    }
    Ok(serde_json::json!({"ai_enabled": on}))
}

/// What VSERV knows of VPILOT's AI summary. It is one value, so whatever is decided from one
/// reading of it agrees: "not answered yet" and "answered" are never seen together.
#[derive(Debug, Clone, Default)]
pub enum AiInfoState {
    /// No answer since the start, and the wait for the first one is not over.
    #[default]
    PendingInitial,
    /// The last summary VPILOT gave.
    Ready(Box<AiInfo>),
    /// Unreachable: silent for the whole first wait, or a later refresh failed.
    Unavailable,
}

/// One reading of the summary: fresh from a VPILOT in this process, else what was last fetched.
fn current(s: &State) -> AiInfoState {
    if let Ok(p) = crate::pilot_host::pool(s) {
        if let Some(i) = p.local_info() {
            return AiInfoState::Ready(Box::new(i));
        }
    }
    s.ai_info.lock().unwrap().clone()
}

/// VPILOT's AI summary now (None: VPILOT unreachable, not configured or not heard from yet).
pub fn info(s: &State) -> Option<AiInfo> {
    match current(s) {
        AiInfoState::Ready(i) => Some(*i),
        AiInfoState::PendingInitial | AiInfoState::Unavailable => None,
    }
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
    let got = match crate::pilot_host::pool(s) {
        Ok(pool) => pool
            .call(method::AI_INFO, "{}".into(), Some(Duration::from_secs(5)))
            .await
            .ok()
            .and_then(|b| serde_json::from_str::<AiInfo>(&b).ok()),
        Err(_) => None,
    };
    let mut known = s.ai_info.lock().unwrap();
    match got {
        Some(i) => *known = AiInfoState::Ready(Box::new(i)),
        // Only the background loop ends the wait for the first answer (see `look`).
        None if matches!(*known, AiInfoState::PendingInitial) => {}
        None => *known = AiInfoState::Unavailable,
    }
}

/// Refreshes a VPILOT gets for its first answer after a start before its silence counts as
/// unreachable: about a minute, as long as the request loop's own first look.
const FIRST_ANSWER_TRIES: u32 = 6;

/// Keeps the summary fresh.
pub fn spawn_refresh(s: Arc<State>) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(10));
        let mut waited = Some(0);
        loop {
            tick.tick().await;
            look(&s, &mut waited).await;
        }
    });
}

/// One look at VPILOT. `waited` counts the looks while its first answer since the start is still
/// awaited (None: the wait is over). The wait ends when VPILOT answers, or after it stayed silent
/// for [`FIRST_ANSWER_TRIES`] looks, and what waited is woken to go on or to fail.
async fn look(s: &State, waited: &mut Option<u32>) {
    refresh(s).await;
    let Some(n) = waited else { return };
    *n += 1;
    {
        let mut known = s.ai_info.lock().unwrap();
        if matches!(*known, AiInfoState::PendingInitial) {
            if *n < FIRST_ANSWER_TRIES {
                return;
            }
            *known = AiInfoState::Unavailable;
        }
    }
    *waited = None;
    crate::ask::wake_waiters();
}

/// Whether AI may run a task now, for work that can wait.
#[derive(Debug, PartialEq, Eq)]
pub enum Gate {
    Open,
    /// VPILOT has not answered since the start: queued work waits for it.
    Wait,
    Refused(&'static str),
}

/// [`AI_DISABLED`] first, then what one reading of VPILOT's summary says.
pub fn gate(s: &State, task: &str) -> Gate {
    if !ai_enabled(s) {
        return Gate::Refused(AI_DISABLED);
    }
    match current(s) {
        AiInfoState::PendingInitial => Gate::Wait,
        AiInfoState::Unavailable => Gate::Refused(AI_UNAVAILABLE),
        AiInfoState::Ready(i) if i.routes.get(task).is_some_and(|r| r.ready) => Gate::Open,
        AiInfoState::Ready(_) => Gate::Refused(AI_NOT_CONFIGURED),
    }
}

/// Whether AI may run `task` now: `AI_DISABLED` first, then `AI_UNAVAILABLE` without a VPILOT,
/// then `AI_NOT_CONFIGURED` when the task's route has no usable profile.
pub fn ai_gate(s: &State, task: &str) -> Result<(), &'static str> {
    match gate(s, task) {
        Gate::Open => Ok(()),
        Gate::Wait => Err(AI_UNAVAILABLE),
        Gate::Refused(why) => Err(why),
    }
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

/// Hours a request may wait for what it waits on; 0 (no limit) until VPILOT's first answer, as
/// the setting is not known before it.
pub fn ask_wait_timeout_hours(s: &State) -> u64 {
    match current(s) {
        AiInfoState::PendingInitial => 0,
        AiInfoState::Ready(i) => i.ask_wait_timeout_hours,
        AiInfoState::Unavailable => defaults().ask_wait_timeout_hours,
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    /// A vserv with no VPILOT in this process, which reads only what was fetched.
    fn unheard_of() -> State {
        crate::secrets::init_for_test();
        let mut s = State::for_test();
        s.pilot = Default::default();
        s.ai_info = Default::default();
        s
    }

    /// An answer whose routes can run.
    fn answer() -> AiInfoState {
        let mut i = defaults().clone();
        i.routes.values_mut().for_each(|r| r.ready = true);
        AiInfoState::Ready(Box::new(i))
    }

    #[tokio::test]
    async fn the_wait_for_vpilots_first_answer_ends_on_an_answer_or_a_long_silence_and_wakes_once() {
        let wakes = || crate::ask::WAKES.with(|n| n.get());
        // No VPILOT answers.
        let s = unheard_of();
        let (mut waited, before) = (Some(0), wakes());
        for _ in 1..FIRST_ANSWER_TRIES {
            look(&s, &mut waited).await;
            assert_eq!(gate(&s, "ask_ticket"), Gate::Wait, "a failed look does not end the wait");
        }
        assert_eq!(wakes(), before);
        look(&s, &mut waited).await;
        assert_eq!(gate(&s, "ask_ticket"), Gate::Refused(AI_UNAVAILABLE), "a long silence does");
        look(&s, &mut waited).await;
        assert_eq!((waited, wakes()), (None, before + 1));

        // An answer ends it at once.
        let mut s = State::for_test();
        s.ai_info = Default::default();
        let (mut waited, before) = (Some(0), wakes());
        look(&s, &mut waited).await;
        look(&s, &mut waited).await;
        assert!(matches!(*s.ai_info.lock().unwrap(), AiInfoState::Ready(_)));
        assert_eq!((waited, wakes()), (None, before + 1));
    }

    #[test]
    fn each_state_of_the_summary_says_whether_to_wait_run_or_fail_and_for_how_long() {
        let s = unheard_of();
        let read = || (gate(&s, "ask_ticket"), ai_gate(&s, "ask_ticket"), ask_wait_timeout_hours(&s));
        assert_eq!(read(), (Gate::Wait, Err(AI_UNAVAILABLE), 0), "no time limit before the setting is known");
        *s.ai_info.lock().unwrap() = AiInfoState::Unavailable;
        let default_hours = defaults().ask_wait_timeout_hours;
        assert!(default_hours > 0);
        assert_eq!(read(), (Gate::Refused(AI_UNAVAILABLE), Err(AI_UNAVAILABLE), default_hours));
        *s.ai_info.lock().unwrap() = answer();
        assert_eq!(read(), (Gate::Open, Ok(()), default_hours));
    }

    #[test]
    fn an_answer_arriving_while_the_gate_is_read_never_reads_as_unreachable() {
        let s = unheard_of();
        let answered = answer();
        std::thread::scope(|threads| {
            threads.spawn(|| {
                for n in 0..2_000 {
                    let next = if n % 2 == 0 { answered.clone() } else { AiInfoState::PendingInitial };
                    *s.ai_info.lock().unwrap() = next;
                }
            });
            for _ in 0..2_000 {
                let got = gate(&s, "ask_ticket");
                assert!(matches!(got, Gate::Wait | Gate::Open), "{got:?}");
            }
        });
    }
}
