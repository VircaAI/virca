// SPDX-License-Identifier: AGPL-3.0-only

//! LLM configuration settings, multi-model profiles (`ai_profile`),
//! and task-based `fast`/`strong` routing.
//!
//! Existing single-provider `llm.*` settings remain 100% compatible as the implicit `default` profile.

use crate::api::StatusCode;
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use virca_ai::{billing_model, builtin_prices_per_1m, compute_cost_micros, usd_to_micros, LlmError, Provider, Usage};
use virca_proto::now_ms;

use virca_ai::url_origin;
pub use virca_ai::{https_or_loopback, is_loopback};

use crate::api::{err, ApiResult};
use crate::caller::Principal;
use crate::state::State;

pub const PROFILE_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS ai_profile (
  name             TEXT PRIMARY KEY,
  provider         TEXT NOT NULL,
  model            TEXT NOT NULL,
  base_url         TEXT NOT NULL DEFAULT '',
  api_key_sealed   TEXT NOT NULL DEFAULT '',
  key_hint         TEXT NOT NULL DEFAULT '',
  tier             TEXT NOT NULL DEFAULT 'strong',
  price_in         REAL,
  price_out        REAL,
  fallback_profile TEXT NOT NULL DEFAULT '',
  updated_by       TEXT NOT NULL DEFAULT '',
  updated_ms       INTEGER NOT NULL DEFAULT 0
);
";

pub(crate) const KEY: &str = "llm.api_key";
pub(crate) const HINT: &str = "llm.api_key.hint";
pub(crate) const PROVIDER: &str = "llm.provider";
pub(crate) const MODEL: &str = "llm.model";
pub(crate) const BASE_URL: &str = "llm.base_url";
pub(crate) const MAX_CALLS: &str = "llm.max_calls_per_run";
pub(crate) const MAX_TOOL_OUTPUT_BYTES: &str = "llm.max_tool_output_bytes";
pub(crate) const ASK_MAX_TURNS: &str = "llm.ask.max_turns";
pub(crate) const ASK_MAX_TOKENS: &str = "llm.ask.max_tokens";
pub(crate) const ASK_MAX_COST_USD: &str = "llm.ask.max_cost_usd";
pub(crate) const DAILY_MAX_TOKENS: &str = "llm.daily.max_tokens";
pub(crate) const DAILY_MAX_COST_USD: &str = "llm.daily.max_cost_usd";
pub(crate) const DAILY_SCHEDULE_SHARE_PCT: &str = "llm.daily.schedule_share_pct";
pub(crate) const PRICE_INPUT_PER_1M: &str = "llm.price_input_per_1m";
pub(crate) const PRICE_OUTPUT_PER_1M: &str = "llm.price_output_per_1m";
pub(crate) const ASK_WAIT_TIMEOUT_HOURS: &str = "ask.wait_timeout_hours";

const DEFAULT_MAX_CALLS: i64 = 20;
const DEFAULT_MAX_TOOL_OUTPUT_BYTES: usize = 8192;
const DEFAULT_ASK_MAX_TURNS: u32 = 20;
const DEFAULT_ASK_MAX_TOKENS: u64 = 150_000;
const DEFAULT_ASK_MAX_COST_USD: f64 = 0.50;
const DEFAULT_DAILY_MAX_TOKENS: u64 = 2_000_000;
const DEFAULT_DAILY_MAX_COST_USD: f64 = 10.0;
const DEFAULT_DAILY_SCHEDULE_SHARE_PCT: u64 = 50;
const DEFAULT_ASK_WAIT_TIMEOUT_HOURS: u64 = 72;

pub const KNOWN_TASKS: &[&str] = &[
    "book_ai",
    "compaction",
    "schedule",
    "incident_triage",
    "ask_interactive",
    "ask_ticket",
    "incident_remediate",
    "approval",
];

pub fn default_tier_for_task(task: &str) -> &'static str {
    match task {
        "book_ai" | "compaction" | "incident_triage" => "fast",
        _ => "strong",
    }
}

/// The one "no usable AI API profile" reason, for every AI entry point: Ask, the incident AI,
/// AI schedules, and ai_ask/ai_struct from ActionBooks (through VGENT) and ActionFlows.
pub const AI_NOT_CONFIGURED: &str = "ai not configured: an admin sets the LLM API key in VPILOT console -> AI settings";
/// Whether AI may run `task` now: `AI_NOT_CONFIGURED` when the task's route has no usable
/// profile. The one AI switch is VIRCA's (VSERV checks it before it sends any work here).
pub fn ai_gate(s: &State, task: &str) -> Result<(), &'static str> {
    if !route_status(s, task).2 {
        return Err(AI_NOT_CONFIGURED);
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize)]
pub struct AiProfileView {
    pub name: String,
    pub provider: String,
    pub model: String,
    pub base_url: String,
    pub key_hint: String,
    /// Usable now: its own key, keyless loopback OpenAI, or the inherited default key.
    pub configured: bool,
    /// No key of its own; calls borrow the default `llm.api_key` (same provider).
    pub inherits_default_key: bool,
    pub tier: String,
    pub price_in: Option<f64>,
    pub price_out: Option<f64>,
    pub fallback_profile: String,
    pub updated_by: String,
    pub updated_ms: i64,
}

#[derive(Debug, Clone)]
struct StoredProfile {
    name: String,
    provider: Provider,
    model: String,
    base_url: String,
    api_key_sealed: String,
    key_hint: String,
    tier: String,
    price_in: Option<f64>,
    price_out: Option<f64>,
    fallback_profile: String,
    updated_by: String,
    updated_ms: i64,
}

impl StoredProfile {
    fn effective_base_url(&self) -> String {
        if self.base_url.is_empty() {
            self.provider.default_base_url().to_string()
        } else {
            self.base_url.clone()
        }
    }

    fn effective_model(&self) -> String {
        if self.model.is_empty() {
            self.provider.default_model().to_string()
        } else {
            self.model.clone()
        }
    }

    fn is_configured(&self) -> bool {
        !self.api_key_sealed.is_empty()
            || (self.provider == Provider::OpenAi && is_loopback(&self.effective_base_url()))
    }

    /// Without its own key (and not keyless loopback), the profile borrows the default key of the
    /// same provider, as `materialize_profile` does, but only for the server that key was stored for.
    fn inherits_default_key(&self, s: &State) -> bool {
        if self.is_configured() {
            return false;
        }
        let shared = shared_endpoint_snapshot(s);
        self.provider == shared.provider
            && shared.key_sealed.is_some()
            && same_endpoint(self.provider, &self.effective_base_url(), &shared.base_url)
    }

    fn is_usable(&self, s: &State) -> bool {
        self.is_configured() || self.inherits_default_key(s)
    }

    fn to_view(&self, s: &State) -> AiProfileView {
        let inherits_default_key = self.inherits_default_key(s);
        AiProfileView {
            name: self.name.clone(),
            provider: self.provider.as_str().to_string(),
            model: self.effective_model(),
            base_url: self.effective_base_url(),
            key_hint: self.key_hint.clone(),
            configured: self.is_configured() || inherits_default_key,
            inherits_default_key,
            tier: self.tier.clone(),
            price_in: self.price_in,
            price_out: self.price_out,
            fallback_profile: self.fallback_profile.clone(),
            updated_by: self.updated_by.clone(),
            updated_ms: self.updated_ms,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ResolvedProfile {
    #[allow(dead_code)]
    pub name: String,
    pub provider: Provider,
    pub model: String,
    pub base_url: String,
    pub api_key: String,
    /// USD per 1M tokens set by hand; `None` takes the list price of the model being billed.
    pub price_in: Option<f64>,
    pub price_out: Option<f64>,
}

impl ResolvedProfile {
    /// Cost of `usage` on this endpoint. `answered_model` is the model the response named, empty
    /// before there is one. A loopback endpoint has no list price.
    pub fn cost_micros(&self, answered_model: &str, usage: &Usage) -> u64 {
        let model = billing_model(&self.model, answered_model);
        let (list_in, list_out) =
            if is_loopback(&self.base_url) { (0.0, 0.0) } else { builtin_prices_per_1m(self.provider, model) };
        let (price_in, price_out) = (self.price_in.unwrap_or(list_in), self.price_out.unwrap_or(list_out));
        compute_cost_micros(self.provider, model, usage, price_in, price_out)
    }
}

pub(crate) fn setting(s: &State, k: &str) -> Option<String> {
    s.store.setting(k).ok().flatten().filter(|v| !v.is_empty())
}

/// The shared default provider's settings, read together under one database lock: `update`
/// writes them in one transaction under the same lock, so a reader never pairs a key with a
/// provider or base_url from a different save.
pub(crate) struct SharedEndpoint {
    pub provider: Provider,
    pub model: String,
    pub base_url: String,
    pub key_sealed: Option<String>,
}

pub(crate) fn shared_endpoint_in(db: &rusqlite::Connection) -> SharedEndpoint {
    let get = |k: &str| {
        db.query_row("SELECT value FROM setting WHERE key=?1", [k], |r| r.get::<_, String>(0))
            .optional()
            .ok()
            .flatten()
            .filter(|v| !v.is_empty())
    };
    let provider = get(PROVIDER).and_then(|v| Provider::parse(&v)).unwrap_or(Provider::Anthropic);
    SharedEndpoint {
        provider,
        model: get(MODEL).unwrap_or_else(|| provider.default_model().into()),
        base_url: get(BASE_URL).unwrap_or_else(|| provider.default_base_url().into()),
        key_sealed: get(KEY),
    }
}

pub(crate) fn shared_endpoint_snapshot(s: &State) -> SharedEndpoint {
    shared_endpoint_in(&s.store.db.lock().unwrap())
}

pub fn provider(s: &State) -> Provider {
    setting(s, PROVIDER).and_then(|v| Provider::parse(&v)).unwrap_or(Provider::Anthropic)
}

pub fn model(s: &State) -> String {
    setting(s, MODEL).unwrap_or_else(|| provider(s).default_model().into())
}

pub fn base_url(s: &State) -> String {
    setting(s, BASE_URL).unwrap_or_else(|| provider(s).default_base_url().into())
}

/// True when `a` and `b` (empty means `prov`'s default endpoint) name the same server (scheme,
/// host, port). A stored key is only ever sent to the server it was stored for.
pub(crate) fn same_endpoint(prov: Provider, a: &str, b: &str) -> bool {
    let origin = |u: &str| url_origin(if u.trim().is_empty() { prov.default_base_url() } else { u });
    matches!((origin(a), origin(b)), (Some(x), Some(y)) if x == y)
}

pub fn configured(s: &State) -> bool {
    if setting(s, KEY).is_some() || (provider(s) == Provider::OpenAi && is_loopback(&base_url(s))) {
        return true;
    }
    load_all_profiles(s).into_iter().any(|p| p.is_configured())
}

pub fn max_calls_per_run(s: &State) -> i64 {
    setting(s, MAX_CALLS).and_then(|v| v.parse().ok()).unwrap_or(DEFAULT_MAX_CALLS)
}

pub fn max_tool_output_bytes(s: &State) -> usize {
    setting(s, MAX_TOOL_OUTPUT_BYTES)
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(DEFAULT_MAX_TOOL_OUTPUT_BYTES)
        .clamp(512, 262_144)
}

pub fn ask_max_turns(s: &State) -> u32 {
    setting(s, ASK_MAX_TURNS).and_then(|v| v.parse::<u32>().ok()).unwrap_or(DEFAULT_ASK_MAX_TURNS).clamp(1, 100)
}

pub fn ask_max_tokens(s: &State) -> u64 {
    setting(s, ASK_MAX_TOKENS).and_then(|v| v.parse::<u64>().ok()).unwrap_or(DEFAULT_ASK_MAX_TOKENS)
}

pub fn ask_max_cost_usd(s: &State) -> f64 {
    setting(s, ASK_MAX_COST_USD)
        .and_then(|v| v.parse::<f64>().ok())
        .filter(|v| v.is_finite() && *v >= 0.0)
        .unwrap_or(DEFAULT_ASK_MAX_COST_USD)
}

pub fn ask_max_cost_micros(s: &State) -> u64 {
    usd_to_micros(ask_max_cost_usd(s))
}

pub fn daily_max_tokens(s: &State) -> u64 {
    setting(s, DAILY_MAX_TOKENS).and_then(|v| v.parse::<u64>().ok()).unwrap_or(DEFAULT_DAILY_MAX_TOKENS)
}

pub fn daily_max_cost_usd(s: &State) -> f64 {
    setting(s, DAILY_MAX_COST_USD)
        .and_then(|v| v.parse::<f64>().ok())
        .filter(|v| v.is_finite() && *v >= 0.0)
        .unwrap_or(DEFAULT_DAILY_MAX_COST_USD)
}

pub fn daily_max_cost_micros(s: &State) -> u64 {
    usd_to_micros(daily_max_cost_usd(s))
}

pub fn daily_schedule_share_pct(s: &State) -> u64 {
    setting(s, DAILY_SCHEDULE_SHARE_PCT)
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(DEFAULT_DAILY_SCHEDULE_SHARE_PCT)
        .clamp(1, 100)
}

pub fn price_input_per_1m(s: &State) -> Option<f64> {
    setting(s, PRICE_INPUT_PER_1M).and_then(|v| v.parse::<f64>().ok()).filter(|v| v.is_finite() && *v >= 0.0)
}

pub fn price_output_per_1m(s: &State) -> Option<f64> {
    setting(s, PRICE_OUTPUT_PER_1M).and_then(|v| v.parse::<f64>().ok()).filter(|v| v.is_finite() && *v >= 0.0)
}

pub fn ask_wait_timeout_hours(s: &State) -> u64 {
    setting(s, ASK_WAIT_TIMEOUT_HOURS).and_then(|v| v.parse::<u64>().ok()).unwrap_or(DEFAULT_ASK_WAIT_TIMEOUT_HOURS)
}

pub(crate) fn valid_model_id(m: &str) -> bool {
    !m.is_empty()
        && !m.contains("..")
        && m.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_' | ':' | '@' | '/'))
}

fn valid_profile_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
}

fn load_profile(s: &State, name: &str) -> Option<StoredProfile> {
    let db = s.store.db.lock().unwrap();
    db.query_row(
        "SELECT name, provider, model, base_url, api_key_sealed, key_hint, tier, price_in, price_out, fallback_profile, updated_by, updated_ms
         FROM ai_profile WHERE name=?1",
        [name],
        |r| {
            let prov_str: String = r.get(1)?;
            Ok(StoredProfile {
                name: r.get(0)?,
                provider: Provider::parse(&prov_str).unwrap_or(Provider::Anthropic),
                model: r.get(2)?,
                base_url: r.get(3)?,
                api_key_sealed: r.get(4)?,
                key_hint: r.get(5)?,
                tier: r.get(6)?,
                price_in: r.get(7)?,
                price_out: r.get(8)?,
                fallback_profile: r.get(9)?,
                updated_by: r.get(10)?,
                updated_ms: r.get(11)?,
            })
        },
    )
    .optional()
    .ok()
    .flatten()
}

fn load_profile_by_tier(s: &State, tier: &str) -> Option<StoredProfile> {
    if let Some(p) = load_profile(s, tier) {
        return Some(p);
    }
    let db = s.store.db.lock().unwrap();
    db.query_row(
        "SELECT name, provider, model, base_url, api_key_sealed, key_hint, tier, price_in, price_out, fallback_profile, updated_by, updated_ms
         FROM ai_profile WHERE tier=?1 ORDER BY name LIMIT 1",
        [tier],
        |r| {
            let prov_str: String = r.get(1)?;
            Ok(StoredProfile {
                name: r.get(0)?,
                provider: Provider::parse(&prov_str).unwrap_or(Provider::Anthropic),
                model: r.get(2)?,
                base_url: r.get(3)?,
                api_key_sealed: r.get(4)?,
                key_hint: r.get(5)?,
                tier: r.get(6)?,
                price_in: r.get(7)?,
                price_out: r.get(8)?,
                fallback_profile: r.get(9)?,
                updated_by: r.get(10)?,
                updated_ms: r.get(11)?,
            })
        },
    )
    .optional()
    .ok()
    .flatten()
}

/// Names of the stored profiles (plus `default`, the shared provider).
pub fn profile_names(s: &State) -> Vec<String> {
    let mut v = vec!["default".to_string()];
    v.extend(load_all_profiles(s).into_iter().map(|p| p.name).filter(|n| n != "default"));
    v
}

fn load_all_profiles(s: &State) -> Vec<StoredProfile> {
    let db = s.store.db.lock().unwrap();
    let Ok(mut stmt) = db.prepare(
        "SELECT name, provider, model, base_url, api_key_sealed, key_hint, tier, price_in, price_out, fallback_profile, updated_by, updated_ms
         FROM ai_profile ORDER BY name",
    ) else {
        return Vec::new();
    };
    stmt.query_map([], |r| {
        let prov_str: String = r.get(1)?;
        Ok(StoredProfile {
            name: r.get(0)?,
            provider: Provider::parse(&prov_str).unwrap_or(Provider::Anthropic),
            model: r.get(2)?,
            base_url: r.get(3)?,
            api_key_sealed: r.get(4)?,
            key_hint: r.get(5)?,
            tier: r.get(6)?,
            price_in: r.get(7)?,
            price_out: r.get(8)?,
            fallback_profile: r.get(9)?,
            updated_by: r.get(10)?,
            updated_ms: r.get(11)?,
        })
    })
    .map(|it| it.flatten().collect())
    .unwrap_or_default()
}

fn materialize_profile(s: &State, prof: &StoredProfile) -> Result<ResolvedProfile, LlmError> {
    let base = prof.effective_base_url();
    let model_id = prof.effective_model();
    let api_key = if !prof.api_key_sealed.is_empty() {
        crate::secrets::open(&prof.api_key_sealed)
            .map_err(|e| LlmError::Protocol(format!("LLM profile {} key unreadable: {e}", prof.name)))?
    } else if prof.provider == Provider::OpenAi && is_loopback(&base) {
        String::new()
    } else if let Some(sealed) = Some(shared_endpoint_snapshot(s))
        .filter(|d| d.provider == prof.provider && same_endpoint(prof.provider, &base, &d.base_url))
        .and_then(|d| d.key_sealed)
    {
        crate::secrets::open(&sealed).map_err(|e| LlmError::Protocol(format!("LLM key unreadable: {e}")))?
    } else {
        return Err(LlmError::NotConfigured(format!("ai profile '{}' has no API key configured", prof.name)));
    };
    Ok(ResolvedProfile {
        name: prof.name.clone(),
        provider: prof.provider,
        model: model_id,
        base_url: base,
        api_key,
        price_in: prof.price_in,
        price_out: prof.price_out,
    })
}

fn resolve_legacy_default(s: &State) -> Result<ResolvedProfile, LlmError> {
    let SharedEndpoint { provider: prov, model: model_id, base_url: base, key_sealed } = shared_endpoint_snapshot(s);
    let key = match key_sealed {
        Some(sealed) => {
            crate::secrets::open(&sealed).map_err(|e| LlmError::Protocol(format!("LLM key unreadable: {e}")))?
        }
        None if prov == Provider::OpenAi && is_loopback(&base) => String::new(),
        None => {
            return Err(LlmError::NotConfigured(AI_NOT_CONFIGURED.into()));
        }
    };
    Ok(ResolvedProfile {
        name: "default".into(),
        provider: prov,
        model: model_id,
        base_url: base,
        api_key: key,
        price_in: price_input_per_1m(s),
        price_out: price_output_per_1m(s),
    })
}

/// The `default` row in `ai_profile`, else the legacy `llm.*` settings.
fn resolve_default(s: &State) -> Result<ResolvedProfile, LlmError> {
    match load_profile(s, "default") {
        Some(p) => materialize_profile(s, &p),
        None => resolve_legacy_default(s),
    }
}

/// Materializes `p`, or its `fallback_profile` when `p` itself cannot be used.
fn materialize_or_fallback(s: &State, p: &StoredProfile) -> Result<ResolvedProfile, LlmError> {
    let err = match materialize_profile(s, p) {
        Ok(r) => return Ok(r),
        Err(e) => e,
    };
    match p.fallback_profile.as_str() {
        "" => Err(err),
        "default" => resolve_default(s),
        fb => match load_profile(s, fb) {
            Some(fb) => materialize_profile(s, &fb),
            None => Err(err),
        },
    }
}

/// Resolves the active profile for `task` (`ai.route.<task>` -> task default tier `fast`/`strong`
/// -> `default` profile -> legacy `llm.*` settings).
pub fn resolve_profile(s: &State, task: Option<&str>) -> Result<ResolvedProfile, LlmError> {
    if let Some(t) = task {
        // 1. Explicit route setting: ai.route.<task>
        if let Some(target_name) = setting(s, &format!("ai.route.{t}")) {
            if target_name == "default" {
                return resolve_default(s);
            }
            if let Some(p) = load_profile(s, &target_name) {
                return materialize_or_fallback(s, &p);
            }
        }

        // 2. Default tier routing (fast vs strong) if a usable profile for that tier exists.
        if let Some(p) = load_profile_by_tier(s, default_tier_for_task(t)) {
            if let Ok(r) = materialize_profile(s, &p) {
                return Ok(r);
            }
        }
    }

    // 3. Explicit `default` row in `ai_profile`, else legacy `llm.*` settings.
    resolve_default(s)
}

/// Like [`resolve_profile`], but a caller-chosen profile name or `fast`/`strong` tier wins over
/// the task route (ActionBook `ai_ask(..., {profile = "..."})` / `{tier = "..."}`).
pub fn resolve_profile_override(
    s: &State,
    task: Option<&str>,
    profile_override: Option<&str>,
    tier_override: Option<&str>,
) -> Result<ResolvedProfile, LlmError> {
    if let Some(p) = profile_override.map(str::trim).filter(|p| !p.is_empty()) {
        if p == "default" {
            return resolve_default(s);
        }
        let prof = load_profile(s, p).ok_or_else(|| LlmError::NotConfigured(format!("unknown ai profile '{p}'")))?;
        return materialize_or_fallback(s, &prof);
    }
    if let Some(t) = tier_override.map(str::trim).filter(|t| !t.is_empty()) {
        if t != "fast" && t != "strong" {
            return Err(LlmError::Protocol(format!("invalid ai tier '{t}': expected 'fast' or 'strong'")));
        }
        if let Some(r) = load_profile_by_tier(s, t).and_then(|p| materialize_profile(s, &p).ok()) {
            return Ok(r);
        }
        return resolve_default(s);
    }
    resolve_profile(s, task)
}

/// Where a task call would go, without opening any key: same precedence as [`resolve_profile`].
struct RoutePreview {
    profile: String,
    provider: Provider,
    model: String,
    configured: bool,
}

impl RoutePreview {
    fn of(s: &State, p: &StoredProfile) -> Self {
        RoutePreview {
            profile: p.name.clone(),
            provider: p.provider,
            model: p.effective_model(),
            configured: p.is_usable(s),
        }
    }
}

fn preview_default(s: &State) -> RoutePreview {
    if let Some(p) = load_profile(s, "default") {
        return RoutePreview::of(s, &p);
    }
    let prov = provider(s);
    RoutePreview {
        profile: "default".into(),
        provider: prov,
        model: model(s),
        configured: setting(s, KEY).is_some() || (prov == Provider::OpenAi && is_loopback(&base_url(s))),
    }
}

fn preview_with_fallback(s: &State, p: &StoredProfile) -> RoutePreview {
    if p.is_usable(s) {
        return RoutePreview::of(s, p);
    }
    match p.fallback_profile.as_str() {
        "" => RoutePreview::of(s, p),
        "default" => preview_default(s),
        fb => load_profile(s, fb).map(|fb| RoutePreview::of(s, &fb)).unwrap_or_else(|| RoutePreview::of(s, p)),
    }
}

fn preview_route(s: &State, task: &str) -> RoutePreview {
    if let Some(target_name) = setting(s, &format!("ai.route.{task}")) {
        if target_name == "default" {
            return preview_default(s);
        }
        if let Some(p) = load_profile(s, &target_name) {
            return preview_with_fallback(s, &p);
        }
    }
    if let Some(p) = load_profile_by_tier(s, default_tier_for_task(task)).filter(|p| p.is_usable(s)) {
        return RoutePreview::of(s, &p);
    }
    preview_default(s)
}

/// Provider, model and readiness of the profile `task` calls would use now (same precedence as
/// [`resolve_profile`], fallbacks included), without opening any key.
pub fn route_status(s: &State, task: &str) -> (Provider, String, bool) {
    let r = preview_route(s, task);
    (r.provider, r.model, r.configured)
}

/// Whether the shared default provider itself (the `default` row, else the `llm.*` settings) has a
/// key or is keyless loopback OpenAI; a configured named profile does not count.
pub fn shared_configured(s: &State) -> bool {
    preview_default(s).configured
}

/// A saved profile's endpoint for the settings test/model-list probes (the key stays sealed).
pub(crate) struct ProfileEndpoint {
    pub provider: Provider,
    pub model: String,
    pub base_url: String,
    pub api_key_sealed: String,
    pub price_in: Option<f64>,
    pub price_out: Option<f64>,
}

pub(crate) fn profile_endpoint(s: &State, name: &str) -> Option<ProfileEndpoint> {
    load_profile(s, name).map(|p| ProfileEndpoint {
        provider: p.provider,
        model: p.effective_model(),
        base_url: p.effective_base_url(),
        api_key_sealed: p.api_key_sealed,
        price_in: p.price_in,
        price_out: p.price_out,
    })
}

#[derive(Default, Deserialize)]
pub struct ProfileUpsert {
    pub provider: String,
    #[serde(default)]
    pub model: String,
    #[serde(default)]
    pub base_url: String,
    #[serde(default)]
    pub api_key: Option<String>,
    #[serde(default)]
    pub remove_key: bool,
    #[serde(default)]
    pub tier: Option<String>,
    #[serde(default)]
    pub price_in: Option<f64>,
    #[serde(default)]
    pub price_out: Option<f64>,
    #[serde(default)]
    pub fallback_profile: Option<String>,
}

pub fn list_profiles(s: &State, p: &Principal) -> ApiResult<Value> {
    p.need("view")?;
    let profiles: Vec<AiProfileView> = load_all_profiles(s).iter().map(|x| x.to_view(s)).collect();
    let mut routes = serde_json::Map::new();
    for &t in KNOWN_TASKS {
        let explicit = setting(s, &format!("ai.route.{t}"));
        let eff = preview_route(s, t);
        routes.insert(
            t.to_string(),
            json!({
                "configured": explicit,
                "default_tier": default_tier_for_task(t),
                "effective_profile": eff.profile,
                "effective_provider": eff.provider.as_str(),
                "effective_model": eff.model,
                "effective_configured": eff.configured,
            }),
        );
    }
    Ok(json!({
        "profiles": profiles,
        "routes": routes,
        "can_edit": p.has("settings.manage"),
    }))
}

pub fn upsert_profile(s: &State, p: &Principal, name: &str, b: &ProfileUpsert) -> ApiResult<AiProfileView> {
    p.need("settings.manage")?;
    let name = name.trim();
    if name.eq_ignore_ascii_case("default") {
        return Err(err(StatusCode::BAD_REQUEST, "profile name 'default' is reserved for the shared default provider"));
    }
    if !valid_profile_name(name) {
        return Err(err(StatusCode::BAD_REQUEST, "profile name must be a-z, 0-9, _ or - (max 32 chars)"));
    }
    let prov = Provider::parse(&b.provider)
        .ok_or_else(|| err(StatusCode::BAD_REQUEST, "provider must be anthropic, openai, or gemini"))?;
    let model_id = b.model.trim();
    if !model_id.is_empty() && !valid_model_id(model_id) {
        return Err(err(StatusCode::BAD_REQUEST, "invalid model id"));
    }
    let base = b.base_url.trim().trim_end_matches('/');
    if !base.is_empty() && !https_or_loopback(base) {
        return Err(err(StatusCode::BAD_REQUEST, "base_url must be https:// (http only for localhost)"));
    }
    let tier = match b.tier.as_deref().map(str::trim).filter(|t| !t.is_empty()) {
        Some("fast") => "fast",
        Some("strong") | None => "strong",
        Some(_) => return Err(err(StatusCode::BAD_REQUEST, "tier must be fast or strong")),
    };
    if let Some(v) = b.price_in {
        if !v.is_finite() || v < 0.0 {
            return Err(err(StatusCode::BAD_REQUEST, "price_in must be >= 0"));
        }
    }
    if let Some(v) = b.price_out {
        if !v.is_finite() || v < 0.0 {
            return Err(err(StatusCode::BAD_REQUEST, "price_out must be >= 0"));
        }
    }

    let existing = load_profile(s, name);
    let (sealed, hint) = if b.remove_key {
        (String::new(), String::new())
    } else if let Some(k) = b.api_key.as_deref().map(str::trim).filter(|k| !k.is_empty()) {
        if k.len() < 8 || k.chars().any(char::is_whitespace) {
            return Err(err(StatusCode::BAD_REQUEST, "that does not look like an API key"));
        }
        let sealed = crate::secrets::seal(k).map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        let hint: String = k.chars().rev().take(4).collect::<Vec<_>>().into_iter().rev().collect();
        (sealed, hint)
    } else if let Some(ref ex) = existing {
        if ex.provider == prov {
            if !ex.api_key_sealed.is_empty() && !same_endpoint(prov, base, &ex.base_url) {
                return Err(err(
                    StatusCode::BAD_REQUEST,
                    "enter a new API key or remove the stored key when changing base_url host",
                ));
            }
            (ex.api_key_sealed.clone(), ex.key_hint.clone())
        } else {
            (String::new(), String::new())
        }
    } else {
        (String::new(), String::new())
    };

    let fallback = b.fallback_profile.as_deref().unwrap_or("").trim().to_string();
    if fallback == name {
        return Err(err(StatusCode::BAD_REQUEST, "fallback_profile cannot reference itself"));
    }
    if !fallback.is_empty() && fallback != "default" && load_profile(s, &fallback).is_none() {
        return Err(err(StatusCode::BAD_REQUEST, "unknown fallback profile"));
    }
    let now = now_ms();
    let by = p.who();
    {
        let db = s.store.db.lock().unwrap();
        db.execute(
            "INSERT INTO ai_profile (name, provider, model, base_url, api_key_sealed, key_hint, tier, price_in, price_out, fallback_profile, updated_by, updated_ms)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)
             ON CONFLICT(name) DO UPDATE SET
               provider=?2, model=?3, base_url=?4, api_key_sealed=?5, key_hint=?6, tier=?7,
               price_in=?8, price_out=?9, fallback_profile=?10, updated_by=?11, updated_ms=?12",
            params![name, prov.as_str(), model_id, base, sealed, hint, tier, b.price_in, b.price_out, fallback, by, now],
        )
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    }
    let after = load_profile(s, name).expect("just upserted");
    let (old, new) = profile_diff(existing.as_ref(), &after);
    if existing.is_none() || !new.is_empty() {
        s.store.audit_change(
            &by,
            "ai.profile.upsert",
            name,
            &format!("{}:{tier}", prov.as_str()),
            existing.as_ref().map(|_| old.as_str()),
            &new,
            false,
            now,
        );
    }
    Ok(after.to_view(s))
}

/// A profile change as old -> new of the fields that changed; its key only as "changed".
fn profile_diff(before: Option<&StoredProfile>, after: &StoredProfile) -> (String, String) {
    let price = |v: Option<f64>| v.map(|v| v.to_string()).unwrap_or_default();
    let fields = |p: &StoredProfile| {
        vec![
            ("provider", p.provider.as_str().to_string()),
            ("model", p.model.clone()),
            ("base_url", p.base_url.clone()),
            ("tier", p.tier.clone()),
            ("price_in", price(p.price_in)),
            ("price_out", price(p.price_out)),
            ("fallback", p.fallback_profile.clone()),
        ]
    };
    let Some(b) = before else {
        let mut new: Vec<String> =
            fields(after).into_iter().filter(|(_, v)| !v.is_empty()).map(|(k, v)| format!("{k}={v}")).collect();
        if !after.api_key_sealed.is_empty() {
            new.push("api key set".into());
        }
        return (String::new(), new.join(" · "));
    };
    let pairs: Vec<(&str, String, String)> =
        fields(b).into_iter().zip(fields(after)).map(|((k, o), (_, n))| (k, o, n)).collect();
    let (mut old, mut new) = virca_proto::change::field_diff(&pairs);
    if b.api_key_sealed != after.api_key_sealed {
        let sep = |s: &mut String| {
            if !s.is_empty() {
                s.push_str(" · ");
            }
        };
        sep(&mut old);
        old.push_str("api key");
        sep(&mut new);
        new.push_str(if after.api_key_sealed.is_empty() { "api key removed" } else { "api key changed" });
    }
    (old, new)
}

/// Deletes a profile and the task routes and fallbacks that named it. `default` references stay:
/// without the row they still resolve to the legacy `llm.*` settings.
pub fn delete_profile(s: &State, p: &Principal, name: &str) -> ApiResult<Value> {
    p.need("settings.manage")?;
    let before = load_profile(s, name);
    let ise = |e: rusqlite::Error| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    {
        let db = s.store.db.lock().unwrap();
        if db.execute("DELETE FROM ai_profile WHERE name=?1", [name]).map_err(ise)? == 0 {
            return Err(err(StatusCode::NOT_FOUND, "no such profile"));
        }
        if name != "default" {
            db.execute("UPDATE ai_profile SET fallback_profile='' WHERE fallback_profile=?1", [name]).map_err(ise)?;
        }
    }
    let now = now_ms();
    let by = p.who();
    if name != "default" {
        for &t in KNOWN_TASKS {
            let key = format!("ai.route.{t}");
            if setting(s, &key).as_deref() == Some(name) {
                s.store.set_setting(&key, "", &by, now)?;
            }
        }
    }
    let (_, was) = profile_diff(None, before.as_ref().expect("deleted a row"));
    s.store.audit_change(&by, "ai.profile.delete", name, "", Some(&was), "(removed)", false, now);
    Ok(json!({"deleted": true}))
}

pub fn update_routes(
    s: &State,
    p: &Principal,
    routes: &std::collections::BTreeMap<String, String>,
) -> ApiResult<Value> {
    p.need("settings.manage")?;
    for (task, target) in routes {
        if !KNOWN_TASKS.contains(&task.as_str()) {
            return Err(err(StatusCode::BAD_REQUEST, format!("unknown ai route task: {task}")));
        }
        let target = target.trim();
        if !target.is_empty() && target != "default" && load_profile(s, target).is_none() {
            return Err(err(StatusCode::BAD_REQUEST, format!("unknown ai profile: {target}")));
        }
    }
    let now = now_ms();
    let by = p.who();
    // Each route is a setting: the store audits each change old -> new.
    let entries: Vec<(String, String)> =
        routes.iter().map(|(task, target)| (format!("ai.route.{task}"), target.trim().to_string())).collect();
    let refs: Vec<(&str, String)> = entries.iter().map(|(k, v)| (k.as_str(), v.clone())).collect();
    s.store.set_settings(&refs, &by, now)?;
    list_profiles(s, p)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fast_and_strong_profile_routing_with_legacy_fallback() {
        crate::secrets::init_for_test();
        let s = State::for_test();
        let admin = Principal::for_test(&s, "admin", "admin", false);

        // Legacy default works when no ai_profile rows exist.
        s.store.set_setting(PROVIDER, "anthropic", "admin", 1).unwrap();
        s.store.set_setting(MODEL, "claude-sonnet-5-5", "admin", 1).unwrap();
        s.store.set_setting(KEY, &crate::secrets::seal("sk-ant-legacy-1234").unwrap(), "admin", 1).unwrap();
        let r = resolve_profile(&s, Some("book_ai")).unwrap();
        assert_eq!(r.name, "default");
        assert_eq!(r.model, "claude-sonnet-5-5");

        // Register fast (Haiku) and strong (Sonnet) profiles.
        upsert_profile(
            &s,
            &admin,
            "fast",
            &ProfileUpsert {
                provider: "anthropic".into(),
                model: "claude-haiku-4-5".into(),
                api_key: Some("sk-ant-fast-9999".into()),
                tier: Some("fast".into()),
                ..Default::default()
            },
        )
        .unwrap();
        upsert_profile(
            &s,
            &admin,
            "strong",
            &ProfileUpsert {
                provider: "anthropic".into(),
                model: "claude-sonnet-5-5".into(),
                api_key: Some("sk-ant-strong-8888".into()),
                tier: Some("strong".into()),
                ..Default::default()
            },
        )
        .unwrap();

        assert_eq!(resolve_profile(&s, Some("book_ai")).unwrap().model, "claude-haiku-4-5");
        assert_eq!(resolve_profile(&s, Some("book_ai")).unwrap().model, "claude-haiku-4-5");
        assert_eq!(resolve_profile(&s, Some("ask_ticket")).unwrap().model, "claude-sonnet-5-5");
        assert_eq!(resolve_profile(&s, Some("schedule")).unwrap().model, "claude-sonnet-5-5");
        assert_eq!(resolve_profile(&s, Some("incident_remediate")).unwrap().model, "claude-sonnet-5-5");

        // Explicit route override works.
        let mut overrides = std::collections::BTreeMap::new();
        overrides.insert("book_ai".to_string(), "strong".to_string());
        update_routes(&s, &admin, &overrides).unwrap();
        assert_eq!(resolve_profile(&s, Some("book_ai")).unwrap().model, "claude-sonnet-5-5");
    }

    fn profile(provider: &str, model: &str, key: Option<&str>, tier: &str) -> ProfileUpsert {
        ProfileUpsert {
            provider: provider.into(),
            model: model.into(),
            api_key: key.map(Into::into),
            tier: Some(tier.into()),
            ..Default::default()
        }
    }

    fn with_fallback(fallback: &str, b: ProfileUpsert) -> ProfileUpsert {
        ProfileUpsert { fallback_profile: Some(fallback.into()), ..b }
    }

    #[test]
    fn list_reports_inherited_keys_and_effective_routes() {
        crate::secrets::init_for_test();
        let s = State::for_test();
        let admin = Principal::for_test(&s, "admin", "admin", false);

        // No key anywhere: routes still preview where calls would go.
        upsert_profile(&s, &admin, "fast", &profile("anthropic", "claude-haiku-5-5", None, "fast")).unwrap();
        upsert_profile(&s, &admin, "oa", &profile("openai", "gpt-5", None, "strong")).unwrap();
        let v = list_profiles(&s, &admin).unwrap();
        let fast = v["profiles"].as_array().unwrap().iter().find(|p| p["name"] == "fast").unwrap().clone();
        assert_eq!((fast["configured"].clone(), fast["inherits_default_key"].clone()), (json!(false), json!(false)));
        let r = &v["routes"]["book_ai"];
        assert_eq!(r["default_tier"], "fast");
        assert_eq!(r["effective_profile"], "default", "an unusable tier profile is skipped, as resolve_profile does");
        assert_eq!(r["effective_provider"], "anthropic");
        assert_eq!(r["effective_model"], virca_ai::DEFAULT_MODEL);
        assert_eq!(r["effective_configured"], false);

        // The default Anthropic key is inherited by same-provider profiles only.
        s.store.set_setting(KEY, &crate::secrets::seal("sk-ant-default-1111").unwrap(), "admin", 1).unwrap();
        let v = list_profiles(&s, &admin).unwrap();
        let by_name = |n: &str| v["profiles"].as_array().unwrap().iter().find(|p| p["name"] == n).unwrap().clone();
        assert_eq!(by_name("fast")["inherits_default_key"], true);
        assert_eq!(by_name("fast")["configured"], true);
        assert_eq!(by_name("oa")["inherits_default_key"], false);
        assert_eq!(by_name("oa")["configured"], false);
        let r = &v["routes"]["book_ai"];
        assert_eq!(r["effective_profile"], "fast");
        assert_eq!(r["effective_model"], "claude-haiku-5-5");
        assert_eq!(r["effective_configured"], true);
        assert_eq!(resolve_profile(&s, Some("book_ai")).unwrap().name, "fast");

        // An explicit route to an unusable profile previews that profile as not configured.
        update_routes(&s, &admin, &[("ask_ticket".to_string(), "oa".to_string())].into()).unwrap();
        let v = list_profiles(&s, &admin).unwrap();
        let r = &v["routes"]["ask_ticket"];
        assert_eq!(r["configured"], "oa");
        assert_eq!(r["effective_profile"], "oa");
        assert_eq!(r["effective_provider"], "openai");
        assert_eq!(r["effective_model"], "gpt-5");
        assert_eq!(r["effective_configured"], false);
        assert!(resolve_profile(&s, Some("ask_ticket")).is_err());

        // ...and its fallback when one is set.
        upsert_profile(&s, &admin, "oa", &with_fallback("fast", profile("openai", "gpt-5", None, "strong"))).unwrap();
        let v = list_profiles(&s, &admin).unwrap();
        assert_eq!(v["routes"]["ask_ticket"]["effective_profile"], "fast");
        assert_eq!(v["routes"]["ask_ticket"]["effective_configured"], true);
        assert_eq!(resolve_profile(&s, Some("ask_ticket")).unwrap().name, "fast");
    }

    #[test]
    fn fallback_validation_and_delete_cleanup() {
        crate::secrets::init_for_test();
        let s = State::for_test();
        let admin = Principal::for_test(&s, "admin", "admin", false);
        let fast = profile("anthropic", "claude-haiku-5-5", Some("sk-ant-fast-2222"), "fast");

        let e = upsert_profile(&s, &admin, "fast", &with_fallback("fast", profile("anthropic", "", None, "fast")))
            .unwrap_err();
        assert_eq!((e.0, e.1.as_str()), (StatusCode::BAD_REQUEST, "fallback_profile cannot reference itself"));
        let e = upsert_profile(&s, &admin, "fast", &with_fallback("nope", profile("anthropic", "", None, "fast")))
            .unwrap_err();
        assert_eq!((e.0, e.1.as_str()), (StatusCode::BAD_REQUEST, "unknown fallback profile"));
        assert!(load_profile(&s, "fast").is_none(), "a rejected upsert writes nothing");

        upsert_profile(&s, &admin, "fast", &fast).unwrap();
        let with_default_fb = with_fallback("default", profile("openai", "gpt-5", None, "strong"));
        upsert_profile(&s, &admin, "strong", &with_default_fb).unwrap();
        let with_fast_fb = with_fallback("fast", profile("gemini", "", None, "strong"));
        upsert_profile(&s, &admin, "gm", &with_fast_fb).unwrap();
        let routes = [
            ("book_ai".to_string(), "fast".to_string()),
            ("ask_ticket".to_string(), "default".to_string()),
            ("compaction".to_string(), "gm".to_string()),
        ];
        update_routes(&s, &admin, &routes.into()).unwrap();

        delete_profile(&s, &admin, "fast").unwrap();
        assert_eq!(setting(&s, "ai.route.book_ai"), None, "route to the deleted profile is cleared");
        assert_eq!(setting(&s, "ai.route.ask_ticket").as_deref(), Some("default"));
        assert_eq!(setting(&s, "ai.route.compaction").as_deref(), Some("gm"));
        assert_eq!(load_profile(&s, "gm").unwrap().fallback_profile, "", "fallback to the deleted profile is cleared");
        assert_eq!(load_profile(&s, "strong").unwrap().fallback_profile, "default");
        assert_eq!(delete_profile(&s, &admin, "fast").unwrap_err().0, StatusCode::NOT_FOUND);
        let viewer = Principal::for_test(&s, "vee", "viewer", false);
        assert_eq!(delete_profile(&s, &viewer, "gm").unwrap_err().0, StatusCode::FORBIDDEN);
    }

    #[test]
    fn per_call_profile_and_tier_overrides() {
        crate::secrets::init_for_test();
        let s = State::for_test();
        let admin = Principal::for_test(&s, "admin", "admin", false);
        s.store.set_setting(KEY, &crate::secrets::seal("sk-ant-default-1111").unwrap(), "admin", 1).unwrap();
        let fast = profile("anthropic", "claude-haiku-5-5", Some("sk-ant-fast-2222"), "fast");
        upsert_profile(&s, &admin, "fast", &fast).unwrap();
        upsert_profile(&s, &admin, "big", &profile("anthropic", "claude-opus-5-5", None, "strong")).unwrap();
        upsert_profile(&s, &admin, "oa", &with_fallback("fast", profile("openai", "gpt-5", None, "strong"))).unwrap();

        let r = |p: Option<&str>, t: Option<&str>| resolve_profile_override(&s, Some("book_ai"), p, t);
        assert_eq!(r(None, None).unwrap().name, "fast", "no override follows the task route");
        assert_eq!(r(None, Some("strong")).unwrap().name, "big");
        assert_eq!(r(None, Some(" fast ")).unwrap().name, "fast");
        assert_eq!(r(Some("big"), Some("fast")).unwrap().name, "big", "profile wins over tier");
        assert_eq!(r(Some("oa"), None).unwrap().name, "fast", "an unusable profile uses its fallback");
        assert_eq!(r(Some("default"), None).unwrap().model, virca_ai::DEFAULT_MODEL);
        assert_eq!(r(Some(""), Some("")).unwrap().name, "fast", "blank overrides are ignored");
        assert_eq!(r(Some("ghost"), None).unwrap_err(), LlmError::NotConfigured("unknown ai profile 'ghost'".into()));
        let e = r(None, Some("huge")).unwrap_err();
        assert_eq!(e, LlmError::Protocol("invalid ai tier 'huge': expected 'fast' or 'strong'".into()));

        // A tier without a usable profile falls back to the default.
        delete_profile(&s, &admin, "big").unwrap();
        upsert_profile(&s, &admin, "oa", &profile("openai", "gpt-5", None, "strong")).unwrap();
        assert_eq!(r(None, Some("strong")).unwrap().name, "default");
    }

    #[test]
    fn an_unpriced_alias_is_billed_at_the_answering_models_list_price() {
        let gateway = ResolvedProfile {
            name: "default".into(),
            provider: Provider::Anthropic,
            model: "production".into(),
            base_url: "https://gateway.example".into(),
            api_key: String::new(),
            price_in: None,
            price_out: None,
        };
        let usage = Usage { input_tokens: 100, output_tokens: 10, cache_read_tokens: 10_000, ..Usage::default() };
        assert_eq!(gateway.cost_micros("claude-opus-5-5", &usage), 2_600);
        assert_eq!(gateway.cost_micros("m", &usage), 3_450, "unknown answer model: the requested alias's price");
    }
}
