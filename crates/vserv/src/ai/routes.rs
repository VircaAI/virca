// SPDX-License-Identifier: AGPL-3.0-only

//! HTTP settings API for LLM configuration (`/api/settings/llm`, `/api/settings/llm/test`,
//! `/api/settings/llm/models`).

use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::{Path, State as AxState};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use virca_ai::{compute_cost_micros, list_provider_models, send_provider, CanonicalMsg, Provider, ProviderRequest};
use virca_proto::now_ms;

use crate::ai::budget::today_usage;
use crate::ai::profiles::{
    ask_max_cost_usd, ask_max_tokens, ask_max_turns, ask_wait_timeout_hours, base_url, configured, daily_max_cost_usd,
    daily_max_tokens, daily_schedule_share_pct, effective_prices_per_1m, https_or_loopback, is_loopback,
    max_calls_per_run, max_tool_output_bytes, model, price_input_per_1m, price_output_per_1m, profile_endpoint,
    provider, same_endpoint, setting, shared_endpoint_in, shared_endpoint_snapshot, valid_model_id, ASK_MAX_COST_USD,
    ASK_MAX_TOKENS, ASK_MAX_TURNS, ASK_WAIT_TIMEOUT_HOURS, BASE_URL, DAILY_MAX_COST_USD, DAILY_MAX_TOKENS,
    DAILY_SCHEDULE_SHARE_PCT, HINT, KEY, MAX_CALLS, MAX_TOOL_OUTPUT_BYTES, MODEL, PRICE_INPUT_PER_1M,
    PRICE_OUTPUT_PER_1M, PROVIDER,
};
use crate::api::{err, ApiResult, Auth};
use crate::api_ops::Principal;
use crate::registry::State;

const TEST_HTTP_TIMEOUT_SECS: u64 = 30;
const MODELS_HTTP_TIMEOUT_SECS: u64 = 15;

fn some_option<'de, T, D>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

fn require_admin_web(p: &Principal) -> ApiResult<()> {
    p.need("settings.manage")
}

/// Settings as shown to people: never the key itself.
pub fn view(s: &State, p: &Principal) -> ApiResult<Value> {
    p.need("view")?;
    let prov = provider(s);
    let route_ready = |task: &str| crate::ai::profiles::route_status(s, task).2;
    Ok(json!({
        "configured": configured(s),
        "shared_configured": crate::ai::profiles::shared_configured(s),
        "schedule_read_only_configured": route_ready("schedule_readonly"),
        "schedule_propose_configured": route_ready("schedule_propose"),
        "provider": prov.as_str(),
        "key_hint": setting(s, HINT).unwrap_or_default(),
        "model": model(s),
        "base_url": base_url(s),
        "max_calls_per_run": max_calls_per_run(s),
        "ai_enabled": crate::ai::profiles::ai_enabled(s),
        "ask_configured": route_ready("ask_ticket"),
        "incident_configured": route_ready("incident_remediate"),
        "daily_max_tokens": daily_max_tokens(s),
        "daily_max_cost_usd": daily_max_cost_usd(s),
        "daily_schedule_share_pct": daily_schedule_share_pct(s),
        "ask_max_turns": ask_max_turns(s),
        "ask_max_tokens": ask_max_tokens(s),
        "ask_max_cost_usd": ask_max_cost_usd(s),
        "max_tool_output_bytes": max_tool_output_bytes(s),
        "price_input_per_1m": price_input_per_1m(s),
        "price_output_per_1m": price_output_per_1m(s),
        "ask_wait_timeout_hours": ask_wait_timeout_hours(s),
        "today_usage": today_usage(s),
        "provider_defaults": {
            "anthropic": {
                "model": Provider::Anthropic.default_model(),
                "base_url": Provider::Anthropic.default_base_url(),
                "models": Provider::Anthropic.suggested_models(),
            },
            "openai": {
                "model": Provider::OpenAi.default_model(),
                "base_url": Provider::OpenAi.default_base_url(),
                "models": Provider::OpenAi.suggested_models(),
            },
            "gemini": {
                "model": Provider::Gemini.default_model(),
                "base_url": Provider::Gemini.default_base_url(),
                "models": Provider::Gemini.suggested_models(),
            },
        },
        "can_edit": p.has("settings.manage"),
    }))
}

#[derive(Default, Deserialize)]
pub struct Update {
    #[serde(default)]
    pub provider: Option<String>,
    /// New key; omitted or empty keeps the current one.
    #[serde(default)]
    pub api_key: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub base_url: Option<String>,
    #[serde(default)]
    pub max_calls_per_run: Option<i64>,
    /// Admin switch for every AI entry point (`ai.enabled`).
    #[serde(default)]
    pub ai_enabled: Option<bool>,
    /// true removes the stored key (ai_* stop working unless loopback OpenAI).
    #[serde(default)]
    pub remove_key: bool,
    #[serde(default)]
    pub daily_max_tokens: Option<u64>,
    #[serde(default)]
    pub daily_max_cost_usd: Option<f64>,
    #[serde(default)]
    pub daily_schedule_share_pct: Option<u64>,
    #[serde(default)]
    pub ask_max_turns: Option<u32>,
    #[serde(default)]
    pub ask_max_tokens: Option<u64>,
    #[serde(default)]
    pub ask_max_cost_usd: Option<f64>,
    #[serde(default)]
    pub max_tool_output_bytes: Option<usize>,
    #[serde(default, deserialize_with = "some_option")]
    pub price_input_per_1m: Option<Option<f64>>,
    #[serde(default, deserialize_with = "some_option")]
    pub price_output_per_1m: Option<Option<f64>>,
    #[serde(default)]
    pub ask_wait_timeout_hours: Option<u64>,
}

pub fn update(s: &State, p: &Principal, b: &Update) -> ApiResult<Value> {
    require_admin_web(p)?;

    // Validate all inputs up front so partial updates do not occur on 400.
    let new_provider = if let Some(raw) = b.provider.as_deref().map(str::trim).filter(|v| !v.is_empty()) {
        Some(
            Provider::parse(raw)
                .ok_or_else(|| err(StatusCode::BAD_REQUEST, "provider must be anthropic, openai, or gemini"))?,
        )
    } else {
        None
    };
    if !b.remove_key {
        if let Some(k) = b.api_key.as_deref().map(str::trim).filter(|k| !k.is_empty()) {
            if k.len() < 8 || k.chars().any(char::is_whitespace) {
                return Err(err(StatusCode::BAD_REQUEST, "that does not look like an API key"));
            }
        }
    }
    if let Some(m) = b.model.as_deref().map(str::trim).filter(|m| !m.is_empty()) {
        if !valid_model_id(m) {
            return Err(err(StatusCode::BAD_REQUEST, "invalid model id"));
        }
    }
    if let Some(u) = b.base_url.as_deref().map(str::trim).filter(|u| !u.is_empty()) {
        if !https_or_loopback(u) {
            return Err(err(StatusCode::BAD_REQUEST, "base_url must be https:// (http only for localhost)"));
        }
    }
    if let Some(n) = b.max_calls_per_run {
        if !(1..=1000).contains(&n) {
            return Err(err(StatusCode::BAD_REQUEST, "max_calls_per_run must be 1-1000"));
        }
    }
    if let Some(v) = b.daily_max_cost_usd {
        if !v.is_finite() || v < 0.0 {
            return Err(err(StatusCode::BAD_REQUEST, "daily_max_cost_usd must be >= 0"));
        }
    }
    if let Some(pct) = b.daily_schedule_share_pct {
        if !(1..=100).contains(&pct) {
            return Err(err(StatusCode::BAD_REQUEST, "daily_schedule_share_pct must be 1-100"));
        }
    }
    if let Some(t) = b.ask_max_turns {
        if !(1..=100).contains(&t) {
            return Err(err(StatusCode::BAD_REQUEST, "ask_max_turns must be 1-100"));
        }
    }
    if let Some(v) = b.ask_max_cost_usd {
        if !v.is_finite() || v < 0.0 {
            return Err(err(StatusCode::BAD_REQUEST, "ask_max_cost_usd must be >= 0"));
        }
    }
    if let Some(bytes) = b.max_tool_output_bytes {
        if !(512..=262_144).contains(&bytes) {
            return Err(err(StatusCode::BAD_REQUEST, "max_tool_output_bytes must be 512-262144"));
        }
    }
    if let Some(Some(v)) = b.price_input_per_1m {
        if !v.is_finite() || v < 0.0 {
            return Err(err(StatusCode::BAD_REQUEST, "price_input_per_1m must be >= 0"));
        }
    }
    if let Some(Some(v)) = b.price_output_per_1m {
        if !v.is_finite() || v < 0.0 {
            return Err(err(StatusCode::BAD_REQUEST, "price_output_per_1m must be >= 0"));
        }
    }
    let new_key = match b.api_key.as_deref().map(str::trim).filter(|k| !k.is_empty() && !b.remove_key) {
        Some(k) => {
            let sealed = crate::secrets::seal(k).map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            let hint: String = k.chars().rev().take(4).collect::<Vec<_>>().into_iter().rev().collect();
            Some((sealed, hint))
        }
        None => None,
    };

    let who = p.who();
    let now = now_ms();
    let mut writes: Vec<(&str, String)> = Vec::new();
    let mut audits: Vec<(&str, String)> = Vec::new();
    let mut settings_changed = false;

    // Check the stored key against the stored endpoint and write every setting in one transaction
    // under the database lock, so no reader or failure ever pairs a key with another save's
    // provider or base_url.
    {
        let db = s.store.db.lock().unwrap();
        let db_err = |e: rusqlite::Error| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
        db.execute_batch("BEGIN IMMEDIATE").map_err(db_err)?;
        let res: ApiResult<()> = (|| {
            let shared = shared_endpoint_in(&db);
            // The stored key was entered for one server: moving it to another needs the key re-entered.
            let keeps_key = !b.remove_key && new_key.is_none() && shared.key_sealed.is_some();
            if let (true, Some(u)) =
                (keeps_key && new_provider.is_none_or(|n| n == shared.provider), b.base_url.as_deref())
            {
                if !same_endpoint(shared.provider, u.trim().trim_end_matches('/'), &shared.base_url) {
                    return Err(err(
                        StatusCode::BAD_REQUEST,
                        "enter a new API key or remove the stored key when changing base_url host",
                    ));
                }
            }
            let provider_changed = new_provider.is_some_and(|n| n != shared.provider);

            if let Some(prov) = new_provider {
                writes.push((PROVIDER, prov.as_str().into()));
                settings_changed = true;
            }
            if b.remove_key {
                writes.extend([(KEY, String::new()), (HINT, String::new())]);
                audits.push(("llm.key_removed", String::new()));
            } else if let Some((sealed, hint)) = &new_key {
                writes.extend([(KEY, sealed.clone()), (HINT, hint.clone())]);
                audits.push(("llm.key_set", format!("…{hint}")));
            } else if provider_changed {
                // Never carry one provider's API key over to a different provider.
                writes.extend([(KEY, String::new()), (HINT, String::new())]);
            }
            if let Some(raw_m) = b.model.as_deref() {
                writes.push((MODEL, raw_m.trim().into()));
                settings_changed = true;
            } else if provider_changed {
                writes.push((MODEL, String::new()));
            }
            if let Some(raw_u) = b.base_url.as_deref() {
                writes.push((BASE_URL, raw_u.trim().trim_end_matches('/').into()));
                settings_changed = true;
            } else if provider_changed {
                writes.push((BASE_URL, String::new()));
            }
            let mut put = |k: &'static str, v: Option<String>| {
                if let Some(v) = v {
                    writes.push((k, v));
                    settings_changed = true;
                }
            };
            put(MAX_CALLS, b.max_calls_per_run.map(|n| n.to_string()));
            if let Some(on) = b.ai_enabled {
                put(crate::ai::profiles::AI_ENABLED, Some(on.to_string()));
                audits.push(("ai.enabled", if on { "on".into() } else { "off".into() }));
            }
            put(DAILY_MAX_TOKENS, b.daily_max_tokens.map(|n| n.to_string()));
            put(DAILY_MAX_COST_USD, b.daily_max_cost_usd.map(|v| v.to_string()));
            put(DAILY_SCHEDULE_SHARE_PCT, b.daily_schedule_share_pct.map(|n| n.to_string()));
            put(ASK_MAX_TURNS, b.ask_max_turns.map(|n| n.to_string()));
            put(ASK_MAX_TOKENS, b.ask_max_tokens.map(|n| n.to_string()));
            put(ASK_MAX_COST_USD, b.ask_max_cost_usd.map(|v| v.to_string()));
            put(MAX_TOOL_OUTPUT_BYTES, b.max_tool_output_bytes.map(|n| n.to_string()));
            put(PRICE_INPUT_PER_1M, b.price_input_per_1m.map(|v| v.map(|v| v.to_string()).unwrap_or_default()));
            put(PRICE_OUTPUT_PER_1M, b.price_output_per_1m.map(|v| v.map(|v| v.to_string()).unwrap_or_default()));
            put(ASK_WAIT_TIMEOUT_HOURS, b.ask_wait_timeout_hours.map(|h| h.to_string()));

            for (k, v) in &writes {
                db.execute(
                    "INSERT INTO setting (key, value, updated_by, updated_ms) VALUES (?1,?2,?3,?4)
                     ON CONFLICT(key) DO UPDATE SET value=?2, updated_by=?3, updated_ms=?4",
                    rusqlite::params![k, v, who, now],
                )
                .map_err(db_err)?;
            }
            Ok(())
        })();
        if let Err(e) = res.and_then(|()| db.execute_batch("COMMIT").map_err(db_err)) {
            let _ = db.execute_batch("ROLLBACK");
            return Err(e);
        }
    }

    for (action, detail) in audits {
        s.store.audit(&who, action, "llm", &detail, now);
    }
    // A new profile or key may make queued requests runnable.
    crate::ask::wake();
    if settings_changed {
        s.store.audit(&who, "llm.settings", "llm", "", now);
    }
    view(s, p)
}

#[derive(Default, Deserialize)]
pub struct TestRequest {
    #[serde(default)]
    pub provider: Option<String>,
    #[serde(default)]
    pub api_key: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub base_url: Option<String>,
    /// Saved profile whose provider, base URL, model and key fill the omitted fields.
    #[serde(default)]
    pub profile: Option<String>,
}

#[derive(Default, Deserialize)]
pub struct ModelsRequest {
    #[serde(default)]
    pub provider: Option<String>,
    #[serde(default)]
    pub base_url: Option<String>,
    #[serde(default)]
    pub api_key: Option<String>,
    /// Saved profile whose provider, base URL and key fill the omitted fields.
    #[serde(default)]
    pub profile: Option<String>,
}

fn trimmed(v: &Option<String>) -> Option<&str> {
    v.as_deref().map(str::trim).filter(|v| !v.is_empty())
}

/// Provider, base URL and key a settings probe talks to, plus the model the saved profile or
/// `llm.*` settings pick for that provider (if they speak for it).
struct ProbeTarget {
    prov: Provider,
    base: String,
    key: String,
    saved_model: Option<String>,
}

/// Fills the probe fields `b` omits from the named saved profile (when it exists) or the saved
/// `llm.*` settings. A key is opened only for the provider it was stored for; nothing is persisted.
fn probe_target(
    s: &State,
    provider_raw: &Option<String>,
    base_raw: &Option<String>,
    key_raw: &Option<String>,
    profile_raw: &Option<String>,
) -> ApiResult<ProbeTarget> {
    let explicit_prov = trimmed(provider_raw)
        .map(|raw| {
            Provider::parse(raw)
                .ok_or_else(|| err(StatusCode::BAD_REQUEST, "provider must be anthropic, openai, or gemini"))
        })
        .transpose()?;
    let explicit_base = trimmed(base_raw)
        .map(|u| {
            if https_or_loopback(u) {
                Ok(u.trim_end_matches('/').to_string())
            } else {
                Err(err(StatusCode::BAD_REQUEST, "base_url must be https:// (http only for localhost)"))
            }
        })
        .transpose()?;
    let explicit_key = trimmed(key_raw)
        .map(|k| {
            if k.len() < 8 || k.chars().any(char::is_whitespace) {
                Err(err(StatusCode::BAD_REQUEST, "that does not look like an API key"))
            } else {
                Ok(k.to_string())
            }
        })
        .transpose()?;
    let open = |sealed: &str| {
        crate::secrets::open(sealed)
            .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, format!("LLM key unreadable: {e}")))
    };
    let shared = shared_endpoint_snapshot(s);
    let saved_provider = shared.provider;
    let saved_key = shared.key_sealed;
    let custom_base = explicit_base.is_some();
    const OTHER_BASE: &str = "enter an API key when testing a different base_url";

    if let Some(prof) = trimmed(profile_raw).and_then(|name| profile_endpoint(s, name)) {
        let prov = explicit_prov.unwrap_or(prof.provider);
        let same = prov == prof.provider;
        let base = explicit_base.unwrap_or_else(|| {
            if same {
                prof.base_url.clone()
            } else {
                prov.default_base_url().to_string()
            }
        });
        // An explicit base_url only reuses a stored key on the server that key was stored for.
        let fits = |stored: &str| !custom_base || same_endpoint(prov, &base, stored);
        let own_key = same && !prof.api_key_sealed.is_empty();
        let shared_key = saved_key.as_ref().filter(|_| prov == saved_provider);
        let key = if let Some(k) = explicit_key {
            k
        } else if own_key && fits(&prof.base_url) {
            open(&prof.api_key_sealed)?
        } else if let Some(sealed) = shared_key.filter(|_| same_endpoint(prov, &base, &shared.base_url)) {
            // The shared key only goes to the shared base_url's server, whatever the profile says.
            open(sealed)?
        } else if prov == Provider::OpenAi && is_loopback(&base) {
            String::new()
        } else if own_key || shared_key.is_some() {
            return Err(err(StatusCode::BAD_REQUEST, OTHER_BASE));
        } else {
            return Err(err(StatusCode::BAD_REQUEST, "enter an API key for the selected provider"));
        };
        return Ok(ProbeTarget { prov, base, key, saved_model: same.then_some(prof.model) });
    }

    let prov = explicit_prov.unwrap_or(saved_provider);
    let same = prov == saved_provider;
    let base =
        explicit_base
            .unwrap_or_else(|| if same { shared.base_url.clone() } else { prov.default_base_url().to_string() });
    let moved = custom_base && !same_endpoint(prov, &base, &shared.base_url);
    let key = if let Some(k) = explicit_key {
        k
    } else if let (true, false, Some(sealed)) = (same, moved, &saved_key) {
        open(sealed)?
    } else if prov == Provider::OpenAi && is_loopback(&base) {
        String::new()
    } else if same && saved_key.is_some() {
        return Err(err(StatusCode::BAD_REQUEST, OTHER_BASE));
    } else if same {
        return Err(err(StatusCode::BAD_REQUEST, crate::ai::profiles::AI_NOT_CONFIGURED));
    } else {
        return Err(err(StatusCode::BAD_REQUEST, "enter an API key for the selected provider"));
    };
    Ok(ProbeTarget { prov, base, key, saved_model: same.then_some(shared.model) })
}

/// Sends a minimal 1-turn probe (`max_tokens: 16`) using saved settings (or the saved `profile`)
/// optionally overridden by `b` (never persisted, never logged).
pub async fn test_connection(s: Arc<State>, p: Principal, b: TestRequest) -> ApiResult<Value> {
    require_admin_web(&p)?;

    let eff_model =
        trimmed(&b.model)
            .map(|m| {
                if valid_model_id(m) {
                    Ok(m.to_string())
                } else {
                    Err(err(StatusCode::BAD_REQUEST, "invalid model id"))
                }
            })
            .transpose()?;
    let ProbeTarget { prov, base: eff_base, key: eff_key, saved_model } =
        probe_target(&s, &b.provider, &b.base_url, &b.api_key, &b.profile)?;
    let host = audit_host(&eff_base);
    let eff_model = eff_model.or(saved_model).unwrap_or_else(|| prov.default_model().to_string());

    let probe = ProviderRequest {
        system: String::new(),
        messages: vec![CanonicalMsg::User { text: "Reply with OK.".into() }],
        tools: Vec::new(),
        max_tokens: 16,
        json_schema: None,
    };

    let (price_in, price_out) = effective_prices_per_1m(&s, prov, &eff_model, &eff_base);
    let base_for_task = eff_base.clone();
    let model_for_task = eff_model.clone();
    let start = Instant::now();
    let res = tokio::task::spawn_blocking(move || {
        send_provider(
            prov,
            &base_for_task,
            &eff_key,
            &model_for_task,
            &probe,
            Duration::from_secs(TEST_HTTP_TIMEOUT_SECS),
        )
    })
    .await
    .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, format!("test task failed: {e}")))?;
    let latency_ms = start.elapsed().as_millis() as u64;

    match res {
        Ok(mut resp) => {
            resp.usage.cost_micros = compute_cost_micros(
                prov,
                resp.usage.input_tokens,
                resp.usage.output_tokens,
                resp.usage.cache_read_tokens,
                resp.usage.cache_write_tokens,
                price_in,
                price_out,
            );
            s.store.audit(
                &p.who(),
                "llm.test",
                "llm",
                &format!("provider={} model={} host={host} ok=true latency_ms={latency_ms}", prov.as_str(), resp.model),
                now_ms(),
            );
            Ok(json!({
                "ok": true,
                "provider": prov.as_str(),
                "model": resp.model,
                "latency_ms": latency_ms,
                "reply": resp.text,
                "usage": resp.usage,
            }))
        }
        Err(e) => {
            s.store.audit(
                &p.who(),
                "llm.test",
                "llm",
                &format!("provider={} model={} host={host} ok=false", prov.as_str(), eff_model),
                now_ms(),
            );
            Err(err(StatusCode::BAD_GATEWAY, e.to_string()))
        }
    }
}

/// Lists the models the provider serves for the resolved endpoint (live, never cached or persisted).
pub async fn list_models(s: Arc<State>, p: Principal, b: ModelsRequest) -> ApiResult<Value> {
    require_admin_web(&p)?;
    let ProbeTarget { prov, base, key, .. } = probe_target(&s, &b.provider, &b.base_url, &b.api_key, &b.profile)?;
    let host = audit_host(&base);
    let res = tokio::task::spawn_blocking(move || {
        list_provider_models(prov, &base, &key, Duration::from_secs(MODELS_HTTP_TIMEOUT_SECS))
    })
    .await
    .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, format!("model list task failed: {e}")))?;
    let detail = format!("provider={} host={host} ok={}", prov.as_str(), res.is_ok());
    s.store.audit(&p.who(), "llm.models", "llm", &detail, now_ms());
    let models = res.map_err(|e| err(StatusCode::BAD_GATEWAY, e.to_string()))?;
    Ok(json!({ "provider": prov.as_str(), "models": models, "source": "live" }))
}

/// The `host[:port]` a probe talked to, for its audit entry (never the path or a key).
fn audit_host(base: &str) -> String {
    virca_ai::url_origin(base)
        .map_or_else(|| "?".into(), |o| o.split_once("://").map_or(o.clone(), |x| x.1.to_string()))
}

#[derive(Deserialize)]
pub struct OverlayUpdate {
    pub content: String,
    #[serde(default)]
    pub note: String,
}

#[derive(Deserialize)]
pub struct OverlayRevert {
    pub version: i64,
    #[serde(default)]
    pub note: String,
}

type S = AxState<Arc<State>>;

pub fn routes() -> Router<Arc<State>> {
    Router::new()
        .route(
            "/api/settings/llm",
            get(|AxState(s): S, a: Auth| async move { view(&s, &(&a).into()).map(Json) })
                .put(|AxState(s): S, a: Auth, Json(b): Json<Update>| async move { update(&s, &(&a).into(), &b).map(Json) }),
        )
        .route(
            "/api/settings/llm/test",
            post(|AxState(s): S, a: Auth, b: Option<Json<TestRequest>>| async move {
                test_connection(s, (&a).into(), b.map(|j| j.0).unwrap_or_default()).await.map(Json)
            }),
        )
        .route(
            "/api/settings/llm/models",
            post(|AxState(s): S, a: Auth, b: Option<Json<ModelsRequest>>| async move {
                list_models(s, (&a).into(), b.map(|j| j.0).unwrap_or_default()).await.map(Json)
            }),
        )
        .route(
            "/api/ai/prompts",
            get(|AxState(s): S, a: Auth| async move {
                crate::ai::prompt_store::list_prompts(&s, &(&a).into()).map(Json)
            }),
        )
        .route(
            "/api/ai/prompts/overlays/:scope",
            put(|AxState(s): S, a: Auth, Path(scope): Path<String>, Json(b): Json<OverlayUpdate>| async move {
                crate::ai::prompt_store::put_overlay(&s, &(&a).into(), &scope, &b.content, &b.note).map(Json)
            }),
        )
        .route(
            "/api/ai/prompts/overlays/:scope/history",
            get(|AxState(s): S, a: Auth, Path(scope): Path<String>| async move {
                crate::ai::prompt_store::history(&s, &(&a).into(), &scope).map(Json)
            }),
        )
        .route(
            "/api/ai/prompts/overlays/:scope/revert",
            post(|AxState(s): S, a: Auth, Path(scope): Path<String>, Json(b): Json<OverlayRevert>| async move {
                crate::ai::prompt_store::revert_overlay(&s, &(&a).into(), &scope, b.version, &b.note).map(Json)
            }),
        )
        .route(
            "/api/ai/profiles",
            get(|AxState(s): S, a: Auth| async move {
                crate::ai::profiles::list_profiles(&s, &(&a).into()).map(Json)
            }),
        )
        .route(
            "/api/ai/profiles/:name",
            put(|AxState(s): S, a: Auth, Path(name): Path<String>, Json(b): Json<crate::ai::profiles::ProfileUpsert>| async move {
                crate::ai::profiles::upsert_profile(&s, &(&a).into(), &name, &b).map(Json)
            })
            .delete(|AxState(s): S, a: Auth, Path(name): Path<String>| async move {
                crate::ai::profiles::delete_profile(&s, &(&a).into(), &name).map(Json)
            }),
        )
        .route(
            "/api/ai/routes",
            put(|AxState(s): S, a: Auth, Json(b): Json<std::collections::BTreeMap<String, String>>| async move {
                crate::ai::profiles::update_routes(&s, &(&a).into(), &b).map(Json)
            }),
        )
        .route(
            "/api/ai/threads",
            get(|AxState(s): S, a: Auth| async move {
                crate::ai::thread_store::list_threads(&s, &(&a).into()).map(Json)
            })
            .post(|AxState(s): S, a: Auth, b: Option<Json<crate::ai::thread_store::CreateThreadReq>>| async move {
                crate::ai::thread_store::create_thread(&s, &(&a).into(), &b.map(|j| j.0).unwrap_or_default()).map(Json)
            }),
        )
        .route(
            "/api/ai/threads/:id",
            get(|AxState(s): S, a: Auth, Path(id): Path<String>| async move {
                crate::ai::thread_store::get_thread(&s, &(&a).into(), &id).map(Json)
            }),
        )
        .route(
            "/api/ai/threads/:id/messages",
            post(|AxState(s): S, a: Auth, Path(id): Path<String>, Json(b): Json<crate::ai::thread_store::PostMessageReq>| async move {
                crate::ai::thread_store::post_message(s, &(&a).into(), &id, &b)
                    .map(|v| (StatusCode::ACCEPTED, Json(v)))
            }),
        )
        .route(
            "/api/ai/threads/:id/interrupt-reply",
            post(|AxState(s): S, a: Auth, Path(id): Path<String>, Json(b): Json<crate::ai::thread_store::InterruptReplyReq>| async move {
                crate::ai::thread_store::reply_interrupt(s, &(&a).into(), &id, &b)
                    .map(|v| (StatusCode::ACCEPTED, Json(v)))
            }),
        )
        .route(
            "/api/ai/runs/:id/stream",
            get(|AxState(s): S, a: Auth, Path(id): Path<String>, headers: HeaderMap| async move {
                let last_id: u64 = headers
                    .get("last-event-id")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| v.trim().parse().ok())
                    .unwrap_or(0);
                crate::ai::thread_store::stream_run(&s, &(&a).into(), &id, last_id)
            }),
        )
        .route(
            "/api/ai/runs/:id/cancel",
            post(|AxState(s): S, a: Auth, Path(id): Path<String>| async move {
                crate::ai::thread_store::cancel_run(&s, &(&a).into(), &id).map(Json)
            }),
        )
        .route(
            "/api/ai/runs/:id/trace",
            get(|AxState(s): S, a: Auth, Path(id): Path<String>| async move {
                crate::ai::trace_store::get_run_trace(&s, &(&a).into(), &id).map(Json)
            }),
        )
        .route(
            "/api/ai/runs/:id/export-eval",
            get(|AxState(s): S, a: Auth, Path(id): Path<String>| async move {
                crate::ai::trace_store::export_run_eval(&s, &(&a).into(), &id).map(Json)
            }),
        )
}
