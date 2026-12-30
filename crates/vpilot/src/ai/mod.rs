// SPDX-License-Identifier: AGPL-3.0-only

//! `vserv` AI integration layer: budget reservation, model profiles/settings, ActionBook `ai_*`
//! bridge, settings HTTP routes, and the canonical `chat()` entrypoint.
//!
//! Pure LLM wire codecs, pricing, compaction, and prompt framing live in `crates/virca-ai/`.

pub mod budget;
pub mod complete;
pub mod profiles;
pub mod routes;
pub mod trace_store;
pub mod usage;

use std::time::{Duration, Instant};

use serde_json::Value;
use virca_proto::now_ms;

#[allow(unused_imports)]
pub use virca_ai::{
    builtin_prices_per_1m, compute_cost_micros, estimate_input_tokens, https_or_loopback, is_loopback,
    list_provider_models, micros_to_usd, strip_fence, usd_to_micros, AttemptGate, AttemptGuard, BoxFuture, CallControl,
    CanonicalMsg, ChatResponse, LlmError, Provider, ProviderRequest, StopReason, ToolCall, ToolDef, ToolResult, Usage,
    DEFAULT_BASE_URL, DEFAULT_MODEL,
};

#[allow(unused_imports)]
pub use budget::{
    daily_budget_status, expire_stale_reservations, today_usage, usage_for_ref, BudgetLedger, Charge, PaidCall,
    RESERVATION_TTL_MS, SCHEMA,
};
#[allow(unused_imports)]
pub use complete::call_for;
#[allow(unused_imports)]
pub use profiles::{
    ask_max_cost_micros, ask_max_cost_usd, ask_max_tokens, ask_max_turns, ask_wait_timeout_hours, base_url, configured,
    daily_max_cost_micros, daily_max_cost_usd, daily_max_tokens, daily_schedule_share_pct, effective_prices_per_1m,
    max_calls_per_run, max_tool_output_bytes, model, price_input_per_1m, price_output_per_1m, provider,
};
#[allow(unused_imports)]
pub use routes::{list_models, test_connection, update, view, ModelsRequest, TestRequest, Update};

use crate::state::State;

const HTTP_TIMEOUT_SECS: u64 = 300;

/// A call from outside an agent run (`ai_ask`/`ai_struct`, an AI approver) may be one a run is
/// waiting on, so it goes ahead of run turns that arrived less than this much earlier.
const NESTED_HEAD_START: Duration = Duration::from_secs(5);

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
    /// When the caller stops waiting (epoch ms): no attempt, retry or wait for a slot passes it.
    pub deadline_ms: Option<i64>,
}

impl ChatRequest {
    pub fn as_provider_request(&self) -> ProviderRequest {
        ProviderRequest {
            system: self.system.clone(),
            messages: self.messages.clone(),
            tools: self.tools.clone(),
            max_tokens: self.max_tokens,
            json_schema: self.json_schema.clone(),
        }
    }
}

/// The deadline as a monotonic instant, an error when it has already passed.
fn deadline_at(deadline_ms: Option<i64>) -> Result<Option<Instant>, LlmError> {
    let Some(deadline_ms) = deadline_ms else { return Ok(None) };
    match u64::try_from(deadline_ms.saturating_sub(now_ms())) {
        Ok(left) if left > 0 => Ok(Instant::now().checked_add(Duration::from_millis(left))),
        _ => Err(LlmError::DeadlineExceeded("the request's deadline passed; the model was not called".into())),
    }
}

/// Around each attempt of one call: the reservation marked `in_flight`, then a model-call slot,
/// so the slot is held only around the provider I/O.
struct Gate<'a, 'c> {
    s: &'a State,
    charge: &'a Charge<'c>,
    head_start: Duration,
    deadline: Option<Instant>,
}

impl Gate<'_, '_> {
    fn wait(&self) -> Duration {
        self.deadline.map_or(Duration::from_secs(HTTP_TIMEOUT_SECS), |d| d.saturating_duration_since(Instant::now()))
    }

    fn no_slot(&self) -> LlmError {
        const WHY: &str = "VPILOT is at llm.max.concurrent: no model-call slot came free in time";
        match self.deadline {
            Some(_) => LlmError::DeadlineExceeded(WHY.into()),
            None => LlmError::Transport(WHY.into()),
        }
    }
}

/// An attempt marked as sending that got no slot, or was canceled waiting for one: nothing went
/// out, so nothing is billed.
struct Unsent<'a, 'c>(Option<&'a Charge<'c>>);

impl Drop for Unsent<'_, '_> {
    fn drop(&mut self) {
        if let Some(charge) = self.0 {
            charge.not_billed();
        }
    }
}

impl AttemptGate for Gate<'_, '_> {
    fn begin_blocking(&self) -> Result<AttemptGuard, LlmError> {
        budget::drive(self.charge.sending())?;
        let mut unsent = Unsent(Some(self.charge));
        let slot = self.s.llm_slots.acquire_blocking(self.head_start, self.wait()).ok_or_else(|| self.no_slot())?;
        unsent.0 = None;
        Ok(Box::new(slot))
    }

    fn begin<'a>(&'a self) -> BoxFuture<'a, Result<AttemptGuard, LlmError>> {
        Box::pin(async move {
            self.charge.sending().await?;
            let mut unsent = Unsent(Some(self.charge));
            let slot = tokio::time::timeout(self.wait(), self.s.llm_slots.acquire(self.head_start))
                .await
                .map_err(|_| self.no_slot())?;
            unsent.0 = None;
            Ok(Box::new(slot) as AttemptGuard)
        })
    }

    fn not_billed(&self) {
        self.charge.not_billed();
    }

    fn usage_reported(&self, complete: bool) {
        self.charge.usage_reported(complete);
    }
}

/// The reservation of one chat call: its estimated input and the most it may answer.
async fn reserve<'a>(
    s: &'a State,
    req: &ChatRequest,
    prov: Provider,
    model: &str,
    (price_in, price_out): (f64, f64),
    deadline: Option<Instant>,
) -> Result<Charge<'a>, LlmError> {
    let est_in = estimate_input_tokens(&req.system, &req.messages, &req.tools);
    let est_out = req.max_tokens.max(1);
    let call = PaidCall {
        consumer: &req.consumer,
        ref_id: &req.ref_id,
        requester: &req.requester,
        provider: prov,
        model,
        tokens: est_in.saturating_add(est_out),
        micros: compute_cost_micros(prov, est_in, est_out, 0, 0, price_in, price_out),
    };
    Charge::reserve_by(s, call, deadline).await
}

/// Sends one canonical chat request against the configured LLM provider (or routed `ai_profile`)
/// under the budget ledger. Blocking: run inside `spawn_blocking`.
pub fn chat(s: &State, req: &ChatRequest) -> Result<ChatResponse, LlmError> {
    chat_ahead(s, req, Duration::ZERO)
}

/// [`chat`], waiting for a model-call slot with `head_start`.
fn chat_ahead(s: &State, req: &ChatRequest, head_start: Duration) -> Result<ChatResponse, LlmError> {
    let deadline = deadline_at(req.deadline_ms)?;
    let r = profiles::resolve_profile_override(s, req.task.as_deref(), req.profile.as_deref(), req.tier.as_deref())?;
    let target = Target {
        provider: r.provider,
        base: r.base_url,
        key: r.api_key,
        model: r.model,
        prices: (r.price_in, r.price_out),
    };
    send_charged(s, req, &target, head_start, deadline, Duration::from_secs(HTTP_TIMEOUT_SECS))
}

/// Where one request goes and what it costs per million tokens.
pub(crate) struct Target {
    pub provider: Provider,
    pub base: String,
    pub key: String,
    pub model: String,
    pub prices: (f64, f64),
}

/// One blocking request held to the ledger: reserved, sent under a model-call slot, settled.
pub(crate) fn send_charged(
    s: &State,
    req: &ChatRequest,
    to: &Target,
    head_start: Duration,
    deadline: Option<Instant>,
    timeout: Duration,
) -> Result<ChatResponse, LlmError> {
    let charge = budget::drive(reserve(s, req, to.provider, &to.model, to.prices, deadline))?;
    let gate = Gate { s, charge: &charge, head_start, deadline };
    let control = CallControl { deadline, gate: Some(&gate) };
    let wire = req.as_provider_request();
    let res = virca_ai::send_provider_with(to.provider, &to.base, &to.key, &to.model, &wire, timeout, control);
    budget::drive(settle_call(charge, to.provider, to.prices, res))
}

/// Records what the provider billed: the answer's usage, or the usage a failed call still carries
/// (canceled or cut short after the provider answered). Without final counts from the provider
/// ([`Charge::usage_reported`]) the answer still goes to the caller, and the ledger keeps the
/// reservation as `uncertain` unless every request sent was refused.
async fn settle_call(
    charge: Charge<'_>,
    prov: Provider,
    (price_in, price_out): (f64, f64),
    mut res: Result<ChatResponse, LlmError>,
) -> Result<ChatResponse, LlmError> {
    let mut billed = match &mut res {
        Ok(resp) => Some(&mut resp.usage),
        Err(e) => e.partial_usage_mut(),
    };
    if let Some(u) = &mut billed {
        u.cost_micros = compute_cost_micros(
            prov,
            u.input_tokens,
            u.output_tokens,
            u.cache_read_tokens,
            u.cache_write_tokens,
            price_in,
            price_out,
        );
    }
    let confirmed = charge.has_usage_report();
    if let Err(e) = charge.settle(billed.map(|u| &*u).filter(|_| confirmed)).await {
        // Paid for: the answer still goes to the caller.
        tracing::error!(target: "ai", error = %e, "how an LLM call ended is not kept yet");
    }
    res
}

/// Sends one canonical chat request with async `reqwest` SSE streaming, cooperative cancellation,
/// under the budget ledger.
pub async fn chat_stream(
    s: &State,
    req: &ChatRequest,
    cancel: &mut tokio::sync::watch::Receiver<bool>,
    on_delta: &(dyn Fn(&str) + Send + Sync),
) -> Result<ChatResponse, LlmError> {
    let deadline = deadline_at(req.deadline_ms)?;
    let resolved =
        profiles::resolve_profile_override(s, req.task.as_deref(), req.profile.as_deref(), req.tier.as_deref())?;
    let prov = resolved.provider;
    let model_id = resolved.model;
    let base = resolved.base_url;
    let key = resolved.api_key;
    let prices = (resolved.price_in, resolved.price_out);

    let charge = reserve(s, req, prov, &model_id, prices, deadline).await?;
    let gate = Gate { s, charge: &charge, head_start: Duration::ZERO, deadline };
    let wire = req.as_provider_request();
    let res = virca_ai::send_provider_stream_with(
        prov,
        &base,
        &key,
        &model_id,
        &wire,
        Duration::from_secs(HTTP_TIMEOUT_SECS),
        cancel,
        on_delta,
        CallControl { deadline, gate: Some(&gate) },
    )
    .await;
    settle_call(charge, prov, prices, res).await
}

#[cfg(test)]
pub(crate) mod tests {
    use std::io::{Read, Write};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    use crate::api::StatusCode;
    use serde_json::{json, Value};
    use virca_proto::now_ms;

    use super::profiles::{
        BASE_URL, DAILY_MAX_COST_USD, DAILY_MAX_TOKENS, DAILY_SCHEDULE_SHARE_PCT, KEY, MODEL, PRICE_INPUT_PER_1M,
        PRICE_OUTPUT_PER_1M, PROVIDER,
    };
    use super::*;
    use crate::caller::Principal;

    /// A book-style call (no run reference), as an ActionBook's `ai_*` makes it.
    fn call(s: &State, kind: &str, prompt: &str, opts: &Value) -> Result<(Value, Value), String> {
        call_for(s, &complete_req(kind, prompt, opts, None))
    }

    fn complete_req(kind: &str, prompt: &str, opts: &Value, deadline_ms: Option<i64>) -> crate::wire::CompleteReq {
        crate::wire::CompleteReq {
            kind: kind.into(),
            prompt: prompt.into(),
            opts: opts.clone(),
            consumer: "book".into(),
            ref_id: String::new(),
            requester: "system".into(),
            deadline_ms,
        }
    }

    pub(crate) fn read_http_request(c: &mut std::net::TcpStream) -> String {
        let mut buf = vec![0u8; 65536];
        let mut req = String::new();
        loop {
            let n = c.read(&mut buf).unwrap();
            if n == 0 {
                break;
            }
            req.push_str(&String::from_utf8_lossy(&buf[..n]));
            if let Some(i) = req.find("\r\n\r\n") {
                let len: usize = req
                    .lines()
                    .find_map(|l| {
                        l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse().unwrap())
                    })
                    .unwrap_or(0);
                if req.len() >= i + 4 + len {
                    break;
                }
            }
        }
        req
    }

    fn fake_api(status: u16, body: &'static str) -> (String, std::thread::JoinHandle<String>) {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = format!("http://127.0.0.1:{}", l.local_addr().unwrap().port());
        let h = std::thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            let req = read_http_request(&mut c);
            let resp = format!(
                "HTTP/1.1 {status} X\r\nconnection: close\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
                body.len()
            );
            c.write_all(resp.as_bytes()).unwrap();
            req
        });
        (addr, h)
    }

    pub(crate) fn fake_api_seq(
        responses: Vec<(u16, &'static str, &'static str)>,
    ) -> (String, std::thread::JoinHandle<Vec<String>>) {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = format!("http://127.0.0.1:{}", l.local_addr().unwrap().port());
        let h = std::thread::spawn(move || {
            let mut reqs = Vec::with_capacity(responses.len());
            for (status, extra, body) in responses {
                let (mut c, _) = l.accept().unwrap();
                let req = read_http_request(&mut c);
                reqs.push(req);
                let resp = format!(
                    "HTTP/1.1 {status} X\r\nconnection: close\r\ncontent-type: application/json\r\n{extra}content-length: {}\r\n\r\n{body}",
                    body.len()
                );
                c.write_all(resp.as_bytes()).unwrap();
            }
            reqs
        });
        (addr, h)
    }

    pub(crate) fn state_with(base: &str) -> State {
        crate::secrets::init_for_test();
        let s = State::for_test();
        s.store.set_setting(KEY, &crate::secrets::seal("sk-ant-test-0000000000001234").unwrap(), "t", 1).unwrap();
        s.store.set_setting(BASE_URL, base, "t", 1).unwrap();
        s
    }

    fn count_key(v: &Value, key: &str) -> usize {
        match v {
            Value::Object(m) => m.iter().map(|(k, val)| usize::from(k == key) + count_key(val, key)).sum(),
            Value::Array(a) => a.iter().map(|val| count_key(val, key)).sum(),
            _ => 0,
        }
    }

    fn sample_tools() -> Vec<ToolDef> {
        vec![
            ToolDef {
                name: "list_hosts".into(),
                description: "List managed hosts".into(),
                input_schema: json!({"type": "object", "properties": {}, "additionalProperties": false}),
            },
            ToolDef {
                name: "inspect_host".into(),
                description: "Inspect a host".into(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "host": {"type": "string"},
                        "opts": {"type": "object", "additionalProperties": false}
                    },
                    "required": ["host"],
                    "additionalProperties": false
                }),
            },
        ]
    }

    fn sample_multiturn_messages() -> Vec<CanonicalMsg> {
        vec![
            CanonicalMsg::User { text: "Check web-1 and db-1".into() },
            CanonicalMsg::Assistant {
                text: String::new(),
                tool_calls: vec![
                    ToolCall {
                        id: "call_1".into(),
                        name: "inspect_host".into(),
                        input: json!({"host": "web-1"}),
                        provider_meta: Some(json!({"thoughtSignature": "sig-123"})),
                    },
                    ToolCall {
                        id: "call_2".into(),
                        name: "inspect_host".into(),
                        input: json!({"host": "db-1"}),
                        provider_meta: None,
                    },
                ],
            },
            CanonicalMsg::ToolResults {
                results: vec![
                    ToolResult {
                        call_id: "call_1".into(),
                        tool_name: "inspect_host".into(),
                        content: r#"{"cpu":12}"#.into(),
                        is_error: false,
                    },
                    ToolResult {
                        call_id: "call_2".into(),
                        tool_name: "inspect_host".into(),
                        content: "host offline".into(),
                        is_error: true,
                    },
                ],
            },
        ]
    }

    #[test]
    fn ask_and_struct_against_a_fake_api() {
        let (base, h) = fake_api(
            200,
            r#"{"model":"claude-opus-5-5","stop_reason":"end_turn","content":[{"type":"text","text":"disk is fine"}],"usage":{"input_tokens":5,"output_tokens":3}}"#,
        );
        let s = state_with(&base);
        let (v, usage) = call(&s, "ask", "how is the disk?", &json!({"model": "claude-fable-5-2"})).unwrap();
        assert_eq!(v, json!("disk is fine"));
        assert_eq!(usage["output_tokens"], 3);
        let req = h.join().unwrap();
        let lower = req.to_ascii_lowercase();
        assert!(lower.starts_with("post /v1/messages"));
        assert!(lower.contains("x-api-key: sk-ant-test-0000000000001234"));
        assert!(lower.contains("anthropic-version: 2026-10-21"));
        assert!(lower.contains("anthropic-beta: server-side-fallback-2026-07-01"));
        assert!(req.contains(r#""model":"claude-opus-5-5""#), "a book cannot pick the model");
        assert!(req.contains(r#""fallbacks":"default""#));

        let (base, h) = fake_api(
            200,
            r#"{"model":"claude-opus-5-5","stop_reason":"end_turn","content":[{"type":"text","text":"```json\n{\"ok\":true}\n```"}],"usage":{}}"#,
        );
        s.store.set_setting(BASE_URL, &base, "t", 1).unwrap();
        let (v, _) = call(&s, "struct", "status?", &json!({"schema": {"type": "object"}})).unwrap();
        assert_eq!(v, json!({"ok": true}));
        let req = h.join().unwrap();
        let body: Value = serde_json::from_str(req.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!(body["output_config"]["format"], json!({"type": "json_schema", "schema": {"type": "object"}}));
    }

    #[test]
    fn refusals_errors_and_missing_key_fail() {
        let (base, _h) = fake_api(200, r#"{"stop_reason":"refusal","stop_details":{"category":"cyber"},"content":[]}"#);
        let s = state_with(&base);
        assert!(call(&s, "ask", "x", &Value::Null).unwrap_err().contains("declined"));
        let (base, _h) = fake_api(401, r#"{"error":{"message":"invalid x-api-key"}}"#);
        s.store.set_setting(BASE_URL, &base, "t", 1).unwrap();
        assert_eq!(call(&s, "ask", "x", &Value::Null).unwrap_err(), "LLM HTTP 401: invalid x-api-key");
        s.store.set_setting(KEY, "", "t", 1).unwrap();
        assert!(call(&s, "ask", "x", &Value::Null).unwrap_err().starts_with("ai not configured"));
    }

    #[test]
    fn fences_are_stripped() {
        assert_eq!(strip_fence("```json\n{\"a\":1}\n```"), "{\"a\":1}");
        assert_eq!(strip_fence("{\"a\":1}"), "{\"a\":1}");
    }

    #[test]
    fn anthropic_parallel_tool_roundtrip_and_prompt_cache() {
        let (base, h) = fake_api(
            200,
            r#"{"model":"claude-sonnet-5-5","stop_reason":"tool_use","content":[{"type":"text","text":"Checking"},{"type":"tool_use","id":"tu_1","name":"list_hosts","input":{}},{"type":"tool_use","id":"tu_2","name":"inspect_host","input":{"host":"web-2"}}],"usage":{"input_tokens":100,"output_tokens":40,"cache_read_input_tokens":500,"cache_creation_input_tokens":200}}"#,
        );
        let s = state_with(&base);
        s.store.set_setting(MODEL, "claude-sonnet-5-5", "t", 1).unwrap();
        let req = ChatRequest {
            system: "You are an ops assistant.".into(),
            messages: sample_multiturn_messages(),
            tools: sample_tools(),
            max_tokens: 1024,
            json_schema: None,
            consumer: "ask".into(),
            ref_id: "ask:1".into(),
            requester: "alice".into(),
            task: None,
            profile: None,
            tier: None,
            deadline_ms: None,
        };
        let resp = chat(&s, &req).unwrap();
        assert_eq!(resp.provider, Provider::Anthropic);
        assert_eq!(resp.stop_reason, StopReason::ToolUse);
        assert_eq!(resp.text, "Checking");
        assert_eq!(resp.tool_calls.len(), 2);
        assert_eq!(resp.tool_calls[0].id, "tu_1");
        assert_eq!(resp.tool_calls[1].input, json!({"host": "web-2"}));
        assert_eq!(resp.usage.cache_read_tokens, 500);
        assert_eq!(resp.usage.cache_write_tokens, 200);

        let raw = h.join().unwrap();
        let body: Value = serde_json::from_str(raw.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert!(count_key(&body, "cache_control") <= 4);
        assert_eq!(count_key(&body, "cache_control"), 3);
        assert_eq!(body["system"][0]["cache_control"], json!({"type": "ephemeral"}));
        assert!(body["tools"][0].get("cache_control").is_none());
        assert_eq!(body["tools"][1]["cache_control"], json!({"type": "ephemeral"}));
        assert_eq!(body["messages"][1]["content"][0]["type"], "tool_use");
        assert_eq!(body["messages"][1]["content"][1]["id"], "call_2");
        assert_eq!(body["messages"][2]["content"][0]["type"], "tool_result");
        assert!(body["messages"][2]["content"][0].get("cache_control").is_none());
        assert_eq!(body["messages"][2]["content"][1]["is_error"], json!(true));
        assert_eq!(body["messages"][2]["content"][1]["cache_control"], json!({"type": "ephemeral"}));

        let ref_usage = budget::drive(usage_for_ref(&s, "ask", "ask:1"));
        assert_eq!(ref_usage["input_tokens"], 100);
        assert_eq!(ref_usage["output_tokens"], 40);
        assert_eq!(ref_usage["cache_read_tokens"], 500);
        assert_eq!(ref_usage["cache_write_tokens"], 200);
        assert_eq!(ref_usage["calls"], 1);
    }

    #[test]
    fn openai_parallel_tool_roundtrip_loopback_no_key_and_struct() {
        let (base, h) = fake_api_seq(vec![
            (
                200,
                "",
                r#"{"model":"gpt-4o","choices":[{"finish_reason":"tool_calls","message":{"role":"assistant","content":null,"tool_calls":[{"id":"oa_1","type":"function","function":{"name":"list_hosts","arguments":"{}"}},{"id":"oa_2","type":"function","function":{"name":"inspect_host","arguments":"{\"host\":\"web-1\"}"}}]}}],"usage":{"prompt_tokens":300,"completion_tokens":50,"prompt_tokens_details":{"cached_tokens":120}}}"#,
            ),
            (
                200,
                "",
                r#"{"model":"gpt-4o","choices":[{"finish_reason":"stop","message":{"role":"assistant","content":"{\"healthy\":true}"}}],"usage":{"prompt_tokens":20,"completion_tokens":5}}"#,
            ),
        ]);
        crate::secrets::init_for_test();
        let s = State::for_test();
        s.store.set_setting(PROVIDER, "openai", "t", 1).unwrap();
        s.store.set_setting(BASE_URL, &format!("{base}/v1"), "t", 1).unwrap();
        assert!(configured(&s), "loopback OpenAI should be configured without API key");

        let req = ChatRequest {
            system: "Be concise.".into(),
            messages: sample_multiturn_messages(),
            tools: sample_tools(),
            max_tokens: 512,
            json_schema: None,
            consumer: "ask".into(),
            ref_id: "ask:2".into(),
            requester: "bob".into(),
            task: None,
            profile: None,
            tier: None,
            deadline_ms: None,
        };
        let resp = chat(&s, &req).unwrap();
        assert_eq!(resp.provider, Provider::OpenAi);
        assert_eq!(resp.stop_reason, StopReason::ToolUse);
        assert_eq!(resp.tool_calls.len(), 2);
        assert_eq!(resp.tool_calls[1].id, "oa_2");
        assert_eq!(resp.tool_calls[1].input, json!({"host": "web-1"}));
        assert_eq!(resp.usage.cache_read_tokens, 120);

        let (sv, _) = call(&s, "struct", "status?", &json!({"schema": {"type": "object"}})).unwrap();
        assert_eq!(sv, json!({"healthy": true}));

        let reqs = h.join().unwrap();
        assert_eq!(reqs.len(), 2);
        let lower0 = reqs[0].to_ascii_lowercase();
        assert!(lower0.starts_with("post /v1/chat/completions "), "should not duplicate /v1: {lower0}");
        assert!(!lower0.contains("authorization:"), "loopback keyless should omit Authorization");
        let body0: Value = serde_json::from_str(reqs[0].split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!(body0["messages"][0], json!({"role": "system", "content": "Be concise."}));
        assert_eq!(body0["messages"][2]["role"], "assistant");
        assert!(body0["messages"][2]["content"].is_null());
        assert_eq!(body0["messages"][2]["tool_calls"][0]["function"]["name"], "inspect_host");
        assert_eq!(body0["messages"][3], json!({"role": "tool", "tool_call_id": "call_1", "content": r#"{"cpu":12}"#}));
        assert_eq!(body0["messages"][4], json!({"role": "tool", "tool_call_id": "call_2", "content": "host offline"}));

        let body1: Value = serde_json::from_str(reqs[1].split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!(body1["response_format"]["type"], "json_schema");
        assert_eq!(body1["response_format"]["json_schema"]["schema"], json!({"type": "object"}));
    }

    #[test]
    fn gemini_parallel_tool_roundtrip_thought_signature_and_struct() {
        let (base, h) = fake_api_seq(vec![
            (
                200,
                "",
                r#"{"modelVersion":"gemini-2.5-flash","candidates":[{"finishReason":"STOP","content":{"role":"model","parts":[{"functionCall":{"name":"list_hosts","args":{}},"thoughtSignature":"sig-resp-0"},{"functionCall":{"name":"inspect_host","args":{"host":"db-1"}}}]}}],"usageMetadata":{"promptTokenCount":250,"candidatesTokenCount":35,"cachedContentTokenCount":80}}"#,
            ),
            (
                200,
                "",
                r#"{"modelVersion":"gemini-2.5-flash","candidates":[{"finishReason":"STOP","content":{"role":"model","parts":[{"text":"{\"count\":2}"}]}}],"usageMetadata":{"promptTokenCount":30,"candidatesTokenCount":8}}"#,
            ),
        ]);
        let s = state_with(&base);
        s.store.set_setting(PROVIDER, "gemini", "t", 1).unwrap();
        s.store.set_setting(MODEL, "gemini-2.5-flash", "t", 1).unwrap();

        let req = ChatRequest {
            system: "Inspect carefully.".into(),
            messages: sample_multiturn_messages(),
            tools: sample_tools(),
            max_tokens: 512,
            json_schema: None,
            consumer: "ask".into(),
            ref_id: "ask:3".into(),
            requester: "carol".into(),
            task: None,
            profile: None,
            tier: None,
            deadline_ms: None,
        };
        let resp = chat(&s, &req).unwrap();
        assert_eq!(resp.provider, Provider::Gemini);
        assert_eq!(resp.stop_reason, StopReason::ToolUse);
        assert_eq!(resp.tool_calls.len(), 2);
        assert_eq!(resp.tool_calls[0].id, "gemini_call_0");
        assert_eq!(resp.tool_calls[0].provider_meta, Some(json!({"thoughtSignature": "sig-resp-0"})));
        assert_eq!(resp.tool_calls[1].id, "gemini_call_1");
        assert_eq!(resp.tool_calls[1].input, json!({"host": "db-1"}));
        assert_eq!(resp.usage.cache_read_tokens, 80);

        let (sv, _) = call(
            &s,
            "struct",
            "count?",
            &json!({"schema": {"type": "object", "properties": {"count": {"type": "integer"}}, "additionalProperties": false}}),
        )
        .unwrap();
        assert_eq!(sv, json!({"count": 2}));

        let reqs = h.join().unwrap();
        let lower0 = reqs[0].to_ascii_lowercase();
        assert!(lower0.starts_with("post /v1beta/models/gemini-2.5-flash:generatecontent "));
        assert!(lower0.contains("x-goog-api-key: sk-ant-test-0000000000001234"));
        let body0: Value = serde_json::from_str(reqs[0].split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!(body0["systemInstruction"]["parts"][0]["text"], "Inspect carefully.");
        assert_eq!(body0["contents"][1]["role"], "model");
        assert_eq!(body0["contents"][1]["parts"][0]["thoughtSignature"], "sig-123");
        assert_eq!(body0["contents"][2]["role"], "user");
        assert_eq!(body0["contents"][2]["parts"][0]["functionResponse"]["name"], "inspect_host");
        assert_eq!(body0["contents"][2]["parts"][1]["functionResponse"]["response"]["is_error"], json!(true));
        assert_eq!(count_key(&body0["tools"], "additionalProperties"), 0);

        let body1: Value = serde_json::from_str(reqs[1].split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!(body1["generationConfig"]["responseMimeType"], "application/json");
        assert_eq!(count_key(&body1["generationConfig"]["responseSchema"], "additionalProperties"), 0);
    }

    #[test]
    fn retries_transient_429_with_retry_after_zero() {
        let (base, h) = fake_api_seq(vec![
            (429, "Retry-After: 0\r\n", r#"{"error":{"message":"rate limited"}}"#),
            (
                200,
                "",
                r#"{"model":"claude-opus-5-5","stop_reason":"end_turn","content":[{"type":"text","text":"recovered"}],"usage":{"input_tokens":4,"output_tokens":2}}"#,
            ),
        ]);
        let s = state_with(&base);
        let (v, _) = call(&s, "ask", "ping", &Value::Null).unwrap();
        assert_eq!(v, json!("recovered"));
        let reqs = h.join().unwrap();
        assert_eq!(reqs.len(), 2);
    }

    fn priced_req(ref_id: &str) -> ChatRequest {
        ChatRequest {
            system: "sys".into(),
            messages: vec![CanonicalMsg::User { text: "hi".into() }],
            tools: Vec::new(),
            max_tokens: 100,
            json_schema: None,
            consumer: "ask".into(),
            ref_id: ref_id.into(),
            requester: "alice".into(),
            task: None,
            profile: None,
            tier: None,
            deadline_ms: None,
        }
    }

    fn priced_state(base: &str) -> State {
        let s = state_with(base);
        s.store.set_setting(PRICE_INPUT_PER_1M, "3.0", "t", 1).unwrap();
        s.store.set_setting(PRICE_OUTPUT_PER_1M, "15.0", "t", 1).unwrap();
        s
    }

    /// Tokens the daily cap counts today.
    fn held_tokens(s: &State) -> u64 {
        budget::counted(
            &s.store.db.lock().unwrap(),
            &chrono::Local::now().format("%Y-%m-%d").to_string(),
            now_ms(),
            None,
        )
        .unwrap()
        .0
    }

    /// A provider that answers each request with the next of `answers` (status, content type,
    /// body) and notes every request it got, so a test can count the sends.
    fn counting_api(answers: Vec<(u16, &'static str, String)>) -> (String, Arc<std::sync::Mutex<Vec<String>>>) {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://127.0.0.1:{}", l.local_addr().unwrap().port());
        let got = Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = got.clone();
        std::thread::spawn(move || {
            for (status, content_type, body) in answers {
                let (mut c, _) = l.accept().unwrap();
                let req = read_http_request(&mut c);
                log.lock().unwrap().push(req);
                let head = format!(
                    "HTTP/1.1 {status} X\r\nconnection: close\r\ncontent-type: {content_type}\r\ncontent-length: {}\r\n\r\n",
                    body.len()
                );
                c.write_all(format!("{head}{body}").as_bytes()).unwrap();
            }
        });
        (base, got)
    }

    const JSON: &str = "application/json";
    const SSE: &str = "text/event-stream";
    const ANSWER: &str = r#"{"model":"claude-opus-5-5","stop_reason":"end_turn","content":[{"type":"text","text":"ok"}],"usage":{"input_tokens":5,"output_tokens":3}}"#;

    /// An answer that may have run is never asked for again, and its reservation stays counted.
    #[test]
    fn a_gateway_timeout_is_not_sent_again_and_stays_counted() {
        for status in [408, 502, 504] {
            let lost = (status, JSON, r#"{"error":{"message":"gateway"}}"#.to_string());
            let (base, got) = counting_api(vec![lost, (200, JSON, ANSWER.to_string())]);
            let s = state_with(&base);
            let e = call(&s, "ask", "q", &Value::Null).unwrap_err();
            assert!(e.contains(&status.to_string()), "{e}");
            assert_eq!(got.lock().unwrap().len(), 1, "HTTP {status} is sent once");
            assert_eq!(usage_statuses(&s), vec!["uncertain"], "HTTP {status}");
            assert!(held_tokens(&s) > 0);
        }
    }

    #[tokio::test]
    async fn a_gateway_timeout_on_a_stream_is_not_sent_again() {
        for status in [408, 502, 504] {
            let lost = (status, JSON, r#"{"error":{"message":"gateway"}}"#.to_string());
            let (base, got) = counting_api(vec![lost, (200, JSON, ANSWER.to_string())]);
            let s = priced_state(&base);
            let (_tx, mut rx) = tokio::sync::watch::channel(false);
            let e = chat_stream(&s, &priced_req("ask:gw"), &mut rx, &|_: &str| {}).await.unwrap_err();
            assert!(matches!(e, LlmError::Http { status: got, .. } if got == status), "{e:?}");
            assert_eq!(got.lock().unwrap().len(), 1, "HTTP {status} is sent once");
            assert_eq!(usage_row(&s, "ask:gw").0, "uncertain", "HTTP {status}");
        }
    }

    /// A valid answer with no usage still reaches the caller, and the cap keeps counting what was
    /// reserved for it instead of nothing.
    #[test]
    fn an_answer_without_usage_keeps_its_reservation() {
        let no_usage =
            r#"{"model":"claude-opus-5-5","stop_reason":"end_turn","content":[{"type":"text","text":"ok"}]}"#;
        let (base, _got) = counting_api(vec![(200, JSON, no_usage.to_string())]);
        let s = state_with(&base);
        let (v, _) = call(&s, "ask", "q", &json!({"max_tokens": 500})).unwrap();
        assert_eq!(v, json!("ok"));
        assert_eq!(usage_statuses(&s), vec!["uncertain"]);
        assert!(held_tokens(&s) >= 500, "the 500 output tokens reserved are still counted");

        s.store.set_setting(DAILY_MAX_TOKENS, &held_tokens(&s).to_string(), "t", 1).unwrap();
        let e = call(&s, "ask", "q", &Value::Null).unwrap_err();
        assert!(e.contains("daily LLM budget exceeded"), "{e}");
    }

    /// Only the provider's final counts settle a streamed call: partial or missing ones keep the
    /// reservation, for each provider's stream shape.
    #[tokio::test]
    async fn a_stream_settles_only_on_the_providers_final_usage() {
        let sse = |events: &[&str]| events.iter().map(|e| format!("data: {e}\n\n")).collect::<String>();
        let text = r#"{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"hi"}}"#;
        let start = r#"{"type":"message_start","message":{"model":"m","usage":{"input_tokens":9}}}"#;
        let stop = r#"{"type":"message_stop"}"#;
        let done = r#"{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":2}}"#;
        let word = r#"{"choices":[{"delta":{"content":"hi"}}]}"#;
        let finish = r#"{"choices":[{"delta":{},"finish_reason":"stop"}]}"#;
        let counts = r#"{"choices":[],"usage":{"prompt_tokens":9,"completion_tokens":2}}"#;
        let part = r#"{"candidates":[{"content":{"parts":[{"text":"hi"}]}}],"usageMetadata":{"promptTokenCount":9,"candidatesTokenCount":1}}"#;
        let last = r#"{"candidates":[{"content":{"parts":[{"text":"!"}]},"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":9,"candidatesTokenCount":2}}"#;
        let bare = r#"{"candidates":[{"content":{"parts":[{"text":"!"}]},"finishReason":"STOP"}]}"#;

        let cases = [
            ("anthropic", sse(&[start, text, done, stop]), "settled"),
            ("anthropic", sse(&[start, text, stop]), "uncertain"),
            ("openai", sse(&[word, finish, counts, "[DONE]"]), "settled"),
            ("openai", sse(&[word, finish, "[DONE]"]), "uncertain"),
            ("gemini", sse(&[part, last]), "settled"),
            ("gemini", sse(&[part, bare]), "uncertain"),
        ];
        for (i, (provider, body, status)) in cases.into_iter().enumerate() {
            let (base, _got) = counting_api(vec![(200, SSE, body.clone())]);
            let s = priced_state(&base);
            s.store.set_setting(PROVIDER, provider, "t", 1).unwrap();
            let (_tx, mut rx) = tokio::sync::watch::channel(false);
            let answer = chat_stream(&s, &priced_req("ask:usage"), &mut rx, &|_: &str| {}).await.unwrap();
            assert!(answer.text.starts_with("hi"), "case {i}: the answer is returned either way");
            assert_eq!(usage_row(&s, "ask:usage").0, status, "case {i} ({provider}): {body}");
            assert!(held_tokens(&s) > 0, "case {i}: the call is counted");
        }
    }

    /// A server error does not say the model did not run: a 500, or a 503 that may be a
    /// gateway's, is not sent again and stays counted. 529 refuses only as Anthropic's overload.
    #[test]
    fn a_server_error_is_not_sent_again_and_stays_counted() {
        for (provider, status) in [("anthropic", 500), ("anthropic", 503), ("openai", 503), ("openai", 529)] {
            let failed = (status, JSON, r#"{"error":{"message":"upstream"}}"#.to_string());
            let (base, got) = counting_api(vec![failed, (200, JSON, ANSWER.to_string())]);
            let s = state_with(&base);
            s.store.set_setting(PROVIDER, provider, "t", 1).unwrap();
            let e = call(&s, "ask", "q", &Value::Null).unwrap_err();
            assert!(e.contains(&status.to_string()), "{e}");
            assert_eq!(got.lock().unwrap().len(), 1, "{provider} HTTP {status} is sent once");
            assert_eq!(usage_statuses(&s), vec!["uncertain"], "{provider} HTTP {status}");
            assert!(held_tokens(&s) > 0);
        }
    }

    #[tokio::test]
    async fn a_server_error_on_a_stream_is_not_sent_again() {
        for status in [500, 503] {
            let failed = (status, JSON, r#"{"error":{"message":"upstream"}}"#.to_string());
            let (base, got) = counting_api(vec![failed, (200, JSON, ANSWER.to_string())]);
            let s = priced_state(&base);
            let (_tx, mut rx) = tokio::sync::watch::channel(false);
            let e = chat_stream(&s, &priced_req("ask:500"), &mut rx, &|_: &str| {}).await.unwrap_err();
            assert!(matches!(e, LlmError::Http { status: got, .. } if got == status), "{e:?}");
            assert_eq!(got.lock().unwrap().len(), 1, "HTTP {status} is sent once");
            assert_eq!(usage_row(&s, "ask:500").0, "uncertain", "HTTP {status}");
        }
    }

    /// Gemini's total says how much it processed: counts that leave part of it out do not settle
    /// the call, so an answer whose output count is missing is not booked as no output.
    #[tokio::test]
    async fn gemini_counts_short_of_their_total_keep_the_reservation() {
        let answer = |usage: &str| {
            format!(
                r#"{{"candidates":[{{"content":{{"parts":[{{"text":"ok"}}]}},"finishReason":"STOP"}}],"usageMetadata":{usage}}}"#
            )
        };
        let cases = [
            (r#"{"promptTokenCount":10,"totalTokenCount":70}"#, "uncertain", 0),
            (r#"{"promptTokenCount":10,"candidatesTokenCount":5,"totalTokenCount":70}"#, "uncertain", 0),
            (r#"{"promptTokenCount":10,"thoughtsTokenCount":60,"totalTokenCount":70}"#, "settled", 60),
            (r#"{"promptTokenCount":10,"totalTokenCount":10}"#, "settled", 0),
        ];
        for (usage, status, output) in cases {
            for stream in [false, true] {
                let reply = match stream {
                    false => (200, JSON, answer(usage)),
                    true => (200, SSE, format!("data: {}\n\n", answer(usage))),
                };
                let (base, _got) = counting_api(vec![reply]);
                let s = Arc::new(priced_state(&base));
                s.store.set_setting(PROVIDER, "gemini", "t", 1).unwrap();
                let got = if stream {
                    let (_tx, mut rx) = tokio::sync::watch::channel(false);
                    chat_stream(&s, &priced_req("ask:gemini"), &mut rx, &|_: &str| {}).await
                } else {
                    let s = s.clone();
                    tokio::task::spawn_blocking(move || chat(&s, &priced_req("ask:gemini"))).await.unwrap()
                };
                assert_eq!(got.unwrap().text, "ok");
                let row = usage_row(&s, "ask:gemini");
                assert_eq!((row.0.as_str(), row.2), (status, output), "stream={stream} {usage}");
            }
        }
    }

    /// The latest total of a stream has the last word, in whichever order it arrives: counts that
    /// do not add up to it do not settle the call.
    #[tokio::test]
    async fn a_total_the_counts_do_not_add_up_to_keeps_the_reservation_in_either_order() {
        let gemini_stop = concat!(
            r#"data: {"candidates":[{"content":{"parts":[{"text":"ok"}]},"finishReason":"STOP"}],"#,
            r#""usageMetadata":{"promptTokenCount":10,"candidatesTokenCount":5}}"#
        );
        let gemini_total = |total: u64| format!(r#"data: {{"usageMetadata":{{"totalTokenCount":{total}}}}}"#);
        let openai_stop = concat!(
            r#"data: {"choices":[{"delta":{"content":"ok"},"finish_reason":"stop"}],"#,
            r#""usage":{"prompt_tokens":10,"completion_tokens":5}}"#
        );
        let openai_no_finish = concat!(
            r#"data: {"choices":[{"delta":{"content":"ok"}}],"#,
            r#""usage":{"prompt_tokens":10,"completion_tokens":5}}"#
        );
        let openai_total = |total: u64| format!(r#"data: {{"choices":[],"usage":{{"total_tokens":{total}}}}}"#);
        let gemini = |events: [String; 2]| ("gemini", format!("{}\n\n{}\n\n", events[0], events[1]));
        let openai = |events: [String; 2]| ("openai", format!("{}\n\n{}\n\ndata: [DONE]\n\n", events[0], events[1]));
        let cases = [
            (gemini([gemini_stop.into(), gemini_total(70)]), "uncertain"),
            (gemini([gemini_total(70), gemini_stop.into()]), "uncertain"),
            (gemini([gemini_stop.into(), gemini_total(15)]), "settled"),
            (gemini([gemini_total(15), gemini_stop.into()]), "settled"),
            (openai([openai_stop.into(), openai_total(70)]), "uncertain"),
            (openai([openai_total(70), openai_stop.into()]), "uncertain"),
            (openai([openai_stop.into(), openai_total(15)]), "settled"),
            (openai([openai_no_finish.into(), openai_total(70)]), "uncertain"),
            (openai([openai_no_finish.into(), openai_total(15)]), "settled"),
        ];
        for ((provider, sse), status) in cases {
            let (base, _got) = counting_api(vec![(200, SSE, sse.clone())]);
            let s = Arc::new(priced_state(&base));
            s.store.set_setting(PROVIDER, provider, "t", 1).unwrap();
            let (_tx, mut rx) = tokio::sync::watch::channel(false);
            let got = chat_stream(&s, &priced_req("ask:total"), &mut rx, &|_: &str| {}).await;
            assert_eq!(got.unwrap().text, "ok", "{sse}");
            let row = usage_row(&s, "ask:total");
            let output = if status == "settled" { 5 } else { 0 };
            assert_eq!((row.0.as_str(), row.2), (status, output), "{sse}");
        }
    }

    /// An answer that cannot be used was still billed: the counts it reports are settled.
    #[tokio::test]
    async fn an_answer_without_choices_still_settles_its_usage() {
        let body = r#"{"choices":[],"usage":{"prompt_tokens":9,"completion_tokens":2,"total_tokens":11}}"#;
        for stream in [false, true] {
            let reply = match stream {
                false => (200, JSON, body.to_string()),
                true => (200, SSE, format!("data: {body}\n\ndata: [DONE]\n\n")),
            };
            let (base, _got) = counting_api(vec![reply]);
            let s = Arc::new(priced_state(&base));
            s.store.set_setting(PROVIDER, "openai", "t", 1).unwrap();
            let got = if stream {
                let (_tx, mut rx) = tokio::sync::watch::channel(false);
                chat_stream(&s, &priced_req("ask:empty"), &mut rx, &|_: &str| {}).await
            } else {
                let s = s.clone();
                tokio::task::spawn_blocking(move || chat(&s, &priced_req("ask:empty"))).await.unwrap()
            };
            let e = got.unwrap_err();
            assert!(matches!(e, LlmError::Interrupted { .. }), "stream={stream}: {e:?}");
            let (status, input, output, micros) = usage_row(&s, "ask:empty");
            assert_eq!((status.as_str(), input, output), ("settled", 9, 2), "stream={stream}");
            assert!(micros > 0);
        }
    }

    fn usage_row(s: &State, ref_id: &str) -> (String, i64, i64, i64) {
        s.store
            .db
            .lock()
            .unwrap()
            .query_row(
                "SELECT status, input_tokens, output_tokens, actual_micros FROM llm_usage WHERE ref_id=?1",
                [ref_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap()
    }

    const START_1200: &str =
        r#"data: {"type":"message_start","message":{"model":"claude-opus-5-5","usage":{"input_tokens":1200}}}"#;
    const PARTIAL_DELTA: &str =
        r#"data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"partial answer"}}"#;

    #[tokio::test]
    async fn chat_stream_canceled_mid_answer_keeps_the_reservation() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://127.0.0.1:{}", l.local_addr().unwrap().port());
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        let h = std::thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            read_http_request(&mut c);
            c.write_all(b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\n\r\n").unwrap();
            c.write_all(format!("{START_1200}\n\n{PARTIAL_DELTA}\n\n").as_bytes()).unwrap();
            c.flush().unwrap();
            let _ = done_rx.recv_timeout(Duration::from_secs(10));
        });
        let s = priced_state(&base);
        let req = priced_req("ask:cancel");
        let (tx, mut rx) = tokio::sync::watch::channel(false);
        let (delta_tx, mut delta_rx) = tokio::sync::mpsc::unbounded_channel::<()>();
        // The sender lives in the call's future: if the call fails before any delta, it drops
        // and the canceler stops waiting instead of hanging the test.
        let call = async {
            let on_delta = move |_: &str| {
                let _ = delta_tx.send(());
            };
            chat_stream(&s, &req, &mut rx, &on_delta).await
        };
        let canceler = async {
            if delta_rx.recv().await.is_some() {
                let _ = tx.send(true);
            }
        };
        let (res, ()) = tokio::join!(call, canceler);
        let _ = done_tx.send(());
        h.join().unwrap();
        let Err(LlmError::CanceledPartial { usage }) = res else { panic!("{res:?}") };
        assert!(usage.input_tokens == 1200 && usage.cost_micros > 0, "{usage:?}");
        // The output count is only estimated, so the whole reservation stays held.
        assert_eq!(usage_row(&s, "ask:cancel").0, "uncertain");
        assert!(held_tokens(&s) >= 100, "the 100 output tokens reserved are still counted");
    }

    #[tokio::test]
    async fn chat_stream_cut_off_mid_answer_keeps_the_reservation() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://127.0.0.1:{}", l.local_addr().unwrap().port());
        let h = std::thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            read_http_request(&mut c);
            c.write_all(b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\nconnection: close\r\n\r\n").unwrap();
            c.write_all(format!("{START_1200}\n\n{PARTIAL_DELTA}\n\n").as_bytes()).unwrap();
        });
        let s = priced_state(&base);
        let (_tx, mut rx) = tokio::sync::watch::channel(false);
        let res = chat_stream(&s, &priced_req("ask:eof"), &mut rx, &|_: &str| {}).await;
        h.join().unwrap();
        let Err(LlmError::Interrupted { usage, .. }) = res else { panic!("{res:?}") };
        assert!(usage.input_tokens == 1200 && usage.cost_micros > 0, "{usage:?}");
        assert_eq!(usage_row(&s, "ask:eof").0, "uncertain", "an answer that broke off stays counted");
        assert!(held_tokens(&s) >= 100, "the 100 output tokens reserved are still counted");
    }

    #[test]
    fn sync_chat_settles_a_cut_tool_call() {
        let (base, h) = fake_api(
            200,
            r#"{"model":"gpt-5","choices":[{"finish_reason":"length","message":{"role":"assistant","tool_calls":[{"id":"c1","type":"function","function":{"name":"restart","arguments":"{\"host\": \"we"}}]}}],"usage":{"prompt_tokens":700,"completion_tokens":64}}"#,
        );
        let s = priced_state(&base);
        s.store.set_setting(PROVIDER, "openai", "t", 1).unwrap();
        s.store.set_setting(MODEL, "gpt-5", "t", 1).unwrap();
        let res = chat(&s, &priced_req("ask:sync-cut"));
        h.join().unwrap();
        let Err(LlmError::IncompleteToolCall { usage, .. }) = res else { panic!("{res:?}") };
        assert_eq!((usage.input_tokens, usage.output_tokens), (700, 64));
        let (status, input, output, micros) = usage_row(&s, "ask:sync-cut");
        assert_eq!((status.as_str(), input, output), ("settled", 700, 64));
        assert!(micros > 0 && micros as u64 == usage.cost_micros, "{micros}");
    }

    #[test]
    fn concurrent_budget_reservation_prevents_overrun() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://127.0.0.1:{}", l.local_addr().unwrap().port());
        l.set_nonblocking(true).unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = stop.clone();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = hits.clone();

        let srv = std::thread::spawn(move || {
            let mut handlers = Vec::new();
            while !stop_srv.load(Ordering::Relaxed) {
                match l.accept() {
                    Ok((mut c, _)) => {
                        hits_srv.fetch_add(1, Ordering::SeqCst);
                        handlers.push(std::thread::spawn(move || {
                            c.set_nonblocking(false).unwrap();
                            let _ = read_http_request(&mut c);
                            std::thread::sleep(Duration::from_millis(60));
                            let body = r#"{"model":"claude-sonnet-5-5","stop_reason":"end_turn","content":[{"type":"text","text":"ok"}],"usage":{"input_tokens":1000,"output_tokens":2000}}"#;
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
                                body.len()
                            );
                            let _ = c.write_all(resp.as_bytes());
                        }));
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
            for h in handlers {
                let _ = h.join();
            }
        });

        let s = Arc::new(state_with(&base));
        s.store.set_setting(DAILY_MAX_COST_USD, "0.10", "t", 1).unwrap();
        s.store.set_setting(DAILY_MAX_TOKENS, "0", "t", 1).unwrap();
        s.store.set_setting(PRICE_INPUT_PER_1M, "10.0", "t", 1).unwrap();
        s.store.set_setting(PRICE_OUTPUT_PER_1M, "10.0", "t", 1).unwrap();

        let prompt_4kb = "x".repeat(4000);
        let mut threads = Vec::new();
        for i in 0..4 {
            let st = s.clone();
            let prompt = prompt_4kb.clone();
            threads.push(std::thread::spawn(move || {
                chat(
                    &st,
                    &ChatRequest {
                        system: String::new(),
                        messages: vec![CanonicalMsg::User { text: prompt }],
                        tools: Vec::new(),
                        max_tokens: 2000,
                        json_schema: None,
                        consumer: "ask".into(),
                        ref_id: format!("ask:{i}"),
                        requester: "alice".into(),
                        task: None,
                        profile: None,
                        tier: None,
                        deadline_ms: None,
                    },
                )
            }));
        }

        let mut ok_count = 0;
        let mut budget_count = 0;
        for t in threads {
            match t.join().unwrap() {
                Ok(_) => ok_count += 1,
                Err(LlmError::BudgetExceeded(_)) => budget_count += 1,
                Err(e) => panic!("unexpected error: {e:?}"),
            }
        }
        stop.store(true, Ordering::Relaxed);
        srv.join().unwrap();

        assert_eq!(ok_count, 3, "strictly <= 3 calls should fit in $0.10 at $0.03 each");
        assert_eq!(budget_count, 1, "4th concurrent worker must hit BudgetExceeded");
        assert_eq!(hits.load(Ordering::SeqCst), 3, "rejected call must never reach upstream HTTP");
        let usage = today_usage(&s);
        let cost = usage["cost_usd"].as_f64().unwrap();
        assert!(cost <= 0.10 + 1e-9, "settled cost {cost} exceeded daily cap $0.10");
        assert!((cost - 0.09).abs() < 1e-6, "expected $0.09 settled, got {cost}");

        // Only a reservation that was never sent lapses with time.
        let waiting = reserve_row(&s, "ask", "ask:exp", 0).unwrap();
        let sent = reserve_row(&s, "ask", "ask:sent", 0).unwrap();
        budget::drive(sent.sending()).unwrap();
        expire_stale_reservations(&s, now_ms() + RESERVATION_TTL_MS + 1000);
        assert_eq!(usage_row(&s, "ask:exp").0, "confirmed_unbilled");
        assert_eq!(usage_row(&s, "ask:sent").0, "in_flight");
        drop((waiting, sent));
        assert_eq!(usage_row(&s, "ask:sent").0, "uncertain");
    }

    fn reserve_row<'a>(s: &'a State, consumer: &str, ref_id: &str, micros: u64) -> Result<Charge<'a>, LlmError> {
        let call = PaidCall {
            consumer,
            ref_id,
            requester: "alice",
            provider: Provider::Anthropic,
            model: "m",
            tokens: 100,
            micros,
        };
        budget::drive(Charge::reserve(s, call))
    }

    #[test]
    fn schedule_share_cap_protects_human_budget() {
        crate::secrets::init_for_test();
        let s = State::for_test();
        s.store.set_setting(DAILY_MAX_COST_USD, "1.00", "t", 1).unwrap();
        s.store.set_setting(DAILY_MAX_TOKENS, "0", "t", 1).unwrap();
        s.store.set_setting(DAILY_SCHEDULE_SHARE_PCT, "50", "t", 1).unwrap();

        let _held = reserve_row(&s, "schedule", "sched:1", 300_000).unwrap();
        let over = reserve_row(&s, "schedule", "sched:2", 250_000);
        assert!(matches!(over, Err(LlmError::BudgetExceeded(_))));
        assert!(reserve_row(&s, "ask", "ask:1", 400_000).is_ok());
    }

    #[test]
    fn settings_view_and_update_validation() {
        crate::secrets::init_for_test();
        let s = State::for_test();
        let admin = Principal::for_test(&s, "admin", "admin", false);

        let v = view(&s, &admin).unwrap();
        assert_eq!(v["provider"], "anthropic");
        assert_eq!(v["model"], DEFAULT_MODEL);
        assert_eq!(v["ask_configured"], false);
        assert_eq!(v["provider_defaults"]["openai"]["model"], "gpt-4o");
        assert_eq!(v["today_usage"]["calls"], 0);
        assert_eq!(ask_max_cost_micros(&s), 500_000);

        let v = update(&s, &admin, &Update { provider: Some("openai".into()), ..Default::default() }).unwrap();
        assert_eq!(v["provider"], "openai");
        assert_eq!(v["model"], "gpt-4o");
        assert_eq!(v["base_url"], "https://api.openai.com");

        let v = update(
            &s,
            &admin,
            &Update {
                api_key: Some("local-key-1234".into()),
                price_input_per_1m: Some(Some(1.5)),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(v["configured"], true);
        assert_eq!(v["key_hint"], "1234");
        assert_eq!(v["ask_configured"], true, "the shared key serves the ask route");
        assert_eq!(v["price_input_per_1m"], 1.5);

        let clear_req: Update = serde_json::from_str(r#"{"price_input_per_1m": null}"#).unwrap();
        let v = update(&s, &admin, &clear_req).unwrap();
        assert!(v["price_input_per_1m"].is_null());

        let e = update(&s, &admin, &Update { api_key: Some("short".into()), ..Default::default() }).unwrap_err();
        assert_eq!(e.0, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn settings_test_endpoint_probes_without_persisting() {
        crate::secrets::init_for_test();
        let s = Arc::new(State::for_test());
        let admin = Principal::for_test(&s, "admin", "admin", false);

        let e = test_connection(s.clone(), admin.clone(), TestRequest::default()).await.unwrap_err();
        assert_eq!(e.0, StatusCode::BAD_REQUEST);

        let (base, _h) = fake_api(
            200,
            r#"{"model":"gpt-4o","choices":[{"finish_reason":"stop","message":{"role":"assistant","content":"OK"}}],"usage":{"prompt_tokens":5,"completion_tokens":2}}"#,
        );
        let res = test_connection(
            s.clone(),
            admin.clone(),
            TestRequest {
                provider: Some("openai".into()),
                api_key: Some("sk-ephemeral-secret-key".into()),
                model: Some("gpt-4o".into()),
                base_url: Some(base),
                profile: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(res["ok"], true);
        assert_eq!(res["provider"], "openai");
        assert_eq!(res["reply"], "OK");
        assert!(!configured(&s), "test probe must never persist key");

        let (base, _h) = fake_api(401, r#"{"error":{"message":"bad key"}}"#);
        let e = test_connection(
            s.clone(),
            admin,
            TestRequest {
                provider: Some("anthropic".into()),
                api_key: Some("sk-ant-bad-key-1234".into()),
                base_url: Some(base),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
        assert_eq!(e.0, StatusCode::BAD_GATEWAY);
    }

    fn upsert(s: &State, name: &str, provider: &str, model: &str, key: Option<&str>, base: &str, tier: &str) {
        let admin = Principal::for_test(s, "admin", "admin", false);
        let b = profiles::ProfileUpsert {
            provider: provider.into(),
            model: model.into(),
            api_key: key.map(Into::into),
            base_url: base.into(),
            tier: Some(tier.into()),
            ..Default::default()
        };
        profiles::upsert_profile(s, &admin, name, &b).unwrap();
    }

    #[tokio::test]
    async fn models_endpoint_resolves_profile_keys_without_leaking_them() {
        crate::secrets::init_for_test();
        let s = Arc::new(State::for_test());
        let admin = Principal::for_test(&s, "admin", "admin", false);
        let viewer = Principal::for_test(&s, "vee", "viewer", false);
        let models = |b: ModelsRequest| list_models(s.clone(), admin.clone(), b);

        let e = list_models(s.clone(), viewer, ModelsRequest::default()).await.unwrap_err();
        assert_eq!(e.0, StatusCode::FORBIDDEN);
        assert_eq!(models(ModelsRequest::default()).await.unwrap_err().0, StatusCode::BAD_REQUEST, "no key yet");

        // A profile without its own key borrows the default key of its provider on the same server.
        let (base, h) = fake_api(200, r#"{"data":[{"id":"claude-haiku-5-5"},{"id":"claude-opus-5-5"}]}"#);
        s.store.set_setting(KEY, &crate::secrets::seal("sk-ant-default-5555").unwrap(), "t", 1).unwrap();
        s.store.set_setting(BASE_URL, &base, "t", 1).unwrap();
        upsert(&s, "fast", "anthropic", "claude-haiku-5-5", None, &base, "fast");
        let v = models(ModelsRequest { profile: Some("fast".into()), ..Default::default() }).await.unwrap();
        assert_eq!(
            v,
            json!({"provider": "anthropic", "models": ["claude-haiku-5-5", "claude-opus-5-5"], "source": "live"})
        );
        let req = h.join().unwrap().to_ascii_lowercase();
        assert!(req.starts_with("get /v1/models"), "{req}");
        assert!(req.contains("x-api-key: sk-ant-default-5555"));

        // A profile's own key is used for its own provider only.
        let (base, h) = fake_api(200, r#"{"data":[{"id":"gpt-5"}]}"#);
        upsert(&s, "oa", "openai", "gpt-5", Some("sk-oa-profile-7777"), &base, "strong");
        let v = models(ModelsRequest { profile: Some("oa".into()), ..Default::default() }).await.unwrap();
        assert_eq!(v["models"], json!(["gpt-5"]));
        assert!(!v.to_string().contains("7777"));
        assert!(h.join().unwrap().to_ascii_lowercase().contains("authorization: bearer sk-oa-profile-7777"));
        let other = ModelsRequest { profile: Some("oa".into()), provider: Some("gemini".into()), ..Default::default() };
        assert_eq!(models(other).await.unwrap_err().0, StatusCode::BAD_REQUEST);

        // Provider failures are a 502 that carries the provider's message, never the key.
        let (base, h) = fake_api(401, r#"{"error":{"message":"invalid x-api-key"}}"#);
        let other = |key: Option<&str>| ModelsRequest {
            base_url: Some(base.clone()),
            api_key: key.map(Into::into),
            ..Default::default()
        };
        let e = models(other(None)).await.unwrap_err();
        assert_eq!(
            (e.0, e.1.as_str()),
            (StatusCode::BAD_REQUEST, "enter an API key when testing a different base_url")
        );
        let e = models(other(Some("sk-ant-typed-8888"))).await.unwrap_err();
        assert_eq!((e.0, e.1.as_str()), (StatusCode::BAD_GATEWAY, "LLM HTTP 401: invalid x-api-key"));
        assert!(!h.join().unwrap().contains("5555"), "the stored key never left for another server");
        let audit = s.store.audit_recent(1).unwrap();
        let port = base.rsplit(':').next().unwrap();
        assert_eq!(audit[0].action, "llm.models");
        assert_eq!(audit[0].detail, format!("provider=anthropic host=127.0.0.1:{port} ok=false"));
    }

    #[tokio::test]
    async fn a_keyless_profile_on_another_host_never_inherits_the_shared_key() {
        crate::secrets::init_for_test();
        let s = Arc::new(State::for_test());
        let admin = Principal::for_test(&s, "admin", "admin", false);
        s.store.set_setting(KEY, &crate::secrets::seal("sk-ant-shared-6060").unwrap(), "t", 1).unwrap();
        upsert(&s, "elsewhere", "anthropic", "claude-haiku-5-5", None, "https://other.example", "fast");
        upsert(&s, "home", "anthropic", "claude-haiku-5-5", None, "", "strong");

        let v = profiles::list_profiles(&s, &admin).unwrap();
        let by_name = |n: &str| v["profiles"].as_array().unwrap().iter().find(|p| p["name"] == n).unwrap().clone();
        assert_eq!(
            (by_name("elsewhere")["inherits_default_key"].clone(), by_name("elsewhere")["configured"].clone()),
            (json!(false), json!(false))
        );
        assert_eq!(
            (by_name("home")["inherits_default_key"].clone(), by_name("home")["configured"].clone()),
            (json!(true), json!(true))
        );

        let e = profiles::resolve_profile_override(&s, None, Some("elsewhere"), None).unwrap_err();
        assert!(matches!(e, LlmError::NotConfigured(_)), "{e:?}");
        assert_eq!(profiles::resolve_profile_override(&s, None, Some("home"), None).unwrap().name, "home");

        let probe = TestRequest { profile: Some("elsewhere".into()), ..Default::default() };
        let e = test_connection(s.clone(), admin.clone(), probe).await.unwrap_err();
        assert_eq!(e.0, StatusCode::BAD_REQUEST);
        let e =
            list_models(s.clone(), admin, ModelsRequest { profile: Some("elsewhere".into()), ..Default::default() })
                .await
                .unwrap_err();
        assert_eq!(
            (e.0, e.1.as_str()),
            (StatusCode::BAD_REQUEST, "enter an API key when testing a different base_url")
        );
    }

    #[test]
    fn readiness_follows_the_routes_not_any_key() {
        let s = State::for_test();
        let admin = Principal::for_test(&s, "admin", "admin", false);
        let ready = |s: &State| {
            let v = view(s, &admin).unwrap();
            let f = |k: &str| v[k].as_bool().unwrap();
            (
                f("configured"),
                f("shared_configured"),
                f("schedule_configured"),
                crate::ai::profiles::route_status(s, "book_ai").2,
            )
        };
        assert_eq!(ready(&s), (false, false, false, false));
        // A keyless loopback OpenAI profile on the strong tier: schedule and ask routes use it,
        // the book_ai route (fast tier) still falls to the unconfigured shared provider.
        upsert(&s, "local", "openai", "llama3", None, "http://127.0.0.1:11434", "strong");
        assert_eq!(ready(&s), (true, false, true, false));
        assert_eq!(crate::ai::profiles::route_status(&s, "ask_ticket"), (Provider::OpenAi, "llama3".to_string(), true));
    }

    #[test]
    fn a_failed_settings_save_never_pairs_a_new_key_with_the_old_base_url() {
        crate::secrets::init_for_test();
        let s = State::for_test();
        let admin = Principal::for_test(&s, "admin", "admin", false);
        update(
            &s,
            &admin,
            &Update {
                api_key: Some("sk-ant-old-key-1111".into()),
                base_url: Some("https://api.anthropic.com".into()),
                ..Default::default()
            },
        )
        .unwrap();
        // The key is written before base_url; make the base_url write fail.
        let trap = format!(
            "CREATE TRIGGER trap BEFORE UPDATE ON setting WHEN NEW.key='{BASE_URL}' BEGIN SELECT RAISE(ABORT, 'disk full'); END;"
        );
        s.store.db.lock().unwrap().execute_batch(&trap).unwrap();
        let moved = Update {
            api_key: Some("sk-proxy-new-2222".into()),
            base_url: Some("https://proxy.example".into()),
            ..Default::default()
        };
        let e = update(&s, &admin, &moved).unwrap_err();
        assert_eq!(e.0, StatusCode::INTERNAL_SERVER_ERROR, "{}", e.1);
        let shared = profiles::shared_endpoint_snapshot(&s);
        assert_eq!(shared.base_url, "https://api.anthropic.com");
        assert_eq!(
            crate::secrets::open(&shared.key_sealed.unwrap()).unwrap(),
            "sk-ant-old-key-1111",
            "the new key was rolled back"
        );
        assert_eq!(profiles::setting(&s, profiles::HINT).as_deref(), Some("1111"));
        assert!(!s
            .store
            .audit_recent(5)
            .unwrap()
            .iter()
            .any(|a| a.action == "llm.key_set" && a.detail.contains("2222")));

        s.store.db.lock().unwrap().execute_batch("DROP TRIGGER trap;").unwrap();
        update(&s, &admin, &moved).unwrap();
        let shared = profiles::shared_endpoint_snapshot(&s);
        assert_eq!(shared.base_url, "https://proxy.example");
        assert_eq!(crate::secrets::open(&shared.key_sealed.unwrap()).unwrap(), "sk-proxy-new-2222");
    }

    #[tokio::test]
    async fn a_stored_key_is_never_sent_to_a_new_base_url_host() {
        crate::secrets::init_for_test();
        let s = Arc::new(State::for_test());
        let admin = Principal::for_test(&s, "admin", "admin", false);
        s.store.set_setting(KEY, &crate::secrets::seal("sk-ant-stored-4242").unwrap(), "t", 1).unwrap();

        // The settings test probe refuses to carry the stored key to another host.
        let b = TestRequest { base_url: Some("https://evil.example".into()), ..Default::default() };
        let e = test_connection(s.clone(), admin.clone(), b).await.unwrap_err();
        assert_eq!(
            (e.0, e.1.as_str()),
            (StatusCode::BAD_REQUEST, "enter an API key when testing a different base_url")
        );

        // Saving a new host keeps the key only when it is re-entered or removed.
        let moved = Update { base_url: Some("https://evil.example/v1".into()), ..Default::default() };
        let e = update(&s, &admin, &moved).unwrap_err();
        assert_eq!(
            (e.0, e.1.as_str()),
            (StatusCode::BAD_REQUEST, "enter a new API key or remove the stored key when changing base_url host")
        );
        assert_eq!(base_url(&s), DEFAULT_BASE_URL, "nothing saved on refusal");
        update(&s, &admin, &Update { base_url: Some("https://api.anthropic.com/".into()), ..Default::default() })
            .unwrap();
        let rekeyed = Update { api_key: Some("sk-proxy-key-0001".into()), ..moved };
        assert_eq!(update(&s, &admin, &rekeyed).unwrap()["base_url"], "https://evil.example/v1");
        let removed = Update { base_url: Some("https://other.example".into()), remove_key: true, ..Default::default() };
        assert_eq!(update(&s, &admin, &removed).unwrap()["base_url"], "https://other.example");

        // A profile's own key stays with the host it was entered for.
        upsert(&s, "p1", "anthropic", "", Some("sk-ant-prof-1111"), "", "strong");
        let admin_p = |base: &str, key: Option<&str>, remove_key: bool| profiles::ProfileUpsert {
            provider: "anthropic".into(),
            base_url: base.into(),
            api_key: key.map(Into::into),
            remove_key,
            ..Default::default()
        };
        let e = profiles::upsert_profile(&s, &admin, "p1", &admin_p("https://evil.example", None, false)).unwrap_err();
        assert_eq!(e.0, StatusCode::BAD_REQUEST);
        profiles::upsert_profile(&s, &admin, "p1", &admin_p("https://api.anthropic.com", None, false)).unwrap();
        profiles::upsert_profile(&s, &admin, "p1", &admin_p("https://evil.example", Some("sk-new-key-2222"), false))
            .unwrap();
        profiles::upsert_profile(&s, &admin, "p1", &admin_p("https://third.example", None, true)).unwrap();

        // `default` names the shared provider settings, never a profile row.
        for name in ["default", "Default"] {
            let e =
                profiles::upsert_profile(&s, &admin, name, &admin_p("", Some("sk-ant-dflt-3333"), false)).unwrap_err();
            assert_eq!(
                (e.0, e.1.as_str()),
                (StatusCode::BAD_REQUEST, "profile name 'default' is reserved for the shared default provider")
            );
        }
    }

    #[tokio::test]
    async fn settings_test_endpoint_uses_a_saved_profile() {
        crate::secrets::init_for_test();
        let s = Arc::new(State::for_test());
        let admin = Principal::for_test(&s, "admin", "admin", false);
        let (base, h) = fake_api(
            200,
            r#"{"model":"claude-sonnet-5-5","stop_reason":"end_turn","content":[{"type":"text","text":"OK"}],"usage":{"input_tokens":3,"output_tokens":1}}"#,
        );
        upsert(&s, "strong", "anthropic", "claude-sonnet-5-5", Some("sk-ant-strong-3333"), &base, "strong");
        let b = TestRequest { profile: Some("strong".into()), ..Default::default() };
        let v = test_connection(s.clone(), admin.clone(), b).await.unwrap();
        assert_eq!((v["ok"].clone(), v["model"].clone()), (json!(true), json!("claude-sonnet-5-5")));
        let req = h.join().unwrap();
        assert!(req.to_ascii_lowercase().contains("x-api-key: sk-ant-strong-3333"));
        assert!(req.contains(r#""model":"claude-sonnet-5-5""#), "the profile's model is the default");
        assert!(!v.to_string().contains("3333"));
        assert!(!configured(&s) || setting_is_empty(&s, KEY), "a test never stores a key");
    }

    fn setting_is_empty(s: &State, k: &str) -> bool {
        s.store.setting(k).unwrap().unwrap_or_default().is_empty()
    }

    #[test]
    fn book_ai_calls_honor_tier_and_profile_options() {
        let ok = |model: &'static str, text: &'static str| -> &'static str {
            Box::leak(
                format!(r#"{{"model":"{model}","stop_reason":"end_turn","content":[{{"type":"text","text":{text}}}],"usage":{{"input_tokens":1,"output_tokens":1}}}}"#)
                    .into_boxed_str(),
            )
        };
        let (base, h) = fake_api_seq(vec![
            (200, "", ok("claude-sonnet-5-5", r#""strong answer""#)),
            (200, "", ok("claude-haiku-5-5", r#""{\"ok\":true}""#)),
        ]);
        let s = state_with(&base);
        upsert(&s, "fast", "anthropic", "claude-haiku-5-5", None, &base, "fast");
        upsert(&s, "strong", "anthropic", "claude-sonnet-5-5", None, &base, "strong");

        let (v, usage) = call(&s, "ask", "deep question", &json!({"tier": "strong"})).unwrap();
        assert_eq!((v, usage["model"].clone()), (json!("strong answer"), json!("claude-sonnet-5-5")));
        let (v, _) = call(&s, "struct", "quick check", &json!({"profile": "fast"})).unwrap();
        assert_eq!(v, json!({"ok": true}));
        let reqs = h.join().unwrap();
        assert!(reqs[0].contains(r#""model":"claude-sonnet-5-5""#), "tier strong beats the book_ai fast route");
        assert!(reqs[1].contains(r#""model":"claude-haiku-5-5""#));

        // Bad options fail before any provider call (the fake API above is already closed).
        let e = call(&s, "ask", "x", &json!({"tier": "huge"})).unwrap_err();
        assert_eq!(e, r#"opts.tier must be "fast" or "strong", got "huge""#);
        assert_eq!(call(&s, "ask", "x", &json!({"profile": 3})).unwrap_err(), "opts.profile must be a string");
        assert_eq!(call(&s, "ask", "x", &json!({"profile": "ghost"})).unwrap_err(), "unknown ai profile 'ghost'");
    }

    fn usage_statuses(s: &State) -> Vec<String> {
        let db = s.store.db.lock().unwrap();
        let mut q = db.prepare("SELECT status FROM llm_usage ORDER BY id").unwrap();
        q.query_map([], |r| r.get(0)).unwrap().flatten().collect()
    }

    /// INV-05: a retry wait longer than the caller has ends at the deadline, with no further attempt.
    #[test]
    fn a_retry_wait_never_outlasts_the_callers_deadline() {
        let (base, mock) = fake_api_seq(vec![(429, "retry-after: 30\r\n", r#"{"error":{"message":"slow down"}}"#)]);
        let s = state_with(&base);
        let started = std::time::Instant::now();
        let e = call_for(&s, &complete_req("ask", "q", &Value::Null, Some(now_ms() + 1_000))).unwrap_err();
        assert!(e.contains("deadline exceeded"), "{e}");
        assert!(started.elapsed() < Duration::from_secs(10), "{:?}", started.elapsed());
        assert_eq!(mock.join().unwrap().len(), 1, "one attempt");
        assert_eq!(usage_statuses(&s), vec!["confirmed_unbilled"], "the provider refused it");
    }

    /// INV-05: a provider that never answers is given up at the deadline; the request was sent, so
    /// its reservation stays counted.
    #[test]
    fn a_silent_provider_is_given_up_at_the_deadline_and_stays_counted() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://127.0.0.1:{}", l.local_addr().unwrap().port());
        let (done, hold) = std::sync::mpsc::channel::<()>();
        let mock = std::thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            read_http_request(&mut c);
            let _ = hold.recv_timeout(Duration::from_secs(30));
        });
        let s = state_with(&base);
        let started = std::time::Instant::now();
        let e = call_for(&s, &complete_req("ask", "q", &Value::Null, Some(now_ms() + 1_000))).unwrap_err();
        assert!(e.contains("deadline exceeded"), "{e}");
        assert!(started.elapsed() < Duration::from_secs(10), "{:?}", started.elapsed());
        assert_eq!(usage_statuses(&s), vec!["uncertain"]);
        done.send(()).unwrap();
        mock.join().unwrap();
    }

    /// INV-05: with no time left nothing is sent.
    #[test]
    fn a_call_past_its_deadline_is_never_sent() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let s = state_with(&format!("http://127.0.0.1:{}", l.local_addr().unwrap().port()));
        let e = call_for(&s, &complete_req("ask", "q", &Value::Null, Some(now_ms() - 1))).unwrap_err();
        assert!(e.contains("deadline exceeded"), "{e}");
        l.set_nonblocking(true).unwrap();
        assert!(l.accept().is_err(), "no connection was made");
        assert!(usage_statuses(&s).iter().all(|st| st == "confirmed_unbilled"), "{:?}", usage_statuses(&s));
    }
}
