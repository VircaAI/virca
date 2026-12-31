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

use std::time::Duration;

use serde_json::Value;

#[allow(unused_imports)]
pub use virca_ai::{
    builtin_prices_per_1m, compute_cost_micros, estimate_input_tokens, https_or_loopback, is_loopback,
    list_provider_models, micros_to_usd, send_provider, strip_fence, usd_to_micros, CanonicalMsg, ChatResponse,
    LlmError, Provider, ProviderRequest, StopReason, ToolCall, ToolDef, ToolResult, Usage, DEFAULT_BASE_URL,
    DEFAULT_MODEL,
};

#[allow(unused_imports)]
pub use budget::{
    abandon_stale_reservations, daily_budget_status, expire_stale_reservations, release_budget, reserve_budget,
    settle_budget, today_usage, usage_for_ref, RESERVATION_TTL_MS, SCHEMA,
};
#[allow(unused_imports)]
pub use complete::call_for;
#[allow(unused_imports)]
pub use profiles::{
    ask_max_cost_micros, ask_max_cost_usd, ask_max_tokens, ask_max_turns, ask_wait_timeout_hours, base_url, configured,
    daily_max_cost_micros, daily_max_cost_usd, daily_max_tokens, daily_schedule_share_pct, max_calls_per_run,
    max_tool_output_bytes, model, price_input_per_1m, price_output_per_1m, provider,
};
#[allow(unused_imports)]
pub use routes::{list_models, test_connection, update, view, ModelsRequest, TestRequest, Update};

use crate::state::State;

const HTTP_TIMEOUT_SECS: u64 = 300;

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

/// Sends one canonical chat request against the configured LLM provider (or routed `ai_profile`)
/// with atomic SQLite budget reservation and settlement. Blocking: run inside `spawn_blocking`.
pub fn chat(s: &State, req: &ChatRequest) -> Result<ChatResponse, LlmError> {
    let (to, usage_id) = reserve_call(s, req)?;
    let wire = req.as_provider_request();
    let timeout = Duration::from_secs(HTTP_TIMEOUT_SECS);
    let res = send_provider(to.provider, &to.base_url, &to.api_key, &to.model, &wire, timeout);
    settle_call(s, usage_id, &to, res)
}

/// Resolves where `req` goes and reserves its worst-case budget at the requested model's price.
fn reserve_call(s: &State, req: &ChatRequest) -> Result<(profiles::ResolvedProfile, i64), LlmError> {
    let to = profiles::resolve_profile_override(s, req.task.as_deref(), req.profile.as_deref(), req.tier.as_deref())?;
    let est_in = estimate_input_tokens(&req.system, &req.messages, &req.tools);
    let est_out = req.max_tokens.max(1);
    let estimate = Usage { input_tokens: est_in, output_tokens: est_out, ..Usage::default() };
    let usage_id = reserve_budget(
        s,
        to.provider,
        &to.model,
        &req.consumer,
        &req.ref_id,
        &req.requester,
        est_in.saturating_add(est_out),
        to.cost_micros("", &estimate),
    )?;
    Ok((to, usage_id))
}

/// Settles a call's reservation with what the provider billed: the answer's usage, or the usage
/// a failed call still carries (canceled or cut short after the provider answered). A call that
/// failed before the provider answered releases its reservation.
fn settle_call(
    s: &State,
    usage_id: i64,
    to: &profiles::ResolvedProfile,
    mut res: Result<ChatResponse, LlmError>,
) -> Result<ChatResponse, LlmError> {
    let billed = match &mut res {
        Ok(resp) => Some((resp.model.as_str(), &mut resp.usage)),
        Err(e) => e.partial_billing_mut(),
    };
    match billed {
        Some((answered_model, u)) => {
            u.cost_micros = to.cost_micros(answered_model, u);
            settle_budget(s, usage_id, u);
        }
        None => release_budget(s, usage_id),
    }
    res
}

/// Sends one canonical chat request with async `reqwest` SSE streaming, cooperative cancellation,
/// and atomic SQLite budget reservation/settlement.
pub async fn chat_stream(
    s: &State,
    req: &ChatRequest,
    cancel: &mut tokio::sync::watch::Receiver<bool>,
    on_delta: &(dyn Fn(&str) + Send + Sync),
) -> Result<ChatResponse, LlmError> {
    let (to, usage_id) = reserve_call(s, req)?;
    let wire = req.as_provider_request();
    let res = virca_ai::send_provider_stream(
        to.provider,
        &to.base_url,
        &to.api_key,
        &to.model,
        &wire,
        Duration::from_secs(HTTP_TIMEOUT_SECS),
        cancel,
        on_delta,
    )
    .await;
    settle_call(s, usage_id, &to, res)
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    use crate::api::StatusCode;
    use rusqlite::params;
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
        call_for(s, kind, prompt, opts, "book", "", "system")
    }

    fn read_http_request(c: &mut std::net::TcpStream) -> String {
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

    fn fake_api_seq(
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

    fn state_with(base: &str) -> State {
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

        let ref_usage = usage_for_ref(&s, "ask", "ask:1");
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
        }
    }

    fn priced_state(base: &str) -> State {
        let s = state_with(base);
        s.store.set_setting(PRICE_INPUT_PER_1M, "3.0", "t", 1).unwrap();
        s.store.set_setting(PRICE_OUTPUT_PER_1M, "15.0", "t", 1).unwrap();
        s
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
    async fn chat_stream_canceled_mid_answer_settles_what_was_used() {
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
        let Err(LlmError::CanceledPartial { usage, .. }) = res else { panic!("{res:?}") };
        assert!(usage.cost_micros > 0, "{usage:?}");
        let (status, input, output, micros) = usage_row(&s, "ask:cancel");
        assert_eq!(status, "settled", "a cancel after the answer began is billed, not released");
        assert_eq!(input, 1200);
        assert!(output >= 1 && micros as u64 == usage.cost_micros, "{output} {micros}");
    }

    #[tokio::test]
    async fn chat_stream_cut_off_mid_answer_settles_what_was_used() {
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
        let (status, input, output, micros) = usage_row(&s, "ask:eof");
        assert_eq!((status.as_str(), input), ("settled", 1200), "an answer that broke off is billed, not expired");
        assert!(output >= 1 && micros > 0 && micros as u64 == usage.cost_micros, "{output} {micros}");
    }

    /// A gateway alias (`production`) answered by a listed model: 100 input, 10 output and 10,000
    /// cache-read tokens at the prices set by hand (3 / 15) and that model's 0.05 cache-read rate.
    const ALIAS_ANSWER: &str = r#"{"model":"claude-opus-5-5","stop_reason":"end_turn","content":[{"type":"text","text":"ok"}],"usage":{"input_tokens":100,"output_tokens":10,"cache_read_input_tokens":10000}}"#;
    const ALIAS_CUT_CALL: &str = r#"{"model":"claude-opus-5-5","stop_reason":"max_tokens","content":[{"type":"tool_use","id":"t1","name":"restart","input":{}}],"usage":{"input_tokens":100,"output_tokens":10,"cache_read_input_tokens":10000}}"#;

    fn alias_state(base: &str, requested: &str) -> State {
        let s = priced_state(base);
        s.store.set_setting(MODEL, requested, "t", 1).unwrap();
        s
    }

    #[test]
    fn a_gateway_alias_settles_at_the_answering_models_rate() {
        for (answer, requested, micros) in [
            (ALIAS_ANSWER, "production", 1_950),
            (ALIAS_CUT_CALL, "production", 1_950),
            // An unlisted answer model falls back to the requested one.
            (
                r#"{"model":"m","stop_reason":"end_turn","content":[],"usage":{"input_tokens":100,"output_tokens":10,"cache_read_input_tokens":10000}}"#,
                "claude-opus-5-5",
                1_950,
            ),
        ] {
            let (base, h) = fake_api(200, answer);
            let s = alias_state(&base, requested);
            let mut res = chat(&s, &priced_req("ask:alias"));
            h.join().unwrap();
            let usage = match &mut res {
                Ok(resp) => &resp.usage,
                Err(e) => e.partial_usage_mut().expect("billed"),
            };
            assert_eq!(usage.cost_micros, micros, "{answer}");
            assert_eq!(usage_row(&s, "ask:alias").3, micros as i64, "{answer}");
        }
    }

    #[tokio::test]
    async fn a_streamed_gateway_alias_settles_at_the_answering_models_rate() {
        const START: &str = r#"data: {"type":"message_start","message":{"model":"claude-opus-5-5","usage":{"input_tokens":100,"cache_read_input_tokens":10000}}}"#;
        const FINISH: &str = "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":10}}\n\ndata: {\"type\":\"message_stop\"}\n\n";
        // Cut off, the 14 streamed bytes are estimated at 4 output tokens instead of 10.
        for (finish, micros) in [(FINISH, 1_950), ("", 1_860)] {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let base = format!("http://127.0.0.1:{}", l.local_addr().unwrap().port());
            let h = std::thread::spawn(move || {
                let (mut c, _) = l.accept().unwrap();
                read_http_request(&mut c);
                c.write_all(b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\nconnection: close\r\n\r\n")
                    .unwrap();
                c.write_all(format!("{START}\n\n{PARTIAL_DELTA}\n\n{finish}").as_bytes()).unwrap();
            });
            let s = alias_state(&base, "production");
            let (_tx, mut rx) = tokio::sync::watch::channel(false);
            let mut res = chat_stream(&s, &priced_req("ask:alias"), &mut rx, &|_: &str| {}).await;
            h.join().unwrap();
            assert_eq!(res.is_ok(), !finish.is_empty(), "{res:?}");
            let usage = match &mut res {
                Ok(resp) => &resp.usage,
                Err(e) => e.partial_usage_mut().expect("billed"),
            };
            assert_eq!(usage.cost_micros, micros);
            assert_eq!(usage_row(&s, "ask:alias").3, micros as i64);
        }
    }

    #[tokio::test]
    async fn a_connection_test_of_a_gateway_alias_reports_the_answering_models_cost() {
        let (base, h) = fake_api(200, ALIAS_ANSWER);
        let s = Arc::new(priced_state(&base));
        let admin = Principal::for_test(&s, "admin", "admin", false);
        let body = TestRequest { model: Some("production".into()), ..Default::default() };
        let r = test_connection(s, admin, body).await.unwrap();
        h.join().unwrap();
        assert_eq!(r["usage"]["cost_micros"], 1_950);
    }

    #[tokio::test]
    async fn a_connection_test_of_a_saved_profile_uses_the_profiles_manual_prices() {
        let (base_chat, h_chat) = fake_api(200, ALIAS_ANSWER);
        let (base_probe, h_probe) = fake_api(200, ALIAS_ANSWER);
        crate::secrets::init_for_test();
        let s = Arc::new(State::for_test());
        let admin = Principal::for_test(&s, "admin", "admin", false);
        profiles::upsert_profile(
            &s,
            &admin,
            "gateway",
            &profiles::ProfileUpsert {
                provider: "anthropic".into(),
                model: "production".into(),
                base_url: base_chat,
                api_key: Some("test-key-1234".into()),
                price_in: Some(3.0),
                price_out: Some(15.0),
                ..Default::default()
            },
        )
        .unwrap();
        let mut req = priced_req("ask:saved-profile");
        req.profile = Some("gateway".into());
        let chat_resp = chat(&s, &req).unwrap();
        assert!(h_chat.join().unwrap().contains("production"));
        assert_eq!(chat_resp.usage.cost_micros, 1_950);
        assert_eq!(usage_row(&s, "ask:saved-profile").3, 1_950);

        profiles::upsert_profile(
            &s,
            &admin,
            "gateway",
            &profiles::ProfileUpsert {
                provider: "anthropic".into(),
                model: "production".into(),
                base_url: base_probe,
                api_key: Some("test-key-1234".into()),
                price_in: Some(3.0),
                price_out: Some(15.0),
                ..Default::default()
            },
        )
        .unwrap();
        let body = TestRequest { profile: Some("gateway".into()), ..Default::default() };
        let probe_resp = test_connection(s, admin, body).await.unwrap();
        assert!(h_probe.join().unwrap().contains("production"));
        assert_eq!(probe_resp["usage"]["cost_micros"], 1_950);
    }

    #[test]
    fn a_settled_answer_bills_cache_reads_at_the_models_rate() {
        const ANSWER: &str = r#"{"model":"m","stop_reason":"end_turn","content":[{"type":"text","text":"ok"}],"usage":{"input_tokens":1000,"output_tokens":100,"cache_read_input_tokens":10000}}"#;
        for (model, cache_micros) in [("claude-opus-5-5", 1_500), ("claude-opus-4-6", 3_000)] {
            let expected = 3_000 + 1_500 + cache_micros;
            let (base, h) = fake_api(200, ANSWER);
            let s = priced_state(&base);
            s.store.set_setting(MODEL, model, "t", 1).unwrap();
            let resp = chat(&s, &priced_req("ask:rate")).unwrap();
            h.join().unwrap();
            assert_eq!(resp.usage.cost_micros, expected, "{model}");
            assert_eq!(usage_row(&s, "ask:rate").3, expected as i64, "{model}");
        }
    }

    #[tokio::test]
    async fn a_cut_off_answer_bills_cache_reads_at_the_models_rate() {
        const START: &str = r#"data: {"type":"message_start","message":{"model":"m","usage":{"input_tokens":1000,"cache_read_input_tokens":10000}}}"#;
        for (model, cache_micros) in [("claude-opus-5-5", 1_500), ("claude-opus-4-6", 3_000)] {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let base = format!("http://127.0.0.1:{}", l.local_addr().unwrap().port());
            let h = std::thread::spawn(move || {
                let (mut c, _) = l.accept().unwrap();
                read_http_request(&mut c);
                c.write_all(b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\nconnection: close\r\n\r\n")
                    .unwrap();
                c.write_all(format!("{START}\n\n{PARTIAL_DELTA}\n\n").as_bytes()).unwrap();
            });
            let s = priced_state(&base);
            s.store.set_setting(MODEL, model, "t", 1).unwrap();
            let (_tx, mut rx) = tokio::sync::watch::channel(false);
            let res = chat_stream(&s, &priced_req("ask:cut-rate"), &mut rx, &|_: &str| {}).await;
            h.join().unwrap();
            let Err(LlmError::Interrupted { usage, .. }) = res else { panic!("{res:?}") };
            let expected = 3_000 + cache_micros + usage.output_tokens * 15;
            assert_eq!(usage.cost_micros, expected, "{model}");
            assert_eq!(usage_row(&s, "ask:cut-rate").3, expected as i64, "{model}");
        }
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

        let exp_id = reserve_budget(&s, Provider::Anthropic, "m", "ask", "ask:exp", "a", 10, 0).unwrap();
        expire_stale_reservations(&s, now_ms() + RESERVATION_TTL_MS + 1000);
        {
            let db = s.store.db.lock().unwrap();
            let status: String =
                db.query_row("SELECT status FROM llm_usage WHERE id=?1", params![exp_id], |r| r.get(0)).unwrap();
            assert_eq!(status, "expired");
        }
        let stale_id = reserve_budget(&s, Provider::Anthropic, "m", "ask", "ask:stale", "a", 10, 0).unwrap();
        assert!(stale_id > 0);
        abandon_stale_reservations(&s);
        let db = s.store.db.lock().unwrap();
        let status: String =
            db.query_row("SELECT status FROM llm_usage WHERE id=?1", params![stale_id], |r| r.get(0)).unwrap();
        assert_eq!(status, "expired");
    }

    #[test]
    fn schedule_share_cap_protects_human_budget() {
        crate::secrets::init_for_test();
        let s = State::for_test();
        s.store.set_setting(DAILY_MAX_COST_USD, "1.00", "t", 1).unwrap();
        s.store.set_setting(DAILY_MAX_TOKENS, "0", "t", 1).unwrap();
        s.store.set_setting(DAILY_SCHEDULE_SHARE_PCT, "50", "t", 1).unwrap();

        let id1 = reserve_budget(&s, Provider::Anthropic, "m", "schedule", "sched:1", "alice", 100, 300_000).unwrap();
        assert!(id1 > 0);
        let err =
            reserve_budget(&s, Provider::Anthropic, "m", "schedule", "sched:2", "alice", 100, 250_000).unwrap_err();
        assert!(matches!(err, LlmError::BudgetExceeded(_)));
        let id2 = reserve_budget(&s, Provider::Anthropic, "m", "ask", "ask:1", "alice", 100, 400_000).unwrap();
        assert!(id2 > 0);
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
}
