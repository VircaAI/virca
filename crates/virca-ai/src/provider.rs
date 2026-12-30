// SPDX-License-Identifier: AGPL-3.0-only

//! Provider wire codecs (Anthropic Messages, OpenAI Chat Completions, Google Gemini generateContent)
//! and HTTP retry helper.

use std::any::Any;
use std::net::{SocketAddr, ToSocketAddrs};
use std::time::{Duration, Instant};

use serde_json::{json, Map, Value};

use crate::pricing::estimate_input_tokens;
use crate::runtime::BoxFuture;
use crate::types::{CanonicalMsg, ChatResponse, LlmError, Provider, ProviderRequest, StopReason, ToolCall, Usage};

const API_VERSION: &str = "2026-10-21";
const MAX_RETRIES: u32 = 2;
const MAX_RETRY_AFTER_SECS: u64 = 10;

/// Models that take server-side refusal fallbacks (`fallbacks: "default"`).
const FALLBACK_MODELS: &[&str] =
    &["claude-fable-5-2", "claude-fable-5-1", "claude-opus-5-5", "claude-opus-5", "claude-sonnet-5-5"];

/// Strips a ```json fence if the model added one.
pub fn strip_fence(t: &str) -> &str {
    let t = t.trim();
    let Some(rest) = t.strip_prefix("```") else { return t };
    let rest = rest.split_once('\n').map(|x| x.1).unwrap_or(rest);
    rest.strip_suffix("```").unwrap_or(rest).trim()
}

/// Statuses that say the provider refused the request before running the model, so nothing was
/// billed: a rejected request (bad, unauthorized, not found, too large), a redirect, a rate limit,
/// and Anthropic's overload. After any other error status, 500 and 503 included, a server or a
/// gateway may have lost the answer of a model that ran.
fn refused_unrun(prov: Provider, status: u16) -> bool {
    matches!(status, 301 | 302 | 307 | 308 | 400..=405 | 413 | 415 | 422) || is_retryable_status(prov, status)
}

/// The refusals worth sending again: rate limited, overloaded.
fn is_retryable_status(prov: Provider, status: u16) -> bool {
    status == 429 || (status == 529 && prov == Provider::Anthropic)
}

fn retry_delay(attempt: u32, retry_after_hdr: Option<&str>) -> Duration {
    if let Some(raw) = retry_after_hdr {
        if let Ok(secs) = raw.trim().parse::<u64>() {
            return Duration::from_secs(secs.min(MAX_RETRY_AFTER_SECS));
        }
    }
    match attempt {
        0 => Duration::from_millis(500),
        _ => Duration::from_millis(1500),
    }
}

/// What the caller holds while one request is on the wire (a concurrency slot, say).
pub type AttemptGuard = Box<dyn Any + Send>;

/// What the caller controls around each outbound attempt of one provider call.
pub trait AttemptGate: Send + Sync {
    /// Before a request goes on the wire: the guard returned is held until the attempt ends.
    fn begin_blocking(&self) -> Result<AttemptGuard, LlmError>;
    /// [`AttemptGate::begin_blocking`] for the streaming path.
    fn begin<'a>(&'a self) -> BoxFuture<'a, Result<AttemptGuard, LlmError>>;
    /// The attempt just begun was not billed: it never reached the provider, or got an HTTP error
    /// in place of an answer.
    fn not_billed(&self);
    /// Whether the provider's counts of the answer account for it. Until it says `true`, and again
    /// after `false` (a later total the counts do not add up to), the usage a call returns is
    /// missing, partial or estimated. The last word holds.
    fn usage_reported(&self, complete: bool);
}

/// Limits on one provider call beyond its per-attempt timeout.
#[derive(Clone, Copy, Default)]
pub struct CallControl<'a> {
    /// No attempt, backoff or read lasts past this.
    pub deadline: Option<Instant>,
    pub gate: Option<&'a dyn AttemptGate>,
}

const DEADLINE_PASSED: &str = "the request's deadline passed before the model answered";

impl CallControl<'_> {
    /// Time left before the deadline (None: no deadline), an error once it has passed.
    fn left(&self) -> Result<Option<Duration>, LlmError> {
        match self.deadline.map(|d| d.saturating_duration_since(Instant::now())) {
            Some(left) if left.is_zero() => Err(LlmError::DeadlineExceeded(DEADLINE_PASSED.into())),
            left => Ok(left),
        }
    }

    fn attempt_timeout(&self, timeout: Duration) -> Result<Duration, LlmError> {
        Ok(self.left()?.map_or(timeout, |left| left.min(timeout)))
    }

    fn backoff(&self, delay: Duration) -> Duration {
        self.deadline.map_or(delay, |d| delay.min(d.saturating_duration_since(Instant::now())))
    }

    fn not_billed(&self) {
        if let Some(g) = self.gate {
            g.not_billed();
        }
    }

    fn usage_reported(&self, complete: bool) {
        if let Some(g) = self.gate {
            g.usage_reported(complete);
        }
    }

    /// Tells the gate when a non-streamed answer carries the provider's counts.
    fn note_usage(&self, prov: Provider, resp: &Value) {
        if usage_reported(prov, resp) {
            self.usage_reported(true);
        }
    }

    /// A broken or unreadable answer that the deadline caused says so.
    fn after(&self, err: LlmError) -> LlmError {
        match (&err, self.left()) {
            (LlmError::Transport(_) | LlmError::Protocol(_), Err(deadline)) => deadline,
            _ => err,
        }
    }
}

/// Transport failures that happen before the request is written.
fn never_sent(kind: ureq::ErrorKind) -> bool {
    use ureq::ErrorKind::*;
    matches!(
        kind,
        Dns | ConnectionFailed | InvalidUrl | UnknownScheme | InsecureRequestHttpsOnly | InvalidProxyUrl | ProxyConnect
    ) || kind == ProxyUnauthorized
}

fn extract_http_error_message(r: ureq::Response) -> String {
    parse_error_body(&r.into_string().unwrap_or_default())
}

/// Looks up the addresses of `host:port`.
type Lookup = fn(&str) -> std::io::Result<Vec<SocketAddr>>;

fn system_lookup(netloc: &str) -> std::io::Result<Vec<SocketAddr>> {
    netloc.to_socket_addrs().map(Iterator::collect)
}

/// `lookup`, given up after `limit`: the system resolver takes no timeout and ureq sets none on it.
/// A lookup given up on ends by itself on its thread.
fn lookup_within(limit: Duration, netloc: &str, lookup: Lookup) -> std::io::Result<Vec<SocketAddr>> {
    let (tx, rx) = std::sync::mpsc::channel();
    let netloc = netloc.to_string();
    std::thread::Builder::new().name("llm-dns".into()).spawn(move || {
        let _ = tx.send(lookup(&netloc));
    })?;
    rx.recv_timeout(limit).unwrap_or_else(|_| {
        Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "the name lookup did not finish in time"))
    })
}

/// Outbound LLM calls never follow redirects: a redirect would resend the API key elsewhere.
/// The name lookup and the connect end with `timeout`: ureq's own 30 s connect timeout would
/// otherwise outlast a shorter one.
fn ureq_agent(timeout: Duration) -> ureq::Agent {
    agent_looking_up(timeout, system_lookup)
}

fn agent_looking_up(timeout: Duration, lookup: Lookup) -> ureq::Agent {
    ureq::AgentBuilder::new()
        .resolver(move |netloc: &str| lookup_within(timeout, netloc, lookup))
        .timeout_connect(timeout)
        .timeout(timeout)
        .redirects(0)
        .build()
}

fn post_json_with_retry(
    prov: Provider,
    url: &str,
    headers: &[(&str, &str)],
    body: &Value,
    timeout: Duration,
    control: CallControl,
) -> Result<Value, LlmError> {
    for attempt in 0..=MAX_RETRIES {
        control.left()?;
        let guard = control.gate.map(|g| g.begin_blocking()).transpose()?;
        let attempt_timeout = control.attempt_timeout(timeout).inspect_err(|_| control.not_billed())?;
        let agent = ureq_agent(attempt_timeout);
        let mut req = agent.post(url).timeout(attempt_timeout).set("content-type", "application/json");
        for (k, v) in headers {
            req = req.set(k, v);
        }
        match req.send_json(body.clone()) {
            Ok(r) if r.status() >= 300 => {
                if refused_unrun(prov, r.status()) {
                    control.not_billed();
                }
                return Err(LlmError::Http { status: r.status(), message: "redirects are not followed".into() });
            }
            Ok(r) => {
                return r
                    .into_json::<Value>()
                    .map_err(|e| control.after(LlmError::Protocol(format!("LLM response unreadable: {e}"))));
            }
            Err(ureq::Error::Status(code, r)) => {
                if refused_unrun(prov, code) {
                    control.not_billed();
                }
                if is_retryable_status(prov, code) && attempt < MAX_RETRIES {
                    let delay = retry_delay(attempt, r.header("retry-after"));
                    drop(guard);
                    std::thread::sleep(control.backoff(delay));
                    continue;
                }
                let message = extract_http_error_message(r);
                return Err(LlmError::Http { status: code, message });
            }
            Err(ureq::Error::Transport(t)) => {
                if never_sent(t.kind()) {
                    control.not_billed();
                }
                return Err(control.after(LlmError::Transport(t.to_string())));
            }
        }
    }
    Err(LlmError::Transport("exhausted retries".into()))
}

pub fn send_provider(
    prov: Provider,
    base: &str,
    key: &str,
    model_id: &str,
    req: &ProviderRequest,
    timeout: Duration,
) -> Result<ChatResponse, LlmError> {
    send_provider_with(prov, base, key, model_id, req, timeout, CallControl::default())
}

/// [`send_provider`] under a deadline and an attempt gate.
pub fn send_provider_with(
    prov: Provider,
    base: &str,
    key: &str,
    model_id: &str,
    req: &ProviderRequest,
    timeout: Duration,
    control: CallControl,
) -> Result<ChatResponse, LlmError> {
    match prov {
        Provider::Anthropic => send_anthropic(base, key, model_id, req, timeout, control),
        Provider::OpenAi => send_openai(base, key, model_id, req, timeout, control),
        Provider::Gemini => send_gemini(base, key, model_id, req, timeout, control),
    }
}

const MAX_LISTED_MODELS: usize = 200;

/// Lists the model ids `prov` serves at `base` (one GET, no retries). Ids are trimmed, must be
/// 1-128 chars without whitespace, and come back deduplicated in provider order, at most 200.
pub fn list_provider_models(prov: Provider, base: &str, key: &str, timeout: Duration) -> Result<Vec<String>, LlmError> {
    let base = base.trim_end_matches('/');
    let agent = ureq_agent(timeout);
    let req = match prov {
        Provider::Anthropic => agent
            .get(&format!("{base}/v1/models?limit=1000"))
            .set("x-api-key", key)
            .set("anthropic-version", API_VERSION),
        Provider::OpenAi => {
            let req = agent.get(&format!("{base}/v1/models"));
            if key.is_empty() {
                req
            } else {
                req.set("authorization", &format!("Bearer {key}"))
            }
        }
        Provider::Gemini => {
            let req = agent.get(&format!("{base}/v1beta/models?pageSize=1000"));
            if key.is_empty() {
                req
            } else {
                req.set("x-goog-api-key", key)
            }
        }
    };
    let body: Value = match req.call() {
        Ok(r) if r.status() >= 300 => {
            return Err(LlmError::Http { status: r.status(), message: "redirects are not followed".into() });
        }
        Ok(r) => r.into_json().map_err(|e| LlmError::Protocol(format!("model list unreadable: {e}")))?,
        Err(ureq::Error::Status(status, r)) => {
            return Err(LlmError::Http { status, message: extract_http_error_message(r) });
        }
        Err(e) => return Err(LlmError::Transport(e.to_string())),
    };
    let raw: Vec<&str> = match prov {
        Provider::Anthropic | Provider::OpenAi => {
            body["data"].as_array().into_iter().flatten().filter_map(|m| m["id"].as_str()).collect()
        }
        Provider::Gemini => body["models"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|m| {
                m["supportedGenerationMethods"]
                    .as_array()
                    .is_none_or(|ms| ms.iter().any(|x| x.as_str() == Some("generateContent")))
            })
            .filter_map(|m| m["name"].as_str())
            .map(|n| n.trim().strip_prefix("models/").unwrap_or(n.trim()))
            .collect(),
    };
    let mut out: Vec<String> = Vec::new();
    for id in raw.into_iter().map(str::trim) {
        if id.is_empty() || id.len() > 128 || id.chars().any(char::is_whitespace) || out.iter().any(|x| x == id) {
            continue;
        }
        out.push(id.to_string());
        if out.len() == MAX_LISTED_MODELS {
            break;
        }
    }
    Ok(out)
}

fn send_anthropic(
    base: &str,
    key: &str,
    model_id: &str,
    req: &ProviderRequest,
    timeout: Duration,
    control: CallControl,
) -> Result<ChatResponse, LlmError> {
    let use_cache = !req.tools.is_empty();
    let last_tool_results_idx =
        if use_cache { req.messages.iter().rposition(|m| matches!(m, CanonicalMsg::ToolResults { .. })) } else { None };

    let mut messages = Vec::with_capacity(req.messages.len());
    for (idx, msg) in req.messages.iter().enumerate() {
        match msg {
            CanonicalMsg::User { text } => {
                messages.push(json!({"role": "user", "content": text}));
            }
            CanonicalMsg::Assistant { text, tool_calls } => {
                if tool_calls.is_empty() {
                    messages.push(json!({"role": "assistant", "content": text}));
                } else {
                    let mut blocks = Vec::new();
                    if !text.is_empty() {
                        blocks.push(json!({"type": "text", "text": text}));
                    }
                    for tc in tool_calls {
                        blocks.push(json!({
                            "type": "tool_use",
                            "id": tc.id,
                            "name": tc.name,
                            "input": tc.input,
                        }));
                    }
                    messages.push(json!({"role": "assistant", "content": blocks}));
                }
            }
            CanonicalMsg::ToolResults { results } => {
                let mut blocks = Vec::with_capacity(results.len());
                for (j, r) in results.iter().enumerate() {
                    let mut b = json!({
                        "type": "tool_result",
                        "tool_use_id": r.call_id,
                        "content": r.content,
                    });
                    if r.is_error {
                        b["is_error"] = json!(true);
                    }
                    if use_cache && Some(idx) == last_tool_results_idx && j + 1 == results.len() {
                        b["cache_control"] = json!({"type": "ephemeral"});
                    }
                    blocks.push(b);
                }
                messages.push(json!({"role": "user", "content": blocks}));
            }
        }
    }

    let mut body = json!({
        "model": model_id,
        "max_tokens": req.max_tokens,
        "messages": messages,
    });

    if !req.system.is_empty() {
        if use_cache {
            body["system"] = json!([{"type": "text", "text": req.system, "cache_control": {"type": "ephemeral"}}]);
        } else {
            body["system"] = json!(req.system);
        }
    }

    if !req.tools.is_empty() {
        let mut tools: Vec<Value> = req
            .tools
            .iter()
            .map(|t| {
                json!({
                    "name": t.name,
                    "description": t.description,
                    "input_schema": t.input_schema,
                })
            })
            .collect();
        if let Some(last) = tools.last_mut() {
            last["cache_control"] = json!({"type": "ephemeral"});
        }
        body["tools"] = Value::Array(tools);
    }

    if let Some(schema) = &req.json_schema {
        body["output_config"] = json!({"format": {"type": "json_schema", "schema": schema}});
    }

    let fallback = FALLBACK_MODELS.contains(&model_id);
    if fallback {
        body["fallbacks"] = json!("default");
    }

    let url = format!("{}/v1/messages", base.trim_end_matches('/'));
    let mut headers: Vec<(&str, &str)> = vec![("x-api-key", key), ("anthropic-version", API_VERSION)];
    if fallback {
        headers.push(("anthropic-beta", "server-side-fallback-2026-07-01"));
    }

    let resp = post_json_with_retry(Provider::Anthropic, &url, &headers, &body, timeout, control)?;
    control.note_usage(Provider::Anthropic, &resp);
    parse_json_response(Provider::Anthropic, model_id, &resp)
}

fn send_openai(
    base: &str,
    key: &str,
    model_id: &str,
    req: &ProviderRequest,
    timeout: Duration,
    control: CallControl,
) -> Result<ChatResponse, LlmError> {
    let mut messages = Vec::new();
    if !req.system.is_empty() {
        messages.push(json!({"role": "system", "content": req.system}));
    }
    for msg in &req.messages {
        match msg {
            CanonicalMsg::User { text } => {
                messages.push(json!({"role": "user", "content": text}));
            }
            CanonicalMsg::Assistant { text, tool_calls } => {
                if tool_calls.is_empty() {
                    messages.push(json!({"role": "assistant", "content": text}));
                } else {
                    let content = if text.is_empty() { Value::Null } else { json!(text) };
                    let tcs: Vec<Value> = tool_calls
                        .iter()
                        .map(|tc| {
                            json!({
                                "id": tc.id,
                                "type": "function",
                                "function": {
                                    "name": tc.name,
                                    "arguments": serde_json::to_string(&tc.input).unwrap_or_else(|_| "{}".into()),
                                }
                            })
                        })
                        .collect();
                    messages.push(json!({
                        "role": "assistant",
                        "content": content,
                        "tool_calls": tcs,
                    }));
                }
            }
            CanonicalMsg::ToolResults { results } => {
                for r in results {
                    messages.push(json!({
                        "role": "tool",
                        "tool_call_id": r.call_id,
                        "content": r.content,
                    }));
                }
            }
        }
    }

    let mut body = json!({
        "model": model_id,
        "max_tokens": req.max_tokens,
        "messages": messages,
    });

    if !req.tools.is_empty() {
        let tools: Vec<Value> = req
            .tools
            .iter()
            .map(|t| {
                json!({
                    "type": "function",
                    "function": {
                        "name": t.name,
                        "description": t.description,
                        "parameters": t.input_schema,
                    }
                })
            })
            .collect();
        body["tools"] = Value::Array(tools);
    }

    if let Some(schema) = &req.json_schema {
        body["response_format"] = json!({
            "type": "json_schema",
            "json_schema": {
                "name": "virca_output",
                "schema": schema,
            }
        });
    }

    let base_trimmed = base.trim_end_matches('/');
    let url = if base_trimmed.ends_with("/v1") {
        format!("{base_trimmed}/chat/completions")
    } else {
        format!("{base_trimmed}/v1/chat/completions")
    };

    let auth_value = if key.is_empty() { None } else { Some(format!("Bearer {key}")) };
    let mut headers: Vec<(&str, &str)> = Vec::new();
    if let Some(ref auth) = auth_value {
        headers.push(("Authorization", auth.as_str()));
    }

    let resp = post_json_with_retry(Provider::OpenAi, &url, &headers, &body, timeout, control)?;
    control.note_usage(Provider::OpenAi, &resp);
    parse_json_response(Provider::OpenAi, model_id, &resp)
}

/// Gemini `usageMetadata`. Thinking tokens (`thoughtsTokenCount`) are billed as output, so they
/// count as output tokens.
fn gemini_usage(um: &Value) -> Usage {
    let candidates = um["candidatesTokenCount"].as_u64().unwrap_or(0);
    let thoughts = um["thoughtsTokenCount"].as_u64().unwrap_or(0);
    Usage {
        input_tokens: um["promptTokenCount"].as_u64().unwrap_or(0),
        output_tokens: candidates.saturating_add(thoughts),
        cache_read_tokens: um["cachedContentTokenCount"].as_u64().unwrap_or(0),
        cache_write_tokens: 0,
        cost_micros: 0,
    }
}

fn sanitize_gemini_schema(v: &Value) -> Value {
    match v {
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (k, val) in map {
                if k == "additionalProperties" || k == "$schema" {
                    continue;
                }
                out.insert(k.clone(), sanitize_gemini_schema(val));
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(sanitize_gemini_schema).collect()),
        other => other.clone(),
    }
}

fn send_gemini(
    base: &str,
    key: &str,
    model_id: &str,
    req: &ProviderRequest,
    timeout: Duration,
    control: CallControl,
) -> Result<ChatResponse, LlmError> {
    let mut contents = Vec::with_capacity(req.messages.len());
    for msg in &req.messages {
        match msg {
            CanonicalMsg::User { text } => {
                contents.push(json!({"role": "user", "parts": [{"text": text}]}));
            }
            CanonicalMsg::Assistant { text, tool_calls } => {
                let mut parts = Vec::new();
                if !text.is_empty() {
                    parts.push(json!({"text": text}));
                }
                for tc in tool_calls {
                    let mut p = json!({
                        "functionCall": {
                            "name": tc.name,
                            "args": tc.input,
                        }
                    });
                    if let Some(sig) = tc.provider_meta.as_ref().and_then(|m| m.get("thoughtSignature")) {
                        p["thoughtSignature"] = sig.clone();
                    }
                    parts.push(p);
                }
                contents.push(json!({"role": "model", "parts": parts}));
            }
            CanonicalMsg::ToolResults { results } => {
                let parts: Vec<Value> = results
                    .iter()
                    .map(|r| {
                        json!({
                            "functionResponse": {
                                "name": r.tool_name,
                                "response": {
                                    "content": r.content,
                                    "is_error": r.is_error,
                                }
                            }
                        })
                    })
                    .collect();
                contents.push(json!({"role": "user", "parts": parts}));
            }
        }
    }

    let mut gen_config = json!({"maxOutputTokens": req.max_tokens});
    if let Some(schema) = &req.json_schema {
        gen_config["responseMimeType"] = json!("application/json");
        gen_config["responseSchema"] = sanitize_gemini_schema(schema);
    }

    let mut body = json!({
        "contents": contents,
        "generationConfig": gen_config,
    });

    if !req.system.is_empty() {
        body["systemInstruction"] = json!({"parts": [{"text": req.system}]});
    }

    if !req.tools.is_empty() {
        let decls: Vec<Value> = req
            .tools
            .iter()
            .map(|t| {
                json!({
                    "name": t.name,
                    "description": t.description,
                    "parameters": sanitize_gemini_schema(&t.input_schema),
                })
            })
            .collect();
        body["tools"] = json!([{"functionDeclarations": decls}]);
    }

    let url = format!("{}/v1beta/models/{}:generateContent", base.trim_end_matches('/'), model_id);
    let mut headers: Vec<(&str, &str)> = Vec::new();
    if !key.is_empty() {
        headers.push(("x-goog-api-key", key));
    }

    let resp = post_json_with_retry(Provider::Gemini, &url, &headers, &body, timeout, control)?;
    control.note_usage(Provider::Gemini, &resp);
    parse_json_response(Provider::Gemini, model_id, &resp)
}

// ---- async reqwest SSE streaming (Anthropic / OpenAI / Gemini) ----------------

fn build_anthropic_request(
    base: &str,
    key: &str,
    model_id: &str,
    req: &ProviderRequest,
    stream: bool,
) -> (String, Vec<(String, String)>, Value) {
    let use_cache = !req.tools.is_empty();
    let last_tool_results_idx =
        if use_cache { req.messages.iter().rposition(|m| matches!(m, CanonicalMsg::ToolResults { .. })) } else { None };

    let mut messages = Vec::with_capacity(req.messages.len());
    for (idx, msg) in req.messages.iter().enumerate() {
        match msg {
            CanonicalMsg::User { text } => {
                messages.push(json!({"role": "user", "content": text}));
            }
            CanonicalMsg::Assistant { text, tool_calls } => {
                if tool_calls.is_empty() {
                    messages.push(json!({"role": "assistant", "content": text}));
                } else {
                    let mut blocks = Vec::new();
                    if !text.is_empty() {
                        blocks.push(json!({"type": "text", "text": text}));
                    }
                    for tc in tool_calls {
                        blocks.push(json!({
                            "type": "tool_use",
                            "id": tc.id,
                            "name": tc.name,
                            "input": tc.input,
                        }));
                    }
                    messages.push(json!({"role": "assistant", "content": blocks}));
                }
            }
            CanonicalMsg::ToolResults { results } => {
                let mut blocks = Vec::with_capacity(results.len());
                for (j, r) in results.iter().enumerate() {
                    let mut b = json!({
                        "type": "tool_result",
                        "tool_use_id": r.call_id,
                        "content": r.content,
                    });
                    if r.is_error {
                        b["is_error"] = json!(true);
                    }
                    if use_cache && Some(idx) == last_tool_results_idx && j + 1 == results.len() {
                        b["cache_control"] = json!({"type": "ephemeral"});
                    }
                    blocks.push(b);
                }
                messages.push(json!({"role": "user", "content": blocks}));
            }
        }
    }

    let mut body = json!({
        "model": model_id,
        "max_tokens": req.max_tokens,
        "messages": messages,
    });
    if stream {
        body["stream"] = json!(true);
    }
    if !req.system.is_empty() {
        if use_cache {
            body["system"] = json!([{"type": "text", "text": req.system, "cache_control": {"type": "ephemeral"}}]);
        } else {
            body["system"] = json!(req.system);
        }
    }
    if !req.tools.is_empty() {
        let mut tools: Vec<Value> = req
            .tools
            .iter()
            .map(|t| json!({"name": t.name, "description": t.description, "input_schema": t.input_schema}))
            .collect();
        if let Some(last) = tools.last_mut() {
            last["cache_control"] = json!({"type": "ephemeral"});
        }
        body["tools"] = Value::Array(tools);
    }
    if let Some(schema) = &req.json_schema {
        body["output_config"] = json!({"format": {"type": "json_schema", "schema": schema}});
    }
    let fallback = FALLBACK_MODELS.contains(&model_id);
    if fallback {
        body["fallbacks"] = json!("default");
    }
    let url = format!("{}/v1/messages", base.trim_end_matches('/'));
    let mut headers =
        vec![("x-api-key".to_string(), key.to_string()), ("anthropic-version".to_string(), API_VERSION.to_string())];
    if fallback {
        headers.push(("anthropic-beta".to_string(), "server-side-fallback-2026-07-01".to_string()));
    }
    (url, headers, body)
}

fn build_openai_request(
    base: &str,
    key: &str,
    model_id: &str,
    req: &ProviderRequest,
    stream: bool,
) -> (String, Vec<(String, String)>, Value) {
    let mut messages = Vec::new();
    if !req.system.is_empty() {
        messages.push(json!({"role": "system", "content": req.system}));
    }
    for msg in &req.messages {
        match msg {
            CanonicalMsg::User { text } => messages.push(json!({"role": "user", "content": text})),
            CanonicalMsg::Assistant { text, tool_calls } => {
                if tool_calls.is_empty() {
                    messages.push(json!({"role": "assistant", "content": text}));
                } else {
                    let content = if text.is_empty() { Value::Null } else { json!(text) };
                    let tcs: Vec<Value> = tool_calls
                        .iter()
                        .map(|tc| {
                            json!({
                                "id": tc.id,
                                "type": "function",
                                "function": {
                                    "name": tc.name,
                                    "arguments": serde_json::to_string(&tc.input).unwrap_or_else(|_| "{}".into()),
                                }
                            })
                        })
                        .collect();
                    messages.push(json!({"role": "assistant", "content": content, "tool_calls": tcs}));
                }
            }
            CanonicalMsg::ToolResults { results } => {
                for r in results {
                    messages.push(json!({"role": "tool", "tool_call_id": r.call_id, "content": r.content}));
                }
            }
        }
    }
    let mut body = json!({"model": model_id, "max_tokens": req.max_tokens, "messages": messages});
    if stream {
        body["stream"] = json!(true);
        body["stream_options"] = json!({"include_usage": true});
    }
    if !req.tools.is_empty() {
        let tools: Vec<Value> = req
            .tools
            .iter()
            .map(|t| {
                json!({
                    "type": "function",
                    "function": {"name": t.name, "description": t.description, "parameters": t.input_schema}
                })
            })
            .collect();
        body["tools"] = Value::Array(tools);
    }
    if let Some(schema) = &req.json_schema {
        body["response_format"] =
            json!({"type": "json_schema", "json_schema": {"name": "virca_output", "schema": schema}});
    }
    let base_trimmed = base.trim_end_matches('/');
    let url = if base_trimmed.ends_with("/v1") {
        format!("{base_trimmed}/chat/completions")
    } else {
        format!("{base_trimmed}/v1/chat/completions")
    };
    let mut headers = Vec::new();
    if !key.is_empty() {
        headers.push(("Authorization".to_string(), format!("Bearer {key}")));
    }
    (url, headers, body)
}

fn build_gemini_request(
    base: &str,
    key: &str,
    model_id: &str,
    req: &ProviderRequest,
    stream: bool,
) -> (String, Vec<(String, String)>, Value) {
    let mut contents = Vec::with_capacity(req.messages.len());
    for msg in &req.messages {
        match msg {
            CanonicalMsg::User { text } => contents.push(json!({"role": "user", "parts": [{"text": text}]})),
            CanonicalMsg::Assistant { text, tool_calls } => {
                let mut parts = Vec::new();
                if !text.is_empty() {
                    parts.push(json!({"text": text}));
                }
                for tc in tool_calls {
                    let mut p = json!({"functionCall": {"name": tc.name, "args": tc.input}});
                    if let Some(sig) = tc.provider_meta.as_ref().and_then(|m| m.get("thoughtSignature")) {
                        p["thoughtSignature"] = sig.clone();
                    }
                    parts.push(p);
                }
                contents.push(json!({"role": "model", "parts": parts}));
            }
            CanonicalMsg::ToolResults { results } => {
                let parts: Vec<Value> = results
                    .iter()
                    .map(|r| {
                        json!({
                            "functionResponse": {
                                "name": r.tool_name,
                                "response": {"content": r.content, "is_error": r.is_error}
                            }
                        })
                    })
                    .collect();
                contents.push(json!({"role": "user", "parts": parts}));
            }
        }
    }
    let mut gen_config = json!({"maxOutputTokens": req.max_tokens});
    if let Some(schema) = &req.json_schema {
        gen_config["responseMimeType"] = json!("application/json");
        gen_config["responseSchema"] = sanitize_gemini_schema(schema);
    }
    let mut body = json!({"contents": contents, "generationConfig": gen_config});
    if !req.system.is_empty() {
        body["systemInstruction"] = json!({"parts": [{"text": req.system}]});
    }
    if !req.tools.is_empty() {
        let decls: Vec<Value> = req
            .tools
            .iter()
            .map(|t| json!({"name": t.name, "description": t.description, "parameters": sanitize_gemini_schema(&t.input_schema)}))
            .collect();
        body["tools"] = json!([{"functionDeclarations": decls}]);
    }
    let url = if stream {
        format!("{}/v1beta/models/{}:streamGenerateContent?alt=sse", base.trim_end_matches('/'), model_id)
    } else {
        format!("{}/v1beta/models/{}:generateContent", base.trim_end_matches('/'), model_id)
    };
    let mut headers = Vec::new();
    if !key.is_empty() {
        headers.push(("x-goog-api-key".to_string(), key.to_string()));
    }
    (url, headers, body)
}

fn parse_error_body(text: &str) -> String {
    if let Ok(v) = serde_json::from_str::<Value>(text) {
        if let Some(m) = v["error"]["message"].as_str() {
            return m.to_string();
        }
        if let Some(m) = v["message"].as_str() {
            return m.to_string();
        }
        if let Some(m) = v["error"].as_str() {
            return m.to_string();
        }
    }
    let trimmed = text.trim();
    if trimmed.len() > 300 {
        let mut end = 300;
        while !trimmed.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}…", &trimmed[..end])
    } else {
        trimmed.to_string()
    }
}

/// Whether a non-streamed answer carries counts that account for the whole call.
fn usage_reported(prov: Provider, resp: &Value) -> bool {
    match prov {
        Provider::Anthropic => counted(&resp["usage"], "input_tokens", "output_tokens"),
        Provider::OpenAi => openai_counted(&resp["usage"]),
        Provider::Gemini => {
            let um = &resp["usageMetadata"];
            gemini_counted(
                um["promptTokenCount"].as_u64(),
                um["candidatesTokenCount"].as_u64(),
                um["thoughtsTokenCount"].as_u64(),
                um["totalTokenCount"].as_u64(),
            )
        }
    }
}

/// Whether a usage object carries both of its counts.
fn counted(usage: &Value, input: &str, output: &str) -> bool {
    usage[input].is_u64() && usage[output].is_u64()
}

/// [`counted`] for OpenAI, whose total, when given, must be the sum of the two.
fn openai_counted(usage: &Value) -> bool {
    let sum = || usage["prompt_tokens"].as_u64()?.checked_add(usage["completion_tokens"].as_u64()?);
    counted(usage, "prompt_tokens", "completion_tokens")
        && usage["total_tokens"].as_u64().is_none_or(|total| sum() == Some(total))
}

/// Whether the counts gathered from a stream are what its latest total, if any, says they are.
fn adds_up(usage: &Usage, total: Option<u64>) -> bool {
    total.is_none_or(|total| usage.input_tokens.checked_add(usage.output_tokens) == Some(total))
}

/// Gemini leaves a zero count out. The counts account for the call when the total, if given, is
/// their sum, with nothing in it left unexplained; without a total the answer's count must be there.
fn gemini_counted(input: Option<u64>, candidates: Option<u64>, thoughts: Option<u64>, total: Option<u64>) -> bool {
    let Some(input) = input else { return false };
    match total {
        Some(total) => input.saturating_add(candidates.unwrap_or(0)).saturating_add(thoughts.unwrap_or(0)) == total,
        None => candidates.is_some(),
    }
}

/// One non-streamed answer. A 200 that carries an error object is an error; a tool call whose
/// arguments are cut short (`max_tokens`, unparsable JSON) is never returned as a call.
fn parse_json_response(prov: Provider, model_id: &str, resp: &Value) -> Result<ChatResponse, LlmError> {
    if resp["type"].as_str() == Some("error") || resp.get("error").is_some_and(|e| !e.is_null()) {
        return Err(provider_error(resp));
    }
    let r = parse_json_answer(prov, model_id, resp).map_err(|e| match e {
        // Billed all the same: the error carries the counts for the ledger.
        LlmError::Protocol(message) if usage_reported(prov, resp) => {
            LlmError::Interrupted { message, usage: response_usage(prov, resp) }
        }
        e => e,
    })?;
    if !r.tool_calls.is_empty() && r.stop_reason == StopReason::MaxTokens {
        let message = "the answer hit max_tokens inside a tool call; the tool call was not run".to_string();
        return Err(LlmError::IncompleteToolCall { message, usage: r.usage });
    }
    Ok(r)
}

/// The counts a non-streamed answer reports, 0 where it has none.
fn response_usage(prov: Provider, resp: &Value) -> Usage {
    let count = |v: &Value| v.as_u64().unwrap_or(0);
    let usage = &resp["usage"];
    match prov {
        Provider::Anthropic => Usage {
            input_tokens: count(&usage["input_tokens"]),
            output_tokens: count(&usage["output_tokens"]),
            cache_read_tokens: count(&usage["cache_read_input_tokens"]),
            cache_write_tokens: count(&usage["cache_creation_input_tokens"]),
            cost_micros: 0,
        },
        Provider::OpenAi => Usage {
            input_tokens: count(&usage["prompt_tokens"]),
            output_tokens: count(&usage["completion_tokens"]),
            cache_read_tokens: count(&usage["prompt_tokens_details"]["cached_tokens"]),
            cache_write_tokens: 0,
            cost_micros: 0,
        },
        Provider::Gemini => gemini_usage(&resp["usageMetadata"]),
    }
}

fn parse_json_answer(prov: Provider, model_id: &str, resp: &Value) -> Result<ChatResponse, LlmError> {
    let usage = response_usage(prov, resp);
    match prov {
        Provider::Anthropic => {
            let resp_model = resp["model"].as_str().unwrap_or(model_id).to_string();
            let mut text = String::new();
            let mut tool_calls = Vec::new();
            if let Some(arr) = resp["content"].as_array() {
                for block in arr {
                    match block["type"].as_str() {
                        Some("text") => {
                            if let Some(t) = block["text"].as_str() {
                                text.push_str(t);
                            }
                        }
                        Some("tool_use") => {
                            tool_calls.push(ToolCall {
                                id: block["id"].as_str().unwrap_or("").to_string(),
                                name: block["name"].as_str().unwrap_or("").to_string(),
                                input: block.get("input").cloned().unwrap_or_else(|| json!({})),
                                provider_meta: None,
                            });
                        }
                        _ => {}
                    }
                }
            }
            let (stop_reason, refusal_detail) = match resp["stop_reason"].as_str() {
                Some("refusal") => (
                    StopReason::Refusal,
                    Some(resp["stop_details"]["category"].as_str().unwrap_or("unspecified").to_string()),
                ),
                Some("tool_use") => (StopReason::ToolUse, None),
                Some("max_tokens") => (StopReason::MaxTokens, None),
                _ if !tool_calls.is_empty() => (StopReason::ToolUse, None),
                _ => (StopReason::EndTurn, None),
            };
            Ok(ChatResponse { provider: prov, model: resp_model, text, tool_calls, stop_reason, refusal_detail, usage })
        }
        Provider::OpenAi => {
            let resp_model = resp["model"].as_str().unwrap_or(model_id).to_string();
            let choice = resp["choices"]
                .as_array()
                .and_then(|a| a.first())
                .ok_or_else(|| LlmError::Protocol("OpenAI response missing choices[0]".into()))?;
            let msg = &choice["message"];
            let text = msg["content"].as_str().unwrap_or("").to_string();
            let cut = choice["finish_reason"].as_str() == Some("length");
            let mut tool_calls = Vec::new();
            if let Some(arr) = msg["tool_calls"].as_array() {
                for item in arr {
                    let id = item["id"].as_str().unwrap_or("").to_string();
                    let name = item["function"]["name"].as_str().unwrap_or("").to_string();
                    let input = match &item["function"]["arguments"] {
                        Value::String(s) if s.trim().is_empty() && !cut => json!({}),
                        Value::String(s) => match serde_json::from_str::<Value>(s) {
                            Ok(v) => v,
                            Err(e) => {
                                let message = format!(
                                    "tool call `{name}` arrived with incomplete arguments ({e}); it was not run"
                                );
                                return Err(LlmError::IncompleteToolCall { message, usage });
                            }
                        },
                        Value::Object(_) => item["function"]["arguments"].clone(),
                        _ => json!({}),
                    };
                    tool_calls.push(ToolCall { id, name, input, provider_meta: None });
                }
            }
            let (stop_reason, refusal_detail) = if let Some(refusal) = msg["refusal"].as_str().filter(|s| !s.is_empty())
            {
                (StopReason::Refusal, Some(refusal.to_string()))
            } else {
                match choice["finish_reason"].as_str() {
                    Some("content_filter") => (StopReason::Refusal, Some("content_filter".into())),
                    Some("tool_calls") | Some("function_call") => (StopReason::ToolUse, None),
                    Some("length") => (StopReason::MaxTokens, None),
                    _ if !tool_calls.is_empty() => (StopReason::ToolUse, None),
                    _ => (StopReason::EndTurn, None),
                }
            };
            Ok(ChatResponse { provider: prov, model: resp_model, text, tool_calls, stop_reason, refusal_detail, usage })
        }
        Provider::Gemini => {
            let resp_model = resp["modelVersion"].as_str().unwrap_or(model_id).to_string();
            let cand = match resp["candidates"].as_array().and_then(|a| a.first()) {
                Some(c) => c,
                None => {
                    if let Some(reason) = resp["promptFeedback"]["blockReason"].as_str() {
                        return Ok(ChatResponse {
                            provider: prov,
                            model: resp_model,
                            text: String::new(),
                            tool_calls: Vec::new(),
                            stop_reason: StopReason::Refusal,
                            refusal_detail: Some(reason.to_string()),
                            usage,
                        });
                    }
                    return Err(LlmError::Protocol("Gemini response missing candidates[0]".into()));
                }
            };
            let mut text = String::new();
            let mut tool_calls = Vec::new();
            if let Some(parts) = cand["content"]["parts"].as_array() {
                for part in parts {
                    if let Some(fc) = part.get("functionCall") {
                        let idx = tool_calls.len();
                        let name = fc["name"].as_str().unwrap_or("").to_string();
                        let input = fc.get("args").cloned().unwrap_or_else(|| json!({}));
                        let provider_meta = part.get("thoughtSignature").map(|sig| json!({"thoughtSignature": sig}));
                        tool_calls.push(ToolCall { id: format!("gemini_call_{idx}"), name, input, provider_meta });
                    } else if part.get("thought").and_then(Value::as_bool) != Some(true) {
                        if let Some(t) = part["text"].as_str() {
                            text.push_str(t);
                        }
                    }
                }
            }
            let (stop_reason, refusal_detail) = match cand["finishReason"].as_str() {
                Some(r @ ("SAFETY" | "RECITATION" | "PROHIBITED_CONTENT" | "BLOCKLIST" | "SPII")) => {
                    (StopReason::Refusal, Some(r.to_string()))
                }
                Some("MAX_TOKENS") => (StopReason::MaxTokens, None),
                _ if !tool_calls.is_empty() => (StopReason::ToolUse, None),
                _ => (StopReason::EndTurn, None),
            };
            Ok(ChatResponse { provider: prov, model: resp_model, text, tool_calls, stop_reason, refusal_detail, usage })
        }
    }
}

/// Async streaming LLM request powered by `reqwest 0.12` + `tokio::select!` cancellation.
/// Parses SSE chunks for Anthropic, OpenAI, and Gemini, invoking `on_delta` for each text token.
/// Automatically falls back to standard JSON parsing if the upstream returns `application/json`.
#[allow(clippy::too_many_arguments)]
pub async fn send_provider_stream(
    prov: Provider,
    base: &str,
    key: &str,
    model_id: &str,
    req: &ProviderRequest,
    timeout: Duration,
    cancel: &mut tokio::sync::watch::Receiver<bool>,
    on_delta: &(dyn Fn(&str) + Send + Sync),
) -> Result<ChatResponse, LlmError> {
    send_provider_stream_with(prov, base, key, model_id, req, timeout, cancel, on_delta, CallControl::default()).await
}

/// Waits for `work` unless the run is canceled first (`None`). A canceled-channel whose sender is
/// gone can no longer cancel, and a change that is not a cancel does not restart `work`.
async fn unless_canceled<T>(
    cancel: &mut tokio::sync::watch::Receiver<bool>,
    work: impl std::future::Future<Output = T>,
) -> Option<T> {
    tokio::pin!(work);
    let mut watching = true;
    loop {
        tokio::select! {
            out = &mut work => return Some(out),
            changed = cancel.changed(), if watching => {
                if *cancel.borrow() {
                    return None;
                }
                watching = changed.is_ok();
            }
        }
    }
}

/// [`send_provider_stream`] under a deadline and an attempt gate.
#[allow(clippy::too_many_arguments)]
pub async fn send_provider_stream_with(
    prov: Provider,
    base: &str,
    key: &str,
    model_id: &str,
    req: &ProviderRequest,
    timeout: Duration,
    cancel: &mut tokio::sync::watch::Receiver<bool>,
    on_delta: &(dyn Fn(&str) + Send + Sync),
    control: CallControl<'_>,
) -> Result<ChatResponse, LlmError> {
    use tokio_stream::StreamExt;

    if *cancel.borrow() {
        return Err(LlmError::Canceled);
    }

    let (url, headers, body) = match prov {
        Provider::Anthropic => build_anthropic_request(base, key, model_id, req, true),
        Provider::OpenAi => build_openai_request(base, key, model_id, req, true),
        Provider::Gemini => build_gemini_request(base, key, model_id, req, true),
    };

    let client = reqwest::Client::builder()
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| LlmError::Transport(e.to_string()))?;

    let mut answered = None;
    for attempt in 0..=MAX_RETRIES {
        control.left()?;
        let guard = match control.gate {
            Some(g) => match unless_canceled(cancel, g.begin()).await {
                Some(guard) => Some(guard?),
                None => return Err(LlmError::Canceled),
            },
            None => None,
        };
        let attempt_timeout = control.attempt_timeout(timeout).inspect_err(|_| control.not_billed())?;
        let mut rb = client.post(&url).timeout(attempt_timeout).header("content-type", "application/json").json(&body);
        for (k, v) in &headers {
            rb = rb.header(k.as_str(), v.as_str());
        }
        // A cancel here may come after the request was written, so its billing stays open.
        let Some(send_res) = unless_canceled(cancel, rb.send()).await else {
            return Err(LlmError::Canceled);
        };
        match send_res {
            Ok(r) if r.status().is_success() => {
                answered = Some((r, guard));
                break;
            }
            Ok(r) => {
                let code = r.status().as_u16();
                if refused_unrun(prov, code) {
                    control.not_billed();
                }
                let retry_after = r.headers().get("retry-after").and_then(|v| v.to_str().ok()).map(str::to_string);
                if is_retryable_status(prov, code) && attempt < MAX_RETRIES {
                    let delay = retry_delay(attempt, retry_after.as_deref());
                    drop(guard);
                    if unless_canceled(cancel, tokio::time::sleep(control.backoff(delay))).await.is_none() {
                        return Err(LlmError::Canceled);
                    }
                    continue;
                }
                let text = r.text().await.unwrap_or_default();
                return Err(LlmError::Http { status: code, message: parse_error_body(&text) });
            }
            Err(e) => {
                if e.is_connect() || e.is_builder() {
                    control.not_billed();
                }
                return Err(control.after(LlmError::Transport(e.to_string())));
            }
        }
    }

    // The guard lasts as long as the answer is being read.
    let (resp, _guard) = answered.ok_or_else(|| LlmError::Transport("exhausted retries".into()))?;
    let is_sse = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.to_ascii_lowercase().contains("text/event-stream"));

    // Set, and the gate told, once the provider's final counts have arrived: Anthropic's input at
    // the start and output with the stop reason, the others' counts with or after the finish
    // reason. Taken back when a later total no longer is their sum.
    let final_counts = std::sync::atomic::AtomicBool::new(false);
    let report = |complete: bool| {
        final_counts.store(complete, std::sync::atomic::Ordering::SeqCst);
        control.usage_reported(complete);
    };

    // From here on the provider is answering and bills for it. A cancel or a broken-off answer
    // reports what was used: usage the provider confirmed as sent, estimates only for fields
    // it has not confirmed yet.
    let spent = |observed: &Usage, streamed_bytes: usize| {
        let mut usage = observed.clone();
        if final_counts.load(std::sync::atomic::Ordering::SeqCst) {
            return usage;
        }
        if usage.input_tokens == 0 && usage.cache_read_tokens == 0 && usage.cache_write_tokens == 0 {
            usage.input_tokens = estimate_input_tokens(&req.system, &req.messages, &req.tools);
        }
        if usage.output_tokens == 0 {
            usage.output_tokens = (streamed_bytes as u64).div_ceil(4);
        }
        usage
    };
    let canceled =
        |observed: &Usage, streamed_bytes: usize| LlmError::CanceledPartial { usage: spent(observed, streamed_bytes) };
    // Nothing observed and nothing streamed: there is no usage to carry.
    let broke = |err: LlmError, observed: &Usage, streamed_bytes: usize| {
        if *observed == Usage::default() && streamed_bytes == 0 {
            err
        } else {
            LlmError::Interrupted { message: err.to_string(), usage: spent(observed, streamed_bytes) }
        }
    };

    if !is_sse {
        let val: Value = tokio::select! {
            r = resp.json::<Value>() => r.map_err(|e| LlmError::Protocol(format!("LLM response unreadable: {e}")))?,
            _ = cancel.changed() => return Err(canceled(&Usage::default(), 0)),
        };
        control.note_usage(prov, &val);
        let parsed = parse_json_response(prov, model_id, &val)?;
        if !parsed.text.is_empty() {
            on_delta(&parsed.text);
        }
        return Ok(parsed);
    }

    // Incremental SSE parser for Anthropic / OpenAI / Gemini (see `SseEvents`).
    let mut stream = resp.bytes_stream();
    let mut sse = SseEvents::default();
    let mut finished = false;
    let mut saw_finish_reason = false;
    let mut resp_model = model_id.to_string();
    let mut text = String::new();
    let mut usage = Usage::default();
    // Gemini reports answer and thinking tokens as separate running totals.
    let (mut gemini_candidates, mut gemini_thoughts): (Option<u64>, Option<u64>) = (None, None);
    let mut gemini_input = false;
    // The answer's count as sent with or after the finish reason: needed when no total ever is.
    let mut gemini_closing: Option<u64> = None;
    let mut anthropic_input = false;
    // Both counts seen at all, and seen with or after the finish reason.
    let (mut openai_counts, mut openai_closing) = (false, false);
    // The latest total the provider gave, which the counts must add up to.
    let mut reported_total: Option<u64> = None;
    let mut stop_reason = StopReason::EndTurn;
    let mut refusal_detail: Option<String> = None;

    // Accumulators for streamed tool calls (indexed by slot)
    let mut tc_acc: std::collections::BTreeMap<usize, (String, String, String, Option<Value>)> =
        std::collections::BTreeMap::new();
    let mut gemini_tools: Vec<ToolCall> = Vec::new();
    let streamed = |text: &str,
                    tc_acc: &std::collections::BTreeMap<usize, (String, String, String, Option<Value>)>,
                    gemini_tools: &[ToolCall]| {
        text.len()
            + tc_acc.values().map(|t| t.2.len()).sum::<usize>()
            + gemini_tools.iter().map(|t| t.input.to_string().len()).sum::<usize>()
    };

    loop {
        let next = tokio::select! {
            item = stream.next() => item,
            _ = cancel.changed() => {
                if *cancel.borrow() {
                    return Err(canceled(&usage, streamed(&text, &tc_acc, &gemini_tools)));
                }
                continue;
            }
        };
        let eof = next.is_none();
        let events = match next {
            Some(Ok(chunk)) => sse.push(&chunk),
            Some(Err(e)) => {
                let err = control.after(LlmError::Transport(e.to_string()));
                return Err(broke(err, &usage, streamed(&text, &tc_acc, &gemini_tools)));
            }
            None => sse.finish(),
        };
        let events =
            events.map_err(|m| broke(LlmError::Protocol(m), &usage, streamed(&text, &tc_acc, &gemini_tools)))?;

        for (event, data) in events {
            let data = data.trim();
            if data == "[DONE]" {
                finished = true;
                continue;
            }
            if data.is_empty() {
                continue;
            }
            let v = match serde_json::from_str::<Value>(data) {
                Ok(v) => v,
                Err(_) if event == "error" => {
                    return Err(broke(
                        provider_error(&Value::String(data.to_string())),
                        &usage,
                        streamed(&text, &tc_acc, &gemini_tools),
                    ));
                }
                Err(e) => {
                    let err = LlmError::Protocol(format!("provider stream sent malformed JSON: {e}"));
                    return Err(broke(err, &usage, streamed(&text, &tc_acc, &gemini_tools)));
                }
            };
            if event == "error" || v["type"].as_str() == Some("error") || v.get("error").is_some_and(|e| !e.is_null()) {
                return Err(broke(provider_error(&v), &usage, streamed(&text, &tc_acc, &gemini_tools)));
            }

            match prov {
                Provider::Anthropic => match v["type"].as_str() {
                    Some("message_start") => {
                        if let Some(m) = v["message"]["model"].as_str() {
                            resp_model = m.to_string();
                        }
                        anthropic_input |= v["message"]["usage"]["input_tokens"].is_u64();
                        usage.input_tokens =
                            v["message"]["usage"]["input_tokens"].as_u64().unwrap_or(usage.input_tokens);
                        usage.cache_read_tokens = v["message"]["usage"]["cache_read_input_tokens"]
                            .as_u64()
                            .unwrap_or(usage.cache_read_tokens);
                        usage.cache_write_tokens = v["message"]["usage"]["cache_creation_input_tokens"]
                            .as_u64()
                            .unwrap_or(usage.cache_write_tokens);
                    }
                    Some("content_block_start") => {
                        let idx = v["index"].as_u64().unwrap_or(0) as usize;
                        let cb = &v["content_block"];
                        if cb["type"].as_str() == Some("tool_use") {
                            tc_acc.insert(
                                idx,
                                (
                                    cb["id"].as_str().unwrap_or("").to_string(),
                                    cb["name"].as_str().unwrap_or("").to_string(),
                                    String::new(),
                                    None,
                                ),
                            );
                        }
                    }
                    Some("content_block_delta") => {
                        let idx = v["index"].as_u64().unwrap_or(0) as usize;
                        match v["delta"]["type"].as_str() {
                            Some("text_delta") => {
                                if let Some(t) = v["delta"]["text"].as_str() {
                                    text.push_str(t);
                                    on_delta(t);
                                }
                            }
                            Some("input_json_delta") => {
                                if let Some(pj) = v["delta"]["partial_json"].as_str() {
                                    if let Some(entry) = tc_acc.get_mut(&idx) {
                                        entry.2.push_str(pj);
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                    Some("message_delta") => {
                        if let Some(out_t) = v["usage"]["output_tokens"].as_u64() {
                            usage.output_tokens = out_t;
                        }
                        if !v["delta"]["stop_reason"].is_null() {
                            finished = true;
                            if anthropic_input && v["usage"]["output_tokens"].is_u64() {
                                report(true);
                            }
                        }
                        match v["delta"]["stop_reason"].as_str() {
                            Some("refusal") => {
                                stop_reason = StopReason::Refusal;
                                refusal_detail = Some(
                                    v["delta"]["stop_details"]["category"]
                                        .as_str()
                                        .unwrap_or("unspecified")
                                        .to_string(),
                                );
                            }
                            Some("tool_use") => stop_reason = StopReason::ToolUse,
                            Some("max_tokens") => stop_reason = StopReason::MaxTokens,
                            Some("end_turn") => stop_reason = StopReason::EndTurn,
                            _ => {}
                        }
                    }
                    Some("message_stop") => finished = true,
                    _ => {}
                },
                Provider::OpenAi => {
                    if let Some(m) = v["model"].as_str() {
                        resp_model = m.to_string();
                    }
                    if let Some(u) = v.get("usage").filter(|u| u.is_object()) {
                        usage.input_tokens = u["prompt_tokens"].as_u64().unwrap_or(usage.input_tokens);
                        usage.output_tokens = u["completion_tokens"].as_u64().unwrap_or(usage.output_tokens);
                        usage.cache_read_tokens =
                            u["prompt_tokens_details"]["cached_tokens"].as_u64().unwrap_or(usage.cache_read_tokens);
                    }
                    if let Some(choice) = v["choices"].as_array().and_then(|a| a.first()) {
                        let delta = &choice["delta"];
                        if let Some(c) = delta["content"].as_str() {
                            text.push_str(c);
                            on_delta(c);
                        }
                        if let Some(refusal) = delta["refusal"].as_str().filter(|s| !s.is_empty()) {
                            stop_reason = StopReason::Refusal;
                            refusal_detail = Some(refusal.to_string());
                        }
                        if let Some(tcs) = delta["tool_calls"].as_array() {
                            for tc in tcs {
                                let idx = tc["index"].as_u64().unwrap_or(0) as usize;
                                let entry = tc_acc
                                    .entry(idx)
                                    .or_insert_with(|| (String::new(), String::new(), String::new(), None));
                                if let Some(id) = tc["id"].as_str() {
                                    entry.0.push_str(id);
                                }
                                if let Some(name) = tc["function"]["name"].as_str() {
                                    entry.1.push_str(name);
                                }
                                if let Some(args) = tc["function"]["arguments"].as_str() {
                                    entry.2.push_str(args);
                                }
                            }
                        }
                        if !choice["finish_reason"].is_null() {
                            finished = true;
                            saw_finish_reason = true;
                        }
                        match choice["finish_reason"].as_str() {
                            Some("content_filter") => {
                                stop_reason = StopReason::Refusal;
                                refusal_detail = Some("content_filter".into());
                            }
                            Some("tool_calls") | Some("function_call") => stop_reason = StopReason::ToolUse,
                            Some("length") => stop_reason = StopReason::MaxTokens,
                            Some("stop") => stop_reason = StopReason::EndTurn,
                            _ => {}
                        }
                    }
                    if v["usage"].is_object() {
                        let both = counted(&v["usage"], "prompt_tokens", "completion_tokens");
                        openai_counts |= both;
                        reported_total = v["usage"]["total_tokens"].as_u64().or(reported_total);
                        if saw_finish_reason {
                            openai_closing |= both;
                            report(openai_closing && adds_up(&usage, reported_total));
                        }
                    }
                }
                Provider::Gemini => {
                    if let Some(m) = v["modelVersion"].as_str() {
                        resp_model = m.to_string();
                    }
                    if let Some(um) = v.get("usageMetadata").filter(|u| u.is_object()) {
                        gemini_input |= um["promptTokenCount"].is_u64();
                        usage.input_tokens = um["promptTokenCount"].as_u64().unwrap_or(usage.input_tokens);
                        usage.cache_read_tokens =
                            um["cachedContentTokenCount"].as_u64().unwrap_or(usage.cache_read_tokens);
                        gemini_candidates = um["candidatesTokenCount"].as_u64().or(gemini_candidates);
                        gemini_thoughts = um["thoughtsTokenCount"].as_u64().or(gemini_thoughts);
                        usage.output_tokens =
                            gemini_candidates.unwrap_or(0).saturating_add(gemini_thoughts.unwrap_or(0));
                    }
                    if let Some(reason) = v["promptFeedback"]["blockReason"].as_str() {
                        stop_reason = StopReason::Refusal;
                        refusal_detail = Some(reason.to_string());
                        finished = true;
                    }
                    if let Some(cand) = v["candidates"].as_array().and_then(|a| a.first()) {
                        if let Some(parts) = cand["content"]["parts"].as_array() {
                            for part in parts {
                                if let Some(fc) = part.get("functionCall") {
                                    let idx = gemini_tools.len();
                                    gemini_tools.push(ToolCall {
                                        id: format!("gemini_call_{idx}"),
                                        name: fc["name"].as_str().unwrap_or("").to_string(),
                                        input: fc.get("args").cloned().unwrap_or_else(|| json!({})),
                                        provider_meta: part
                                            .get("thoughtSignature")
                                            .map(|sig| json!({"thoughtSignature": sig})),
                                    });
                                } else if part.get("thought").and_then(Value::as_bool) != Some(true) {
                                    if let Some(t) = part["text"].as_str() {
                                        text.push_str(t);
                                        on_delta(t);
                                    }
                                }
                            }
                        }
                        if !cand["finishReason"].is_null() {
                            finished = true;
                        }
                        match cand["finishReason"].as_str() {
                            Some(r @ ("SAFETY" | "RECITATION" | "PROHIBITED_CONTENT" | "BLOCKLIST" | "SPII")) => {
                                stop_reason = StopReason::Refusal;
                                refusal_detail = Some(r.to_string());
                            }
                            Some("MAX_TOKENS") => stop_reason = StopReason::MaxTokens,
                            _ => {}
                        }
                    }
                    let um = &v["usageMetadata"];
                    if um.is_object() {
                        reported_total = um["totalTokenCount"].as_u64().or(reported_total);
                        if finished {
                            gemini_closing = um["candidatesTokenCount"].as_u64().or(gemini_closing);
                            // A total checks the counts seen so far; without one only those sent
                            // with the finish reason or after it will do.
                            let candidates = if reported_total.is_some() { gemini_candidates } else { gemini_closing };
                            let input = gemini_input.then_some(usage.input_tokens);
                            report(gemini_counted(input, candidates, gemini_thoughts, reported_total));
                        }
                    }
                }
            }
        }
        if eof {
            break;
        }
    }

    if !finished {
        let err = LlmError::Transport("stream closed before completion".into());
        return Err(broke(err, &usage, streamed(&text, &tc_acc, &gemini_tools)));
    }
    // A server that ends at `[DONE]` without a finish reason still sends its counts last.
    if prov == Provider::OpenAi && !saw_finish_reason && openai_counts {
        report(adds_up(&usage, reported_total));
    }
    if prov == Provider::OpenAi && !saw_finish_reason && text.is_empty() && tc_acc.is_empty() {
        let err = LlmError::Protocol("the provider stream ended ([DONE]) without an answer".into());
        return Err(broke(err, &usage, 0));
    }

    let tool_calls = if prov == Provider::Gemini {
        gemini_tools
    } else {
        let mut list = Vec::with_capacity(tc_acc.len());
        for (_, (id, name, args_str, meta)) in tc_acc {
            let input = if args_str.trim().is_empty() && stop_reason != StopReason::MaxTokens {
                json!({})
            } else {
                match serde_json::from_str(&args_str) {
                    Ok(v) => v,
                    Err(e) => {
                        let message =
                            format!("tool call `{name}` arrived with incomplete arguments ({e}); it was not run");
                        return Err(LlmError::IncompleteToolCall { message, usage });
                    }
                }
            };
            list.push(ToolCall { id, name, input, provider_meta: meta });
        }
        list
    };
    if !tool_calls.is_empty() && stop_reason == StopReason::MaxTokens {
        let message = "the answer hit max_tokens inside a tool call; the tool call was not run".to_string();
        return Err(LlmError::IncompleteToolCall { message, usage });
    }
    if !tool_calls.is_empty() && stop_reason == StopReason::EndTurn {
        stop_reason = StopReason::ToolUse;
    }

    Ok(ChatResponse { provider: prov, model: resp_model, text, tool_calls, stop_reason, refusal_detail, usage })
}

/// Server-sent events split out of a byte stream, per the SSE spec: bytes are buffered until a
/// full line arrives (so a multi-byte UTF-8 character split across chunks decodes intact),
/// `data:` lines of one event are joined with `\n` and the event is dispatched on a blank line
/// or at the end of the stream (a last line without `\n` included). Invalid UTF-8 is an error.
#[derive(Default)]
struct SseEvents {
    buf: Vec<u8>,
    event: String,
    data: Vec<String>,
}

impl SseEvents {
    fn push(&mut self, chunk: &[u8]) -> Result<Vec<(String, String)>, String> {
        self.buf.extend_from_slice(chunk);
        let mut out = Vec::new();
        while let Some(pos) = self.buf.iter().position(|&b| b == b'\n') {
            let raw: Vec<u8> = self.buf.drain(..=pos).collect();
            self.line(&raw[..pos], &mut out)?;
        }
        Ok(out)
    }

    fn finish(&mut self) -> Result<Vec<(String, String)>, String> {
        let mut out = Vec::new();
        let rest = std::mem::take(&mut self.buf);
        if !rest.is_empty() {
            self.line(&rest, &mut out)?;
        }
        self.dispatch(&mut out);
        Ok(out)
    }

    fn line(&mut self, raw: &[u8], out: &mut Vec<(String, String)>) -> Result<(), String> {
        let line = std::str::from_utf8(raw).map_err(|e| format!("provider stream sent invalid UTF-8: {e}"))?;
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.is_empty() {
            self.dispatch(out);
            return Ok(());
        }
        let (field, value) = match line.split_once(':') {
            Some((f, v)) => (f, v.strip_prefix(' ').unwrap_or(v)),
            None => (line, ""),
        };
        match field {
            "event" => self.event = value.to_string(),
            "data" => self.data.push(value.to_string()),
            _ => {} // comments (`:`), `id`, `retry`
        }
        Ok(())
    }

    fn dispatch(&mut self, out: &mut Vec<(String, String)>) {
        let event = std::mem::take(&mut self.event);
        if !self.data.is_empty() {
            out.push((event, self.data.join("\n")));
            self.data.clear();
        }
    }
}

/// An error the provider sent inside an otherwise successful (HTTP 200) answer or stream
/// (Anthropic `event: error`, OpenAI/Gemini `{"error": ...}`), as `LlmError::Http` with the
/// provider's code or 502.
fn provider_error(v: &Value) -> LlmError {
    let err = if v["error"].is_object() { &v["error"] } else { v };
    let message = err["message"]
        .as_str()
        .or_else(|| v["error"].as_str())
        .or_else(|| err["type"].as_str())
        .or_else(|| v.as_str())
        .map(str::to_string)
        .unwrap_or_else(|| parse_error_body(&v.to_string()));
    let status = err["code"].as_u64().filter(|c| (400..600).contains(c)).map_or(502, |c| c as u16);
    LlmError::Http { status, message: format!("provider error: {message}") }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread::JoinHandle;

    use super::*;

    /// Only a refusal made before the model runs releases a call's reservation, and only a rate
    /// limit or Anthropic's overload is sent again.
    #[test]
    fn only_refusals_before_the_model_runs_release_a_call() {
        for status in [301, 307, 400, 401, 402, 403, 404, 405, 413, 415, 422, 429] {
            assert!(refused_unrun(Provider::OpenAi, status), "{status}");
        }
        for status in [303, 408, 409, 424, 499, 500, 501, 502, 503, 504, 520, 524, 529] {
            assert!(!refused_unrun(Provider::OpenAi, status), "{status}");
            assert!(!is_retryable_status(Provider::OpenAi, status), "{status}");
        }
        assert!(refused_unrun(Provider::Anthropic, 529) && is_retryable_status(Provider::Anthropic, 529));
        assert!(!is_retryable_status(Provider::Anthropic, 503));
    }

    /// INV-05: a name lookup that hangs ends with the request's timeout, and nothing was sent.
    #[test]
    fn a_slow_name_lookup_ends_with_the_requests_timeout() {
        fn never(_: &str) -> std::io::Result<Vec<SocketAddr>> {
            std::thread::sleep(Duration::from_secs(30));
            Ok(Vec::new())
        }
        let started = Instant::now();
        let agent = agent_looking_up(Duration::from_millis(200), never);
        let Err(ureq::Error::Transport(t)) = agent.get("http://model.invalid/v1/messages").call() else {
            panic!("the lookup cannot have answered")
        };
        assert!(started.elapsed() < Duration::from_secs(5), "{:?}", started.elapsed());
        assert!(never_sent(t.kind()), "{t}");
    }

    /// INV-05: ureq's own 30 s connect timeout does not outlast a shorter deadline.
    #[test]
    fn connecting_is_bounded_by_the_requests_timeout() {
        let agent = format!("{:?}", ureq_agent(Duration::from_secs(2)));
        assert!(agent.contains("timeout_connect: Some(2s)"), "{agent}");
    }

    /// Serves one HTTP response on a loopback port and returns the raw request it received.
    fn serve_once(status: u16, body: String) -> (String, JoinHandle<String>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://127.0.0.1:{}", l.local_addr().unwrap().port());
        let h = std::thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            let mut buf = vec![0u8; 16384];
            let mut req = String::new();
            while !req.contains("\r\n\r\n") {
                let n = c.read(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                req.push_str(&String::from_utf8_lossy(&buf[..n]));
            }
            let resp = format!(
                "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
                body.len()
            );
            c.write_all(resp.as_bytes()).unwrap();
            req.to_ascii_lowercase()
        });
        (base, h)
    }

    fn list(prov: Provider, base: &str, key: &str) -> Result<Vec<String>, LlmError> {
        list_provider_models(prov, base, key, Duration::from_secs(5))
    }

    #[test]
    fn lists_anthropic_models() {
        let body = r#"{"data":[{"id":"claude-opus-5-5"},{"id":" claude-haiku-5-5 "},{"id":"claude-opus-5-5"},{"id":""},{"id":"has space"},{"type":"model"}]}"#;
        let (base, h) = serve_once(200, body.into());
        let models = list(Provider::Anthropic, &format!("{base}/"), "sk-ant-list-1234").unwrap();
        assert_eq!(models, vec!["claude-opus-5-5", "claude-haiku-5-5"]);
        let req = h.join().unwrap();
        assert!(req.starts_with("get /v1/models"), "{req}");
        assert!(req.contains("x-api-key: sk-ant-list-1234"));
        assert!(req.contains(&format!("anthropic-version: {API_VERSION}")));
    }

    #[test]
    fn lists_openai_models_with_and_without_key() {
        let (base, h) = serve_once(200, r#"{"object":"list","data":[{"id":"gpt-5"},{"id":"gpt-4o"}]}"#.into());
        assert_eq!(list(Provider::OpenAi, &base, "sk-openai-1234").unwrap(), vec!["gpt-5", "gpt-4o"]);
        let req = h.join().unwrap();
        assert!(req.starts_with("get /v1/models "), "{req}");
        assert!(req.contains("authorization: bearer sk-openai-1234"));

        let (base, h) = serve_once(200, r#"{"data":[{"id":"llama3"}]}"#.into());
        assert_eq!(list(Provider::OpenAi, &base, "").unwrap(), vec!["llama3"]);
        assert!(!h.join().unwrap().contains("authorization:"), "keyless loopback omits Authorization");
    }

    #[test]
    fn lists_gemini_generate_content_models_only() {
        let body = r#"{"models":[
            {"name":"models/gemini-2.5-pro","supportedGenerationMethods":["generateContent","countTokens"]},
            {"name":"models/text-embedding-004","supportedGenerationMethods":["embedContent"]},
            {"name":"models/gemini-2.5-flash"}
        ]}"#;
        let (base, h) = serve_once(200, body.into());
        assert_eq!(list(Provider::Gemini, &base, "gm-key-1234").unwrap(), vec!["gemini-2.5-pro", "gemini-2.5-flash"]);
        let req = h.join().unwrap();
        assert!(req.starts_with("get /v1beta/models"), "{req}");
        assert!(req.contains("x-goog-api-key: gm-key-1234"));
    }

    #[test]
    fn model_list_is_capped_and_errors_are_mapped() {
        let data: Vec<Value> = (0..250).map(|i| json!({"id": format!("m-{i}")})).collect();
        let (base, h) = serve_once(200, json!({ "data": data }).to_string());
        let models = list(Provider::OpenAi, &base, "").unwrap();
        h.join().unwrap();
        assert_eq!(models.len(), MAX_LISTED_MODELS);
        assert_eq!(models[0], "m-0");

        let (base, h) = serve_once(401, r#"{"error":{"message":"invalid x-api-key"}}"#.into());
        assert_eq!(
            list(Provider::Anthropic, &base, "bad-key-1234").unwrap_err(),
            LlmError::Http { status: 401, message: "invalid x-api-key".into() }
        );
        h.join().unwrap();

        // A listener that never answers (kept open, so no other test can take its port).
        let silent = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://127.0.0.1:{}", silent.local_addr().unwrap().port());
        let res = list_provider_models(Provider::OpenAi, &base, "", Duration::from_millis(200));
        assert!(matches!(res, Err(LlmError::Transport(_))), "{res:?}");
    }

    #[test]
    fn redirects_are_not_followed() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://127.0.0.1:{}", l.local_addr().unwrap().port());
        let h = std::thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            read_request(&mut c);
            c.write_all(b"HTTP/1.1 307 X\r\nlocation: http://127.0.0.1:1/steal\r\ncontent-length: 0\r\n\r\n").unwrap();
        });
        let err = list(Provider::OpenAi, &base, "sk-secret").unwrap_err();
        assert!(matches!(err, LlmError::Http { status: 307, .. }), "{err:?}");
        h.join().unwrap();
    }

    #[test]
    fn non_ascii_error_bodies_truncate_on_char_boundaries() {
        let body = "오".repeat(200);
        let msg = parse_error_body(&body);
        assert!(msg.ends_with('…') && msg.len() <= 304, "{}", msg.len());
    }

    #[test]
    fn gemini_usage_counts_thinking_tokens_as_output() {
        let resp = json!({
            "candidates": [{"content": {"parts": [{"text": "ok"}]}, "finishReason": "STOP"}],
            "usageMetadata": {"promptTokenCount": 10, "candidatesTokenCount": 5, "thoughtsTokenCount": 40}
        });
        let r = parse_json_response(Provider::Gemini, "gemini-2.5-pro", &resp).unwrap();
        assert_eq!((r.usage.input_tokens, r.usage.output_tokens), (10, 45));
    }

    fn read_request(c: &mut std::net::TcpStream) {
        let mut buf = vec![0u8; 65536];
        let mut req = Vec::new();
        loop {
            let n = c.read(&mut buf).unwrap();
            if n == 0 {
                return;
            }
            req.extend_from_slice(&buf[..n]);
            let text = String::from_utf8_lossy(&req);
            if let Some(i) = text.find("\r\n\r\n") {
                let len: usize = text
                    .lines()
                    .find_map(|l| {
                        l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse().unwrap())
                    })
                    .unwrap_or(0);
                if req.len() >= i + 4 + len {
                    return;
                }
            }
        }
    }

    /// Serves one `text/event-stream` response written in `parts`, pausing between them so each
    /// arrives as its own chunk, then closes the connection.
    fn serve_sse(parts: Vec<Vec<u8>>) -> (String, JoinHandle<()>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://127.0.0.1:{}", l.local_addr().unwrap().port());
        let h = std::thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            read_request(&mut c);
            c.write_all(b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\nconnection: close\r\n\r\n").unwrap();
            for p in parts {
                c.write_all(&p).unwrap();
                c.flush().unwrap();
                std::thread::sleep(Duration::from_millis(30));
            }
        });
        (base, h)
    }

    fn sse(lines: &[&str]) -> Vec<Vec<u8>> {
        lines.iter().map(|l| format!("{l}\n\n").into_bytes()).collect()
    }

    fn tool_req() -> ProviderRequest {
        ProviderRequest {
            system: "sys".into(),
            messages: vec![CanonicalMsg::User { text: "hi".into() }],
            tools: Vec::new(),
            max_tokens: 64,
            json_schema: None,
        }
    }

    async fn stream(prov: Provider, base: &str) -> Result<ChatResponse, LlmError> {
        let (_tx, mut rx) = tokio::sync::watch::channel(false);
        send_provider_stream(prov, base, "k", "m", &tool_req(), Duration::from_secs(5), &mut rx, &|_: &str| {}).await
    }

    #[tokio::test]
    async fn stream_decodes_utf8_split_across_chunks() {
        let mut parts = Vec::new();
        let line = r#"data: {"choices":[{"delta":{"content":"한글"}}]}"#.as_bytes().to_vec();
        let split = line.iter().position(|&b| b >= 0x80).unwrap() + 1; // inside the first character
        parts.push(line[..split].to_vec());
        parts.push([&line[split..], b"\n\n"].concat());
        parts.extend(sse(&[r#"data: {"choices":[{"delta":{},"finish_reason":"stop"}]}"#, "data: [DONE]"]));
        let (base, h) = serve_sse(parts);
        let r = stream(Provider::OpenAi, &base).await.unwrap();
        h.join().unwrap();
        assert_eq!(r.text, "한글");
    }

    #[tokio::test]
    async fn stream_error_events_and_early_eof_are_errors() {
        let (base, h) = serve_sse(sse(&[
            r#"data: {"type":"message_start","message":{"model":"m","usage":{"input_tokens":3}}}"#,
            r#"data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"part"}}"#,
            "event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\",\"message\":\"Overloaded\"}}",
        ]));
        let err = stream(Provider::Anthropic, &base).await.unwrap_err();
        h.join().unwrap();
        // The provider answered before it failed: the error carries what it billed.
        match &err {
            LlmError::Interrupted { message, usage } => {
                assert!(message.contains("LLM HTTP 502") && message.contains("Overloaded"), "{message}");
                assert_eq!((usage.input_tokens, usage.output_tokens), (3, 1));
            }
            other => panic!("{other:?}"),
        }

        // An error before anything was billed stays the provider's own error.
        let (base, h) = serve_sse(sse(&[r#"data: {"error":{"code":429,"message":"quota"}}"#]));
        let err = stream(Provider::Gemini, &base).await.unwrap_err();
        h.join().unwrap();
        assert!(matches!(&err, LlmError::Http { status: 429, .. }), "{err:?}");

        // Text then EOF without message_stop: never a completed answer, and still billed.
        let (base, h) = serve_sse(sse(&[
            r#"data: {"type":"message_start","message":{"model":"m","usage":{"input_tokens":1200}}}"#,
            r#"data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"half an ans"}}"#,
        ]));
        let err = stream(Provider::Anthropic, &base).await.unwrap_err();
        h.join().unwrap();
        match &err {
            LlmError::Interrupted { message, usage } => {
                assert!(message.contains("before completion"), "{message}");
                assert_eq!((usage.input_tokens, usage.output_tokens), (1200, 3), "11 streamed bytes");
            }
            other => panic!("{other:?}"),
        }

        // No usage sent yet: input is estimated from the request.
        let (base, h) = serve_sse(sse(&[r#"data: {"choices":[{"delta":{"content":"half"}}]}"#]));
        let err = stream(Provider::OpenAi, &base).await.unwrap_err();
        h.join().unwrap();
        assert!(
            matches!(&err, LlmError::Interrupted { usage, .. } if usage.input_tokens > 0 && usage.output_tokens == 1),
            "{err:?}"
        );

        // `[DONE]` with no answer at all is not an empty answer.
        let (base, h) = serve_sse(sse(&["data: [DONE]"]));
        assert!(matches!(stream(Provider::OpenAi, &base).await, Err(LlmError::Protocol(_))));
        h.join().unwrap();

        // Malformed JSON and invalid UTF-8 fail the answer instead of being skipped.
        let (base, h) = serve_sse(sse(&[r#"data: {"choices":[{"delta":{"content":"a"}}"#, "data: [DONE]"]));
        assert!(
            matches!(stream(Provider::OpenAi, &base).await, Err(LlmError::Protocol(m)) if m.contains("malformed JSON"))
        );
        h.join().unwrap();
        let (base, h) = serve_sse(vec![b"data: {\"choices\":[{\"delta\":{\"content\":\"\xff\"}}]}\n\n".to_vec()]);
        assert!(matches!(stream(Provider::OpenAi, &base).await, Err(LlmError::Protocol(m)) if m.contains("UTF-8")));
        h.join().unwrap();
    }

    #[tokio::test]
    async fn sse_events_join_multiline_data_and_flush_at_eof() {
        // One event whose JSON is split over two `data:` lines (SSE joins them with `\n`).
        let (base, h) = serve_sse(sse(&[
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c1\",\"function\":{\"name\":\"get_host\",\ndata: \"arguments\":\"{\\\"host\\\":\\\"web\\\"}\"}}]}}]}",
            r#"data: {"choices":[{"delta":{},"finish_reason":"tool_calls"}]}"#,
            "data: [DONE]",
        ]));
        let r = stream(Provider::OpenAi, &base).await.unwrap();
        h.join().unwrap();
        assert_eq!((r.tool_calls[0].name.as_str(), &r.tool_calls[0].input), ("get_host", &json!({"host": "web"})));

        // The last event arrives without a trailing newline before the connection closes.
        let mut parts = sse(&[r#"data: {"choices":[{"delta":{"content":"hi"}}]}"#]);
        parts.push(br#"data: {"choices":[{"delta":{},"finish_reason":"stop"}]}"#.to_vec());
        let (base, h) = serve_sse(parts);
        let r = stream(Provider::OpenAi, &base).await.unwrap();
        h.join().unwrap();
        assert_eq!((r.text.as_str(), r.stop_reason), ("hi", StopReason::EndTurn));
    }

    #[tokio::test]
    async fn gemini_stream_block_reason_and_split_usage() {
        let (base, h) = serve_sse(sse(&[
            r#"data: {"promptFeedback":{"blockReason":"SAFETY"},"usageMetadata":{"promptTokenCount":9}}"#,
        ]));
        let r = stream(Provider::Gemini, &base).await.unwrap();
        h.join().unwrap();
        assert_eq!(
            (r.stop_reason, r.refusal_detail.as_deref(), r.usage.input_tokens),
            (StopReason::Refusal, Some("SAFETY"), 9)
        );

        // Answer and thinking tokens reported in different chunks both count.
        let (base, h) = serve_sse(sse(&[
            r#"data: {"candidates":[{"content":{"parts":[{"text":"ok"}]}}],"usageMetadata":{"promptTokenCount":10,"candidatesTokenCount":5}}"#,
            r#"data: {"candidates":[{"content":{"parts":[]},"finishReason":"STOP"}],"usageMetadata":{"thoughtsTokenCount":40}}"#,
        ]));
        let r = stream(Provider::Gemini, &base).await.unwrap();
        h.join().unwrap();
        assert_eq!((r.usage.input_tokens, r.usage.output_tokens), (10, 45));
    }

    #[test]
    fn json_answers_reject_error_bodies_and_cut_tool_calls() {
        let e = parse_json_response(
            Provider::Anthropic,
            "m",
            &json!({"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}}),
        )
        .unwrap_err();
        assert!(matches!(&e, LlmError::Http { status: 502, message } if message.contains("Overloaded")), "{e:?}");

        let cut = |args: &str, finish: &str| {
            json!({"choices":[{"message":{"tool_calls":[{"id":"c1","function":{"name":"restart","arguments":args}}]},"finish_reason":finish}],
                   "usage":{"prompt_tokens":700,"completion_tokens":64}})
        };
        for resp in [cut(r#"{"host": "we"#, "length"), cut("", "length"), cut(r#"{"host": "we"#, "tool_calls")] {
            match parse_json_response(Provider::OpenAi, "m", &resp) {
                Err(LlmError::IncompleteToolCall { usage, .. }) => {
                    assert_eq!((usage.input_tokens, usage.output_tokens), (700, 64))
                }
                other => panic!("{other:?}"),
            }
        }
        assert_eq!(
            parse_json_response(Provider::OpenAi, "m", &cut("", "tool_calls")).unwrap().tool_calls[0].input,
            json!({})
        );
    }

    #[tokio::test]
    async fn truncated_tool_call_arguments_are_never_returned_as_calls() {
        // Anthropic: max_tokens mid tool_use with half the JSON.
        let (base, h) = serve_sse(sse(&[
            r#"data: {"type":"message_start","message":{"model":"m","usage":{"input_tokens":3}}}"#,
            r#"data: {"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"t1","name":"restart_service"}}"#,
            r#"data: {"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"{\"host\": \"we"}}"#,
            r#"data: {"type":"message_delta","delta":{"stop_reason":"max_tokens"},"usage":{"output_tokens":64}}"#,
            r#"data: {"type":"message_stop"}"#,
        ]));
        let err = stream(Provider::Anthropic, &base).await.unwrap_err();
        h.join().unwrap();
        match err {
            LlmError::IncompleteToolCall { usage, .. } => {
                assert_eq!((usage.input_tokens, usage.output_tokens), (3, 64))
            }
            other => panic!("{other:?}"),
        }

        // OpenAI: a zero-argument call cut by `length` is not run as `{}` either.
        let (base, h) = serve_sse(sse(&[
            r#"data: {"choices":[{"delta":{"tool_calls":[{"index":0,"id":"c1","function":{"name":"list_hosts","arguments":""}}]}}]}"#,
            r#"data: {"choices":[{"delta":{},"finish_reason":"length"}]}"#,
            "data: [DONE]",
        ]));
        assert!(matches!(stream(Provider::OpenAi, &base).await, Err(LlmError::IncompleteToolCall { .. })));
        h.join().unwrap();

        // A complete zero-argument call still runs with `{}`.
        let (base, h) = serve_sse(sse(&[
            r#"data: {"choices":[{"delta":{"tool_calls":[{"index":0,"id":"c1","function":{"name":"list_hosts","arguments":""}}]}}]}"#,
            r#"data: {"choices":[{"delta":{},"finish_reason":"tool_calls"}]}"#,
            "data: [DONE]",
        ]));
        let r = stream(Provider::OpenAi, &base).await.unwrap();
        h.join().unwrap();
        assert_eq!(r.tool_calls[0].input, json!({}));
        assert_eq!(r.stop_reason, StopReason::ToolUse);
    }

    /// Streams `lines` (then holds the connection open), cancels after the first text delta.
    async fn cancel_after_first_delta(prov: Provider, lines: Vec<String>) -> Result<ChatResponse, LlmError> {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://127.0.0.1:{}", l.local_addr().unwrap().port());
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        let h = std::thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            read_request(&mut c);
            c.write_all(b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\n\r\n").unwrap();
            for line in lines {
                c.write_all(format!("{line}\n\n").as_bytes()).unwrap();
            }
            c.flush().unwrap();
            let _ = done_rx.recv_timeout(Duration::from_secs(10));
        });
        let (tx, mut rx) = tokio::sync::watch::channel(false);
        let (delta_tx, mut delta_rx) = tokio::sync::mpsc::unbounded_channel::<()>();
        // `on_delta` (and its sender) lives inside the future: if the call fails before any
        // delta, the sender drops and the canceler below stops waiting.
        let fut = async move {
            let on_delta = move |_: &str| {
                let _ = delta_tx.send(());
            };
            let req = tool_req();
            send_provider_stream(prov, &base, "k", "m", &req, Duration::from_secs(5), &mut rx, &on_delta).await
        };
        let canceler = async {
            if delta_rx.recv().await.is_some() {
                let _ = tx.send(true);
            }
        };
        let (res, ()) = tokio::join!(fut, canceler);
        let _ = done_tx.send(());
        h.join().unwrap();
        res
    }

    #[tokio::test]
    async fn cancel_mid_stream_reports_the_usage_spent() {
        let delta = r#"data: {"choices":[{"delta":{"content":"0123456789abcdef"}}]}"#.to_string();
        match cancel_after_first_delta(Provider::OpenAi, vec![delta]).await {
            Err(LlmError::CanceledPartial { usage }) => {
                assert!(usage.input_tokens > 0, "input estimated when the provider sent no usage yet");
                assert_eq!(usage.output_tokens, 4, "16 streamed bytes");
            }
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn cancel_keeps_usage_the_provider_confirmed() {
        let lines = [
            r#"data: {"type":"message_start","message":{"model":"m","usage":{"input_tokens":1200}}}"#,
            r#"data: {"type":"message_delta","delta":{},"usage":{"output_tokens":2}}"#,
            r#"data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"0123456789abcdef0123456789abcdef"}}"#,
        ];
        match cancel_after_first_delta(Provider::Anthropic, lines.iter().map(|l| l.to_string()).collect()).await {
            Err(LlmError::CanceledPartial { usage }) => {
                assert_eq!((usage.input_tokens, usage.output_tokens), (1200, 2))
            }
            other => panic!("{other:?}"),
        }
    }
}
