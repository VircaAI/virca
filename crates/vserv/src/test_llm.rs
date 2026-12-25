// SPDX-License-Identifier: AGPL-3.0-only
//! A mock HTTP model server and provider wire answers for tests that run the AI loops end to end
//! (Ask, Incident AI, AI schedules, Web chat, book and flow `ai_ask`).

use serde_json::{json, Value};

use crate::registry::State;

pub(crate) fn read_http_req(c: &mut std::net::TcpStream) -> (String, Value) {
    use std::io::Read;
    let mut buf = vec![0u8; 65536];
    let mut req = Vec::new();
    let mut header_end = None;
    let mut content_len = 0usize;
    loop {
        let n = c.read(&mut buf).unwrap();
        if n == 0 {
            break;
        }
        req.extend_from_slice(&buf[..n]);
        if header_end.is_none() {
            if let Some(pos) = req.windows(4).position(|w| w == b"\r\n\r\n") {
                header_end = Some(pos + 4);
                let hdrs = String::from_utf8_lossy(&req[..pos]);
                content_len = hdrs
                    .lines()
                    .find_map(|l| {
                        l.to_ascii_lowercase()
                            .strip_prefix("content-length:")
                            .and_then(|v| v.trim().parse::<usize>().ok())
                    })
                    .unwrap_or(0);
            }
        }
        if let Some(he) = header_end {
            if req.len() >= he + content_len {
                break;
            }
        }
    }
    let he = header_end.unwrap_or(req.len());
    let head = String::from_utf8_lossy(&req[..he]).into_owned();
    let body_bytes = &req[he..req.len().min(he + content_len)];
    let body: Value = serde_json::from_slice(body_bytes).unwrap_or(Value::Null);
    (head, body)
}

pub(crate) fn spawn_mock_llm<F>(
    max_requests: usize,
    handler: F,
) -> (String, std::thread::JoinHandle<Vec<(String, Value)>>)
where
    F: FnMut(usize, &str, &Value) -> (u16, Value) + Send + 'static,
{
    use std::io::Write;
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = format!("http://127.0.0.1:{}", l.local_addr().unwrap().port());
    let mut handler = handler;
    let h = std::thread::spawn(move || {
        let mut seen = Vec::new();
        for idx in 0..max_requests {
            let (mut c, _) = l.accept().unwrap();
            let (head, body) = read_http_req(&mut c);
            let (status, resp_json) = handler(idx, &head, &body);
            seen.push((head, body));
            let resp_str = resp_json.to_string();
            let resp = format!(
                "HTTP/1.1 {status} OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{resp_str}",
                resp_str.len()
            );
            c.write_all(resp.as_bytes()).unwrap();
        }
        seen
    });
    (addr, h)
}

pub(crate) fn configure_provider(s: &State, prov: crate::llm::Provider, base_url: &str) {
    s.store.set_pilot_setting("llm.provider", prov.as_str(), "admin", 1).unwrap();
    s.store.set_pilot_setting("llm.model", prov.default_model(), "admin", 1).unwrap();
    s.store.set_pilot_setting("llm.base_url", base_url, "admin", 1).unwrap();
    s.store
        .set_pilot_setting("llm.api_key", &vpilot::secrets::seal("sk-test-0000000000001234").unwrap(), "admin", 1)
        .unwrap();
}

pub(crate) fn provider_tool_calls_resp(
    prov: crate::llm::Provider,
    calls: &[(&str, &str, Value)],
    in_tok: u64,
    out_tok: u64,
) -> Value {
    match prov {
        crate::llm::Provider::Anthropic => {
            let content: Vec<Value> = calls
                .iter()
                .map(|(id, name, input)| json!({"type": "tool_use", "id": id, "name": name, "input": input}))
                .collect();
            json!({
                "model": prov.default_model(),
                "stop_reason": "tool_use",
                "content": content,
                "usage": {"input_tokens": in_tok, "output_tokens": out_tok}
            })
        }
        crate::llm::Provider::OpenAi => {
            let tool_calls: Vec<Value> = calls
                .iter()
                .map(|(id, name, input)| {
                    json!({
                        "id": id,
                        "type": "function",
                        "function": {"name": name, "arguments": input.to_string()}
                    })
                })
                .collect();
            json!({
                "model": prov.default_model(),
                "choices": [{"finish_reason": "tool_calls", "message": {"role": "assistant", "content": null, "tool_calls": tool_calls}}],
                "usage": {"prompt_tokens": in_tok, "completion_tokens": out_tok}
            })
        }
        crate::llm::Provider::Gemini => {
            let parts: Vec<Value> =
                calls.iter().map(|(_, name, input)| json!({"functionCall": {"name": name, "args": input}})).collect();
            json!({
                "modelVersion": prov.default_model(),
                "candidates": [{"finishReason": "STOP", "content": {"role": "model", "parts": parts}}],
                "usageMetadata": {"promptTokenCount": in_tok, "candidatesTokenCount": out_tok}
            })
        }
    }
}

pub(crate) fn provider_text_resp(prov: crate::llm::Provider, text: &str, in_tok: u64, out_tok: u64) -> Value {
    match prov {
        crate::llm::Provider::Anthropic => json!({
            "model": prov.default_model(),
            "stop_reason": "end_turn",
            "content": [{"type": "text", "text": text}],
            "usage": {"input_tokens": in_tok, "output_tokens": out_tok}
        }),
        crate::llm::Provider::OpenAi => json!({
            "model": prov.default_model(),
            "choices": [{"finish_reason": "stop", "message": {"role": "assistant", "content": text}}],
            "usage": {"prompt_tokens": in_tok, "completion_tokens": out_tok}
        }),
        crate::llm::Provider::Gemini => json!({
            "modelVersion": prov.default_model(),
            "candidates": [{"finishReason": "STOP", "content": {"role": "model", "parts": [{"text": text}]}}],
            "usageMetadata": {"promptTokenCount": in_tok, "candidatesTokenCount": out_tok}
        }),
    }
}
