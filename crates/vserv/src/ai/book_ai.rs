// SPDX-License-Identifier: AGPL-3.0-only

//! ActionBook / ActionFlow `ai_ask` and `ai_struct` handlers (and `vgent` gRPC `AiRequest` bridge).

use std::sync::Arc;

use serde_json::{json, Value};
use virca_ai::{strip_fence, CanonicalMsg, LlmError, StopReason};
use virca_proto::now_ms;

use crate::ai::profiles::{configured, max_calls_per_run};
use crate::ai::{chat, ChatRequest};
use crate::registry::State;

const MAX_PROMPT_CHARS: usize = 100_000;

/// One LLM call attributed to `(consumer, ref_id, requester)`. `kind` "ask" returns text,
/// "struct" returns parsed JSON (with `opts.schema` enforced via structured outputs).
/// Blocking: run it off the async runtime.
pub fn call_for(
    s: &State,
    kind: &str,
    prompt: &str,
    opts: &Value,
    consumer: &str,
    ref_id: &str,
    requester: &str,
) -> Result<(Value, Value), String> {
    if !crate::ai::profiles::ai_enabled(s) {
        return Err(crate::ai::profiles::AI_DISABLED.into());
    }
    if !configured(s) {
        return Err(crate::ai::profiles::AI_NOT_CONFIGURED.into());
    }
    if prompt.trim().is_empty() {
        return Err("prompt must be a non-empty string".into());
    }
    if prompt.chars().count() > MAX_PROMPT_CHARS {
        return Err(format!("prompt is longer than {MAX_PROMPT_CHARS} characters"));
    }

    let max_tokens = opts.get("max_tokens").and_then(Value::as_u64).unwrap_or(16000).clamp(1, 16000);
    let mut system = opts.get("system").and_then(Value::as_str).unwrap_or("").to_string();
    let json_schema = if kind == "struct" {
        if let Some(schema) = opts.get("schema").filter(|v| v.is_object()) {
            Some(schema.clone())
        } else {
            system = format!("{system}\nRespond with a single JSON object or array only, no prose and no code fences.")
                .trim()
                .into();
            None
        }
    } else {
        None
    };

    let pick = |key: &str| -> Result<Option<String>, String> {
        match opts.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(v)) => Ok(Some(v.trim().to_string()).filter(|v| !v.is_empty())),
            Some(_) => Err(format!("opts.{key} must be a string")),
        }
    };
    let profile = pick("profile")?;
    let tier = pick("tier")?;
    if let Some(t) = tier.as_deref().filter(|t| !matches!(*t, "fast" | "strong")) {
        return Err(format!("opts.tier must be \"fast\" or \"strong\", got \"{t}\""));
    }

    let req = ChatRequest {
        system,
        messages: vec![CanonicalMsg::User { text: prompt.to_string() }],
        tools: Vec::new(),
        max_tokens,
        json_schema,
        consumer: consumer.to_string(),
        ref_id: ref_id.to_string(),
        requester: requester.to_string(),
        task: Some("book_ai".into()),
        profile,
        tier,
    };

    let resp = chat(s, &req).map_err(|e| e.to_string())?;
    let usage = json!({
        "provider": resp.provider.as_str(),
        "model": resp.model,
        "input_tokens": resp.usage.input_tokens,
        "output_tokens": resp.usage.output_tokens,
        "cost_micros": resp.usage.cost_micros,
    });
    if resp.stop_reason == StopReason::Refusal {
        let cat = resp.refusal_detail.as_deref().unwrap_or("unspecified");
        return Err(LlmError::Refusal(cat.to_string()).to_string());
    }
    if kind == "struct" {
        let v: Value =
            serde_json::from_str(strip_fence(&resp.text)).map_err(|e| format!("model did not return JSON: {e}"))?;
        if !(v.is_object() || v.is_array()) {
            return Err("model returned JSON that is not an object or array".into());
        }
        return Ok((v, usage));
    }
    Ok((Value::String(resp.text), usage))
}

/// Answers an `ai.request` from host `vid`: only for a run of that host that is still open, within
/// the per-run call limit. Each call is audited (model and token counts, never the prompt).
pub async fn answer(s: &Arc<State>, vid: &str, req: virca_proto::msg::AiRequest) -> virca_proto::msg::AiResponse {
    use virca_proto::msg::AiResponse;
    let fail = |e: String| AiResponse { ok: false, error: e, value: Value::Null };
    let run = s.store.execution(&req.br_exid).ok().flatten();
    match &run {
        Some(e) if e.host_id == vid && matches!(e.status.as_str(), "sent" | "running") => {}
        _ => return fail("no open run of this host with that id".into()),
    }
    if !matches!(req.kind.as_str(), "ask" | "struct") {
        return fail(format!("unknown ai kind {}", req.kind));
    }
    {
        let mut calls = s.ai_calls.lock().unwrap();
        let n = calls.entry(req.br_exid.clone()).or_insert(0);
        if *n >= max_calls_per_run(s) {
            return fail(format!("more than {} AI calls in one run (llm.max_calls_per_run)", max_calls_per_run(s)));
        }
        *n += 1;
    }
    let st = s.clone();
    let (kind, prompt, opts, br_exid) = (req.kind.clone(), req.prompt.clone(), req.opts.clone(), req.br_exid.clone());
    let r = tokio::task::spawn_blocking(move || call_for(&st, &kind, &prompt, &opts, "book", &br_exid, "system"))
        .await
        .unwrap_or_else(|e| Err(e.to_string()));
    let book = run.map(|e| e.book).unwrap_or_default();
    match r {
        Ok((value, usage)) => {
            crate::ai::trace_store::audit_ai_call(
                s,
                "system",
                &format!("book {book} ai_{}", req.kind),
                &req.br_exid,
                usage["provider"].as_str().unwrap_or(""),
                usage["model"].as_str().unwrap_or(""),
                usage["input_tokens"].as_u64().unwrap_or(0),
                usage["output_tokens"].as_u64().unwrap_or(0),
                usage["cost_micros"].as_u64().unwrap_or(0),
                "",
            );
            AiResponse { ok: true, error: String::new(), value }
        }
        Err(e) => {
            s.store.audit("system", "ai.call_failed", &req.br_exid, &format!("{book} ai_{}: {e}", req.kind), now_ms());
            fail(e)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_book_ai_ask_through_the_vgent_bridge_fails_with_the_shared_reason_without_a_profile() {
        let s = Arc::new(State::for_test());
        let nb = crate::repo::NewBook {
            kind: "book",
            name: "ai_book",
            content: "",
            sha256: "ai_book",
            title: "ai_book",
            description: "",
            severity: "normal",
            valid: true,
            last_error: "",
            by: "admin",
        };
        s.store.add_book(&nb, now_ms()).unwrap();
        let book = s.store.book("book", "ai_book", None).unwrap().unwrap();
        s.store
            .add_execution("br-ai-1", &book, "vid-1", "web-1", "", &serde_json::json!({}), "admin", "running", now_ms())
            .unwrap();
        let req = virca_proto::msg::AiRequest {
            br_exid: "br-ai-1".into(),
            kind: "ask".into(),
            prompt: "summarize".into(),
            opts: Value::Null,
        };
        let r = answer(&s, "vid-1", req).await;
        assert!(!r.ok);
        assert_eq!(r.error, crate::ai::profiles::AI_NOT_CONFIGURED, "the same reason as Ask and the incident AI");
        // With AI turned off the switch answers first, even once a profile exists.
        crate::ask::enable_builtin_for_test(&s);
        s.store.set_setting("ai.enabled", "false", "t", 1).unwrap();
        let req = virca_proto::msg::AiRequest {
            br_exid: "br-ai-1".into(),
            kind: "struct".into(),
            prompt: "x".into(),
            opts: Value::Null,
        };
        let r = answer(&s, "vid-1", req).await;
        assert_eq!((r.ok, r.error.as_str()), (false, crate::ai::profiles::AI_DISABLED));
    }

    #[tokio::test]
    async fn a_book_ai_call_is_audited_once_with_model_tokens_and_cost() {
        use std::io::{Read, Write};
        crate::secrets::init_for_test();
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://127.0.0.1:{}", l.local_addr().unwrap().port());
        let h = std::thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            let mut buf = vec![0u8; 65536];
            let mut got = Vec::new();
            loop {
                let n = c.read(&mut buf).unwrap();
                got.extend_from_slice(&buf[..n]);
                let txt = String::from_utf8_lossy(&got);
                if let Some(he) = txt.find("\r\n\r\n") {
                    let len = txt[..he]
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .and_then(|v| v.trim().parse::<usize>().ok())
                        })
                        .unwrap_or(0);
                    if got.len() >= he + 4 + len {
                        break;
                    }
                }
            }
            let body = r#"{"model":"claude-opus-5-5","stop_reason":"end_turn","content":[{"type":"text","text":"secret answer"}],"usage":{"input_tokens":7,"output_tokens":4}}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
                body.len()
            );
            c.write_all(resp.as_bytes()).unwrap();
        });
        let s = Arc::new(State::for_test());
        s.store.set_setting("llm.provider", "anthropic", "t", 1).unwrap();
        s.store.set_setting("llm.model", "claude-opus-5-5", "t", 1).unwrap();
        s.store.set_setting("llm.base_url", &base, "t", 1).unwrap();
        s.store.set_setting("llm.api_key", &crate::secrets::seal("sk-test-0000000000001234").unwrap(), "t", 1).unwrap();
        let nb = crate::repo::NewBook {
            kind: "book",
            name: "ai_book",
            content: "",
            sha256: "ai_book",
            title: "ai_book",
            description: "",
            severity: "normal",
            valid: true,
            last_error: "",
            by: "admin",
        };
        s.store.add_book(&nb, now_ms()).unwrap();
        let book = s.store.book("book", "ai_book", None).unwrap().unwrap();
        s.store
            .add_execution("br-ai-2", &book, "vid-1", "web-1", "", &serde_json::json!({}), "admin", "running", now_ms())
            .unwrap();
        let req = virca_proto::msg::AiRequest {
            br_exid: "br-ai-2".into(),
            kind: "ask".into(),
            prompt: "secret prompt".into(),
            opts: Value::Null,
        };
        let r = answer(&s, "vid-1", req).await;
        h.join().unwrap();
        assert!(r.ok, "{}", r.error);
        let calls: Vec<_> =
            s.store.audit_recent(50).unwrap().into_iter().filter(|a| a.action.starts_with("ai.call")).collect();
        assert_eq!(calls.len(), 1, "one audit row per book call: {calls:?}");
        let a = &calls[0];
        assert_eq!((a.actor.as_str(), a.action.as_str(), a.target.as_str()), ("system", "ai.call", "br-ai-2"));
        assert!(
            a.detail
                .starts_with("consumer=book ai_book ai_ask provider=anthropic model=claude-opus-5-5 in=7 out=4 cost=$"),
            "{a:?}"
        );
        assert!(a.detail.ends_with(" ok") && !a.detail.contains("secret"), "{a:?}");
    }
}
