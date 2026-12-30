// SPDX-License-Identifier: AGPL-3.0-only
//! One-shot model calls for ActionBook / ActionFlow `ai_ask` and `ai_struct` (VSERV keeps the run
//! checks, per-run limits and audit; VPILOT makes the call).

use serde_json::{json, Value};
use virca_ai::{strip_fence, CanonicalMsg, LlmError, StopReason};

use crate::ai::profiles::configured;
use crate::ai::{chat_ahead, ChatRequest, NESTED_HEAD_START};
use crate::state::State;
use crate::wire::CompleteReq;

const MAX_PROMPT_CHARS: usize = 100_000;

/// One LLM call attributed to `(consumer, ref_id, requester)`. `kind` "ask" returns text,
/// "struct" returns parsed JSON (with `opts.schema` enforced via structured outputs).
/// It takes a model-call slot but no run slot: the run waiting for it may hold the last one.
/// Blocking: run it off the async runtime.
pub fn call_for(s: &State, r: &CompleteReq) -> Result<(Value, Value), String> {
    let CompleteReq { kind, prompt, opts, consumer, ref_id, requester, deadline_ms } = r;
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
    // A caller may name its own route (VSERV's AI approver uses "approval"); otherwise book_ai.
    let task = match pick("task")? {
        Some(t) if crate::ai::profiles::KNOWN_TASKS.contains(&t.as_str()) => t,
        Some(t) => return Err(format!("opts.task: unknown route {t}")),
        None => "book_ai".to_string(),
    };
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
        consumer: consumer.clone(),
        ref_id: ref_id.clone(),
        requester: requester.clone(),
        task: Some(task),
        profile,
        tier,
        deadline_ms: *deadline_ms,
    };

    let resp = chat_ahead(s, &req, NESTED_HEAD_START).map_err(|e| e.to_string())?;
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
