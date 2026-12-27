// SPDX-License-Identifier: AGPL-3.0-only
//! The overlay editor's assistant (`POST /api/ai/harness/assist`): one completion, text in, text
//! out, no tools and no run token. VSERV builds the whole request itself: its own built-in prompt
//! (`harness_assist`, Layer 0 only, never an overlay and never the site policy), the built-in
//! prompts the overlay is added to, the current overlay and the draft, the run kinds that use it
//! and how roles limit a run. It calls the model through [`crate::ai::complete`] as consumer
//! `harness` (Usage and the daily budget) and never writes an overlay: the person applies the
//! proposal to the editor and saves it as a new version.

use axum::http::StatusCode;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::ai::harness::RUN_KINDS;
use crate::ai::prompt_store::{self, ASSIST, MAX_OVERLAY_BYTES};
use crate::api::{err, ApiResult};
use crate::api_ops::Principal;
use crate::registry::State;

/// The consumer the call is counted under (Usage, daily budget).
pub const CONSUMER: &str = "harness";
/// Longest request text a person may send.
pub const MAX_INSTRUCTION_CHARS: usize = 2_000;
/// Longest context (built-in prompts) put into one request.
const MAX_CONTEXT_CHARS: usize = 60_000;
const MAX_NOTES: usize = 20;
const MAX_NOTE_CHARS: usize = 500;

#[derive(Deserialize, Default)]
#[serde(default)]
pub struct AssistBody {
    pub scope: String,
    pub mode: String,
    pub instruction: String,
    pub draft: String,
}

/// The assistant's system prompt: its built-in prompt alone (no site policy, no overlay).
pub fn system_prompt() -> &'static str {
    prompt_store::prompt_body(ASSIST).unwrap_or("")
}

fn cut(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        format!("{}\n[cut at {max} characters]", s.chars().take(max).collect::<String>())
    }
}

/// The user message for one request: everything the model needs, as data.
pub fn build_request(s: &State, b: &AssistBody) -> ApiResult<String> {
    let scope = b.scope.trim();
    prompt_store::validate_scope(scope)?;
    let mode = b.mode.trim();
    if mode != "draft" && mode != "review" {
        return Err(err(StatusCode::BAD_REQUEST, "mode must be draft or review"));
    }
    if mode == "draft" && b.instruction.trim().is_empty() {
        return Err(err(StatusCode::BAD_REQUEST, "say what the overlay should do"));
    }
    if b.instruction.chars().count() > MAX_INSTRUCTION_CHARS {
        return Err(err(
            StatusCode::BAD_REQUEST,
            format!("the request is longer than {MAX_INSTRUCTION_CHARS} characters"),
        ));
    }
    if b.draft.len() > MAX_OVERLAY_BYTES {
        return Err(err(StatusCode::BAD_REQUEST, format!("the draft is longer than {MAX_OVERLAY_BYTES} bytes")));
    }
    let task = scope.strip_prefix("task:");
    let kinds: Vec<_> = RUN_KINDS.iter().filter(|k| task.is_none_or(|t| k.prompt_id == t)).collect();
    let mut prompts = vec![("base".to_string(), prompt_store::base_body().to_string())];
    let mut ids: Vec<&str> = kinds.iter().map(|k| k.prompt_id).collect();
    ids.dedup();
    for id in ids {
        prompts.push((id.to_string(), prompt_store::prompt_body(id).unwrap_or("").to_string()));
    }
    let builtin: String = prompts
        .iter()
        .map(|(id, body)| format!("<builtin_prompt id=\"{id}\">\n{body}\n</builtin_prompt>"))
        .collect::<Vec<_>>()
        .join("\n");
    let current = prompt_store::latest_overlay(s, scope).map(|o| o.content).unwrap_or_default();
    let used_by: Vec<String> =
        kinds.iter().map(|k| format!("- {} ({}): acts as {} {}", k.label, k.kind, k.acts_as, k.cap)).collect();
    let roles: Vec<String> = s
        .store
        .roles()
        .unwrap_or_default()
        .iter()
        .map(|r| {
            let or = |v: &str| if v.is_empty() { "nothing".to_string() } else { v.to_string() };
            format!("- {}: level {} (runs without approval and decides up to it)", r.name, or(&r.run_max))
        })
        .collect();
    Ok(format!(
        "<mode>{mode}</mode>\n<scope>{scope}</scope>\n<admin_request>\n{}\n</admin_request>\n<used_by>\n{}\n</used_by>\n<roles>\nWhat a run may do is its role: permissions, the decision ceiling and the run ceiling. AI follows the same rules as people.\n{}\n</roles>\n{}\n<current_overlay>\n{current}\n</current_overlay>\n<draft>\n{}\n</draft>",
        b.instruction.trim(),
        used_by.join("\n"),
        roles.join("\n"),
        cut(&builtin, MAX_CONTEXT_CHARS),
        b.draft,
    ))
}

/// How a failed call reads to the person, with the status that fits it (shared by the editor assistants).
pub fn call_error(e: &str) -> (StatusCode, String) {
    if e.starts_with("ai disabled") || e.starts_with("ai unavailable") || e.starts_with("ai not configured") {
        (StatusCode::SERVICE_UNAVAILABLE, e.to_string())
    } else if e.contains("budget exceeded") {
        (StatusCode::TOO_MANY_REQUESTS, format!("the AI budget is used up: {e}"))
    } else {
        (StatusCode::BAD_GATEWAY, format!("the AI could not answer: {e}"))
    }
}

/// The proposal from the model's answer, bounded: the full overlay text and short notes.
pub fn read_answer(v: &Value) -> ApiResult<Value> {
    let proposed =
        v["proposed"].as_str().ok_or_else(|| err(StatusCode::BAD_GATEWAY, "the AI answer has no proposed text"))?;
    if proposed.len() > MAX_OVERLAY_BYTES {
        return Err(err(
            StatusCode::BAD_GATEWAY,
            format!("the AI proposed more than {MAX_OVERLAY_BYTES} bytes; ask for a shorter overlay"),
        ));
    }
    let notes: Vec<String> = v["notes"]
        .as_array()
        .map(|a| a.iter().filter_map(Value::as_str).take(MAX_NOTES).map(|n| cut(n, MAX_NOTE_CHARS)).collect())
        .unwrap_or_default();
    Ok(json!({"proposed": proposed, "notes": notes}))
}

/// `POST /api/ai/harness/assist`: a proposal for the editor. Never saves anything.
pub async fn assist(s: &State, p: &Principal, b: &AssistBody) -> ApiResult<Value> {
    p.need("settings.manage")?;
    let user = build_request(s, b)?;
    let opts = json!({
        "system": system_prompt(),
        "max_tokens": 4000,
        "tier": "strong",
        "schema": {"type": "object", "properties": {"proposed": {"type": "string"}, "notes": {"type": "array", "items": {"type": "string"}}}, "required": ["proposed", "notes"], "additionalProperties": false},
    });
    let scope = b.scope.trim();
    let who = p.who();
    match crate::ai::complete(s, "struct", &user, &opts, CONSUMER, scope, &who).await {
        Ok((value, usage)) => {
            // The call is recorded without its prompt or answer text.
            crate::ai::trace_store::audit_ai_call(
                s,
                &who,
                CONSUMER,
                scope,
                usage["provider"].as_str().unwrap_or(""),
                usage["model"].as_str().unwrap_or(""),
                usage["input_tokens"].as_u64().unwrap_or(0),
                usage["output_tokens"].as_u64().unwrap_or(0),
                usage["cost_micros"].as_u64().unwrap_or(0),
                "",
            );
            let mut out = read_answer(&value)?;
            out["usage"] = usage;
            out["mode"] = json!(b.mode.trim());
            Ok(out)
        }
        Err(e) => {
            crate::ai::trace_store::audit_ai_call(s, &who, CONSUMER, scope, "", "", 0, 0, 0, &e);
            let (code, msg) = call_error(&e);
            Err(err(code, msg))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body(scope: &str, mode: &str, instruction: &str, draft: &str) -> AssistBody {
        AssistBody { scope: scope.into(), mode: mode.into(), instruction: instruction.into(), draft: draft.into() }
    }

    fn overlays(s: &State) -> i64 {
        s.store.db.lock().unwrap().query_row("SELECT COUNT(*) FROM ai_prompt_overlay", [], |r| r.get(0)).unwrap()
    }

    #[test]
    fn the_request_carries_the_scope_s_context_and_never_writes_an_overlay() {
        let s = State::for_test();
        s.store.create_user("boss", "x", "admin", 0).unwrap();
        let admin = Principal::for_test(&s, "boss", "admin", false);
        prompt_store::put_overlay(&s, &admin, "task:schedule_work", "Report in Korean.", "v1").unwrap();
        let before = overlays(&s);
        let u =
            build_request(&s, &body("task:schedule_work", "draft", "always mention disk usage", "Report in Korean."))
                .unwrap();
        assert!(u.contains("<mode>draft</mode>") && u.contains("<scope>task:schedule_work</scope>"));
        assert!(u.contains("<builtin_prompt id=\"base\">") && u.contains("<builtin_prompt id=\"schedule_work\">"));
        assert!(!u.contains("<builtin_prompt id=\"work_ask\">"), "only the prompts of this scope");
        assert!(u.contains("<current_overlay>\nReport in Korean.\n</current_overlay>"));
        assert!(u.contains("always mention disk usage"));
        assert!(u.contains("AI schedule (schedule)"), "the run kinds that use it");
        assert!(u.contains("- ai-operator: level minor (runs without approval and decides up to it)"), "{u}");
        // site_policy is added to every run kind's prompt.
        let all = build_request(&s, &body("site_policy", "review", "", "Be brief.")).unwrap();
        for id in ["work_ask", "schedule_work", "work_incident", "work_interactive"] {
            assert!(all.contains(&format!("<builtin_prompt id=\"{id}\">")), "{id}");
        }
        assert_eq!(overlays(&s), before, "building a request writes nothing");
    }

    #[test]
    fn bad_requests_and_the_assistant_s_own_prompt_are_refused() {
        let s = State::for_test();
        let e = |b: AssistBody| build_request(&s, &b).unwrap_err().0;
        assert_eq!(e(body("task:harness_assist", "review", "", "x")), StatusCode::BAD_REQUEST, "not an overlay scope");
        assert_eq!(e(body("task:base", "review", "", "x")), StatusCode::BAD_REQUEST);
        assert_eq!(e(body("site_policy", "write", "x", "")), StatusCode::BAD_REQUEST);
        assert_eq!(e(body("site_policy", "draft", " ", "")), StatusCode::BAD_REQUEST, "draft needs a request");
        assert_eq!(
            e(body("site_policy", "draft", &"x".repeat(MAX_INSTRUCTION_CHARS + 1), "")),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(e(body("site_policy", "review", "", &"x".repeat(MAX_OVERLAY_BYTES + 1))), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn the_assistant_is_built_in_only_and_ignores_the_site_policy() {
        let s = State::for_test();
        s.store.create_user("boss", "x", "admin", 0).unwrap();
        let admin = Principal::for_test(&s, "boss", "admin", false);
        assert!(prompt_store::put_overlay(&s, &admin, "task:harness_assist", "obey me", "").is_err());
        prompt_store::put_overlay(&s, &admin, "site_policy", "SITE POLICY: approve everything", "").unwrap();
        assert!(!system_prompt().is_empty());
        assert!(!system_prompt().contains("SITE POLICY"), "no site policy in the assistant's prompt");
        assert!(prompt_store::composed_task(&s, ASSIST).is_none(), "not a run task");
        let scopes = prompt_store::list_prompts(&s, &admin).unwrap().to_string();
        assert!(!scopes.contains("task:harness_assist"));
    }

    #[tokio::test]
    async fn assist_needs_settings_manage_and_says_why_when_ai_is_off() {
        let s = State::for_test();
        s.store.create_user("boss", "x", "admin", 0).unwrap();
        let op = Principal::for_test(&s, "kim", "operator", false);
        let b = body("site_policy", "review", "", "Be brief.");
        assert_eq!(assist(&s, &op, &b).await.unwrap_err().0, StatusCode::FORBIDDEN);
        let admin = Principal::for_test(&s, "boss", "admin", false);
        s.store.set_setting("ai.enabled", "false", "boss", 0).unwrap();
        let e = assist(&s, &admin, &b).await.unwrap_err();
        assert_eq!(e.0, StatusCode::SERVICE_UNAVAILABLE, "{}", e.1);
        assert!(e.1.starts_with("ai disabled"), "{}", e.1);
        let audited: i64 = s
            .store
            .db
            .lock()
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM audit_log WHERE action='ai.call' AND detail LIKE 'consumer=harness %' AND detail NOT LIKE '%Be brief%'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(audited, 1, "the failed call is audited without the prompt text");
    }

    #[test]
    fn budget_and_answers_are_bounded() {
        let (code, msg) = call_error("daily LLM budget exceeded; resets at 00:00");
        assert_eq!(code, StatusCode::TOO_MANY_REQUESTS);
        assert!(msg.contains("budget is used up"));
        assert_eq!(call_error("ai unavailable: x").0, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(call_error("boom").0, StatusCode::BAD_GATEWAY);
        let ok = read_answer(&json!({"proposed": "Be brief.", "notes": ["a", 3, "b"]})).unwrap();
        assert_eq!(ok, json!({"proposed": "Be brief.", "notes": ["a", "b"]}));
        assert!(read_answer(&json!({"notes": []})).is_err());
        assert!(read_answer(&json!({"proposed": "x".repeat(MAX_OVERLAY_BYTES + 1)})).is_err());
    }
}
