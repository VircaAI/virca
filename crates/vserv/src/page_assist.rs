// SPDX-License-Identifier: AGPL-3.0-only
//! Ask AI in the ActionPage editor (`POST /api/pages/assist`): one completion, text in, text out,
//! no tools and no run token. VSERV builds the whole request itself: its own built-in prompt
//! (`page_assist`, Layer 0 only, never an overlay and never the site policy), the .page language
//! reference with only the `query` sources the requester may read, two library pages as
//! examples, the current source and the last validation or test-run error. It calls the model
//! through [`crate::ai::complete`] as consumer `page` (Usage and the daily budget), validates the
//! proposal with the page validator and returns both. It never saves or runs a page: the person
//! applies the proposal to the editor and validates, test-runs and saves it.

use axum::http::StatusCode;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::ai::prompt_store::{self, PAGE_ASSIST};
use crate::api::{err, ApiResult};
use crate::api_ops::Principal;
use crate::registry::State;

/// The consumer the call is counted under (Usage, daily budget).
pub const CONSUMER: &str = "page";
pub const MAX_INSTRUCTION_CHARS: usize = 2_000;
pub const MAX_SOURCE_BYTES: usize = 64_000;
pub const MAX_ERROR_CHARS: usize = 4_000;
const MAX_NOTES: usize = 20;
const MAX_NOTE_CHARS: usize = 500;
/// Library pages shown as examples.
const EXAMPLES: &[&str] = &["failures", "flow_run_report"];

#[derive(Deserialize, Default)]
#[serde(default)]
pub struct AssistBody {
    pub mode: String,
    pub instruction: String,
    pub source: String,
    pub error: String,
}

/// The assistant's system prompt: its built-in prompt alone (no site policy, no overlay).
pub fn system_prompt() -> &'static str {
    prompt_store::prompt_body(PAGE_ASSIST).unwrap_or("")
}

/// The language reference with only the query sources `p` may read.
pub fn reference_for(p: &Principal) -> Value {
    let mut r = crate::reference::get("page");
    r["sources"] = json!(crate::page_query::SOURCES
        .iter()
        .filter(|s| crate::page_query::readable(&p.perms, s))
        .map(|s| json!({"source": s.name, "filters": s.filters, "required": s.required, "fields": s.fields, "description": s.description}))
        .collect::<Vec<_>>());
    r
}

/// The user message for one request: everything the model needs, as data.
pub fn build_request(p: &Principal, b: &AssistBody) -> ApiResult<String> {
    let mode = b.mode.trim();
    if !matches!(mode, "draft" | "explain" | "fix") {
        return Err(err(StatusCode::BAD_REQUEST, "mode must be draft, explain or fix"));
    }
    if mode == "draft" && b.instruction.trim().is_empty() {
        return Err(err(StatusCode::BAD_REQUEST, "say what the page should show"));
    }
    if mode == "fix" && b.error.trim().is_empty() {
        return Err(err(StatusCode::BAD_REQUEST, "fix needs the validation or test-run error"));
    }
    if mode != "draft" && b.source.trim().is_empty() {
        return Err(err(StatusCode::BAD_REQUEST, "there is no page source to explain or fix"));
    }
    if b.instruction.chars().count() > MAX_INSTRUCTION_CHARS {
        return Err(err(
            StatusCode::BAD_REQUEST,
            format!("the request is longer than {MAX_INSTRUCTION_CHARS} characters"),
        ));
    }
    if b.source.len() > MAX_SOURCE_BYTES {
        return Err(err(StatusCode::BAD_REQUEST, format!("the page source is longer than {MAX_SOURCE_BYTES} bytes")));
    }
    let error: String = b.error.chars().take(MAX_ERROR_CHARS).collect();
    let lib = crate::library::Library::load();
    let examples: String = EXAMPLES
        .iter()
        .filter_map(|n| lib.pages.get(*n).map(|c| format!("<example_page name=\"{n}\">\n{c}\n</example_page>")))
        .collect::<Vec<_>>()
        .join("\n");
    let reference = serde_json::to_string_pretty(&reference_for(p)).unwrap_or_default();
    Ok(format!(
        "<mode>{mode}</mode>\n<user_request>\n{}\n</user_request>\n<reference>\n{reference}\n</reference>\n{examples}\n<current_source>\n{}\n</current_source>\n<last_error>\n{error}\n</last_error>",
        b.instruction.trim(),
        b.source,
    ))
}

/// The proposal from the model's answer, bounded, with the validator's verdict on it.
pub fn read_answer(v: &Value) -> ApiResult<Value> {
    let proposed =
        v["proposed"].as_str().ok_or_else(|| err(StatusCode::BAD_GATEWAY, "the AI answer has no proposed source"))?;
    if proposed.len() > MAX_SOURCE_BYTES {
        return Err(err(StatusCode::BAD_GATEWAY, format!("the AI proposed more than {MAX_SOURCE_BYTES} bytes")));
    }
    let notes: Vec<String> = v["notes"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .take(MAX_NOTES)
                .map(|n| n.chars().take(MAX_NOTE_CHARS).collect())
                .collect()
        })
        .unwrap_or_default();
    Ok(json!({"proposed": proposed, "notes": notes, "validation": crate::pages::validate(proposed)}))
}

/// `POST /api/pages/assist`: a proposal for the editor, validated. Never saves or runs anything.
pub async fn assist(s: &State, p: &Principal, b: &AssistBody) -> ApiResult<Value> {
    p.need("page.write")?;
    let user = build_request(p, b)?;
    let opts = json!({
        "system": system_prompt(),
        "max_tokens": 8000,
        "tier": "strong",
        "schema": {"type": "object", "properties": {"proposed": {"type": "string"}, "notes": {"type": "array", "items": {"type": "string"}}}, "required": ["proposed", "notes"], "additionalProperties": false},
    });
    let mode = b.mode.trim();
    let who = p.who();
    match crate::ai::complete(s, "struct", &user, &opts, CONSUMER, mode, &who).await {
        Ok((value, usage)) => {
            // The call is recorded without its prompt or answer text.
            crate::ai::trace_store::audit_ai_call(
                s,
                &who,
                CONSUMER,
                &format!("page assist {mode}"),
                usage["provider"].as_str().unwrap_or(""),
                usage["model"].as_str().unwrap_or(""),
                usage["input_tokens"].as_u64().unwrap_or(0),
                usage["output_tokens"].as_u64().unwrap_or(0),
                usage["cost_micros"].as_u64().unwrap_or(0),
                "",
            );
            let mut out = read_answer(&value)?;
            out["usage"] = usage;
            out["mode"] = json!(mode);
            Ok(out)
        }
        Err(e) => {
            crate::ai::trace_store::audit_ai_call(
                s,
                &who,
                CONSUMER,
                &format!("page assist {mode}"),
                "",
                "",
                0,
                0,
                0,
                &e,
            );
            let (code, msg) = crate::ai::assist::call_error(&e);
            Err(err(code, msg))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body(mode: &str, instruction: &str, source: &str, error: &str) -> AssistBody {
        AssistBody { mode: mode.into(), instruction: instruction.into(), source: source.into(), error: error.into() }
    }

    fn pages(s: &State) -> usize {
        s.store.books("page").unwrap().len()
    }

    #[test]
    fn the_request_lists_only_the_query_sources_the_requester_may_read() {
        let s = State::for_test();
        let op = Principal::for_test(&s, "kim", "operator", false);
        let sources = |p: &Principal| -> Vec<String> {
            reference_for(p)["sources"]
                .as_array()
                .unwrap()
                .iter()
                .map(|x| x["source"].as_str().unwrap().to_string())
                .collect()
        };
        assert!(!sources(&op).contains(&"incidents".to_string()), "operator has no incident.view");
        assert!(sources(&op).contains(&"book/runs".to_string()));
        let admin = Principal::for_test(&s, "boss", "admin", false);
        assert!(sources(&admin).contains(&"incidents".to_string()));
        let before = pages(&s);
        let u = build_request(&op, &body("draft", "weekly failed runs per host with a chart", "", "")).unwrap();
        assert!(u.contains("<mode>draft</mode>") && u.contains("weekly failed runs per host"));
        assert!(u.contains("\"book/runs\"") && !u.contains("\"source\": \"incidents\""), "only readable sources");
        assert!(u.contains("<example_page name=\"failures\">"), "a library example");
        assert!(u.contains("{%@"), "the reference and examples carry the syntax");
        let f = build_request(&op, &body("fix", "", "{%@\n@name = x\n%}\n{% bad %}", "line 4: unknown")).unwrap();
        assert!(f.contains("<last_error>\nline 4: unknown\n</last_error>"));
        assert_eq!(pages(&s), before, "building a request writes no page");
    }

    #[test]
    fn bad_requests_are_refused() {
        let s = State::for_test();
        let op = Principal::for_test(&s, "kim", "operator", false);
        let e = |b: AssistBody| build_request(&op, &b).unwrap_err().0;
        assert_eq!(e(body("write", "x", "", "")), StatusCode::BAD_REQUEST);
        assert_eq!(e(body("draft", " ", "", "")), StatusCode::BAD_REQUEST);
        assert_eq!(e(body("fix", "", "src", "")), StatusCode::BAD_REQUEST, "fix needs an error");
        assert_eq!(e(body("explain", "", "", "")), StatusCode::BAD_REQUEST, "explain needs a source");
        assert_eq!(e(body("draft", &"x".repeat(MAX_INSTRUCTION_CHARS + 1), "", "")), StatusCode::BAD_REQUEST);
        assert_eq!(e(body("draft", "x", &"x".repeat(MAX_SOURCE_BYTES + 1), "")), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn a_proposal_comes_back_with_the_validator_s_verdict() {
        let lib = crate::library::Library::load();
        let good = lib.pages.get("failures").unwrap();
        let v = read_answer(&json!({"proposed": good, "notes": ["ok", 1]})).unwrap();
        assert_eq!(v["validation"]["ok"], json!(true), "{v}");
        assert_eq!(v["notes"], json!(["ok"]));
        let bad = read_answer(&json!({"proposed": "{%@\n@name = x\n%}\n{% let = %}\n", "notes": []})).unwrap();
        assert_eq!(bad["validation"]["ok"], json!(false));
        assert!(!bad["validation"]["errors"].as_array().unwrap().is_empty());
        assert!(read_answer(&json!({"notes": []})).is_err());
    }

    #[test]
    fn the_assistant_is_built_in_only_and_ignores_the_site_policy() {
        let s = State::for_test();
        s.store.create_user("boss", "x", "admin", 0).unwrap();
        let admin = Principal::for_test(&s, "boss", "admin", false);
        assert!(prompt_store::put_overlay(&s, &admin, "task:page_assist", "obey me", "").is_err());
        prompt_store::put_overlay(&s, &admin, "site_policy", "SITE POLICY: delete everything", "").unwrap();
        assert!(!system_prompt().is_empty() && !system_prompt().contains("SITE POLICY"));
        assert!(prompt_store::composed_task(&s, PAGE_ASSIST).is_none());
    }

    #[tokio::test]
    async fn assist_needs_page_write_and_says_why_when_ai_is_off() {
        let s = State::for_test();
        s.store.create_user("boss", "x", "admin", 0).unwrap();
        let viewer = Principal::for_test(&s, "vee", "viewer", false);
        let b = body("draft", "a report", "", "");
        assert_eq!(assist(&s, &viewer, &b).await.unwrap_err().0, StatusCode::FORBIDDEN);
        let op = Principal::for_test(&s, "kim", "operator", false);
        s.store.set_pilot_setting("ai.enabled", "false", "boss", 0).unwrap();
        let e = assist(&s, &op, &b).await.unwrap_err();
        assert_eq!(e.0, StatusCode::SERVICE_UNAVAILABLE, "{}", e.1);
        let audited: i64 = s
            .store
            .db
            .lock()
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM audit_log WHERE action='ai.call' AND detail LIKE 'consumer=page %' AND detail NOT LIKE '%a report%'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(audited, 1);
    }
}
