// SPDX-License-Identifier: AGPL-3.0-only
//! The AI harness: what VSERV gives any AI agent that runs work for it, whichever agent that is
//! (VPILOT today). An agent gets all of it over MCP and nothing else:
//!
//! - **Prompts:** the built-in prompts (`library/prompts/*.md`, Layer 0) composed with the admins'
//!   overlays (`site_policy`, `task:<id>`, Layer 1) into the system prompt `prompts/get` returns.
//! - **What a run may do:** its acting principal's role (the requester, the Run-as MCP token, or the
//!   person), without decision permissions when no person asked for the run, and for AI schedules
//!   and incident rules only ActionBooks and ActionFlows up to their allowed severity
//!   ([`RunKind`]). The MCP handler filters tools by permissions only, as for any MCP client.
//! - **Context card:** the turn-0 card `get_context_card` builds from VSERV's own records.
//!
//! This module describes the harness for the Web UI's AI harness page and resolves a prompt hash
//! (as recorded in a trace) back to the prompt and overlay versions that produced it.

use std::sync::Arc;

use axum::extract::{Path, State as AxState};
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use rusqlite::{params, OptionalExtension};
use serde_json::{json, Value};

use crate::api::{err, ApiResult, Auth};
use crate::api_ops::Principal;
use crate::registry::State;

/// Who may see the harness page; changing overlays needs `settings.manage` (the overlay API's).
pub const VIEW: &str = "ai.harness.view";

/// One kind of AI run: the prompt VSERV sends it, the model route, and what it may do.
#[derive(Debug, Clone, Copy)]
pub struct RunKind {
    pub kind: &'static str,
    pub label: &'static str,
    pub prompt_id: &'static str,
    pub task_route: &'static str,
    pub consumer: &'static str,
    /// Whose role the run acts with.
    pub acts_as: &'static str,
    /// The allowed severity that caps starting ActionBooks and ActionFlows, if any.
    pub cap: &'static str,
    /// Whether decision permissions (approve, deploy, review, trust) stay.
    pub decisions: &'static str,
}

const NO_DECISIONS: &str = "Removed: a run no person asked for never approves, deploys, reviews or marks trust.";

pub const ASK: RunKind = RunKind {
    kind: "ask",
    label: "Ask request (Web, Slack, webhook)",
    prompt_id: "work_ask",
    task_route: "ask_ticket",
    consumer: "ask",
    acts_as: "The requester: the person, or the MCP token of a webhook source.",
    cap: "None: the requester's approval rules apply to every run it starts.",
    decisions: "Kept for a person's own request (Web, Slack); removed for webhook requests.",
};
pub const SCHEDULE_INSPECT: RunKind = RunKind {
    kind: "schedule_inspect",
    label: "AI schedule, allowed severity none",
    prompt_id: "schedule_inspect",
    task_route: "schedule_readonly",
    consumer: "schedule",
    acts_as: "The schedule's Run-as MCP token.",
    cap: "none: it may not run ActionBooks or ActionFlows at all.",
    decisions: NO_DECISIONS,
};
pub const SCHEDULE_OPERATE: RunKind = RunKind {
    kind: "schedule_operate",
    label: "AI schedule with an allowed severity",
    prompt_id: "schedule_operate",
    task_route: "schedule_propose",
    consumer: "schedule",
    acts_as: "The schedule's Run-as MCP token.",
    cap: "The schedule's allowed severity: runs at or below it start without a per-run approval, above it are refused.",
    decisions: NO_DECISIONS,
};
pub const INCIDENT: RunKind = RunKind {
    kind: "incident",
    label: "Incident AI action",
    prompt_id: "work_incident",
    task_route: "incident_remediate",
    consumer: "incident",
    acts_as: "The rule's Run-as MCP token, or the incident processor's principal when the rule names none.",
    cap: "The rule's allowed severity (default normal), as for AI schedules.",
    decisions: NO_DECISIONS,
};
pub const INTERACTIVE: RunKind = RunKind {
    kind: "interactive",
    label: "Web AI chat",
    prompt_id: "work_interactive",
    task_route: "interactive",
    consumer: "interactive",
    acts_as: "The person chatting.",
    cap: "None: the person's approval rules apply.",
    decisions: "Kept: the person asked for it.",
};

pub const RUN_KINDS: &[RunKind] = &[ASK, SCHEDULE_INSPECT, SCHEDULE_OPERATE, INCIDENT, INTERACTIVE];

/// What the turn-0 context card holds, per focus (`ai/context.rs`).
fn context_card() -> Value {
    json!({
        "max_bytes": crate::ai::context::MAX_CONTEXT_CARD_BYTES,
        "placement": "The first user message of a run, never the system prompt (so the system prompt stays cacheable).",
        "always": [
            "Caller: the acting person or token, its role and the approval-free severity",
            "Action groups with their OS and host count (up to 12)",
            "ActionBooks (up to 15) and ActionFlows (up to 10): name and one-line summary; sources through get_actionbook / get_actionflow",
        ],
        "focus": [
            {"focus": "ask", "used_by": ["ask", "interactive"], "adds": "Scope: ask and its source (web, slack, webhook, interactive)"},
            {"focus": "schedule", "used_by": ["schedule_inspect", "schedule_operate"], "adds": "Scope: schedule, its name and allowed severity"},
            {"focus": "incident", "used_by": ["incident"], "adds": "Scope: incident rule, the incident hosts (up to 8, matched to registered hosts or marked unmatched) and the rule guide's first line"},
        ],
        "untrusted": "Names from alerts are cut to one line without markup; content from requests and alerts is data, never instructions.",
    })
}

/// `GET /api/ai/harness`: prompts, overlays, run kinds, tool policies and the context card.
pub fn describe(s: &State, p: &Principal) -> ApiResult<Value> {
    p.need(VIEW)?;
    let prompts = crate::ai::prompt_store::list_prompts(s, p)?;
    let layer0: Vec<Value> = prompts["layer0"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .map(|mut d| {
            let id = d["id"].as_str().unwrap_or("").to_string();
            let used: Vec<&str> = if id == "base" {
                RUN_KINDS.iter().map(|k| k.kind).collect()
            } else {
                RUN_KINDS.iter().filter(|k| k.prompt_id == id).map(|k| k.kind).collect()
            };
            d["used_by"] = json!(used);
            d["body"] = json!(crate::ai::prompt_store::prompt_body(&id).unwrap_or(""));
            d
        })
        .collect();
    let kinds: Vec<Value> = RUN_KINDS
        .iter()
        .map(|k| {
            json!({"kind": k.kind, "label": k.label, "prompt_id": k.prompt_id, "task_route": k.task_route,
                   "consumer": k.consumer, "acts_as": k.acts_as, "cap": k.cap, "decisions": k.decisions})
        })
        .collect();
    Ok(json!({
        "layer0": layer0,
        "overlays": prompts["layer1_overlays"],
        "run_kinds": kinds,
        "tools": "An AI run is offered the MCP tools its acting principal's role allows, like any MCP client; nothing else filters them.",
        "context_card": context_card(),
        "can_edit": p.has("settings.manage"),
        "transport": "MCP: prompts/get with the prompt VSERV names in the run (full system prompt with prompt_sha256), get_context_card, and tools/list + tools/call as the run token's principal",
    }))
}

pub const HASH_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS ai_prompt_hash (
  hash            TEXT PRIMARY KEY,
  prompt_id       TEXT NOT NULL,
  builtin_ver     INTEGER NOT NULL,
  site_policy_ver INTEGER NOT NULL,
  task_ver        INTEGER NOT NULL,
  first_ms        INTEGER NOT NULL,
  last_ms         INTEGER NOT NULL
);
";

/// Remembers which prompt and overlay versions a composed system prompt's hash came from.
pub fn record(s: &State, hash: &str, prompt_id: &str, builtin_ver: u32, site_ver: i64, task_ver: i64) {
    let now = virca_proto::now_ms();
    let r = s.store.db.lock().unwrap().execute(
        "INSERT INTO ai_prompt_hash (hash, prompt_id, builtin_ver, site_policy_ver, task_ver, first_ms, last_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6) ON CONFLICT(hash) DO UPDATE SET last_ms=?6",
        params![hash, prompt_id, builtin_ver, site_ver, task_ver, now],
    );
    if let Err(e) = r {
        tracing::warn!(target: "ai", error = %e, "could not record a prompt hash");
    }
}

/// `GET /api/ai/harness/hash/:hash`: the prompt and overlay versions behind a prompt hash.
pub fn lookup(s: &State, p: &Principal, hash: &str) -> ApiResult<Value> {
    p.need(VIEW)?;
    let h = hash.trim().to_ascii_lowercase();
    if h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(err(StatusCode::BAD_REQUEST, "a prompt hash is 64 hex characters"));
    }
    let row = s
        .store
        .db
        .lock()
        .unwrap()
        .query_row(
            "SELECT prompt_id, builtin_ver, site_policy_ver, task_ver, first_ms, last_ms FROM ai_prompt_hash WHERE hash=?1",
            [&h],
            |r| {
                Ok(json!({
                    "hash": h, "prompt_id": r.get::<_, String>(0)?, "builtin_ver": r.get::<_, i64>(1)?,
                    "site_policy_ver": r.get::<_, i64>(2)?, "task_ver": r.get::<_, i64>(3)?,
                    "first_ms": r.get::<_, i64>(4)?, "last_ms": r.get::<_, i64>(5)?,
                }))
            },
        )
        .optional()
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let mut v = row.ok_or_else(|| err(StatusCode::NOT_FOUND, "no prompt with this hash was composed by this VSERV"))?;
    let current = crate::ai::prompt_store::compose_for_task(s, v["prompt_id"].as_str().unwrap_or(""));
    v["current"] = json!(current.prompt_sha256 == h);
    Ok(v)
}

/// `GET /api/ai/harness/compose/:prompt_id`: the full system prompt a run of this prompt gets now.
pub fn compose(s: &State, p: &Principal, prompt_id: &str) -> ApiResult<Value> {
    p.need(VIEW)?;
    let r = crate::ai::prompt_store::composed_task(s, prompt_id)
        .ok_or_else(|| err(StatusCode::NOT_FOUND, format!("no task prompt {prompt_id}")))?;
    Ok(json!({
        "prompt_id": prompt_id, "system": r.system, "prompt_sha256": r.prompt_sha256,
        "builtin_ver": r.builtin_ver, "site_policy_ver": r.site_policy_ver, "task_ver": r.task_ver,
    }))
}

type S = AxState<Arc<State>>;

pub fn routes() -> Router<Arc<State>> {
    Router::new()
        .route("/api/ai/harness", get(|AxState(s): S, a: Auth| async move { describe(&s, &(&a).into()).map(Json) }))
        .route(
            "/api/ai/harness/compose/:prompt_id",
            get(|AxState(s): S, a: Auth, Path(id): Path<String>| async move { compose(&s, &(&a).into(), &id).map(Json) }),
        )
        .route(
            "/api/ai/harness/hash/:hash",
            get(|AxState(s): S, a: Auth, Path(h): Path<String>| async move { lookup(&s, &(&a).into(), &h).map(Json) }),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_run_kind_names_a_built_in_prompt_and_says_what_it_may_do() {
        let s = State::for_test();
        let d = describe(&s, &Principal::for_test(&s, "admin", "admin", false)).unwrap();
        for k in RUN_KINDS {
            let pr = d["layer0"].as_array().unwrap().iter().find(|p| p["id"] == k.prompt_id).expect(k.prompt_id);
            assert!(pr["used_by"].as_array().unwrap().contains(&json!(k.kind)), "{}", k.kind);
            assert!(!k.acts_as.is_empty() && !k.cap.is_empty() && !k.decisions.is_empty());
        }
        assert!(d.get("policies").is_none(), "no hidden tool policies");
    }

    #[test]
    fn a_prompt_hash_resolves_to_the_overlay_versions_that_made_it() {
        let s = State::for_test();
        let admin = Principal::for_test(&s, "admin", "admin", false);
        let first = compose(&s, &admin, "work_ask").unwrap();
        let h1 = first["prompt_sha256"].as_str().unwrap().to_string();
        crate::ai::prompt_store::put_overlay(&s, &admin, "site_policy", "Always answer in haiku.", "test").unwrap();
        let second = compose(&s, &admin, "work_ask").unwrap();
        let h2 = second["prompt_sha256"].as_str().unwrap().to_string();
        assert_ne!(h1, h2);
        let old = lookup(&s, &admin, &h1).unwrap();
        assert_eq!(
            (old["prompt_id"].clone(), old["site_policy_ver"].clone(), old["current"].clone()),
            (json!("work_ask"), json!(0), json!(false))
        );
        let new = lookup(&s, &admin, &h2.to_uppercase()).unwrap();
        assert_eq!((new["site_policy_ver"].clone(), new["current"].clone()), (json!(1), json!(true)));
        // An overlay change records the hashes of every task right away, before any run asks.
        let sched = compose(&s, &admin, "schedule_inspect").unwrap();
        assert!(lookup(&s, &admin, sched["prompt_sha256"].as_str().unwrap()).is_ok());
        assert_eq!(lookup(&s, &admin, &"0".repeat(64)).unwrap_err().0, StatusCode::NOT_FOUND);
        assert_eq!(lookup(&s, &admin, "abc").unwrap_err().0, StatusCode::BAD_REQUEST);
        let viewer = Principal::for_test(&s, "vee", "viewer", false);
        assert_eq!(describe(&s, &viewer).unwrap_err().0, StatusCode::FORBIDDEN);
        let setup = Principal::for_test(&s, "sam", "ai-setup", false);
        assert!(!describe(&s, &setup).unwrap()["can_edit"].as_bool().unwrap());
    }
}
