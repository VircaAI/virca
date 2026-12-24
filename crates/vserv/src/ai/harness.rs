// SPDX-License-Identifier: AGPL-3.0-only
//! The AI harness: what VSERV gives any AI agent that runs work for it, whichever agent that is
//! (VPILOT today). An agent gets all of it over MCP and nothing else:
//!
//! - **Prompts:** the built-in prompts (`library/prompts/*.md`, Layer 0) composed with the admins'
//!   overlays (`site_policy`, `task:<id>`, Layer 1) into the system prompt `prompts/get` returns.
//! - **Tool policy:** fixed in the run token VSERV issues per run ([`RunKind::policy`]); the MCP
//!   handler lists and allows tools only within it ([`TaskToolPolicy::allows`]).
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
use crate::mcp::{PermRule, TaskToolPolicy, TOOL_META};
use crate::registry::State;

/// Who may see the harness page; changing overlays needs `settings.manage` (the overlay API's).
pub const VIEW: &str = "ai.harness.view";

/// One kind of AI run: the prompt it asks for, the model route, the tool policy in its run token.
#[derive(Debug, Clone, Copy)]
pub struct RunKind {
    pub kind: &'static str,
    pub label: &'static str,
    pub prompt_id: &'static str,
    pub task_route: &'static str,
    pub policy: TaskToolPolicy,
    pub consumer: &'static str,
}

pub const ASK: RunKind = RunKind {
    kind: "ask",
    label: "Ask request (Web, Slack, webhook)",
    prompt_id: "work_ask",
    task_route: "ask_ticket",
    policy: TaskToolPolicy::Full,
    consumer: "ask",
};
pub const SCHEDULE_READONLY: RunKind = RunKind {
    kind: "schedule_readonly",
    label: "AI schedule, allowed severity none (inspect only)",
    prompt_id: "schedule_readonly",
    task_route: "schedule_readonly",
    policy: TaskToolPolicy::ReadOnlyAsk,
    consumer: "schedule",
};
pub const SCHEDULE_PROPOSE: RunKind = RunKind {
    kind: "schedule_propose",
    label: "AI schedule with an allowed severity (may run books up to it)",
    prompt_id: "schedule_propose",
    task_route: "schedule_propose",
    policy: TaskToolPolicy::Watch,
    consumer: "schedule",
};
pub const INCIDENT: RunKind = RunKind {
    kind: "incident",
    label: "Incident AI action",
    prompt_id: "work_incident",
    task_route: "incident_remediate",
    policy: TaskToolPolicy::Incident,
    consumer: "incident",
};
pub const INTERACTIVE: RunKind = RunKind {
    kind: "interactive",
    label: "Web AI chat",
    prompt_id: "work_interactive",
    task_route: "interactive",
    policy: TaskToolPolicy::Full,
    consumer: "interactive",
};

pub const RUN_KINDS: &[RunKind] = &[ASK, SCHEDULE_READONLY, SCHEDULE_PROPOSE, INCIDENT, INTERACTIVE];

/// The tool policies a run token can carry, in the order the page shows them.
pub const POLICIES: &[TaskToolPolicy] =
    &[TaskToolPolicy::Full, TaskToolPolicy::ReadOnlyAsk, TaskToolPolicy::Watch, TaskToolPolicy::Incident];

fn policy_text(p: TaskToolPolicy) -> &'static str {
    match p {
        TaskToolPolicy::Full => "Every tool the acting person's permissions allow.",
        TaskToolPolicy::ReadOnlyAsk => "Read-only tools and the Ask tools that only answer (get, reply, complete, report).",
        TaskToolPolicy::Watch => {
            "Read-only tools, running existing ActionBooks and ActionFlows (capped at the allowed severity) and the Ask tools."
        }
        TaskToolPolicy::Incident => "Fleet inspection, running actions and the incident tools.",
        TaskToolPolicy::Categories(_) => "",
    }
}

fn rule_text(r: PermRule) -> String {
    match r {
        PermRule::AnyAuth => "any".into(),
        PermRule::Need(p) => p.into(),
        PermRule::Any(ps) => ps.join(" or "),
        PermRule::Decide(p) => format!("{p} (decision ceiling)"),
        PermRule::AskOnly => "Ask runs only".into(),
        PermRule::IncidentOnly => "incident runs only".into(),
    }
}

/// The tools a policy allows, straight from the policy check the MCP handler uses.
pub fn policy_tools(p: TaskToolPolicy) -> Vec<Value> {
    TOOL_META
        .iter()
        .filter(|m| p.allows(m))
        .map(|m| {
            json!({
                "name": m.name, "category": format!("{:?}", m.category), "read_only": m.read_only,
                "permission": rule_text(m.rule),
            })
        })
        .collect()
}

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
            {"focus": "schedule", "used_by": ["schedule_readonly", "schedule_propose"], "adds": "Scope: schedule, its name and allowed severity"},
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
    let policies: Vec<Value> = POLICIES
        .iter()
        .map(|pol| {
            json!({
                "name": pol.name(),
                "summary": policy_text(*pol),
                "used_by": RUN_KINDS.iter().filter(|k| k.policy == *pol).map(|k| k.kind).collect::<Vec<_>>(),
                "tools": policy_tools(*pol),
            })
        })
        .collect();
    let kinds: Vec<Value> = RUN_KINDS
        .iter()
        .map(|k| {
            json!({"kind": k.kind, "label": k.label, "prompt_id": k.prompt_id, "task_route": k.task_route,
                   "policy": k.policy.name(), "consumer": k.consumer})
        })
        .collect();
    Ok(json!({
        "layer0": layer0,
        "overlays": prompts["layer1_overlays"],
        "run_kinds": kinds,
        "policies": policies,
        "context_card": context_card(),
        "can_edit": p.has("settings.manage"),
        "transport": "MCP: prompts/get (full system prompt with prompt_sha256), get_context_card, and tools/list + tools/call within the run token's policy",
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
    fn page_tools_are_exactly_what_the_mcp_policy_check_allows() {
        let s = State::for_test();
        for pol in POLICIES {
            let listed: Vec<String> =
                policy_tools(*pol).iter().map(|t| t["name"].as_str().unwrap().to_string()).collect();
            for m in TOOL_META {
                // The handler's own check, with a principal that holds every permission and run context.
                let mut p = Principal::for_test(&s, "admin", "admin", true);
                p.ask = Some(1);
                p.incident = Some(1);
                let allowed = crate::mcp::check_tool_policy(&p, *pol, m.name).is_ok();
                assert_eq!(listed.contains(&m.name.to_string()), allowed, "{:?} {}", pol, m.name);
            }
        }
        // Every policy a run kind uses is on the page, and the page names who uses each one.
        let d = describe(&s, &Principal::for_test(&s, "admin", "admin", false)).unwrap();
        for k in RUN_KINDS {
            let pol = d["policies"].as_array().unwrap().iter().find(|p| p["name"] == k.policy.name().unwrap()).unwrap();
            assert!(pol["used_by"].as_array().unwrap().contains(&json!(k.kind)), "{}", k.kind);
            let pr = d["layer0"].as_array().unwrap().iter().find(|p| p["id"] == k.prompt_id).expect(k.prompt_id);
            assert!(pr["used_by"].as_array().unwrap().contains(&json!(k.kind)));
        }
        let read_only = d["policies"][1]["tools"].as_array().unwrap();
        assert!(read_only.iter().all(|t| t["read_only"] == true
            || t["name"].as_str().unwrap().ends_with("_ask")
            || t["name"] == "report_observation"));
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
        let sched = compose(&s, &admin, "schedule_readonly").unwrap();
        assert!(lookup(&s, &admin, sched["prompt_sha256"].as_str().unwrap()).is_ok());
        assert_eq!(lookup(&s, &admin, &"0".repeat(64)).unwrap_err().0, StatusCode::NOT_FOUND);
        assert_eq!(lookup(&s, &admin, "abc").unwrap_err().0, StatusCode::BAD_REQUEST);
        let viewer = Principal::for_test(&s, "vee", "viewer", false);
        assert_eq!(describe(&s, &viewer).unwrap_err().0, StatusCode::FORBIDDEN);
        let setup = Principal::for_test(&s, "sam", "ai-setup", false);
        assert!(!describe(&s, &setup).unwrap()["can_edit"].as_bool().unwrap());
    }
}
