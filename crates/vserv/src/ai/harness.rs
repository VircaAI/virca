// SPDX-License-Identifier: AGPL-3.0-only
//! The AI harness: what VSERV gives any AI agent that runs work for it, whichever agent that is
//! (VPILOT today). An agent gets all of it over MCP and nothing else:
//!
//! - **Prompts:** the built-in prompts (`library/prompts/*.md`, Layer 0) composed with the admins'
//!   overlays (`site_policy`, `task:<id>`, Layer 1) into the system prompt `prompts/get` returns.
//! - **What a run may do:** its acting principal's role (the requester, the Run-as MCP token, or the
//!   person), under the same rules as people: the role's run ceiling (`run_max`) caps what any run
//!   may start, and AI schedules and incident AI actions start runs within it without a per-run
//!   approval ([`RunKind`]). The MCP handler filters
//!   tools by permissions only, as for any MCP client.
//! - **Context card:** the turn-0 card `get_context_card` builds from VSERV's own records.
//!
//! This module describes the harness for the Web UI's AI harness page and resolves a prompt hash
//! (as recorded in a trace) back to the prompt and overlay versions that produced it.

use std::sync::Arc;

use axum::extract::{Path, State as AxState};
use axum::http::StatusCode;
use axum::routing::{get, post};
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
    /// What caps starting ActionBooks and ActionFlows.
    pub cap: &'static str,
    /// How decisions work for this run (the same rules as people).
    pub decisions: &'static str,
}

/// Decisions follow the role, as for a person.
const SAME_RULES: &str = "The same rules as people: the role's approval permissions up to its ceiling, never its own request without self.decide. To keep an AI from approving, give its token a role without approval permissions.";

pub const ASK: RunKind = RunKind {
    kind: "ask",
    label: "Ask request (Web, Slack, webhook)",
    prompt_id: "work_ask",
    task_route: "ask_ticket",
    consumer: "ask",
    acts_as: "The requester: the person, or the owner of the webhook source.",
    cap: "The requester's role level; above it a run waits for one approver up the chain.",
    decisions: SAME_RULES,
};
pub const SCHEDULE: RunKind = RunKind {
    kind: "schedule",
    label: "AI schedule",
    prompt_id: "schedule_work",
    task_route: "schedule",
    consumer: "schedule",
    acts_as: "The schedule's Run-as MCP token. A role without run.execute only inspects.",
    cap: "The Run-as level on the targets, read at run time: ActionBooks and ActionFlows at or below it start without a per-run approval, above it they are refused (never sent for approval). Who sets Run as needs a level that covers it.",
    decisions: SAME_RULES,
};
pub const INCIDENT_AGENT: RunKind = RunKind {
    kind: "incident_agent",
    label: "Incident agent (shadow)",
    prompt_id: "incident_respond",
    task_route: "incident_respond",
    consumer: "incident",
    acts_as: "The Run-as MCP token of the incident's group in the execution rules (else the * row's), narrowed to read-only permissions and the incident agent's tool profile.",
    cap: "Nothing: in shadow mode it only reads and records a plan (set_incident_plan); it starts no ActionBook or ActionFlow.",
    decisions: "None: it gets no decision tools and no run tools.",
};
pub const INCIDENT_FORM: RunKind = RunKind {
    kind: "incident_form",
    label: "Incident formation (shadow)",
    prompt_id: "incident_form",
    task_route: "incident_triage",
    consumer: "incident",
    acts_as: "The Run-as MCP token of the cluster's group in the execution rules (else the * row's), narrowed to read-only permissions and the incident formation tool profile.",
    cap: "Nothing: in shadow mode it only judges an alert cluster (open, merge or dismiss, with a priority) and records it (decide_incident).",
    decisions: "None: it gets no decision tools and no run tools.",
};
pub const INCIDENT_RETRO: RunKind = RunKind {
    kind: "incident_retro",
    label: "Incident retrospective",
    prompt_id: "incident_retro",
    task_route: "incident_respond",
    consumer: "incident",
    acts_as: "The Run-as MCP token of the incident's group in the execution rules (else the * row's), narrowed to read-only permissions and the retrospective tool profile.",
    cap: "Nothing: it reads what happened and records the case in the agent's memory (record_case).",
    decisions: "None: it gets no decision tools and no run tools.",
};
pub const INCIDENT_REFLECT: RunKind = RunKind {
    kind: "incident_reflect",
    label: "Incident agent reflection",
    prompt_id: "incident_reflect",
    task_route: "incident_respond",
    consumer: "incident",
    acts_as: "The Run-as MCP token of the execution rules' * row, narrowed to read-only permissions and the reflection tool profile.",
    cap: "Nothing: it reads recent cases and proposes small guide changes (propose_guide); a proposal runs only after the evolution gate.",
    decisions: "None: it gets no decision tools and no run tools.",
};
pub const INTERACTIVE: RunKind = RunKind {
    kind: "interactive",
    label: "Web AI chat",
    prompt_id: "work_interactive",
    task_route: "ask_interactive",
    consumer: "interactive",
    acts_as: "The person chatting.",
    cap: "The person's role level; above it a run waits for one approver up the chain.",
    decisions: SAME_RULES,
};

pub const RUN_KINDS: &[RunKind] =
    &[ASK, SCHEDULE, INCIDENT_FORM, INCIDENT_AGENT, INCIDENT_RETRO, INCIDENT_REFLECT, INTERACTIVE];

/// A screen or entry point that leads to an LLM call; `href` is a Web UI hash ("" when it has no screen).
#[derive(Debug, Clone, Copy)]
pub struct Entry {
    pub label: &'static str,
    pub href: &'static str,
}

const fn e(label: &'static str, href: &'static str) -> Entry {
    Entry { label, href }
}

/// Where a built-in prompt is used: the screens and entry points, the VPILOT route key that picks
/// the model, and which overlays are added to it. The one map the harness page and Help read.
#[derive(Debug, Clone, Copy)]
pub struct PromptUse {
    pub id: &'static str,
    pub route: &'static str,
    pub overlays: &'static [&'static str],
    pub entries: &'static [Entry],
}

/// The incident setup prompts are MCP prompts: the person's own AI client reads them with
/// prompts/get and runs them with its own model; VIRCA runs no model for them.
const SETUP_PROMPT_ROUTE: &str = "none: the MCP client's own model";

/// Editor assistants call VPILOT's one-shot completion: the book_ai route, overridden by tier strong.
const ASSIST_ROUTE: &str = "book_ai (tier strong)";

pub const PROMPT_USES: &[PromptUse] = &[
    PromptUse {
        id: "base",
        route: "the run kind's route",
        overlays: &["site_policy"],
        entries: &[e("Every AI run: Ask, AI schedules, incident AI actions and AI chat", "")],
    },
    PromptUse {
        id: ASK.prompt_id,
        route: ASK.task_route,
        overlays: &["site_policy", "task:work_ask"],
        entries: &[e("Ask page", "#ask"), e("Slack /virca ask", "#settings/chat"), e("Webhook - Ask", "#settings/ask")],
    },
    PromptUse {
        id: SCHEDULE.prompt_id,
        route: SCHEDULE.task_route,
        overlays: &["site_policy", "task:schedule_work"],
        entries: &[e("Schedules (AI schedules)", "#schedules")],
    },
    PromptUse {
        id: INCIDENT_FORM.prompt_id,
        route: INCIDENT_FORM.task_route,
        overlays: &["site_policy", "task:incident_form"],
        entries: &[e("Incident agent (shadow formation)", "#incident-agent")],
    },
    PromptUse {
        id: INCIDENT_AGENT.prompt_id,
        route: INCIDENT_AGENT.task_route,
        overlays: &["site_policy", "task:incident_respond"],
        entries: &[e("Incident agent (shadow)", "#incident-agent"), e("Incidents", "#incidents")],
    },
    PromptUse {
        id: INCIDENT_RETRO.prompt_id,
        route: INCIDENT_RETRO.task_route,
        overlays: &["site_policy", "task:incident_retro"],
        entries: &[e("Incident agent (retrospective after an incident resolves)", "#incident-agent")],
    },
    PromptUse {
        id: INCIDENT_REFLECT.prompt_id,
        route: INCIDENT_REFLECT.task_route,
        overlays: &["site_policy"],
        entries: &[e("Incident agent (reflection over recent cases)", "#incident-agent")],
    },
    PromptUse {
        id: INTERACTIVE.prompt_id,
        route: INTERACTIVE.task_route,
        overlays: &["site_policy", "task:work_interactive"],
        entries: &[e("AI chat API (/api/ai/threads); no VIRCA screen yet", "")],
    },
    PromptUse {
        id: crate::ai::prompt_store::ASSIST,
        route: ASSIST_ROUTE,
        overlays: &[],
        entries: &[e("Ask AI in the overlay editor (this page)", "#settings/aiharness")],
    },
    PromptUse {
        id: crate::ai::prompt_store::APPROVE_WORK,
        route: "approval",
        overlays: &["site_policy", "task:approve_work:<token>"],
        entries: &[
            e("AI approver (decides run approvals routed to it)", "#ai-approver"),
            e("each AI approver token's Approval policy is task:approve_work:<token>", "#ai-approver"),
        ],
    },
    PromptUse {
        id: "setup_incident_source",
        route: SETUP_PROMPT_ROUTE,
        overlays: &[],
        entries: &[e("MCP prompt setup_incident_source (an ai-setup token's AI client)", "#settings/event")],
    },
    PromptUse {
        id: "setup_incident_guide",
        route: SETUP_PROMPT_ROUTE,
        overlays: &[],
        entries: &[e("MCP prompt setup_incident_guide (an ai-setup token's AI client)", "#incident-guide")],
    },
    PromptUse {
        id: crate::ai::prompt_store::PAGE_ASSIST,
        route: ASSIST_ROUTE,
        overlays: &[],
        entries: &[e("Ask AI in the ActionPage (report template) editor", "#reports")],
    },
];

/// A harness bundle (design D16): one area's AI as a unit: its prompts, the overlays and guide scopes
/// on them, its tool profiles, context, memory, eval suite, model routes, budget, and whether it may
/// evolve (proposals that pass the gate become new overlay versions). Only evolving bundles' scopes
/// accept proposals; the AI approver's never does (D18: it decides approvals).
#[derive(Debug, Clone, Copy)]
pub struct HarnessBundle {
    pub id: &'static str,
    pub label: &'static str,
    pub prompts: &'static [&'static str],
    /// Overlay scopes, exact or a prefix ending in `:`.
    pub scopes: &'static [&'static str],
    pub tool_profiles: &'static [&'static str],
    pub context: &'static str,
    pub memory: &'static str,
    pub eval_suite: &'static str,
    pub routes: &'static [&'static str],
    pub budget: &'static str,
    pub evolves: bool,
}

pub const BUNDLES: &[HarnessBundle] = &[
    HarnessBundle {
        id: "incident",
        label: "Incident agent",
        prompts: &["incident_form", "incident_respond", "incident_retro", "incident_reflect"],
        scopes: &["task:incident_form", "task:incident_respond", "task:incident_retro", "incident_guide:"],
        tool_profiles: &[
            crate::mcp::INCIDENT_FORM_PROFILE,
            crate::mcp::INCIDENT_FORM_ACTIVE_PROFILE,
            crate::mcp::INCIDENT_AGENT_PROFILE,
            crate::mcp::INCIDENT_RESPOND_ACTIVE_PROFILE,
            crate::mcp::INCIDENT_RETRO_PROFILE,
            crate::mcp::INCIDENT_REFLECT_PROFILE,
        ],
        context: "the incident agent context card (hosts with group and OS) and get_context (runs, approvals, recent incidents, playbooks)",
        memory: "incidents_agent_mem.db: cases, playbooks, feedback, outcome scores",
        eval_suite: "evals/scenarios 10 and 11, and replay bundles (<data.dir>/incident-replay)",
        routes: &["incident_triage", "incident_respond"],
        budget: "incident.agent.form.max_per_day, incident.agent.plan.max_per_day, incident.agent.max_running at once, the execution rules' plan budget, VPILOT's daily budgets",
        evolves: true,
    },
    HarnessBundle {
        id: "approver",
        label: "AI approver",
        prompts: &[crate::ai::prompt_store::APPROVE_WORK],
        scopes: &["task:approve_work:"],
        tool_profiles: &[],
        context: "the approval request and its breakdown",
        memory: "none",
        eval_suite: "the AI approver's decision log",
        routes: &["approval"],
        budget: "VPILOT's daily budgets",
        evolves: false,
    },
];

fn scope_matches(pattern: &str, scope: &str) -> bool {
    if pattern.ends_with(':') {
        scope.starts_with(pattern)
    } else {
        scope == pattern
    }
}

/// The bundle an overlay scope belongs to, if any.
pub fn bundle_of(scope: &str) -> Option<&'static HarnessBundle> {
    BUNDLES.iter().find(|b| b.scopes.iter().any(|p| scope_matches(p, scope)))
}

/// Whether proposals may change `scope` (it belongs to an evolving bundle).
pub fn may_evolve(scope: &str) -> bool {
    bundle_of(scope).is_some_and(|b| b.evolves)
}

fn bundle_json(b: &HarnessBundle) -> Value {
    json!({"id": b.id, "label": b.label, "prompts": b.prompts, "scopes": b.scopes, "tool_profiles": b.tool_profiles,
           "context": b.context, "memory": b.memory, "eval_suite": b.eval_suite, "routes": b.routes, "budget": b.budget,
           "evolves": b.evolves})
}

/// Every harness bundle, for the harness and tracking pages.
pub fn bundles() -> Vec<Value> {
    BUNDLES.iter().map(bundle_json).collect()
}

/// LLM calls made with no harness prompt: the caller writes the whole prompt.
pub const NO_PROMPT: &[PromptUse] = &[
    PromptUse {
        id: "ai_ask / ai_struct in ActionBooks",
        route: "book_ai",
        overlays: &[],
        entries: &[e("ActionBooks run on a Host Worker", "#library")],
    },
    PromptUse {
        id: "ai_ask / ai_struct in ActionFlows",
        route: "book_ai",
        overlays: &[],
        entries: &[e("ActionFlows run in VSERV", "#library")],
    },
];

fn use_json(u: &PromptUse) -> Value {
    let entries: Vec<Value> = u.entries.iter().map(|x| json!({"label": x.label, "href": x.href})).collect();
    json!({"id": u.id, "route": u.route, "overlays": u.overlays, "entries": entries})
}

/// The `used_by` map for one built-in prompt (`None`: not mapped, which a test forbids).
pub fn prompt_use(id: &str) -> Option<Value> {
    PROMPT_USES.iter().find(|u| u.id == id).map(use_json)
}

/// How a tool's effect is held back, beyond the role that may call it.
fn guard(name: &str, read_only: bool, rule: crate::mcp::PermRule) -> &'static str {
    use crate::mcp::PermRule;
    match name {
        _ if matches!(rule, PermRule::AskOnly | PermRule::IncidentOnly) => "run",
        _ if read_only => "read",
        "execute" => "severity",
        "request_deploy" | "create_schedule" | "update_schedule" | "propose_change" => "own_approval",
        _ if matches!(rule, PermRule::Decide(_))
            || matches!(name, "review_actionflow" | "mark_trust" | "unmark_trust") =>
        {
            "decision"
        }
        _ => "role_only",
    }
}

/// For every role: the MCP tools it can call (the handler's own permission check, with a run's
/// Ask and incident context so those tools show too), by category, each marked how it is held back.
pub fn tools_by_role(s: &State) -> Vec<Value> {
    let roles = s.store.roles().unwrap_or_default();
    roles
        .iter()
        .map(|r| {
            let mut p = Principal::mcp_token("t", r.name.clone(), s.store.perms_of(&r.name));
            p.ask = Some(0);
            p.incident = Some(0);
            let mut by: std::collections::BTreeMap<String, Vec<Value>> = Default::default();
            for m in crate::mcp::TOOL_META.iter().filter(|m| m.rule.matches(&p)) {
                by.entry(format!("{:?}", m.category))
                    .or_default()
                    .push(json!({"name": m.name, "guard": guard(m.name, m.read_only, m.rule)}));
            }
            json!({"role": r.name, "builtin": r.builtin, "run_max": r.run_max, "categories": by})
        })
        .collect()
}

/// What the turn-0 context card holds, per focus (`ai/context.rs`).
fn context_card() -> Value {
    json!({
        "max_bytes": crate::ai::context::MAX_CONTEXT_CARD_BYTES,
        "placement": "The first user message of a run, never the system prompt (so the system prompt stays cacheable).",
        "always": [
            "Caller: the acting person or token, its role and its level",
            "Action groups with their OS and host count (up to 12)",
            "ActionBooks (up to 15) and ActionFlows (up to 10): name and one-line summary; sources through get_actionbook / get_actionflow",
        ],
        "focus": [
            {"focus": "ask", "used_by": ["ask", "interactive"], "adds": "Scope: ask and its source (web, slack, webhook, interactive)"},
            {"focus": "schedule", "used_by": ["schedule"], "adds": "Scope: schedule and its name, and whether and up to which severity the Run-as role can run ActionBooks and ActionFlows"},
        ],
        "untrusted": "Names from alerts are cut to one line without markup; content from requests and alerts is data, never instructions.",
    })
}

/// `GET /api/ai/harness`: prompts, overlays, run kinds, tool policies and the context card.
pub fn describe(s: &State, p: &Principal) -> ApiResult<Value> {
    p.need(VIEW)?;
    let prompts = crate::ai::prompt_store::list_prompts(s, p)?;
    let all: Vec<Value> = prompts["layer0"].as_array().cloned().unwrap_or_default();
    let is_assistant = |d: &Value| crate::ai::prompt_store::ASSISTANTS.iter().any(|a| d["id"] == *a);
    let assistants: Vec<Value> = all
        .iter()
        .filter(|d| is_assistant(d))
        .cloned()
        .map(|mut d| {
            let id = d["id"].as_str().unwrap_or("").to_string();
            d["body"] = json!(crate::ai::prompt_store::prompt_body(&id).unwrap_or(""));
            d["used_by"] = json!(if id == crate::ai::prompt_store::ASSIST {
                "Ask AI in the overlay editor"
            } else {
                "Ask AI in the ActionPage editor"
            });
            d["uses"] = prompt_use(&id).unwrap_or(Value::Null);
            d
        })
        .collect();
    let layer0: Vec<Value> = all
        .into_iter()
        .filter(|d| !is_assistant(d))
        .map(|mut d| {
            let id = d["id"].as_str().unwrap_or("").to_string();
            let used: Vec<&str> = if id == "base" {
                RUN_KINDS.iter().map(|k| k.kind).collect()
            } else {
                RUN_KINDS.iter().filter(|k| k.prompt_id == id).map(|k| k.kind).collect()
            };
            d["used_by"] = json!(used);
            d["uses"] = prompt_use(&id).unwrap_or(Value::Null);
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
        // Editor assistants: built-in only (no overlay, no site policy), not run kinds.
        "assistants": assistants,
        "overlays": prompts["layer1_overlays"],
        "run_kinds": kinds,
        "no_prompt": NO_PROMPT.iter().map(use_json).collect::<Vec<_>>(),
        "tools": "An AI run is offered the MCP tools its acting principal's role allows, like any MCP client; nothing else filters them.",
        "context_card": context_card(),
        "tools_by_role": tools_by_role(s),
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
            "/api/ai/harness/assist",
            post(|AxState(s): S, a: Auth, Json(b): Json<crate::ai::assist::AssistBody>| async move {
                crate::ai::assist::assist(&s, &(&a).into(), &b).await.map(Json)
            }),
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
    fn every_built_in_prompt_says_where_it_is_used() {
        let ids: Vec<String> = crate::ai::prompt_store::embedded_files_for_test()
            .iter()
            .filter_map(|(path, _)| path.rsplit('/').next()?.strip_suffix(".md").map(str::to_string))
            .collect();
        assert!(ids.len() >= 7, "{ids:?}");
        for id in &ids {
            let u = PROMPT_USES
                .iter()
                .find(|u| u.id == id)
                .unwrap_or_else(|| panic!("prompt {id} has no PROMPT_USES entry"));
            assert!(!u.route.is_empty() && !u.entries.is_empty(), "{id}");
            for o in u.overlays {
                let o = o.replace("<token>", "t");
                assert!(o == "site_policy" || crate::ai::prompt_store::validate_scope(&o).is_ok(), "{id}: {o}");
            }
        }
        for u in PROMPT_USES {
            assert!(ids.iter().any(|i| i == u.id), "PROMPT_USES names {} which is not a built-in prompt", u.id);
        }
        // The run kinds' routes are VPILOT route keys.
        for k in RUN_KINDS {
            assert!(vpilot::ai::profiles::KNOWN_TASKS.contains(&k.task_route), "{}: {}", k.kind, k.task_route);
        }
        let s = State::for_test();
        let d = describe(&s, &Principal::for_test(&s, "admin", "admin", false)).unwrap();
        let ask = d["layer0"].as_array().unwrap().iter().find(|p| p["id"] == "work_ask").unwrap();
        assert_eq!(ask["uses"]["route"], "ask_ticket");
        assert!(ask["uses"]["entries"].to_string().contains("#ask"));
        assert!(d["assistants"][0]["uses"]["entries"].is_array());
        assert_eq!(d["no_prompt"].as_array().unwrap().len(), NO_PROMPT.len());
    }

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
    fn tools_by_role_is_the_permission_check_for_every_role() {
        let s = State::for_test();
        let rows = tools_by_role(&s);
        assert!(rows.len() >= 7, "every built-in role");
        for row in &rows {
            let role = row["role"].as_str().unwrap();
            let listed: std::collections::BTreeSet<String> = row["categories"]
                .as_object()
                .unwrap()
                .values()
                .flat_map(|v| v.as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap().to_string()))
                .collect();
            let mut p = Principal::mcp_token("t", role, s.store.perms_of(role));
            p.ask = Some(0);
            p.incident = Some(0);
            for m in crate::mcp::TOOL_META {
                assert_eq!(listed.contains(m.name), m.rule.matches(&p), "{role}: {}", m.name);
            }
        }
        let admin = rows.iter().find(|r| r["role"] == "admin").unwrap().to_string();
        assert!(admin.contains(r#"{"name":"execute","guard":"severity"}"#), "{admin}");
        assert!(admin.contains(r#"{"name":"approve_run","guard":"decision"}"#));
        assert!(admin.contains(r#"{"name":"request_deploy","guard":"own_approval"}"#));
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
        let sched = compose(&s, &admin, "schedule_work").unwrap();
        assert!(lookup(&s, &admin, sched["prompt_sha256"].as_str().unwrap()).is_ok());
        assert_eq!(lookup(&s, &admin, &"0".repeat(64)).unwrap_err().0, StatusCode::NOT_FOUND);
        assert_eq!(lookup(&s, &admin, "abc").unwrap_err().0, StatusCode::BAD_REQUEST);
        let viewer = Principal::for_test(&s, "vee", "viewer", false);
        assert_eq!(describe(&s, &viewer).unwrap_err().0, StatusCode::FORBIDDEN);
        // ai-setup edits overlays (settings.manage), but not how approvals are decided.
        let setup = Principal::for_test(&s, "sam", "ai-setup", false);
        assert!(describe(&s, &setup).unwrap()["can_edit"].as_bool().unwrap());
        let e = crate::ai::prompt_store::put_overlay(&s, &setup, "task:approve_work:ai_sup", "[]", "").unwrap_err();
        assert!(e.1.contains("run.approve"), "{}", e.1);
    }
}
