// SPDX-License-Identifier: AGPL-3.0-only

//! Bridges `virca_ai::AgentRuntime` (`LlmClient`, `ToolExecutor`) to `vserv`'s `ai::chat` /
//! `ai::chat_stream` and `mcp::dispatch`.
//!
//! Also owns:
//! - Deterministic server-synthesized `UiBlock`s (`ApprovalCard`, `DeployCard`, `ExecutionCard`)
//!   that the model cannot forge (`L6`).
//! - Interactive-only virtual tools (`ask_user`, `emit_table`, `emit_findings`, `emit_action_proposal`)
//!   that are NEVER exposed to headless `Schedule` or `Incident` runs.

use std::sync::{Arc, RwLock};

use serde_json::{json, Value};
use virca_ai::{
    BoxFuture, ChatResponse, FindingItem, LlmClient, LlmError, PauseReason, ProviderRequest, RunTransition, ToolCall,
    ToolDef, ToolExecOutcome, ToolExecutor, UiBlock, UiBlockEnvelope, UiBlockSource,
};

use crate::ai::{chat, chat_stream, ChatRequest};
use crate::api_ops::Principal;
use crate::mcp::{tools_for_policy, TaskToolPolicy};
use crate::registry::State;

pub fn mcp_tools_to_defs(raw: Vec<Value>) -> Vec<ToolDef> {
    raw.into_iter()
        .filter_map(|v| {
            let name = v.get("name")?.as_str()?.to_string();
            let description = v.get("description").and_then(Value::as_str).unwrap_or("").to_string();
            let input_schema =
                v.get("inputSchema").cloned().unwrap_or_else(|| json!({"type": "object", "properties": {}}));
            Some(ToolDef { name, description, input_schema })
        })
        .collect()
}

/// Interactive-only structured output and clarification tools (Web/Slack interactive threads only).
pub fn interactive_ui_tools() -> Vec<ToolDef> {
    vec![
        ToolDef {
            name: "ask_user".into(),
            description: "Pause and ask the human user a clarifying question (with optional short choice buttons) before proceeding. Use only in interactive conversations.".into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "question": {"type": "string", "description": "Clear question for the user"},
                    "options": {"type": "array", "items": {"type": "string"}, "maxItems": 5, "description": "Optional quick-reply choices (max 5)"}
                },
                "required": ["question"]
            }),
        },
        ToolDef {
            name: "emit_table".into(),
            description: "Emit a structured table UI card rendered natively in Web UI and Slack/Telegram.".into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "title": {"type": "string"},
                    "columns": {"type": "array", "items": {"type": "string"}},
                    "rows": {"type": "array", "items": {"type": "array", "items": {"type": "string"}}}
                },
                "required": ["title", "columns", "rows"]
            }),
        },
        ToolDef {
            name: "emit_findings".into(),
            description: "Emit a structured findings UI card with severity badges for Web UI and Slack/Telegram.".into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "title": {"type": "string"},
                    "items": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "severity": {"type": "string", "enum": ["critical", "major", "normal", "info"]},
                                "title": {"type": "string"},
                                "detail": {"type": "string"},
                                "host": {"type": "string"}
                            },
                            "required": ["severity", "title", "detail"]
                        }
                    }
                },
                "required": ["title", "items"]
            }),
        },
        ToolDef {
            name: "emit_action_proposal".into(),
            description: "Emit a structured action proposal UI card summarizing planned steps and risk.".into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "title": {"type": "string"},
                    "risk": {"type": "string", "enum": ["critical", "major", "normal", "info"]},
                    "steps": {"type": "array", "items": {"type": "string"}}
                },
                "required": ["title", "risk", "steps"]
            }),
        },
    ]
}

fn handle_interactive_tool(call: &ToolCall) -> Option<ToolExecOutcome> {
    match call.name.as_str() {
        "ask_user" => {
            let question = call.input.get("question").and_then(Value::as_str).unwrap_or("").trim().to_string();
            if question.is_empty() {
                return Some(ToolExecOutcome::simple("question is required".into(), true, None));
            }
            let options: Vec<String> = call
                .input
                .get("options")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .take(5)
                        .map(String::from)
                        .collect()
                })
                .unwrap_or_default();
            let interrupt_id = format!("int_{}", &uuid::Uuid::new_v4().simple().to_string()[..10]);
            let block = UiBlockEnvelope {
                source: UiBlockSource::Model,
                block: UiBlock::Clarification {
                    interrupt_id: interrupt_id.clone(),
                    question: question.clone(),
                    options: options.clone(),
                },
            };
            Some(ToolExecOutcome {
                content: json!({"status": "waiting_user", "interrupt_id": interrupt_id}).to_string(),
                is_error: false,
                ui_blocks: vec![block],
                transition: Some(RunTransition::Pause(PauseReason::WaitingUserInput {
                    interrupt_id,
                    question,
                    options,
                })),
            })
        }
        "emit_table" => {
            let title = call.input.get("title").and_then(Value::as_str).unwrap_or("").trim().to_string();
            let columns: Vec<String> = call
                .input
                .get("columns")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_str).map(String::from).collect())
                .unwrap_or_default();
            let rows: Vec<Vec<String>> = call
                .input
                .get("rows")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_array)
                        .map(|r| {
                            r.iter().map(|c| c.as_str().map(String::from).unwrap_or_else(|| c.to_string())).collect()
                        })
                        .collect()
                })
                .unwrap_or_default();
            if columns.is_empty() {
                return Some(ToolExecOutcome::simple("columns must be a non-empty array".into(), true, None));
            }
            let env = UiBlockEnvelope { source: UiBlockSource::Model, block: UiBlock::Table { title, columns, rows } };
            Some(ToolExecOutcome {
                content: json!({"emitted": "table"}).to_string(),
                is_error: false,
                ui_blocks: vec![env],
                transition: None,
            })
        }
        "emit_findings" => {
            let title = call.input.get("title").and_then(Value::as_str).unwrap_or("Findings").trim().to_string();
            let items: Vec<FindingItem> = call
                .input
                .get("items")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| {
                            Some(FindingItem {
                                severity: x.get("severity")?.as_str()?.to_string(),
                                title: x.get("title")?.as_str()?.to_string(),
                                detail: x.get("detail")?.as_str()?.to_string(),
                                host: x.get("host").and_then(Value::as_str).map(String::from),
                            })
                        })
                        .collect()
                })
                .unwrap_or_default();
            if items.is_empty() {
                return Some(ToolExecOutcome::simple("items must be a non-empty array".into(), true, None));
            }
            let env = UiBlockEnvelope { source: UiBlockSource::Model, block: UiBlock::Findings { title, items } };
            Some(ToolExecOutcome {
                content: json!({"emitted": "findings"}).to_string(),
                is_error: false,
                ui_blocks: vec![env],
                transition: None,
            })
        }
        "emit_action_proposal" => {
            let title = call.input.get("title").and_then(Value::as_str).unwrap_or("").trim().to_string();
            let risk = call.input.get("risk").and_then(Value::as_str).unwrap_or("normal").to_string();
            let steps: Vec<String> = call
                .input
                .get("steps")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_str).map(String::from).collect())
                .unwrap_or_default();
            if title.is_empty() || steps.is_empty() {
                return Some(ToolExecOutcome::simple("title and non-empty steps are required".into(), true, None));
            }
            let env =
                UiBlockEnvelope { source: UiBlockSource::Model, block: UiBlock::ActionProposal { title, risk, steps } };
            Some(ToolExecOutcome {
                content: json!({"emitted": "action_proposal"}).to_string(),
                is_error: false,
                ui_blocks: vec![env],
                transition: None,
            })
        }
        _ => None,
    }
}

/// Deterministically synthesizes server-owned `UiBlock`s from verified `mcp::dispatch` results.
/// Models cannot forge `ApprovalCard`, `DeployCard`, or `ExecutionCard`.
pub fn synthesize_server_blocks(tool_name: &str, args: &Value, result: &Value) -> Vec<UiBlockEnvelope> {
    let mut blocks = Vec::new();
    match tool_name {
        "execute" => {
            if let Some(ap_id) = result.get("approval_id").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                let sev = result.get("severity").and_then(Value::as_str).unwrap_or("major").to_string();
                let target = args.get("book").or_else(|| args.get("flow")).and_then(Value::as_str).unwrap_or("action");
                let purpose = args.get("purpose").and_then(Value::as_str).unwrap_or("");
                let summary = if purpose.is_empty() {
                    format!("Execute {target}")
                } else {
                    format!("Execute {target}: {purpose}")
                };
                blocks.push(UiBlockEnvelope {
                    source: UiBlockSource::Server,
                    block: UiBlock::ApprovalCard {
                        approval_id: ap_id.to_string(),
                        severity: sev,
                        status: "pending".into(),
                        summary,
                    },
                });
            } else {
                let target = args
                    .get("host")
                    .or_else(|| args.get("group"))
                    .or_else(|| args.get("flow"))
                    .or_else(|| args.get("book"))
                    .and_then(Value::as_str)
                    .unwrap_or("target");
                // One card per run: every host of a group, each with its own status. A run that
                // was not sent did not start, whatever else the answer says.
                for e in virca_ai::run_entries(result) {
                    let status = if e.sent {
                        e.status.unwrap_or("started")
                    } else {
                        e.status.filter(|x| *x != "sent").unwrap_or("failed")
                    };
                    blocks.push(UiBlockEnvelope {
                        source: UiBlockSource::Server,
                        block: UiBlock::ExecutionCard {
                            run_ref: e.id.to_string(),
                            target: e.host.unwrap_or(target).to_string(),
                            status: status.to_string(),
                        },
                    });
                }
            }
        }
        "request_deploy" => {
            let req_id = result
                .get("request_id")
                .or_else(|| result.get("id"))
                .or_else(|| result.pointer("/request/id"))
                .and_then(Value::as_str)
                .unwrap_or("");
            if !req_id.is_empty() {
                blocks.push(UiBlockEnvelope {
                    source: UiBlockSource::Server,
                    block: UiBlock::DeployCard {
                        request_id: req_id.to_string(),
                        name: args.get("name").and_then(Value::as_str).unwrap_or("").to_string(),
                        os: args.get("os").and_then(Value::as_str).unwrap_or("").to_string(),
                        version: args.get("version").and_then(Value::as_i64).unwrap_or(1),
                        action_group: args.get("action_group").and_then(Value::as_str).unwrap_or("").to_string(),
                        status: "pending".into(),
                    },
                });
            }
        }
        _ => {}
    }
    blocks
}

/// `LlmClient` backed by `vserv::ai::chat` (sync) and `vserv::ai::chat_stream` (async reqwest SSE).
pub struct VservLlmClient {
    pub state: Arc<State>,
    pub consumer: String,
    pub ref_id: String,
    pub requester: String,
    pub task: Option<String>,
    /// Caller-chosen `ai_profile` name; wins over the task route.
    pub profile: Option<String>,
    pub cancel: Option<tokio::sync::watch::Receiver<bool>>,
}

impl LlmClient for VservLlmClient {
    fn complete<'a>(&'a self, req: ProviderRequest) -> BoxFuture<'a, Result<ChatResponse, LlmError>> {
        Box::pin(async move {
            let st = self.state.clone();
            let chat_req = ChatRequest {
                system: req.system,
                messages: req.messages,
                tools: req.tools,
                max_tokens: req.max_tokens,
                json_schema: req.json_schema,
                consumer: self.consumer.clone(),
                ref_id: self.ref_id.clone(),
                requester: self.requester.clone(),
                task: self.task.clone(),
                profile: self.profile.clone(),
                tier: None,
            };
            tokio::task::spawn_blocking(move || chat(&st, &chat_req))
                .await
                .map_err(|e| LlmError::Protocol(format!("LLM task failed: {e}")))?
        })
    }

    fn complete_stream<'a>(
        &'a self,
        req: ProviderRequest,
        on_delta: Arc<dyn Fn(&str) + Send + Sync>,
    ) -> BoxFuture<'a, Result<ChatResponse, LlmError>> {
        Box::pin(async move {
            let Some(ref rx) = self.cancel else {
                let resp = self.complete(req).await?;
                if !resp.text.is_empty() {
                    on_delta(&resp.text);
                }
                return Ok(resp);
            };
            let mut cancel = rx.clone();
            let chat_req = ChatRequest {
                system: req.system,
                messages: req.messages,
                tools: req.tools,
                max_tokens: req.max_tokens,
                json_schema: req.json_schema,
                consumer: self.consumer.clone(),
                ref_id: self.ref_id.clone(),
                requester: self.requester.clone(),
                task: self.task.clone(),
                profile: self.profile.clone(),
                tier: None,
            };
            chat_stream(&self.state, &chat_req, &mut cancel, on_delta.as_ref()).await
        })
    }
}

/// Custom tool interceptor for lifecycle transitions (e.g., `wait_ask` atomic checkpoint pause).
pub type ToolInterceptor = Arc<dyn Fn(&State, &Principal, &ToolCall) -> Option<ToolExecOutcome> + Send + Sync>;

/// Re-checks, right before a tool runs, that the run may still act and returns its principal as
/// it stands now (the model may answer long after the turn began: the request may be canceled,
/// the claim taken over, or the person disabled or demoted meanwhile). `Err` refuses the call.
pub type ToolGuard = Arc<dyn Fn() -> Result<Principal, String> + Send + Sync>;

/// `ToolExecutor` backed by `mcp::tools_for_policy` and `mcp::dispatch_with_policy`.
pub struct VservToolExecutor {
    pub state: Arc<State>,
    pub principal: Arc<RwLock<Principal>>,
    pub policy: TaskToolPolicy,
    pub completion_tools: &'static [&'static str],
    pub interactive_tools: bool,
    pub interceptor: Option<ToolInterceptor>,
    pub guard: Option<ToolGuard>,
}

impl ToolExecutor for VservToolExecutor {
    fn list_tools(&self) -> Vec<ToolDef> {
        let p = self.principal.read().unwrap().clone();
        let mut defs = mcp_tools_to_defs(tools_for_policy(&self.state, &p, self.policy));
        if self.interactive_tools {
            defs.extend(interactive_ui_tools());
        }
        defs
    }

    fn execute<'a>(&'a self, call: &'a ToolCall) -> BoxFuture<'a, ToolExecOutcome> {
        Box::pin(async move {
            // An admin turned AI off mid-run: the model call already made finishes, no tool runs.
            if !crate::ai::profiles::ai_enabled(&self.state) {
                return ToolExecOutcome::simple(format!("not run: {}", crate::ai::profiles::AI_DISABLED), true, None);
            }
            if self.interactive_tools {
                if let Some(outcome) = handle_interactive_tool(call) {
                    return outcome;
                }
            }
            if let Some(ref guard) = self.guard {
                match guard() {
                    Ok(fresh) => *self.principal.write().unwrap() = fresh,
                    Err(m) => {
                        let actor = self.principal.read().unwrap().mcp_audit_actor();
                        self.state.store.audit(&actor, "mcp.call", &call.name, "refused", virca_proto::now_ms());
                        return ToolExecOutcome::simple(format!("not run: {m}"), true, None);
                    }
                }
            }
            let p = self.principal.read().unwrap().clone();
            // The model may name any tool, listed or not: check the task policy before the
            // interceptor or the handler runs, and audit a refused write attempt.
            if let Err(e) = crate::mcp::check_tool_policy(&p, self.policy, &call.name) {
                self.state.store.audit(&p.mcp_audit_actor(), "mcp.call", &call.name, "refused", virca_proto::now_ms());
                return ToolExecOutcome::simple(e.1, true, None);
            }
            if let Some(ref ic) = self.interceptor {
                if let Some(outcome) = ic(&self.state, &p, call) {
                    return outcome;
                }
            }
            match crate::mcp::dispatch_with_policy(&self.state, &p, self.policy, &call.name, &call.input).await {
                Ok(v) => {
                    let content = serde_json::to_string(&v).unwrap_or_else(|_| "null".into());
                    let ui_blocks = synthesize_server_blocks(&call.name, &call.input, &v);
                    let mut transition =
                        self.completion_tools.contains(&call.name.as_str()).then_some(RunTransition::Completed);
                    if transition.is_none() && self.interactive_tools {
                        for env in &ui_blocks {
                            match &env.block {
                                UiBlock::ApprovalCard { approval_id, status, .. }
                                    if status == "pending" && !approval_id.is_empty() =>
                                {
                                    transition = Some(RunTransition::Pause(PauseReason::WaitingApproval {
                                        target: format!("approval:{approval_id}"),
                                    }));
                                    break;
                                }
                                UiBlock::DeployCard { request_id, status, .. }
                                    if status == "pending" && !request_id.is_empty() =>
                                {
                                    transition = Some(RunTransition::Pause(PauseReason::WaitingApproval {
                                        target: format!("deploy:{request_id}"),
                                    }));
                                    break;
                                }
                                _ => {}
                            }
                        }
                    }
                    ToolExecOutcome { content, is_error: false, ui_blocks, transition }
                }
                Err(e) => ToolExecOutcome::simple(e.1, true, None),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_group_execute_gets_one_card_per_host_with_its_own_status() {
        let result = json!({"group": "web", "runs": [
            {"br_exid": "b1", "hostname": "web-1", "sent": false, "status": "rejected"},
            {"br_exid": "b2", "hostname": "web-2", "sent": true, "status": "sent"},
        ]});
        let cards: Vec<(String, String, String)> =
            synthesize_server_blocks("execute", &json!({"group": "web", "book": "restart"}), &result)
                .into_iter()
                .filter_map(|e| match e.block {
                    UiBlock::ExecutionCard { run_ref, target, status } => Some((run_ref, target, status)),
                    _ => None,
                })
                .collect();
        assert_eq!(
            cards,
            [("b1".into(), "web-1".into(), "rejected".into()), ("b2".into(), "web-2".into(), "sent".into())]
        );
        // A refused host has no run id (exec::start answers `br_exid: ""`): its card names the
        // host and status, with no run to link, beside the host that started.
        let refused = json!({"group": "web", "runs": [
            {"br_exid": "", "hostname": "web-1", "sent": false, "status": "rejected", "err_code": "host_offline"},
            {"br_exid": "b2", "hostname": "web-2", "sent": true, "status": "sent"},
        ]});
        let cards: Vec<(String, String, String)> =
            synthesize_server_blocks("execute", &json!({"group": "web"}), &refused)
                .into_iter()
                .filter_map(|e| match e.block {
                    UiBlock::ExecutionCard { run_ref, target, status } => Some((run_ref, target, status)),
                    _ => None,
                })
                .collect();
        assert_eq!(
            cards,
            [("".into(), "web-1".into(), "rejected".into()), ("b2".into(), "web-2".into(), "sent".into())]
        );
        // One host refused before it started: its card says so, never "started".
        let one = synthesize_server_blocks(
            "execute",
            &json!({"host": "db-1"}),
            &json!({"br_exid": "b3", "sent": false, "status": "sent"}),
        );
        assert!(matches!(&one[0].block, UiBlock::ExecutionCard { status, .. } if status == "failed"));
    }
}
