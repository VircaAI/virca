// SPDX-License-Identifier: AGPL-3.0-only
//! Tools VPILOT answers itself and cards it builds from VSERV's tool results:
//! - Interactive-only virtual tools (`ask_user`, `emit_table`, `emit_findings`, `emit_action_proposal`)
//!   for Web AI chat runs, NEVER exposed to headless schedule or incident runs.
//! - Deterministic `UiBlock`s (`ApprovalCard`, `DeployCard`, `ExecutionCard`) synthesized by code from
//!   VSERV's answers, which the model cannot forge.

use serde_json::{json, Value};
use virca_ai::{
    FindingItem, PauseReason, RunTransition, ToolCall, ToolDef, ToolExecOutcome, UiBlock, UiBlockEnvelope,
    UiBlockSource,
};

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

pub fn handle_interactive_tool(call: &ToolCall) -> Option<ToolExecOutcome> {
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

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
