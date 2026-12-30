// SPDX-License-Identifier: AGPL-3.0-only
//! `ToolExecutor` for VPILOT runs: every tool call goes to VSERV over MCP with the run token.
//!
//! - The tool list is what VSERV lists for the token (its roles and tool policy), read once when the
//!   run starts. A model may still name any tool; VSERV refuses and audits what the token may not call.
//! - A refused token (run ended or canceled, principal can no longer act, AI turned off) answers
//!   `not run: <why>` and no tool runs. That includes the virtual tools answered here: VSERV is
//!   asked before their result is used.
//! - The wait tool (`wait_ask`) is only validated by VSERV (`validate_only`): the run pauses, and the
//!   host commits the wait together with the run's checkpoint.
//! - Completion tools (`complete_ask`, `complete_incident`) end the run when VSERV accepts them.
//! - Web AI chat runs also get the interactive virtual tools, answered here, and pause on a pending
//!   approval or deploy request shown as a card.

use serde_json::Value;
use virca_ai::{BoxFuture, PauseReason, RunTransition, ToolCall, ToolDef, ToolExecOutcome, ToolExecutor, UiBlock};

use crate::mcp::{McpClient, McpError};
use crate::ui_tools::{handle_interactive_tool, interactive_ui_tools, synthesize_server_blocks};

pub struct McpToolExecutor {
    mcp: McpClient,
    tools: Vec<ToolDef>,
    completion_tools: Vec<String>,
    interactive_tools: bool,
    wait_tool: Option<String>,
}

/// How a run uses its tools.
#[derive(Default, Clone)]
pub struct ToolSetup {
    /// Tools whose accepted call ends the run.
    pub completion_tools: Vec<String>,
    /// Web AI chat: the interactive virtual tools, and a pause on a pending approval or deploy card.
    pub interactive_tools: bool,
    /// The tool that pauses the run until a decision (validated only; the host commits the wait).
    pub wait_tool: Option<String>,
}

impl McpToolExecutor {
    /// Reads the tools the token may call and prepares the executor.
    pub async fn start(mcp: McpClient, setup: ToolSetup) -> Result<Self, McpError> {
        let mut tools = mcp.tools_list().await?;
        if setup.interactive_tools {
            tools.extend(interactive_ui_tools());
        }
        Ok(McpToolExecutor {
            mcp,
            tools,
            completion_tools: setup.completion_tools,
            interactive_tools: setup.interactive_tools,
            wait_tool: setup.wait_tool,
        })
    }

    pub fn mcp(&self) -> &McpClient {
        &self.mcp
    }

    async fn wait(&self, call: &ToolCall) -> ToolExecOutcome {
        let mut args = call.input.clone();
        if let Some(o) = args.as_object_mut() {
            o.insert("validate_only".into(), Value::Bool(true));
        }
        match self.mcp.call_tool(&call.name, &args).await {
            Err(e) => refused(e),
            Ok(r) if r.is_error => ToolExecOutcome::simple(r.text, true, None),
            Ok(r) => {
                let v: Value = serde_json::from_str(&r.text).unwrap_or(Value::Null);
                match v.get("on").and_then(Value::as_str).filter(|t| !t.is_empty()) {
                    Some(target) => ToolExecOutcome::simple(
                        compact(&r.text),
                        false,
                        Some(RunTransition::Pause(PauseReason::WaitingApproval { target: target.to_string() })),
                    ),
                    None => ToolExecOutcome::simple(format!("unexpected wait answer: {}", r.text), true, None),
                }
            }
        }
    }
}

fn refused(e: McpError) -> ToolExecOutcome {
    match e {
        McpError::Unauthorized(m) => ToolExecOutcome::simple(format!("not run: {m}"), true, None),
        other => ToolExecOutcome::simple(other.to_string(), true, None),
    }
}

/// The JSON text VSERV answered, compact (as the model always saw tool results).
fn compact(text: &str) -> String {
    serde_json::from_str::<Value>(text).map(|v| v.to_string()).unwrap_or_else(|_| text.to_string())
}

impl ToolExecutor for McpToolExecutor {
    fn list_tools(&self) -> Vec<ToolDef> {
        self.tools.clone()
    }

    fn execute<'a>(&'a self, call: &'a ToolCall) -> BoxFuture<'a, ToolExecOutcome> {
        Box::pin(async move {
            if self.interactive_tools {
                if let Some(outcome) = handle_interactive_tool(call) {
                    // Answered here, so VSERV sees no tool call: ask it whether this run may still
                    // act before the result is used (`ask_user` makes the run wait).
                    return match self.mcp.ping().await {
                        Ok(()) => outcome,
                        Err(e) => refused(e),
                    };
                }
            }
            if self.wait_tool.as_deref() == Some(call.name.as_str()) {
                return self.wait(call).await;
            }
            let r = match self.mcp.call_tool(&call.name, &call.input).await {
                Ok(r) => r,
                Err(e) => return refused(e),
            };
            if r.is_error {
                return ToolExecOutcome::simple(r.text, true, None);
            }
            let v: Value = serde_json::from_str(&r.text).unwrap_or(Value::String(r.text.clone()));
            let content = v.to_string();
            let ui_blocks = synthesize_server_blocks(&call.name, &call.input, &v);
            let mut transition =
                self.completion_tools.iter().any(|t| t == &call.name).then_some(RunTransition::Completed);
            if transition.is_none() && self.interactive_tools {
                transition = ui_blocks.iter().find_map(|env| match &env.block {
                    UiBlock::ApprovalCard { approval_id, status, .. }
                        if status == "pending" && !approval_id.is_empty() =>
                    {
                        Some(RunTransition::Pause(PauseReason::WaitingApproval {
                            target: format!("approval:{approval_id}"),
                        }))
                    }
                    UiBlock::DeployCard { request_id, status, .. } if status == "pending" && !request_id.is_empty() => {
                        Some(RunTransition::Pause(PauseReason::WaitingApproval {
                            target: format!("deploy:{request_id}"),
                        }))
                    }
                    _ => None,
                });
            }
            ToolExecOutcome { content, is_error: false, ui_blocks, transition }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mcp::McpTransport;
    use serde_json::json;
    use std::sync::Arc;

    struct Fake(fn(&Value) -> Result<Value, McpError>);
    impl McpTransport for Fake {
        fn send<'a>(&'a self, _t: &'a str, req: Value) -> BoxFuture<'a, Result<Value, McpError>> {
            Box::pin(async move { (self.0)(&req) })
        }
    }

    fn answer(req: &Value, text: &str, is_error: bool) -> Value {
        json!({"id": req["id"], "result": {"content": [{"type": "text", "text": text}], "isError": is_error}})
    }

    fn call(name: &str, input: Value) -> ToolCall {
        ToolCall { id: "c".into(), name: name.into(), input, provider_meta: None }
    }

    async fn exec(f: fn(&Value) -> Result<Value, McpError>, setup: ToolSetup) -> McpToolExecutor {
        McpToolExecutor::start(McpClient::new(Arc::new(Fake(f)), "t"), setup).await.unwrap()
    }

    #[tokio::test]
    async fn results_are_compact_completion_ends_and_refusals_say_not_run() {
        let e = exec(
            |req| {
                Ok(match req["method"].as_str().unwrap() {
                    "tools/list" => json!({"id": req["id"], "result": {"tools": [{"name": "complete_ask"}]}}),
                    _ if req["params"]["name"] == "complete_ask" => answer(req, "{\n  \"status\": \"done\"\n}", false),
                    _ if req["params"]["name"] == "gone" => return Err(McpError::Unauthorized("the run ended".into())),
                    _ => answer(req, "tool_not_allowed: x", true),
                })
            },
            ToolSetup { completion_tools: vec!["complete_ask".into()], ..Default::default() },
        )
        .await;
        assert_eq!(e.list_tools()[0].name, "complete_ask");
        let done = e.execute(&call("complete_ask", json!({}))).await;
        assert_eq!((done.content.as_str(), done.transition), (r#"{"status":"done"}"#, Some(RunTransition::Completed)));
        let no = e.execute(&call("execute", json!({}))).await;
        assert!(no.is_error && no.content == "tool_not_allowed: x");
        let gone = e.execute(&call("gone", json!({}))).await;
        assert_eq!((gone.content.as_str(), gone.is_error), ("not run: the run ended", true));
    }

    #[tokio::test]
    async fn the_wait_tool_is_validated_only_and_pauses() {
        let e = exec(
            |req| {
                Ok(match req["method"].as_str().unwrap() {
                    "tools/list" => json!({"id": req["id"], "result": {"tools": []}}),
                    _ => {
                        assert_eq!(req["params"]["arguments"]["validate_only"], true);
                        answer(req, r#"{"status":"waiting","on":"approval:a1","next":"Stop now."}"#, false)
                    }
                })
            },
            ToolSetup { wait_tool: Some("wait_ask".into()), ..Default::default() },
        )
        .await;
        let w = e.execute(&call("wait_ask", json!({"request_id": "a1"}))).await;
        assert_eq!(
            w.transition,
            Some(RunTransition::Pause(PauseReason::WaitingApproval { target: "approval:a1".into() }))
        );
    }

    #[tokio::test]
    async fn a_virtual_tool_of_an_ended_run_returns_nothing_and_does_not_wait() {
        let e = exec(
            |req| match req["method"].as_str().unwrap() {
                "tools/list" => Ok(json!({"id": req["id"], "result": {"tools": []}})),
                _ => Err(McpError::Unauthorized("the run this token was issued for has ended".into())),
            },
            ToolSetup { interactive_tools: true, ..Default::default() },
        )
        .await;
        for (name, input) in [
            ("ask_user", json!({"question": "Restart web-1?"})),
            ("emit_table", json!({"title": "t", "columns": ["a"], "rows": [["1"]]})),
            ("emit_findings", json!({"title": "t", "items": [{"severity": "info", "title": "a", "detail": "b"}]})),
            ("emit_action_proposal", json!({"title": "t", "risk": "normal", "steps": ["one"]})),
        ] {
            let r = e.execute(&call(name, input)).await;
            assert_eq!(
                (r.content.as_str(), r.is_error),
                ("not run: the run this token was issued for has ended", true),
                "{name}"
            );
            assert!(r.ui_blocks.is_empty() && r.transition.is_none(), "{name}");
        }
    }

    #[tokio::test]
    async fn a_chat_run_answers_virtual_tools_itself_and_pauses_on_a_pending_approval_card() {
        let e = exec(
            |req| {
                Ok(match req["method"].as_str().unwrap() {
                    "tools/list" => json!({"id": req["id"], "result": {"tools": []}}),
                    _ => answer(req, r#"{"approval_id":"ap9","status":"pending","severity":"major"}"#, false),
                })
            },
            ToolSetup { interactive_tools: true, ..Default::default() },
        )
        .await;
        assert!(e.list_tools().iter().any(|t| t.name == "ask_user"));
        let r = e.execute(&call("execute", json!({"book": "restart", "host": "web-1"}))).await;
        assert!(!r.ui_blocks.is_empty());
        assert_eq!(
            r.transition,
            Some(RunTransition::Pause(PauseReason::WaitingApproval { target: "approval:ap9".into() }))
        );
    }
}
