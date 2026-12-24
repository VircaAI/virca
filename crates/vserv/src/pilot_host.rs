// SPDX-License-Identifier: AGPL-3.0-only
//! VSERV's side of the VPILOT boundary (M0: same process).
//!
//! - [`InProcessMcp`]: the MCP transport VPILOT code uses inside vserv. It answers through the same
//!   function as `POST /mcp` ([`crate::mcp::rpc`]), so tokens, tool policies and audit are exactly
//!   those an external MCP client gets.

use std::sync::Arc;

use serde_json::Value;
use virca_ai::BoxFuture;
use vpilot::mcp::{McpError, McpTransport};

use crate::registry::State;

pub struct InProcessMcp {
    pub state: Arc<State>,
}

impl McpTransport for InProcessMcp {
    fn send<'a>(&'a self, token: &'a str, request: Value) -> BoxFuture<'a, Result<Value, McpError>> {
        Box::pin(async move {
            let p = crate::mcp::token_principal(&self.state, token).map_err(|why| {
                crate::mcp::audit_refused_call(&self.state, token, &request);
                McpError::Unauthorized(why)
            })?;
            crate::mcp::rpc(&self.state, &p, &request)
                .await
                .ok_or_else(|| McpError::Transport("a notification has no answer".into()))
        })
    }
}

/// An MCP client for a run token, over the in-process transport.
pub fn mcp_client(state: &Arc<State>, token: &str) -> vpilot::mcp::McpClient {
    vpilot::mcp::McpClient::new(Arc::new(InProcessMcp { state: state.clone() }), token)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn vpilot_reaches_vserv_in_process_with_the_same_checks_as_http() {
        let s = Arc::new(State::for_test());
        s.store.create_user("alice", "h", "operator", 1).unwrap();
        let held = crate::run_token::Held::issue(
            &s,
            crate::run_token::RunRef::Thread { run_id: "run_ip", owner: "alice" },
            crate::mcp::TaskToolPolicy::ReadOnlyAsk,
        )
        .unwrap();
        let c = mcp_client(&s, &held.token);
        let tools = c.tools_list().await.unwrap();
        assert!(tools.iter().any(|t| t.name == "list_hosts"));
        assert!(!tools.iter().any(|t| t.name == "create_action_group"), "the token's policy applies");
        assert!(!c.call_tool("list_hosts", &json!({})).await.unwrap().is_error);
        let refused = c.call_tool("create_action_group", &json!({"name": "g", "os": "linux"})).await.unwrap();
        assert!(refused.is_error && refused.text.contains("tool_not_allowed"));
        assert!(c.context_card().await.unwrap().contains("<context_card"));
        assert!(c.task_prompt("work_ask").await.unwrap().text.contains("complete_ask"));

        let token = held.token.clone();
        drop(held);
        assert!(matches!(mcp_client(&s, &token).tools_list().await, Err(McpError::Unauthorized(_))));
    }
}
