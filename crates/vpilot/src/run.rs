// SPDX-License-Identifier: AGPL-3.0-only
//! Running one AI turn loop for VSERV: the system prompt and context card come over MCP, tool calls
//! go over MCP with the run token, and the model client and run hooks (checkpoints, traces) are the
//! host's (M0: vserv's; M1: VPILOT's own).

use virca_ai::{AgentRuntime, LlmClient, RunHooks, RunOutcome, RuntimeConfig, RuntimeState};

use crate::executor::{McpToolExecutor, ToolSetup};
use crate::mcp::{McpClient, McpError, Prompt};

/// What a run starts from: its task's whole system prompt and the context card of its work.
pub struct Start {
    pub prompt: Prompt,
    pub card: String,
}

/// Reads the system prompt of `task_prompt` and the context card for the token's work.
pub async fn start(mcp: &McpClient, task_prompt: &str) -> Result<Start, McpError> {
    Ok(Start { prompt: mcp.task_prompt(task_prompt).await?, card: mcp.context_card().await? })
}

/// Runs the turn loop from `state`. A token VSERV no longer accepts at the start ends the run as a
/// rejected failure; nothing ran.
pub async fn run(
    mcp: McpClient,
    system: &str,
    state: RuntimeState,
    cfg: &RuntimeConfig,
    setup: ToolSetup,
    llm: &dyn LlmClient,
    hooks: &dyn RunHooks,
) -> RunOutcome {
    let executor = match McpToolExecutor::start(mcp, setup).await {
        Ok(e) => e,
        Err(e) => {
            let rejected = matches!(e, McpError::Unauthorized(_));
            return RunOutcome::Failed { reason: e.to_string(), rejected, state };
        }
    };
    AgentRuntime::run(system, state, cfg, llm, &executor, hooks).await
}
