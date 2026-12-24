// SPDX-License-Identifier: AGPL-3.0-only

//! Bridges `virca_ai::LlmClient` to `vserv`'s `ai::chat` / `ai::chat_stream` (M0: model calls stay in
//! vserv until M1). Tool calls of AI runs go through `vpilot::executor::McpToolExecutor` over MCP.

use std::sync::Arc;

use virca_ai::{BoxFuture, ChatResponse, LlmClient, LlmError, ProviderRequest};

use crate::ai::{chat, chat_stream, ChatRequest};
use crate::registry::State;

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
