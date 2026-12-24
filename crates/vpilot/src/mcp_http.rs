// SPDX-License-Identifier: AGPL-3.0-only
//! The MCP transport over HTTP: VPILOT's way into VSERV (`vserv.mcp.url`, VSERV's `POST /mcp`), with
//! the run token as the bearer. A refused token (401) is [`McpError::Unauthorized`].

use std::time::Duration;

use serde_json::Value;
use virca_ai::BoxFuture;

use crate::mcp::{McpError, McpTransport};

pub struct HttpMcp {
    url: String,
    http: reqwest::Client,
}

impl HttpMcp {
    pub fn new(url: &str) -> anyhow::Result<Self> {
        let http = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(5))
            // A tool call may wait on a host (inspect, execute): bounded, not forever.
            .timeout(Duration::from_secs(300))
            .build()?;
        Ok(HttpMcp { url: url.to_string(), http })
    }
}

impl McpTransport for HttpMcp {
    fn send<'a>(&'a self, token: &'a str, request: Value) -> BoxFuture<'a, Result<Value, McpError>> {
        Box::pin(async move {
            let res = self
                .http
                .post(&self.url)
                .bearer_auth(token)
                .json(&request)
                .send()
                .await
                .map_err(|e| McpError::Transport(format!("{}: {e}", self.url)))?;
            let status = res.status();
            let body: Value = res.json().await.unwrap_or(Value::Null);
            if status == reqwest::StatusCode::UNAUTHORIZED {
                return Err(McpError::Unauthorized(
                    body.get("error").and_then(Value::as_str).unwrap_or("unauthorized").to_string(),
                ));
            }
            if !status.is_success() {
                return Err(McpError::Transport(format!("{}: HTTP {status}", self.url)));
            }
            Ok(body)
        })
    }
}
