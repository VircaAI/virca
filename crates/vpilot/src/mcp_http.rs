// SPDX-License-Identifier: AGPL-3.0-only
//! The MCP transport over HTTP: VPILOT's way into VSERV (`vserv.mcp.url`, VSERV's `POST /mcp`), with
//! the run token as the bearer. A refused token (401) is [`McpError::Unauthorized`]. VSERV serves
//! plain HTTP; for an `https://` URL (a proxy in front of VSERV) with a private CA, `vserv.tls.ca`
//! names the CA file to trust in addition to the public roots.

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
        Self::with_ca(url, None)
    }

    /// Like [`HttpMcp::new`], also trusting the PEM CA certificates in `ca` (`vserv.tls.ca`).
    pub fn with_ca(url: &str, ca: Option<&std::path::Path>) -> anyhow::Result<Self> {
        let mut b = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(5))
            // A tool call may wait on a host (inspect, execute): bounded, not forever.
            .timeout(Duration::from_secs(300));
        if let Some(path) = ca {
            let pem = std::fs::read(path).map_err(|e| anyhow::anyhow!("vserv.tls.ca {}: {e}", path.display()))?;
            for c in reqwest::Certificate::from_pem_bundle(&pem)? {
                b = b.add_root_certificate(c);
            }
        }
        Ok(HttpMcp { url: url.to_string(), http: b.build()? })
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
