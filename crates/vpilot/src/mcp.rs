// SPDX-License-Identifier: AGPL-3.0-only
//! The MCP client VPILOT reaches VSERV with: JSON-RPC requests (`tools/list`, `tools/call`,
//! `prompts/get`) sent with the run token, over a [`McpTransport`].

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use serde_json::{json, Value};
use virca_ai::{BoxFuture, ToolDef};

/// Why an MCP request did not get an answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum McpError {
    /// VSERV refused the token: the run lost its work, its principal can no longer act, or the token
    /// expired. The run must stop.
    Unauthorized(String),
    /// A JSON-RPC error answer (unknown method or prompt, bad parameters).
    Rpc { code: i64, message: String },
    /// The request did not reach VSERV or its answer could not be read.
    Transport(String),
}

impl std::fmt::Display for McpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            McpError::Unauthorized(m) => write!(f, "{m}"),
            McpError::Rpc { code, message } => write!(f, "mcp error {code}: {message}"),
            McpError::Transport(m) => write!(f, "mcp transport: {m}"),
        }
    }
}

/// Sends one JSON-RPC request with a bearer token and returns the JSON-RPC answer.
pub trait McpTransport: Send + Sync {
    fn send<'a>(&'a self, token: &'a str, request: Value) -> BoxFuture<'a, Result<Value, McpError>>;
}

/// A tool call's answer: its text and whether VSERV marked it an error (a refusal, a failed check).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolResult {
    pub text: String,
    pub is_error: bool,
}

/// A task's whole system prompt as VSERV composes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Prompt {
    pub text: String,
    pub prompt_id: String,
    pub prompt_sha256: String,
}

/// An MCP session for one run: its token and the transport.
#[derive(Clone)]
pub struct McpClient {
    transport: Arc<dyn McpTransport>,
    token: String,
    next_id: Arc<AtomicU64>,
}

impl McpClient {
    pub fn new(transport: Arc<dyn McpTransport>, token: impl Into<String>) -> Self {
        McpClient { transport, token: token.into(), next_id: Arc::new(AtomicU64::new(1)) }
    }

    async fn request(&self, method: &str, params: Value) -> Result<Value, McpError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let req = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        let answer = self.transport.send(&self.token, req).await?;
        if let Some(e) = answer.get("error") {
            return Err(McpError::Rpc {
                code: e.get("code").and_then(Value::as_i64).unwrap_or(0),
                message: e.get("message").and_then(Value::as_str).unwrap_or("").to_string(),
            });
        }
        answer.get("result").cloned().ok_or_else(|| McpError::Transport(format!("no result in {answer}")))
    }

    /// The tools this token may call (VSERV filters them by the token's roles and tool policy).
    pub async fn tools_list(&self) -> Result<Vec<ToolDef>, McpError> {
        let r = self.request("tools/list", json!({})).await?;
        Ok(r.get("tools")
            .and_then(Value::as_array)
            .map(|tools| {
                tools
                    .iter()
                    .map(|t| ToolDef {
                        name: t["name"].as_str().unwrap_or("").to_string(),
                        description: t["description"].as_str().unwrap_or("").to_string(),
                        input_schema: t.get("inputSchema").cloned().unwrap_or_else(|| json!({"type": "object"})),
                    })
                    .collect()
            })
            .unwrap_or_default())
    }

    pub async fn call_tool(&self, name: &str, args: &Value) -> Result<ToolResult, McpError> {
        let r = self.request("tools/call", json!({"name": name, "arguments": args})).await?;
        Ok(ToolResult {
            text: r.pointer("/content/0/text").and_then(Value::as_str).unwrap_or("").to_string(),
            is_error: r.get("isError").and_then(Value::as_bool).unwrap_or(false),
        })
    }

    /// The whole system prompt of task prompt `name` (`prompts/get` with `full`).
    pub async fn task_prompt(&self, name: &str) -> Result<Prompt, McpError> {
        let r = self.request("prompts/get", json!({"name": name, "arguments": {"full": "true"}})).await?;
        Ok(Prompt {
            text: r.pointer("/messages/0/content/text").and_then(Value::as_str).unwrap_or("").to_string(),
            prompt_id: r.pointer("/_meta/prompt_id").and_then(Value::as_str).unwrap_or(name).to_string(),
            prompt_sha256: r.pointer("/_meta/prompt_sha256").and_then(Value::as_str).unwrap_or("").to_string(),
        })
    }

    /// Whether VSERV still accepts this token (any request re-checks it; `ping` does nothing else).
    pub async fn ping(&self) -> Result<(), McpError> {
        self.request("ping", json!({})).await.map(|_| ())
    }

    /// The context card for this token's work.
    pub async fn context_card(&self) -> Result<String, McpError> {
        let r = self.call_tool("get_context_card", &json!({})).await?;
        if r.is_error {
            return Err(McpError::Rpc { code: 0, message: r.text });
        }
        let v: Value = serde_json::from_str(&r.text).unwrap_or_default();
        Ok(v["card"].as_str().unwrap_or("").to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct Fake {
        seen: Mutex<Vec<(String, Value)>>,
        answer: fn(&Value) -> Result<Value, McpError>,
    }

    impl McpTransport for Fake {
        fn send<'a>(&'a self, token: &'a str, request: Value) -> BoxFuture<'a, Result<Value, McpError>> {
            Box::pin(async move {
                self.seen.lock().unwrap().push((token.to_string(), request.clone()));
                (self.answer)(&request)
            })
        }
    }

    fn client(answer: fn(&Value) -> Result<Value, McpError>) -> (McpClient, Arc<Fake>) {
        let f = Arc::new(Fake { seen: Mutex::new(Vec::new()), answer });
        (McpClient::new(f.clone(), "vrun_x"), f)
    }

    #[tokio::test]
    async fn requests_carry_the_token_and_answers_are_read() {
        let (c, f) = client(|req| {
            let id = req["id"].clone();
            Ok(match req["method"].as_str().unwrap() {
                "tools/list" => {
                    json!({"id": id, "result": {"tools": [{"name": "list_hosts", "description": "d", "inputSchema": {"type": "object"}}]}})
                }
                "tools/call" => {
                    json!({"id": id, "result": {"content": [{"type": "text", "text": "{\"card\":\"<context_card>x\"}"}], "isError": false}})
                }
                _ => {
                    json!({"id": id, "result": {"messages": [{"content": {"text": "SYS"}}], "_meta": {"prompt_id": "work_ask", "prompt_sha256": "h"}}})
                }
            })
        });
        let tools = c.tools_list().await.unwrap();
        assert_eq!(tools[0].name, "list_hosts");
        assert_eq!(c.context_card().await.unwrap(), "<context_card>x");
        let p = c.task_prompt("work_ask").await.unwrap();
        assert_eq!((p.text.as_str(), p.prompt_sha256.as_str()), ("SYS", "h"));
        let seen = f.seen.lock().unwrap();
        assert!(seen.iter().all(|(t, _)| t == "vrun_x"));
        assert_eq!(seen[2].1["params"]["arguments"]["full"], "true");
        let ids: Vec<u64> = seen.iter().map(|(_, r)| r["id"].as_u64().unwrap()).collect();
        assert_eq!(ids, [1, 2, 3]);
    }

    #[tokio::test]
    async fn errors_are_kept_apart() {
        let (c, _) = client(|_| Err(McpError::Unauthorized("run token expired".into())));
        assert_eq!(c.tools_list().await.unwrap_err(), McpError::Unauthorized("run token expired".into()));
        let (c, _) =
            client(|req| Ok(json!({"id": req["id"], "error": {"code": -32602, "message": "unknown prompt: x"}})));
        assert!(matches!(c.task_prompt("x").await.unwrap_err(), McpError::Rpc { code: -32602, .. }));
    }
}
