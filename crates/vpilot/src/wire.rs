// SPDX-License-Identifier: AGPL-3.0-only
//! Bodies of the pilot API methods that carry AI types (VSERV and VPILOT both use these). Method
//! names are in `virca_proto::pilot::method`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use virca_ai::{CanonicalMsg, ChatResponse, LlmError, Provider, ToolDef};

use crate::caller::Principal;

/// One model call (`chat`, `chat_stream`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatReq {
    pub system: String,
    pub messages: Vec<CanonicalMsg>,
    pub tools: Vec<ToolDef>,
    pub max_tokens: u64,
    pub json_schema: Option<Value>,
    pub consumer: String,
    pub ref_id: String,
    pub requester: String,
    pub task: Option<String>,
    pub profile: Option<String>,
    pub tier: Option<String>,
    /// When the caller stops waiting (epoch ms).
    #[serde(default)]
    pub deadline_ms: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ChatResult {
    Ok(ChatResponse),
    Err(LlmError),
}

/// One event of `chat_stream`: answer text as it arrives, then the result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ChatEvent {
    Delta(String),
    Done(ChatResult),
}

/// `complete`: a one-shot `ai_ask` / `ai_struct` call.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompleteReq {
    pub kind: String,
    pub prompt: String,
    pub opts: Value,
    pub consumer: String,
    pub ref_id: String,
    pub requester: String,
    /// When the caller stops waiting (epoch ms).
    #[serde(default)]
    pub deadline_ms: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum CompleteResult {
    /// The value and the usage summary (provider, model, tokens, cost).
    Ok {
        value: Value,
        usage: Value,
    },
    Err(String),
}

/// What VSERV needs to know about AI to decide before calling (cached there).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct AiInfo {
    /// A key (or keyless loopback endpoint) is set for the shared provider or some profile.
    pub configured: bool,
    pub shared_configured: bool,
    /// Per task route: provider, model, whether it can run.
    pub routes: BTreeMap<String, RouteInfo>,
    pub provider: String,
    pub model: String,
    pub ask_max_turns: u32,
    pub ask_max_tokens: u64,
    pub ask_max_cost_micros: u64,
    pub max_tool_output_bytes: u64,
    pub max_calls_per_run: i64,
    pub ask_wait_timeout_hours: u64,
    /// Profiles a caller may pick by name (Web AI chat), and whether each can run.
    #[serde(default)]
    pub profiles: Vec<ProfileInfo>,
    /// Whether a `fast` or `strong` call can run (a call that names nothing: `shared_configured`).
    #[serde(default)]
    pub tiers: BTreeMap<String, bool>,
    /// The VPILOT counts its spend on VSERV's budget ledger and has joined it. Only such a one is
    /// given paid work: an older release counts on its own, outside the shared daily cap.
    #[serde(default)]
    pub central_budget: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct ProfileInfo {
    pub name: String,
    pub provider: String,
    pub model: String,
    pub usable: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct RouteInfo {
    pub provider: String,
    pub model: String,
    pub ready: bool,
}

/// A settings or read call made for a person: who (VSERV authenticated them) and the JSON body.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Caller {
    pub caller: Principal,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub body: Value,
}

/// Answer of a settings or read call: the HTTP status VSERV answers with, and the body or error.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Answer {
    pub status: u16,
    #[serde(default)]
    pub body: Value,
    #[serde(default)]
    pub error: String,
}

pub fn provider_name(p: Provider) -> String {
    p.as_str().to_string()
}
