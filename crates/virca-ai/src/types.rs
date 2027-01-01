// SPDX-License-Identifier: AGPL-3.0-only

//! Canonical LLM types shared across providers, agent loops, and checkpoints.

use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const DEFAULT_MODEL: &str = "claude-opus-5-5";
pub const DEFAULT_BASE_URL: &str = "https://api.anthropic.com";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Provider {
    Anthropic,
    OpenAi,
    Gemini,
}

impl Provider {
    pub fn as_str(self) -> &'static str {
        match self {
            Provider::Anthropic => "anthropic",
            Provider::OpenAi => "openai",
            Provider::Gemini => "gemini",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "anthropic" => Some(Provider::Anthropic),
            "openai" | "open_ai" => Some(Provider::OpenAi),
            "gemini" => Some(Provider::Gemini),
            _ => None,
        }
    }

    pub fn default_model(self) -> &'static str {
        match self {
            Provider::Anthropic => DEFAULT_MODEL,
            Provider::OpenAi => "gpt-4o",
            Provider::Gemini => "gemini-2.5-flash",
        }
    }

    /// Suggested model ids for pickers, strongest first; always contains `default_model()`.
    pub fn suggested_models(self) -> &'static [&'static str] {
        match self {
            Provider::Anthropic => {
                &["claude-opus-5-5", "claude-sonnet-5-5", "claude-haiku-5-5", "claude-fable-5-2", "claude-haiku-4-5"]
            }
            Provider::OpenAi => &[
                "gpt-5",
                "gpt-5-mini",
                "gpt-5-nano",
                "gpt-4.1",
                "gpt-4.1-mini",
                "gpt-4.1-nano",
                "gpt-4o",
                "gpt-4o-mini",
                "o4-mini",
                "o3",
            ],
            Provider::Gemini => &["gemini-2.5-pro", "gemini-2.5-flash", "gemini-2.5-flash-lite", "gemini-2.0-flash"],
        }
    }

    pub fn default_base_url(self) -> &'static str {
        match self {
            Provider::Anthropic => DEFAULT_BASE_URL,
            Provider::OpenAi => "https://api.openai.com",
            Provider::Gemini => "https://generativelanguage.googleapis.com",
        }
    }
}

impl fmt::Display for Provider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolDef {
    pub name: String,
    pub description: String,
    pub input_schema: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolCall {
    pub id: String,
    pub name: String,
    pub input: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_meta: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolResult {
    pub call_id: String,
    pub tool_name: String,
    pub content: String,
    pub is_error: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "role", rename_all = "snake_case")]
pub enum CanonicalMsg {
    User {
        text: String,
    },
    Assistant {
        text: String,
        #[serde(default)]
        tool_calls: Vec<ToolCall>,
    },
    ToolResults {
        results: Vec<ToolResult>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StopReason {
    EndTurn,
    ToolUse,
    MaxTokens,
    Refusal,
}

impl StopReason {
    pub fn as_str(self) -> &'static str {
        match self {
            StopReason::EndTurn => "end_turn",
            StopReason::ToolUse => "tool_use",
            StopReason::MaxTokens => "max_tokens",
            StopReason::Refusal => "refusal",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Usage {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_tokens: u64,
    pub cache_write_tokens: u64,
    pub cost_micros: u64,
}

impl Usage {
    /// Every token the provider processed for this call, as the daily token cap counts it.
    /// Anthropic reports `input_tokens` without cache reads and writes; OpenAI and Gemini count
    /// cached tokens inside `input_tokens` already. Keep in step with `vserv`'s
    /// `budget::BILLABLE_TOKENS_SQL`.
    pub fn billable_tokens(&self, provider: Provider) -> u64 {
        let cached = match provider {
            Provider::Anthropic => self.cache_read_tokens.saturating_add(self.cache_write_tokens),
            Provider::OpenAi | Provider::Gemini => 0,
        };
        self.input_tokens.saturating_add(self.output_tokens).saturating_add(cached)
    }
}

/// Wire-level request sent to a provider codec (free of vserv budget/attribution fields).
#[derive(Debug, Clone)]
pub struct ProviderRequest {
    pub system: String,
    pub messages: Vec<CanonicalMsg>,
    pub tools: Vec<ToolDef>,
    pub max_tokens: u64,
    pub json_schema: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatResponse {
    pub provider: Provider,
    pub model: String,
    pub text: String,
    pub tool_calls: Vec<ToolCall>,
    pub stop_reason: StopReason,
    pub refusal_detail: Option<String>,
    pub usage: Usage,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
pub enum LlmError {
    #[error("{0}")]
    NotConfigured(String),
    #[error("{0}")]
    BudgetExceeded(String),
    #[error("the model declined this request ({0})")]
    Refusal(String),
    #[error("LLM HTTP {status}: {message}")]
    Http { status: u16, message: String },
    #[error("LLM unreachable: {0}")]
    Transport(String),
    #[error("{0}")]
    Protocol(String),
    #[error("run canceled")]
    Canceled,
    /// Canceled after the provider began answering: `usage` is what it was billed (observed or
    /// estimated), so the caller settles it instead of releasing the reservation.
    ///
    /// `model`, here and below, is the one the response named, or the requested one if it named none.
    #[error("run canceled")]
    CanceledPartial {
        usage: Usage,
        #[serde(default)]
        model: String,
    },
    /// The answer stopped inside a tool call (`max_tokens` or unparsable arguments); the call
    /// must not run. `usage` is what the provider billed.
    #[error("{message}")]
    IncompleteToolCall {
        message: String,
        usage: Usage,
        #[serde(default)]
        model: String,
    },
    /// The provider began answering, then the answer broke off (stream error event, early EOF,
    /// dropped connection). `usage` is what it billed (observed, estimated only where missing).
    #[error("{message}")]
    Interrupted {
        message: String,
        usage: Usage,
        #[serde(default)]
        model: String,
    },
}

impl LlmError {
    /// The usage a failed call was still billed for, when the provider answered before it failed.
    pub fn partial_usage_mut(&mut self) -> Option<&mut Usage> {
        self.partial_billing_mut().map(|(_, usage)| usage)
    }

    /// [`LlmError::partial_usage_mut`] together with the model that billed it.
    pub fn partial_billing_mut(&mut self) -> Option<(&str, &mut Usage)> {
        match self {
            LlmError::CanceledPartial { usage, model }
            | LlmError::IncompleteToolCall { usage, model, .. }
            | LlmError::Interrupted { usage, model, .. } => Some((model, usage)),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn billable_tokens_count_anthropic_cache_tokens_once() {
        let u = Usage {
            input_tokens: 10,
            output_tokens: 5,
            cache_read_tokens: 100,
            cache_write_tokens: 20,
            cost_micros: 0,
        };
        assert_eq!(u.billable_tokens(Provider::Anthropic), 135);
        assert_eq!(u.billable_tokens(Provider::OpenAi), 15, "OpenAI input_tokens already holds cached tokens");
        assert_eq!(u.billable_tokens(Provider::Gemini), 15);
    }

    #[test]
    fn suggested_models_include_the_default_model() {
        for p in [Provider::Anthropic, Provider::OpenAi, Provider::Gemini] {
            assert!(p.suggested_models().contains(&p.default_model()), "{p}");
        }
    }
}
