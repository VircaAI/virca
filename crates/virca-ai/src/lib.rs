// SPDX-License-Identifier: AGPL-3.0-only

//! Pure LLM core crate for VIRCA: canonical types, pricing, provider wire codecs
//! (Anthropic, OpenAI Chat Completions, Gemini), truncation/compaction, prompt bundles,
//! `<untrusted_data>` framing, and the shared `AgentRuntime`.
//!
//! This crate has zero dependencies on `axum`, `rusqlite`, or `vserv` state.

pub mod compact;
pub mod pricing;
pub mod prompt;
pub mod provider;
pub mod render;
pub mod runtime;
pub mod types;
pub mod ui;

pub use compact::{
    compact_old_tool_results, serialize_checkpoint_messages, truncate_tool_output, COMPACT_SUFFIX, MAX_CHECKPOINT_BYTES,
};
pub use pricing::{
    builtin_prices_per_1m, compute_cost_micros, estimate_input_tokens, https_or_loopback, is_loopback, micros_to_usd,
    url_origin, usd_to_micros,
};
pub use prompt::{
    compose_system_prompt, is_untrusted_tool, render_template, wrap_untrusted_data, PromptCatalog, PromptDoc,
    UNTRUSTED_TOOLS,
};
pub use provider::{
    list_provider_models, send_provider, send_provider_stream, send_provider_stream_with, send_provider_with,
    strip_fence, AttemptGate, AttemptGuard, CallControl,
};
pub use runtime::{
    run_entries, started_run, AgentRuntime, BoxFuture, LlmClient, RunEntry, RunHooks, RunOutcome, RunTransition,
    RuntimeConfig, RuntimeState, ToolExecOutcome, ToolExecutor, ToolSpanRecord, TurnSnapshot, TurnTrace,
};
pub use types::{
    CanonicalMsg, ChatResponse, LlmError, Provider, ProviderRequest, StopReason, ToolCall, ToolDef, ToolResult, Usage,
    DEFAULT_BASE_URL, DEFAULT_MODEL,
};
pub use ui::{
    FindingItem, PauseReason, RunEvent, SequencedRunEvent, TaskStep, TaskStepState, UiBlock, UiBlockEnvelope,
    UiBlockSource,
};
