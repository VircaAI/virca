// SPDX-License-Identifier: AGPL-3.0-only

//! Platform-neutral structured UI block contract (`UiBlock`), streaming lifecycle events
//! (`RunEvent`), and pause/interrupt reasons (`PauseReason`).
//!
//! These types carry zero knowledge of Web React, Slack Block Kit, or Telegram HTML; each surface
//! renders them through its own adapter (`render::slack`, `render::telegram`, Web UI).

use serde::{Deserialize, Serialize};

use crate::types::Usage;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UiBlockSource {
    /// Synthesized deterministically by `vserv` from `mcp::dispatch` results (unforgeable by LLM).
    Server,
    /// Emitted by a schema-validated structured output tool call from the model.
    Model,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingItem {
    pub severity: String,
    pub title: String,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum UiBlock {
    ApprovalCard {
        approval_id: String,
        severity: String,
        status: String,
        summary: String,
    },
    DeployCard {
        request_id: String,
        name: String,
        os: String,
        version: i64,
        action_group: String,
        status: String,
    },
    ExecutionCard {
        run_ref: String,
        target: String,
        status: String,
    },
    Table {
        title: String,
        columns: Vec<String>,
        rows: Vec<Vec<String>>,
    },
    Findings {
        title: String,
        items: Vec<FindingItem>,
    },
    ActionProposal {
        title: String,
        risk: String,
        steps: Vec<String>,
    },
    Clarification {
        interrupt_id: String,
        question: String,
        #[serde(default)]
        options: Vec<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiBlockEnvelope {
    pub source: UiBlockSource,
    pub block: UiBlock,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum PauseReason {
    WaitingApproval {
        target: String,
    },
    WaitingUserInput {
        interrupt_id: String,
        question: String,
        #[serde(default)]
        options: Vec<String>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskStepState {
    Pending,
    InProgress,
    Complete,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskStep {
    pub task_id: String,
    pub title: String,
    pub status: TaskStepState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum RunEvent {
    RunStatus { run_id: String, status: String, profile: String, model: String },
    TextDelta { run_id: String, turn: u32, delta: String },
    ToolStart { run_id: String, turn: u32, call_id: String, name: String },
    ToolDone { run_id: String, turn: u32, call_id: String, name: String, is_error: bool, duration_ms: u64 },
    UiBlock { run_id: String, turn: u32, envelope: UiBlockEnvelope },
    RunPaused { run_id: String, reason: PauseReason },
    RunDone { run_id: String, status: String, usage: Usage },
    RunError { run_id: String, message: String },
}

impl RunEvent {
    pub fn event_name(&self) -> &'static str {
        match self {
            RunEvent::RunStatus { .. } => "run.status",
            RunEvent::TextDelta { .. } => "text.delta",
            RunEvent::ToolStart { .. } => "tool.start",
            RunEvent::ToolDone { .. } => "tool.done",
            RunEvent::UiBlock { .. } => "ui.block",
            RunEvent::RunPaused { .. } => "run.paused",
            RunEvent::RunDone { .. } => "run.done",
            RunEvent::RunError { .. } => "run.error",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SequencedRunEvent {
    pub seq: u64,
    pub data: RunEvent,
}
