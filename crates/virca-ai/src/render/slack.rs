// SPDX-License-Identifier: AGPL-3.0-only

//! Pure `UiBlock` + `TaskStep` renderer for Slack Block Kit.
//!
//! Supports progressive enhancement:
//! - `native_ai_blocks = true` (Slack Pro+ AI Apps): uses native `markdown` (12,000 chars),
//!   `table`, and `plan`/`task_card` blocks.
//! - `native_ai_blocks = false` (Free workspaces / legacy fallback): uses standard `section`
//!   (<= 3,000 chars), `fields`, and aligned code-block tables.
//!
//! Always enforces Slack's 50-block per-message cap by splitting into sequential payloads.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::ui::{TaskStep, TaskStepState, UiBlock, UiBlockEnvelope};

pub const SLACK_MAX_BLOCKS_PER_MSG: usize = 50;
pub const SLACK_SECTION_MAX_CHARS: usize = 2900;
pub const SLACK_MARKDOWN_MAX_CHARS: usize = 11_500;
const SLACK_HEADER_MAX_CHARS: usize = 140;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlackCapabilities {
    /// True on Slack Pro+ workspaces with Agents & AI Apps enabled (`markdown`, `table`, `plan`/`task_card`).
    pub native_ai_blocks: bool,
}

impl Default for SlackCapabilities {
    fn default() -> Self {
        Self { native_ai_blocks: true }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SlackMessagePayload {
    pub text: String,
    pub blocks: Vec<Value>,
}

pub fn escape_mrkdwn(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let head: String = s.chars().take(max.saturating_sub(1)).collect();
    format!("{head}…")
}

fn split_chunks(s: &str, max_chars: usize) -> Vec<String> {
    if s.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut cur_len = 0usize;
    for line in s.lines() {
        let l_len = line.chars().count();
        if cur_len > 0 && cur_len + 1 + l_len > max_chars {
            out.push(std::mem::take(&mut cur));
            cur_len = 0;
        }
        if l_len > max_chars {
            let mut rem = line;
            while !rem.is_empty() {
                let take: String = rem.chars().take(max_chars).collect();
                let bytes = take.len();
                out.push(take);
                rem = &rem[bytes..];
            }
        } else {
            if cur_len > 0 {
                cur.push('\n');
                cur_len += 1;
            }
            cur.push_str(line);
            cur_len += l_len;
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn severity_badge(sev: &str) -> &'static str {
    match sev.to_ascii_lowercase().as_str() {
        "critical" | "fatal" | "high" => "🔴",
        "major" | "warning" | "warn" | "medium" => "🟡",
        _ => "🟢",
    }
}

pub fn render_slack_plan(title: &str, tasks: &[TaskStep], caps: SlackCapabilities) -> Option<Value> {
    if tasks.is_empty() {
        return None;
    }
    if caps.native_ai_blocks {
        let cards: Vec<Value> = tasks
            .iter()
            .take(50)
            .map(|t| {
                let status = match t.status {
                    TaskStepState::Pending => "pending",
                    TaskStepState::InProgress => "in_progress",
                    TaskStepState::Complete => "complete",
                    TaskStepState::Error => "error",
                };
                let mut card = json!({
                    "type": "task_card",
                    "task_id": t.task_id,
                    "title": truncate_chars(&t.title, 150),
                    "status": status,
                });
                if let Some(ref d) = t.detail {
                    card["details"] = json!({
                        "type": "rich_text",
                        "elements": [{
                            "type": "rich_text_section",
                            "elements": [{"type": "text", "text": truncate_chars(d, 500)}]
                        }]
                    });
                }
                card
            })
            .collect();
        Some(json!({
            "type": "plan",
            "title": truncate_chars(title, 150),
            "tasks": cards,
        }))
    } else {
        let lines: Vec<String> = tasks
            .iter()
            .take(20)
            .map(|t| {
                let icon = match t.status {
                    TaskStepState::Pending => "⬜",
                    TaskStepState::InProgress => "⏳",
                    TaskStepState::Complete => "✅",
                    TaskStepState::Error => "❌",
                };
                format!("{icon} {}", escape_mrkdwn(&t.title))
            })
            .collect();
        Some(json!({
            "type": "section",
            "text": {
                "type": "mrkdwn",
                "text": truncate_chars(&format!("*{}*\n{}", escape_mrkdwn(title), lines.join("\n")), SLACK_SECTION_MAX_CHARS)
            }
        }))
    }
}

fn render_code_table(columns: &[String], rows: &[Vec<String>]) -> String {
    let cols = columns.len().max(1);
    let mut widths = vec![0usize; cols];
    for (i, c) in columns.iter().enumerate() {
        widths[i] = widths[i].max(c.chars().count().min(28));
    }
    for r in rows.iter().take(25) {
        for (i, cell) in r.iter().take(cols).enumerate() {
            widths[i] = widths[i].max(cell.chars().count().min(28));
        }
    }
    let fmt_row = |cells: &[String]| -> String {
        (0..cols)
            .map(|i| {
                let raw = cells.get(i).map(String::as_str).unwrap_or("");
                let cut = truncate_chars(raw, 28);
                let pad = widths[i].saturating_sub(cut.chars().count());
                format!("{cut}{}", " ".repeat(pad))
            })
            .collect::<Vec<_>>()
            .join(" | ")
    };
    let mut lines = Vec::new();
    lines.push(fmt_row(columns));
    lines.push(widths.iter().map(|&w| "-".repeat(w.max(1))).collect::<Vec<_>>().join("-+-"));
    for r in rows.iter().take(25) {
        lines.push(fmt_row(r));
    }
    if rows.len() > 25 {
        lines.push(format!("... (+{} more rows)", rows.len() - 25));
    }
    format!("```\n{}\n```", truncate_chars(&lines.join("\n"), 2750))
}

fn render_ui_block(env: &UiBlockEnvelope, caps: SlackCapabilities) -> Vec<Value> {
    let mut out = Vec::new();
    match &env.block {
        UiBlock::ApprovalCard { approval_id, severity, status, summary } => {
            out.push(json!({
                "type": "header",
                "text": {"type": "plain_text", "text": truncate_chars(&format!("{} Run Approval Required", severity_badge(severity)), SLACK_HEADER_MAX_CHARS)}
            }));
            out.push(json!({
                "type": "section",
                "fields": [
                    {"type": "mrkdwn", "text": format!("*Approval ID*\n`{}`", escape_mrkdwn(approval_id))},
                    {"type": "mrkdwn", "text": format!("*Severity / Status*\n{} · {}", escape_mrkdwn(severity), escape_mrkdwn(status))}
                ]
            }));
            if !summary.trim().is_empty() {
                out.push(json!({
                    "type": "section",
                    "text": {"type": "mrkdwn", "text": truncate_chars(&escape_mrkdwn(summary), SLACK_SECTION_MAX_CHARS)}
                }));
            }
            if status == "pending" {
                out.push(json!({
                    "type": "actions",
                    "elements": [
                        {
                            "type": "button",
                            "style": "primary",
                            "text": {"type": "plain_text", "text": "Approve"},
                            "action_id": "virca_approve_run",
                            "value": approval_id
                        },
                        {
                            "type": "button",
                            "style": "danger",
                            "text": {"type": "plain_text", "text": "Reject"},
                            "action_id": "virca_reject_run",
                            "value": approval_id
                        }
                    ]
                }));
            }
        }
        UiBlock::DeployCard { request_id, name, os, version, action_group, status } => {
            out.push(json!({
                "type": "header",
                "text": {"type": "plain_text", "text": truncate_chars(&format!("Deploy Request: {name} v{version}"), SLACK_HEADER_MAX_CHARS)}
            }));
            out.push(json!({
                "type": "section",
                "fields": [
                    {"type": "mrkdwn", "text": format!("*Request ID*\n`{}`", escape_mrkdwn(request_id))},
                    {"type": "mrkdwn", "text": format!("*Target*\n{} ({}) · {}", escape_mrkdwn(action_group), escape_mrkdwn(os), escape_mrkdwn(status))}
                ]
            }));
            if status == "pending" {
                out.push(json!({
                    "type": "actions",
                    "elements": [
                        {
                            "type": "button",
                            "style": "primary",
                            "text": {"type": "plain_text", "text": "Approve Deploy"},
                            "action_id": "virca_approve_deploy",
                            "value": request_id
                        },
                        {
                            "type": "button",
                            "style": "danger",
                            "text": {"type": "plain_text", "text": "Reject"},
                            "action_id": "virca_reject_deploy",
                            "value": request_id
                        }
                    ]
                }));
            }
        }
        UiBlock::ExecutionCard { run_ref, target, status } => {
            out.push(json!({
                "type": "section",
                "fields": [
                    {"type": "mrkdwn", "text": format!("*Execution*\n`{}`", escape_mrkdwn(run_ref))},
                    {"type": "mrkdwn", "text": format!("*Target / Status*\n{} · {}", escape_mrkdwn(target), escape_mrkdwn(status))}
                ]
            }));
        }
        UiBlock::Table { title, columns, rows } => {
            if !title.trim().is_empty() {
                out.push(json!({
                    "type": "section",
                    "text": {"type": "mrkdwn", "text": format!("*{}*", escape_mrkdwn(title))}
                }));
            }
            if caps.native_ai_blocks && !columns.is_empty() && columns.len() <= 20 {
                let mut table_rows = Vec::with_capacity(rows.len().min(99) + 1);
                table_rows.push(
                    columns
                        .iter()
                        .map(|c| json!({"type": "raw_text", "text": truncate_chars(c, 80)}))
                        .collect::<Vec<_>>(),
                );
                for r in rows.iter().take(99) {
                    let row_cells: Vec<Value> = (0..columns.len())
                        .map(|i| {
                            let val = r.get(i).map(String::as_str).unwrap_or("");
                            json!({"type": "raw_text", "text": truncate_chars(val, 120)})
                        })
                        .collect();
                    table_rows.push(row_cells);
                }
                out.push(json!({
                    "type": "table",
                    "rows": table_rows,
                }));
            } else {
                out.push(json!({
                    "type": "section",
                    "text": {"type": "mrkdwn", "text": render_code_table(columns, rows)}
                }));
            }
        }
        UiBlock::Findings { title, items } => {
            if !title.trim().is_empty() {
                out.push(json!({
                    "type": "header",
                    "text": {"type": "plain_text", "text": truncate_chars(title, SLACK_HEADER_MAX_CHARS)}
                }));
            }
            for item in items.iter().take(15) {
                let host_tag = item
                    .host
                    .as_deref()
                    .filter(|h| !h.is_empty())
                    .map(|h| format!(" `{}`", escape_mrkdwn(h)))
                    .unwrap_or_default();
                let txt = format!(
                    "{} *{}*{host_tag}\n{}",
                    severity_badge(&item.severity),
                    escape_mrkdwn(&item.title),
                    escape_mrkdwn(&item.detail)
                );
                out.push(json!({
                    "type": "section",
                    "text": {"type": "mrkdwn", "text": truncate_chars(&txt, SLACK_SECTION_MAX_CHARS)}
                }));
            }
        }
        UiBlock::ActionProposal { title, risk, steps } => {
            let body: Vec<String> =
                steps.iter().enumerate().take(15).map(|(i, s)| format!("{}. {}", i + 1, escape_mrkdwn(s))).collect();
            let txt = format!(
                "{} *{}* (risk: {})\n{}",
                severity_badge(risk),
                escape_mrkdwn(title),
                escape_mrkdwn(risk),
                body.join("\n")
            );
            out.push(json!({
                "type": "section",
                "text": {"type": "mrkdwn", "text": truncate_chars(&txt, SLACK_SECTION_MAX_CHARS)}
            }));
        }
        UiBlock::Clarification { interrupt_id, question, options } => {
            out.push(json!({
                "type": "section",
                "text": {"type": "mrkdwn", "text": format!("❓ *Input Needed*\n{}", truncate_chars(&escape_mrkdwn(question), SLACK_SECTION_MAX_CHARS - 32))}
            }));
            if !options.is_empty() {
                let elements: Vec<Value> = options
                    .iter()
                    .enumerate()
                    .take(5)
                    .map(|(idx, opt)| {
                        json!({
                            "type": "button",
                            "text": {"type": "plain_text", "text": truncate_chars(opt, 75)},
                            "action_id": format!("virca_interrupt_{idx}"),
                            "value": format!("{interrupt_id}:{idx}:{opt}")
                        })
                    })
                    .collect();
                out.push(json!({
                    "type": "actions",
                    "elements": elements
                }));
            }
        }
    }
    out
}

/// Renders narrative markdown, structured `UiBlock`s, and optional `TaskStep` plan into one or
/// more Slack Block Kit payloads, strictly respecting Slack's 50-block and character limits.
pub fn render_slack_messages(
    narrative: &str,
    blocks: &[UiBlockEnvelope],
    tasks: &[TaskStep],
    caps: SlackCapabilities,
    web_url: Option<&str>,
) -> Vec<SlackMessagePayload> {
    let mut all_blocks: Vec<Value> = Vec::new();

    if let Some(plan) = render_slack_plan("Execution Steps", tasks, caps) {
        all_blocks.push(plan);
    }

    let trimmed = narrative.trim();
    if !trimmed.is_empty() {
        if caps.native_ai_blocks {
            for chunk in split_chunks(trimmed, SLACK_MARKDOWN_MAX_CHARS) {
                all_blocks.push(json!({
                    "type": "markdown",
                    "text": chunk
                }));
            }
        } else {
            for chunk in split_chunks(&escape_mrkdwn(trimmed), SLACK_SECTION_MAX_CHARS) {
                all_blocks.push(json!({
                    "type": "section",
                    "text": {"type": "mrkdwn", "text": chunk}
                }));
            }
        }
    }

    for env in blocks {
        if !all_blocks.is_empty() {
            all_blocks.push(json!({"type": "divider"}));
        }
        all_blocks.extend(render_ui_block(env, caps));
    }

    if let Some(url) = web_url.filter(|u| !u.trim().is_empty()) {
        all_blocks.push(json!({
            "type": "context",
            "elements": [{"type": "mrkdwn", "text": format!("<{url}|Open full detail in VIRCA Web UI>")}]
        }));
    }

    let fallback_text = if trimmed.is_empty() { "VIRCA AI update".to_string() } else { truncate_chars(trimmed, 300) };

    if all_blocks.is_empty() {
        return vec![SlackMessagePayload { text: fallback_text, blocks: Vec::new() }];
    }

    all_blocks
        .chunks(SLACK_MAX_BLOCKS_PER_MSG)
        .map(|chunk| SlackMessagePayload { text: fallback_text.clone(), blocks: chunk.to_vec() })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::{FindingItem, UiBlockSource};

    #[test]
    fn slack_renderer_supports_native_ai_and_free_fallback_and_caps_50_blocks() {
        let blocks = vec![
            UiBlockEnvelope {
                source: UiBlockSource::Server,
                block: UiBlock::ApprovalCard {
                    approval_id: "ap_123".into(),
                    severity: "major".into(),
                    status: "pending".into(),
                    summary: "Restart nginx on web-1 & <prod>".into(),
                },
            },
            UiBlockEnvelope {
                source: UiBlockSource::Model,
                block: UiBlock::Table {
                    title: "Disk Usage".into(),
                    columns: vec!["Host".into(), "Use%".into()],
                    rows: vec![vec!["web-1".into(), "91%".into()]],
                },
            },
            UiBlockEnvelope {
                source: UiBlockSource::Model,
                block: UiBlock::Findings {
                    title: "Findings".into(),
                    items: vec![FindingItem {
                        severity: "critical".into(),
                        title: "Disk nearly full".into(),
                        detail: "/var/log at 91%".into(),
                        host: Some("web-1".into()),
                    }],
                },
            },
        ];
        let tasks = vec![TaskStep {
            task_id: "t1".into(),
            title: "inspect_host(web-1)".into(),
            status: TaskStepState::Complete,
            detail: None,
        }];

        // Pro+ native AI blocks
        let pro = render_slack_messages(
            "Checked **web-1**.",
            &blocks,
            &tasks,
            SlackCapabilities { native_ai_blocks: true },
            Some("https://virca.local/runs/1"),
        );
        assert_eq!(pro.len(), 1);
        assert!(pro[0].blocks.len() <= SLACK_MAX_BLOCKS_PER_MSG);
        assert!(pro[0].blocks.iter().any(|b| b["type"] == "plan"));
        assert!(pro[0].blocks.iter().any(|b| b["type"] == "markdown"));
        assert!(pro[0].blocks.iter().any(|b| b["type"] == "table"));
        assert!(pro[0].blocks.iter().any(|b| b["type"] == "actions"));

        // Free fallback (no plan/table/markdown types; escaped mrkdwn & code table)
        let free = render_slack_messages(
            "Checked web-1.",
            &blocks,
            &tasks,
            SlackCapabilities { native_ai_blocks: false },
            None,
        );
        assert_eq!(free.len(), 1);
        assert!(!free[0].blocks.iter().any(|b| matches!(b["type"].as_str(), Some("plan" | "table" | "markdown"))));
        let serialized = serde_json::to_string(&free[0].blocks).unwrap();
        assert!(serialized.contains("&amp; &lt;prod&gt;"));

        // 50-block chunking invariant
        let many: Vec<UiBlockEnvelope> = (0..30)
            .map(|i| UiBlockEnvelope {
                source: UiBlockSource::Server,
                block: UiBlock::ExecutionCard {
                    run_ref: format!("ex_{i}"),
                    target: "web-1".into(),
                    status: "ok".into(),
                },
            })
            .collect();
        let chunked = render_slack_messages("Lots of runs", &many, &[], SlackCapabilities::default(), None);
        assert!(chunked.len() >= 2);
        for m in &chunked {
            assert!(m.blocks.len() <= SLACK_MAX_BLOCKS_PER_MSG);
        }
    }
}
