// SPDX-License-Identifier: AGPL-3.0-only

//! Pure `UiBlock` + `TaskStep` renderer for Telegram Bot API (`parse_mode: "HTML"` +
//! `InlineKeyboardMarkup`).
//!
//! Enforces Telegram's hard platform constraints:
//! - Message text <= 4,096 UTF-8 characters (splits into sequential messages cleanly).
//! - Strict HTML escaping (`&`, `<`, `>`, `"`).
//! - `callback_data` strictly <= 64 bytes per inline button.
//! - Fixed-width `<pre>` tables since Telegram has no native markdown tables.

use serde::{Deserialize, Serialize};

use crate::ui::{TaskStep, TaskStepState, UiBlock, UiBlockEnvelope};

pub const TELEGRAM_MAX_TEXT_CHARS: usize = 4096;
pub const TELEGRAM_MAX_CALLBACK_BYTES: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelegramButton {
    pub text: String,
    pub callback_data: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelegramMessage {
    pub text_html: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inline_keyboard: Vec<Vec<TelegramButton>>,
}

pub fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let head: String = s.chars().take(max.saturating_sub(1)).collect();
    format!("{head}…")
}

/// Ensures `callback_data` never exceeds Telegram's 64-byte hard limit.
fn bounded_callback(raw: &str) -> String {
    if raw.len() <= TELEGRAM_MAX_CALLBACK_BYTES {
        return raw.to_string();
    }
    let mut end = TELEGRAM_MAX_CALLBACK_BYTES;
    while end > 0 && !raw.is_char_boundary(end) {
        end -= 1;
    }
    raw[..end].to_string()
}

fn severity_badge(sev: &str) -> &'static str {
    match sev.to_ascii_lowercase().as_str() {
        "critical" | "fatal" | "high" => "🔴",
        "major" | "warning" | "warn" | "medium" => "🟡",
        _ => "🟢",
    }
}

fn render_pre_table(columns: &[String], rows: &[Vec<String>]) -> String {
    let cols = columns.len().max(1);
    let mut widths = vec![0usize; cols];
    for (i, c) in columns.iter().enumerate() {
        widths[i] = widths[i].max(c.chars().count().min(20));
    }
    for r in rows.iter().take(20) {
        for (i, cell) in r.iter().take(cols).enumerate() {
            widths[i] = widths[i].max(cell.chars().count().min(20));
        }
    }
    let fmt_row = |cells: &[String]| -> String {
        (0..cols)
            .map(|i| {
                let raw = cells.get(i).map(String::as_str).unwrap_or("");
                let cut = truncate_chars(raw, 20);
                let pad = widths[i].saturating_sub(cut.chars().count());
                format!("{}{}", escape_html(&cut), " ".repeat(pad))
            })
            .collect::<Vec<_>>()
            .join(" | ")
    };
    let mut lines = Vec::new();
    lines.push(fmt_row(columns));
    lines.push(widths.iter().map(|&w| "-".repeat(w.max(1))).collect::<Vec<_>>().join("-+-"));
    for r in rows.iter().take(20) {
        lines.push(fmt_row(r));
    }
    if rows.len() > 20 {
        lines.push(format!("... (+{} more)", rows.len() - 20));
    }
    format!("<pre>{}</pre>", lines.join("\n"))
}

fn split_html_sections(sections: Vec<String>, max_chars: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut cur_len = 0usize;

    for sec in sections {
        let s_len = sec.chars().count();
        if cur_len > 0 && cur_len + 2 + s_len > max_chars {
            out.push(std::mem::take(&mut cur));
            cur_len = 0;
        }
        if s_len > max_chars {
            // Fall back to plain escaped text splitting if a single section exceeds 4,096 chars.
            let mut rem = sec.as_str();
            while !rem.is_empty() {
                let take: String = rem.chars().take(max_chars).collect();
                let bytes = take.len();
                out.push(take);
                rem = &rem[bytes..];
            }
        } else {
            if cur_len > 0 {
                cur.push_str("\n\n");
                cur_len += 2;
            }
            cur.push_str(&sec);
            cur_len += s_len;
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Renders narrative text, structured `UiBlock`s, and optional `TaskStep`s into one or more
/// Telegram HTML messages with `InlineKeyboardMarkup` buttons strictly obeying Telegram limits.
pub fn render_telegram_messages(
    narrative: &str,
    blocks: &[UiBlockEnvelope],
    tasks: &[TaskStep],
    web_url: Option<&str>,
) -> Vec<TelegramMessage> {
    let mut sections: Vec<String> = Vec::new();
    let mut keyboard: Vec<Vec<TelegramButton>> = Vec::new();

    if !tasks.is_empty() {
        let lines: Vec<String> = tasks
            .iter()
            .take(15)
            .map(|t| {
                let icon = match t.status {
                    TaskStepState::Pending => "⬜",
                    TaskStepState::InProgress => "⏳",
                    TaskStepState::Complete => "✅",
                    TaskStepState::Error => "❌",
                };
                format!("{icon} {}", escape_html(&t.title))
            })
            .collect();
        sections.push(format!("<b>Execution Steps</b>\n{}", lines.join("\n")));
    }

    let trimmed = narrative.trim();
    if !trimmed.is_empty() {
        sections.push(escape_html(trimmed));
    }

    for env in blocks {
        match &env.block {
            UiBlock::ApprovalCard { approval_id, severity, status, summary } => {
                sections.push(format!(
                    "{} <b>Run Approval Required</b>\nID: <code>{}</code> · {} ({})\n{}",
                    severity_badge(severity),
                    escape_html(approval_id),
                    escape_html(severity),
                    escape_html(status),
                    escape_html(summary)
                ));
                if status == "pending" {
                    keyboard.push(vec![
                        TelegramButton {
                            text: "✅ Approve".into(),
                            callback_data: bounded_callback(&format!("ap:{approval_id}:y")),
                        },
                        TelegramButton {
                            text: "❌ Reject".into(),
                            callback_data: bounded_callback(&format!("ap:{approval_id}:n")),
                        },
                    ]);
                }
            }
            UiBlock::DeployCard { request_id, name, os, version, action_group, status } => {
                sections.push(format!(
                    "📦 <b>Deploy Request: {} v{}</b>\nID: <code>{}</code> · {} ({}) · {}",
                    escape_html(name),
                    version,
                    escape_html(request_id),
                    escape_html(action_group),
                    escape_html(os),
                    escape_html(status)
                ));
                if status == "pending" {
                    keyboard.push(vec![
                        TelegramButton {
                            text: "✅ Approve Deploy".into(),
                            callback_data: bounded_callback(&format!("dp:{request_id}:y")),
                        },
                        TelegramButton {
                            text: "❌ Reject".into(),
                            callback_data: bounded_callback(&format!("dp:{request_id}:n")),
                        },
                    ]);
                }
            }
            UiBlock::ExecutionCard { run_ref, target, status } => {
                sections.push(format!(
                    "⚙️ <b>Execution</b> <code>{}</code>\nTarget: {} · Status: {}",
                    escape_html(run_ref),
                    escape_html(target),
                    escape_html(status)
                ));
            }
            UiBlock::Table { title, columns, rows } => {
                let mut s = String::new();
                if !title.trim().is_empty() {
                    s.push_str(&format!("<b>{}</b>\n", escape_html(title)));
                }
                s.push_str(&render_pre_table(columns, rows));
                sections.push(s);
            }
            UiBlock::Findings { title, items } => {
                let mut lines = Vec::new();
                if !title.trim().is_empty() {
                    lines.push(format!("<b>{}</b>", escape_html(title)));
                }
                for item in items.iter().take(15) {
                    let host_tag = item
                        .host
                        .as_deref()
                        .filter(|h| !h.is_empty())
                        .map(|h| format!(" (<code>{}</code>)", escape_html(h)))
                        .unwrap_or_default();
                    lines.push(format!(
                        "{} <b>{}</b>{host_tag}: {}",
                        severity_badge(&item.severity),
                        escape_html(&item.title),
                        escape_html(&item.detail)
                    ));
                }
                sections.push(lines.join("\n"));
            }
            UiBlock::ActionProposal { title, risk, steps } => {
                let mut lines = vec![format!(
                    "{} <b>{}</b> (risk: {})",
                    severity_badge(risk),
                    escape_html(title),
                    escape_html(risk)
                )];
                for (i, st) in steps.iter().enumerate().take(15) {
                    lines.push(format!("{}. {}", i + 1, escape_html(st)));
                }
                sections.push(lines.join("\n"));
            }
            UiBlock::Clarification { interrupt_id, question, options } => {
                sections.push(format!("❓ <b>Input Needed</b>\n{}", escape_html(question)));
                for (idx, opt) in options.iter().enumerate().take(5) {
                    keyboard.push(vec![TelegramButton {
                        text: truncate_chars(opt, 48),
                        callback_data: bounded_callback(&format!("ir:{interrupt_id}:{idx}")),
                    }]);
                }
            }
        }
    }

    if let Some(url) = web_url.filter(|u| u.starts_with("https://") || u.starts_with("http://")) {
        sections.push(format!("<a href=\"{}\">Open full detail in VIRCA Web UI</a>", escape_html(url)));
    }

    let chunks = split_html_sections(sections, TELEGRAM_MAX_TEXT_CHARS);
    if chunks.is_empty() {
        return vec![TelegramMessage { text_html: "VIRCA AI update".into(), inline_keyboard: keyboard }];
    }

    let last_idx = chunks.len() - 1;
    chunks
        .into_iter()
        .enumerate()
        .map(|(i, text_html)| TelegramMessage {
            text_html,
            inline_keyboard: if i == last_idx { keyboard.clone() } else { Vec::new() },
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::UiBlockSource;

    #[test]
    fn telegram_renderer_escapes_html_renders_pre_table_and_bounds_callbacks() {
        let long_id = "a".repeat(80);
        let blocks = vec![
            UiBlockEnvelope {
                source: UiBlockSource::Server,
                block: UiBlock::ApprovalCard {
                    approval_id: long_id,
                    severity: "major".into(),
                    status: "pending".into(),
                    summary: "Check <script> & logs".into(),
                },
            },
            UiBlockEnvelope {
                source: UiBlockSource::Model,
                block: UiBlock::Table {
                    title: "Hosts".into(),
                    columns: vec!["Host".into(), "CPU".into()],
                    rows: vec![vec!["web-1".into(), "42%".into()]],
                },
            },
            UiBlockEnvelope {
                source: UiBlockSource::Model,
                block: UiBlock::Clarification {
                    interrupt_id: "int_01".into(),
                    question: "Which env?".into(),
                    options: vec!["staging".into(), "prod".into()],
                },
            },
        ];

        let msgs = render_telegram_messages("Summary <ok>", &blocks, &[], Some("https://virca.local/t/1"));
        assert_eq!(msgs.len(), 1);
        let m = &msgs[0];
        assert!(m.text_html.chars().count() <= TELEGRAM_MAX_TEXT_CHARS);
        assert!(m.text_html.contains("&lt;script&gt; &amp; logs"));
        assert!(m.text_html.contains("<pre>"));
        assert!(!m.inline_keyboard.is_empty());
        for row in &m.inline_keyboard {
            for btn in row {
                assert!(
                    btn.callback_data.len() <= TELEGRAM_MAX_CALLBACK_BYTES,
                    "callback > 64B: {}",
                    btn.callback_data
                );
            }
        }

        // Verify 4096-char splitting
        let huge = "x".repeat(9000);
        let split = render_telegram_messages(&huge, &[], &[], None);
        assert!(split.len() >= 3);
        for part in &split {
            assert!(part.text_html.chars().count() <= TELEGRAM_MAX_TEXT_CHARS);
        }
    }

    #[test]
    fn web_link_escapes_quotes_and_requires_http_scheme() {
        let msgs = render_telegram_messages("x", &[], &[], Some("https://virca.local/t/1\" onclick=\"x"));
        assert!(
            msgs[0].text_html.contains("href=\"https://virca.local/t/1&quot; onclick=&quot;x\""),
            "{}",
            msgs[0].text_html
        );
        for bad in ["javascript:alert(1)", "tg://resolve", " https://x"] {
            let msgs = render_telegram_messages("x", &[], &[], Some(bad));
            assert!(!msgs[0].text_html.contains("<a "), "{bad}: {}", msgs[0].text_html);
        }
    }
}
