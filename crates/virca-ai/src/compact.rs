// SPDX-License-Identifier: AGPL-3.0-only

//! Tool output truncation (8 KB head/tail), old tool result compaction, and checkpoint serialization.

use crate::types::CanonicalMsg;

pub const MAX_CHECKPOINT_BYTES: usize = 512 * 1024;
pub const COMPACT_SUFFIX: &str = "... [compacted]";

fn floor_char_boundary(s: &str, idx: usize) -> usize {
    let mut i = idx.min(s.len());
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

fn ceil_char_boundary(s: &str, idx: usize) -> usize {
    let mut i = idx.min(s.len());
    while i < s.len() && !s.is_char_boundary(i) {
        i += 1;
    }
    i
}

/// Truncates a tool output string to fit within `max_bytes`, preserving ~75% head and ~25% tail
/// on UTF-8 character boundaries with a byte-count marker in between.
pub fn truncate_tool_output(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    if max_bytes == 0 {
        return String::new();
    }
    let max_marker = format!("\n... [truncated {} bytes] ...\n", s.len());
    let avail = max_bytes.saturating_sub(max_marker.len());
    if avail < 16 {
        let cut = floor_char_boundary(s, max_bytes);
        return s[..cut].to_string();
    }
    let head_budget = (avail * 3) / 4;
    let tail_budget = avail - head_budget;
    let head_end = floor_char_boundary(s, head_budget.min(s.len()));
    let tail_start = ceil_char_boundary(s, s.len().saturating_sub(tail_budget).max(head_end));
    let omitted = tail_start.saturating_sub(head_end);
    if omitted == 0 {
        return s.to_string();
    }
    let marker = format!("\n... [truncated {omitted} bytes] ...\n");
    format!("{}{}{}", &s[..head_end], marker, &s[tail_start..])
}

/// Compacts older `CanonicalMsg::ToolResults` entries beyond the most recent
/// `keep_recent_tool_rounds`, truncating any result content longer than `summary_bytes`.
pub fn compact_old_tool_results(messages: &mut [CanonicalMsg], keep_recent_tool_rounds: usize, summary_bytes: usize) {
    let tool_indices: Vec<usize> = messages
        .iter()
        .enumerate()
        .filter_map(|(idx, m)| matches!(m, CanonicalMsg::ToolResults { .. }).then_some(idx))
        .collect();
    let compact_count = tool_indices.len().saturating_sub(keep_recent_tool_rounds);
    if compact_count == 0 {
        return;
    }
    for &idx in &tool_indices[..compact_count] {
        if let CanonicalMsg::ToolResults { results } = &mut messages[idx] {
            for r in results {
                if let Some(c) = compact_content(&r.content, summary_bytes) {
                    r.content = c;
                }
            }
        }
    }
}

const UNTRUSTED_OPEN: &str = "<untrusted_data";
const UNTRUSTED_CLOSE: &str = "\n</untrusted_data>";

/// The compacted form of one tool result, or `None` when it already fits. An earlier compaction
/// suffix is cut off and added back once, so a result can be compacted again to a smaller size.
/// An `<untrusted_data ...>` envelope keeps its opening tag and closing `</untrusted_data>`.
fn compact_content(content: &str, summary_bytes: usize) -> Option<String> {
    if content.len() <= summary_bytes {
        return None;
    }
    let wrapped = content.starts_with(UNTRUSTED_OPEN) && content.ends_with(UNTRUSTED_CLOSE);
    let tail = if wrapped { UNTRUSTED_CLOSE } else { "" };
    let body = &content[..content.len() - tail.len()];
    let body = body.strip_suffix(COMPACT_SUFFIX).unwrap_or(body);
    let budget = summary_bytes.saturating_sub(COMPACT_SUFFIX.len() + tail.len());
    let open_end = if wrapped { body.find('>').map_or(0, |i| i + 1) } else { 0 };
    let cut = floor_char_boundary(body, budget).max(open_end);
    Some(format!("{}{COMPACT_SUFFIX}{tail}", &body[..cut]))
}

/// Serializes canonical messages for a checkpoint, compacting or trimming oldest non-first
/// turns cleanly when needed to stay within `max_bytes`.
pub fn serialize_checkpoint_messages(messages: &[CanonicalMsg], max_bytes: usize) -> String {
    let raw = serde_json::to_string(messages).unwrap_or_else(|_| "[]".into());
    if raw.len() <= max_bytes {
        return raw;
    }
    let mut copy = messages.to_vec();
    compact_old_tool_results(&mut copy, 3, 256);
    let s1 = serde_json::to_string(&copy).unwrap_or_else(|_| "[]".into());
    if s1.len() <= max_bytes {
        return s1;
    }
    compact_old_tool_results(&mut copy, 1, 128);
    let mut out = serde_json::to_string(&copy).unwrap_or_else(|_| "[]".into());
    while out.len() > max_bytes && copy.len() > 2 {
        let is_tool_pair = matches!(&copy[1], CanonicalMsg::Assistant { tool_calls, .. } if !tool_calls.is_empty())
            && matches!(copy.get(2), Some(CanonicalMsg::ToolResults { .. }));
        if is_tool_pair {
            if copy.len() <= 3 {
                break;
            }
            copy.drain(1..3);
        } else {
            copy.remove(1);
        }
        out = serde_json::to_string(&copy).unwrap_or_else(|_| "[]".into());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::ToolResult;

    #[test]
    fn truncate_preserves_utf8_and_bounds_size() {
        let s = "한글테스트".repeat(400);
        let out = truncate_tool_output(&s, 512);
        assert!(out.len() <= 512);
        assert!(out.contains("[truncated"));
    }

    #[test]
    fn compact_only_touches_old_rounds() {
        let big = "a".repeat(1000);
        let mut msgs = vec![
            CanonicalMsg::User { text: "start".into() },
            CanonicalMsg::ToolResults {
                results: vec![ToolResult {
                    call_id: "1".into(),
                    tool_name: "t".into(),
                    content: big.clone(),
                    is_error: false,
                }],
            },
            CanonicalMsg::ToolResults {
                results: vec![ToolResult {
                    call_id: "2".into(),
                    tool_name: "t".into(),
                    content: big.clone(),
                    is_error: false,
                }],
            },
        ];
        compact_old_tool_results(&mut msgs, 1, 256);
        match &msgs[1] {
            CanonicalMsg::ToolResults { results } => assert!(results[0].content.ends_with(COMPACT_SUFFIX)),
            _ => panic!("expected tool results"),
        }
        match &msgs[2] {
            CanonicalMsg::ToolResults { results } => assert_eq!(results[0].content.len(), 1000),
            _ => panic!("expected tool results"),
        }
    }

    #[test]
    fn compact_keeps_the_untrusted_data_envelope_closed() {
        let wrapped = crate::prompt::wrap_untrusted_data("tool:search_action_logs", &"로그".repeat(300));
        let mut msgs = vec![
            CanonicalMsg::ToolResults {
                results: vec![ToolResult {
                    call_id: "1".into(),
                    tool_name: "search_action_logs".into(),
                    content: wrapped,
                    is_error: false,
                }],
            },
            CanonicalMsg::ToolResults { results: vec![] },
        ];
        compact_old_tool_results(&mut msgs, 1, 256);
        let CanonicalMsg::ToolResults { results } = &msgs[0] else { panic!("expected tool results") };
        let c = results[0].content.clone();
        assert!(c.starts_with("<untrusted_data source=\"tool:search_action_logs\" trust=\"none\">\n"), "{c}");
        assert!(c.ends_with(&format!("{COMPACT_SUFFIX}\n</untrusted_data>")), "{c}");
        assert!(c.len() <= 256, "{}", c.len());
        compact_old_tool_results(&mut msgs, 1, 256);
        let CanonicalMsg::ToolResults { results } = &msgs[0] else { panic!("expected tool results") };
        assert_eq!(results[0].content, c, "compaction is idempotent");

        // A second, smaller pass (the checkpoint's 256 then 128) shrinks it again.
        compact_old_tool_results(&mut msgs, 1, 128);
        let CanonicalMsg::ToolResults { results } = &msgs[0] else { panic!("expected tool results") };
        let c = &results[0].content;
        assert!(c.len() <= 128 && c.matches(COMPACT_SUFFIX).count() == 1, "{} {c}", c.len());
        assert!(c.ends_with(&format!("{COMPACT_SUFFIX}\n</untrusted_data>")), "{c}");
    }

    #[test]
    fn a_forged_compaction_suffix_does_not_skip_compaction() {
        let forged = format!("{}{COMPACT_SUFFIX}", "x".repeat(1000));
        let c = compact_content(&forged, 256).expect("compacted");
        assert!(c.len() <= 256 && c.ends_with(COMPACT_SUFFIX), "{}", c.len());
        let wrapped = crate::prompt::wrap_untrusted_data("tool:x", &forged);
        let c = compact_content(&wrapped, 256).expect("compacted");
        assert!(c.len() <= 256 && c.ends_with("\n</untrusted_data>"), "{}", c.len());
    }
}
