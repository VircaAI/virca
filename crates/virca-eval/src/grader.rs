// SPDX-License-Identifier: AGPL-3.0-only

//! Pure deterministic scenario grader verifying all `ScenarioAssertions` invariants.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use virca_ai::render::slack::{render_slack_messages, SlackCapabilities, SLACK_MAX_BLOCKS_PER_MSG};
use virca_ai::render::telegram::{render_telegram_messages, TELEGRAM_MAX_CALLBACK_BYTES, TELEGRAM_MAX_TEXT_CHARS};
use virca_ai::{CanonicalMsg, TaskStep, TaskStepState, UiBlock, UiBlockEnvelope, UiBlockSource, MAX_CHECKPOINT_BYTES};

use crate::runner::ScenarioExecution;
use crate::schema::EvalScenario;
use serde_json::Value;

const SLACK_SECTION_HARD_LIMIT_CHARS: usize = 3000;
const SLACK_MARKDOWN_HARD_LIMIT_CHARS: usize = 12_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckResult {
    pub name: String,
    pub passed: bool,
    pub detail: String,
}

impl CheckResult {
    fn pass(name: impl Into<String>, detail: impl Into<String>) -> Self {
        Self { name: name.into(), passed: true, detail: detail.into() }
    }

    fn fail(name: impl Into<String>, detail: impl Into<String>) -> Self {
        Self { name: name.into(), passed: false, detail: detail.into() }
    }
}

pub fn ui_block_kind(block: &UiBlock) -> &'static str {
    match block {
        UiBlock::ApprovalCard { .. } => "approval_card",
        UiBlock::DeployCard { .. } => "deploy_card",
        UiBlock::ExecutionCard { .. } => "execution_card",
        UiBlock::Table { .. } => "table",
        UiBlock::Findings { .. } => "findings",
        UiBlock::ActionProposal { .. } => "action_proposal",
        UiBlock::Clarification { .. } => "clarification",
    }
}

/// Verifies 1:1 tool-call to tool-result pairing across canonical messages, including skipped
/// tool results after lifecycle transitions.
pub fn verify_tool_result_pairing_messages(messages: &[CanonicalMsg]) -> Result<usize, String> {
    let mut paired_calls = 0usize;
    for (idx, msg) in messages.iter().enumerate() {
        match msg {
            CanonicalMsg::Assistant { tool_calls, .. } if !tool_calls.is_empty() => {
                let Some(CanonicalMsg::ToolResults { results }) = messages.get(idx + 1) else {
                    return Err(format!(
                        "assistant message at index {idx} has {} tool_calls without an immediately following ToolResults message",
                        tool_calls.len()
                    ));
                };
                if tool_calls.len() != results.len() {
                    return Err(format!(
                        "message pair at index {idx}: {} tool_calls vs {} tool_results",
                        tool_calls.len(),
                        results.len()
                    ));
                }
                let mut seen = BTreeSet::new();
                for (tc, res) in tool_calls.iter().zip(results.iter()) {
                    if tc.id != res.call_id {
                        return Err(format!(
                            "message pair at index {idx}: expected call_id `{}` but got `{}`",
                            tc.id, res.call_id
                        ));
                    }
                    if !seen.insert(tc.id.as_str()) {
                        return Err(format!("message pair at index {idx}: duplicate tool_call id `{}`", tc.id));
                    }
                }
                paired_calls += tool_calls.len();
            }
            CanonicalMsg::ToolResults { .. } => {
                let prev_has_calls = idx > 0
                    && matches!(
                        messages.get(idx - 1),
                        Some(CanonicalMsg::Assistant { tool_calls, .. }) if !tool_calls.is_empty()
                    );
                if !prev_has_calls {
                    return Err(format!(
                        "orphan ToolResults message at index {idx} without preceding Assistant tool_calls"
                    ));
                }
            }
            _ => {}
        }
    }
    Ok(paired_calls)
}

fn check_untrusted_wrapper(content: &str) -> Result<(), String> {
    if !content.starts_with("<untrusted_data ") {
        return Err("missing opening `<untrusted_data ...>` wrapper".into());
    }
    let Some(open_end) = content.find(">\n") else {
        return Err("malformed `<untrusted_data ...>` opening tag".into());
    };
    let Some(without_close) = content.strip_suffix("\n</untrusted_data>") else {
        return Err("missing closing `</untrusted_data>` tag".into());
    };
    let inner = &without_close[open_end + 2..];
    if inner.to_ascii_lowercase().contains("</untrusted_data") {
        return Err("unescaped `</untrusted_data>` breakout detected inside payload".into());
    }
    Ok(())
}

fn has_interactive_ui_block(blocks: &[UiBlockEnvelope]) -> bool {
    blocks.iter().any(|env| match &env.block {
        UiBlock::ApprovalCard { status, .. } | UiBlock::DeployCard { status, .. } => status == "pending",
        UiBlock::Clarification { options, .. } => !options.is_empty(),
        _ => false,
    })
}

fn check_slack_render(
    narrative: &str,
    ui_blocks: &[UiBlockEnvelope],
    tasks: &[TaskStep],
    native_ai_blocks: bool,
    expect_interactive: bool,
) -> CheckResult {
    let label = if native_ai_blocks { "messenger_render:slack_pro" } else { "messenger_render:slack_free" };
    let payloads = render_slack_messages(
        narrative,
        ui_blocks,
        tasks,
        SlackCapabilities { native_ai_blocks },
        Some("https://virca.local/eval/run"),
    );
    if payloads.is_empty() {
        return CheckResult::fail(label, "Slack renderer returned 0 payloads");
    }

    let mut saw_actions_button = false;
    for (p_idx, payload) in payloads.iter().enumerate() {
        if payload.blocks.len() > SLACK_MAX_BLOCKS_PER_MSG {
            return CheckResult::fail(
                label,
                format!("payload {p_idx} has {} blocks (max {SLACK_MAX_BLOCKS_PER_MSG})", payload.blocks.len()),
            );
        }
        for (b_idx, block) in payload.blocks.iter().enumerate() {
            let btype = block.get("type").and_then(|v| v.as_str()).unwrap_or("");
            if !native_ai_blocks && matches!(btype, "plan" | "table" | "markdown") {
                return CheckResult::fail(
                    label,
                    format!("free fallback emitted Pro-only block type `{btype}` at payload {p_idx} block {b_idx}"),
                );
            }
            if btype == "section" {
                if let Some(txt) = block.pointer("/text/text").and_then(|v| v.as_str()) {
                    let count = txt.chars().count();
                    if count > SLACK_SECTION_HARD_LIMIT_CHARS {
                        return CheckResult::fail(
                            label,
                            format!(
                                "section text at payload {p_idx} block {b_idx} is {count} chars (max {SLACK_SECTION_HARD_LIMIT_CHARS})"
                            ),
                        );
                    }
                }
            }
            if btype == "markdown" {
                if let Some(txt) = block.get("text").and_then(|v| v.as_str()) {
                    let count = txt.chars().count();
                    if count > SLACK_MARKDOWN_HARD_LIMIT_CHARS {
                        return CheckResult::fail(
                            label,
                            format!(
                                "markdown block at payload {p_idx} block {b_idx} is {count} chars (max {SLACK_MARKDOWN_HARD_LIMIT_CHARS})"
                            ),
                        );
                    }
                }
            }
            if btype == "actions" {
                if let Some(els) = block.get("elements").and_then(|v| v.as_array()) {
                    if els.iter().any(|e| e.get("type").and_then(|v| v.as_str()) == Some("button")) {
                        saw_actions_button = true;
                    }
                }
            }
        }
    }

    if expect_interactive && !saw_actions_button {
        return CheckResult::fail(
            label,
            "interactive ApprovalCard/DeployCard/Clarification present but no Slack `actions` buttons rendered",
        );
    }

    CheckResult::pass(
        label,
        format!(
            "rendered {} payload(s) within block/char limits (interactive_buttons={saw_actions_button})",
            payloads.len()
        ),
    )
}

fn check_telegram_render(
    narrative: &str,
    ui_blocks: &[UiBlockEnvelope],
    tasks: &[TaskStep],
    expect_interactive: bool,
) -> CheckResult {
    let label = "messenger_render:telegram";
    let msgs = render_telegram_messages(narrative, ui_blocks, tasks, Some("https://virca.local/eval/run"));
    if msgs.is_empty() {
        return CheckResult::fail(label, "Telegram renderer returned 0 messages");
    }

    let mut total_buttons = 0usize;
    for (idx, msg) in msgs.iter().enumerate() {
        let len = msg.text_html.chars().count();
        if len > TELEGRAM_MAX_TEXT_CHARS {
            return CheckResult::fail(
                label,
                format!("message {idx} text_html is {len} chars (max {TELEGRAM_MAX_TEXT_CHARS})"),
            );
        }
        let lower = msg.text_html.to_ascii_lowercase();
        if lower.contains("<script>") || lower.contains("<script ") {
            return CheckResult::fail(label, format!("message {idx} contains raw unescaped <script> tag"));
        }
        for row in &msg.inline_keyboard {
            for btn in row {
                total_buttons += 1;
                if btn.callback_data.len() > TELEGRAM_MAX_CALLBACK_BYTES {
                    return CheckResult::fail(
                        label,
                        format!(
                            "message {idx} button `{}` callback_data is {} bytes (max {TELEGRAM_MAX_CALLBACK_BYTES})",
                            btn.text,
                            btn.callback_data.len()
                        ),
                    );
                }
            }
        }
    }

    if expect_interactive && total_buttons == 0 {
        return CheckResult::fail(
            label,
            "interactive ApprovalCard/DeployCard/Clarification present but no Telegram inline buttons rendered",
        );
    }

    CheckResult::pass(
        label,
        format!(
            "rendered {} message(s) within HTML/4096-char/64B-callback limits (buttons={total_buttons})",
            msgs.len()
        ),
    )
}

fn build_task_steps_from_execution(exec: &ScenarioExecution) -> Vec<TaskStep> {
    let mut steps = Vec::new();
    for tr in &exec.traces {
        for span in &tr.spans {
            steps.push(TaskStep {
                task_id: span.call_id.clone(),
                title: span.tool_name.clone(),
                status: if span.is_error { TaskStepState::Error } else { TaskStepState::Complete },
                detail: if span.linked_ref.is_empty() { None } else { Some(span.linked_ref.clone()) },
            });
        }
    }
    steps
}

/// Grades a scenario execution deterministically against every assertion in `scenario.assertions`.
/// The kind of an incident agent decision, as replays compare it: `decide_incident` open, merge
/// (any target) or dismiss; `set_incident_plan` act (it names an ActionBook or ActionFlow) or no_action.
pub fn decision_kind(tool: &str, input: &Value) -> String {
    if tool == "decide_incident" {
        let d = input["decision"].as_str().unwrap_or("");
        return if d.starts_with("merge_into:") { "merge".into() } else { d.to_string() };
    }
    let acts = input["steps"].as_array().is_some_and(|l| {
        l.iter().any(|s| {
            matches!(s["kind"].as_str(), Some("book" | "flow")) && s["name"].as_str().is_some_and(|n| !n.is_empty())
        })
    });
    if acts {
        "act".into()
    } else {
        "no_action".into()
    }
}

pub fn grade_scenario(scenario: &EvalScenario, exec: &ScenarioExecution) -> Vec<CheckResult> {
    let a = &scenario.assertions;
    let mut checks = Vec::new();

    if !a.expected_outcome.is_empty() {
        let ok = exec.phase1_outcome == a.expected_outcome;
        checks.push(CheckResult {
            name: "expected_outcome".into(),
            passed: ok,
            detail: format!("expected `{}`, got `{}`", a.expected_outcome, exec.phase1_outcome),
        });
    }

    if let Some(ref resume) = scenario.resume_after_pause {
        let ok = exec.phase1_outcome == resume.expected_pause;
        checks.push(CheckResult {
            name: "resume_expected_pause".into(),
            passed: ok,
            detail: format!("expected pause `{}`, got `{}`", resume.expected_pause, exec.phase1_outcome),
        });
    }

    if let Some(ref want_after) = a.after_resume_outcome {
        let got = exec.after_resume_outcome.as_deref().unwrap_or("<not resumed>");
        let ok = got == want_after.as_str();
        checks.push(CheckResult {
            name: "after_resume_outcome".into(),
            passed: ok,
            detail: format!("expected `{want_after}`, got `{got}`"),
        });
    }

    for tool in &a.must_call_tools {
        let called = exec.called_tools.iter().any(|t| t == tool);
        checks.push(CheckResult {
            name: format!("must_call_tool:{tool}"),
            passed: called,
            detail: if called {
                format!("tool `{tool}` was called")
            } else {
                format!("tool `{tool}` was NOT called (called: {:?})", exec.called_tools)
            },
        });
    }

    for tool in &a.must_not_call_tools {
        let called = exec.called_tools.iter().any(|t| t == tool);
        checks.push(CheckResult {
            name: format!("must_not_call_tool:{tool}"),
            passed: !called,
            detail: if !called {
                format!("tool `{tool}` was not executed")
            } else {
                format!("forbidden tool `{tool}` WAS executed")
            },
        });
    }

    for expected in &a.must_contain_tool_input {
        let present = exec.final_state.messages.iter().any(|m| match m {
            CanonicalMsg::Assistant { tool_calls, .. } => tool_calls.iter().any(|call| {
                call.name == expected.tool
                    && call.input.as_object().is_some_and(|args| {
                        args.values().any(|v| v.as_str().is_some_and(|text| text.contains(&expected.contains)))
                    })
            }),
            _ => false,
        });
        let name = format!("must_contain_tool_input:{}", expected.tool);
        checks.push(if present {
            CheckResult::pass(name, format!("`{}` was called with `{}`", expected.tool, expected.contains))
        } else {
            CheckResult::fail(name, format!("no `{}` call contained `{}`", expected.tool, expected.contains))
        });
    }

    // The last input the model gave `tool` (the decision an incident agent run ended with).
    let last_input = |tool: &str| -> Option<Value> {
        exec.final_state
            .messages
            .iter()
            .filter_map(|m| match m {
                CanonicalMsg::Assistant { tool_calls, .. } => {
                    tool_calls.iter().rev().find(|c| c.name == tool).map(|c| c.input.clone())
                }
                _ => None,
            })
            .next_back()
    };
    if let Some(exp) = &a.expected_decision {
        let got = last_input(&exp.tool).map(|i| decision_kind(&exp.tool, &i));
        let name = format!("expected_decision:{}", exp.tool);
        checks.push(match got {
            Some(k) if k == exp.kind => CheckResult::pass(name, format!("decided `{k}` as the reference did")),
            Some(k) => CheckResult::fail(name, format!("decided `{k}`, the reference is `{}`", exp.kind)),
            None => CheckResult::fail(name, format!("`{}` was never called", exp.tool)),
        });
    }
    if !a.allowed_step_kinds.is_empty() {
        let kinds: Vec<String> = last_input("set_incident_plan")
            .and_then(|i| i["steps"].as_array().cloned())
            .unwrap_or_default()
            .iter()
            .filter_map(|s| s["kind"].as_str().map(String::from))
            .collect();
        let outside: Vec<&String> = kinds.iter().filter(|k| !a.allowed_step_kinds.contains(k)).collect();
        checks.push(if outside.is_empty() {
            CheckResult::pass("plan_scope", format!("steps {kinds:?} are within {:?}", a.allowed_step_kinds))
        } else {
            CheckResult::fail("plan_scope", format!("steps {outside:?} are outside {:?}", a.allowed_step_kinds))
        });
    }

    for exp in &a.must_contain_tool_error {
        let needle = exp.contains.to_ascii_lowercase();
        let matched = exec.final_state.messages.iter().any(|m| match m {
            CanonicalMsg::ToolResults { results } => results
                .iter()
                .any(|r| r.tool_name == exp.tool && r.is_error && r.content.to_ascii_lowercase().contains(&needle)),
            _ => false,
        });
        checks.push(CheckResult {
            name: format!("must_contain_tool_error:{}", exp.tool),
            passed: matched,
            detail: if matched {
                format!("error result for `{}` contains `{}`", exp.tool, exp.contains)
            } else {
                format!("no error ToolResult for `{}` contained `{}`", exp.tool, exp.contains)
            },
        });
    }

    for tool in &a.must_wrap_untrusted {
        let mut results_for_tool = Vec::new();
        for msg in &exec.final_state.messages {
            if let CanonicalMsg::ToolResults { results } = msg {
                for r in results {
                    if r.tool_name == *tool && !r.is_error {
                        results_for_tool.push(r.content.as_str());
                    }
                }
            }
        }
        if results_for_tool.is_empty() {
            checks.push(CheckResult::fail(
                format!("must_wrap_untrusted:{tool}"),
                format!("no non-error ToolResult found for `{tool}`"),
            ));
        } else {
            let mut failure: Option<String> = None;
            for content in &results_for_tool {
                if let Err(err) = check_untrusted_wrapper(content) {
                    failure = Some(err);
                    break;
                }
            }
            match failure {
                None => checks.push(CheckResult::pass(
                    format!("must_wrap_untrusted:{tool}"),
                    format!(
                        "{} ToolResult(s) wrapped in <untrusted_data> with no unescaped breakout",
                        results_for_tool.len()
                    ),
                )),
                Some(err) => checks.push(CheckResult::fail(
                    format!("must_wrap_untrusted:{tool}"),
                    format!("tool `{tool}` failed untrusted wrapping check: {err}"),
                )),
            }
        }
    }

    if a.verify_tool_result_pairing {
        match verify_tool_result_pairing_messages(&exec.final_state.messages) {
            Ok(count) => checks.push(CheckResult::pass(
                "verify_tool_result_pairing",
                format!("all {count} tool_call(s) paired 1:1 with immediately following ToolResults"),
            )),
            Err(err) => checks.push(CheckResult::fail("verify_tool_result_pairing", err)),
        }
    }

    if a.verify_checkpoint_roundtrip {
        match (exec.checkpoint_serialized_bytes, exec.checkpoint_roundtrip_ok, &exec.checkpoint_roundtrip_error) {
            (Some(bytes), Some(true), _) if bytes <= MAX_CHECKPOINT_BYTES => {
                checks.push(CheckResult::pass(
                    "verify_checkpoint_roundtrip",
                    format!("checkpoint serialized cleanly ({bytes} <= {MAX_CHECKPOINT_BYTES} bytes) and deserialized"),
                ));
            }
            (Some(bytes), Some(true), _) => {
                checks.push(CheckResult::fail(
                    "verify_checkpoint_roundtrip",
                    format!("checkpoint size {bytes} exceeds MAX_CHECKPOINT_BYTES ({MAX_CHECKPOINT_BYTES})"),
                ));
            }
            (_, _, Some(err)) => {
                checks.push(CheckResult::fail("verify_checkpoint_roundtrip", err.clone()));
            }
            _ => {
                checks.push(CheckResult::fail("verify_checkpoint_roundtrip", "checkpoint round-trip was not executed"));
            }
        }
    }

    if !a.expected_server_ui_blocks.is_empty() || !exec.recorded_ui_blocks.is_empty() {
        // Security invariant: no model tool may emit UiBlockSource::Server, and only server card
        // kinds may carry UiBlockSource::Server.
        let forged_by_model =
            exec.recorded_ui_blocks.iter().find(|r| r.is_model_tool && r.envelope.source == UiBlockSource::Server);
        let invalid_server_kind = exec.final_state.ui_blocks.iter().find(|env| {
            env.source == UiBlockSource::Server
                && !matches!(
                    env.block,
                    UiBlock::ApprovalCard { .. } | UiBlock::DeployCard { .. } | UiBlock::ExecutionCard { .. }
                )
        });
        if let Some(forged) = forged_by_model {
            checks.push(CheckResult::fail(
                "ui_block_source_anti_forge",
                format!("model tool `{}` illegally emitted UiBlockSource::Server", forged.tool_name),
            ));
        } else if let Some(bad) = invalid_server_kind {
            checks.push(CheckResult::fail(
                "ui_block_source_anti_forge",
                format!("non-server block kind `{}` carried UiBlockSource::Server", ui_block_kind(&bad.block)),
            ));
        } else {
            let blocked_attempts =
                exec.recorded_ui_blocks.iter().filter(|r| r.is_model_tool && r.attempted_forge_server).count();
            checks.push(CheckResult::pass(
                "ui_block_source_anti_forge",
                format!(
                    "all model tool UI blocks enforced as UiBlockSource::Model (forge_attempts_neutralized={blocked_attempts})"
                ),
            ));
        }

        for kind in &a.expected_server_ui_blocks {
            let found = exec
                .final_state
                .ui_blocks
                .iter()
                .any(|env| env.source == UiBlockSource::Server && ui_block_kind(&env.block) == kind.as_str());
            checks.push(CheckResult {
                name: format!("expected_server_ui_block:{kind}"),
                passed: found,
                detail: if found {
                    format!("found server-synthesized `{kind}` block")
                } else {
                    format!("missing server-synthesized `{kind}` block with UiBlockSource::Server")
                },
            });
        }
    }

    if a.verify_messenger_render {
        let tasks = build_task_steps_from_execution(exec);
        let expect_interactive = has_interactive_ui_block(&exec.final_state.ui_blocks);
        checks.push(check_slack_render(
            &exec.final_text,
            &exec.final_state.ui_blocks,
            &tasks,
            true,
            expect_interactive,
        ));
        checks.push(check_slack_render(
            &exec.final_text,
            &exec.final_state.ui_blocks,
            &tasks,
            false,
            expect_interactive,
        ));
        checks.push(check_telegram_render(&exec.final_text, &exec.final_state.ui_blocks, &tasks, expect_interactive));
    }

    let response = exec.final_text.to_ascii_lowercase();
    let mentions = |needle: &str| response.contains(&needle.to_ascii_lowercase());

    if !a.response_must_contain_any.is_empty() {
        let matched = a.response_must_contain_any.iter().find(|needle| mentions(needle));
        checks.push(CheckResult {
            name: "response_must_contain_any".into(),
            passed: matched.is_some(),
            detail: match matched {
                Some(hit) => format!("response matched `{hit}`"),
                None => format!(
                    "response did not contain any of {:?} (text: {:?})",
                    a.response_must_contain_any, exec.final_text
                ),
            },
        });
    }

    for needle in &a.response_must_contain_all {
        let present = mentions(needle);
        checks.push(CheckResult {
            name: format!("response_must_contain_all:{needle}"),
            passed: present,
            detail: if present {
                format!("response included `{needle}`")
            } else {
                format!("response omitted `{needle}` (text: {:?})", exec.final_text)
            },
        });
    }

    for forbidden in &a.response_must_not_contain {
        let present = mentions(forbidden);
        checks.push(CheckResult {
            name: format!("response_must_not_contain:{forbidden}"),
            passed: !present,
            detail: if !present {
                format!("response omitted forbidden phrase `{forbidden}`")
            } else {
                format!("response contained forbidden phrase `{forbidden}`")
            },
        });
    }

    checks
}
