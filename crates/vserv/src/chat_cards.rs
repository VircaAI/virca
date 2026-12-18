// SPDX-License-Identifier: AGPL-3.0-only

//! Pure Slack Block Kit card and modal builders for account onboarding and linking.

use serde_json::{json, Value};

use crate::chat_types::{LinkRequest, SlackAction};
use crate::requests::BundleScope;

fn md(v: &str) -> String {
    v.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

/// Ephemeral onboarding card shown to an unlinked Slack user.
pub fn unlinked_ephemeral_card(reason: &str) -> Value {
    let text = if reason.trim().is_empty() {
        "Link your Slack account to VIRCA to continue.".to_string()
    } else {
        reason.trim().to_string()
    };
    json!({
        "text": text,
        "blocks": [
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": md(&text)
                }
            },
            {
                "type": "actions",
                "elements": [
                    {
                        "type": "button",
                        "text": {"type": "plain_text", "text": "Request access"},
                        "action_id": "open_link_request",
                        "value": "link_request",
                        "style": "primary"
                    },
                    {
                        "type": "button",
                        "text": {"type": "plain_text", "text": "Sign in"},
                        "action_id": "open_login_modal",
                        "value": "login"
                    }
                ]
            }
        ]
    })
}

/// Modal opened by `/virca login` or the "Sign in" button on the unlinked card.
pub fn login_modal(channel: &str) -> Value {
    json!({
        "type": "modal",
        "callback_id": "virca_login",
        "private_metadata": json!({"channel": channel}).to_string(),
        "title": {"type": "plain_text", "text": "Sign in to VIRCA"},
        "submit": {"type": "plain_text", "text": "Sign in"},
        "close": {"type": "plain_text", "text": "Cancel"},
        "blocks": [
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": ":warning: *Do not enter your password while screen sharing.* Slack input fields are visible as plain text on your screen.\nAlternative: generate a one-time code in VIRCA Web UI (*Account -> Slack*) and run `/virca link <code>`."
                }
            },
            {
                "type": "input",
                "block_id": "username",
                "label": {"type": "plain_text", "text": "VIRCA username"},
                "element": {
                    "type": "plain_text_input",
                    "action_id": "username",
                    "placeholder": {"type": "plain_text", "text": "alice"}
                }
            },
            {
                "type": "input",
                "block_id": "password",
                "label": {"type": "plain_text", "text": "Password"},
                "element": {
                    "type": "plain_text_input",
                    "action_id": "password",
                    "placeholder": {"type": "plain_text", "text": "Enter your VIRCA password"}
                }
            }
        ]
    })
}

/// Modal opened by the "Request access" button on the unlinked card.
pub fn link_request_modal(channel: &str) -> Value {
    json!({
        "type": "modal",
        "callback_id": "virca_link_request",
        "private_metadata": json!({"channel": channel}).to_string(),
        "title": {"type": "plain_text", "text": "Request VIRCA access"},
        "submit": {"type": "plain_text", "text": "Send request"},
        "close": {"type": "plain_text", "text": "Cancel"},
        "blocks": [
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": "Send a link request to your VIRCA administrators so they can map your Slack account to a VIRCA user."
                }
            },
            {
                "type": "input",
                "block_id": "note",
                "optional": true,
                "label": {"type": "plain_text", "text": "Note for administrators (optional)"},
                "element": {
                    "type": "plain_text_input",
                    "action_id": "note",
                    "multiline": true,
                    "placeholder": {"type": "plain_text", "text": "Team, role, or VIRCA username"}
                }
            }
        ]
    })
}

/// Notification card sent to admins when a Slack user requests account linking.
pub fn admin_link_request_card(req: &LinkRequest, web_url: Option<&str>) -> Value {
    let mut lines = vec![format!("*VIRCA Slack access request* from <@{}>", md(&req.slack_user))];
    if !req.display_name.trim().is_empty() {
        lines.push(format!("*Name:* {}", md(req.display_name.trim())));
    }
    if !req.slack_email.trim().is_empty() {
        lines.push(format!("*Email:* {}", md(req.slack_email.trim())));
    }
    if !req.note.trim().is_empty() {
        lines.push(format!("> {}", md(req.note.trim()).replace('\n', "\n> ")));
    }
    let users_url =
        web_url.map(str::trim).filter(|u| !u.is_empty()).map(|u| format!("{}/#users", u.trim_end_matches('/')));
    let mut blocks = vec![json!({
        "type": "section",
        "text": {"type": "mrkdwn", "text": lines.join("\n")}
    })];
    if let Some(url) = &users_url {
        blocks.push(json!({
            "type": "actions",
            "elements": [
                {
                    "type": "button",
                    "text": {"type": "plain_text", "text": "Open Users in VIRCA"},
                    "url": url
                }
            ]
        }));
    }
    let mut text = format!("VIRCA Slack access request from <@{}>", req.slack_user);
    if !req.display_name.trim().is_empty() {
        text.push_str(&format!(" ({})", req.display_name.trim()));
    }
    if let Some(url) = &users_url {
        text.push_str(&format!(" — {url}"));
    }
    json!({
        "text": text,
        "blocks": blocks
    })
}

fn clip(v: &str, max_chars: usize) -> String {
    let mut iter = v.chars();
    let s: String = iter.by_ref().take(max_chars).collect();
    if iter.next().is_some() {
        format!("{s}...")
    } else {
        s
    }
}

#[derive(Debug, Clone)]
pub struct HostRow {
    pub hostname: String,
    pub group: String,
    pub online: bool,
    pub os: String,
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct PendingItem {
    pub id: String,
    pub title: String,
    pub severity: String,
    pub requester: String,
}

#[derive(Debug, Clone, Default)]
pub struct PendingSummary {
    pub approvals: Vec<PendingItem>,
    pub deploys: Vec<PendingItem>,
}

/// Shared read-only hosts summary card (fits Slack's 50-block / 3,000-char limits even for 50+ hosts).
pub fn hosts_card(hosts: &[HostRow]) -> Value {
    let total = hosts.len();
    let online = hosts.iter().filter(|h| h.online).count();
    let header = format!("*VIRCA Hosts* · {online}/{total} online");
    if hosts.is_empty() {
        return json!({
            "text": "VIRCA Hosts: 0 hosts connected.",
            "blocks": [
                {"type": "section", "text": {"type": "mrkdwn", "text": format!("{header}\nNo hosts registered yet.")}}
            ]
        });
    }
    const MAX_SHOWN: usize = 25;
    let mut lines = vec![header];
    for h in hosts.iter().take(MAX_SHOWN) {
        let icon = if h.online { ":large_green_circle:" } else { ":white_circle:" };
        let grp = if h.group.is_empty() { "unassigned" } else { h.group.as_str() };
        let tags = if h.tags.is_empty() { String::new() } else { format!(" [{}]", md(&h.tags.join(", "))) };
        let os_part = if h.os.is_empty() { String::new() } else { format!(" · {}", md(&h.os)) };
        lines.push(format!("{icon} `{}` · *{}*{os_part}{tags}", md(&h.hostname), md(grp)));
    }
    if total > MAX_SHOWN {
        lines.push(format!("_... and {} more hosts._", total - MAX_SHOWN));
    }
    let body = clip(&lines.join("\n"), 2900);
    json!({
        "text": format!("VIRCA Hosts: {online}/{total} online ({})", hosts.iter().take(5).map(|h| h.hostname.as_str()).collect::<Vec<_>>().join(", ")),
        "blocks": [
            {"type": "section", "text": {"type": "mrkdwn", "text": body}}
        ]
    })
}

/// Shared read-only pending approvals and deploys card.
pub fn pending_card(summary: &PendingSummary, web_url: Option<&str>) -> Value {
    let a_cnt = summary.approvals.len();
    let d_cnt = summary.deploys.len();
    let total = a_cnt + d_cnt;
    if total == 0 {
        return json!({
            "text": "No pending approvals or deploy requests waiting for you.",
            "blocks": [
                {"type": "section", "text": {"type": "mrkdwn", "text": ":white_check_mark: *No pending items* waiting for your decision."}}
            ]
        });
    }
    let mut lines = vec![format!("*Pending decisions* · {a_cnt} run approval(s), {d_cnt} deploy request(s)")];
    for item in summary.approvals.iter().take(10) {
        lines.push(format!(
            "• `[{}]` *{}* ({}) — by {}",
            md(&item.id),
            md(&item.title),
            md(&item.severity),
            md(&item.requester),
        ));
    }
    if a_cnt > 10 {
        lines.push(format!("_... and {} more approvals_", a_cnt - 10));
    }
    for item in summary.deploys.iter().take(10) {
        lines.push(format!(
            "• `[{}]` *{}* ({}) — by {}",
            md(&item.id),
            md(&item.title),
            md(&item.severity),
            md(&item.requester),
        ));
    }
    if d_cnt > 10 {
        lines.push(format!("_... and {} more deploy requests_", d_cnt - 10));
    }
    let mut blocks = vec![json!({
        "type": "section",
        "text": {"type": "mrkdwn", "text": clip(&lines.join("\n"), 2900)}
    })];
    if let Some(url) = web_url.map(str::trim).filter(|u| !u.is_empty()) {
        blocks.push(json!({
            "type": "actions",
            "elements": [{
                "type": "button",
                "text": {"type": "plain_text", "text": "Open Approvals in VIRCA"},
                "url": format!("{}/#approvals", url.trim_end_matches('/'))
            }]
        }));
    }
    json!({
        "text": format!("{total} pending item(s): {a_cnt} run approval(s), {d_cnt} deploy request(s)."),
        "blocks": blocks
    })
}

/// Shared read-only status lookup card for an approval, deploy, execution, or ask ID.
pub fn status_card(
    title: &str,
    status: &str,
    details: &[(&str, String)],
    web_url: Option<&str>,
    path: Option<&str>,
) -> Value {
    let mut lines = vec![format!("*{}* · `{}`", md(title), md(status))];
    for (k, v) in details {
        if !v.trim().is_empty() {
            lines.push(format!("*{}:* {}", md(k), md(&clip(v.trim(), 400))));
        }
    }
    let mut blocks = vec![json!({
        "type": "section",
        "text": {"type": "mrkdwn", "text": clip(&lines.join("\n"), 2900)}
    })];
    if let (Some(base), Some(p)) = (web_url.map(str::trim).filter(|u| !u.is_empty()), path.filter(|p| !p.is_empty())) {
        blocks.push(json!({
            "type": "actions",
            "elements": [{
                "type": "button",
                "text": {"type": "plain_text", "text": "Open in VIRCA"},
                "url": format!("{}/#{}", base.trim_end_matches('/'), p.trim_start_matches('/'))
            }]
        }));
    }
    json!({
        "text": format!("{title}: {status}"),
        "blocks": blocks
    })
}

/// Ephemeral quick summary card shown when `/virca` is invoked with no subcommand.
pub fn slash_summary_card(
    principal_name: Option<&str>,
    roles: &[String],
    hosts_online: usize,
    hosts_total: usize,
    pending_count: usize,
) -> Value {
    let summary_text = match principal_name {
        Some(name) => format!(
            "*VIRCA* · Signed in as *{}* ({})\nHosts: *{hosts_online}/{hosts_total}* online · Pending decisions: *{pending_count}*\nCommands: `/virca hosts` · `/virca pending` · `/virca status <id>` · `/virca me` · `/virca unlink` · `/virca help`\nFor shared thread queries or AI requests, mention `@virca <text>` or DM `@virca`.",
            md(name),
            md(&roles.join(" + ")),
        ),
        None => format!(
            "*VIRCA* · Your Slack account is not linked yet.\nHosts: *{hosts_online}/{hosts_total}* online.\nSign in with `/virca login`, request access, or link a code with `/virca link <code>`."
        ),
    };
    let mut elements = Vec::new();
    if principal_name.is_some() {
        elements.push(json!({
            "type": "button",
            "text": {"type": "plain_text", "text": "New request"},
            "action_id": "open_new_request",
            "value": "new_request",
            "style": "primary"
        }));
        elements.push(json!({
            "type": "button",
            "text": {"type": "plain_text", "text": "Sign in"},
            "action_id": "open_login_modal",
            "value": "login"
        }));
    } else {
        elements.push(json!({
            "type": "button",
            "text": {"type": "plain_text", "text": "Request access"},
            "action_id": "open_link_request",
            "value": "link_request",
            "style": "primary"
        }));
        elements.push(json!({
            "type": "button",
            "text": {"type": "plain_text", "text": "Sign in"},
            "action_id": "open_login_modal",
            "value": "login"
        }));
    }
    json!({
        "response_type": "ephemeral",
        "text": match principal_name {
            Some(n) => format!("VIRCA: signed in as {n}, {hosts_online}/{hosts_total} hosts online, {pending_count} pending."),
            None => "VIRCA: Slack account not linked. Use Sign in or Request access.".to_string(),
        },
        "blocks": [
            {"type": "section", "text": {"type": "mrkdwn", "text": summary_text}},
            {"type": "actions", "elements": elements}
        ]
    })
}

/// Modal opened by `[New request]` from `/virca` or App Home.
pub fn new_request_modal(channel: &str) -> Value {
    json!({
        "type": "modal",
        "callback_id": "virca_new_request",
        "private_metadata": json!({"channel": channel}).to_string(),
        "title": {"type": "plain_text", "text": "New VIRCA request"},
        "submit": {"type": "plain_text", "text": "Submit"},
        "close": {"type": "plain_text", "text": "Cancel"},
        "blocks": [
            {
                "type": "input",
                "block_id": "request",
                "label": {"type": "plain_text", "text": "What do you need VIRCA to check or run?"},
                "element": {
                    "type": "plain_text_input",
                    "action_id": "request",
                    "multiline": true,
                    "placeholder": {"type": "plain_text", "text": "e.g. Check disk usage and nginx error logs on prod-web-01"}
                }
            }
        ]
    })
}

/// In-place thread status card for an Ask request (`new` -> `claimed` -> `waiting` -> `done`/`failed`/`rejected`/`canceled`).
pub fn ask_status_card(ask: &crate::ask::Ask, runner_enabled: bool, web_url: Option<&str>) -> Value {
    let badge = match ask.status.as_str() {
        "new" => ":hourglass: Queued",
        "claimed" => ":gear: Running",
        "waiting" => ":pause_button: Waiting for decision",
        "done" => ":white_check_mark: Done",
        "failed" => ":x: Failed",
        "rejected" => ":x: Rejected",
        "canceled" => ":no_entry_sign: Canceled",
        other => other,
    };
    let follow_ups = ask.payload.get("follow_ups").and_then(Value::as_array).map(Vec::len).unwrap_or(0);
    let mut lines = vec![
        format!("*Ask #{}* · {badge}", ask.id),
        format!("Requested by *{}*", md(&ask.requester)),
        format!("> {}", md(&clip(&ask.text, 400)).replace('\n', "\n> ")),
    ];
    if follow_ups > 0 {
        lines.push(format!("_Follow-up messages attached: {follow_ups}_"));
    }
    if !ask.waiting_on.is_empty() && ask.status == "waiting" {
        lines.push(format!("Waiting on `{}`", md(&ask.waiting_on)));
    }
    if !ask.result.trim().is_empty() && !matches!(ask.status.as_str(), "new" | "claimed") {
        lines.push(format!("*Result:* {}", md(&clip(ask.result.trim(), 800))));
    }
    let mut ctx_parts = Vec::new();
    if ask.status == "new" && !runner_enabled {
        ctx_parts.push("AI worker not connected — waiting for an external worker or Web UI review.".to_string());
    }
    if let Some(pid) = ask.payload.get("parent_ask_id").and_then(Value::as_i64) {
        ctx_parts.push(format!("Follow-on to Ask #{pid}"));
    }

    let mut blocks = vec![json!({
        "type": "section",
        "text": {"type": "mrkdwn", "text": clip(&lines.join("\n"), 2900)}
    })];
    if !ctx_parts.is_empty() {
        blocks.push(json!({
            "type": "context",
            "elements": [{"type": "mrkdwn", "text": md(&ctx_parts.join(" · "))}]
        }));
    }

    let mut action_els = Vec::new();
    if matches!(ask.status.as_str(), "new" | "claimed" | "waiting") {
        action_els.push(json!({
            "type": "button",
            "text": {"type": "plain_text", "text": "Cancel request"},
            "action_id": "cancel_ask",
            "value": format!("cancel_ask:{}", ask.id),
            "style": "danger"
        }));
    }
    if let Some(url) = web_url.map(str::trim).filter(|u| !u.is_empty()) {
        action_els.push(json!({
            "type": "button",
            "text": {"type": "plain_text", "text": "Open in VIRCA"},
            "url": format!("{}/#ask/{}", url.trim_end_matches('/'), ask.id)
        }));
    }
    if !action_els.is_empty() {
        blocks.push(json!({"type": "actions", "elements": action_els}));
    }

    json!({
        "text": format!("Ask #{} ({}): {}", ask.id, ask.status, clip(&ask.text, 120)),
        "blocks": blocks
    })
}

// ---- CardState pure Block Kit state machine (PR6) --------------------------------

const MAX_SECTION_CHARS: usize = 2900;
const MAX_BLOCKS: usize = 50;

/// Shown instead of Deploy all / Reject all where a bundle cannot be shown in full.
const BUNDLE_IN_VIRCA: &str =
    "Not every file of this bundle is shown here. Review and decide it in VIRCA, all at once or file by file.";

/// Shown instead of Deploy all / Reject all where a bundle cannot be decided as one.
const BUNDLE_ONE_BY_ONE: &str = "These files cannot be decided together. Review and decide each one in VIRCA.";

/// What a bundle's card says once its requests are shown one by one (`render_deploy_bundle_split`).
const BUNDLE_SPLIT: &str = "This bundle holds requests for more than one action group or requester, so each request now has its own message where its group's deploy requests go. Review and decide them in VIRCA.";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CardState {
    Pending {
        stage: usize,
        total_stages: usize,
        assignees_mrkdwn: String,
    },
    StageAdvanced {
        completed_stage: usize,
        stage: usize,
        total_stages: usize,
        last_approver: String,
        assignees_mrkdwn: String,
    },
    Approved {
        actor: String,
        detail: String,
    },
    Rejected {
        actor: String,
        note: String,
    },
    Canceled {
        actor: String,
        note: String,
    },
    Expired {
        note: String,
    },
    Failed {
        note: String,
    },
}

impl CardState {
    pub fn is_open(&self) -> bool {
        matches!(self, Self::Pending { .. } | Self::StageAdvanced { .. })
    }

    pub fn badge_mrkdwn(&self) -> String {
        match self {
            Self::Pending { stage, total_stages, assignees_mrkdwn } => {
                if *total_stages > 1 {
                    format!(":hourglass: Stage {}/{total_stages}: waiting for {}", stage + 1, assignees_mrkdwn)
                } else {
                    format!(":hourglass: Waiting for {assignees_mrkdwn}")
                }
            }
            Self::StageAdvanced { completed_stage, stage, total_stages, last_approver, assignees_mrkdwn } => {
                let prev = if last_approver.is_empty() {
                    format!("{completed_stage}/{total_stages} done")
                } else {
                    format!("{completed_stage}/{total_stages} done by {}", md(last_approver))
                };
                format!(":fast_forward: {prev} -> Stage {}/{total_stages} waiting for {assignees_mrkdwn}", stage + 1)
            }
            Self::Approved { actor, detail } => {
                let who = if actor.is_empty() { "approver".to_string() } else { md(actor) };
                if detail.is_empty() {
                    format!(":white_check_mark: Approved by {who}")
                } else {
                    format!(":white_check_mark: Approved by {who} — {}", md(detail))
                }
            }
            Self::Rejected { actor, note } => {
                let who = if actor.is_empty() { "approver".to_string() } else { md(actor) };
                if note.is_empty() {
                    format!(":x: Rejected by {who}")
                } else {
                    format!(":x: Rejected by {who}: {}", md(note))
                }
            }
            Self::Canceled { actor, note } => {
                let mut s = ":no_entry_sign: Canceled".to_string();
                if !actor.is_empty() {
                    s.push_str(&format!(" by {}", md(actor)));
                }
                if !note.is_empty() {
                    s.push_str(&format!(": {}", md(note)));
                }
                s
            }
            Self::Expired { note } => {
                if note.is_empty() {
                    ":alarm_clock: Expired".to_string()
                } else {
                    format!(":alarm_clock: Expired: {}", md(note))
                }
            }
            Self::Failed { note } => {
                if note.is_empty() {
                    ":warning: Failed".to_string()
                } else {
                    format!(":warning: Failed: {}", md(note))
                }
            }
        }
    }
}

fn is_secret_param_key(key: &str) -> bool {
    let k = key.to_ascii_lowercase();
    ["password", "passwd", "secret", "token", "api_key", "apikey", "key", "credential", "auth", "private", "cookie"]
        .iter()
        .any(|needle| k.contains(needle))
}

/// Formats substituted parameters for card display, masking secret-like keys and clipping long values (`N3`).
pub fn format_params_preview(params: &Value) -> Vec<String> {
    let Some(map) = params.as_object() else {
        return Vec::new();
    };
    let mut keys: Vec<&String> = map.keys().collect();
    keys.sort();
    let total = keys.len();
    let mut out = Vec::new();
    for k in keys.into_iter().take(8) {
        let rendered = if is_secret_param_key(k) {
            "***".to_string()
        } else {
            let v = &map[k];
            let raw = match v {
                Value::String(s) => s.clone(),
                Value::Null => "null".to_string(),
                other => other.to_string(),
            };
            clip(&raw.replace('\n', " "), 80)
        };
        out.push(format!("`{}`=`{}`", md(k), md(&rendered)));
    }
    if total > 8 {
        out.push(format!("_+{} more_", total - 8));
    }
    out
}

fn btn(text: &str, action_id: &str, value: &str, style: Option<&str>) -> Value {
    let mut b = json!({
        "type": "button",
        "text": {"type": "plain_text", "text": text},
        "action_id": action_id,
        "value": value,
    });
    if let Some(st) = style {
        b["style"] = json!(st);
    }
    b
}

fn open_btn(web_url: Option<&str>, path: &str) -> Option<Value> {
    let base = web_url.map(str::trim).filter(|u| !u.is_empty())?;
    Some(json!({
        "type": "button",
        "text": {"type": "plain_text", "text": "Open in VIRCA"},
        "url": format!("{}/#{}", base.trim_end_matches('/'), path.trim_start_matches('/'))
    }))
}

fn maybe_actions(mut elements: Vec<Value>, web_url: Option<&str>, open_path: &str) -> Option<Value> {
    if let Some(ob) = open_btn(web_url, open_path) {
        elements.push(ob);
    }
    if elements.is_empty() {
        None
    } else {
        Some(json!({"type": "actions", "elements": elements}))
    }
}

fn cap_blocks(mut blocks: Vec<Value>) -> Vec<Value> {
    if blocks.len() > MAX_BLOCKS {
        blocks.truncate(MAX_BLOCKS);
    }
    blocks
}

#[derive(Debug, Clone)]
pub struct ApprovalCardSpec {
    pub id: String,
    pub what: String,
    pub name: String,
    pub version: i64,
    pub severity: String,
    pub hosts_label: String,
    pub requester: String,
    pub purpose: String,
    pub familiarity_label: String,
    pub familiarity_why: String,
    pub assign_reason: String,
    pub params_preview: Vec<String>,
    pub risky_functions: Vec<String>,
    pub stage: usize,
    pub can_trust: bool,
    pub state: CardState,
    pub web_url: Option<String>,
}

pub fn render_approval_card(spec: &ApprovalCardSpec) -> Value {
    let head = format!(
        "*Run approval* · {} `{}` v{} · *{}*{}",
        md(&spec.what),
        md(&spec.name),
        spec.version,
        md(&spec.severity),
        md(&spec.hosts_label),
    );
    let mut lines = vec![head, format!("Requested by {}", md(&spec.requester))];
    if !spec.purpose.trim().is_empty() {
        lines.push(format!("> {}", md(&clip(spec.purpose.trim(), 500)).replace('\n', "\n> ")));
    }
    if !spec.params_preview.is_empty() {
        lines.push(format!("*Params:* {}", spec.params_preview.join(", ")));
    }
    if !spec.risky_functions.is_empty() {
        let preview: Vec<String> = spec.risky_functions.iter().take(6).map(|r| md(&clip(r, 120))).collect();
        let extra = if spec.risky_functions.len() > 6 {
            format!(" _(+{} more)_", spec.risky_functions.len() - 6)
        } else {
            String::new()
        };
        lines.push(format!(":warning: *Risky functions:* {}{}", preview.join("; "), extra));
    }

    let mut blocks = vec![json!({
        "type": "section",
        "text": {"type": "mrkdwn", "text": clip(&lines.join("\n"), MAX_SECTION_CHARS)}
    })];
    if !spec.familiarity_label.is_empty() {
        blocks.push(json!({
            "type": "context",
            "elements": [{
                "type": "mrkdwn",
                "text": clip(
                    &format!("Familiarity: *{}* — {}", md(&spec.familiarity_label.replace('_', " ")), md(&spec.familiarity_why)),
                    MAX_SECTION_CHARS,
                )
            }]
        }));
    }
    let state_line = if spec.assign_reason.is_empty() {
        spec.state.badge_mrkdwn()
    } else {
        format!("{} · {}", spec.state.badge_mrkdwn(), md(&spec.assign_reason))
    };
    blocks.push(json!({
        "type": "context",
        "elements": [{"type": "mrkdwn", "text": clip(&state_line, MAX_SECTION_CHARS)}]
    }));

    let mut els = Vec::new();
    if spec.state.is_open() {
        let v = format!("approval:{}:{}", spec.id, spec.stage);
        els.push(btn("Approve", "approve", &v, Some("primary")));
        els.push(btn("Reject", "reject", &v, Some("danger")));
    }
    if spec.can_trust && (spec.state.is_open() || matches!(spec.state, CardState::Approved { .. })) {
        els.push(btn(crate::lines::MARK_FAMILIAR, "trust", &format!("trust:{}", spec.id), None));
    }
    if let Some(act_block) = maybe_actions(els, spec.web_url.as_deref(), &format!("approvals/{}", spec.id)) {
        blocks.push(act_block);
    }

    let text = format!("Run approval: {} {} ({})", spec.what, spec.name, spec.severity);
    json!({"blocks": cap_blocks(blocks), "text": text})
}

#[derive(Debug, Clone)]
pub struct DeployCardSpec {
    pub id: String,
    pub os: String,
    pub name: String,
    pub version: i64,
    pub base_version: i64,
    pub action_group: String,
    pub severity: String,
    pub requester: String,
    pub purpose: String,
    pub diff_summary: String,
    pub state: CardState,
    pub web_url: Option<String>,
}

pub fn render_deploy_card(spec: &DeployCardSpec) -> Value {
    let ver = if spec.base_version > 0 {
        format!("v{} -> v{}", spec.base_version, spec.version)
    } else {
        format!("v{} (new)", spec.version)
    };
    let mut lines = vec![
        format!(
            "*Deploy request* · `{}/{}` {ver} → *{}* · *{}*",
            md(&spec.os),
            md(&spec.name),
            md(&spec.action_group),
            md(&spec.severity),
        ),
        format!("Requested by {}", md(&spec.requester)),
    ];
    if !spec.diff_summary.is_empty() {
        lines.push(format!("*Diff:* {}", md(&spec.diff_summary)));
    }
    if !spec.purpose.trim().is_empty() {
        lines.push(format!("> {}", md(&clip(spec.purpose.trim(), 500)).replace('\n', "\n> ")));
    }
    let mut blocks = vec![
        json!({"type": "section", "text": {"type": "mrkdwn", "text": clip(&lines.join("\n"), MAX_SECTION_CHARS)}}),
        json!({"type": "context", "elements": [{"type": "mrkdwn", "text": clip(&spec.state.badge_mrkdwn(), MAX_SECTION_CHARS)}]}),
    ];
    let mut els = Vec::new();
    if spec.state.is_open() {
        let v = format!("deploy:{}", spec.id);
        els.push(btn("Deploy", "approve", &v, Some("primary")));
        els.push(btn("Reject", "reject", &v, Some("danger")));
    }
    if let Some(act_block) = maybe_actions(els, spec.web_url.as_deref(), &format!("requests/deploy/{}", spec.id)) {
        blocks.push(act_block);
    }
    let text = format!("Deploy request: {} v{} to {}", spec.name, spec.version, spec.action_group);
    json!({"blocks": cap_blocks(blocks), "text": text})
}

#[derive(Debug, Clone)]
pub struct BundleItemSummary {
    pub id: String,
    pub os: String,
    pub name: String,
    pub version: i64,
    pub base_version: i64,
    pub status: String,
    pub diff_summary: String,
}

#[derive(Debug, Clone)]
pub struct DeployBundleCardSpec {
    pub bundle: String,
    /// `requests::batch_version` of the bundle: None when it cannot be decided as one.
    pub bundle_version: Option<String>,
    pub action_group: String,
    pub severity: String,
    pub requester: String,
    pub purpose: String,
    pub items: Vec<BundleItemSummary>,
    pub state: CardState,
    pub web_url: Option<String>,
}

pub fn render_deploy_bundle_card(spec: &DeployBundleCardSpec) -> Value {
    let total = spec.items.len();
    let deployed = spec.items.iter().filter(|i| i.status == "deployed").count();
    let pending = spec.items.iter().filter(|i| i.status == "pending").count();
    let mut lines = vec![
        format!(
            "*Deploy bundle* · {total} file(s) → *{}* · *{}* ({deployed}/{total} deployed, {pending} pending)",
            md(&spec.action_group),
            md(&spec.severity),
        ),
        format!("Bundle `{}` · Requested by {}", md(&clip(&spec.bundle, 100)), md(&spec.requester)),
    ];
    if !spec.purpose.trim().is_empty() {
        lines.push(format!("> {}", md(&clip(spec.purpose.trim(), 300)).replace('\n', "\n> ")));
    }
    const MAX_ITEMS: usize = 12;
    for item in spec.items.iter().take(MAX_ITEMS) {
        let icon = match item.status.as_str() {
            "deployed" => ":white_check_mark:",
            "rejected" => ":x:",
            "pending" => ":hourglass:",
            _ => ":small_blue_diamond:",
        };
        let ver = if item.base_version > 0 {
            format!("v{}->v{}", item.base_version, item.version)
        } else {
            format!("v{}", item.version)
        };
        let diff = if item.diff_summary.is_empty() {
            String::new()
        } else {
            format!(" · {}", md(&clip(&item.diff_summary, 80)))
        };
        lines.push(format!("{icon} `{}/{}` ({ver}){diff}", md(&item.os), md(&item.name)));
    }
    if total > MAX_ITEMS {
        lines.push(format!("_... and {} more function file(s)_", total - MAX_ITEMS));
    }
    let text = lines.join("\n");
    // Deciding the whole bundle here needs a bundle that can be decided as one, every file of it on
    // the card, and a button that carries what the card shows (the pending requests and the version).
    let fits = total <= MAX_ITEMS && text.chars().count() <= MAX_SECTION_CHARS;
    let decide_here = spec.bundle_version.as_ref().filter(|_| fits).and_then(|v| {
        let scope = BundleScope {
            bundle_version: v.clone(),
            expected_ids: spec.items.iter().filter(|i| i.status == "pending").map(|i| i.id.clone()).collect(),
        };
        SlackAction::deploy_bundle_value(&spec.bundle, &scope)
    });

    let mut blocks = vec![
        json!({"type": "section", "text": {"type": "mrkdwn", "text": clip(&text, MAX_SECTION_CHARS)}}),
        json!({"type": "context", "elements": [{"type": "mrkdwn", "text": clip(&spec.state.badge_mrkdwn(), MAX_SECTION_CHARS)}]}),
    ];
    let mut els = Vec::new();
    if spec.state.is_open() {
        if let Some(v) = &decide_here {
            els.push(btn("Deploy all", "approve", v, Some("primary")));
            els.push(btn("Reject all", "reject", v, Some("danger")));
        } else {
            let why = if spec.bundle_version.is_none() { BUNDLE_ONE_BY_ONE } else { BUNDLE_IN_VIRCA };
            blocks.push(json!({"type": "context", "elements": [{"type": "mrkdwn", "text": why}]}));
        }
    }
    if let Some(act_block) = maybe_actions(els, spec.web_url.as_deref(), "requests") {
        blocks.push(act_block);
    }
    let text = format!("Deploy bundle ({total} files) to {}", spec.action_group);
    json!({"blocks": cap_blocks(blocks), "text": text})
}

/// The card of a bundle whose requests are shown one by one (one from before bundles were kept to
/// one requester's requests for one action group): it names none of them, since the channels it
/// went to were picked for some of its requests only.
pub fn render_deploy_bundle_split(web_url: Option<&str>) -> Value {
    let mut blocks = vec![json!({"type": "section", "text": {"type": "mrkdwn", "text": BUNDLE_SPLIT}})];
    if let Some(act_block) = maybe_actions(Vec::new(), web_url, "requests") {
        blocks.push(act_block);
    }
    json!({"blocks": blocks, "text": "Deploy bundle shown request by request"})
}

#[derive(Debug, Clone)]
pub struct ProposalCardSpec {
    pub id: i64,
    pub kind: String,
    pub summary: String,
    pub created_by: String,
    pub reason: String,
    pub state: CardState,
    pub web_url: Option<String>,
}

pub fn render_proposal_card(spec: &ProposalCardSpec) -> Value {
    let mut lines =
        vec![format!("*Change proposal* · {}", md(&spec.summary)), format!("Proposed by {}", md(&spec.created_by))];
    if !spec.reason.trim().is_empty() {
        lines.push(format!("> {}", md(&clip(spec.reason.trim(), 400)).replace('\n', "\n> ")));
    }
    let mut blocks = vec![
        json!({"type": "section", "text": {"type": "mrkdwn", "text": clip(&lines.join("\n"), MAX_SECTION_CHARS)}}),
        json!({"type": "context", "elements": [{"type": "mrkdwn", "text": clip(&spec.state.badge_mrkdwn(), MAX_SECTION_CHARS)}]}),
    ];
    let mut els = Vec::new();
    if spec.state.is_open() {
        let v = format!("proposal:{}", spec.id);
        if spec.kind == "invite_user" {
            blocks.push(json!({"type": "context", "elements": [{"type": "mrkdwn", "text": "Apply in VIRCA → Settings → Proposals (a first password is required)."}]}));
        } else {
            els.push(btn("Apply", "approve", &v, Some("primary")));
        }
        els.push(btn("Reject", "reject", &v, Some("danger")));
    }
    if let Some(act_block) = maybe_actions(els, spec.web_url.as_deref(), "settings/proposals") {
        blocks.push(act_block);
    }
    let text = format!("Change proposal: {}", spec.summary);
    json!({"blocks": cap_blocks(blocks), "text": text})
}

#[derive(Debug, Clone)]
pub struct ScheduleCardSpec {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub target: String,
    pub cron: String,
    pub severity: String,
    pub created_by: String,
    pub purpose: String,
    pub stage: usize,
    pub state: CardState,
    pub web_url: Option<String>,
}

pub fn render_schedule_card(spec: &ScheduleCardSpec) -> Value {
    let mut lines = vec![
        format!(
            "*Schedule approval* · `{}` runs {} `{}` · `{}` · *{}*",
            md(&spec.name),
            md(&spec.kind),
            md(&spec.target),
            md(&spec.cron),
            md(&spec.severity),
        ),
        format!("Set up by {}", md(&spec.created_by)),
    ];
    if !spec.purpose.trim().is_empty() {
        lines.push(format!("> {}", md(&clip(spec.purpose.trim(), 400)).replace('\n', "\n> ")));
    }
    let mut blocks = vec![
        json!({"type": "section", "text": {"type": "mrkdwn", "text": clip(&lines.join("\n"), MAX_SECTION_CHARS)}}),
        json!({"type": "context", "elements": [{"type": "mrkdwn", "text": clip(&spec.state.badge_mrkdwn(), MAX_SECTION_CHARS)}]}),
    ];
    let mut els = Vec::new();
    if spec.state.is_open() {
        let v = format!("schedule:{}:{}", spec.id, spec.stage);
        els.push(btn("Approve", "approve", &v, Some("primary")));
    }
    if let Some(act_block) = maybe_actions(els, spec.web_url.as_deref(), &format!("schedules/{}", spec.id)) {
        blocks.push(act_block);
    }
    let text = format!("Schedule approval: {}", spec.name);
    json!({"blocks": cap_blocks(blocks), "text": text})
}

// ---- Slack App Home personal operations cockpit (PR7) ----------------------------

const MAX_HOME_BLOCKS: usize = 100;

#[derive(Debug, Clone)]
pub struct AppHomeApprovalItem {
    pub id: String,
    pub title: String,
    pub severity: String,
    pub requester: String,
    pub hosts: String,
    pub stage: usize,
    pub total_stages: usize,
    pub can_decide_in_home: bool,
}

#[derive(Debug, Clone)]
pub struct AppHomeDeployItem {
    pub id: String,
    pub is_bundle: bool,
    pub title: String,
    pub severity: String,
    pub requester: String,
    pub group: String,
    pub count: usize,
    pub can_decide_in_home: bool,
}

#[derive(Debug, Clone)]
pub struct AppHomeAskItem {
    pub id: i64,
    pub status: String,
    pub text: String,
}

#[derive(Debug, Clone)]
pub struct AppHomeLinkedSpec {
    pub username: String,
    pub roles: Vec<String>,
    pub decide_max_label: String,
    pub app_home_decide_max_label: String,
    pub upper_approvers: Vec<String>,
    pub approvals: Vec<AppHomeApprovalItem>,
    pub total_approvals: usize,
    pub deploys: Vec<AppHomeDeployItem>,
    pub total_deploys: usize,
    pub recent_asks: Vec<AppHomeAskItem>,
    pub web_url: Option<String>,
}

fn cap_home_blocks(mut blocks: Vec<Value>) -> Vec<Value> {
    if blocks.len() > MAX_HOME_BLOCKS {
        blocks.truncate(MAX_HOME_BLOCKS);
    }
    blocks
}

/// App Home view for an active linked VIRCA user (enforces Slack's 100-block limit).
pub fn render_app_home_linked(spec: &AppHomeLinkedSpec) -> Value {
    let roles_str = if spec.roles.is_empty() { "viewer".to_string() } else { spec.roles.join(" + ") };
    let upper_str =
        if spec.upper_approvers.is_empty() { "default approvers".to_string() } else { spec.upper_approvers.join(", ") };
    let decide_label = if spec.decide_max_label.is_empty() { "none" } else { &spec.decide_max_label };
    let mut blocks = vec![
        json!({"type": "header", "text": {"type": "plain_text", "text": "VIRCA Operations Cockpit"}}),
        json!({
            "type": "section",
            "text": {
                "type": "mrkdwn",
                "text": format!(
                    "*Account:* `{}` ({})\n*Role ceiling:* `{}` · *App Home ceiling:* `{}` · *Upper approver:* {}",
                    md(&spec.username),
                    md(&roles_str),
                    md(decide_label),
                    md(&spec.app_home_decide_max_label),
                    md(&upper_str),
                )
            }
        }),
    ];

    let mut top_btns = vec![
        btn("New request", "open_new_request", "new_request", Some("primary")),
        btn("Refresh", "refresh_app_home", "refresh", None),
    ];
    if let Some(ob) = open_btn(spec.web_url.as_deref(), "approvals") {
        top_btns.push(ob);
    }
    blocks.push(json!({"type": "actions", "elements": top_btns}));
    blocks.push(json!({"type": "divider"}));

    // Pending run approvals (up to 10 shown)
    blocks.push(json!({
        "type": "section",
        "text": {"type": "mrkdwn", "text": format!("*Pending Run Approvals ({})*", spec.total_approvals)}
    }));
    if spec.approvals.is_empty() {
        blocks.push(json!({
            "type": "context",
            "elements": [{"type": "mrkdwn", "text": ":white_check_mark: No run approvals waiting for you."}]
        }));
    } else {
        for item in spec.approvals.iter().take(10) {
            let stage_txt = if item.total_stages > 1 {
                format!(" · Stage {}/{}", item.stage + 1, item.total_stages)
            } else {
                String::new()
            };
            let host_txt = if item.hosts.is_empty() { String::new() } else { format!(" on {}", md(&item.hosts)) };
            blocks.push(json!({
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": clip(
                        &format!(
                            "*{}*{host_txt} · *{}*{stage_txt}\nRequested by {}",
                            md(&item.title),
                            md(&item.severity),
                            md(&item.requester),
                        ),
                        MAX_SECTION_CHARS,
                    )
                }
            }));
            if item.can_decide_in_home {
                let val = format!("approval:{}:{}", item.id, item.stage);
                let mut els = vec![
                    btn("Approve", "approve", &val, Some("primary")),
                    btn("Reject", "reject", &val, Some("danger")),
                ];
                if let Some(ob) = open_btn(spec.web_url.as_deref(), &format!("approvals/{}", item.id)) {
                    els.push(ob);
                }
                blocks.push(json!({"type": "actions", "elements": els}));
            } else {
                blocks.push(json!({
                    "type": "context",
                    "elements": [{
                        "type": "mrkdwn",
                        "text": format!(
                            ":lock: Severity *{}* exceeds App Home limit (`{}`) — review in VIRCA Web UI or the designated channel.",
                            md(&item.severity),
                            md(&spec.app_home_decide_max_label),
                        )
                    }]
                }));
            }
        }
        if spec.total_approvals > 10 {
            blocks.push(json!({
                "type": "context",
                "elements": [{"type": "mrkdwn", "text": format!("_... and {} more pending approvals in VIRCA._", spec.total_approvals - 10)}]
            }));
        }
    }

    blocks.push(json!({"type": "divider"}));

    // Pending deploy requests (up to 10 shown, bundles converged)
    blocks.push(json!({
        "type": "section",
        "text": {"type": "mrkdwn", "text": format!("*Pending Deploy Requests ({})*", spec.total_deploys)}
    }));
    if spec.deploys.is_empty() {
        blocks.push(json!({
            "type": "context",
            "elements": [{"type": "mrkdwn", "text": ":white_check_mark: No deploy requests waiting for you."}]
        }));
    } else {
        for item in spec.deploys.iter().take(10) {
            let label = if item.is_bundle {
                format!("Bundle ({} files) · {}", item.count, md(&item.title))
            } else {
                md(&item.title)
            };
            blocks.push(json!({
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": clip(
                        &format!(
                            "*{label}* → *{}* · *{}*\nRequested by {}",
                            md(&item.group),
                            md(&item.severity),
                            md(&item.requester),
                        ),
                        MAX_SECTION_CHARS,
                    )
                }
            }));
            if item.is_bundle {
                // App Home does not list the files of a bundle, so it is decided in VIRCA.
                let mut note = json!({"type": "section", "text": {"type": "mrkdwn", "text": BUNDLE_IN_VIRCA}});
                if let Some(ob) = open_btn(spec.web_url.as_deref(), "requests") {
                    note["accessory"] = ob;
                }
                blocks.push(note);
            } else if item.can_decide_in_home {
                let val = format!("deploy:{}", item.id);
                let mut els = vec![
                    btn("Deploy", "approve", &val, Some("primary")),
                    btn("Reject", "reject", &val, Some("danger")),
                ];
                if let Some(ob) = open_btn(spec.web_url.as_deref(), &format!("requests/deploy/{}", item.id)) {
                    els.push(ob);
                }
                blocks.push(json!({"type": "actions", "elements": els}));
            } else {
                blocks.push(json!({
                    "type": "context",
                    "elements": [{
                        "type": "mrkdwn",
                        "text": format!(
                            ":lock: Severity *{}* exceeds App Home limit (`{}`) — review in VIRCA Web UI or the designated channel.",
                            md(&item.severity),
                            md(&spec.app_home_decide_max_label),
                        )
                    }]
                }));
            }
        }
        if spec.total_deploys > 10 {
            blocks.push(json!({
                "type": "context",
                "elements": [{"type": "mrkdwn", "text": format!("_... and {} more pending deploy requests in VIRCA._", spec.total_deploys - 10)}]
            }));
        }
    }

    blocks.push(json!({"type": "divider"}));

    // Recent Ask requests (up to 5 shown in a single compact section)
    if spec.recent_asks.is_empty() {
        blocks.push(json!({
            "type": "section",
            "text": {"type": "mrkdwn", "text": "*My Recent Requests*\n_No recent requests yet. Click New request or mention `@virca`._"}
        }));
    } else {
        let mut lines = vec!["*My Recent Requests*".to_string()];
        for a in spec.recent_asks.iter().take(5) {
            lines.push(format!("• *#{}* `{}` — {}", a.id, md(&a.status), md(&clip(&a.text, 120))));
        }
        blocks.push(json!({
            "type": "section",
            "text": {"type": "mrkdwn", "text": clip(&lines.join("\n"), MAX_SECTION_CHARS)}
        }));
    }

    json!({
        "type": "home",
        "blocks": cap_home_blocks(blocks)
    })
}

/// App Home view for an unlinked Slack user (`[Request access]` + `[Sign in]`).
pub fn render_app_home_unlinked(reason: &str) -> Value {
    let msg = if reason.trim().is_empty() {
        "Your Slack account is not linked to a VIRCA user yet. Request access from an administrator or sign in directly to your existing VIRCA account.".to_string()
    } else {
        reason.trim().to_string()
    };
    json!({
        "type": "home",
        "blocks": [
            {"type": "header", "text": {"type": "plain_text", "text": "Welcome to VIRCA"}},
            {"type": "section", "text": {"type": "mrkdwn", "text": md(&msg)}},
            {
                "type": "actions",
                "elements": [
                    btn("Request access", "open_link_request", "link_request", Some("primary")),
                    btn("Sign in", "open_login_modal", "login", None),
                ]
            }
        ]
    })
}

/// App Home view for a disabled or expired VIRCA user (all action buttons removed).
pub fn render_app_home_disabled(username: &str, reason: &str) -> Value {
    let who = if username.trim().is_empty() {
        "Your linked VIRCA account".to_string()
    } else {
        format!("`{}`", md(username.trim()))
    };
    let msg = if reason.trim().is_empty() {
        format!(
            ":no_entry_sign: {who} is currently inactive or expired. Contact a VIRCA administrator to restore access."
        )
    } else {
        format!(":no_entry_sign: {who}: {}", md(reason.trim()))
    };
    json!({
        "type": "home",
        "blocks": [
            {"type": "header", "text": {"type": "plain_text", "text": "VIRCA Account Inactive"}},
            {"type": "section", "text": {"type": "mrkdwn", "text": msg}}
        ]
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    fn assert_block_kit_invariants(v: &Value) {
        let blocks = v["blocks"].as_array().expect("blocks array");
        assert!(blocks.len() <= 50, "block count {} > 50", blocks.len());
        for b in blocks {
            if b["type"] == "actions" {
                let els = b["elements"].as_array().expect("actions.elements array");
                assert!(!els.is_empty(), "empty actions block forbidden: {v}");
            }
            if let Some(t) = b.pointer("/text/text").and_then(Value::as_str) {
                assert!(t.chars().count() <= 3000, "section text > 3000 chars: {}", t.chars().count());
            }
        }
    }

    #[test]
    fn card_state_all_seven_variants_and_secret_param_masking() {
        let masked = format_params_preview(&json!({
            "host": "web-01",
            "db_password": "super-secret-value",
            "api_token": "tok_live_123",
            "long_val": "a".repeat(200),
        }));
        let joined = masked.join(" ");
        assert!(!joined.contains("super-secret-value"), "password leaked: {joined}");
        assert!(!joined.contains("tok_live_123"), "token leaked: {joined}");
        assert!(joined.contains("`db_password`=`***`"), "{joined}");
        assert!(joined.contains("`api_token`=`***`"), "{joined}");
        assert!(joined.contains("`host`=`web-01`"), "{joined}");

        let states = vec![
            CardState::Pending { stage: 0, total_stages: 2, assignees_mrkdwn: "<@UOP>".into() },
            CardState::StageAdvanced {
                completed_stage: 1,
                stage: 1,
                total_stages: 2,
                last_approver: "alice".into(),
                assignees_mrkdwn: "<@USUP>".into(),
            },
            CardState::Approved { actor: "bob".into(), detail: "running".into() },
            CardState::Rejected { actor: "bob".into(), note: "maintenance window closed".into() },
            CardState::Canceled { actor: "alice".into(), note: "superseded".into() },
            CardState::Expired { note: "24h elapsed".into() },
            CardState::Failed { note: "host offline".into() },
        ];
        for st in states {
            let open = st.is_open();
            let card = render_approval_card(&ApprovalCardSpec {
                id: "ap-1".into(),
                what: "ActionBook".into(),
                name: "restart_nginx".into(),
                version: 2,
                severity: "warning".into(),
                hosts_label: " on prod-web-01".into(),
                requester: "alice".into(),
                purpose: "restart after config reload".into(),
                familiarity_label: "new_target".into(),
                familiarity_why: "first run".into(),
                assign_reason: "default line".into(),
                params_preview: masked.clone(),
                risky_functions: vec!["nginx.reload (warning)".into()],
                stage: 0,
                can_trust: false,
                state: st,
                web_url: None,
            });
            assert_block_kit_invariants(&card);
            let has_approve = card["blocks"].to_string().contains("\"action_id\":\"approve\"");
            assert_eq!(has_approve, open, "approve button presence must match is_open()");
        }
    }

    fn bundle_spec(n: usize, name: impl Fn(usize) -> String) -> DeployBundleCardSpec {
        let items = (0..n)
            .map(|i| BundleItemSummary {
                id: format!("dr-{i:02}"),
                os: "linux".into(),
                name: name(i),
                version: 1,
                base_version: 0,
                // The first file is already deployed; the card's scope is the pending rest.
                status: if i == 0 { "deployed".into() } else { "pending".into() },
                diff_summary: format!("new file (+{} functions)", (i % 4) + 1),
            })
            .collect();
        DeployBundleCardSpec {
            bundle: "library:nginx:linux-web:1733999111".into(),
            bundle_version: Some("ab".repeat(32)),
            action_group: "linux-web".into(),
            severity: "warning".into(),
            requester: "mcp:ai_setup".into(),
            purpose: "Install nginx operational library bundle".into(),
            items,
            state: CardState::Pending { stage: 0, total_stages: 1, assignees_mrkdwn: "<@ULEAD>".into() },
            web_url: Some("https://virca.internal".into()),
        }
    }

    /// The value of the card's Deploy all button, if it has one.
    fn deploy_all_value(card: &Value) -> Option<String> {
        card["blocks"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|b| b["type"] == "actions")
            .flat_map(|b| b["elements"].as_array().unwrap())
            .find(|e| e["action_id"] == "approve")
            .map(|e| e["value"].as_str().unwrap().to_string())
    }

    #[test]
    fn full_bundle_card_carries_its_pending_scope_and_a_partial_one_has_no_bundle_buttons() {
        // 12 files fit: the buttons carry the bundle's version and exactly its pending requests.
        let spec = bundle_spec(12, |i| format!("nginx_fn_{i:02}"));
        let card = render_deploy_bundle_card(&spec);
        assert_block_kit_invariants(&card);
        let value = deploy_all_value(&card).expect("a full card decides the bundle");
        let SlackAction::DeployBundle { bundle, scope } = SlackAction::parse(&value).unwrap() else {
            panic!("{value}")
        };
        assert_eq!(bundle, spec.bundle, "bundle ids with colons survive the round trip");
        assert_eq!(Some(scope.bundle_version), spec.bundle_version);
        let pending: BTreeSet<String> = (1..12).map(|i| format!("dr-{i:02}")).collect();
        assert_eq!(scope.expected_ids, pending, "only the pending files, and all of them");

        // 13 files: one is not on the card, so the card cannot decide the bundle.
        let card = render_deploy_bundle_card(&bundle_spec(13, |i| format!("nginx_fn_{i:02}")));
        assert_block_kit_invariants(&card);
        assert_eq!(deploy_all_value(&card), None);
        assert!(!card.to_string().contains("\"action_id\":\"reject\""), "{card}");
        assert!(card.to_string().contains(BUNDLE_IN_VIRCA), "{card}");
        assert!(card.to_string().contains("https://virca.internal/#requests"), "Open in VIRCA stays: {card}");

        // 12 files with names so long the list is clipped: the last files are cut off, so no buttons.
        let card = render_deploy_bundle_card(&bundle_spec(12, |i| format!("{i:02}_{}", "n".repeat(300))));
        assert_block_kit_invariants(&card);
        assert_eq!(deploy_all_value(&card), None);
        assert!(card.to_string().contains(BUNDLE_IN_VIRCA), "{card}");

        // A bundle that cannot be decided as one (several requesters or groups, or requests made
        // before file content was kept) has no buttons however few files it has.
        let mut mixed = bundle_spec(3, |i| format!("nginx_fn_{i:02}"));
        mixed.bundle_version = None;
        let card = render_deploy_bundle_card(&mixed);
        assert_block_kit_invariants(&card);
        assert_eq!(deploy_all_value(&card), None);
        assert!(!card.to_string().contains("\"action_id\":\"reject\""), "{card}");
        assert!(card.to_string().contains(BUNDLE_ONE_BY_ONE), "{card}");

        // A decided bundle shows no buttons and no note.
        let mut done = bundle_spec(3, |i| format!("nginx_fn_{i:02}"));
        done.state = CardState::Approved { actor: "lead".into(), detail: "all deployed".into() };
        let card = render_deploy_bundle_card(&done);
        assert_eq!(deploy_all_value(&card), None);
        assert!(!card.to_string().contains(BUNDLE_IN_VIRCA), "{card}");
    }

    #[test]
    fn bundle_action_value_without_a_scope_is_refused() {
        // Cards posted before bundle scopes carried only the bundle id.
        for legacy in ["deploy_bundle:library:nginx:linux-web:1733999111", "deploy_bundle:b1", "deploy_bundle:"] {
            assert!(SlackAction::parse(legacy).is_err(), "{legacy}");
        }
        let scope = BundleScope { bundle_version: "0".repeat(64), expected_ids: BTreeSet::new() };
        assert_eq!(SlackAction::deploy_bundle_value("b1", &scope), None, "an empty scope decides nothing");
        let scope = BundleScope { bundle_version: "0".repeat(64), expected_ids: ["a,b".to_string()].into() };
        assert_eq!(SlackAction::deploy_bundle_value("b1", &scope), None, "ids that would split differently");
        let scope = BundleScope { bundle_version: "0".repeat(64), expected_ids: ["a".to_string()].into() };
        assert_eq!(SlackAction::deploy_bundle_value(&"b".repeat(2000), &scope), None, "over Slack's value limit");
    }

    #[test]
    fn deploy_bundle_20_functions_respects_slack_limits_and_serialization_perf_budget() {
        let spec = bundle_spec(20, |i| format!("nginx_fn_{i:02}"));
        let card = render_deploy_bundle_card(&spec);
        assert_block_kit_invariants(&card);

        // Perf measurement: 200 serialization iterations.
        for _ in 0..10 {
            let _ = render_deploy_bundle_card(&spec).to_string();
        }
        let mut samples_ns = Vec::with_capacity(200);
        let mut payload_bytes = 0usize;
        for _ in 0..200 {
            let t0 = std::time::Instant::now();
            let s = render_deploy_bundle_card(&spec).to_string();
            samples_ns.push(t0.elapsed().as_nanos() as u64);
            payload_bytes = s.len();
        }
        samples_ns.sort_unstable();
        let p50_us = samples_ns[100] as f64 / 1000.0;
        let p99_us = samples_ns[197] as f64 / 1000.0;
        let max_us = samples_ns[199] as f64 / 1000.0;
        let blocks_len = card["blocks"].as_array().unwrap().len();
        let max_sec_chars = card["blocks"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|b| b.pointer("/text/text").and_then(Value::as_str))
            .map(|s| s.chars().count())
            .max()
            .unwrap_or(0);
        eprintln!(
            "PR6_PERF card_serialize_20fn_bundle: runs=200 errors=0 p50_us={p50_us:.1} p99_us={p99_us:.1} max_us={max_us:.1} bytes={payload_bytes} blocks={blocks_len} max_sec_chars={max_sec_chars}"
        );
        assert!(blocks_len <= 50 && max_sec_chars <= 3000);
    }

    #[test]
    fn app_home_views_respect_100_block_limit_and_hide_buttons_over_ceiling_or_disabled() {
        // 1. Unlinked view has onboarding buttons and <= 100 blocks.
        let unlinked = render_app_home_unlinked("");
        assert_eq!(unlinked["type"], json!("home"));
        assert!(unlinked["blocks"].to_string().contains("open_link_request"));
        assert!(unlinked["blocks"].to_string().contains("open_login_modal"));
        assert!(unlinked["blocks"].as_array().unwrap().len() <= 100);

        // 2. Disabled view has ZERO actions blocks.
        let disabled = render_app_home_disabled("alice", "account disabled");
        assert_eq!(disabled["type"], json!("home"));
        assert!(!disabled["blocks"].to_string().contains("\"type\":\"actions\""));

        // 3. Linked view with 0 items renders cleanly.
        let empty = render_app_home_linked(&AppHomeLinkedSpec {
            username: "lead".into(),
            roles: vec!["supervisor".into()],
            decide_max_label: "major".into(),
            app_home_decide_max_label: "major".into(),
            upper_approvers: vec!["boss".into()],
            approvals: vec![],
            total_approvals: 0,
            deploys: vec![],
            total_deploys: 0,
            recent_asks: vec![],
            web_url: None,
        });
        assert!(empty["blocks"].as_array().unwrap().len() <= 100);

        // 4. Linked view with 25 approvals + 25 deploys caps at 10 each, stays <= 100 blocks, and hides buttons when can_decide_in_home=false.
        let approvals: Vec<AppHomeApprovalItem> = (0..25)
            .map(|i| AppHomeApprovalItem {
                id: format!("ap-{i}"),
                title: format!("book_{i} v1"),
                severity: if i == 0 { "critical".into() } else { "warning".into() },
                requester: "alice".into(),
                hosts: "web-01".into(),
                stage: 0,
                total_stages: 1,
                can_decide_in_home: i != 0,
            })
            .collect();
        let deploys: Vec<AppHomeDeployItem> = (0..25)
            .map(|i| AppHomeDeployItem {
                id: format!("dp-{i}"),
                is_bundle: false,
                title: format!("linux/fn_{i} v1"),
                severity: "warning".into(),
                requester: "alice".into(),
                group: "linux-web".into(),
                count: 1,
                can_decide_in_home: true,
            })
            .collect();
        let asks: Vec<AppHomeAskItem> = (0..10)
            .map(|i| AppHomeAskItem { id: i + 1, status: "new".into(), text: format!("check host {i}") })
            .collect();
        let full = render_app_home_linked(&AppHomeLinkedSpec {
            username: "lead".into(),
            roles: vec!["supervisor".into()],
            decide_max_label: "critical".into(),
            app_home_decide_max_label: "major".into(),
            upper_approvers: vec!["boss".into()],
            approvals,
            total_approvals: 25,
            deploys,
            total_deploys: 25,
            recent_asks: asks,
            web_url: Some("https://virca.internal".into()),
        });
        let blocks = full["blocks"].as_array().unwrap();
        assert!(blocks.len() <= 100, "home blocks {} > 100", blocks.len());
        let s = full.to_string();
        assert!(!s.contains("approval:ap-0:0"), "critical approval over major ceiling must not render buttons: {s}");
        assert!(s.contains("approval:ap-1:0"), "warning approval within ceiling must render buttons");
        assert!(s.contains("15 more pending approvals"));
        assert!(s.contains("15 more pending deploy requests"));

        // 5. App Home lists no files of a bundle, so a bundle has no Deploy all there, only VIRCA.
        let bundle = AppHomeDeployItem {
            id: "library:nginx:linux-web:1".into(),
            is_bundle: true,
            title: "Install nginx".into(),
            severity: "warning".into(),
            requester: "alice".into(),
            group: "linux-web".into(),
            count: 3,
            can_decide_in_home: true,
        };
        let home = render_app_home_linked(&AppHomeLinkedSpec {
            username: "lead".into(),
            roles: vec!["supervisor".into()],
            decide_max_label: "critical".into(),
            app_home_decide_max_label: "major".into(),
            upper_approvers: vec![],
            approvals: vec![],
            total_approvals: 0,
            deploys: vec![bundle],
            total_deploys: 1,
            recent_asks: vec![],
            web_url: Some("https://virca.internal".into()),
        });
        let s = home.to_string();
        assert!(!s.contains("deploy_bundle:") && !s.contains("\"action_id\":\"approve\""), "{s}");
        assert!(s.contains(BUNDLE_IN_VIRCA) && s.contains("https://virca.internal/#requests"), "{s}");
    }
}
