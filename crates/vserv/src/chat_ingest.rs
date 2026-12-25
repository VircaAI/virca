// SPDX-License-Identifier: AGPL-3.0-only

use std::sync::Arc;

use axum::http::StatusCode;
use serde_json::{json, Value};
use virca_proto::now_ms;

use crate::api_ops::Principal;
use crate::chat;
use crate::chat_cards::{self, HostRow, PendingItem, PendingSummary};
use crate::chat_client;
use crate::chat_types::{SlackEnvelope, SlashCommandData};
use crate::registry::State;

const THREAD_CONTEXT_MAX_MESSAGES: usize = 10;
const THREAD_CONTEXT_MAX_BYTES: usize = 8 * 1024;

#[derive(Debug)]
pub enum HttpEvent {
    UrlVerification(String),
    Callback(SlackEnvelope),
    Ignored,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChatQuery {
    Hosts,
    Pending,
    Status(String),
    Me,
    Help,
}

pub fn parse_http_event(body: &[u8]) -> Result<HttpEvent, StatusCode> {
    let v: Value = serde_json::from_slice(body).map_err(|_| StatusCode::BAD_REQUEST)?;
    match v["type"].as_str().unwrap_or("") {
        "url_verification" => {
            let challenge = v["challenge"].as_str().unwrap_or("").to_string();
            Ok(HttpEvent::UrlVerification(challenge))
        }
        "event_callback" => {
            let event_id = v["event_id"].as_str().unwrap_or("").to_string();
            Ok(HttpEvent::Callback(SlackEnvelope::Events { event_id, payload: v }))
        }
        _ => Ok(HttpEvent::Ignored),
    }
}

pub fn parse_slash_command_json(payload: &Value) -> SlashCommandData {
    SlashCommandData {
        user_id: payload["user_id"].as_str().unwrap_or("").to_string(),
        channel_id: payload["channel_id"].as_str().unwrap_or("").to_string(),
        text: payload["text"].as_str().unwrap_or("").trim().to_string(),
        response_url: payload["response_url"].as_str().unwrap_or("").to_string(),
        team_id: payload["team_id"].as_str().unwrap_or("").to_string(),
        trigger_id: payload["trigger_id"].as_str().unwrap_or("").to_string(),
    }
}

/// Removes leading `<@U...>` bot mention tags (and trailing punctuation/colon) from an `app_mention` or DM text.
pub fn strip_leading_bot_mentions(text: &str, bot_user_id: Option<&str>) -> String {
    let mut rest = text.trim();
    loop {
        if let Some(after_open) = rest.strip_prefix("<@") {
            if let Some((tag, tail)) = after_open.split_once('>') {
                let id_part = tag.split('|').next().unwrap_or(tag);
                let matches_bot = match bot_user_id {
                    Some(bid) if !bid.is_empty() => id_part == bid,
                    _ => !id_part.is_empty(),
                };
                if matches_bot {
                    rest = tail.trim_start_matches(|c: char| c.is_whitespace() || c == ':' || c == ',');
                    continue;
                }
            }
        }
        break;
    }
    rest.trim().to_string()
}

/// Parses shared read-only operational queries (`hosts`, `pending`, `status <id>`, `me`, `help`).
/// Returns `None` for free-form operational requests.
pub fn parse_read_query(text: &str) -> Option<ChatQuery> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut parts = trimmed.split_whitespace();
    let cmd = parts.next()?.to_ascii_lowercase();
    match cmd.as_str() {
        "hosts" if parts.next().is_none() => Some(ChatQuery::Hosts),
        "pending" if parts.next().is_none() => Some(ChatQuery::Pending),
        "status" => {
            let id = parts.next().unwrap_or("").trim().to_string();
            if parts.next().is_some() {
                return None;
            }
            Some(ChatQuery::Status(id))
        }
        "me" if parts.next().is_none() => Some(ChatQuery::Me),
        "help" if parts.next().is_none() => Some(ChatQuery::Help),
        _ => None,
    }
}

fn help_payload() -> Value {
    let text = "\
*VIRCA Slack commands*\n\
• `/virca` — quick summary, `[New request]`, and `[Sign in]`\n\
• `/virca hosts` · `/virca pending` · `/virca status <id>` · `/virca me` — private Ephemeral queries (works in any channel)\n\
• `/virca login` · `/virca link <code>` · `/virca unlink` — sign in or manage your account link\n\
• `@virca hosts` · `@virca pending` · `@virca status <id>` — share live status in a channel thread\n\
• `@virca <request>` or DM `@virca` — open or follow up on a thread-bound VIRCA Ask request";
    json!({
        "text": "VIRCA commands: /virca login, /virca link <code>, /virca unlink, /virca hosts, /virca pending, /virca status <id>, /virca me, or mention @virca <request>.",
        "blocks": [
            {"type": "section", "text": {"type": "mrkdwn", "text": text}}
        ]
    })
}

fn host_rows(s: &State) -> Vec<HostRow> {
    let now = now_ms();
    let mut rows: Vec<HostRow> = s
        .store
        .list()
        .unwrap_or_default()
        .into_iter()
        .map(|h| {
            let online = s.connected(&h.virca_id) || s.is_active(&h, now);
            HostRow { hostname: h.hostname, group: h.action_group, online, os: h.os_type, tags: h.tags }
        })
        .collect();
    rows.sort_by(|a, b| b.online.cmp(&a.online).then_with(|| a.hostname.cmp(&b.hostname)));
    rows
}

fn pending_summary_for(s: &State, p: &Principal) -> PendingSummary {
    let approvals = crate::approval::list(s, p, true, true)
        .ok()
        .and_then(|v| v["approvals"].as_array().cloned())
        .unwrap_or_default()
        .into_iter()
        .map(|a| PendingItem {
            id: a["id"].as_str().unwrap_or("").to_string(),
            title: format!("{} v{}", a["name"].as_str().unwrap_or("?"), a["version"].as_i64().unwrap_or(0)),
            severity: a["severity"].as_str().unwrap_or("").to_string(),
            requester: a["requester"].as_str().unwrap_or("").to_string(),
        })
        .collect();
    let deploys = s
        .store
        .deploy_requests()
        .unwrap_or_default()
        .into_iter()
        .filter(|d| d.status == "pending" && crate::requests::may_decide(s, p, d))
        .map(|d| PendingItem {
            id: d.id,
            title: format!("{}/{} v{} -> {}", d.os, d.name, d.version, d.action_group),
            severity: d.severity,
            requester: d.requester,
        })
        .collect();
    PendingSummary { approvals, deploys }
}

fn status_lookup(s: &State, p: &Principal, raw_id: &str) -> Value {
    let id = raw_id.trim().trim_start_matches('#');
    if id.is_empty() {
        return json!({"text": "Usage: `status <approval-id | deploy-id | ask-id | br_exid | fw_exid>`."});
    }
    let web = chat::web_url(s);
    if let Ok(ask_id) = id.parse::<i64>() {
        if let Ok(Some(a)) = crate::ask::load(s, ask_id) {
            if p.has("ask.view") || a.requester == p.who() {
                let mut details = vec![("Requester", a.requester.clone()), ("Request", a.text.clone())];
                if !a.waiting_on.is_empty() {
                    details.push(("Waiting on", a.waiting_on.clone()));
                }
                if !a.result.trim().is_empty() {
                    details.push(("Result", a.result.clone()));
                }
                return chat_cards::status_card(
                    &format!("Ask #{}", a.id),
                    &a.status,
                    &details,
                    web.as_deref(),
                    Some(&format!("ask/{}", a.id)),
                );
            }
        }
    }
    if let Err(e) = p.need("view") {
        return json!({"text": e.1});
    }
    if let Ok(Some(a)) = s.store.approval(id) {
        let mut details = vec![
            ("Target", format!("{} {} v{}", a.kind, a.name, a.version)),
            ("Severity", a.severity.clone()),
            ("Requester", a.requester.clone()),
        ];
        if !a.approver.is_empty() {
            details.push(("Decided by", a.approver.clone()));
        }
        if !a.note.is_empty() {
            details.push(("Note", a.note.clone()));
        }
        return chat_cards::status_card(
            &format!("Approval {}", a.id),
            &a.status,
            &details,
            web.as_deref(),
            Some(&format!("approvals/{}", a.id)),
        );
    }
    if let Ok(Some(d)) = s.store.deploy_request(id) {
        let mut details = vec![
            ("Function", format!("{}/{} v{} -> {}", d.os, d.name, d.version, d.action_group)),
            ("Severity", d.severity.clone()),
            ("Requester", d.requester.clone()),
        ];
        if !d.decided_by.is_empty() {
            details.push(("Decided by", d.decided_by.clone()));
        }
        return chat_cards::status_card(
            &format!("Deploy {}", d.id),
            &d.status,
            &details,
            web.as_deref(),
            Some(&format!("requests/deploy/{}", d.id)),
        );
    }
    if let Ok(Some(x)) = s.store.execution(id) {
        let host = if x.hostname.is_empty() { x.host_id.clone() } else { x.hostname.clone() };
        let mut details =
            vec![("Book", format!("{} v{}", x.book, x.version)), ("Host", host), ("Requester", x.requester)];
        if !x.fw_exid.is_empty() {
            details.push(("Flow run", x.fw_exid.clone()));
        }
        return chat_cards::status_card(
            &format!("Book run {}", x.br_exid),
            &x.status,
            &details,
            web.as_deref(),
            Some(&format!("runs/exec/{}", x.br_exid)),
        );
    }
    if let Ok(Some(f)) = s.store.flow_run(id) {
        return chat_cards::status_card(
            &format!("Flow run {}", f.fw_exid),
            &f.status,
            &[("Flow", format!("{} v{}", f.name, f.version)), ("Requester", f.requester)],
            web.as_deref(),
            Some(&format!("runs/flow/{}", f.fw_exid)),
        );
    }
    json!({"text": format!("No VIRCA approval, deploy request, run, or ask found for `{id}`.")})
}

pub fn execute_read_query(s: &State, p: &Principal, q: &ChatQuery) -> Value {
    if matches!(q, ChatQuery::Hosts | ChatQuery::Pending) {
        if let Err(e) = p.need("view") {
            return json!({"text": e.1});
        }
    }
    match q {
        ChatQuery::Hosts => chat_cards::hosts_card(&host_rows(s)),
        ChatQuery::Pending => {
            let sum = pending_summary_for(s, p);
            chat_cards::pending_card(&sum, chat::web_url(s).as_deref())
        }
        ChatQuery::Status(id) => status_lookup(s, p, id),
        ChatQuery::Me => {
            let sum = pending_summary_for(s, p);
            let a_cnt = sum.approvals.len();
            let d_cnt = sum.deploys.len();
            let text = format!(
                "You are *{}* ({}). {a_cnt} run approval(s) and {d_cnt} deploy request(s) wait for you.",
                p.display_name(),
                p.perms.roles.join(" + "),
            );
            json!({"text": text})
        }
        ChatQuery::Help => help_payload(),
    }
}

fn as_ephemeral(mut payload: Value) -> Value {
    if let Some(obj) = payload.as_object_mut() {
        obj.insert("response_type".into(), json!("ephemeral"));
    }
    payload
}

async fn handle_conversation_event(s: &Arc<State>, payload: &Value, is_dm: bool) {
    let ev = &payload["event"];
    let bot_id = ev["bot_id"].as_str().unwrap_or("");
    let subtype = ev["subtype"].as_str().unwrap_or("");
    if !bot_id.is_empty() || !subtype.is_empty() {
        return;
    }
    let slack_user = ev["user"].as_str().unwrap_or("");
    let channel = ev["channel"].as_str().unwrap_or("");
    if slack_user.is_empty() || channel.is_empty() {
        return;
    }
    let own_bot_user = chat::bot_user_id(s);
    if own_bot_user.as_deref() == Some(slack_user) {
        return;
    }
    let team_id = payload["team_id"].as_str().or_else(|| ev["team"].as_str()).unwrap_or("");
    let event_ts = ev["ts"].as_str().unwrap_or("");
    let parent_thread_ts = ev["thread_ts"].as_str().unwrap_or("");
    let thread_ts = if !parent_thread_ts.is_empty() { parent_thread_ts } else { event_ts };
    let agent_mode = chat::agent_view(s);
    let close_agent_spinner = || {
        if agent_mode && !thread_ts.is_empty() {
            chat::enqueue_agent_status(s, channel, thread_ts, "closed");
        }
    };

    let p = match chat::principal_for_in_team(s, team_id, slack_user) {
        Ok(p) => p,
        Err(chat::PrincipalError::Unlinked(msg)) => {
            let card = chat_cards::unlinked_ephemeral_card(&msg);
            if is_dm {
                chat::post_payload_in_thread(s, channel, thread_ts, &card);
            } else {
                chat::ephemeral_payload(s, channel, slack_user, &card);
            }
            close_agent_spinner();
            return;
        }
        Err(err) => {
            let msg = json!({"text": err.message()});
            if is_dm {
                chat::post_payload_in_thread(s, channel, thread_ts, &msg);
            } else {
                chat::ephemeral_payload(s, channel, slack_user, &msg);
            }
            close_agent_spinner();
            return;
        }
    };

    let raw_text = ev["text"].as_str().unwrap_or("");
    let clean_text = strip_leading_bot_mentions(raw_text, own_bot_user.as_deref());
    if clean_text.is_empty() {
        chat::post_payload_in_thread(s, channel, thread_ts, &help_payload());
        close_agent_spinner();
        return;
    }

    if let Some(q) = parse_read_query(&clean_text) {
        let card = execute_read_query(s, &p, &q);
        chat::post_payload_in_thread(s, channel, thread_ts, &card);
        close_agent_spinner();
        return;
    }

    if let Err(why) = crate::ai::profiles::ai_gate(s, "ask_ticket") {
        chat::post_in_thread(
            s,
            channel,
            thread_ts,
            &format!(
                "{}, so free-text AI requests cannot run yet.\nAvailable commands right now: `hosts`, `pending`, `status <id>`, `me`, `help` (or `/virca ...`).",
                why
            ),
        );
        close_agent_spinner();
        return;
    }

    let eff_team = chat::effective_team_id(s, team_id);
    let existing = if !thread_ts.is_empty() { chat::get_thread(s, &eff_team, channel, thread_ts) } else { None };

    if let Some(ref th) = existing {
        if let Ok(Some(open_ask)) = crate::ask::load(s, th.ask_id) {
            if matches!(open_ask.status.as_str(), "new" | "claimed" | "waiting") {
                if open_ask.requester != p.who() && !p.has("ask.manage") {
                    let msg = json!({"text": format!(
                        "Only the requester ({}) can follow up on open Ask #{}. Start your own request outside this thread.",
                        open_ask.requester, open_ask.id
                    )});
                    if is_dm {
                        chat::post_payload_in_thread(s, channel, thread_ts, &msg);
                    } else {
                        chat::ephemeral_payload(s, channel, slack_user, &msg);
                    }
                    close_agent_spinner();
                    return;
                }
                if let Err(e) = crate::ask::append_follow_up(s, open_ask.id, &p.who(), &clean_text, event_ts) {
                    chat::post_in_thread(s, channel, thread_ts, &format!("Could not attach follow-up: {}", e.1));
                    return;
                }
                chat::touch_thread(s, &eff_team, channel, thread_ts);
                return;
            }
        }
    }

    let parent_ask_id = existing.as_ref().map(|t| t.ask_id);
    let context_messages = if !parent_thread_ts.is_empty() && chat::bot_token(s).is_some() {
        let st = s.clone();
        let ch = channel.to_string();
        let ts = thread_ts.to_string();
        tokio::task::spawn_blocking(move || {
            chat_client::thread_replies(&st, &ch, &ts, THREAD_CONTEXT_MAX_MESSAGES, THREAD_CONTEXT_MAX_BYTES)
        })
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or_default()
    } else {
        Vec::new()
    };

    let who = p.who();
    let dedup_key = if !event_ts.is_empty() { format!("slack:{channel}:{event_ts}") } else { String::new() };
    let created = crate::ask::create(
        s,
        crate::ask::NewRequest {
            source: "slack",
            requester: &who,
            text: &clean_text,
            payload: json!({
                "slack_user": slack_user,
                "channel": channel,
                "thread_ts": thread_ts,
                "parent_ask_id": parent_ask_id,
                "context_messages": context_messages,
                "follow_ups": [],
            }),
            reply_to: json!({
                "kind": "slack",
                "team_id": eff_team,
                "channel": channel,
                "thread_ts": thread_ts,
                "origin_ts": event_ts,
                "status_ts": "",
                "is_dm": is_dm,
                "agent_mode": agent_mode,
            }),
            dedup_key: &dedup_key,
        },
    );
    match created {
        Ok((ask_id, duplicate)) => {
            if !duplicate {
                let now = now_ms();
                if !thread_ts.is_empty() {
                    let _ = chat::upsert_thread(
                        s,
                        &chat::ChatThread {
                            team_id: eff_team,
                            channel: channel.to_string(),
                            thread_ts: thread_ts.to_string(),
                            ask_id,
                            requester: who,
                            is_dm,
                            agent_mode,
                            created_ms: now,
                            last_ms: now,
                        },
                    );
                }
                if !event_ts.is_empty() {
                    chat::enqueue_reaction_add(s, channel, event_ts, "eyes");
                }
                chat::ask_status_changed(s, ask_id);
            }
        }
        Err(e) => {
            chat::post_in_thread(s, channel, thread_ts, &format!("Could not queue request: {}", e.1));
        }
    }
}

pub async fn dispatch(s: &Arc<State>, env: SlackEnvelope) -> Option<Value> {
    match env {
        SlackEnvelope::Events { event_id, payload } => {
            if !event_id.is_empty() && !chat::record_seen_event(s, &event_id) {
                tracing::debug!(target: "chat", event_id = %event_id, "duplicate slack event ignored");
                return None;
            }
            let ev_type = payload
                .pointer("/event/type")
                .and_then(Value::as_str)
                .or_else(|| payload["type"].as_str())
                .unwrap_or("unknown");
            tracing::debug!(target: "chat", event_id = %event_id, event_type = %ev_type, "slack event received");
            match ev_type {
                "app_mention" => handle_conversation_event(s, &payload, false).await,
                "message" if payload.pointer("/event/channel_type").and_then(Value::as_str) == Some("im") => {
                    handle_conversation_event(s, &payload, true).await;
                }
                "app_home_opened" => {
                    let tab = payload.pointer("/event/tab").and_then(Value::as_str).unwrap_or("");
                    if tab == "home" {
                        let slack_user = payload.pointer("/event/user").and_then(Value::as_str).unwrap_or("");
                        let team_id = payload["team_id"]
                            .as_str()
                            .or_else(|| payload.pointer("/event/team").and_then(Value::as_str))
                            .unwrap_or("");
                        if !slack_user.is_empty() {
                            chat::publish_app_home(s.clone(), team_id.to_string(), slack_user.to_string()).await;
                        }
                    }
                }
                _ => {}
            }
            None
        }
        SlackEnvelope::Interactive { payload } => {
            if payload["type"] == "view_submission" {
                let dedup = chat::view_submission_dedup_key(&payload);
                if let Some(key) = &dedup {
                    if !chat::record_seen_event(s, key) {
                        return None;
                    }
                }
                let resp = chat::handle_view_submission(s, &payload).await;
                if resp.is_some() {
                    if let Some(key) = &dedup {
                        chat::forget_seen_event(s, key);
                    }
                }
                return resp;
            }
            if let Some(dedup_key) = chat::block_actions_dedup_key(&payload) {
                if !chat::record_seen_event(s, &dedup_key) {
                    return None;
                }
            }
            let st = s.clone();
            tokio::spawn(async move {
                chat::handle_block_actions(st, payload).await;
            });
            None
        }
        SlackEnvelope::SlashCommand(cmd) => {
            let trimmed = cmd.text.trim();
            if trimmed.is_empty() {
                if let Err(why) = chat::team_id_matches(s, &cmd.team_id) {
                    return Some(json!({"response_type": "ephemeral", "text": why}));
                }
                let hosts = host_rows(s);
                let online = hosts.iter().filter(|h| h.online).count();
                let card = match chat::principal_for_in_team(s, &cmd.team_id, &cmd.user_id) {
                    Ok(p) => {
                        let sum = pending_summary_for(s, &p);
                        let pending_cnt = sum.approvals.len() + sum.deploys.len();
                        let (online, total) = if p.has("view") { (online, hosts.len()) } else { (0, 0) };
                        chat_cards::slash_summary_card(
                            Some(p.display_name()),
                            &p.perms.roles,
                            online,
                            total,
                            pending_cnt,
                        )
                    }
                    Err(chat::PrincipalError::Unlinked(_)) => {
                        chat_cards::slash_summary_card(None, &[], online, hosts.len(), 0)
                    }
                    Err(err) => json!({"response_type": "ephemeral", "text": err.message()}),
                };
                return Some(card);
            }

            let mut words = trimmed.split_whitespace();
            match words.next().unwrap_or("help") {
                "login" => {
                    if let Err(why) = chat::team_id_matches(s, &cmd.team_id) {
                        return Some(json!({"response_type": "ephemeral", "text": why}));
                    }
                    if words.next().is_some() {
                        return Some(json!({
                            "response_type": "ephemeral",
                            "text": "Plaintext arguments to `/virca login` are blocked for security. Run `/virca login` with no arguments to open the sign-in modal."
                        }));
                    }
                    if cmd.trigger_id.trim().is_empty() {
                        return Some(json!({
                            "response_type": "ephemeral",
                            "text": "Could not open VIRCA sign-in modal (missing trigger_id). Try `/virca login` again from Slack or use `/virca link <code>`."
                        }));
                    }
                    let st = s.clone();
                    let tr = cmd.trigger_id.clone();
                    let view = chat_cards::login_modal(&cmd.channel_id);
                    let res = tokio::task::spawn_blocking(move || {
                        chat_client::call(&st, "views.open", &json!({"trigger_id": tr, "view": view}))
                    })
                    .await;
                    let text = match res {
                        Ok(Ok(_)) => "Opening VIRCA sign-in modal...".to_string(),
                        Ok(Err(e)) => format!("Could not open VIRCA sign-in modal: {e}"),
                        Err(e) => format!("Could not open VIRCA sign-in modal: {e}"),
                    };
                    Some(json!({"response_type": "ephemeral", "text": text}))
                }
                "unlink" | "logout" => {
                    if let Err(why) = chat::team_id_matches(s, &cmd.team_id) {
                        return Some(json!({"response_type": "ephemeral", "text": why}));
                    }
                    let reply = match chat::unlink_by_slack(s, &cmd.user_id) {
                        Ok(Some(u)) => format!("Unlinked Slack from VIRCA account *{u}*."),
                        Ok(None) => "Your Slack account is not linked to any VIRCA account.".to_string(),
                        Err(e) => e.1,
                    };
                    Some(json!({"response_type": "ephemeral", "text": reply}))
                }
                "ask" => Some(json!({
                    "response_type": "ephemeral",
                    "text": "The `/virca ask` slash command was removed because slash commands cannot create threads. Mention `@virca <request>` in a channel or send a DM to `@virca` instead."
                })),
                "link" => {
                    let reply = chat::handle_command_in_team(s, &cmd.team_id, &cmd.user_id, &cmd.channel_id, &cmd.text);
                    Some(json!({"response_type": "ephemeral", "text": reply}))
                }
                _ => {
                    if let Some(q) = parse_read_query(trimmed) {
                        if matches!(q, ChatQuery::Help) {
                            return Some(as_ephemeral(help_payload()));
                        }
                        match chat::principal_for_in_team(s, &cmd.team_id, &cmd.user_id) {
                            Ok(p) => Some(as_ephemeral(execute_read_query(s, &p, &q))),
                            Err(chat::PrincipalError::Unlinked(msg)) => {
                                Some(as_ephemeral(chat_cards::unlinked_ephemeral_card(&msg)))
                            }
                            Err(err) => Some(json!({"response_type": "ephemeral", "text": err.message()})),
                        }
                    } else {
                        Some(as_ephemeral(help_payload()))
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Bytes;
    use axum::extract::{Path, Query};
    use axum::routing::{get, post};
    use axum::{Json, Router};
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    #[test]
    fn parses_url_verification_and_event_callback() {
        let body = br#"{"type":"url_verification","challenge":"abc123xyz"}"#;
        match parse_http_event(body).unwrap() {
            HttpEvent::UrlVerification(c) => assert_eq!(c, "abc123xyz"),
            other => panic!("expected UrlVerification, got {other:?}"),
        }

        let ev = br#"{"type":"event_callback","event_id":"Ev001","event":{"type":"app_mention","text":"hi"}}"#;
        match parse_http_event(ev).unwrap() {
            HttpEvent::Callback(SlackEnvelope::Events { event_id, payload }) => {
                assert_eq!(event_id, "Ev001");
                assert_eq!(payload["event"]["type"], json!("app_mention"));
            }
            other => panic!("expected Callback(Events), got {other:?}"),
        }
    }

    #[test]
    fn strips_bot_mentions_and_parses_shared_read_queries() {
        assert_eq!(strip_leading_bot_mentions("<@UBOT1> hosts", Some("UBOT1")), "hosts");
        assert_eq!(strip_leading_bot_mentions("<@UBOT1|virca>:  pending  ", Some("UBOT1")), "pending");
        assert_eq!(strip_leading_bot_mentions("<@UBOT1> status #42", Some("UBOT1")), "status #42");
        assert_eq!(strip_leading_bot_mentions("<@UBOT1> check nginx on web01", Some("UBOT1")), "check nginx on web01");

        assert_eq!(parse_read_query("hosts"), Some(ChatQuery::Hosts));
        assert_eq!(parse_read_query("PENDING"), Some(ChatQuery::Pending));
        assert_eq!(parse_read_query("status abc-123"), Some(ChatQuery::Status("abc-123".into())));
        assert_eq!(parse_read_query("me"), Some(ChatQuery::Me));
        assert_eq!(parse_read_query("help"), Some(ChatQuery::Help));
        assert_eq!(parse_read_query("hosts on prod"), None);
        assert_eq!(parse_read_query("check disk usage"), None);
    }

    #[test]
    fn trim_context_messages_enforces_10_messages_and_8kb_budget() {
        let msgs: Vec<chat_client::ThreadMessage> = (0..15)
            .map(|i| chat_client::ThreadMessage {
                user: format!("U{i}"),
                text: format!("msg-{i}-{}", "x".repeat(1200)),
                ts: format!("1733.{i:06}"),
            })
            .collect();
        let trimmed = chat_client::trim_context_messages(msgs, 10, 8192);
        assert!(trimmed.len() <= 10, "expected <= 10 messages, got {}", trimmed.len());
        let total_bytes: usize = trimmed.iter().map(|m| m.user.len() + m.ts.len() + m.text.len()).sum();
        assert!(total_bytes <= 8192, "expected <= 8192 bytes, got {total_bytes}");
        assert!(trimmed.last().unwrap().ts == "1733.000014", "most recent message must be preserved");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn cross_transport_event_id_deduplication_and_slash_dispatch() {
        crate::secrets::init_for_test();
        let st = Arc::new(State::for_test());
        crate::ask::enable_builtin_for_test(&st);
        let sock_env = SlackEnvelope::Events {
            event_id: "EvCROSS".into(),
            payload: json!({"type": "event_callback", "event_id": "EvCROSS", "event": {"type": "app_mention"}}),
        };
        assert!(dispatch(&st, sock_env).await.is_none());
        assert!(!chat::record_seen_event(&st, "EvCROSS"));

        let cmd_env = SlackEnvelope::SlashCommand(SlashCommandData {
            user_id: "U1".into(),
            channel_id: "C1".into(),
            text: "help".into(),
            response_url: String::new(),
            ..Default::default()
        });
        let resp = dispatch(&st, cmd_env).await.expect("slash command returns payload");
        assert_eq!(resp["response_type"], json!("ephemeral"));
        assert!(resp["text"].as_str().unwrap().contains("/virca link"));

        // Removed `/virca ask` explains the `@virca` / DM replacement.
        let ask_env = SlackEnvelope::SlashCommand(SlashCommandData {
            user_id: "U1".into(),
            channel_id: "C1".into(),
            text: "ask check disk".into(),
            ..Default::default()
        });
        let ask_resp = dispatch(&st, ask_env).await.unwrap();
        assert_eq!(ask_resp["response_type"], json!("ephemeral"));
        assert!(ask_resp["text"].as_str().unwrap().contains("@virca"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn bot_and_self_messages_ignored_and_thread_lifecycle_follow_ups_parent_and_agent_fallback() {
        crate::secrets::init_for_test();
        let calls: Arc<Mutex<Vec<(String, Value)>>> = Arc::new(Mutex::new(Vec::new()));
        let c = calls.clone();
        let app = Router::new()
            .route(
                "/api/conversations.replies",
                get(|Query(_q): Query<BTreeMap<String, String>>| async {
                    Json(json!({
                        "ok": true,
                        "messages": [
                            {"user": "UALICE", "text": "initial incident report", "ts": "100.001"},
                            {"user": "UBOB", "text": "seeing 502 errors on web01", "ts": "100.002"}
                        ]
                    }))
                }),
            )
            .route(
                "/api/:method",
                post(move |Path(m): Path<String>, body: Bytes| {
                    let c = c.clone();
                    async move {
                        let v: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                        c.lock().unwrap().push((m.clone(), v));
                        if m == "agents.sessions.setStatus" || m == "assistant.threads.setStatus" {
                            return Json(json!({"ok": false, "error": "not_allowed"}));
                        }
                        Json(json!({"ok": true, "ts": "200.001"}))
                    }
                }),
            );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        let base = format!("http://{addr}/api");

        let st = Arc::new(State::for_test());
        crate::ask::enable_builtin_for_test(&st);
        st.store.create_user("boss", "x", "admin", 0).unwrap();
        st.store.create_user("alice", "x", "operator", 0).unwrap();
        let boss = Principal::for_test(&st, "boss", "admin", false);
        chat::update(
            &st,
            &boss,
            &chat::SettingsBody {
                mode: Some("socket".into()),
                bot_token: Some("xoxb-pr5".into()),
                app_token: Some("xapp-pr5".into()),
                api_base: Some(base),
                agent_view: Some(true),
                ..Default::default()
            },
        )
        .unwrap();
        chat::cache_identity(
            &st,
            &chat_client::AuthIdentity {
                team_id: "T1".into(),
                team_name: "Ops".into(),
                bot_user_id: "UBOT".into(),
                bot_id: "B1".into(),
                bot_name: "virca".into(),
            },
        );
        chat::link_user_direct(&st, "UALICE", "T1", "alice", "Alice", "", "boss").unwrap();

        // 1. Bot/self/subtype messages are ignored.
        for (eid, ev) in [
            (
                "EvBot",
                json!({"type": "app_mention", "bot_id": "B9", "user": "UALICE", "channel": "C1", "text": "<@UBOT> hi", "ts": "1.1"}),
            ),
            (
                "EvSelf",
                json!({"type": "message", "channel_type": "im", "user": "UBOT", "channel": "D1", "text": "echo", "ts": "1.2"}),
            ),
            (
                "EvSub",
                json!({"type": "message", "channel_type": "im", "subtype": "message_changed", "user": "UALICE", "channel": "D1", "text": "edit", "ts": "1.3"}),
            ),
        ] {
            dispatch(
                &st,
                SlackEnvelope::Events { event_id: eid.into(), payload: json!({"team_id": "T1", "event": ev}) },
            )
            .await;
        }
        assert!(crate::ask::recent_for_user(&st, "alice", 10).unwrap().is_empty());

        // 2. Mention with free text creates Ask #1, binds chat_thread, adds :eyes:, posts status card, and tolerates agent setStatus not_allowed.
        dispatch(
            &st,
            SlackEnvelope::Events {
                event_id: "EvAsk1".into(),
                payload: json!({
                    "team_id": "T1",
                    "event": {"type": "app_mention", "user": "UALICE", "channel": "C1", "text": "<@UBOT> check nginx logs", "ts": "100.001"}
                }),
            },
        )
        .await;
        let asks1 = crate::ask::recent_for_user(&st, "alice", 10).unwrap();
        assert_eq!(asks1.len(), 1);
        let ask1_id = asks1[0].id;
        assert_eq!(asks1[0].reply_to["thread_ts"], json!("100.001"));
        assert_eq!(asks1[0].reply_to["agent_mode"], json!(true));

        let st_d = st.clone();
        tokio::task::spawn_blocking(move || chat::drain(&st_d)).await.unwrap();
        {
            let c = calls.lock().unwrap();
            assert!(c.iter().any(|(m, b)| m == "reactions.add" && b["name"] == "eyes" && b["timestamp"] == "100.001"));
            assert!(c.iter().any(|(m, b)| m == "chat.postMessage" && b["thread_ts"] == "100.001"));
            assert!(c.iter().any(|(m, _)| m == "agents.sessions.setStatus"));
        }
        // status_ts was persisted back onto ask1.reply_to
        assert_eq!(crate::ask::load(&st, ask1_id).unwrap().unwrap().reply_to["status_ts"], json!("200.001"));
        // Outbox dead letters must remain 0 even though agents.sessions.setStatus returned not_allowed.
        let dead_cnt: i64 =
            st.store.db.lock().unwrap().query_row("SELECT COUNT(*) FROM chat_outbox_dead", [], |r| r.get(0)).unwrap();
        assert_eq!(dead_cnt, 0);

        // 3. Follow-up mention in same open thread appends to existing ask_id's follow_ups.
        dispatch(
            &st,
            SlackEnvelope::Events {
                event_id: "EvFollow1".into(),
                payload: json!({
                    "team_id": "T1",
                    "event": {"type": "app_mention", "user": "UALICE", "channel": "C1", "text": "<@UBOT> also check /var/log/syslog", "ts": "100.005", "thread_ts": "100.001"}
                }),
            },
        )
        .await;
        let ask1_after = crate::ask::load(&st, ask1_id).unwrap().unwrap();
        let fups = ask1_after.payload["follow_ups"].as_array().unwrap();
        assert_eq!(fups.len(), 1);
        assert_eq!(fups[0]["text"], json!("also check /var/log/syslog"));

        // 4. Cancel button marks ask canceled and updates card without cancel button.
        chat::handle_block_actions(
            st.clone(),
            json!({
                "type": "block_actions",
                "team": {"id": "T1"},
                "user": {"id": "UALICE"},
                "channel": {"id": "C1"},
                "actions": [{"action_id": "cancel_ask", "value": format!("cancel_ask:{ask1_id}"), "action_ts": "100.006"}]
            }),
        )
        .await;
        assert_eq!(crate::ask::load(&st, ask1_id).unwrap().unwrap().status, "canceled");
        let st_d2 = st.clone();
        tokio::task::spawn_blocking(move || chat::drain(&st_d2)).await.unwrap();
        {
            let c = calls.lock().unwrap();
            let upd = c.iter().rev().find(|(m, _)| m == "chat.update").expect("card updated on cancel");
            assert!(
                !upd.1["blocks"].to_string().contains("cancel_ask"),
                "cancel button must be removed after cancel: {}",
                upd.1
            );
        }

        // 5. New mention in the now-closed thread creates a NEW ask with parent_ask_id = ask1_id and thread context.
        dispatch(
            &st,
            SlackEnvelope::Events {
                event_id: "EvReopenThread".into(),
                payload: json!({
                    "team_id": "T1",
                    "event": {"type": "app_mention", "user": "UALICE", "channel": "C1", "text": "<@UBOT> try restarting worker", "ts": "100.009", "thread_ts": "100.001"}
                }),
            },
        )
        .await;
        let asks2 = crate::ask::recent_for_user(&st, "alice", 10).unwrap();
        assert_eq!(asks2.len(), 2);
        let ask2 = &asks2[0];
        assert_ne!(ask2.id, ask1_id);
        assert_eq!(ask2.payload["parent_ask_id"], json!(ask1_id));
        assert_eq!(ask2.payload["context_messages"].as_array().unwrap().len(), 2);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn http_events_endpoint_handles_url_verification_and_dedup() {
        use axum::body::Body;
        use axum::extract::ConnectInfo;
        use axum::http::Request;
        use std::net::SocketAddr;
        use tower::ServiceExt;

        crate::secrets::init_for_test();
        let st = Arc::new(State::for_test());
        crate::ask::enable_builtin_for_test(&st);
        st.store.create_user("boss", "x", "admin", 0).unwrap();
        let boss = crate::api_ops::Principal::for_test(&st, "boss", "admin", false);
        chat::update(
            &st,
            &boss,
            &chat::SettingsBody {
                mode: Some("http".into()),
                bot_token: Some("xoxb-test".into()),
                signing_secret: Some("ev-secret".into()),
                ..Default::default()
            },
        )
        .unwrap();

        let body = r#"{"type":"url_verification","challenge":"chal-42"}"#;
        let ts = (virca_proto::now_ms() / 1000).to_string();
        let mut msg = format!("v0:{ts}:").into_bytes();
        msg.extend_from_slice(body.as_bytes());
        let sig = format!("v0={}", hex::encode(chat::hmac_sha256(b"ev-secret", &msg)));

        let mut req = Request::builder()
            .method("POST")
            .uri("/api/chat/slack/events")
            .header("content-type", "application/json")
            .header("x-slack-request-timestamp", ts)
            .header("x-slack-signature", sig)
            .body(Body::from(body))
            .unwrap();
        req.extensions_mut().insert(ConnectInfo("127.0.0.1:6000".parse::<SocketAddr>().unwrap()));
        let res = crate::api::router(st.clone()).oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let bytes = http_body_util::BodyExt::collect(res.into_body()).await.unwrap().to_bytes();
        let v: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["challenge"], json!("chal-42"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn duplicate_view_submission_is_idempotent_while_errors_allow_resubmit() {
        use std::collections::BTreeMap;

        crate::secrets::init_for_test();
        let st = Arc::new(State::for_test());
        crate::ask::enable_builtin_for_test(&st);
        st.store.create_user("boss", "x", "admin", 0).unwrap();
        st.store.create_user("kim", "x", "operator,supervisor", 0).unwrap();
        st.store.add_mcp_token("ai_op", "h", "operator", "boss", 0).unwrap();
        st.store.set_approvers("mcp:ai_op", &["kim".into()], "boss", 0).unwrap();
        let boss = crate::api_ops::Principal::for_test(&st, "boss", "admin", false);
        let op = crate::api_ops::Principal::for_test(&st, "ai_op", "operator", true);
        chat::update(
            &st,
            &boss,
            &chat::SettingsBody {
                mode: Some("http".into()),
                bot_token: Some("xoxb-test".into()),
                signing_secret: Some("sec".into()),
                rules: Some(vec![chat::Rule {
                    channel: "COPS".into(),
                    events: vec!["approvals".into()],
                    ..Default::default()
                }]),
                ..Default::default()
            },
        )
        .unwrap();
        let code = chat::new_link_code(&st, "kim").unwrap()["code"].as_str().unwrap().to_string();
        let linked = chat::handle_command(&st, "UKIM", "COPS", &format!("link {code}"));
        assert!(linked.contains("Linked"), "{linked}");

        let content = "/**\n * @name = f_vs_dedup\n * @description = check\n */\nACTION \"F\" {\n  STEP \"s\" {\n    ok();\n  }\n}\n";
        st.store
            .add_book(
                &crate::repo::NewBook {
                    kind: "flow",
                    name: "f_vs_dedup",
                    content,
                    sha256: "f_vs_dedup",
                    title: "F",
                    description: "",
                    severity: "major",
                    valid: true,
                    last_error: "",
                    by: "mcp:ai_op",
                },
                0,
            )
            .unwrap();
        let f = st.store.book("flow", "f_vs_dedup", None).unwrap().unwrap();
        st.store.add_flow_review("f_vs_dedup", &f.sha256, "kim", "", 0).unwrap();
        let id = crate::approval::request(
            &st,
            &op,
            "flow",
            &f,
            crate::flow::live_severity(&st, &f),
            "",
            &BTreeMap::new(),
            "check",
        )
        .unwrap()["approval_id"]
            .as_str()
            .unwrap()
            .to_string();

        let bad_meta = json!({"value": format!("approval:{id}:0"), "channel": "CWRONG"}).to_string();
        let bad_sub = json!({
            "type": "view_submission",
            "user": {"id": "UKIM"},
            "view": {
                "id": "V1",
                "hash": "H1",
                "callback_id": "reject",
                "private_metadata": bad_meta,
                "state": {"values": {"note": {"note": {"value": "no"}}}}
            }
        });
        assert!(dispatch(&st, SlackEnvelope::Interactive { payload: bad_sub }).await.is_some());

        let ok_meta = json!({"value": format!("approval:{id}:0"), "channel": "COPS"}).to_string();
        let ok_sub = json!({
            "type": "view_submission",
            "user": {"id": "UKIM"},
            "view": {
                "id": "V1",
                "hash": "H1",
                "callback_id": "reject",
                "private_metadata": ok_meta,
                "state": {"values": {"note": {"note": {"value": "not now"}}}}
            }
        });
        assert!(dispatch(&st, SlackEnvelope::Interactive { payload: ok_sub.clone() }).await.is_none());
        assert_eq!(st.store.approval(&id).unwrap().unwrap().status, "rejected");
        assert!(
            dispatch(&st, SlackEnvelope::Interactive { payload: ok_sub }).await.is_none(),
            "duplicate view_submission must return empty 200 OK"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn app_home_opened_tabs_decide_max_enforcement_and_bypass_rejection() {
        crate::secrets::init_for_test();
        let calls: Arc<Mutex<Vec<(String, Value)>>> = Arc::new(Mutex::new(Vec::new()));
        let c = calls.clone();
        let app = Router::new().route(
            "/api/:method",
            post(move |Path(m): Path<String>, body: Bytes| {
                let c = c.clone();
                async move {
                    let v: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                    c.lock().unwrap().push((m, v));
                    Json(json!({"ok": true, "ts": "900.001"}))
                }
            }),
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        let base = format!("http://{addr}/api");

        let st = Arc::new(State::for_test());
        crate::ask::enable_builtin_for_test(&st);
        st.store.create_user("boss", "x", "admin", 0).unwrap();
        st.store.create_user("lead", "x", "admin", 0).unwrap();
        st.store.add_mcp_token("ai_op", "h", "operator", "boss", 0).unwrap();
        st.store.set_approvers("mcp:ai_op", &["lead".into()], "boss", 0).unwrap();
        let boss = Principal::for_test(&st, "boss", "admin", false);
        let op = Principal::for_test(&st, "ai_op", "operator", true);

        // Safe default: if all existing channels are notify_only, effective app_home_decide_max is "off".
        chat::update(
            &st,
            &boss,
            &chat::SettingsBody {
                mode: Some("socket".into()),
                bot_token: Some("xoxb-pr7".into()),
                app_token: Some("xapp-pr7".into()),
                api_base: Some(base),
                rules: Some(vec![chat::Rule {
                    channel: "COPS".into(),
                    events: vec!["approvals".into()],
                    notify_only: true,
                    ..Default::default()
                }]),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(chat::app_home_decide_max_label(&st), "off");

        // Now explicitly configure app_home_decide_max = "major" and normal channel rule.
        chat::update(
            &st,
            &boss,
            &chat::SettingsBody {
                app_home_decide_max: Some("major".into()),
                rules: Some(vec![chat::Rule {
                    channel: "COPS".into(),
                    events: vec!["approvals".into()],
                    ..Default::default()
                }]),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(chat::app_home_decide_max_label(&st), "major");
        chat::link_user_direct(&st, "ULEAD", "T1", "lead", "Lead", "", "boss").unwrap();

        // 1. tab == "messages" must NOT call views.publish.
        dispatch(
            &st,
            SlackEnvelope::Events {
                event_id: "EvMsgTab".into(),
                payload: json!({
                    "team_id": "T1",
                    "event": {"type": "app_home_opened", "user": "ULEAD", "tab": "messages"}
                }),
            },
        )
        .await;
        assert!(
            !calls.lock().unwrap().iter().any(|(m, _)| m == "views.publish"),
            "tab=messages must not publish App Home"
        );

        // Create one warning approval and one critical approval assigned to lead.
        let make_ap = |name: &str, sev: &str| {
            let content = format!("/**\n * @name = {name}\n * @description = test\n */\nACTION \"A\" {{\n  STEP \"s\" {{\n    ok();\n  }}\n}}\n");
            st.store
                .add_book(
                    &crate::repo::NewBook {
                        kind: "flow",
                        name,
                        content: &content,
                        sha256: name,
                        title: "A",
                        description: "",
                        severity: sev,
                        valid: true,
                        last_error: "",
                        by: "mcp:ai_op",
                    },
                    0,
                )
                .unwrap();
            let f = st.store.book("flow", name, None).unwrap().unwrap();
            st.store.add_flow_review(name, &f.sha256, "lead", "", 0).unwrap();
            crate::approval::request(
                &st,
                &op,
                "flow",
                &f,
                crate::flow::live_severity(&st, &f),
                "",
                &BTreeMap::new(),
                "pr7",
            )
            .unwrap()["approval_id"]
                .as_str()
                .unwrap()
                .to_string()
        };
        let ap_warn = make_ap("f_pr7_warn", "warning");
        let ap_crit = make_ap("f_pr7_crit", "critical");

        // 2. tab == "home" calls views.publish showing buttons for warning, NO buttons for critical.
        dispatch(
            &st,
            SlackEnvelope::Events {
                event_id: "EvHomeTab".into(),
                payload: json!({
                    "team_id": "T1",
                    "event": {"type": "app_home_opened", "user": "ULEAD", "tab": "home"}
                }),
            },
        )
        .await;
        {
            let c = calls.lock().unwrap();
            let pub_call = c.iter().rev().find(|(m, _)| m == "views.publish").expect("views.publish called");
            let v_str = pub_call.1["view"].to_string();
            assert!(v_str.contains(&format!("approval:{ap_warn}:0")), "warning button missing: {v_str}");
            assert!(!v_str.contains(&format!("approval:{ap_crit}:0")), "critical button must be hidden: {v_str}");
        }

        // 3. Server-side boundary enforcement: direct UI-bypass Approve on critical from AppHome MUST fail; warning succeeds!
        let crit_err = chat::act_on_surface(
            &st,
            "ULEAD",
            &crate::chat_types::DecisionSurface::AppHome,
            "approve",
            &format!("approval:{ap_crit}:0"),
            "",
        )
        .await;
        assert!(crit_err.is_err(), "critical approval must be rejected in AppHome when ceiling=major");
        assert_eq!(st.store.approval(&ap_crit).unwrap().unwrap().status, "pending");

        chat::act_on_surface(
            &st,
            "ULEAD",
            &crate::chat_types::DecisionSurface::AppHome,
            "approve",
            &format!("approval:{ap_warn}:0"),
            "",
        )
        .await
        .expect("warning approval must succeed in AppHome when ceiling=major");
        assert_eq!(st.store.approval(&ap_warn).unwrap().unwrap().status, "approved");

        // 4. Setting app_home_decide_max = "off" blocks even minor/warning decisions from AppHome.
        chat::update(&st, &boss, &chat::SettingsBody { app_home_decide_max: Some("off".into()), ..Default::default() })
            .unwrap();
        let ap_minor = make_ap("f_pr7_minor", "warning");
        let off_err = chat::act_on_surface(
            &st,
            "ULEAD",
            &crate::chat_types::DecisionSurface::AppHome,
            "approve",
            &format!("approval:{ap_minor}:0"),
            "",
        )
        .await;
        assert!(off_err.is_err(), "AppHome decisions must fail when app_home_decide_max=off");
    }

    #[tokio::test]
    async fn free_text_does_not_queue_ask_and_closes_agent_status_when_runner_disabled() {
        crate::secrets::init_for_test();
        let calls: Arc<Mutex<Vec<(String, Value)>>> = Arc::new(Mutex::new(Vec::new()));
        let c = calls.clone();
        let app = Router::new().route(
            "/api/:method",
            post(move |Path(m): Path<String>, body: Bytes| {
                let c = c.clone();
                async move {
                    let v: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                    c.lock().unwrap().push((m, v));
                    Json(json!({"ok": true, "ts": "300.001"}))
                }
            }),
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        let base = format!("http://{addr}/api");

        let st = Arc::new(State::for_test());
        assert!(!crate::ask::runner_available(&st));
        st.store.create_user("boss", "x", "admin", 0).unwrap();
        st.store.create_user("alice", "x", "operator", 0).unwrap();
        let boss = Principal::for_test(&st, "boss", "admin", false);
        chat::update(
            &st,
            &boss,
            &chat::SettingsBody {
                mode: Some("socket".into()),
                bot_token: Some("xoxb-no-ai".into()),
                app_token: Some("xapp-no-ai".into()),
                api_base: Some(base),
                agent_view: Some(true),
                ..Default::default()
            },
        )
        .unwrap();
        chat::cache_identity(
            &st,
            &chat_client::AuthIdentity {
                team_id: "T1".into(),
                team_name: "Ops".into(),
                bot_user_id: "UBOT".into(),
                bot_id: "B1".into(),
                bot_name: "virca".into(),
            },
        );
        chat::link_user_direct(&st, "UALICE", "T1", "alice", "Alice", "", "boss").unwrap();

        dispatch(
            &st,
            SlackEnvelope::Events {
                event_id: "EvNoAi1".into(),
                payload: json!({
                    "team_id": "T1",
                    "event": {"type": "message", "channel_type": "im", "user": "UALICE", "channel": "D1", "text": "하이", "ts": "400.001"}
                }),
            },
        )
        .await;

        assert!(
            crate::ask::recent_for_user(&st, "alice", 10).unwrap().is_empty(),
            "free-text DM must not queue Ask when no AI API profile is configured"
        );
        let st_d = st.clone();
        tokio::task::spawn_blocking(move || chat::drain(&st_d)).await.unwrap();
        let c = calls.lock().unwrap();
        assert!(!c.iter().any(|(m, _)| m == "reactions.add"), "should not add :eyes: reaction when runner is disabled");
        assert!(
            c.iter().any(|(m, b)| m == "chat.postMessage"
                && b["thread_ts"] == "400.001"
                && b["text"].as_str().unwrap_or("").contains("ai not configured")),
            "expected guidance reply in thread, got: {:?}",
            *c
        );
        assert!(
            c.iter().any(|(m, b)| m == "agents.sessions.setStatus"
                && b["thread_ts"] == "400.001"
                && b["status"] == "closed"),
            "expected agents.sessions.setStatus closed to clear spinner, got: {:?}",
            *c
        );
    }

    fn slack_state(runner: bool) -> Arc<State> {
        crate::secrets::init_for_test();
        let st = Arc::new(State::for_test());
        if runner {
            crate::ask::enable_builtin_for_test(&st);
        }
        st.store.create_user("boss", "x", "admin", 0).unwrap();
        let boss = Principal::for_test(&st, "boss", "admin", false);
        chat::update(
            &st,
            &boss,
            &chat::SettingsBody {
                mode: Some("socket".into()),
                bot_token: Some("xoxb-t".into()),
                app_token: Some("xapp-t".into()),
                api_base: Some("http://127.0.0.1:9/api".into()),
                ..Default::default()
            },
        )
        .unwrap();
        chat::cache_identity(
            &st,
            &chat_client::AuthIdentity {
                team_id: "T1".into(),
                team_name: "Ops".into(),
                bot_user_id: "UBOT".into(),
                bot_id: "B1".into(),
                bot_name: "virca".into(),
            },
        );
        st
    }

    fn mention(user: &str, text: &str, ts: &str, thread_ts: Option<&str>) -> SlackEnvelope {
        let mut ev = json!({"type": "app_mention", "user": user, "channel": "C1", "text": text, "ts": ts});
        if let Some(t) = thread_ts {
            ev["thread_ts"] = json!(t);
        }
        SlackEnvelope::Events { event_id: format!("Ev{user}{ts}"), payload: json!({"team_id": "T1", "event": ev}) }
    }

    fn follow_up_users(st: &State, id: i64) -> Vec<String> {
        crate::ask::load(st, id).unwrap().unwrap().payload["follow_ups"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["user"].as_str().unwrap_or("").to_string())
            .collect()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn only_the_requester_or_ask_managers_follow_up_on_an_open_ask() {
        let st = slack_state(true);
        st.store.create_user("alice", "x", "operator", 0).unwrap();
        st.store.create_user("bob", "x", "viewer", 0).unwrap();
        chat::link_user_direct(&st, "UALICE", "T1", "alice", "Alice", "", "boss").unwrap();
        chat::link_user_direct(&st, "UBOB", "T1", "bob", "Bob", "", "boss").unwrap();
        chat::link_user_direct(&st, "UBOSS", "T1", "boss", "Boss", "", "boss").unwrap();

        dispatch(&st, mention("UALICE", "<@UBOT> check nginx logs", "100.001", None)).await;
        let id = crate::ask::recent_for_user(&st, "alice", 10).unwrap()[0].id;

        dispatch(&st, mention("UBOB", "<@UBOT> also restart every service", "100.002", Some("100.001"))).await;
        assert!(follow_up_users(&st, id).is_empty(), "bob's text must not join alice's Ask");
        assert!(crate::ask::recent_for_user(&st, "bob", 10).unwrap().is_empty());
        let th = chat::get_thread(&st, "T1", "C1", "100.001").unwrap();
        assert_eq!((th.ask_id, th.requester.as_str()), (id, "alice"), "thread binding must stay alice's");
        let refusal: i64 = st
            .store
            .db
            .lock()
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM chat_outbox WHERE op='ephemeral' AND slack_user='UBOB' AND payload LIKE '%requester%'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(refusal, 1, "bob gets a private refusal");

        dispatch(&st, mention("UALICE", "<@UBOT> also syslog", "100.003", Some("100.001"))).await;
        dispatch(&st, mention("UBOSS", "<@UBOT> admin note", "100.004", Some("100.001"))).await;
        assert_eq!(follow_up_users(&st, id), vec!["alice".to_string(), "boss".to_string()]);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn slack_read_queries_require_view_like_the_web_api() {
        let st = slack_state(false);
        st.store
            .upsert_hello(
                &virca_proto::msg::Hello {
                    virca_id: "id-1".into(),
                    version: "0.1.0".into(),
                    hostname: "secret-db-01".into(),
                    os_type: "linux".into(),
                    os_name: "ubuntu".into(),
                    os_version: "24.04".into(),
                    os_arch: "amd64".into(),
                    action_group: "linux".into(),
                    tags: vec![],
                    fingerprint: String::new(),
                    cores: 4,
                    heartbeat_interval_sec: 5,
                    started_ms: 1,
                    run_user: String::new(),
                },
                "accepted",
                10,
            )
            .unwrap();
        st.store.create_user("kim", "x", "operator,supervisor", 0).unwrap();
        st.store.add_mcp_token("ai_op", "h", "operator", "boss", 0).unwrap();
        st.store.set_approvers("mcp:ai_op", &["kim".into()], "boss", 0).unwrap();
        let op = Principal::for_test(&st, "ai_op", "operator", true);
        let content =
            "/**\n * @name = f_x\n * @description = check\n */\nACTION \"F\" {\n  STEP \"s\" {\n    ok();\n  }\n}\n";
        st.store
            .add_book(
                &crate::repo::NewBook {
                    kind: "flow",
                    name: "f_x",
                    content,
                    sha256: "f_x",
                    title: "F",
                    description: "",
                    severity: "major",
                    valid: true,
                    last_error: "",
                    by: "mcp:ai_op",
                },
                0,
            )
            .unwrap();
        let f = st.store.book("flow", "f_x", None).unwrap().unwrap();
        st.store.add_flow_review("f_x", &f.sha256, "kim", "", 0).unwrap();
        let ap = crate::approval::request(
            &st,
            &op,
            "flow",
            &f,
            crate::flow::live_severity(&st, &f),
            "",
            &BTreeMap::new(),
            "r",
        )
        .unwrap()["approval_id"]
            .as_str()
            .unwrap()
            .to_string();

        st.store
            .put_role(
                &crate::perms::Role {
                    name: "notify-only".into(),
                    description: String::new(),
                    permissions: vec!["notify.self".into()],
                    decide_max: String::new(),
                    run_max: String::new(),
                    builtin: false,
                },
                "boss",
                0,
            )
            .unwrap();
        st.store.create_user("carol", "x", "notify-only", 0).unwrap();
        st.store.create_user("vic", "x", "viewer", 0).unwrap();
        chat::link_user_direct(&st, "UCAROL", "T1", "carol", "Carol", "", "boss").unwrap();
        let carol = Principal::for_test(&st, "carol", "notify-only", false);
        let vic = Principal::for_test(&st, "vic", "viewer", false);
        let denied = carol.need("view").unwrap_err().1;

        for q in [ChatQuery::Hosts, ChatQuery::Pending, ChatQuery::Status(ap.clone())] {
            let out = execute_read_query(&st, &carol, &q);
            assert_eq!(out, json!({"text": denied}), "{q:?} must be refused without view");
        }
        assert!(execute_read_query(&st, &vic, &ChatQuery::Hosts).to_string().contains("secret-db-01"));
        assert!(execute_read_query(&st, &vic, &ChatQuery::Status(ap.clone())).to_string().contains("Severity"));

        let summary = dispatch(
            &st,
            SlackEnvelope::SlashCommand(SlashCommandData {
                user_id: "UCAROL".into(),
                team_id: "T1".into(),
                channel_id: "C1".into(),
                ..Default::default()
            }),
        )
        .await
        .unwrap()
        .to_string();
        assert!(!summary.contains("0/1"), "slash summary must not count hosts without view: {summary}");
    }

    #[test]
    fn strips_only_the_bots_own_leading_mention() {
        assert_eq!(strip_leading_bot_mentions("<@UBOT> <@UBOB> check disk", Some("UBOT")), "<@UBOB> check disk");
        assert_eq!(strip_leading_bot_mentions("<@UBOT> <@UBOT|virca> hosts", Some("UBOT")), "hosts");
        assert_eq!(strip_leading_bot_mentions("<@UBOB> hosts", None), "hosts");
    }

    #[test]
    fn status_finds_book_runs_by_br_exid_and_flow_runs_by_fw_exid() {
        let st = slack_state(false);
        let boss = Principal::for_test(&st, "boss", "admin", false);
        chat::update(
            &st,
            &boss,
            &chat::SettingsBody { web_url: Some("https://virca.example".into()), ..Default::default() },
        )
        .unwrap();
        let add = |kind: &'static str, name: &'static str| {
            st.store
                .add_book(
                    &crate::repo::NewBook {
                        kind,
                        name,
                        content: "",
                        sha256: name,
                        title: name,
                        description: "",
                        severity: "minor",
                        valid: true,
                        last_error: "",
                        by: "boss",
                    },
                    0,
                )
                .unwrap();
            st.store.book(kind, name, None).unwrap().unwrap()
        };
        let flow = add("flow", "f_disk");
        let book = add("book", "b_disk");
        let (fw, br) = ("1765000000000001", "1765000000000002");
        st.store.add_flow_run(fw, &flow, &json!({}), "boss", false, None, 1).unwrap();
        st.store.add_execution(br, &book, "vid-9", "web-9", fw, &json!({}), "boss", "sent", 2).unwrap();
        st.store.exec_done(br, "completed", &json!({"ok": true}), "", "", 3, 4).unwrap();

        let run = execute_read_query(&st, &boss, &ChatQuery::Status(br.into())).to_string();
        assert!(run.contains(&format!("Book run {br}")), "{run}");
        assert!(run.contains("web-9") && run.contains("b_disk") && run.contains("completed"), "{run}");
        assert!(run.contains(&format!("https://virca.example/#runs/exec/{br}")), "{run}");

        let flow_run = execute_read_query(&st, &boss, &ChatQuery::Status(format!("#{fw}"))).to_string();
        assert!(flow_run.contains(&format!("Flow run {fw}")) && flow_run.contains("f_disk"), "{flow_run}");
        assert!(flow_run.contains(&format!("https://virca.example/#runs/flow/{fw}")), "{flow_run}");

        let usage = execute_read_query(&st, &boss, &ChatQuery::Status(String::new())).to_string();
        assert!(usage.contains("br_exid | fw_exid"), "{usage}");
        let (summary, requester) = chat::format_run_summary(&st, br, "completed", "");
        assert!(summary.contains("`b_disk` on `web-9`") && summary.contains("\"ok\""), "{summary}");
        assert_eq!(requester.as_deref(), Some("boss"));
        let (flow_summary, _) = chat::format_run_summary(&st, fw, "completed", "done");
        assert!(flow_summary.contains("Flow run completed") && flow_summary.contains("`f_disk`"), "{flow_summary}");
    }
}
