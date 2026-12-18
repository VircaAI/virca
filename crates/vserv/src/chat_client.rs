// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::HashSet;
use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::chat_types::{SlackChannel, SlackMember};
use crate::registry::State;

const PERMANENT_ERRORS: &[&str] = &[
    "channel_not_found",
    "not_in_channel",
    "invalid_auth",
    "not_authed",
    "account_inactive",
    "token_revoked",
    "link_disabled",
    "is_archived",
    "user_not_in_channel",
    "invalid_blocks",
    "missing_scope",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SlackError {
    RateLimited { method: String, retry_after_ms: i64 },
    Permanent { method: String, code: String },
    Transient { method: String, detail: String },
}

impl SlackError {
    pub fn is_permanent(&self) -> bool {
        matches!(self, Self::Permanent { .. })
    }

    pub fn retry_after_ms(&self) -> Option<i64> {
        match self {
            Self::RateLimited { retry_after_ms, .. } => Some(*retry_after_ms),
            _ => None,
        }
    }
}

impl fmt::Display for SlackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RateLimited { method, retry_after_ms } => {
                write!(f, "{method}: rate_limited (retry after {}ms)", retry_after_ms)
            }
            Self::Permanent { method, code } => write!(f, "{method}: {code}"),
            Self::Transient { method, detail } => write!(f, "{method}: {detail}"),
        }
    }
}

pub fn parse_retry_after_ms(header: Option<&str>) -> i64 {
    let secs = header.and_then(|v| v.trim().parse::<f64>().ok()).filter(|v| v.is_finite() && *v > 0.0).unwrap_or(5.0);
    let ms = (secs * 1000.0).ceil() as i64;
    ms.clamp(1_000, 300_000)
}

fn is_permanent_code(code: &str) -> bool {
    PERMANENT_ERRORS.iter().any(|x| code.contains(x))
}

fn parse_slack_response(method: &str, res: Result<ureq::Response, ureq::Error>) -> Result<Value, SlackError> {
    match res {
        Ok(resp) => {
            let text = resp
                .into_string()
                .map_err(|e| SlackError::Transient { method: method.into(), detail: e.to_string() })?;
            let v: Value = serde_json::from_str(&text)
                .map_err(|e| SlackError::Transient { method: method.into(), detail: e.to_string() })?;
            if v["ok"].as_bool() == Some(true) {
                Ok(v)
            } else {
                let code = v["error"].as_str().unwrap_or("not ok").to_string();
                if is_permanent_code(&code) {
                    Err(SlackError::Permanent { method: method.into(), code })
                } else {
                    Err(SlackError::Transient { method: method.into(), detail: code })
                }
            }
        }
        Err(ureq::Error::Status(429, resp)) => {
            let retry_after_ms = parse_retry_after_ms(resp.header("retry-after"));
            Err(SlackError::RateLimited { method: method.into(), retry_after_ms })
        }
        Err(ureq::Error::Status(code, resp)) => {
            let body_text = resp.into_string().unwrap_or_default();
            if let Ok(v) = serde_json::from_str::<Value>(&body_text) {
                if let Some(err_code) = v["error"].as_str() {
                    if is_permanent_code(err_code) {
                        return Err(SlackError::Permanent { method: method.into(), code: err_code.into() });
                    }
                }
            }
            Err(SlackError::Transient { method: method.into(), detail: format!("HTTP {code}") })
        }
        Err(e) => Err(SlackError::Transient { method: method.into(), detail: e.to_string() }),
    }
}

pub fn call_with_token(s: &State, token: &str, method: &str, body: &Value) -> Result<Value, SlackError> {
    let url = format!("{}/{method}", crate::chat::api_base(s));
    let res = s
        .chat
        .http
        .post(&url)
        .set("content-type", "application/json; charset=utf-8")
        .set("authorization", &format!("Bearer {token}"))
        .send_string(&body.to_string());
    parse_slack_response(method, res)
}

pub fn get_with_token(s: &State, token: &str, method: &str, query: &[(&str, &str)]) -> Result<Value, SlackError> {
    let url = format!("{}/{method}", crate::chat::api_base(s));
    let mut req = s.chat.http.get(&url).set("authorization", &format!("Bearer {token}"));
    for (k, v) in query {
        req = req.query(k, v);
    }
    parse_slack_response(method, req.call())
}

pub fn call(s: &State, method: &str, body: &Value) -> Result<Value, SlackError> {
    let token = crate::chat::bot_token(s)
        .ok_or_else(|| SlackError::Permanent { method: method.into(), code: "no bot token".into() })?;
    call_with_token(s, &token, method, body)
}

pub fn post_response_url(s: &State, response_url: &str, body: &Value) -> Result<(), SlackError> {
    let url = response_url.trim();
    if url.is_empty() || !crate::llm::https_or_loopback(url) {
        return Err(SlackError::Permanent { method: "response_url".into(), code: "invalid response_url".into() });
    }
    let res =
        s.chat.http.post(url).set("content-type", "application/json; charset=utf-8").send_string(&body.to_string());
    match res {
        Ok(_) => Ok(()),
        Err(ureq::Error::Status(429, resp)) => {
            let retry_after_ms = parse_retry_after_ms(resp.header("retry-after"));
            Err(SlackError::RateLimited { method: "response_url".into(), retry_after_ms })
        }
        Err(ureq::Error::Status(code, _)) if (400..500).contains(&code) => {
            Err(SlackError::Permanent { method: "response_url".into(), code: format!("HTTP {code}") })
        }
        Err(e) => Err(SlackError::Transient { method: "response_url".into(), detail: e.to_string() }),
    }
}

pub fn open_dm(s: &State, slack_user: &str) -> Result<String, SlackError> {
    if let Some(ch) = s.chat.dm_channels.lock().unwrap().get(slack_user).cloned() {
        return Ok(ch);
    }
    let v = call(s, "conversations.open", &json!({"users": slack_user}))?;
    let ch = v
        .pointer("/channel/id")
        .and_then(Value::as_str)
        .filter(|c| !c.is_empty())
        .ok_or_else(|| SlackError::Transient {
            method: "conversations.open".into(),
            detail: "missing channel.id".into(),
        })?
        .to_string();
    s.chat.dm_channels.lock().unwrap().insert(slack_user.to_string(), ch.clone());
    Ok(ch)
}

pub fn evict_dm(s: &State, slack_user: &str) {
    s.chat.dm_channels.lock().unwrap().remove(slack_user);
}

pub fn clear_dm_cache(s: &State) {
    s.chat.dm_channels.lock().unwrap().clear();
}

pub fn clear_channel_cache(s: &State) {
    *s.chat.channels.lock().unwrap() = None;
}

pub fn clear_member_cache(s: &State) {
    *s.chat.members.lock().unwrap() = None;
}

fn parse_member(u: &Value) -> Option<SlackMember> {
    let id = u["id"].as_str().unwrap_or("").trim();
    if id.is_empty() {
        return None;
    }
    let name = u["name"].as_str().unwrap_or("").trim().to_string();
    let display_name = u.pointer("/profile/display_name").and_then(Value::as_str).unwrap_or("").trim().to_string();
    let real_name = u
        .pointer("/profile/real_name")
        .and_then(Value::as_str)
        .or_else(|| u["real_name"].as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let email = u.pointer("/profile/email").and_then(Value::as_str).unwrap_or("").trim().to_string();
    let is_bot = u["is_bot"].as_bool().unwrap_or(false);
    Some(SlackMember { id: id.to_string(), name, display_name, real_name, email, is_bot })
}

fn member_sort_key(m: &SlackMember) -> String {
    let label = if !m.display_name.is_empty() {
        &m.display_name
    } else if !m.real_name.is_empty() {
        &m.real_name
    } else {
        &m.name
    };
    label.to_ascii_lowercase()
}

pub fn list_members(s: &State) -> Result<Vec<SlackMember>, SlackError> {
    let token = crate::chat::bot_token(s)
        .ok_or_else(|| SlackError::Permanent { method: "users.list".into(), code: "no bot token".into() })?;
    let mut out = Vec::new();
    let mut seen_ids = HashSet::new();
    let mut seen_cursors = HashSet::new();
    let mut cursor = String::new();
    for _ in 0..25 {
        let mut query = vec![("limit", "200")];
        if !cursor.is_empty() {
            query.push(("cursor", cursor.as_str()));
        }
        let v = get_with_token(s, &token, "users.list", &query)?;
        if let Some(arr) = v["members"].as_array() {
            for u in arr {
                if u["deleted"].as_bool() == Some(true) || u["is_bot"].as_bool() == Some(true) {
                    continue;
                }
                let Some(member) = parse_member(u) else {
                    continue;
                };
                if member.id == "USLACKBOT" || !seen_ids.insert(member.id.clone()) {
                    continue;
                }
                out.push(member);
            }
        }
        let next = v.pointer("/response_metadata/next_cursor").and_then(Value::as_str).unwrap_or("").trim().to_string();
        if next.is_empty() || !seen_cursors.insert(next.clone()) {
            break;
        }
        cursor = next;
    }
    out.sort_by(|a, b| member_sort_key(a).cmp(&member_sort_key(b)).then_with(|| a.id.cmp(&b.id)));
    Ok(out)
}

pub fn user_info(s: &State, slack_user: &str) -> Result<SlackMember, SlackError> {
    let token = crate::chat::bot_token(s)
        .ok_or_else(|| SlackError::Permanent { method: "users.info".into(), code: "no bot token".into() })?;
    let v = get_with_token(s, &token, "users.info", &[("user", slack_user)])?;
    parse_member(&v["user"])
        .ok_or_else(|| SlackError::Transient { method: "users.info".into(), detail: "missing user".into() })
}

pub fn list_channels(s: &State) -> Result<Vec<SlackChannel>, SlackError> {
    let token = crate::chat::bot_token(s)
        .ok_or_else(|| SlackError::Permanent { method: "conversations.list".into(), code: "no bot token".into() })?;
    let mut out = Vec::new();
    let mut seen_ids = HashSet::new();
    let mut seen_cursors = HashSet::new();
    let mut cursor = String::new();
    for _ in 0..25 {
        let mut query =
            vec![("types", "public_channel,private_channel"), ("exclude_archived", "true"), ("limit", "200")];
        if !cursor.is_empty() {
            query.push(("cursor", cursor.as_str()));
        }
        let v = get_with_token(s, &token, "conversations.list", &query)?;
        if let Some(arr) = v["channels"].as_array() {
            for ch in arr {
                if ch["is_archived"].as_bool() == Some(true) {
                    continue;
                }
                let id = ch["id"].as_str().unwrap_or("").trim();
                let name = ch["name"].as_str().unwrap_or("").trim();
                if id.is_empty() || name.is_empty() || !seen_ids.insert(id.to_string()) {
                    continue;
                }
                out.push(SlackChannel {
                    id: id.to_string(),
                    name: name.to_string(),
                    is_private: ch["is_private"].as_bool().unwrap_or(false),
                    is_member: ch["is_member"].as_bool().unwrap_or(false),
                });
            }
        }
        let next = v.pointer("/response_metadata/next_cursor").and_then(Value::as_str).unwrap_or("").trim().to_string();
        if next.is_empty() || !seen_cursors.insert(next.clone()) {
            break;
        }
        cursor = next;
    }
    out.sort_by(|a, b| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()).then_with(|| a.id.cmp(&b.id)));
    Ok(out)
}

#[derive(Debug, Clone, Default)]
pub struct AuthIdentity {
    pub team_id: String,
    pub team_name: String,
    pub bot_user_id: String,
    pub bot_id: String,
    pub bot_name: String,
}

pub fn auth_test(s: &State) -> Result<AuthIdentity, SlackError> {
    let v = call(s, "auth.test", &json!({}))?;
    Ok(AuthIdentity {
        team_id: v["team_id"].as_str().unwrap_or("").to_string(),
        team_name: v["team"].as_str().unwrap_or("").to_string(),
        bot_user_id: v["user_id"].as_str().unwrap_or("").to_string(),
        bot_id: v["bot_id"].as_str().unwrap_or("").to_string(),
        bot_name: v["user"].as_str().unwrap_or("").to_string(),
    })
}

pub fn connections_open(s: &State) -> Result<String, SlackError> {
    let token = crate::chat::app_token(s)
        .ok_or_else(|| SlackError::Permanent { method: "apps.connections.open".into(), code: "no app token".into() })?;
    let v = call_with_token(s, &token, "apps.connections.open", &json!({}))?;
    let url = v["url"]
        .as_str()
        .filter(|u| !u.is_empty())
        .ok_or_else(|| SlackError::Transient { method: "apps.connections.open".into(), detail: "missing url".into() })?
        .to_string();
    Ok(url)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreadMessage {
    pub user: String,
    pub text: String,
    pub ts: String,
}

fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

/// Keeps the most recent `max_messages` thread messages while enforcing a total `max_bytes` UTF-8 budget.
pub fn trim_context_messages(msgs: Vec<ThreadMessage>, max_messages: usize, max_bytes: usize) -> Vec<ThreadMessage> {
    if max_messages == 0 || max_bytes == 0 || msgs.is_empty() {
        return Vec::new();
    }
    let start = msgs.len().saturating_sub(max_messages);
    let recent = &msgs[start..];
    let mut kept_rev: Vec<ThreadMessage> = Vec::with_capacity(recent.len());
    let mut used = 0usize;
    for m in recent.iter().rev() {
        let overhead = m.user.len() + m.ts.len() + 32;
        if used + overhead >= max_bytes {
            break;
        }
        let avail = max_bytes - used - overhead;
        let text = truncate_utf8(&m.text, avail);
        used += overhead + text.len();
        kept_rev.push(ThreadMessage { user: m.user.clone(), text, ts: m.ts.clone() });
        if used >= max_bytes {
            break;
        }
    }
    kept_rev.reverse();
    kept_rev
}

pub fn thread_replies(
    s: &State,
    channel: &str,
    thread_ts: &str,
    max_messages: usize,
    max_bytes: usize,
) -> Result<Vec<ThreadMessage>, SlackError> {
    let token = crate::chat::bot_token(s)
        .ok_or_else(|| SlackError::Permanent { method: "conversations.replies".into(), code: "no bot token".into() })?;
    let v = get_with_token(
        s,
        &token,
        "conversations.replies",
        &[("channel", channel), ("ts", thread_ts), ("limit", "50")],
    )?;
    let mut out = Vec::new();
    if let Some(arr) = v["messages"].as_array() {
        for m in arr {
            let text = m["text"].as_str().unwrap_or("").trim();
            if text.is_empty() {
                continue;
            }
            let user = m["user"].as_str().or_else(|| m["bot_id"].as_str()).unwrap_or("").to_string();
            let ts = m["ts"].as_str().unwrap_or("").to_string();
            out.push(ThreadMessage { user, text: text.to_string(), ts });
        }
    }
    Ok(trim_context_messages(out, max_messages, max_bytes))
}

pub fn add_reaction(s: &State, channel: &str, timestamp: &str, name: &str) -> Result<(), SlackError> {
    match call(s, "reactions.add", &json!({"channel": channel, "timestamp": timestamp, "name": name})) {
        Ok(_) => Ok(()),
        Err(SlackError::Transient { detail, .. }) if detail.contains("already_reacted") => Ok(()),
        Err(SlackError::Permanent { code, .. }) if code.contains("already_reacted") => Ok(()),
        Err(e) => Err(e),
    }
}

pub fn remove_reaction(s: &State, channel: &str, timestamp: &str, name: &str) -> Result<(), SlackError> {
    match call(s, "reactions.remove", &json!({"channel": channel, "timestamp": timestamp, "name": name})) {
        Ok(_) => Ok(()),
        Err(SlackError::Transient { detail, .. }) if detail.contains("no_reaction") => Ok(()),
        Err(SlackError::Permanent { code, .. }) if code.contains("no_reaction") => Ok(()),
        Err(e) => Err(e),
    }
}

pub fn is_agent_unsupported_error(e: &SlackError) -> bool {
    let msg = match e {
        SlackError::Permanent { code, .. } => code.as_str(),
        SlackError::Transient { detail, .. } => detail.as_str(),
        SlackError::RateLimited { .. } => return false,
    };
    [
        "not_allowed",
        "missing_scope",
        "unknown_method",
        "not_allowed_token_type",
        "method_not_supported",
        "channel_not_found",
        "thread_not_found",
        "invalid_arguments",
    ]
    .iter()
    .any(|k| msg.contains(k))
}

/// Progressive enhancement: sets Slack AI Agent session status (`processing`/`suspended`/`closed`)
/// with compatibility fallback to `assistant.threads.setStatus`. Unsupported errors are ignored cleanly.
pub fn set_agent_status(s: &State, channel: &str, thread_ts: &str, status: &str) -> Result<(), SlackError> {
    let body = json!({
        "channel_id": channel,
        "thread_ts": thread_ts,
        "status": status,
    });
    match call(s, "agents.sessions.setStatus", &body) {
        Ok(_) => Ok(()),
        Err(e) if is_agent_unsupported_error(&e) => {
            let legacy_status = match status {
                "processing" | "active" => "Working on your VIRCA request...",
                "suspended" => "Waiting for approval...",
                _ => "",
            };
            let legacy = json!({
                "channel_id": channel,
                "thread_ts": thread_ts,
                "status": legacy_status,
            });
            match call(s, "assistant.threads.setStatus", &legacy) {
                Ok(_) => Ok(()),
                Err(e2) if is_agent_unsupported_error(&e2) => Ok(()),
                Err(_) => Ok(()),
            }
        }
        Err(_) => Ok(()),
    }
}

pub fn views_publish(s: &State, user_id: &str, view: &Value) -> Result<Value, SlackError> {
    call(s, "views.publish", &json!({"user_id": user_id, "view": view}))
}
