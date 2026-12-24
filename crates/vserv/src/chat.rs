// SPDX-License-Identifier: AGPL-3.0-only

//! Chat (Slack): requests go to the channels their rules pick, and people decide them there.
//!
//! There is no chat role. A Slack user links to a VIRCA account and every button press is judged
//! with that account's own roles and approval lines. A channel rule can only narrow what may be done
//! in that channel (roles, ceiling, notify only), never widen it.
//!
//! Outgoing messages go through an outbox table that a background task sends, so a slow or broken
//! Slack never blocks a request. Incoming calls are accepted only with a valid Slack signature.

use std::collections::{BTreeSet, HashSet};
use std::sync::Arc;

use actionbook::Severity;
use axum::body::Bytes;
use axum::extract::{Path, Query, State as AxState};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use virca_proto::now_ms;

use crate::api::{err, ApiResult, Auth};
use crate::api_ops::Principal;
use crate::chat_cards;
use crate::chat_client::{self, SlackError};
use crate::chat_ingest::{self, HttpEvent};
use crate::chat_types::{
    ChannelCache, ConnectionState, DecisionSurface, LinkRequest, MemberCache, SlackAction, SlackEnvelope, SlackMode,
    SlashCommandData,
};
use crate::registry::State;

const MODE: &str = "chat.slack.mode";
const BOT_TOKEN: &str = "chat.slack.bot_token";
const APP_TOKEN: &str = "chat.slack.app_token";
const SIGNING_SECRET: &str = "chat.slack.signing_secret";
const TEAM_ID: &str = "chat.slack.team_id";
const TEAM_NAME: &str = "chat.slack.team_name";
const BOT_USER_ID: &str = "chat.slack.bot_user_id";
const BOT_ID: &str = "chat.slack.bot_id";
const BOT_NAME: &str = "chat.slack.bot_name";
const AGENT_VIEW: &str = "chat.slack.agent_view";
const ALLOW_EMAIL_MATCH: &str = "chat.slack.allow_email_match";
const APP_HOME_DECIDE_MAX: &str = "chat.slack.app_home_decide_max";
const API_BASE: &str = "chat.slack.api_base";
const WEB_URL: &str = "chat.web_url";
const RULES: &str = "chat.rules";
const DEFAULT_API_BASE: &str = "https://slack.com/api";
const MAX_SKEW_SEC: i64 = 300;
const LINK_CODE_MS: i64 = 10 * 60_000;
const CHANNEL_CACHE_TTL_MS: i64 = 60_000;
const MEMBER_CACHE_TTL_MS: i64 = 60_000;
const MAX_TRIES: i64 = 5;
const MAX_RULES: usize = 50;

pub const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS chat_link (
  slack_user  TEXT PRIMARY KEY,
  username    TEXT NOT NULL UNIQUE,
  linked_ms   INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS chat_link_code (
  code_hash   TEXT PRIMARY KEY,
  username    TEXT NOT NULL,
  expires_ms  INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS chat_message (
  kind        TEXT NOT NULL,   -- approval | deploy | proposal
  ref         TEXT NOT NULL,
  channel     TEXT NOT NULL,
  ts          TEXT NOT NULL,
  PRIMARY KEY (kind, ref, channel)
);
CREATE TABLE IF NOT EXISTS chat_outbox (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  op          TEXT NOT NULL,
  kind        TEXT NOT NULL DEFAULT '',
  ref         TEXT NOT NULL DEFAULT '',
  channel     TEXT NOT NULL,
  slack_user  TEXT NOT NULL DEFAULT '',
  payload     TEXT NOT NULL,
  tries       INTEGER NOT NULL DEFAULT 0,
  next_ms     INTEGER NOT NULL DEFAULT 0,
  created_ms  INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS chat_seen_event (
  event_id    TEXT PRIMARY KEY,
  received_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS chat_seen_event_ts ON chat_seen_event(received_ms);
CREATE TABLE IF NOT EXISTS chat_outbox_dead (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  op          TEXT NOT NULL,
  kind        TEXT NOT NULL,
  ref         TEXT NOT NULL,
  channel     TEXT NOT NULL,
  error       TEXT NOT NULL,
  failed_ms   INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS chat_link_request (
  slack_user   TEXT PRIMARY KEY,
  team_id      TEXT NOT NULL DEFAULT '',
  display_name TEXT NOT NULL DEFAULT '',
  slack_email  TEXT NOT NULL DEFAULT '',
  note         TEXT NOT NULL DEFAULT '',
  requested_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS chat_thread (
  team_id     TEXT NOT NULL DEFAULT '',
  channel     TEXT NOT NULL,
  thread_ts   TEXT NOT NULL,
  ask_id      INTEGER NOT NULL,
  requester   TEXT NOT NULL,
  is_dm       INTEGER NOT NULL DEFAULT 0,
  agent_mode  INTEGER NOT NULL DEFAULT 0,
  created_ms  INTEGER NOT NULL,
  last_ms     INTEGER NOT NULL,
  PRIMARY KEY (team_id, channel, thread_ts)
);
CREATE INDEX IF NOT EXISTS chat_thread_ask ON chat_thread(ask_id);
";

// ---- settings and rules -----------------------------------------------------------

/// Which events a channel gets, for what, and what may be decided there.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct Rule {
    #[serde(default)]
    pub name: String,
    /// Slack channel id (C0123...).
    pub channel: String,
    /// approvals | deploys | proposals | results
    #[serde(default)]
    pub events: Vec<String>,
    #[serde(default)]
    pub groups: Vec<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_severity: Option<String>,
    /// Only holders of one of these roles may decide in this channel; empty = no extra limit.
    #[serde(default)]
    pub roles: Vec<String>,
    /// Highest severity decided in this channel; None = no extra limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decide_max: Option<String>,
    /// Messages without buttons.
    #[serde(default)]
    pub notify_only: bool,
}

const EVENTS: &[&str] = &["approvals", "deploys", "proposals", "results"];

fn setting(s: &State, k: &str) -> Option<String> {
    s.store.setting(k).ok().flatten().filter(|v| !v.is_empty())
}

pub fn rules(s: &State) -> Vec<Rule> {
    setting(s, RULES).and_then(|v| serde_json::from_str(&v).ok()).unwrap_or_default()
}

fn secret(s: &State, k: &str) -> Option<String> {
    setting(s, k).and_then(|v| crate::secrets::open(&v).ok())
}

pub(crate) fn bot_token(s: &State) -> Option<String> {
    secret(s, BOT_TOKEN)
}

pub(crate) fn app_token(s: &State) -> Option<String> {
    secret(s, APP_TOKEN)
}

pub fn mode(s: &State) -> SlackMode {
    if let Some(m) = setting(s, MODE).and_then(|v| SlackMode::parse(&v)) {
        return m;
    }
    if setting(s, APP_TOKEN).is_some() {
        SlackMode::Socket
    } else if setting(s, SIGNING_SECRET).is_some() {
        SlackMode::Http
    } else {
        SlackMode::Socket
    }
}

pub fn configured(s: &State) -> bool {
    match mode(s) {
        SlackMode::Socket => setting(s, BOT_TOKEN).is_some() && setting(s, APP_TOKEN).is_some(),
        SlackMode::Http => setting(s, BOT_TOKEN).is_some() && setting(s, SIGNING_SECRET).is_some(),
        SlackMode::Off => false,
    }
}

pub fn agent_view(s: &State) -> bool {
    matches!(setting(s, AGENT_VIEW).as_deref(), Some("true" | "1"))
}

pub fn allow_email_match(s: &State) -> bool {
    matches!(setting(s, ALLOW_EMAIL_MATCH).as_deref(), Some("true" | "1"))
}

pub(crate) fn bot_user_id(s: &State) -> Option<String> {
    setting(s, BOT_USER_ID)
}

/// Computes the effective App Home decision ceiling (`O5`).
/// Explicit `chat.slack.app_home_decide_max` wins; otherwise inherits the safe ceiling of existing
/// deciding channel rules (defaulting to `major` on fresh installs, or `off` if all channels are `notify_only`).
pub fn effective_app_home_decide_max(s: &State) -> Option<Severity> {
    if let Some(raw) = setting(s, APP_HOME_DECIDE_MAX) {
        let v = raw.trim().to_ascii_lowercase();
        if v == "off" {
            return None;
        }
        if let Some(sev) = Severity::parse(&v) {
            return Some(sev);
        }
    }
    let relevant: Vec<Rule> = rules(s)
        .into_iter()
        .filter(|r| r.events.iter().any(|e| matches!(e.as_str(), "approvals" | "deploys")))
        .collect();
    if relevant.is_empty() {
        return Some(Severity::Major);
    }
    let deciding: Vec<&Rule> = relevant.iter().filter(|r| !r.notify_only).collect();
    if deciding.is_empty() {
        return None;
    }
    let mut best: Option<Severity> = None;
    for r in deciding {
        let ceil = match r.decide_max.as_deref().and_then(Severity::parse) {
            Some(m) => m,
            None => Severity::Major,
        };
        best = Some(match best {
            Some(cur) => cur.max(ceil),
            None => ceil,
        });
    }
    best.map(|m| m.min(Severity::Major))
}

pub fn app_home_decide_max_label(s: &State) -> &'static str {
    match effective_app_home_decide_max(s) {
        None => "off",
        Some(sev) => sev.as_str(),
    }
}

pub(crate) fn cache_identity(s: &State, ident: &chat_client::AuthIdentity) {
    let now = now_ms();
    if !ident.team_id.is_empty() {
        let _ = s.store.set_setting(TEAM_ID, &ident.team_id, "system", now);
    }
    if !ident.team_name.is_empty() {
        let _ = s.store.set_setting(TEAM_NAME, &ident.team_name, "system", now);
    }
    if !ident.bot_user_id.is_empty() {
        let _ = s.store.set_setting(BOT_USER_ID, &ident.bot_user_id, "system", now);
    }
    if !ident.bot_id.is_empty() {
        let _ = s.store.set_setting(BOT_ID, &ident.bot_id, "system", now);
    }
    if !ident.bot_name.is_empty() {
        let _ = s.store.set_setting(BOT_NAME, &ident.bot_name, "system", now);
    }
    let mut st = s.chat.status.lock().unwrap();
    if !ident.team_id.is_empty() {
        st.team_id = ident.team_id.clone();
    }
    if !ident.team_name.is_empty() {
        st.team_name = ident.team_name.clone();
    }
    if !ident.bot_user_id.is_empty() {
        st.bot_user_id = ident.bot_user_id.clone();
    }
    if !ident.bot_name.is_empty() {
        st.bot_name = ident.bot_name.clone();
    }
}

pub(crate) fn api_base(s: &State) -> String {
    setting(s, API_BASE).unwrap_or_else(|| DEFAULT_API_BASE.into()).trim_end_matches('/').to_string()
}

pub fn record_seen_event(s: &State, event_id: &str) -> bool {
    let id = event_id.trim();
    if id.is_empty() {
        return true;
    }
    let db = s.store.db.lock().unwrap();
    db.execute(
        "INSERT OR IGNORE INTO chat_seen_event (event_id, received_ms) VALUES (?1, ?2)",
        rusqlite::params![id, now_ms()],
    )
    .map(|n| n > 0)
    .unwrap_or(true)
}

pub(crate) fn forget_seen_event(s: &State, event_id: &str) {
    let id = event_id.trim();
    if id.is_empty() {
        return;
    }
    let db = s.store.db.lock().unwrap();
    let _ = db.execute("DELETE FROM chat_seen_event WHERE event_id = ?1", [id]);
}

pub fn purge_seen_events(s: &State, cutoff_ms: i64) {
    let db = s.store.db.lock().unwrap();
    let _ = db.execute("DELETE FROM chat_seen_event WHERE received_ms < ?1", [cutoff_ms]);
}

fn hint(s: &State, k: &str) -> String {
    secret(s, k).map(|v| v.chars().rev().take(4).collect::<Vec<_>>().into_iter().rev().collect()).unwrap_or_default()
}

fn check_rules(s: &State, v: &[Rule]) -> ApiResult<Vec<Rule>> {
    if v.len() > MAX_RULES {
        return Err(err(StatusCode::BAD_REQUEST, format!("at most {MAX_RULES} channel rules")));
    }
    let roles: Vec<String> = s.store.roles()?.into_iter().map(|r| r.name).collect();
    let mut out = Vec::new();
    for r in v {
        let mut r = r.clone();
        r.channel = r.channel.trim().to_string();
        if r.channel.is_empty() || !r.channel.chars().all(|c| c.is_ascii_alphanumeric()) {
            return Err(err(StatusCode::BAD_REQUEST, "channel is a Slack channel id such as C0123ABCD"));
        }
        let trim = |v: &[String]| v.iter().map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect::<Vec<_>>();
        r.events = trim(&r.events);
        r.groups = trim(&r.groups);
        r.tags = trim(&r.tags);
        r.roles = trim(&r.roles);
        if r.events.is_empty() {
            return Err(err(StatusCode::BAD_REQUEST, format!("{}: choose what the channel gets", r.channel)));
        }
        if let Some(e) = r.events.iter().find(|e| !EVENTS.contains(&e.as_str())) {
            return Err(err(StatusCode::BAD_REQUEST, format!("unknown event {e}")));
        }
        if let Some(x) = r.roles.iter().find(|x| !roles.contains(x)) {
            return Err(err(StatusCode::BAD_REQUEST, format!("unknown role {x}")));
        }
        for sev in [&mut r.min_severity, &mut r.decide_max] {
            if let Some(v) = sev.as_deref().filter(|v| !v.is_empty()) {
                let p =
                    Severity::parse(v).ok_or_else(|| err(StatusCode::BAD_REQUEST, format!("unknown severity {v}")))?;
                *sev = Some(p.as_str().to_string());
            } else {
                *sev = None;
            }
        }
        out.push(r);
    }
    Ok(out)
}

#[derive(Deserialize, Default)]
pub struct SettingsBody {
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub bot_token: Option<String>,
    #[serde(default)]
    pub app_token: Option<String>,
    #[serde(default)]
    pub signing_secret: Option<String>,
    #[serde(default)]
    pub api_base: Option<String>,
    #[serde(default)]
    pub web_url: Option<String>,
    #[serde(default)]
    pub agent_view: Option<bool>,
    #[serde(default)]
    pub allow_email_match: Option<bool>,
    #[serde(default)]
    pub app_home_decide_max: Option<String>,
    #[serde(default)]
    pub rules: Option<Vec<Rule>>,
    #[serde(default)]
    pub remove_secrets: bool,
}

pub fn view(s: &State, p: &Principal) -> ApiResult<Value> {
    p.need("settings.manage")?;
    Ok(json!({
        "mode": mode(s).as_str(),
        "configured": configured(s),
        "bot_token_hint": hint(s, BOT_TOKEN),
        "app_token_hint": hint(s, APP_TOKEN),
        "signing_secret_hint": hint(s, SIGNING_SECRET),
        "api_base": api_base(s),
        "web_url": setting(s, WEB_URL).unwrap_or_default(),
        "agent_view": agent_view(s),
        "allow_email_match": allow_email_match(s),
        "app_home_decide_max": app_home_decide_max_label(s),
        "rules": rules(s),
        "events": EVENTS,
        "links": links(s)?.len(),
    }))
}

pub fn status_view(s: &State, p: &Principal) -> ApiResult<Value> {
    p.need("settings.manage")?;
    let m = mode(s);
    let snap = s.chat.status.lock().unwrap().clone();
    let team_id = if snap.team_id.is_empty() { setting(s, TEAM_ID).unwrap_or_default() } else { snap.team_id };
    let team_name = if snap.team_name.is_empty() { setting(s, TEAM_NAME).unwrap_or_default() } else { snap.team_name };
    let bot_user_id =
        if snap.bot_user_id.is_empty() { setting(s, BOT_USER_ID).unwrap_or_default() } else { snap.bot_user_id };
    let bot_name = if snap.bot_name.is_empty() { setting(s, BOT_NAME).unwrap_or_default() } else { snap.bot_name };
    let status = match m {
        SlackMode::Socket => snap.state,
        SlackMode::Http => {
            if !configured(s) {
                ConnectionState::Disconnected
            } else if !snap.last_error.is_empty() {
                ConnectionState::Error
            } else if !team_id.is_empty() {
                ConnectionState::Connected
            } else {
                ConnectionState::Disconnected
            }
        }
        SlackMode::Off => ConnectionState::Disconnected,
    };
    Ok(json!({
        "mode": m.as_str(),
        "configured": configured(s),
        "status": status,
        "team_id": team_id,
        "team_name": team_name,
        "bot_user_id": bot_user_id,
        "bot_name": bot_name,
        "last_ping_ms": snap.last_ping_ms,
        "last_error": snap.last_error,
    }))
}

fn clear_cached_workspace(s: &State, actor: &str, now: i64) -> ApiResult<()> {
    for k in [TEAM_ID, TEAM_NAME, BOT_USER_ID, BOT_ID, BOT_NAME] {
        s.store.set_setting(k, "", actor, now)?;
    }
    {
        let mut st = s.chat.status.lock().unwrap();
        st.team_id.clear();
        st.team_name.clear();
        st.bot_user_id.clear();
        st.bot_name.clear();
    }
    chat_client::clear_dm_cache(s);
    chat_client::clear_channel_cache(s);
    chat_client::clear_member_cache(s);
    Ok(())
}

pub fn update(s: &State, p: &Principal, b: &SettingsBody) -> ApiResult<Value> {
    p.need("settings.manage")?;
    let parsed_mode = match b.mode.as_deref() {
        Some(m) => {
            Some(SlackMode::parse(m).ok_or_else(|| err(StatusCode::BAD_REQUEST, "mode must be socket, http, or off"))?)
        }
        None => None,
    };
    let clean_api_base = match &b.api_base {
        Some(v) => {
            let v = v.trim();
            if !v.is_empty() && !crate::llm::https_or_loopback(v) {
                return Err(err(StatusCode::BAD_REQUEST, "API base must be https:// (http:// only for localhost)"));
            }
            Some(v.to_string())
        }
        None => None,
    };
    let clean_web_url = match &b.web_url {
        Some(v) => {
            let v = v.trim().trim_end_matches('/');
            if !v.is_empty() && !(v.starts_with("https://") || v.starts_with("http://")) {
                return Err(err(StatusCode::BAD_REQUEST, "web URL must start with https:// or http://"));
            }
            Some(v.to_string())
        }
        None => None,
    };
    let clean_rules = match &b.rules {
        Some(r) => Some(check_rules(s, r)?),
        None => None,
    };
    let clean_app_home_max = match &b.app_home_decide_max {
        Some(raw) => {
            let v = raw.trim().to_ascii_lowercase();
            if matches!(v.as_str(), "off" | "minor" | "warning" | "major" | "critical") {
                Some(v)
            } else {
                return Err(err(
                    StatusCode::BAD_REQUEST,
                    "app_home_decide_max must be off, minor, warning, major, or critical",
                ));
            }
        }
        None => None,
    };
    let seal = |v: Option<&String>| -> ApiResult<Option<String>> {
        match v.map(|v| v.trim()).filter(|v| !v.is_empty()) {
            Some(v) => {
                crate::secrets::seal(v).map(Some).map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
            }
            None => Ok(None),
        }
    };
    let sealed_bot = seal(b.bot_token.as_ref())?;
    let sealed_app = seal(b.app_token.as_ref())?;
    let sealed_signing = seal(b.signing_secret.as_ref())?;
    let now = now_ms();
    let actor = p.who();
    if let Some(parsed) = parsed_mode {
        s.store.set_setting(MODE, parsed.as_str(), &actor, now)?;
        s.store.audit(&actor, "chat.settings", "slack", &format!("mode={}", parsed.as_str()), now);
    }
    if b.remove_secrets {
        s.store.set_setting(BOT_TOKEN, "", &actor, now)?;
        s.store.set_setting(APP_TOKEN, "", &actor, now)?;
        s.store.set_setting(SIGNING_SECRET, "", &actor, now)?;
        clear_cached_workspace(s, &actor, now)?;
        s.store.audit(&actor, "chat.settings", "slack", "secrets removed", now);
    }
    if let Some(v) = &sealed_bot {
        s.store.set_setting(BOT_TOKEN, v, &actor, now)?;
        clear_cached_workspace(s, &actor, now)?;
        s.store.audit(&actor, "chat.settings", "slack", "bot token set", now);
    }
    if let Some(v) = &sealed_app {
        s.store.set_setting(APP_TOKEN, v, &actor, now)?;
        s.store.audit(&actor, "chat.settings", "slack", "app token set", now);
    }
    if let Some(v) = &sealed_signing {
        s.store.set_setting(SIGNING_SECRET, v, &actor, now)?;
        s.store.audit(&actor, "chat.settings", "slack", "signing secret set", now);
    }
    if let Some(v) = &clean_api_base {
        s.store.set_setting(API_BASE, v, &actor, now)?;
        chat_client::clear_channel_cache(s);
        chat_client::clear_member_cache(s);
    }
    if let Some(v) = &clean_web_url {
        s.store.set_setting(WEB_URL, v, &actor, now)?;
    }
    if let Some(av) = b.agent_view {
        s.store.set_setting(AGENT_VIEW, if av { "true" } else { "false" }, &actor, now)?;
    }
    if let Some(em) = b.allow_email_match {
        s.store.set_setting(ALLOW_EMAIL_MATCH, if em { "true" } else { "false" }, &actor, now)?;
        s.store.audit(&actor, "chat.settings", "slack", &format!("allow_email_match={em}"), now);
    }
    if let Some(ahm) = &clean_app_home_max {
        s.store.set_setting(APP_HOME_DECIDE_MAX, ahm, &actor, now)?;
        s.store.audit(&actor, "chat.settings", "slack", &format!("app_home_decide_max={ahm}"), now);
    }
    if let Some(clean) = &clean_rules {
        s.store.set_setting(RULES, &serde_json::to_string(clean).unwrap_or_default(), &actor, now)?;
        s.store.audit(&actor, "chat.settings", "rules", &format!("{} channel rules", clean.len()), now);
    }
    s.chat.trigger_reload();
    view(s, p)
}

pub async fn update_and_verify(s: Arc<State>, p: Principal, b: SettingsBody) -> ApiResult<Value> {
    update(&s, &p, &b)?;
    let should_verify = bot_token(&s).is_some()
        && mode(&s) != SlackMode::Off
        && (b.bot_token.as_deref().is_some_and(|v| !v.trim().is_empty())
            || b.api_base.is_some()
            || b.mode.is_some()
            || setting(&s, TEAM_ID).is_none());
    let mut auth_val = None;
    if should_verify {
        let gen = *s.chat.reload_tx.borrow();
        let st = s.clone();
        let res = tokio::task::spawn_blocking(move || chat_client::auth_test(&st))
            .await
            .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        match res {
            Ok(ident) => {
                if *s.chat.reload_tx.borrow() == gen {
                    cache_identity(&s, &ident);
                    let mut status = s.chat.status.lock().unwrap();
                    if mode(&s) == SlackMode::Http || status.last_error.starts_with("auth.test:") {
                        status.last_error.clear();
                    }
                }
                auth_val = Some(json!({
                    "ok": true,
                    "team_id": ident.team_id,
                    "team_name": ident.team_name,
                    "bot_user_id": ident.bot_user_id,
                    "bot_name": ident.bot_name,
                }));
            }
            Err(e) => {
                if *s.chat.reload_tx.borrow() == gen {
                    let mut status = s.chat.status.lock().unwrap();
                    status.last_error = e.to_string();
                    if e.is_permanent() && (mode(&s) == SlackMode::Http || status.state != ConnectionState::Connected) {
                        status.state = ConnectionState::Error;
                    }
                }
                auth_val = Some(json!({
                    "ok": false,
                    "error": e.to_string(),
                }));
            }
        }
    }
    let mut out = view(&s, &p)?;
    if let Some(auth) = auth_val {
        out["auth"] = auth;
    }
    Ok(out)
}

pub struct ManifestOptions {
    pub mode: SlackMode,
    pub agent_view: bool,
    pub web_url: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ManifestResponse {
    pub mode: String,
    pub agent_view: bool,
    pub yaml: String,
    pub deep_link: String,
}

#[derive(Serialize)]
struct SlackManifest {
    display_information: ManifestDisplayInfo,
    features: ManifestFeatures,
    oauth_config: ManifestOauthConfig,
    settings: ManifestSettings,
}

#[derive(Serialize)]
struct ManifestDisplayInfo {
    name: &'static str,
    description: &'static str,
}

#[derive(Serialize)]
struct ManifestFeatures {
    app_home: ManifestAppHome,
    bot_user: ManifestBotUser,
    slash_commands: Vec<ManifestSlashCommand>,
    #[serde(skip_serializing_if = "Option::is_none")]
    agent_view: Option<ManifestAgentView>,
}

#[derive(Serialize)]
struct ManifestAppHome {
    home_tab_enabled: bool,
    messages_tab_enabled: bool,
    messages_tab_read_only_enabled: bool,
}

#[derive(Serialize)]
struct ManifestBotUser {
    display_name: &'static str,
    always_online: bool,
}

#[derive(Serialize)]
struct ManifestSlashCommand {
    command: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    url: Option<String>,
    description: &'static str,
    usage_hint: &'static str,
    should_escape: bool,
}

#[derive(Serialize)]
struct ManifestAgentView {
    agent_description: &'static str,
    suggested_prompts: Vec<ManifestSuggestedPrompt>,
}

#[derive(Serialize)]
struct ManifestSuggestedPrompt {
    title: &'static str,
    message: &'static str,
}

#[derive(Serialize)]
struct ManifestOauthConfig {
    scopes: ManifestScopes,
}

#[derive(Serialize)]
struct ManifestScopes {
    bot: Vec<&'static str>,
}

#[derive(Serialize)]
struct ManifestSettings {
    event_subscriptions: ManifestEventSubscriptions,
    interactivity: ManifestInteractivity,
    org_deploy_enabled: bool,
    socket_mode_enabled: bool,
}

#[derive(Serialize)]
struct ManifestEventSubscriptions {
    #[serde(skip_serializing_if = "Option::is_none")]
    request_url: Option<String>,
    bot_events: Vec<&'static str>,
}

#[derive(Serialize)]
struct ManifestInteractivity {
    is_enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    request_url: Option<String>,
}

fn percent_encode_query(s: &str) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            let _ = write!(&mut out, "%{b:02X}");
        }
    }
    out
}

pub fn build_manifest(opts: &ManifestOptions) -> ManifestResponse {
    let effective_mode = match opts.mode {
        SlackMode::Http => SlackMode::Http,
        SlackMode::Socket | SlackMode::Off => SlackMode::Socket,
    };
    let is_http = effective_mode == SlackMode::Http;
    let trimmed = opts.web_url.trim().trim_end_matches('/');
    let base = if trimmed.is_empty() { "https://<your-virca-host>" } else { trimmed };

    let mut bot_scopes = vec![
        "commands",
        "app_mentions:read",
        "channels:read",
        "groups:read",
        "channels:history",
        "groups:history",
        "im:history",
        "im:read",
        "im:write",
        "chat:write",
        "reactions:write",
        "users:read",
        "users:read.email",
    ];
    let mut bot_events = vec!["app_mention", "app_home_opened", "message.im"];
    let agent_view = if opts.agent_view {
        bot_scopes.push("assistant:write");
        bot_events.push("agent_session_stopped");
        Some(ManifestAgentView {
            agent_description: "Governed server and database operations from Slack",
            suggested_prompts: vec![
                ManifestSuggestedPrompt { title: "Pending approvals", message: "Show my pending approval requests" },
                ManifestSuggestedPrompt {
                    title: "Check host status",
                    message: "List managed hosts and their current status",
                },
                ManifestSuggestedPrompt {
                    title: "Recent executions",
                    message: "Summarize recent ActionBook executions",
                },
            ],
        })
    } else {
        None
    };

    let manifest = SlackManifest {
        display_information: ManifestDisplayInfo {
            name: "virca",
            description: "Governed server and database operations from Slack",
        },
        features: ManifestFeatures {
            app_home: ManifestAppHome {
                home_tab_enabled: true,
                messages_tab_enabled: true,
                messages_tab_read_only_enabled: false,
            },
            bot_user: ManifestBotUser { display_name: "virca", always_online: true },
            slash_commands: vec![ManifestSlashCommand {
                command: "/virca",
                url: is_http.then(|| format!("{base}/api/chat/slack/command")),
                description: "Login, link account, or check hosts and approvals privately",
                usage_hint: "login | hosts | pending | status <id> | me | unlink | help",
                should_escape: false,
            }],
            agent_view,
        },
        oauth_config: ManifestOauthConfig { scopes: ManifestScopes { bot: bot_scopes } },
        settings: ManifestSettings {
            event_subscriptions: ManifestEventSubscriptions {
                request_url: is_http.then(|| format!("{base}/api/chat/slack/events")),
                bot_events,
            },
            interactivity: ManifestInteractivity {
                is_enabled: true,
                request_url: is_http.then(|| format!("{base}/api/chat/slack/interact")),
            },
            org_deploy_enabled: false,
            socket_mode_enabled: !is_http,
        },
    };

    let yaml = serde_yaml::to_string(&manifest).unwrap_or_default();
    let deep_link = format!("https://api.slack.com/apps?new_app=1&manifest_yaml={}", percent_encode_query(&yaml));
    ManifestResponse { mode: effective_mode.as_str().to_string(), agent_view: opts.agent_view, yaml, deep_link }
}

pub fn default_socket_manifest_yaml() -> String {
    build_manifest(&ManifestOptions { mode: SlackMode::Socket, agent_view: false, web_url: String::new() }).yaml
}

// ---- account links ---------------------------------------------------------------

fn code_hash(code: &str) -> String {
    hex::encode(Sha256::digest(code.trim().to_ascii_uppercase().as_bytes()))
}

/// A one-time code the person types as `/virca link <code>` in Slack.
pub fn new_link_code(s: &State, user: &str) -> ApiResult<Value> {
    let code: String = crate::auth::token(6).to_ascii_uppercase();
    let now = now_ms();
    {
        let db = s.store.db.lock().unwrap();
        db.execute("DELETE FROM chat_link_code WHERE username=?1 OR expires_ms<?2", rusqlite::params![user, now])
            .map_err(anyhow::Error::from)?;
        db.execute(
            "INSERT INTO chat_link_code (code_hash, username, expires_ms) VALUES (?1,?2,?3)",
            rusqlite::params![code_hash(&code), user, now + LINK_CODE_MS],
        )
        .map_err(anyhow::Error::from)?;
    }
    Ok(json!({"code": code, "expires_ms": now + LINK_CODE_MS, "command": format!("/virca link {code}")}))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrincipalError {
    Unlinked(String),
    Inactive(String),
    TeamMismatch(String),
}

impl PrincipalError {
    pub fn message(&self) -> &str {
        match self {
            Self::Unlinked(m) | Self::Inactive(m) | Self::TeamMismatch(m) => m.as_str(),
        }
    }
}

impl std::fmt::Display for PrincipalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message())
    }
}

fn redeem_in_team(s: &State, code: &str, slack_user: &str, team_id: &str) -> Result<String, String> {
    let incoming_team = team_id.trim();
    if !incoming_team.is_empty() {
        if let Some(ws_team) = setting(s, TEAM_ID) {
            if ws_team != incoming_team {
                return Err("This Slack workspace does not match the connected VIRCA workspace.".into());
            }
        }
    }
    let eff_team =
        if !incoming_team.is_empty() { incoming_team.to_string() } else { setting(s, TEAM_ID).unwrap_or_default() };
    let now = now_ms();
    let db = s.store.db.lock().unwrap();
    let user: Option<String> = db
        .query_row(
            "SELECT username FROM chat_link_code WHERE code_hash=?1 AND expires_ms>=?2",
            rusqlite::params![code_hash(code), now],
            |r| r.get(0),
        )
        .ok();
    let Some(user) = user else {
        return Err("That code is not valid or has expired. Get a new one in VIRCA → Account.".into());
    };
    db.execute("DELETE FROM chat_link_code WHERE username=?1", [&user]).map_err(|e| e.to_string())?;
    db.execute("DELETE FROM chat_link WHERE slack_user=?1 OR username=?2", rusqlite::params![slack_user, user])
        .map_err(|e| e.to_string())?;
    db.execute(
        "INSERT INTO chat_link (slack_user, username, linked_ms, team_id, display_name, slack_email, linked_by)
         VALUES (?1,?2,?3,?4,'','',?5)",
        rusqlite::params![slack_user, user, now, eff_team, user],
    )
    .map_err(|e| e.to_string())?;
    let _ = db.execute("DELETE FROM chat_link_request WHERE slack_user=?1", [slack_user]);
    drop(db);
    Ok(user)
}

#[cfg(test)]
fn redeem(s: &State, code: &str, slack_user: &str) -> Result<String, String> {
    redeem_in_team(s, code, slack_user, "")
}

pub(crate) fn link_user_direct(
    s: &State,
    slack_user: &str,
    team_id: &str,
    username: &str,
    display_name: &str,
    slack_email: &str,
    linked_by: &str,
) -> anyhow::Result<()> {
    let now = now_ms();
    let db = s.store.db.lock().unwrap();
    db.execute("DELETE FROM chat_link WHERE slack_user=?1 OR username=?2", rusqlite::params![slack_user, username])?;
    db.execute(
        "INSERT INTO chat_link (slack_user, username, linked_ms, team_id, display_name, slack_email, linked_by)
         VALUES (?1,?2,?3,?4,?5,?6,?7)",
        rusqlite::params![slack_user, username, now, team_id, display_name, slack_email, linked_by],
    )?;
    db.execute("DELETE FROM chat_link_request WHERE slack_user=?1", [slack_user])?;
    Ok(())
}

pub fn linked_user(s: &State, slack_user: &str) -> Option<String> {
    let db = s.store.db.lock().unwrap();
    db.query_row("SELECT username FROM chat_link WHERE slack_user=?1", [slack_user], |r| r.get(0)).ok()
}

pub fn link_of(s: &State, user: &str) -> Option<(String, i64)> {
    let db = s.store.db.lock().unwrap();
    db.query_row("SELECT slack_user, linked_ms FROM chat_link WHERE username=?1", [user], |r| {
        Ok((r.get(0)?, r.get(1)?))
    })
    .ok()
}

pub(crate) fn links(s: &State) -> anyhow::Result<Vec<Value>> {
    let db = s.store.db.lock().unwrap();
    let mut st = db.prepare(
        "SELECT slack_user, username, linked_ms, team_id, display_name, slack_email, linked_by
         FROM chat_link ORDER BY username",
    )?;
    let v = st
        .query_map([], |r| {
            Ok(json!({
                "slack_user": r.get::<_, String>(0)?,
                "username": r.get::<_, String>(1)?,
                "linked_ms": r.get::<_, i64>(2)?,
                "team_id": r.get::<_, String>(3)?,
                "display_name": r.get::<_, String>(4)?,
                "slack_email": r.get::<_, String>(5)?,
                "linked_by": r.get::<_, String>(6)?,
            }))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(v)
}

pub fn unlink(s: &State, user: &str, by: &str) -> ApiResult<Value> {
    let n = s
        .store
        .db
        .lock()
        .unwrap()
        .execute("DELETE FROM chat_link WHERE username=?1", [user])
        .map_err(anyhow::Error::from)?;
    if n > 0 {
        s.store.audit(by, "chat.unlink", user, "", now_ms());
        on_user_changed(s, user);
    }
    Ok(json!({"unlinked": n > 0}))
}

pub fn unlink_by_slack(s: &State, slack_user: &str) -> ApiResult<Option<String>> {
    let Some(username) = linked_user(s, slack_user) else {
        return Ok(None);
    };
    let n = s
        .store
        .db
        .lock()
        .unwrap()
        .execute("DELETE FROM chat_link WHERE slack_user=?1", [slack_user])
        .map_err(anyhow::Error::from)?;
    if n > 0 {
        s.store.audit(&username, "chat.unlink", &username, slack_user, now_ms());
        on_user_changed(s, &username);
        return Ok(Some(username));
    }
    Ok(None)
}

pub fn upsert_link_request(s: &State, req: &LinkRequest) -> anyhow::Result<()> {
    let db = s.store.db.lock().unwrap();
    db.execute(
        "INSERT INTO chat_link_request (slack_user, team_id, display_name, slack_email, note, requested_ms)
         VALUES (?1,?2,?3,?4,?5,?6)
         ON CONFLICT(slack_user) DO UPDATE SET
           team_id=excluded.team_id,
           display_name=excluded.display_name,
           slack_email=excluded.slack_email,
           note=excluded.note,
           requested_ms=excluded.requested_ms",
        rusqlite::params![req.slack_user, req.team_id, req.display_name, req.slack_email, req.note, req.requested_ms,],
    )?;
    Ok(())
}

pub fn list_link_requests(s: &State) -> anyhow::Result<Vec<LinkRequest>> {
    let db = s.store.db.lock().unwrap();
    let mut st = db.prepare(
        "SELECT slack_user, team_id, display_name, slack_email, note, requested_ms
         FROM chat_link_request
         ORDER BY requested_ms DESC, slack_user ASC",
    )?;
    let rows = st
        .query_map([], |r| {
            Ok(LinkRequest {
                slack_user: r.get(0)?,
                team_id: r.get(1)?,
                display_name: r.get(2)?,
                slack_email: r.get(3)?,
                note: r.get(4)?,
                requested_ms: r.get(5)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

pub fn delete_link_request(s: &State, slack_user: &str) -> anyhow::Result<bool> {
    let db = s.store.db.lock().unwrap();
    Ok(db.execute("DELETE FROM chat_link_request WHERE slack_user=?1", [slack_user])? > 0)
}

pub fn notify_admins_link_request(s: &State, req: &LinkRequest) {
    if !configured(s) {
        return;
    }
    let card = chat_cards::admin_link_request_card(req, web_url(s).as_deref());
    let all_rules = rules(s);
    let mut chans: Vec<String> =
        all_rules.iter().filter(|r| r.events.iter().any(|e| e == "proposals")).map(|r| r.channel.clone()).collect();
    if chans.is_empty() {
        chans = all_rules.iter().map(|r| r.channel.clone()).collect();
    }
    chans.sort();
    chans.dedup();
    if !chans.is_empty() {
        for ch in chans {
            enqueue(s, "post", "", "", &ch, "", &card);
        }
        return;
    }
    let now = now_ms();
    let linked_pairs: Vec<(String, String)> = {
        let db = s.store.db.lock().unwrap();
        let Ok(mut st) = db.prepare("SELECT slack_user, username FROM chat_link ORDER BY username") else {
            return;
        };
        st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
            .map(|it| it.filter_map(Result::ok).collect())
            .unwrap_or_default()
    };
    for (su, uname) in linked_pairs {
        if let Ok(Some(u)) = s.store.user(&uname) {
            if u.can_act(now) && crate::perms::split_roles(&u.role).iter().any(|r| r == "admin") {
                enqueue(s, "dm", "", "", "", &su, &card);
            }
        }
    }
}

/// Hook called when a VIRCA user's roles, disabled flag, or expiry changes (queues App Home refresh).
pub fn on_user_changed(s: &State, username: &str) {
    if !configured(s) {
        return;
    }
    if let Some((slack_user, _)) = link_of(s, username) {
        enqueue(s, "app_home", "", "", "", &slack_user, &json!({"team_id": setting(s, TEAM_ID).unwrap_or_default()}));
    }
}

/// Builds a user's Slack App Home Block Kit view (`linked`, `unlinked`, or `disabled`).
pub fn build_app_home_view(s: &State, team_id: &str, slack_user: &str) -> Value {
    match principal_for_in_team(s, team_id, slack_user) {
        Err(PrincipalError::Unlinked(reason)) => chat_cards::render_app_home_unlinked(&reason),
        Err(PrincipalError::Inactive(reason)) => {
            let uname = linked_user(s, slack_user).unwrap_or_default();
            chat_cards::render_app_home_disabled(&uname, &reason)
        }
        Err(PrincipalError::TeamMismatch(reason)) => chat_cards::render_app_home_disabled("", &reason),
        Ok(p) => {
            let who = p.who();
            let home_ceil = effective_app_home_decide_max(s);
            let home_ceil_label = app_home_decide_max_label(s).to_string();
            let can_in_home = |sev: Option<Severity>| -> bool {
                match (home_ceil, sev) {
                    (None, _) => false,
                    (Some(max_s), Some(req_s)) => req_s <= max_s,
                    (Some(_), None) => true,
                }
            };

            let pending_aps = s.store.approvals(true, 200).unwrap_or_default();
            let my_aps: Vec<crate::repo::Approval> = pending_aps
                .into_iter()
                .filter(|a| {
                    a.status == "pending"
                        && (a.requester != who || p.has("self.decide"))
                        && crate::approvers::may_decide(s, &who, a)
                })
                .collect();
            let total_approvals = my_aps.len();
            let approvals: Vec<chat_cards::AppHomeApprovalItem> = my_aps
                .into_iter()
                .take(10)
                .map(|a| {
                    let sev = Severity::parse(&a.severity);
                    let targets = crate::approval::targets(s, &a);
                    let hosts = match targets.len() {
                        0 => String::new(),
                        1 => targets[0]["hostname"].as_str().unwrap_or("").to_string(),
                        n => format!("{n} hosts"),
                    };
                    chat_cards::AppHomeApprovalItem {
                        id: a.id,
                        title: format!("{} v{}", a.name, a.version),
                        severity: a.severity,
                        requester: a.requester,
                        hosts,
                        stage: a.stage,
                        total_stages: a.stages.len().max(1),
                        can_decide_in_home: can_in_home(sev),
                    }
                })
                .collect();

            // Group pending deploy requests by bundle (1 item per bundle) or standalone id.
            let pending_dps: Vec<crate::requests::DeployRequest> = s
                .store
                .deploy_requests()
                .unwrap_or_default()
                .into_iter()
                .filter(|d| d.status == "pending" && crate::requests::may_decide(s, &p, d))
                .collect();
            let mut bundle_map: std::collections::BTreeMap<String, Vec<crate::requests::DeployRequest>> =
                std::collections::BTreeMap::new();
            let mut standalone: Vec<crate::requests::DeployRequest> = Vec::new();
            for d in pending_dps {
                if d.bundle.is_empty() {
                    standalone.push(d);
                } else {
                    bundle_map.entry(d.bundle.clone()).or_default().push(d);
                }
            }
            let mut deploy_items: Vec<chat_cards::AppHomeDeployItem> = Vec::new();
            for (bundle, list) in bundle_map {
                let max_sev = list.iter().filter_map(|d| Severity::parse(&d.severity)).max();
                let first = &list[0];
                deploy_items.push(chat_cards::AppHomeDeployItem {
                    id: bundle.clone(),
                    is_bundle: true,
                    title: first.purpose.clone(),
                    severity: max_sev.map(|x| x.as_str()).unwrap_or(&first.severity).to_string(),
                    requester: first.requester.clone(),
                    group: first.action_group.clone(),
                    count: list.len(),
                    can_decide_in_home: can_in_home(max_sev),
                });
            }
            for d in standalone {
                let sev = Severity::parse(&d.severity);
                deploy_items.push(chat_cards::AppHomeDeployItem {
                    id: d.id,
                    is_bundle: false,
                    title: format!("{}/{} v{}", d.os, d.name, d.version),
                    severity: d.severity,
                    requester: d.requester,
                    group: d.action_group,
                    count: 1,
                    can_decide_in_home: can_in_home(sev),
                });
            }
            let total_deploys = deploy_items.len();
            deploy_items.truncate(10);

            let recent_asks: Vec<chat_cards::AppHomeAskItem> = crate::ask::recent_for_user(s, &who, 5)
                .unwrap_or_default()
                .into_iter()
                .map(|a| chat_cards::AppHomeAskItem { id: a.id, status: a.status, text: a.text })
                .collect();

            let upper_approvers = s.store.approvers_of(&who).unwrap_or_default();
            let decide_max_label = p.perms.decide_max.map(|m| m.as_str().to_string()).unwrap_or_default();

            chat_cards::render_app_home_linked(&chat_cards::AppHomeLinkedSpec {
                username: p.display_name().to_string(),
                roles: p.perms.roles.clone(),
                decide_max_label,
                app_home_decide_max_label: home_ceil_label,
                upper_approvers,
                approvals,
                total_approvals,
                deploys: deploy_items,
                total_deploys,
                recent_asks,
                web_url: web_url(s),
            })
        }
    }
}

/// Renders and immediately publishes a user's Slack App Home via `views.publish`.
pub(crate) async fn publish_app_home(s: Arc<State>, team_id: String, slack_user: String) {
    if !configured(&s) || slack_user.is_empty() {
        return;
    }
    let st = s.clone();
    let tid = team_id;
    let su = slack_user;
    let _ = tokio::task::spawn_blocking(move || {
        let view = build_app_home_view(&st, &tid, &su);
        if let Err(e) = chat_client::views_publish(&st, &su, &view) {
            tracing::warn!(target: "chat", user = %su, error = %e, "views.publish failed");
        }
    })
    .await;
}

fn user_email_for_match(s: &State, username: &str) -> Option<String> {
    if let Some(e) = setting(s, &format!("notify.email.{username}")) {
        let t = e.trim();
        if !t.is_empty() {
            return Some(t.to_string());
        }
    }
    let db = s.store.db.lock().unwrap();
    db.query_row("SELECT email FROM notify_sub WHERE principal=?1", [username], |r| r.get::<_, String>(0))
        .ok()
        .map(|e| e.trim().to_string())
        .filter(|e| !e.is_empty())
}

pub(crate) fn team_id_matches(s: &State, team_id: &str) -> Result<(), String> {
    let incoming_team = team_id.trim();
    if !incoming_team.is_empty() {
        if let Some(ws_team) = setting(s, TEAM_ID) {
            if ws_team != incoming_team {
                return Err("This Slack workspace does not match the connected VIRCA workspace.".into());
            }
        }
    }
    Ok(())
}

pub(crate) fn cached_member_meta(s: &State, slack_user: &str) -> (String, String) {
    let guard = s.chat.members.lock().unwrap();
    guard
        .as_ref()
        .and_then(|c| c.members.iter().find(|m| m.id == slack_user))
        .map(|m| {
            let name = if !m.display_name.is_empty() {
                m.display_name.clone()
            } else if !m.real_name.is_empty() {
                m.real_name.clone()
            } else {
                m.name.clone()
            };
            (name, m.email.clone())
        })
        .unwrap_or_default()
}

pub(crate) fn effective_team_id(s: &State, team_id: &str) -> String {
    let incoming = team_id.trim();
    if !incoming.is_empty() {
        incoming.to_string()
    } else {
        setting(s, TEAM_ID).unwrap_or_default()
    }
}

#[derive(Debug, Deserialize, Default)]
pub struct AdminLinkBody {
    pub slack_user: String,
    pub username: String,
    #[serde(default)]
    pub team_id: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub slack_email: String,
    #[serde(default)]
    pub create_user: bool,
    #[serde(default)]
    pub role: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub random_password: bool,
    #[serde(default)]
    pub send_invite: bool,
    #[serde(default)]
    pub expires_hours: Option<i64>,
}

/// Admin direct user assignment (existing user or create-and-link) from Web UI (`users.manage`).
pub fn admin_link_user(s: &State, p: &Principal, b: &AdminLinkBody) -> ApiResult<Value> {
    p.need("users.manage")?;
    let slack_user = b.slack_user.trim();
    if slack_user.is_empty() || slack_user.len() > 64 || slack_user.chars().any(char::is_whitespace) {
        return Err(err(StatusCode::BAD_REQUEST, "valid slack_user ID is required"));
    }
    let username = b.username.trim();
    if username.is_empty() {
        return Err(err(StatusCode::BAD_REQUEST, "username is required"));
    }
    team_id_matches(s, &b.team_id).map_err(|m| err(StatusCode::BAD_REQUEST, m))?;
    let eff_team = effective_team_id(s, &b.team_id);

    let (cached_name, cached_email) = cached_member_meta(s, slack_user);
    let display_name = if !b.display_name.trim().is_empty() { b.display_name.trim().to_string() } else { cached_name };
    let slack_email = if !b.slack_email.trim().is_empty() { b.slack_email.trim().to_string() } else { cached_email };

    let mut generated_password: Option<String> = None;
    let mut invite_info: Option<(String, Option<String>, i64, bool)> = None;
    if b.create_user {
        let expires = crate::mcp::expiry_from(b.expires_hours)?;
        if b.send_invite {
            crate::api::add_invited_user(s, p, username, &b.role)?;
        } else {
            let pw = if b.random_password {
                let bytes = (s.auth.policy.min_length.div_ceil(2)).max(12);
                let gen = crate::auth::token(bytes);
                generated_password = Some(gen.clone());
                gen
            } else {
                b.password.clone()
            };
            crate::api::add_user(s, p, username, &pw, &b.role)?;
        }
        if expires != 0 {
            s.store.set_user_expiry(username, expires)?;
            s.store.audit(&p.who(), "user.expiry", username, &format!("{}h", b.expires_hours.unwrap_or(0)), now_ms());
        }
    } else {
        let Some(u) = s.store.user(username)? else {
            return Err(err(StatusCode::NOT_FOUND, format!("user {username} not found")));
        };
        if !u.can_act(now_ms()) {
            return Err(err(StatusCode::CONFLICT, format!("user {username} is not active")));
        }
    }

    link_user_direct(s, slack_user, &eff_team, username, &display_name, &slack_email, &p.who())?;
    s.store.audit(&p.who(), "chat.link_admin", username, slack_user, now_ms());
    on_user_changed(s, username);
    if b.create_user && b.send_invite {
        let now = now_ms();
        let (tok, exp_ms) =
            s.store.create_password_invite(username, &p.who(), crate::store::PASSWORD_INVITE_TTL_MS, now)?;
        let path = format!("/#invite/{tok}");
        let url = web_url(s).map(|base| format!("{}{}", base.trim_end_matches('/'), path));
        let mut dm_sent = false;
        if configured(s) {
            let text = if let Some(ref u) = url {
                dm_sent = true;
                format!(
                    "Your Slack account was linked to VIRCA account *{}* by {}. You can use `/virca` and App Home right away.\nTo sign in to the VIRCA Web UI, set your password with this one-time link (valid 24h):\n<{}|Set your VIRCA password>",
                    md(username),
                    md(&p.who()),
                    u,
                )
            } else {
                format!(
                    "Your Slack account was linked to VIRCA account *{}* by {}. You can now run `/virca me` or decide requests from Slack.",
                    md(username),
                    md(&p.who()),
                )
            };
            enqueue(s, "dm", "", "", "", slack_user, &json!({"text": text}));
        }
        s.store.audit(&p.who(), "user.invite", username, if dm_sent { "slack_dm" } else { "link" }, now);
        invite_info = Some((path, url, exp_ms, dm_sent));
    } else if configured(s) {
        let welcome = format!(
            "Your Slack account was linked to VIRCA account *{}* by {}. You can now run `/virca me` or decide requests from Slack.",
            md(username),
            md(&p.who()),
        );
        enqueue(s, "dm", "", "", "", slack_user, &json!({"text": welcome}));
    }

    let mut out = json!({
        "username": username,
        "slack_user": slack_user,
        "team_id": eff_team,
        "created": b.create_user,
    });
    if let Some(pw) = generated_password {
        out["generated_password"] = json!(pw);
    }
    if let Some((path, url, exp_ms, dm_sent)) = invite_info {
        out["invite_path"] = json!(path);
        out["invite_url"] = json!(url);
        out["invite_expires_ms"] = json!(exp_ms);
        out["invite_dm_sent"] = json!(dm_sent);
    }
    Ok(out)
}

/// The principal a Slack user acts as, verifying workspace `team_id` isolation and live account status.
pub(crate) fn principal_for_in_team(s: &State, team_id: &str, slack_user: &str) -> Result<Principal, PrincipalError> {
    let incoming_team = team_id.trim();
    if let Err(msg) = team_id_matches(s, incoming_team) {
        return Err(PrincipalError::TeamMismatch(msg));
    }
    let linked_row: Option<(String, String)> = {
        let db = s.store.db.lock().unwrap();
        db.query_row("SELECT username, team_id FROM chat_link WHERE slack_user=?1", [slack_user], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .ok()
    };
    let now = now_ms();
    if let Some((username, row_team_id)) = linked_row {
        if !row_team_id.is_empty() && !incoming_team.is_empty() && row_team_id != incoming_team {
            return Err(PrincipalError::TeamMismatch("Your Slack link belongs to a different workspace.".into()));
        }
        let Some(u) = s.store.user(&username).ok().flatten() else {
            return Err(PrincipalError::Inactive("Your linked VIRCA account no longer exists.".into()));
        };
        if !u.can_act(now) {
            return Err(PrincipalError::Inactive(format!("Your VIRCA account {username} is not active.")));
        }
        let perms = s.store.perms_of(&u.role);
        return Ok(Principal::user(u.username, u.role, perms));
    }
    if allow_email_match(s) {
        let slack_email: Option<String> = {
            let guard = s.chat.members.lock().unwrap();
            guard
                .as_ref()
                .and_then(|c| c.members.iter().find(|m| m.id == slack_user))
                .map(|m| m.email.trim().to_string())
                .filter(|e| !e.is_empty())
        };
        if let Some(slack_email) = slack_email {
            if let Ok(users) = s.store.users() {
                let mut matches: Vec<crate::store::User> = Vec::new();
                for u in users {
                    if let Some(email) = user_email_for_match(s, &u.username) {
                        if email.eq_ignore_ascii_case(&slack_email) {
                            matches.push(u);
                        }
                    }
                }
                if matches.len() == 1 {
                    let u = matches.remove(0);
                    if u.can_act(now) && link_of(s, &u.username).is_none() {
                        let perms = s.store.perms_of(&u.role);
                        return Ok(Principal::user(u.username, u.role, perms));
                    }
                }
            }
        }
    }
    Err(PrincipalError::Unlinked(
        "Link your Slack account first: sign in with `/virca login`, request access, or get a code in VIRCA → Account and type `/virca link <code>`.".into(),
    ))
}

fn spawn_member_enrichment(s: Arc<State>, slack_user: String) {
    if !configured(&s) || slack_user.is_empty() {
        return;
    }
    tokio::spawn(async move {
        let st = s.clone();
        let su = slack_user.clone();
        let Ok(Ok(member)) = tokio::task::spawn_blocking(move || chat_client::user_info(&st, &su)).await else {
            return;
        };
        let name = if !member.display_name.is_empty() {
            member.display_name
        } else if !member.real_name.is_empty() {
            member.real_name
        } else {
            member.name
        };
        let email = member.email;
        if name.is_empty() && email.is_empty() {
            return;
        }
        let db = s.store.db.lock().unwrap();
        let _ = db.execute(
            "UPDATE chat_link
             SET display_name = CASE WHEN display_name = '' THEN ?2 ELSE display_name END,
                 slack_email  = CASE WHEN slack_email  = '' THEN ?3 ELSE slack_email  END
             WHERE slack_user = ?1",
            rusqlite::params![slack_user, name, email],
        );
        let _ = db.execute(
            "UPDATE chat_link_request
             SET display_name = CASE WHEN display_name = '' THEN ?2 ELSE display_name END,
                 slack_email  = CASE WHEN slack_email  = '' THEN ?3 ELSE slack_email  END
             WHERE slack_user = ?1",
            rusqlite::params![slack_user, name, email],
        );
    });
}

/// The principal a Slack user acts as without explicit team_id filtering.
#[cfg(test)]
pub(crate) fn principal_for(s: &State, slack_user: &str) -> Result<Principal, String> {
    principal_for_in_team(s, "", slack_user).map_err(|e| e.to_string())
}

// ---- routing ---------------------------------------------------------------------

/// What an event is about, for picking channels.
#[derive(Debug, Default)]
pub struct Subject {
    pub groups: BTreeSet<String>,
    pub tags: BTreeSet<String>,
    pub severity: Option<Severity>,
}

fn matches(r: &Rule, event: &str, sub: &Subject) -> bool {
    if !r.events.iter().any(|e| e == event) {
        return false;
    }
    if !r.groups.is_empty() && !r.groups.iter().any(|g| sub.groups.contains(g)) {
        return false;
    }
    if !r.tags.is_empty() && !r.tags.iter().any(|t| sub.tags.contains(t)) {
        return false;
    }
    match (r.min_severity.as_deref().and_then(Severity::parse), sub.severity) {
        (Some(m), Some(sev)) => sev >= m,
        (Some(_), None) => false,
        _ => true,
    }
}

/// Channels whose rules take this event.
pub fn channels_for(s: &State, event: &str, sub: &Subject) -> Vec<String> {
    let mut out: Vec<String> = rules(s).into_iter().filter(|r| matches(r, event, sub)).map(|r| r.channel).collect();
    out.sort();
    out.dedup();
    out
}

fn surface_allows(
    s: &State,
    surface: &DecisionSurface,
    event: &str,
    sub: &Subject,
    sev: Option<Severity>,
    p: &Principal,
) -> Result<(), String> {
    match surface {
        DecisionSurface::Channel(channel) => channel_allows(s, channel, event, sub, sev, p),
        DecisionSurface::AppHome => {
            let Some(max_sev) = effective_app_home_decide_max(s) else {
                return Err(
                    "App Home decisions are turned off; decide in the designated channel or VIRCA Web UI.".into()
                );
            };
            if let Some(req_sev) = sev {
                if req_sev > max_sev {
                    return Err(format!(
                        "App Home decides up to {}; this is {}. Review and decide in VIRCA Web UI or the designated channel.",
                        max_sev.as_str(),
                        req_sev.as_str()
                    ));
                }
            }
            Ok(())
        }
    }
}

/// Whether the channel's rules let this person decide this event here. Err: why not.
fn channel_allows(
    s: &State,
    channel: &str,
    event: &str,
    sub: &Subject,
    sev: Option<Severity>,
    p: &Principal,
) -> Result<(), String> {
    let rs: Vec<Rule> = rules(s).into_iter().filter(|r| r.channel == channel && matches(r, event, sub)).collect();
    if rs.is_empty() {
        return Err("This channel is not set up for these decisions; use VIRCA.".into());
    }
    let mut why = String::new();
    for r in &rs {
        if r.notify_only {
            why = "This channel only notifies; decide in VIRCA or the deciding channel.".into();
            continue;
        }
        if !r.roles.is_empty() && !r.roles.iter().any(|x| p.perms.roles.contains(x)) {
            why = format!("In this channel only {} decide.", r.roles.join(", "));
            continue;
        }
        if let (Some(m), Some(sev)) = (r.decide_max.as_deref().and_then(Severity::parse), sev) {
            if sev > m {
                why = format!(
                    "This channel decides up to {}; this is {}. Use VIRCA or the channel for it.",
                    m.as_str(),
                    sev.as_str()
                );
                continue;
            }
        }
        return Ok(());
    }
    Err(why)
}

fn channel_notify_only(s: &State, channel: &str, event: &str, sub: &Subject) -> bool {
    let rs: Vec<Rule> = rules(s).into_iter().filter(|r| r.channel == channel && matches(r, event, sub)).collect();
    !rs.is_empty() && rs.iter().all(|r| r.notify_only)
}

/// Removes interactive decision buttons (those with `action_id`), keeping link buttons (`url`).
fn strip_decision_buttons(msg: &Value) -> Value {
    let mut out = msg.clone();
    if let Some(blocks) = out.get_mut("blocks").and_then(|v| v.as_array_mut()) {
        let mut kept = Vec::with_capacity(blocks.len());
        for mut b in blocks.drain(..) {
            if b.get("type").and_then(|t| t.as_str()) == Some("actions") {
                if let Some(els) = b.get_mut("elements").and_then(|v| v.as_array_mut()) {
                    els.retain(|el| el.get("action_id").is_none());
                    if !els.is_empty() {
                        kept.push(b);
                    }
                }
            } else {
                kept.push(b);
            }
        }
        *blocks = kept;
    }
    out
}

// ---- outbox ----------------------------------------------------------------------

fn enqueue(s: &State, op: &str, kind: &str, r#ref: &str, channel: &str, slack_user: &str, payload: &Value) {
    {
        let db = s.store.db.lock().unwrap();
        let _ = db.execute(
            "INSERT INTO chat_outbox (op, kind, ref, channel, slack_user, payload, created_ms) VALUES (?1,?2,?3,?4,?5,?6,?7)",
            rusqlite::params![op, kind, r#ref, channel, slack_user, payload.to_string(), now_ms()],
        );
    }
    s.chat.wake_outbox.notify_one();
}

pub fn enqueue_response_url(s: &State, response_url: &str, payload: &Value) {
    if !response_url.trim().is_empty() {
        enqueue(s, "response_url", "", "", response_url.trim(), "", payload);
    }
}

fn posted_channels(s: &State, kind: &str, r#ref: &str) -> Vec<String> {
    let db = s.store.db.lock().unwrap();
    let mut st = match db.prepare("SELECT channel FROM chat_message WHERE kind=?1 AND ref=?2") {
        Ok(st) => st,
        Err(_) => return vec![],
    };
    st.query_map([kind, r#ref], |r| r.get(0)).map(|it| it.filter_map(Result::ok).collect()).unwrap_or_default()
}

/// Channels the message for (kind, ref) went to, or is queued to go to.
fn card_channels(s: &State, kind: &str, r#ref: &str) -> Vec<String> {
    let db = s.store.db.lock().unwrap();
    let mut st = match db.prepare(
        "SELECT channel FROM chat_message WHERE kind=?1 AND ref=?2
         UNION SELECT channel FROM chat_outbox WHERE op='upsert' AND kind=?1 AND ref=?2",
    ) {
        Ok(st) => st,
        Err(_) => return vec![],
    };
    st.query_map([kind, r#ref], |r| r.get(0)).map(|it| it.filter_map(Result::ok).collect()).unwrap_or_default()
}

fn message_ts(s: &State, kind: &str, r#ref: &str, channel: &str) -> Option<String> {
    let db = s.store.db.lock().unwrap();
    db.query_row("SELECT ts FROM chat_message WHERE kind=?1 AND ref=?2 AND channel=?3", [kind, r#ref, channel], |r| {
        r.get(0)
    })
    .ok()
}

/// Posts or refreshes the message for (kind, ref): in the channels it went to before, or, the first
/// time, in the channels its rules pick. `thread` adds a reply under it.
fn publish(s: &State, kind: &str, r#ref: &str, event: &str, sub: &Subject, msg: Value, thread: Option<&str>) {
    if !configured(s) {
        return;
    }
    let mut chans = posted_channels(s, kind, r#ref);
    let first = chans.is_empty();
    if first {
        chans = channels_for(s, event, sub);
    }
    for c in &chans {
        let body = if channel_notify_only(s, c, event, sub) { strip_decision_buttons(&msg) } else { msg.clone() };
        enqueue(s, "upsert", kind, r#ref, c, "", &body);
        if let Some(t) = thread.filter(|_| !first) {
            enqueue(s, "thread", kind, r#ref, c, "", &json!({"text": t}));
        }
    }
}

pub fn post_text(s: &State, channel: &str, text: &str) -> Result<(), String> {
    if !configured(s) {
        return Err("Slack is not connected (Settings -> Chat)".into());
    }
    enqueue(s, "post", "", "", channel, "", &json!({"text": text}));
    Ok(())
}

pub fn post_dm(s: &State, slack_user: &str, text: &str) -> Result<(), String> {
    if !configured(s) {
        return Err("Slack is not connected (Settings -> Chat)".into());
    }
    enqueue(s, "dm", "", "", "", slack_user, &json!({"text": text}));
    Ok(())
}

/// An incident message in a channel: the chain's first incident starts a message, continued
/// incidents (same group key within action.rerun.min) reply in its thread.
pub fn incident_post(s: &State, channel: &str, root: &str, first: bool, text: &str) -> Result<(), String> {
    if !configured(s) {
        return Err("Slack is not connected (Settings -> Chat)".into());
    }
    let op = if first { "upsert" } else { "thread" };
    enqueue(s, op, "incident", root, channel, "", &json!({"text": text}));
    Ok(())
}

/// Posts the message for an ask request in the channel it was asked in; replies go under it.
#[cfg(test)]
pub fn ask_post(s: &State, id: i64, channel: &str, text: &str) {
    if configured(s) {
        enqueue(s, "upsert", "ask", &id.to_string(), channel, "", &json!({"text": text}));
    }
}

/// A reply under an ask request's message.
pub fn ask_thread(s: &State, id: i64, channel: &str, text: &str) {
    if configured(s) {
        enqueue(s, "thread", "ask", &id.to_string(), channel, "", &json!({"text": md(text)}));
    }
}

/// Posts a text reply directly into an existing Slack thread.
pub fn post_in_thread(s: &State, channel: &str, thread_ts: &str, text: &str) {
    if configured(s) && !channel.is_empty() {
        let mut payload = json!({"text": md(text)});
        if !thread_ts.is_empty() {
            payload["thread_ts"] = json!(thread_ts);
        }
        enqueue(s, "post", "", "", channel, "", &payload);
    }
}

/// Posts a Block Kit payload directly into an existing Slack thread.
pub(crate) fn post_payload_in_thread(s: &State, channel: &str, thread_ts: &str, payload: &Value) {
    if configured(s) && !channel.is_empty() {
        let mut body = payload.clone();
        if !thread_ts.is_empty() {
            body["thread_ts"] = json!(thread_ts);
        }
        enqueue(s, "post", "", "", channel, "", &body);
    }
}

pub(crate) fn enqueue_reaction_add(s: &State, channel: &str, ts: &str, name: &str) {
    if configured(s) && !channel.is_empty() && !ts.is_empty() {
        enqueue(s, "reaction_add", "", "", channel, "", &json!({"ts": ts, "name": name}));
    }
}

pub(crate) fn enqueue_reaction_remove(s: &State, channel: &str, ts: &str, name: &str) {
    if configured(s) && !channel.is_empty() && !ts.is_empty() {
        enqueue(s, "reaction_remove", "", "", channel, "", &json!({"ts": ts, "name": name}));
    }
}

pub(crate) fn enqueue_agent_status(s: &State, channel: &str, thread_ts: &str, status: &str) {
    if configured(s) && !channel.is_empty() && !thread_ts.is_empty() {
        enqueue(s, "agent_status", "", "", channel, "", &json!({"thread_ts": thread_ts, "status": status}));
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChatThread {
    pub team_id: String,
    pub channel: String,
    pub thread_ts: String,
    pub ask_id: i64,
    pub requester: String,
    pub is_dm: bool,
    pub agent_mode: bool,
    pub created_ms: i64,
    pub last_ms: i64,
}

pub(crate) fn upsert_thread(s: &State, t: &ChatThread) -> anyhow::Result<()> {
    let db = s.store.db.lock().unwrap();
    db.execute(
        "INSERT INTO chat_thread (team_id, channel, thread_ts, ask_id, requester, is_dm, agent_mode, created_ms, last_ms)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)
         ON CONFLICT(team_id, channel, thread_ts) DO UPDATE SET
           ask_id=excluded.ask_id,
           requester=excluded.requester,
           is_dm=excluded.is_dm,
           agent_mode=excluded.agent_mode,
           last_ms=excluded.last_ms",
        rusqlite::params![
            t.team_id,
            t.channel,
            t.thread_ts,
            t.ask_id,
            t.requester,
            if t.is_dm { 1i64 } else { 0i64 },
            if t.agent_mode { 1i64 } else { 0i64 },
            t.created_ms,
            t.last_ms,
        ],
    )?;
    Ok(())
}

pub(crate) fn touch_thread(s: &State, team_id: &str, channel: &str, thread_ts: &str) {
    let db = s.store.db.lock().unwrap();
    let _ = db.execute(
        "UPDATE chat_thread SET last_ms=?4 WHERE team_id=?1 AND channel=?2 AND thread_ts=?3",
        rusqlite::params![team_id, channel, thread_ts, now_ms()],
    );
}

pub(crate) fn get_thread(s: &State, team_id: &str, channel: &str, thread_ts: &str) -> Option<ChatThread> {
    let db = s.store.db.lock().unwrap();
    db.query_row(
        "SELECT team_id, channel, thread_ts, ask_id, requester, is_dm, agent_mode, created_ms, last_ms
         FROM chat_thread WHERE team_id=?1 AND channel=?2 AND thread_ts=?3",
        rusqlite::params![team_id, channel, thread_ts],
        |r| {
            Ok(ChatThread {
                team_id: r.get(0)?,
                channel: r.get(1)?,
                thread_ts: r.get(2)?,
                ask_id: r.get(3)?,
                requester: r.get(4)?,
                is_dm: r.get::<_, i64>(5)? != 0,
                agent_mode: r.get::<_, i64>(6)? != 0,
                created_ms: r.get(7)?,
                last_ms: r.get(8)?,
            })
        },
    )
    .ok()
}

pub(crate) fn thread_for_ask(s: &State, ask_id: i64) -> Option<ChatThread> {
    let db = s.store.db.lock().unwrap();
    db.query_row(
        "SELECT team_id, channel, thread_ts, ask_id, requester, is_dm, agent_mode, created_ms, last_ms
         FROM chat_thread WHERE ask_id=?1 ORDER BY last_ms DESC LIMIT 1",
        [ask_id],
        |r| {
            Ok(ChatThread {
                team_id: r.get(0)?,
                channel: r.get(1)?,
                thread_ts: r.get(2)?,
                ask_id: r.get(3)?,
                requester: r.get(4)?,
                is_dm: r.get::<_, i64>(5)? != 0,
                agent_mode: r.get::<_, i64>(6)? != 0,
                created_ms: r.get(7)?,
                last_ms: r.get(8)?,
            })
        },
    )
    .ok()
}

/// Refreshes the in-place Slack thread status card, reactions, and optional Agent Session status for an Ask request.
pub fn ask_status_changed(s: &State, ask_id: i64) {
    if !configured(s) {
        return;
    }
    let Ok(Some(ask)) = crate::ask::load(s, ask_id) else {
        return;
    };
    let thread = thread_for_ask(s, ask_id);
    let channel = ask
        .reply_to
        .get("channel")
        .and_then(Value::as_str)
        .filter(|c| !c.is_empty())
        .map(String::from)
        .or_else(|| thread.as_ref().map(|t| t.channel.clone()))
        .unwrap_or_default();
    let thread_ts = ask
        .reply_to
        .get("thread_ts")
        .and_then(Value::as_str)
        .filter(|t| !t.is_empty())
        .map(String::from)
        .or_else(|| thread.as_ref().map(|t| t.thread_ts.clone()))
        .unwrap_or_default();
    if channel.is_empty() || thread_ts.is_empty() {
        return;
    }
    let origin_ts =
        ask.reply_to.get("origin_ts").and_then(Value::as_str).filter(|t| !t.is_empty()).unwrap_or(thread_ts.as_str());
    let agent_mode = ask
        .reply_to
        .get("agent_mode")
        .and_then(Value::as_bool)
        .unwrap_or_else(|| thread.as_ref().map(|t| t.agent_mode).unwrap_or(false));

    let runner_on = crate::ask::runner_available(s);
    let mut card = chat_cards::ask_status_card(&ask, runner_on, web_url(s).as_deref());
    card["thread_ts"] = json!(thread_ts);
    enqueue(s, "upsert", "ask_status", &ask_id.to_string(), &channel, "", &card);

    if agent_mode {
        let session_status = match ask.status.as_str() {
            "claimed" => "processing",
            "new" if runner_on => "processing",
            "waiting" => "suspended",
            _ => "closed",
        };
        enqueue_agent_status(s, &channel, &thread_ts, session_status);
    }

    if matches!(ask.status.as_str(), "done" | "failed" | "rejected" | "canceled") {
        enqueue_reaction_remove(s, &channel, origin_ts, "eyes");
        let done_icon = if ask.status == "done" { "white_check_mark" } else { "x" };
        enqueue_reaction_add(s, &channel, origin_ts, done_icon);
    }
}

/// The VIRCA address used for links in messages.
pub fn web_url(s: &State) -> Option<String> {
    setting(s, WEB_URL)
}

fn ephemeral(s: &State, channel: &str, slack_user: &str, text: &str) {
    enqueue(s, "ephemeral", "", "", channel, slack_user, &json!({"text": text}));
}

pub(crate) fn ephemeral_payload(s: &State, channel: &str, slack_user: &str, payload: &Value) {
    enqueue(s, "ephemeral", "", "", channel, slack_user, payload);
}

struct OutRow {
    id: i64,
    op: String,
    kind: String,
    r#ref: String,
    channel: String,
    slack_user: String,
    payload: Value,
    tries: i64,
}

fn send(s: &State, o: &OutRow) -> Result<(), SlackError> {
    match o.op.as_str() {
        "upsert" => match message_ts(s, &o.kind, &o.r#ref, &o.channel) {
            Some(ts) => {
                let mut b = o.payload.clone();
                if let Some(obj) = b.as_object_mut() {
                    obj.remove("thread_ts");
                }
                b["channel"] = json!(o.channel);
                b["ts"] = json!(ts);
                chat_client::call(s, "chat.update", &b).map(|_| ())
            }
            None => {
                let mut b = o.payload.clone();
                b["channel"] = json!(o.channel);
                let v = chat_client::call(s, "chat.postMessage", &b)?;
                let ts = v["ts"].as_str().unwrap_or("").to_string();
                {
                    let db = s.store.db.lock().unwrap();
                    db.execute(
                        "INSERT OR REPLACE INTO chat_message (kind, ref, channel, ts) VALUES (?1,?2,?3,?4)",
                        rusqlite::params![o.kind, o.r#ref, o.channel, ts],
                    )
                    .map_err(|e| SlackError::Transient { method: "chat.postMessage".into(), detail: e.to_string() })?;
                }
                if o.kind == "ask_status" {
                    if let Ok(aid) = o.r#ref.parse::<i64>() {
                        crate::ask::set_reply_status_ts(s, aid, &ts);
                    }
                }
                Ok(())
            }
        },
        "thread" => {
            let mut b = o.payload.clone();
            b["channel"] = json!(o.channel);
            if !o.kind.is_empty() && !o.r#ref.is_empty() {
                let Some(ts) = message_ts(s, &o.kind, &o.r#ref, &o.channel).filter(|t| !t.is_empty()) else {
                    return Err(SlackError::Permanent {
                        method: "chat.postMessage".into(),
                        code: "parent_message_missing".into(),
                    });
                };
                b["thread_ts"] = json!(ts);
            }
            chat_client::call(s, "chat.postMessage", &b).map(|_| ())
        }
        "ephemeral" => {
            let mut b = o.payload.clone();
            b["channel"] = json!(o.channel);
            b["user"] = json!(o.slack_user);
            chat_client::call(s, "chat.postEphemeral", &b).map(|_| ())
        }
        "dm" => {
            let dm_channel = chat_client::open_dm(s, &o.slack_user)?;
            let mut b = o.payload.clone();
            b["channel"] = json!(dm_channel);
            match chat_client::call(s, "chat.postMessage", &b) {
                Ok(_) => Ok(()),
                Err(SlackError::Permanent { code, .. }) if code.contains("channel_not_found") => {
                    chat_client::evict_dm(s, &o.slack_user);
                    let fresh = chat_client::open_dm(s, &o.slack_user)?;
                    b["channel"] = json!(fresh);
                    chat_client::call(s, "chat.postMessage", &b).map(|_| ())
                }
                Err(e) => Err(e),
            }
        }
        "response_url" => chat_client::post_response_url(s, &o.channel, &o.payload),
        "reaction_add" => {
            let ts = o.payload["ts"].as_str().unwrap_or("");
            let name = o.payload["name"].as_str().unwrap_or("");
            chat_client::add_reaction(s, &o.channel, ts, name)
        }
        "reaction_remove" => {
            let ts = o.payload["ts"].as_str().unwrap_or("");
            let name = o.payload["name"].as_str().unwrap_or("");
            chat_client::remove_reaction(s, &o.channel, ts, name)
        }
        "agent_status" => {
            let thread_ts = o.payload["thread_ts"].as_str().unwrap_or("");
            let status = o.payload["status"].as_str().unwrap_or("");
            chat_client::set_agent_status(s, &o.channel, thread_ts, status)
        }
        "app_home" => {
            let tid = o.payload["team_id"].as_str().unwrap_or("");
            let view = build_app_home_view(s, tid, &o.slack_user);
            chat_client::views_publish(s, &o.slack_user, &view).map(|_| ())
        }
        _ => {
            let mut b = o.payload.clone();
            b["channel"] = json!(o.channel);
            chat_client::call(s, "chat.postMessage", &b).map(|_| ())
        }
    }
}

fn record_dead_entry(
    db: &rusqlite::Connection,
    op: &str,
    kind: &str,
    r#ref: &str,
    target: &str,
    error: &str,
    now: i64,
) {
    let _ = db.execute(
        "INSERT INTO chat_outbox_dead (op, kind, ref, channel, error, failed_ms) VALUES (?1,?2,?3,?4,?5,?6)",
        rusqlite::params![op, kind, r#ref, target, error, now],
    );
    let _ = db.execute(
        "DELETE FROM chat_outbox_dead WHERE id NOT IN (SELECT id FROM chat_outbox_dead ORDER BY id DESC LIMIT 100)",
        [],
    );
}

fn record_dead(db: &rusqlite::Connection, o: &OutRow, error: &str, now: i64) {
    let target = if o.channel.is_empty() { o.slack_user.as_str() } else { o.channel.as_str() };
    record_dead_entry(db, &o.op, &o.kind, &o.r#ref, target, error, now);
}

pub fn delivery_errors(s: &State, p: &Principal) -> ApiResult<Value> {
    p.need("settings.manage")?;
    let db = s.store.db.lock().unwrap();
    let mut st = db
        .prepare("SELECT id, op, kind, ref, channel, error, failed_ms FROM chat_outbox_dead ORDER BY id DESC LIMIT 50")
        .map_err(anyhow::Error::from)?;
    let rows = st
        .query_map([], |r| {
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "op": r.get::<_, String>(1)?,
                "kind": r.get::<_, String>(2)?,
                "ref": r.get::<_, String>(3)?,
                "channel": r.get::<_, String>(4)?,
                "error": r.get::<_, String>(5)?,
                "failed_ms": r.get::<_, i64>(6)?,
            }))
        })
        .map_err(anyhow::Error::from)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(anyhow::Error::from)?;
    Ok(json!({"errors": rows}))
}

type OutboxKey = (String, String, String);

pub fn drain(s: &State) -> usize {
    let now = now_ms();
    let rows: Vec<OutRow> = {
        let db = s.store.db.lock().unwrap();
        let Ok(mut st) = db.prepare(
            "SELECT id, op, kind, ref, channel, slack_user, payload, tries
             FROM chat_outbox o
             WHERE o.next_ms <= ?1
               AND NOT (
                 o.kind != '' AND o.ref != '' AND EXISTS (
                   SELECT 1 FROM chat_outbox b
                   WHERE b.kind = o.kind AND b.ref = o.ref AND b.channel = o.channel
                     AND b.next_ms > ?1 AND b.id < o.id
                 )
               )
             ORDER BY o.id
             LIMIT 50",
        ) else {
            return 0;
        };
        st.query_map([now], |r| {
            Ok(OutRow {
                id: r.get(0)?,
                op: r.get(1)?,
                kind: r.get(2)?,
                r#ref: r.get(3)?,
                channel: r.get(4)?,
                slack_user: r.get(5)?,
                payload: serde_json::from_str(&r.get::<_, String>(6)?).unwrap_or(Value::Null),
                tries: r.get(7)?,
            })
        })
        .map(|it| it.filter_map(Result::ok).collect())
        .unwrap_or_default()
    };
    let mut blocked_keys: HashSet<OutboxKey> = HashSet::new();
    let mut sent = 0;
    for o in &rows {
        let key = if !o.kind.is_empty() && !o.r#ref.is_empty() {
            Some((o.kind.clone(), o.r#ref.clone(), o.channel.clone()))
        } else {
            None
        };
        if let Some(k) = &key {
            if blocked_keys.contains(k) {
                continue;
            }
        }
        let row_to_send;
        let send_row = if o.op == "upsert" && o.kind == "deploy_bundle" {
            match s.store.bundle_requests(&o.r#ref) {
                Ok(m) if crate::requests::mixed_owners(&m) => {
                    row_to_send = OutRow {
                        id: o.id,
                        op: o.op.clone(),
                        kind: o.kind.clone(),
                        r#ref: o.r#ref.clone(),
                        channel: o.channel.clone(),
                        slack_user: o.slack_user.clone(),
                        payload: chat_cards::render_deploy_bundle_split(web_url(s).as_deref()),
                        tries: o.tries,
                    };
                    &row_to_send
                }
                Ok(_) => o,
                Err(e) => {
                    tracing::warn!(target: "chat", bundle = %o.r#ref, error = %e, "deferring bundle card delivery after lookup error");
                    if let Some(k) = key {
                        blocked_keys.insert(k);
                    }
                    continue;
                }
            }
        } else {
            o
        };
        let res = send(s, send_row);
        let done_ms = now_ms();
        let db = s.store.db.lock().unwrap();
        match res {
            Ok(()) => {
                let _ = db.execute("DELETE FROM chat_outbox WHERE id=?1", [o.id]);
                sent += 1;
            }
            Err(e) => {
                let err_str = e.to_string();
                if e.is_permanent() || o.tries + 1 >= MAX_TRIES {
                    tracing::warn!(target: "chat", channel = %o.channel, error = %err_str, "chat message dropped");
                    record_dead(&db, o, &err_str, done_ms);
                    let _ = db.execute("DELETE FROM chat_outbox WHERE id=?1", [o.id]);
                    if o.op == "upsert" {
                        if let Some(k) = key {
                            let has_parent = db
                                .query_row(
                                    "SELECT ts FROM chat_message WHERE kind=?1 AND ref=?2 AND channel=?3",
                                    rusqlite::params![&k.0, &k.1, &k.2],
                                    |r| r.get::<_, String>(0),
                                )
                                .ok()
                                .is_some_and(|t| !t.is_empty());
                            if !has_parent {
                                let dep_rows: Vec<OutRow> = db
                                    .prepare(
                                        "SELECT id, op, kind, ref, channel, slack_user, payload, tries
                                         FROM chat_outbox
                                         WHERE op='thread' AND kind=?1 AND ref=?2 AND channel=?3 AND id>?4
                                           AND id < COALESCE(
                                             (SELECT MIN(id) FROM chat_outbox
                                              WHERE op='upsert' AND kind=?1 AND ref=?2 AND channel=?3 AND id>?4),
                                             9223372036854775807
                                           )
                                         ORDER BY id",
                                    )
                                    .ok()
                                    .and_then(|mut st| {
                                        st.query_map(rusqlite::params![&k.0, &k.1, &k.2, o.id], |r| {
                                            Ok(OutRow {
                                                id: r.get(0)?,
                                                op: r.get(1)?,
                                                kind: r.get(2)?,
                                                r#ref: r.get(3)?,
                                                channel: r.get(4)?,
                                                slack_user: r.get(5)?,
                                                payload: serde_json::from_str(&r.get::<_, String>(6)?)
                                                    .unwrap_or(Value::Null),
                                                tries: r.get(7)?,
                                            })
                                        })
                                        .ok()
                                        .map(|it| it.filter_map(Result::ok).collect())
                                    })
                                    .unwrap_or_default();
                                let dep_err = format!("parent upsert failed: {err_str}");
                                for dep in &dep_rows {
                                    record_dead(&db, dep, &dep_err, done_ms);
                                    let _ = db.execute("DELETE FROM chat_outbox WHERE id=?1", [dep.id]);
                                }
                                blocked_keys.insert(k);
                            }
                        }
                    }
                } else {
                    let wait = e.retry_after_ms().unwrap_or_else(|| 2_000 * (1 << o.tries.min(6)));
                    let _ = db.execute(
                        "UPDATE chat_outbox SET tries=tries+1, next_ms=?2 WHERE id=?1",
                        rusqlite::params![o.id, done_ms + wait],
                    );
                    if let Some(k) = key {
                        blocked_keys.insert(k);
                    }
                }
            }
        }
    }
    sent
}

pub fn spawn(s: Arc<State>) {
    tokio::spawn(async move {
        let mut t = tokio::time::interval(std::time::Duration::from_secs(1));
        loop {
            tokio::select! {
                _ = t.tick() => {}
                _ = s.chat.wake_outbox.notified() => {}
            }
            loop {
                let st = s.clone();
                let sent = tokio::task::spawn_blocking(move || drain(&st)).await.unwrap_or(0);
                if sent < 50 {
                    break;
                }
            }
        }
    });
}

// ---- messages --------------------------------------------------------------------

fn md(v: &str) -> String {
    v.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

fn approval_subject(s: &State, a: &crate::repo::Approval) -> Subject {
    let targets = crate::approval::targets(s, a);
    let mut sub = Subject { severity: Severity::parse(&a.severity), ..Default::default() };
    for t in &targets {
        if let Some(g) = t["group"].as_str() {
            sub.groups.insert(g.to_string());
        }
        if let Some(h) = t["vid"].as_str().and_then(|v| s.store.get(v).ok().flatten()) {
            sub.tags.extend(h.tags);
        }
    }
    sub
}

/// Returns true when an interactive Slack card for `(kind, ref)` was already posted or queued to >= 1
/// channel (`O4`). Notify-only channels get the card without buttons, so they do not count.
pub fn posted_to_any_channel(s: &State, kind: &str, r#ref: &str) -> bool {
    if !configured(s) || kind.is_empty() || r#ref.is_empty() {
        return false;
    }
    let event = match kind {
        "approval" | "schedule" => "approvals",
        "deploy" | "deploy_bundle" => "deploys",
        "proposal" => "proposals",
        _ => "",
    };
    let channels = card_channels(s, kind, r#ref);
    let rules = rules(s);
    channels.iter().any(|c| {
        let rs: Vec<&Rule> = rules.iter().filter(|r| &r.channel == c && r.events.iter().any(|e| e == event)).collect();
        rs.is_empty() || rs.iter().any(|r| !r.notify_only)
    })
}

/// Formats assignees as Slack `<@U...>` mentions when linked, falling back to escaped VIRCA names.
fn mention_assignees(s: &State, assignees: &[String]) -> String {
    if assignees.is_empty() {
        return "admins".to_string();
    }
    assignees
        .iter()
        .map(|a| match link_of(s, a) {
            Some((su, _)) if !su.is_empty() => format!("<@{}>", md(&su)),
            _ => md(a),
        })
        .collect::<Vec<_>>()
        .join(" or ")
}

/// Posts or refreshes a run approval's message; `note` goes into the thread.
pub fn approval_changed(s: &State, id: &str, note: Option<&str>) {
    if !configured(s) {
        return;
    }
    let Ok(Some(a)) = s.store.approval(id) else { return };
    let targets = crate::approval::targets(s, &a);
    let mut sub = Subject { severity: Severity::parse(&a.severity), ..Default::default() };
    for t in &targets {
        if let Some(g) = t["group"].as_str() {
            sub.groups.insert(g.to_string());
        }
        if let Some(h) = t["vid"].as_str().and_then(|v| s.store.get(v).ok().flatten()) {
            sub.tags.extend(h.tags);
        }
    }
    let what = if a.kind == "flow" { "ActionFlow" } else { "ActionBook" };
    let hosts_label = match targets.len() {
        0 => String::new(),
        1 => format!(" on {}", targets[0]["hostname"].as_str().unwrap_or("?")),
        n => format!(" on {n} hosts"),
    };
    let total_stages = a.stages.len().max(1);
    let stage_assignees = a.stages.get(a.stage).map(|x| x.assignees.as_slice()).unwrap_or(&a.assignees);
    let assignees_mrkdwn = mention_assignees(s, stage_assignees);
    let state = match a.status.as_str() {
        "pending" if a.stage > 0 => {
            let last_approver = a.stages.get(a.stage - 1).map(|x| x.approver.clone()).unwrap_or_default();
            chat_cards::CardState::StageAdvanced {
                completed_stage: a.stage,
                stage: a.stage,
                total_stages,
                last_approver,
                assignees_mrkdwn,
            }
        }
        "pending" => chat_cards::CardState::Pending { stage: a.stage, total_stages, assignees_mrkdwn },
        "approved" => chat_cards::CardState::Approved {
            actor: a.approver.clone(),
            detail: if a.target.is_empty() { String::new() } else { "running".into() },
        },
        "rejected" => chat_cards::CardState::Rejected { actor: a.approver.clone(), note: a.note.clone() },
        "canceled" => chat_cards::CardState::Canceled { actor: a.approver.clone(), note: a.note.clone() },
        "expired" => chat_cards::CardState::Expired { note: a.note.clone() },
        _ => chat_cards::CardState::Failed { note: a.note.clone() },
    };
    let facts = crate::lines::facts(
        s,
        &crate::lines::Target {
            kind: a.kind.clone(),
            name: a.name.clone(),
            version: a.version,
            vids: targets.iter().filter_map(|t| t["vid"].as_str().map(String::from)).collect(),
            groups: vec![],
        },
    );
    let (params_preview, risky_functions) = crate::approval::card_meta(s, &a);
    let payload = chat_cards::render_approval_card(&chat_cards::ApprovalCardSpec {
        id: a.id.clone(),
        what: what.into(),
        name: a.name.clone(),
        version: a.version,
        severity: a.severity.clone(),
        hosts_label,
        requester: a.requester.clone(),
        purpose: a.purpose.clone(),
        familiarity_label: facts.label.clone(),
        familiarity_why: facts.why.clone(),
        assign_reason: a.assign_reason.clone(),
        params_preview,
        risky_functions,
        stage: a.stage,
        can_trust: facts.label != "familiar" && matches!(a.status.as_str(), "pending" | "approved"),
        state,
        web_url: web_url(s),
    });
    publish(s, "approval", &a.id, "approvals", &sub, payload, note);
}

/// Posts or refreshes a schedule's approval message (only while it waits, or once it was posted).
pub fn schedule_changed(s: &State, id: &str, note: Option<&str>) {
    if !configured(s) {
        return;
    }
    let Ok(Some(sch)) = s.store.schedule(id) else { return };
    if sch.approval_state != "pending" && posted_channels(s, "schedule", id).is_empty() {
        return;
    }
    let sev = crate::schedules::live_severity(s, &sch);
    let sub = Subject {
        groups: if sch.group.is_empty() { BTreeSet::new() } else { BTreeSet::from([sch.group.clone()]) },
        severity: sev,
        ..Default::default()
    };
    let total_stages = sch.stages.len().max(1);
    let stage_assignees = sch.stages.get(sch.stage).map(|x| x.assignees.as_slice()).unwrap_or(&sch.assignees);
    let assignees_mrkdwn = mention_assignees(s, stage_assignees);
    let state = match sch.approval_state.as_str() {
        "pending" if sch.stage > 0 => {
            let last_approver = sch.stages.get(sch.stage - 1).map(|x| x.approver.clone()).unwrap_or_default();
            chat_cards::CardState::StageAdvanced {
                completed_stage: sch.stage,
                stage: sch.stage,
                total_stages,
                last_approver,
                assignees_mrkdwn,
            }
        }
        "pending" => chat_cards::CardState::Pending { stage: sch.stage, total_stages, assignees_mrkdwn },
        "approved" => chat_cards::CardState::Approved {
            actor: sch.approved_by.clone(),
            detail: "approved for this content".into(),
        },
        "expired" => chat_cards::CardState::Expired { note: String::new() },
        other => chat_cards::CardState::Failed { note: other.to_string() },
    };
    let payload = chat_cards::render_schedule_card(&chat_cards::ScheduleCardSpec {
        id: sch.id.clone(),
        name: sch.name.clone(),
        kind: sch.kind.clone(),
        target: sch.target.clone(),
        cron: sch.cron.clone(),
        severity: sev.map(|x| x.as_str()).unwrap_or("?").into(),
        created_by: sch.created_by.clone(),
        purpose: sch.purpose.clone(),
        stage: sch.stage,
        state,
        web_url: web_url(s),
    });
    publish(s, "schedule", &sch.id, "approvals", &sub, payload, note);
}

/// Summarizes a finished book run (`br_exid`) or flow run (`fw_exid`) for its Slack thread.
pub(crate) fn format_run_summary(s: &State, target: &str, status: &str, summary: &str) -> (String, Option<String>) {
    let icon = if status == "completed" { ":white_check_mark:" } else { ":warning:" };
    let took = |start: i64, end: i64| {
        if start > 0 && end >= start {
            let ms = end - start;
            if ms >= 1000 {
                format!(" · {:.1}s", ms as f64 / 1000.0)
            } else {
                format!(" · {ms}ms")
            }
        } else {
            String::new()
        }
    };
    let mut parts = vec![format!("{icon} Run {status} (`{target}`)")];
    let mut requester = None;
    let mut result = Value::Null;
    if let Ok(Some(x)) = s.store.execution(target) {
        parts[0] = format!(
            "{icon} Run {status} · `{}` on `{}`{}",
            md(&x.book),
            md(&x.hostname),
            took(x.started_ms, x.ended_ms)
        );
        requester = Some(x.requester);
        result = x.result;
    } else if let Ok(Some(f)) = s.store.flow_run(target) {
        parts[0] = format!("{icon} Flow run {status} · `{}`{}", md(&f.name), took(f.created_ms, f.ended_ms));
        requester = Some(f.requester);
        result = f.result;
    }
    if summary.is_empty() && !result.is_null() {
        let trimmed: String = result.to_string().chars().take(600).collect();
        parts.push(format!("```{}```", trimmed));
    }
    if !summary.is_empty() {
        let trimmed: String = summary.chars().take(600).collect();
        parts.push(md(&trimmed));
    }
    (parts.join("\n"), requester)
}

pub fn run_finished(s: &State, target: &str, status: &str, summary: &str) {
    if !configured(s) || target.is_empty() {
        return;
    }
    let id: Option<String> = {
        let db = s.store.db.lock().unwrap();
        db.query_row(
            "SELECT id FROM approval WHERE status='approved' AND (target=?1 OR ','||target||',' LIKE '%,'||?1||',%') ORDER BY created_ms DESC LIMIT 1",
            [target],
            |r| r.get(0),
        )
        .ok()
    };
    let (text, exec_requester) = format_run_summary(s, target, status, summary);
    if let Some(id) = id {
        if let Ok(Some(a)) = s.store.approval(&id) {
            let targets = crate::approval::targets(s, &a);
            let mut sub = Subject { severity: Severity::parse(&a.severity), ..Default::default() };
            for t in &targets {
                if let Some(g) = t["group"].as_str() {
                    sub.groups.insert(g.to_string());
                }
                if let Some(h) = t["vid"].as_str().and_then(|v| s.store.get(v).ok().flatten()) {
                    sub.tags.extend(h.tags);
                }
            }
            let wanted: BTreeSet<String> = channels_for(s, "results", &sub).into_iter().collect();
            for c in posted_channels(s, "approval", &id) {
                if wanted.contains(&c) {
                    enqueue(s, "thread", "approval", &id, &c, "", &json!({"text": text}));
                }
            }
            return;
        }
    }
    // Unapproved (`normal`/`minor`) run started from an active Slack Ask thread: report summary in that thread.
    if let Some(req) = exec_requester {
        let active_thread: Option<(String, String)> = {
            let db = s.store.db.lock().unwrap();
            db.query_row(
                "SELECT t.channel, t.thread_ts
                 FROM chat_thread t
                 JOIN ask a ON a.id = t.ask_id
                 WHERE t.requester = ?1 AND a.status IN ('claimed', 'waiting')
                 ORDER BY t.last_ms DESC LIMIT 1",
                [req],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .ok()
        };
        if let Some((ch, ts)) = active_thread {
            enqueue(s, "post", "", "", &ch, "", &json!({"text": text, "thread_ts": ts}));
        }
    }
}

/// Posts or refreshes a single deploy request's message (redirecting bundled requests to `deploy_bundle_changed`).
pub fn deploy_changed(s: &State, id: &str) {
    if !configured(s) {
        return;
    }
    let Ok(Some(d)) = s.store.deploy_request(id) else { return };
    if !d.bundle.is_empty() {
        deploy_bundle_changed(s, &d.bundle);
        return;
    }
    deploy_card(s, &d);
}

/// Posts or refreshes the message of one deploy request, in the channels its own group's rules pick.
fn deploy_card(s: &State, d: &crate::requests::DeployRequest) {
    let sub = deploy_subject(d);
    let state = match d.status.as_str() {
        "pending" => chat_cards::CardState::Pending {
            stage: 0,
            total_stages: 1,
            assignees_mrkdwn: mention_assignees(s, &d.assignees),
        },
        "deployed" => chat_cards::CardState::Approved { actor: d.decided_by.clone(), detail: "deployed".into() },
        "rejected" => chat_cards::CardState::Rejected { actor: d.decided_by.clone(), note: d.note.clone() },
        "canceled" => chat_cards::CardState::Canceled { actor: d.decided_by.clone(), note: d.note.clone() },
        "stale" => chat_cards::CardState::Expired { note: d.note.clone() },
        other => chat_cards::CardState::Failed { note: format!("{other} {}", d.note).trim().to_string() },
    };
    let payload = chat_cards::render_deploy_card(&chat_cards::DeployCardSpec {
        id: d.id.clone(),
        os: d.os.clone(),
        name: d.name.clone(),
        version: d.version,
        base_version: d.base_version,
        action_group: d.action_group.clone(),
        severity: d.severity.clone(),
        requester: d.requester.clone(),
        purpose: d.purpose.clone(),
        diff_summary: crate::requests::diff_summary(s, d),
        state,
        web_url: web_url(s),
    });
    publish(s, "deploy", &d.id, "deploys", &sub, payload, None);
}

/// Converges all deploy requests sharing a `bundle` key onto one interactive `deploy_bundle` card per channel.
pub fn deploy_bundle_changed(s: &State, bundle: &str) {
    if !configured(s) || bundle.trim().is_empty() {
        return;
    }
    let Ok(mut members) = s.store.bundle_requests(bundle) else { return };
    if members.is_empty() {
        return;
    }
    // A bundle from before bundles were kept to one requester's requests for one group: its card
    // went to channels picked by any of its groups, so it keeps no detail of any request, and each
    // request gets its own message where its own group's requests go.
    if crate::requests::mixed_owners(&members) {
        let notice = chat_cards::render_deploy_bundle_split(web_url(s).as_deref());
        let channels = card_channels(s, "deploy_bundle", bundle);
        // Drop any unsent mixed-bundle cards still queued in chat_outbox before enqueueing the
        // detail-free notice so a stale mixed payload is never delivered ahead of the replacement.
        {
            let db = s.store.db.lock().unwrap();
            let _ =
                db.execute("DELETE FROM chat_outbox WHERE op='upsert' AND kind='deploy_bundle' AND ref=?1", [bundle]);
        }
        for c in channels {
            enqueue(s, "upsert", "deploy_bundle", bundle, &c, "", &notice);
        }
        for d in &members {
            if d.status == "pending" || !card_channels(s, "deploy", &d.id).is_empty() {
                deploy_card(s, d);
            }
        }
        return;
    }
    members.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.os.cmp(&b.os)));
    let max_sev = members.iter().filter_map(|d| Severity::parse(&d.severity)).max();
    let groups: BTreeSet<String> = members.iter().map(|d| d.action_group.clone()).collect();
    let sub = Subject { groups, severity: max_sev, ..Default::default() };

    let mut assignees: Vec<String> =
        members.iter().filter(|d| d.status == "pending").flat_map(|d| d.assignees.iter().cloned()).collect();
    assignees.sort();
    assignees.dedup();

    let pending_cnt = members.iter().filter(|d| d.status == "pending").count();
    let deployed_cnt = members.iter().filter(|d| d.status == "deployed").count();
    let rejected_cnt = members.iter().filter(|d| d.status == "rejected").count();
    let canceled_cnt = members.iter().filter(|d| d.status == "canceled").count();
    let last_decider =
        members.iter().find(|d| !d.decided_by.is_empty()).map(|d| d.decided_by.clone()).unwrap_or_default();
    let last_note = members.iter().find(|d| !d.note.is_empty()).map(|d| d.note.clone()).unwrap_or_default();

    let state = if pending_cnt > 0 {
        chat_cards::CardState::Pending { stage: 0, total_stages: 1, assignees_mrkdwn: mention_assignees(s, &assignees) }
    } else if deployed_cnt == members.len() {
        chat_cards::CardState::Approved { actor: last_decider, detail: format!("all {deployed_cnt} files deployed") }
    } else if rejected_cnt > 0 {
        chat_cards::CardState::Rejected { actor: last_decider, note: last_note }
    } else if canceled_cnt == members.len() {
        chat_cards::CardState::Canceled { actor: last_decider, note: last_note }
    } else {
        chat_cards::CardState::Expired { note: last_note }
    };

    let items: Vec<chat_cards::BundleItemSummary> = members
        .iter()
        .map(|d| chat_cards::BundleItemSummary {
            id: d.id.clone(),
            os: d.os.clone(),
            name: d.name.clone(),
            version: d.version,
            base_version: d.base_version,
            status: d.status.clone(),
            diff_summary: crate::requests::diff_summary(s, d),
        })
        .collect();

    let first = &members[0];
    let payload = chat_cards::render_deploy_bundle_card(&chat_cards::DeployBundleCardSpec {
        bundle: bundle.to_string(),
        bundle_version: crate::requests::batch_version(&members),
        action_group: first.action_group.clone(),
        severity: max_sev.map(|x| x.as_str()).unwrap_or(&first.severity).to_string(),
        requester: first.requester.clone(),
        purpose: first.purpose.clone(),
        items,
        state,
        web_url: web_url(s),
    });
    publish(s, "deploy_bundle", bundle, "deploys", &sub, payload, None);
}

/// Posts or refreshes a change proposal's message.
pub fn proposal_changed(s: &State, id: i64) {
    if !configured(s) {
        return;
    }
    let Some(pr) = crate::proposals::list(s, false).ok().and_then(|v| v.into_iter().find(|x| x.id == id)) else {
        return;
    };
    let state = match pr.status.as_str() {
        "pending" => chat_cards::CardState::Pending {
            stage: 0,
            total_stages: 1,
            assignees_mrkdwn: format!("someone with {}", md(&pr.needs)),
        },
        "applied" => chat_cards::CardState::Approved {
            actor: pr.decided_by.clone(),
            detail: if pr.note.is_empty() { "applied".into() } else { format!("applied: {}", pr.note) },
        },
        "rejected" => chat_cards::CardState::Rejected { actor: pr.decided_by.clone(), note: pr.note.clone() },
        other => chat_cards::CardState::Failed { note: format!("{other}: {}", pr.note) },
    };
    let payload = chat_cards::render_proposal_card(&chat_cards::ProposalCardSpec {
        id: pr.id,
        kind: pr.kind.clone(),
        summary: pr.summary.clone(),
        created_by: pr.created_by.clone(),
        reason: pr.reason.clone(),
        state,
        web_url: web_url(s),
    });
    publish(s, "proposal", &pr.id.to_string(), "proposals", &Subject::default(), payload, None);
}

// ---- incoming Slack calls ----------------------------------------------------------

pub(crate) fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        k[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let inner = Sha256::new().chain_update(ipad).chain_update(msg).finalize();
    Sha256::new().chain_update(opad).chain_update(inner).finalize().into()
}

/// Slack request signature: v0=HMAC-SHA256(secret, "v0:<ts>:<body>"), timestamp within 5 minutes.
pub fn verify(secret: &str, ts: &str, body: &[u8], sig: &str, now_sec: i64) -> bool {
    let Ok(t) = ts.parse::<i64>() else { return false };
    if (now_sec - t).abs() > MAX_SKEW_SEC {
        return false;
    }
    let mut msg = format!("v0:{ts}:").into_bytes();
    msg.extend_from_slice(body);
    let want = format!("v0={}", hex::encode(hmac_sha256(secret.as_bytes(), &msg)));
    want.len() == sig.len() && want.bytes().zip(sig.bytes()).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0
}

fn signed(s: &State, headers: &HeaderMap, body: &[u8]) -> bool {
    if mode(s) != SlackMode::Http {
        return false;
    }
    let Some(secret) = secret(s, SIGNING_SECRET) else { return false };
    let h = |k: &str| headers.get(k).and_then(|v| v.to_str().ok()).unwrap_or("");
    verify(&secret, h("x-slack-request-timestamp"), body, h("x-slack-signature"), now_ms() / 1000)
}

fn form(body: &[u8]) -> Vec<(String, String)> {
    fn dec(v: &str) -> String {
        let b = v.as_bytes();
        let mut out = Vec::with_capacity(b.len());
        let mut i = 0;
        while i < b.len() {
            match b[i] {
                b'+' => out.push(b' '),
                b'%' if i + 2 < b.len() => {
                    match u8::from_str_radix(std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or(""), 16) {
                        Ok(x) => {
                            out.push(x);
                            i += 2;
                        }
                        Err(_) => out.push(b'%'),
                    }
                }
                c => out.push(c),
            }
            i += 1;
        }
        String::from_utf8_lossy(&out).into_owned()
    }
    String::from_utf8_lossy(body)
        .split('&')
        .filter(|kv| !kv.is_empty())
        .map(|kv| {
            let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
            (dec(k), dec(v))
        })
        .collect()
}

fn field<'a>(f: &'a [(String, String)], k: &str) -> &'a str {
    f.iter().find(|(a, _)| a == k).map(|(_, v)| v.as_str()).unwrap_or("")
}

/// The surface must allow every pending request of the bundle, the person must be able to decide
/// every one of them (the card decides the whole bundle; whoever may decide only some decides those
/// in VIRCA), and the bundle must still be what its card showed (`scope`).
fn bundle_allows(
    s: &State,
    surface: &DecisionSurface,
    bundle: &str,
    scope: &crate::requests::BundleScope,
    p: &Principal,
) -> Result<(), String> {
    let all = s.store.bundle_requests(bundle).map_err(|e| e.to_string())?;
    let pending: Vec<&crate::requests::DeployRequest> = all.iter().filter(|d| d.status == "pending").collect();
    for d in &pending {
        surface_allows(s, surface, "deploys", &deploy_subject(d), Severity::parse(&d.severity), p)?;
    }
    let mine = pending.iter().filter(|d| crate::requests::may_decide(s, p, d)).count();
    if mine > 0 && mine < pending.len() {
        let inbox = web_url(s).map(|u| format!(" ({}/#requests)", u.trim_end_matches('/'))).unwrap_or_default();
        return Err(format!(
            "You may decide {mine} of the {} pending files in this bundle, so it cannot be decided here as a whole. Decide yours in your VIRCA inbox{inbox}.",
            pending.len()
        ));
    }
    crate::requests::bundle_in_scope(s, p, bundle, scope).map(|_| ()).map_err(|e| e.1)
}

/// A bundle decided here must have decided every request in it; any it left is reported.
fn all_decided(v: &Value) -> Result<(), String> {
    let left: Vec<String> = v["results"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|r| !matches!(r["status"].as_str(), Some("deployed" | "rejected")))
        .map(|r| {
            let why = r["reason"].as_str().or(r["status"].as_str()).unwrap_or("not decided");
            format!("{} ({why})", r["name"].as_str().unwrap_or("?"))
        })
        .collect();
    if left.is_empty() {
        Ok(())
    } else {
        Err(format!("Not decided: {}. Decide them in VIRCA.", left.join(", ")))
    }
}

fn deploy_subject(d: &crate::requests::DeployRequest) -> Subject {
    Subject {
        groups: BTreeSet::from([d.action_group.clone()]),
        severity: Severity::parse(&d.severity),
        ..Default::default()
    }
}

fn schedule_subject(sch: &crate::schedules::Schedule, sev: Option<Severity>) -> Subject {
    Subject {
        groups: if sch.group.is_empty() { BTreeSet::new() } else { BTreeSet::from([sch.group.clone()]) },
        severity: sev,
        ..Default::default()
    }
}

fn precheck_action(
    s: &State,
    p: &Principal,
    surface: &DecisionSurface,
    action: &str,
    parsed: &SlackAction,
) -> Result<(), String> {
    let msg = |e: crate::api::ApiError| e.1;
    match parsed {
        SlackAction::Approval { id, stage } => {
            let a = s.store.approval(id).map_err(|e| e.to_string())?.ok_or("That request no longer exists.")?;
            if a.status != "pending" {
                return Err(format!("This request is already {}.", a.status));
            }
            if *stage != a.stage {
                return Err("That step was already decided; see the updated message.".into());
            }
            surface_allows(s, surface, "approvals", &approval_subject(s, &a), Severity::parse(&a.severity), p)?;
            if p.is_author(&a.requester) && !p.has("self.decide") {
                let who = a
                    .stages
                    .get(a.stage)
                    .map(|x| x.assignees.clone())
                    .filter(|x| !x.is_empty())
                    .unwrap_or(a.assignees.clone());
                return Err(format!(
                    "You asked for this run, so someone else decides it: waiting for {}{}. The self.decide permission lets you decide your own.",
                    if who.is_empty() { "an approver".to_string() } else { who.join(" or ") },
                    if a.assign_reason.is_empty() { String::new() } else { format!(" ({})", a.assign_reason) }
                ));
            }
            crate::approval::can_approve(s, p, &a).map_err(msg)
        }
        SlackAction::Deploy { id } => {
            let d = s.store.deploy_request(id).map_err(|e| e.to_string())?.ok_or("That request no longer exists.")?;
            if d.status != "pending" {
                return Err(format!("This request is already {}.", d.status));
            }
            surface_allows(s, surface, "deploys", &deploy_subject(&d), Severity::parse(&d.severity), p)?;
            if !crate::requests::may_decide(s, p, &d) {
                return Err("you are not an approver for this deploy request".into());
            }
            Ok(())
        }
        // A refused bundle card may show an older bundle than the one there is now.
        SlackAction::DeployBundle { bundle, scope } => {
            bundle_allows(s, surface, bundle, scope, p).inspect_err(|_| deploy_bundle_changed(s, bundle))
        }
        SlackAction::Proposal { id } => {
            let pr = crate::proposals::list(s, false)
                .map_err(|e| e.to_string())?
                .into_iter()
                .find(|x| x.id == *id)
                .ok_or("That proposal no longer exists.")?;
            if pr.status != "pending" {
                return Err(format!("This proposal is already {}.", pr.status));
            }
            surface_allows(s, surface, "proposals", &Subject::default(), None, p)?;
            crate::proposals::may_confirm(p, &pr).map_err(msg)
        }
        SlackAction::Schedule { id, stage } => {
            if action != "approve" {
                return Err("Schedules cannot be rejected here; edit or disable the schedule in VIRCA.".into());
            }
            let sch = s.store.schedule(id).map_err(|e| e.to_string())?.ok_or("That schedule no longer exists.")?;
            if sch.approval_state != "pending" {
                return Err(format!("This schedule is {}.", sch.approval_state));
            }
            if *stage != sch.stage {
                return Err("That step was already decided; see the updated message.".into());
            }
            let sev = crate::schedules::live_severity(s, &sch);
            surface_allows(s, surface, "approvals", &schedule_subject(&sch, sev), sev, p)?;
            p.check_not_self(&sch.created_by).map_err(msg)?;
            let allowed = crate::approvers::may_decide_on(
                s,
                &p.who(),
                sev.unwrap_or_default(),
                &sch.assignees,
                crate::approvers::Decision::Run,
            );
            if !allowed {
                let who = if sch.assignees.is_empty() { "admins".to_string() } else { sch.assignees.join(", ") };
                return Err(format!("not_assigned: this schedule is for {who}"));
            }
            Ok(())
        }
        SlackAction::Trust { id } => {
            let a = s.store.approval(id).map_err(|e| e.to_string())?.ok_or("That request no longer exists.")?;
            surface_allows(s, surface, "approvals", &approval_subject(s, &a), Severity::parse(&a.severity), p)
        }
    }
}

async fn act_with_principal(
    s: &Arc<State>,
    p: &Principal,
    surface: &DecisionSurface,
    action: &str,
    value: &str,
    note: &str,
) -> Result<(), String> {
    let approve = action == "approve";
    let reason = if note.trim().is_empty() { "rejected in chat".to_string() } else { note.trim().to_string() };
    let parsed = SlackAction::parse(value)?;
    let msg = |e: crate::api::ApiError| e.1;
    match parsed {
        SlackAction::Approval { id, stage } => {
            let a = s.store.approval(&id).map_err(|e| e.to_string())?.ok_or("That request no longer exists.")?;
            if a.status != "pending" {
                return Err(format!("This request is already {}.", a.status));
            }
            if stage != a.stage {
                return Err("That step was already decided; see the updated message.".into());
            }
            surface_allows(s, surface, "approvals", &approval_subject(s, &a), Severity::parse(&a.severity), p)?;
            if p.is_author(&a.requester) && !p.has("self.decide") {
                let who = a
                    .stages
                    .get(a.stage)
                    .map(|x| x.assignees.clone())
                    .filter(|x| !x.is_empty())
                    .unwrap_or(a.assignees.clone());
                return Err(format!(
                    "You asked for this run, so someone else decides it: waiting for {}{}. The self.decide permission lets you decide your own.",
                    if who.is_empty() { "an approver".to_string() } else { who.join(" or ") },
                    if a.assign_reason.is_empty() { String::new() } else { format!(" ({})", a.assign_reason) }
                ));
            }
            if approve {
                crate::approval::approve(s, p, &id, "via chat").await.map_err(msg)?;
            } else {
                crate::approval::reject(s, p, &id, &reason).map_err(msg)?;
            }
        }
        SlackAction::Deploy { id } => {
            let d = s.store.deploy_request(&id).map_err(|e| e.to_string())?.ok_or("That request no longer exists.")?;
            surface_allows(s, surface, "deploys", &deploy_subject(&d), Severity::parse(&d.severity), p)?;
            crate::requests::decide(s, p, &id, approve, if approve { "via chat" } else { &reason })
                .await
                .map_err(msg)?;
        }
        SlackAction::DeployBundle { bundle, scope } => {
            let mut decided = bundle_allows(s, surface, &bundle, &scope, p);
            if decided.is_ok() {
                let note = if approve { "via chat" } else { &reason };
                decided = crate::requests::decide_bundle(s, p, &bundle, approve, note, &scope)
                    .await
                    .map_err(msg)
                    .and_then(|v| all_decided(&v));
            }
            // A refused bundle card may show an older bundle than the one there is now.
            decided.inspect_err(|_| deploy_bundle_changed(s, &bundle))?;
        }
        SlackAction::Proposal { id } => {
            let pr = crate::proposals::list(s, false)
                .map_err(|e| e.to_string())?
                .into_iter()
                .find(|x| x.id == id)
                .ok_or("That proposal no longer exists.")?;
            surface_allows(s, surface, "proposals", &Subject::default(), None, p)?;
            if approve && pr.kind == "invite_user" {
                return Err("A new account needs a first password: apply it in VIRCA → Settings → Proposals.".into());
            }
            if approve {
                crate::proposals::apply(s, p, id, "via chat", "").map_err(msg)?;
            } else {
                crate::proposals::reject(s, p, id, &reason).map_err(msg)?;
            }
        }
        SlackAction::Schedule { id, stage } => {
            if !approve {
                return Err("Schedules cannot be rejected here; edit or disable the schedule in VIRCA.".into());
            }
            let sch = s.store.schedule(&id).map_err(|e| e.to_string())?.ok_or("That schedule no longer exists.")?;
            if sch.approval_state != "pending" {
                return Err(format!("This schedule is {}.", sch.approval_state));
            }
            if stage != sch.stage {
                return Err("That step was already decided; see the updated message.".into());
            }
            let sev = crate::schedules::live_severity(s, &sch);
            surface_allows(s, surface, "approvals", &schedule_subject(&sch, sev), sev, p)?;
            crate::schedules::approve(s, p, &id).map_err(msg)?;
        }
        SlackAction::Trust { id } => {
            let a = s.store.approval(&id).map_err(|e| e.to_string())?.ok_or("That request no longer exists.")?;
            surface_allows(s, surface, "approvals", &approval_subject(s, &a), Severity::parse(&a.severity), p)?;
            let t = crate::approval::targets(s, &a);
            let facts = crate::lines::facts(
                s,
                &crate::lines::Target {
                    kind: a.kind.clone(),
                    name: a.name.clone(),
                    version: a.version,
                    vids: t.iter().filter_map(|x| x["vid"].as_str().map(String::from)).collect(),
                    groups: vec![],
                },
            );
            let mut done = Vec::new();
            for sc in &facts.scopes {
                let b = crate::lines::MarkBody {
                    kind: a.kind.clone(),
                    name: a.name.clone(),
                    version: a.version,
                    group: sc.group.clone(),
                    level: "familiar".into(),
                    note: "marked in chat".into(),
                };
                crate::lines::mark(s, p, &b).map_err(msg)?;
                done.push(if sc.group.is_empty() { a.name.clone() } else { format!("{} in {}", a.name, sc.group) });
            }
            for h in facts.hosts.iter().filter(|h| h.new) {
                let b = crate::lines::MarkBody {
                    kind: "host".into(),
                    name: h.vid.clone(),
                    version: 0,
                    group: String::new(),
                    level: "known".into(),
                    note: "marked in chat".into(),
                };
                crate::lines::mark(s, p, &b).map_err(msg)?;
            }
            approval_changed(
                s,
                &id,
                Some(&format!("{} marked v{} familiar ({}) for new requests", p.who(), a.version, done.join(", "))),
            );
        }
    }
    s.store.audit(&p.who(), "chat.action", value, &format!("{action} in {}", surface.label()), now_ms());
    Ok(())
}

#[cfg(test)]
pub async fn act_on_surface(
    s: &Arc<State>,
    slack_user: &str,
    surface: &DecisionSurface,
    action: &str,
    value: &str,
    note: &str,
) -> Result<(), String> {
    let p = principal_for(s, slack_user)?;
    act_with_principal(s, &p, surface, action, value, note).await
}

#[cfg(test)]
pub async fn act(
    s: &Arc<State>,
    slack_user: &str,
    channel: &str,
    action: &str,
    value: &str,
    note: &str,
) -> Result<(), String> {
    act_on_surface(s, slack_user, &DecisionSurface::Channel(channel.to_string()), action, value, note).await
}

fn reject_modal(value: &str, channel: &str, is_app_home: bool) -> Value {
    json!({
        "type": "modal",
        "callback_id": "reject",
        "private_metadata": json!({"value": value, "channel": channel, "surface": if is_app_home { "app_home" } else { "channel" }}).to_string(),
        "title": {"type": "plain_text", "text": "Reject"},
        "submit": {"type": "plain_text", "text": "Reject"},
        "close": {"type": "plain_text", "text": "Cancel"},
        "blocks": [{"type": "input", "block_id": "note", "label": {"type": "plain_text", "text": "Why"},
                    "element": {"type": "plain_text_input", "action_id": "note", "multiline": true}}],
    })
}

pub(crate) async fn handle_block_actions(s: Arc<State>, payload: Value) {
    let user = payload.pointer("/user/id").and_then(Value::as_str).unwrap_or("").to_string();
    let team_id = payload
        .pointer("/team/id")
        .or_else(|| payload.pointer("/user/team_id"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let container_type = payload.pointer("/container/type").and_then(Value::as_str).unwrap_or("");
    let channel = payload.pointer("/channel/id").and_then(Value::as_str).unwrap_or("").to_string();
    let surface = if container_type == "view" && channel.is_empty() {
        DecisionSurface::AppHome
    } else {
        DecisionSurface::Channel(channel.clone())
    };
    let trigger = payload["trigger_id"].as_str().unwrap_or("").to_string();
    let response_url = payload["response_url"].as_str().unwrap_or("").to_string();
    let notify_err = |st: &State, why: &str| {
        if let Some(ch) = surface.channel_id() {
            ephemeral(st, ch, &user, why);
        } else if !response_url.is_empty() {
            enqueue_response_url(
                st,
                &response_url,
                &json!({"response_type": "ephemeral", "replace_original": false, "text": why}),
            );
        }
    };
    let notify_payload = |st: &State, card: &Value| {
        if let Some(ch) = surface.channel_id() {
            ephemeral_payload(st, ch, &user, card);
        } else if !response_url.is_empty() {
            let mut body = card.clone();
            body["response_type"] = json!("ephemeral");
            body["replace_original"] = json!(false);
            enqueue_response_url(st, &response_url, &body);
        }
    };
    for a in payload["actions"].as_array().cloned().unwrap_or_default() {
        let action = a["action_id"].as_str().unwrap_or("");
        let value = a["value"].as_str().unwrap_or("").to_string();
        if action == "refresh_app_home" {
            publish_app_home(s.clone(), team_id.clone(), user.clone()).await;
            continue;
        }
        if action == "open_login_modal" {
            if let Err(why) = team_id_matches(&s, &team_id) {
                notify_err(&s, &why);
                continue;
            }
            if trigger.is_empty() {
                notify_err(&s, "Could not open VIRCA sign-in modal (missing trigger_id). Run `/virca login`.");
                continue;
            }
            let st = s.clone();
            let tr = trigger.clone();
            let view = chat_cards::login_modal(&channel);
            let opened = tokio::task::spawn_blocking(move || {
                chat_client::call(&st, "views.open", &json!({"trigger_id": tr, "view": view}))
            })
            .await
            .map(|r| r.is_ok())
            .unwrap_or(false);
            if !opened {
                notify_err(&s, "Could not open VIRCA sign-in modal. Run `/virca login` or use `/virca link <code>`.");
            }
            continue;
        }
        if action == "open_link_request" {
            if let Err(why) = team_id_matches(&s, &team_id) {
                notify_err(&s, &why);
                continue;
            }
            if trigger.is_empty() {
                notify_err(&s, "Could not open the access request dialog (missing trigger_id). Try again.");
                continue;
            }
            let st = s.clone();
            let tr = trigger.clone();
            let view = chat_cards::link_request_modal(&channel);
            let opened = tokio::task::spawn_blocking(move || {
                chat_client::call(&st, "views.open", &json!({"trigger_id": tr, "view": view}))
            })
            .await
            .map(|r| r.is_ok())
            .unwrap_or(false);
            if !opened {
                notify_err(&s, "Could not open the access request dialog (the trigger may have expired). Try again.");
            }
            continue;
        }
        if action == "open_new_request" {
            match principal_for_in_team(&s, &team_id, &user) {
                Ok(_) => {}
                Err(PrincipalError::Unlinked(why)) => {
                    let card = chat_cards::unlinked_ephemeral_card(&why);
                    notify_payload(&s, &card);
                    continue;
                }
                Err(why) => {
                    notify_err(&s, why.message());
                    continue;
                }
            }
            if trigger.is_empty() {
                notify_err(&s, "Could not open the request dialog (missing trigger_id). Try again.");
                continue;
            }
            let st = s.clone();
            let tr = trigger.clone();
            let view = chat_cards::new_request_modal(&channel);
            let opened = tokio::task::spawn_blocking(move || {
                chat_client::call(&st, "views.open", &json!({"trigger_id": tr, "view": view}))
            })
            .await
            .map(|r| r.is_ok())
            .unwrap_or(false);
            if !opened {
                notify_err(&s, "Could not open the request dialog (the trigger may have expired). Try again.");
            }
            continue;
        }
        if action == "cancel_ask" {
            let p = match principal_for_in_team(&s, &team_id, &user) {
                Ok(p) => p,
                Err(PrincipalError::Unlinked(why)) => {
                    let card = chat_cards::unlinked_ephemeral_card(&why);
                    notify_payload(&s, &card);
                    continue;
                }
                Err(why) => {
                    notify_err(&s, why.message());
                    continue;
                }
            };
            let ask_id = value.strip_prefix("cancel_ask:").and_then(|v| v.parse::<i64>().ok());
            match ask_id {
                Some(id) => {
                    if let Err(e) = crate::ask::cancel(&s, &p, id, "canceled in Slack") {
                        notify_err(&s, &e.1);
                    }
                }
                None => notify_err(&s, "Invalid ask request ID."),
            }
            continue;
        }
        if !matches!(action, "approve" | "reject" | "trust") {
            continue;
        }
        let p = match principal_for_in_team(&s, &team_id, &user) {
            Ok(p) => p,
            Err(PrincipalError::Unlinked(why)) => {
                let card = chat_cards::unlinked_ephemeral_card(&why);
                notify_payload(&s, &card);
                continue;
            }
            Err(why) => {
                notify_err(&s, why.message());
                continue;
            }
        };
        if action == "reject" && !trigger.is_empty() {
            let parsed = match SlackAction::parse(&value) {
                Ok(p) => p,
                Err(why) => {
                    notify_err(&s, &why);
                    continue;
                }
            };
            if let Err(why) = precheck_action(&s, &p, &surface, action, &parsed) {
                notify_err(&s, &why);
                continue;
            }
            let st = s.clone();
            let view = reject_modal(&value, &channel, surface == DecisionSurface::AppHome);
            let tr = trigger.clone();
            let opened = tokio::task::spawn_blocking(move || {
                chat_client::call(&st, "views.open", &json!({"trigger_id": tr, "view": view}))
            })
            .await
            .map(|r| r.is_ok())
            .unwrap_or(false);
            if !opened {
                notify_err(
                    &s,
                    "Could not open the reject dialog (the trigger may have expired). Click Reject again or decide in VIRCA.",
                );
            }
            continue;
        }
        match act_with_principal(&s, &p, &surface, action, &value, "").await {
            Ok(()) => {
                if surface == DecisionSurface::AppHome {
                    publish_app_home(s.clone(), team_id.clone(), user.clone()).await;
                }
            }
            Err(why) => {
                notify_err(&s, &why);
            }
        }
    }
}

pub(crate) async fn handle_view_submission(s: &Arc<State>, payload: &Value) -> Option<Value> {
    let user = payload.pointer("/user/id").and_then(Value::as_str).unwrap_or("");
    let team_id =
        payload.pointer("/team/id").or_else(|| payload.pointer("/user/team_id")).and_then(Value::as_str).unwrap_or("");
    let callback_id = payload.pointer("/view/callback_id").and_then(Value::as_str).unwrap_or("");
    let meta: Value = payload
        .pointer("/view/private_metadata")
        .and_then(Value::as_str)
        .and_then(|m| serde_json::from_str(m).ok())
        .unwrap_or(Value::Null);
    let channel = meta["channel"].as_str().unwrap_or("");

    match callback_id {
        "reject" => {
            let note = payload.pointer("/view/state/values/note/note/value").and_then(Value::as_str).unwrap_or("");
            let value = meta["value"].as_str().unwrap_or("");
            let p = match principal_for_in_team(s, team_id, user) {
                Ok(p) => p,
                Err(why) => return Some(json!({"response_action": "errors", "errors": {"note": why.message()}})),
            };
            let is_app_home = meta["surface"].as_str() == Some("app_home") || channel.is_empty();
            let surface =
                if is_app_home { DecisionSurface::AppHome } else { DecisionSurface::Channel(channel.to_string()) };
            if let Err(why) = act_with_principal(s, &p, &surface, "reject", value, note).await {
                return Some(json!({"response_action": "errors", "errors": {"note": why}}));
            }
            if is_app_home {
                let st = s.clone();
                let tid = team_id.to_string();
                let su = user.to_string();
                tokio::spawn(async move { publish_app_home(st, tid, su).await });
            }
            None
        }
        "virca_login" => {
            if let Err(why) = team_id_matches(s, team_id) {
                return Some(json!({"response_action": "errors", "errors": {"username": why}}));
            }
            let username = payload
                .pointer("/view/state/values/username/username/value")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            let password =
                payload.pointer("/view/state/values/password/password/value").and_then(Value::as_str).unwrap_or("");
            if username.is_empty() {
                return Some(json!({"response_action": "errors", "errors": {"username": "Username is required."}}));
            }
            if password.is_empty() {
                return Some(json!({"response_action": "errors", "errors": {"password": "Password is required."}}));
            }
            let verified = match crate::api::verify_user_credentials(
                s.clone(),
                username,
                password,
                &format!("slack:{user}"),
            )
            .await
            {
                Ok(u) => u,
                Err((_, why)) => {
                    return Some(json!({"response_action": "errors", "errors": {"password": why}}));
                }
            };
            let (mut display_name, slack_email) = cached_member_meta(s, user);
            if display_name.is_empty() {
                display_name = payload
                    .pointer("/user/name")
                    .or_else(|| payload.pointer("/user/username"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
            }
            let eff_team = effective_team_id(s, team_id);
            if let Err(e) = link_user_direct(
                s,
                user,
                &eff_team,
                &verified.username,
                &display_name,
                &slack_email,
                &verified.username,
            ) {
                return Some(json!({"response_action": "errors", "errors": {"password": e.to_string()}}));
            }
            if display_name.is_empty() || slack_email.is_empty() {
                spawn_member_enrichment(s.clone(), user.to_string());
            }
            s.store.audit(&verified.username, "chat.link_login", &verified.username, user, now_ms());
            on_user_changed(s, &verified.username);
            let msg = format!(
                "Signed in and linked to VIRCA account *{}*. Run `/virca me` to verify.",
                md(&verified.username)
            );
            if !channel.is_empty() {
                ephemeral(s, channel, user, &msg);
            } else if configured(s) {
                enqueue(s, "dm", "", "", "", user, &json!({"text": msg}));
            }
            None
        }
        "virca_link_request" => {
            if let Err(why) = team_id_matches(s, team_id) {
                return Some(json!({"response_action": "errors", "errors": {"note": why}}));
            }
            if user.is_empty() {
                return Some(json!({"response_action": "errors", "errors": {"note": "Missing Slack user ID."}}));
            }
            let note: String = payload
                .pointer("/view/state/values/note/note/value")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .chars()
                .take(500)
                .collect();
            let (mut display_name, slack_email) = cached_member_meta(s, user);
            if display_name.is_empty() {
                display_name = payload
                    .pointer("/user/name")
                    .or_else(|| payload.pointer("/user/username"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
            }
            let eff_team = effective_team_id(s, team_id);
            let now = now_ms();
            let req = LinkRequest {
                slack_user: user.to_string(),
                team_id: eff_team,
                display_name,
                slack_email,
                note,
                requested_ms: now,
            };
            if let Err(e) = upsert_link_request(s, &req) {
                return Some(json!({"response_action": "errors", "errors": {"note": e.to_string()}}));
            }
            if req.display_name.is_empty() || req.slack_email.is_empty() {
                spawn_member_enrichment(s.clone(), user.to_string());
            }
            s.store.audit(user, "chat.link_request", user, &req.note, now);
            notify_admins_link_request(s, &req);
            let msg = "Your VIRCA access request has been sent to administrators.";
            if !channel.is_empty() {
                ephemeral(s, channel, user, msg);
            } else if configured(s) {
                enqueue(s, "dm", "", "", "", user, &json!({"text": msg}));
            }
            None
        }
        "virca_new_request" => {
            let p = match principal_for_in_team(s, team_id, user) {
                Ok(p) => p,
                Err(why) => return Some(json!({"response_action": "errors", "errors": {"request": why.message()}})),
            };
            let req_text = payload
                .pointer("/view/state/values/request/request/value")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            if req_text.is_empty() {
                return Some(json!({"response_action": "errors", "errors": {"request": "Request text is required."}}));
            }
            let eff_team = effective_team_id(s, team_id);
            let who = p.who();
            let reply_to = if !channel.is_empty() {
                json!({"kind": "slack", "team_id": eff_team, "channel": channel, "thread_ts": "", "status_ts": "", "is_dm": false, "agent_mode": agent_view(s)})
            } else {
                json!({"kind": "slack", "team_id": eff_team, "channel": "", "thread_ts": "", "status_ts": "", "is_dm": true, "agent_mode": agent_view(s)})
            };
            if let Err(e) = crate::ask::require_ai(s) {
                return Some(json!({"response_action": "errors", "errors": {"request": e.1}}));
            }
            match crate::ask::create(
                s,
                crate::ask::NewRequest {
                    source: "slack",
                    requester: &who,
                    text: req_text,
                    payload: json!({
                        "slack_user": user,
                        "channel": channel,
                        "thread_ts": "",
                        "parent_ask_id": Value::Null,
                        "context_messages": [],
                        "follow_ups": [],
                    }),
                    reply_to,
                    dedup_key: "",
                },
            ) {
                Ok((id, _)) => {
                    let msg = format!("Created VIRCA request *#{id}*: {}", md(req_text));
                    if !channel.is_empty() {
                        ephemeral(s, channel, user, &msg);
                    } else if configured(s) {
                        enqueue(s, "dm", "", "", "", user, &json!({"text": msg}));
                    }
                    if configured(s) {
                        let st = s.clone();
                        let tid = team_id.to_string();
                        let su = user.to_string();
                        tokio::spawn(async move { publish_app_home(st, tid, su).await });
                    }
                    None
                }
                Err(e) => Some(json!({"response_action": "errors", "errors": {"request": e.1}})),
            }
        }
        _ => None,
    }
}

pub(crate) fn block_actions_dedup_key(payload: &Value) -> Option<String> {
    let user = payload.pointer("/user/id").and_then(Value::as_str).unwrap_or("");
    let first = payload["actions"].as_array()?.first()?;
    let action_ts = first["action_ts"].as_str().filter(|s| !s.is_empty())?;
    let action_id = first["action_id"].as_str().unwrap_or("");
    Some(format!("act:{user}:{action_id}:{action_ts}"))
}

pub(crate) fn view_submission_dedup_key(payload: &Value) -> Option<String> {
    let user = payload.pointer("/user/id").and_then(Value::as_str).unwrap_or("");
    let view_id = payload.pointer("/view/id").and_then(Value::as_str).filter(|s| !s.is_empty())?;
    let hash = payload.pointer("/view/hash").and_then(Value::as_str).unwrap_or("");
    Some(format!("view:{user}:{view_id}:{hash}"))
}

async fn interact(AxState(s): AxState<Arc<State>>, headers: HeaderMap, body: Bytes) -> axum::response::Response {
    use axum::response::IntoResponse;
    if !signed(&s, &headers, &body) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let f = form(&body);
    let Ok(payload) = serde_json::from_str::<Value>(field(&f, "payload")) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    match chat_ingest::dispatch(&s, SlackEnvelope::Interactive { payload }).await {
        Some(resp) => Json(resp).into_response(),
        None => StatusCode::OK.into_response(),
    }
}

async fn events(AxState(s): AxState<Arc<State>>, headers: HeaderMap, body: Bytes) -> axum::response::Response {
    use axum::response::IntoResponse;
    if !signed(&s, &headers, &body) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    match chat_ingest::parse_http_event(&body) {
        Ok(HttpEvent::UrlVerification(challenge)) => Json(json!({"challenge": challenge})).into_response(),
        Ok(HttpEvent::Callback(env)) => {
            let st = s.clone();
            tokio::spawn(async move {
                let _ = chat_ingest::dispatch(&st, env).await;
            });
            StatusCode::OK.into_response()
        }
        Ok(HttpEvent::Ignored) => StatusCode::OK.into_response(),
        Err(sc) => sc.into_response(),
    }
}

pub(crate) fn handle_command_in_team(s: &Arc<State>, team_id: &str, user: &str, _channel: &str, text: &str) -> String {
    let text = text.trim();
    let mut words = text.split_whitespace();
    match words.next().unwrap_or("help") {
        "link" => match words.next() {
            Some(code) => match redeem_in_team(s, code, user, team_id) {
                Ok(u) => {
                    s.store.audit(&u, "chat.link", &u, "slack", now_ms());
                    format!("Linked to VIRCA account *{u}*. Buttons you press now act with its roles.")
                }
                Err(e) => e,
            },
            None => "Usage: /virca link <code> (get the code in VIRCA → Account).".into(),
        },
        "ask" => "The `/virca ask` slash command was removed because slash commands cannot create threads. Mention `@virca <request>` in a channel or send a DM to `@virca` instead.".into(),
        "me" => match principal_for_in_team(s, team_id, user) {
            Ok(p) => {
                let waiting = crate::approval::list(s, &p, true, true)
                    .ok()
                    .and_then(|v| v["approvals"].as_array().map(Vec::len))
                    .unwrap_or(0);
                format!(
                    "You are *{}* ({}). {waiting} run approval(s) wait for you.",
                    p.display_name(),
                    p.perms.roles.join(" + ")
                )
            }
            Err(e) => e.to_string(),
        },
        _ => "/virca login — sign in to your VIRCA account via modal\n/virca link <code> — link your Slack account (code from VIRCA → Account)\n/virca unlink — unlink your Slack account\n/virca me — who you are and what waits for you\nApprove, reject, deploy and apply with the buttons on messages; each press uses your own VIRCA roles.".into(),
    }
}

#[cfg(test)]
pub(crate) fn handle_command(s: &Arc<State>, user: &str, channel: &str, text: &str) -> String {
    handle_command_in_team(s, "", user, channel, text)
}

async fn command(AxState(s): AxState<Arc<State>>, headers: HeaderMap, body: Bytes) -> (StatusCode, Json<Value>) {
    if !signed(&s, &headers, &body) {
        return (StatusCode::UNAUTHORIZED, Json(json!({})));
    }
    let f = form(&body);
    let cmd = SlashCommandData {
        user_id: field(&f, "user_id").to_string(),
        channel_id: field(&f, "channel_id").to_string(),
        text: field(&f, "text").trim().to_string(),
        response_url: field(&f, "response_url").to_string(),
        team_id: field(&f, "team_id").to_string(),
        trigger_id: field(&f, "trigger_id").to_string(),
    };
    let resp = chat_ingest::dispatch(&s, SlackEnvelope::SlashCommand(cmd))
        .await
        .unwrap_or_else(|| json!({"response_type": "ephemeral", "text": ""}));
    (StatusCode::OK, Json(resp))
}

type S = AxState<Arc<State>>;

#[derive(Deserialize)]
struct TestBody {
    channel: String,
}

#[derive(Deserialize, Default)]
struct ManifestQuery {
    mode: Option<String>,
    agent_view: Option<String>,
    web_url: Option<String>,
}

#[derive(Deserialize, Default)]
struct ChannelsQuery {
    refresh: Option<String>,
}

pub fn routes() -> Router<Arc<State>> {
    Router::new()
        .route("/api/chat/slack/interact", post(interact))
        .route("/api/chat/slack/command", post(command))
        .route("/api/chat/slack/events", post(events))
        .route(
            "/api/settings/chat",
            get(|AxState(s): S, a: Auth| async move { view(&s, &(&a).into()).map(Json) }).put(
                |AxState(s): S, a: Auth, Json(b): Json<SettingsBody>| async move {
                    update_and_verify(s, (&a).into(), b).await.map(Json)
                },
            ),
        )
        .route(
            "/api/settings/chat/status",
            get(|AxState(s): S, a: Auth| async move { status_view(&s, &(&a).into()).map(Json) }),
        )
        .route(
            "/api/settings/chat/manifest",
            get(|AxState(s): S, a: Auth, Query(q): Query<ManifestQuery>| async move {
                let p: Principal = (&a).into();
                p.need("settings.manage")?;
                let m = match q.mode.as_deref().map(str::trim).filter(|v| !v.is_empty()) {
                    Some(raw) => match SlackMode::parse(raw) {
                        Some(SlackMode::Socket) => SlackMode::Socket,
                        Some(SlackMode::Http) => SlackMode::Http,
                        Some(SlackMode::Off) | None => {
                            return Err(err(StatusCode::BAD_REQUEST, "mode must be socket or http"));
                        }
                    },
                    None => match mode(&s) {
                        SlackMode::Http => SlackMode::Http,
                        SlackMode::Socket | SlackMode::Off => SlackMode::Socket,
                    },
                };
                let av = match q.agent_view.as_deref().map(str::trim).filter(|v| !v.is_empty()) {
                    Some(v) => match v.to_ascii_lowercase().as_str() {
                        "1" | "true" => true,
                        "0" | "false" => false,
                        _ => return Err(err(StatusCode::BAD_REQUEST, "agent_view must be true/false or 1/0")),
                    },
                    None => agent_view(&s),
                };
                let url = match q.web_url {
                    Some(v) if !v.trim().is_empty() => v,
                    _ => web_url(&s).unwrap_or_default(),
                };
                Ok::<_, crate::api::ApiError>(Json(build_manifest(&ManifestOptions {
                    mode: m,
                    agent_view: av,
                    web_url: url,
                })))
            }),
        )
        .route(
            "/api/settings/chat/channels",
            get(|AxState(s): S, a: Auth, Query(q): Query<ChannelsQuery>| async move {
                let p: Principal = (&a).into();
                p.need("settings.manage")?;
                if bot_token(&s).is_none() {
                    return Err(err(StatusCode::BAD_REQUEST, "set the bot token first"));
                }
                let refresh = matches!(
                    q.refresh.as_deref().map(|v| v.trim().to_ascii_lowercase()).as_deref(),
                    Some("1" | "true")
                );
                if !refresh {
                    let now = now_ms();
                    if let Some(c) = s.chat.channels.lock().unwrap().as_ref() {
                        if now - c.fetched_ms < CHANNEL_CACHE_TTL_MS {
                            return Ok::<_, crate::api::ApiError>(Json(json!({
                                "channels": c.channels,
                                "cached": true,
                                "fetched_ms": c.fetched_ms,
                            })));
                        }
                    }
                }
                let gen = *s.chat.reload_tx.borrow();
                let st = s.clone();
                let channels = tokio::task::spawn_blocking(move || chat_client::list_channels(&st))
                    .await
                    .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
                    .map_err(|e| err(StatusCode::BAD_GATEWAY, e.to_string()))?;
                let fetched_ms = now_ms();
                if *s.chat.reload_tx.borrow() == gen {
                    *s.chat.channels.lock().unwrap() = Some(ChannelCache { fetched_ms, channels: channels.clone() });
                }
                Ok(Json(json!({
                    "channels": channels,
                    "cached": false,
                    "fetched_ms": fetched_ms,
                })))
            }),
        )
        .route(
            "/api/settings/chat/members",
            get(|AxState(s): S, a: Auth, Query(q): Query<ChannelsQuery>| async move {
                if !a.has("users.manage") && !a.has("settings.manage") {
                    a.need("users.manage")?;
                }
                if bot_token(&s).is_none() {
                    return Err(err(StatusCode::BAD_REQUEST, "set the bot token first"));
                }
                let refresh = matches!(
                    q.refresh.as_deref().map(|v| v.trim().to_ascii_lowercase()).as_deref(),
                    Some("1" | "true")
                );
                if !refresh {
                    let now = now_ms();
                    if let Some(c) = s.chat.members.lock().unwrap().as_ref() {
                        if now - c.fetched_ms < MEMBER_CACHE_TTL_MS {
                            return Ok::<_, crate::api::ApiError>(Json(json!({
                                "members": c.members,
                                "cached": true,
                                "fetched_ms": c.fetched_ms,
                            })));
                        }
                    }
                }
                let gen = *s.chat.reload_tx.borrow();
                let st = s.clone();
                let members = tokio::task::spawn_blocking(move || chat_client::list_members(&st))
                    .await
                    .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
                    .map_err(|e| err(StatusCode::BAD_GATEWAY, e.to_string()))?;
                let fetched_ms = now_ms();
                if *s.chat.reload_tx.borrow() == gen {
                    *s.chat.members.lock().unwrap() = Some(MemberCache { fetched_ms, members: members.clone() });
                }
                Ok(Json(json!({
                    "members": members,
                    "cached": false,
                    "fetched_ms": fetched_ms,
                })))
            }),
        )
        .route(
            "/api/settings/chat/errors",
            get(|AxState(s): S, a: Auth| async move { delivery_errors(&s, &(&a).into()).map(Json) }),
        )
        .route(
            "/api/settings/chat/test",
            post(|AxState(s): S, a: Auth, Json(b): Json<TestBody>| async move {
                let p: Principal = (&a).into();
                p.need("settings.manage")?;
                if !configured(&s) {
                    let why = match mode(&s) {
                        SlackMode::Socket => "set the bot token and app token first",
                        SlackMode::Http => "set the bot token and signing secret first",
                        SlackMode::Off => "Slack integration is turned off",
                    };
                    return Err(err(StatusCode::BAD_REQUEST, why));
                }
                let st = s.clone();
                let ch = b.channel.trim().to_string();
                let ch_req = ch.clone();
                let r = tokio::task::spawn_blocking(move || {
                    chat_client::call(
                        &st,
                        "chat.postMessage",
                        &json!({"channel": ch_req, "text": "VIRCA is connected to this channel."}),
                    )
                })
                .await
                .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
                match r {
                    Ok(_) => Ok(Json(json!({"sent": true}))),
                    Err(e) => {
                        if e.is_permanent() {
                            let db = s.store.db.lock().unwrap();
                            record_dead_entry(&db, "test", "test", "", &ch, &e.to_string(), now_ms());
                        }
                        Err(err(StatusCode::BAD_GATEWAY, e.to_string()))
                    }
                }
            }),
        )
        .route(
            "/api/chat/links",
            get(|AxState(s): S, a: Auth| async move {
                a.need("users.manage")?;
                Ok::<_, crate::api::ApiError>(Json(json!({"links": links(&s)?})))
            })
            .post(|AxState(s): S, a: Auth, Json(b): Json<AdminLinkBody>| async move {
                a.need("users.manage")?;
                let p: Principal = (&a).into();
                if b.create_user {
                    let st = s.clone();
                    tokio::task::spawn_blocking(move || admin_link_user(&st, &p, &b))
                        .await
                        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
                        .map(Json)
                } else {
                    admin_link_user(&s, &p, &b).map(Json)
                }
            }),
        )
        .route(
            "/api/chat/links/:user",
            delete(|AxState(s): S, a: Auth, Path(user): Path<String>| async move {
                a.need("users.manage")?;
                unlink(&s, &user, &a.user.username).map(Json)
            }),
        )
        .route(
            "/api/chat/link-requests",
            get(|AxState(s): S, a: Auth| async move {
                a.need("users.manage")?;
                Ok::<_, crate::api::ApiError>(Json(json!({"requests": list_link_requests(&s)?})))
            }),
        )
        .route(
            "/api/chat/link-requests/:slack_user",
            delete(|AxState(s): S, a: Auth, Path(slack_user): Path<String>| async move {
                a.need("users.manage")?;
                let deleted = delete_link_request(&s, &slack_user)?;
                if deleted {
                    s.store.audit(&a.user.username, "chat.link_request_dismiss", &slack_user, "", now_ms());
                }
                Ok::<_, crate::api::ApiError>(Json(json!({"deleted": deleted})))
            }),
        )
        .route(
            "/api/me/chat-link",
            get(|AxState(s): S, a: Auth| async move {
                let l = link_of(&s, &a.user.username);
                Ok::<_, crate::api::ApiError>(Json(json!({
                    "configured": configured(&s),
                    "slack_user": l.as_ref().map(|x| x.0.clone()),
                    "linked_ms": l.map(|x| x.1),
                })))
            })
            .post(|AxState(s): S, a: Auth| async move { new_link_code(&s, &a.user.username).map(Json) })
            .delete(|AxState(s): S, a: Auth| async move { unlink(&s, &a.user.username, &a.user.username).map(Json) }),
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::extract::ConnectInfo;
    use axum::http::Request;
    use std::collections::BTreeMap;
    use std::net::SocketAddr;
    use std::sync::Mutex;
    use tower::ServiceExt;

    type Calls = Arc<Mutex<Vec<(String, Value)>>>;

    async fn mock_slack() -> (String, Calls) {
        let calls: Calls = Arc::new(Mutex::new(Vec::new()));
        let c = calls.clone();
        let app = Router::new().route(
            "/api/:method",
            post(move |Path(m): Path<String>, body: Bytes| {
                let c = c.clone();
                async move {
                    let is_open = m == "conversations.open";
                    c.lock().unwrap().push((m, serde_json::from_slice(&body).unwrap_or(Value::Null)));
                    if is_open {
                        Json(json!({"ok": true, "channel": {"id": "D_MOCK"}}))
                    } else {
                        Json(json!({"ok": true, "ts": "111.222"}))
                    }
                }
            }),
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        (format!("http://{addr}/api"), calls)
    }

    fn sign(body: &str) -> (String, String) {
        let ts = (now_ms() / 1000).to_string();
        let mut m = format!("v0:{ts}:").into_bytes();
        m.extend_from_slice(body.as_bytes());
        (ts, format!("v0={}", hex::encode(hmac_sha256(b"test-signing-secret", &m))))
    }

    fn enc(v: &str) -> String {
        v.bytes()
            .map(|b| {
                if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
                    (b as char).to_string()
                } else {
                    format!("%{b:02X}")
                }
            })
            .collect()
    }

    async fn slack_post(state: &Arc<State>, path: &str, body: String, good_sig: bool) -> (StatusCode, Value) {
        let (ts, mut sig) = sign(&body);
        if !good_sig {
            sig = "v0=00".into();
        }
        let mut req = Request::builder()
            .method("POST")
            .uri(path)
            .header("content-type", "application/x-www-form-urlencoded")
            .header("x-slack-request-timestamp", ts)
            .header("x-slack-signature", sig)
            .body(Body::from(body))
            .unwrap();
        req.extensions_mut().insert(ConnectInfo("127.0.0.1:6000".parse::<SocketAddr>().unwrap()));
        let res = crate::api::router(state.clone()).oneshot(req).await.unwrap();
        let st = res.status();
        let b = http_body_util::BodyExt::collect(res.into_body()).await.unwrap().to_bytes();
        (st, serde_json::from_slice(&b).unwrap_or(Value::Null))
    }

    async fn press(state: &Arc<State>, user: &str, channel: &str, action: &str, value: &str) -> StatusCode {
        let payload = json!({"type": "block_actions", "user": {"id": user}, "channel": {"id": channel},
                             "actions": [{"action_id": action, "value": value}]});
        let sc = slack_post(state, "/api/chat/slack/interact", format!("payload={}", enc(&payload.to_string())), true)
            .await
            .0;
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
        sc
    }

    async fn drained(state: &Arc<State>) {
        let st = state.clone();
        tokio::task::spawn_blocking(move || drain(&st)).await.unwrap();
    }

    fn outbox(state: &State) -> Vec<(String, String, String)> {
        let db = state.store.db.lock().unwrap();
        let mut st = db.prepare("SELECT op, channel, payload FROM chat_outbox ORDER BY id").unwrap();
        st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap().map(Result::unwrap).collect()
    }

    const FLOW: &str = "/**\n * @name = f1\n * @description = test flow\n */\nACTION \"F1\" {\n  STEP \"s\" {\n    report({ok: 1});\n    ok();\n  }\n}\n";

    fn add_flow(s: &State, name: &str, sev: &str) -> crate::repo::Book {
        s.store
            .add_book(
                &crate::repo::NewBook {
                    kind: "flow",
                    name,
                    content: &FLOW.replace("f1", name),
                    sha256: name,
                    title: "F",
                    description: "",
                    severity: sev,
                    valid: true,
                    last_error: "",
                    by: "mcp:ai_op",
                },
                0,
            )
            .unwrap();
        let b = s.store.book("flow", name, None).unwrap().unwrap();
        s.store.add_flow_review(name, &b.sha256, "kim", "", 0).unwrap();
        b
    }

    #[test]
    fn signatures_and_forms() {
        let (ts, sig) = sign("a=1");
        let now = now_ms() / 1000;
        assert!(verify("test-signing-secret", &ts, b"a=1", &sig, now));
        assert!(!verify("other", &ts, b"a=1", &sig, now));
        assert!(!verify("test-signing-secret", &ts, b"a=2", &sig, now));
        assert!(!verify("test-signing-secret", &ts, b"a=1", &sig, now + 600), "stale timestamp");
        let f = form(b"text=link+AB%2FC&user_id=U1");
        assert_eq!((field(&f, "text"), field(&f, "user_id")), ("link AB/C", "U1"));
    }

    /// One channel, people with different roles: each press is judged by the presser's own roles,
    /// and the channel can only narrow what is decided there.
    #[tokio::test(flavor = "multi_thread")]
    async fn decide_in_a_channel_with_each_persons_roles() {
        crate::secrets::init_for_test();
        let (base, calls) = mock_slack().await;
        let st = Arc::new(State::for_test());
        st.store.create_user("boss", "x", "admin", 0).unwrap();
        st.store.create_user("kim", "x", "operator,supervisor", 0).unwrap();
        st.store.create_user("park", "x", "viewer", 0).unwrap();
        st.store.add_mcp_token("ai_op", "h", "operator", "boss", 0).unwrap();
        st.store.set_approvers("mcp:ai_op", &["kim".into()], "boss", 0).unwrap();
        st.store.set_approvers("kim", &["boss".into()], "boss", 0).unwrap();
        let boss = Principal::for_test(&st, "boss", "admin", false);
        let op = Principal::for_test(&st, "ai_op", "operator", true);
        let rules = vec![
            Rule {
                channel: "COPS".into(),
                events: vec!["approvals".into(), "results".into()],
                decide_max: Some("major".into()),
                ..Default::default()
            },
            Rule {
                channel: "CCRIT".into(),
                events: vec!["approvals".into()],
                min_severity: Some("critical".into()),
                roles: vec!["admin".into()],
                ..Default::default()
            },
        ];
        let body = SettingsBody {
            bot_token: Some("test-bot-token".into()),
            signing_secret: Some("test-signing-secret".into()),
            api_base: Some(base),
            web_url: Some("http://vserv.test".into()),
            rules: Some(rules),
            ..Default::default()
        };
        update(&st, &boss, &body).unwrap_or_else(|e| panic!("{}", e.1));
        assert!(update(&st, &op, &SettingsBody::default()).is_err(), "settings.manage needed");

        // Link kim and park through /virca link.
        for (u, slack) in [("kim", "UKIM"), ("park", "UPARK")] {
            let code =
                new_link_code(&st, u).unwrap_or_else(|e| panic!("{}", e.1))["code"].as_str().unwrap().to_string();
            let (sc, v) = slack_post(
                &st,
                "/api/chat/slack/command",
                format!("command=%2Fvirca&text=link+{code}&user_id={slack}"),
                true,
            )
            .await;
            assert_eq!(sc, StatusCode::OK);
            assert!(v["text"].as_str().unwrap().contains(u), "{v}");
        }
        assert_eq!(linked_user(&st, "UKIM").as_deref(), Some("kim"));
        // A forged request is refused.
        assert_eq!(
            slack_post(&st, "/api/chat/slack/command", "text=me&user_id=UKIM".into(), false).await.0,
            StatusCode::UNAUTHORIZED
        );

        // A major request goes to #ops only (not the critical channel).
        let f = add_flow(&st, "f1", "major");
        let r = crate::approval::request(
            &st,
            &op,
            "flow",
            &f,
            crate::flow::live_severity(&st, &f),
            "",
            &BTreeMap::new(),
            "check",
        )
        .unwrap_or_else(|e| panic!("{}", e.1));
        let id = r["approval_id"].as_str().unwrap().to_string();
        let ob = outbox(&st);
        assert_eq!(ob.len(), 1, "{ob:?}");
        assert_eq!((ob[0].0.as_str(), ob[0].1.as_str()), ("upsert", "COPS"));
        drained(&st).await;
        {
            let c = calls.lock().unwrap();
            assert_eq!(c[0].0, "chat.postMessage");
            assert_eq!(c[0].1["channel"], json!("COPS"));
            assert!(c[0].1.to_string().contains(&format!("approval:{id}:0")));
        }

        // A viewer and an unlinked person press Approve: refused, told privately.
        assert_eq!(press(&st, "UPARK", "COPS", "approve", &format!("approval:{id}:0")).await, StatusCode::OK);
        assert_eq!(press(&st, "UNOBODY", "COPS", "approve", &format!("approval:{id}:0")).await, StatusCode::OK);
        assert_eq!(st.store.approval(&id).unwrap().unwrap().status, "pending");
        let ob = outbox(&st);
        assert_eq!(ob.iter().filter(|x| x.0 == "ephemeral").count(), 2, "{ob:?}");
        assert!(ob.iter().any(|x| x.2.contains("Link your Slack")));
        drained(&st).await;

        // The supervisor on the line approves in the channel: the run starts, the message updates.
        assert_eq!(press(&st, "UKIM", "COPS", "approve", &format!("approval:{id}:0")).await, StatusCode::OK);
        let a = st.store.approval(&id).unwrap().unwrap();
        assert_eq!(a.status, "approved", "{:?}", outbox(&st));
        drained(&st).await;
        assert!(calls
            .lock()
            .unwrap()
            .iter()
            .any(|(m, b)| m == "chat.update" && b.to_string().contains("Approved by kim")));
        // A stale press on an old step is refused.
        assert_eq!(press(&st, "UKIM", "COPS", "approve", &format!("approval:{id}:0")).await, StatusCode::OK);
        assert!(outbox(&st).iter().any(|x| x.2.contains("already approved")));
        drained(&st).await;

        // The channel narrows: #ops decides up to minor now, so kim cannot decide major there.
        let mut rs = super::rules(&st);
        rs[0].decide_max = Some("minor".into());
        update(&st, &boss, &SettingsBody { rules: Some(rs), ..Default::default() })
            .unwrap_or_else(|e| panic!("{}", e.1));
        let f2 = add_flow(&st, "f2", "major");
        let r = crate::approval::request(
            &st,
            &op,
            "flow",
            &f2,
            crate::flow::live_severity(&st, &f2),
            "",
            &BTreeMap::new(),
            "again",
        )
        .unwrap_or_else(|e| panic!("{}", e.1));
        let id2 = r["approval_id"].as_str().unwrap().to_string();
        drained(&st).await;
        press(&st, "UKIM", "COPS", "approve", &format!("approval:{id2}:0")).await;
        assert_eq!(st.store.approval(&id2).unwrap().unwrap().status, "pending");
        assert!(outbox(&st).iter().any(|x| x.2.contains("decides up to minor")), "{:?}", outbox(&st));
        // Reject still allowed? Rejecting is a decision too, so the same channel limit applies.
        drained(&st).await;

        // /virca me
        let (_, v) = slack_post(&st, "/api/chat/slack/command", "text=me&user_id=UKIM".into(), true).await;
        assert!(v["text"].as_str().unwrap().contains("kim"), "{v}");

        // /virca ask was removed in favor of @virca mentions and DMs (which support threads).
        let body = format!("text={}&user_id=UKIM&channel_id=COPS", enc("ask restart nginx on web1"));
        let (_, v) = slack_post(&st, "/api/chat/slack/command", body, true).await;
        assert!(v["text"].as_str().unwrap().contains("@virca"), "{v}");
        assert!(crate::ask::load(&st, 1).unwrap().is_none());
        let body = format!("text={}&user_id=UNOBODY&channel_id=COPS", enc("hosts"));
        let (_, v) = slack_post(&st, "/api/chat/slack/command", body, true).await;
        assert!(v["text"].as_str().unwrap().contains("Link your Slack account"), "an unlinked person is refused: {v}");
    }

    /// Proposals are applied from a channel; multi-step lines post each step in the thread; a run's
    /// result is replied under its approval where the channel wants results.
    #[tokio::test(flavor = "multi_thread")]
    async fn proposals_steps_and_results_in_threads() {
        crate::secrets::init_for_test();
        let (base, calls) = mock_slack().await;
        let st = Arc::new(State::for_test());
        st.store.create_user("boss", "x", "admin", 0).unwrap();
        st.store.create_user("kim", "x", "operator,supervisor", 0).unwrap();
        st.store.add_mcp_token("ai_setup", "h1", "ai-setup", "boss", 0).unwrap();
        st.store.add_mcp_token("ai_op", "h2", "operator", "boss", 0).unwrap();
        st.store.add_mcp_token("ai_sup", "h3", "ai-supervisor", "boss", 0).unwrap();
        st.store.set_approvers("mcp:ai_op", &["mcp:ai_sup".into()], "boss", 0).unwrap();
        st.store.set_approvers("mcp:ai_sup", &["kim".into()], "boss", 0).unwrap();
        st.store.set_approvers("kim", &["boss".into()], "boss", 0).unwrap();
        let boss = Principal::for_test(&st, "boss", "admin", false);
        let rules = vec![
            Rule {
                channel: "CADM".into(),
                events: vec!["proposals".into()],
                roles: vec!["admin".into()],
                ..Default::default()
            },
            Rule { channel: "COPS".into(), events: vec!["approvals".into(), "results".into()], ..Default::default() },
        ];
        let body = SettingsBody {
            bot_token: Some("test-bot-token".into()),
            signing_secret: Some("test-signing-secret".into()),
            api_base: Some(base),
            rules: Some(rules),
            ..Default::default()
        };
        update(&st, &boss, &body).unwrap_or_else(|e| panic!("{}", e.1));
        for (u, slack) in [("boss", "UBOSS"), ("kim", "UKIM")] {
            let code =
                new_link_code(&st, u).unwrap_or_else(|e| panic!("{}", e.1))["code"].as_str().unwrap().to_string();
            redeem(&st, &code, slack).unwrap();
        }

        // A proposal goes to #admin; kim (not admin) is refused there, boss applies it.
        let ai = Principal::for_test(&st, "ai_setup", "ai-setup", true);
        let pb = crate::proposals::ProposeBody {
            kind: "settings".into(),
            payload: json!({"language": "ko"}),
            reason: "team".into(),
        };
        let pid = crate::proposals::propose(&st, &ai, &pb).unwrap_or_else(|e| panic!("{}", e.1))["proposal_id"]
            .as_i64()
            .unwrap();
        drained(&st).await;
        press(&st, "UKIM", "CADM", "approve", &format!("proposal:{pid}")).await;
        assert_eq!(crate::approval::content_language(&st), "en");
        assert!(outbox(&st).iter().any(|x| x.2.contains("only admin decide")), "{:?}", outbox(&st));
        press(&st, "UBOSS", "CADM", "approve", &format!("proposal:{pid}")).await;
        assert_eq!(crate::approval::content_language(&st), "ko");
        drained(&st).await;

        // Two-step line: the AI supervisor step is decided over MCP, the person's step in Slack.
        let l = crate::lines::Lines {
            group_policies: vec![],
            rules: vec![],
            default_steps: vec!["next".into(), "role:supervisor".into()],
        };
        crate::lines::set_lines(&st, &boss, &l).unwrap_or_else(|e| panic!("{}", e.1));
        let f = add_flow(&st, "f3", "major");
        let op = Principal::for_test(&st, "ai_op", "operator", true);
        let id = crate::approval::request(
            &st,
            &op,
            "flow",
            &f,
            crate::flow::live_severity(&st, &f),
            "",
            &BTreeMap::new(),
            "x",
        )
        .unwrap_or_else(|e| panic!("{}", e.1))["approval_id"]
            .as_str()
            .unwrap()
            .to_string();
        drained(&st).await;
        // kim presses on step 1, which belongs to the AI supervisor: refused.
        press(&st, "UKIM", "COPS", "approve", &format!("approval:{id}:0")).await;
        assert_eq!(st.store.approval(&id).unwrap().unwrap().stage, 0);
        let sup = Principal::for_test(&st, "ai_sup", "ai-supervisor", true);
        crate::approval::approve(&st, &sup, &id, "").await.unwrap_or_else(|e| panic!("{}", e.1));
        assert!(
            outbox(&st).iter().any(|x| x.0 == "thread" && x.2.contains("Step 1 of 2 approved by mcp:ai_sup")),
            "{:?}",
            outbox(&st)
        );
        drained(&st).await;
        press(&st, "UKIM", "COPS", "approve", &format!("approval:{id}:1")).await;
        let a = st.store.approval(&id).unwrap().unwrap();
        assert_eq!(a.status, "approved");
        drained(&st).await;

        // The run's result is replied in the thread.
        run_finished(&st, &a.target, "completed", "1 report");
        let ob = outbox(&st);
        assert!(
            ob.iter().any(|x| x.0 == "thread" && x.1 == "COPS" && x.2.contains("Flow run completed · `f3`")),
            "{ob:?}"
        );
        drained(&st).await;
        let c = calls.lock().unwrap();
        assert!(c.iter().any(|(m, b)| m == "chat.postMessage" && b["thread_ts"] == json!("111.222")));
    }

    /// Reject asks for a reason in a modal; Mark familiar needs approval.trust; schedules are approved in the channel.
    #[tokio::test(flavor = "multi_thread")]
    async fn reject_with_reason_mark_familiar_and_schedules() {
        crate::secrets::init_for_test();
        let (base, calls) = mock_slack().await;
        let st = Arc::new(State::for_test());
        st.store.create_user("boss", "x", "admin", 0).unwrap();
        st.store.create_user("kim", "x", "operator,supervisor", 0).unwrap();
        st.store.add_mcp_token("ai_op", "h2", "operator", "boss", 0).unwrap();
        st.store.add_mcp_token("ai_sup", "h3", "ai-supervisor", "boss", 0).unwrap();
        st.store.set_approvers("mcp:ai_op", &["kim".into()], "boss", 0).unwrap();
        let boss = Principal::for_test(&st, "boss", "admin", false);
        let rules = vec![Rule { channel: "COPS".into(), events: vec!["approvals".into()], ..Default::default() }];
        let body = SettingsBody {
            bot_token: Some("test-bot-token".into()),
            signing_secret: Some("test-signing-secret".into()),
            api_base: Some(base),
            rules: Some(rules),
            ..Default::default()
        };
        update(&st, &boss, &body).unwrap_or_else(|e| panic!("{}", e.1));
        let code =
            new_link_code(&st, "kim").unwrap_or_else(|e| panic!("{}", e.1))["code"].as_str().unwrap().to_string();
        redeem(&st, &code, "UKIM").unwrap();
        // ai_sup is linked to nobody; a token cannot be linked (links are for people).
        let op = Principal::for_test(&st, "ai_op", "operator", true);
        let f = add_flow(&st, "f4", "major");
        let id = crate::approval::request(
            &st,
            &op,
            "flow",
            &f,
            crate::flow::live_severity(&st, &f),
            "",
            &BTreeMap::new(),
            "x",
        )
        .unwrap_or_else(|e| panic!("{}", e.1))["approval_id"]
            .as_str()
            .unwrap()
            .to_string();
        drained(&st).await;
        assert!(calls.lock().unwrap()[0].1.to_string().contains("Mark familiar"));

        // Reject with a trigger: a modal opens; its submit rejects with the reason.
        let payload = json!({"type": "block_actions", "trigger_id": "T1", "user": {"id": "UKIM"}, "channel": {"id": "COPS"},
                             "actions": [{"action_id": "reject", "value": format!("approval:{id}:0")}]});
        slack_post(&st, "/api/chat/slack/interact", format!("payload={}", enc(&payload.to_string())), true).await;
        tokio::time::sleep(std::time::Duration::from_millis(60)).await;
        assert!(calls.lock().unwrap().iter().any(|(m, _)| m == "views.open"));
        assert_eq!(st.store.approval(&id).unwrap().unwrap().status, "pending");
        let meta = json!({"value": format!("approval:{id}:0"), "channel": "COPS"}).to_string();
        let sub = json!({"type": "view_submission", "user": {"id": "UKIM"},
                         "view": {"callback_id": "reject", "private_metadata": meta,
                                  "state": {"values": {"note": {"note": {"value": "wrong host group"}}}}}});
        let (sc, _) =
            slack_post(&st, "/api/chat/slack/interact", format!("payload={}", enc(&sub.to_string())), true).await;
        assert_eq!(sc, StatusCode::OK);
        let a = st.store.approval(&id).unwrap().unwrap();
        assert_eq!((a.status.as_str(), a.note.as_str()), ("rejected", "wrong host group"));
        drained(&st).await;

        // Mark familiar from the message: kim (supervisor holds approval.trust).
        let id2 = crate::approval::request(
            &st,
            &op,
            "flow",
            &f,
            crate::flow::live_severity(&st, &f),
            "",
            &BTreeMap::new(),
            "y",
        )
        .unwrap_or_else(|e| panic!("{}", e.1))["approval_id"]
            .as_str()
            .unwrap()
            .to_string();
        drained(&st).await;
        press(&st, "UKIM", "COPS", "trust", &format!("trust:{id2}")).await;
        let marks = crate::lines::marks(&st).unwrap();
        assert!(marks.iter().any(|m| m.name == "f4" && m.version == f.version && m.level == "familiar"), "{marks:?}");
        assert!(outbox(&st).iter().any(|x| x.0 == "thread" && x.2.contains("marked v")));
        drained(&st).await;

        // A schedule above the approval-free level gets a message and is approved in the channel.
        let sb = crate::schedules::Body {
            name: "nightly".into(),
            kind: "flow".into(),
            target: "f4".into(),
            group: String::new(),
            targets: String::new(),
            params: BTreeMap::new(),
            cron: "0 3 * * *".into(),
            purpose: "nightly check".into(),
            enabled: None,
            prompt: String::new(),
            run_as: String::new(),
            ai_max_severity: String::new(),
            ai_limits: Value::Null,
        };
        let v = crate::schedules::create(&st, &op, &sb).unwrap_or_else(|e| panic!("{}", e.1));
        let sid = v["schedule"]["id"].as_str().unwrap().to_string();
        assert!(outbox(&st).iter().any(|x| x.0 == "upsert" && x.2.contains("Schedule approval")), "{:?}", outbox(&st));
        drained(&st).await;
        let stage = st.store.schedule(&sid).unwrap().unwrap().stage;
        press(&st, "UKIM", "COPS", "approve", &format!("schedule:{sid}:{stage}")).await;
        let sch = st.store.schedule(&sid).unwrap().unwrap();
        assert_eq!(sch.approval_state, "approved", "{:?}", outbox(&st));
    }

    #[test]
    fn slack_action_parses_colon_ids_and_retry_after() {
        let v = "a".repeat(64);
        assert_eq!(
            SlackAction::parse(&format!("deploy_bundle:{v}:d1,d2:library:nginx:linux-web:1733000123")),
            Ok(SlackAction::DeployBundle {
                bundle: "library:nginx:linux-web:1733000123".into(),
                scope: crate::requests::BundleScope {
                    bundle_version: v,
                    expected_ids: ["d1".to_string(), "d2".to_string()].into(),
                },
            })
        );
        assert_eq!(
            SlackAction::parse("approval:req:with:colon:2"),
            Ok(SlackAction::Approval { id: "req:with:colon".into(), stage: 2 })
        );
        assert_eq!(SlackAction::parse("schedule:sch-1:0"), Ok(SlackAction::Schedule { id: "sch-1".into(), stage: 0 }));
        assert_eq!(SlackAction::parse("deploy:d1"), Ok(SlackAction::Deploy { id: "d1".into() }));
        assert_eq!(SlackAction::parse("proposal:42"), Ok(SlackAction::Proposal { id: 42 }));
        assert_eq!(SlackAction::parse("trust:a1"), Ok(SlackAction::Trust { id: "a1".into() }));
        assert!(SlackAction::parse("unknown:1").is_err());
        assert!(SlackAction::parse("approval:onlyid").is_err());

        assert_eq!(chat_client::parse_retry_after_ms(Some("3")), 3_000);
        assert_eq!(chat_client::parse_retry_after_ms(Some("0.2")), 1_000);
        assert_eq!(chat_client::parse_retry_after_ms(Some("999")), 300_000);
        assert_eq!(chat_client::parse_retry_after_ms(None), 5_000);
        assert_eq!(chat_client::parse_retry_after_ms(Some("bogus")), 5_000);
    }

    #[test]
    fn non_adjacent_duplicate_rules_dedup_and_seen_event_idempotency() {
        crate::secrets::init_for_test();
        let st = State::for_test();
        st.store.create_user("boss", "x", "admin", 0).unwrap();
        let boss = Principal::for_test(&st, "boss", "admin", false);
        let rules = vec![
            Rule { channel: "C1".into(), events: vec!["approvals".into()], ..Default::default() },
            Rule { channel: "C2".into(), events: vec!["approvals".into()], ..Default::default() },
            Rule { channel: "C1".into(), events: vec!["approvals".into()], ..Default::default() },
        ];
        update(&st, &boss, &SettingsBody { rules: Some(rules), ..Default::default() }).unwrap();
        let chans = channels_for(&st, "approvals", &Subject::default());
        assert_eq!(chans, vec!["C1".to_string(), "C2".to_string()]);

        assert!(record_seen_event(&st, "Ev123"));
        assert!(!record_seen_event(&st, "Ev123"));
        purge_seen_events(&st, now_ms() + 10_000);
        assert!(record_seen_event(&st, "Ev123"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn completed_card_omits_empty_actions_and_notify_only_strips_buttons() {
        crate::secrets::init_for_test();
        let (base, calls) = mock_slack().await;
        let st = Arc::new(State::for_test());
        st.store.create_user("boss", "x", "admin", 0).unwrap();
        st.store.create_user("kim", "x", "operator,supervisor", 0).unwrap();
        st.store.add_mcp_token("ai_op", "h", "operator", "boss", 0).unwrap();
        st.store.set_approvers("mcp:ai_op", &["kim".into()], "boss", 0).unwrap();
        let boss = Principal::for_test(&st, "boss", "admin", false);
        let op = Principal::for_test(&st, "ai_op", "operator", true);
        let rules = vec![
            Rule { channel: "COPS".into(), events: vec!["approvals".into()], ..Default::default() },
            Rule {
                channel: "CNOTIFY".into(),
                events: vec!["approvals".into()],
                notify_only: true,
                ..Default::default()
            },
        ];
        update(
            &st,
            &boss,
            &SettingsBody {
                bot_token: Some("test-bot-token".into()),
                signing_secret: Some("test-signing-secret".into()),
                api_base: Some(base),
                rules: Some(rules),
                ..Default::default()
            },
        )
        .unwrap();
        let code = new_link_code(&st, "kim").unwrap()["code"].as_str().unwrap().to_string();
        redeem(&st, &code, "UKIM").unwrap();

        let f = add_flow(&st, "f_empty", "major");
        crate::lines::mark(
            &st,
            &boss,
            &crate::lines::MarkBody {
                kind: "flow".into(),
                name: "f_empty".into(),
                version: f.version,
                group: String::new(),
                level: "familiar".into(),
                note: "ok".into(),
            },
        )
        .unwrap();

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
        drained(&st).await;

        {
            let c = calls.lock().unwrap();
            let cops_msg = c.iter().find(|(m, b)| m == "chat.postMessage" && b["channel"] == "COPS").unwrap();
            assert!(cops_msg.1.to_string().contains("\"action_id\":\"approve\""));
            let cnotify_msg = c.iter().find(|(m, b)| m == "chat.postMessage" && b["channel"] == "CNOTIFY").unwrap();
            assert!(
                !cnotify_msg.1.to_string().contains("\"action_id\""),
                "notify_only must not have buttons: {}",
                cnotify_msg.1
            );
            assert!(
                !cnotify_msg.1["blocks"].as_array().unwrap().iter().any(|b| b["type"] == "actions"),
                "empty actions block must be dropped: {}",
                cnotify_msg.1
            );
        }

        press(&st, "UKIM", "COPS", "approve", &format!("approval:{id}:0")).await;
        drained(&st).await;
        let c = calls.lock().unwrap();
        let updates: Vec<&Value> = c.iter().filter(|(m, _)| m == "chat.update").map(|(_, b)| b).collect();
        assert_eq!(updates.len(), 2, "both channels updated");
        for u in updates {
            for blk in u["blocks"].as_array().unwrap() {
                if blk["type"] == "actions" {
                    assert!(
                        !blk["elements"].as_array().unwrap().is_empty(),
                        "completed card must not have empty actions: {u}"
                    );
                }
            }
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn views_open_failure_does_not_reject_and_view_submission_returns_errors() {
        crate::secrets::init_for_test();
        let calls: Calls = Arc::new(Mutex::new(Vec::new()));
        let c = calls.clone();
        let app = Router::new().route(
            "/api/:method",
            post(move |Path(m): Path<String>, body: Bytes| {
                let c = c.clone();
                async move {
                    c.lock().unwrap().push((m.clone(), serde_json::from_slice(&body).unwrap_or(Value::Null)));
                    if m == "views.open" {
                        Json(json!({"ok": false, "error": "expired_trigger_id"}))
                    } else {
                        Json(json!({"ok": true, "ts": "111.222"}))
                    }
                }
            }),
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        let base = format!("http://{addr}/api");

        let st = Arc::new(State::for_test());
        st.store.create_user("boss", "x", "admin", 0).unwrap();
        st.store.create_user("kim", "x", "operator,supervisor", 0).unwrap();
        st.store.add_mcp_token("ai_op", "h", "operator", "boss", 0).unwrap();
        st.store.set_approvers("mcp:ai_op", &["kim".into()], "boss", 0).unwrap();
        let boss = Principal::for_test(&st, "boss", "admin", false);
        let op = Principal::for_test(&st, "ai_op", "operator", true);
        update(
            &st,
            &boss,
            &SettingsBody {
                bot_token: Some("test-bot-token".into()),
                signing_secret: Some("test-signing-secret".into()),
                api_base: Some(base),
                rules: Some(vec![Rule {
                    channel: "COPS".into(),
                    events: vec!["approvals".into()],
                    ..Default::default()
                }]),
                ..Default::default()
            },
        )
        .unwrap();
        let code = new_link_code(&st, "kim").unwrap()["code"].as_str().unwrap().to_string();
        redeem(&st, &code, "UKIM").unwrap();
        let f = add_flow(&st, "f_rej", "major");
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
        drained(&st).await;

        let payload = json!({"type": "block_actions", "trigger_id": "T_EXP", "user": {"id": "UKIM"}, "channel": {"id": "COPS"},
                             "actions": [{"action_id": "reject", "value": format!("approval:{id}:0"), "action_ts": "17000.1"}]});
        let (sc, _) =
            slack_post(&st, "/api/chat/slack/interact", format!("payload={}", enc(&payload.to_string())), true).await;
        assert_eq!(sc, StatusCode::OK);
        tokio::time::sleep(std::time::Duration::from_millis(60)).await;
        assert_eq!(
            st.store.approval(&id).unwrap().unwrap().status,
            "pending",
            "must not silently reject on views.open error"
        );
        assert!(outbox(&st).iter().any(|x| x.0 == "ephemeral" && x.2.contains("Could not open")));

        let meta = json!({"value": format!("approval:{id}:0"), "channel": "COTHER"}).to_string();
        let sub = json!({"type": "view_submission", "user": {"id": "UKIM"},
                         "view": {"callback_id": "reject", "private_metadata": meta,
                                  "state": {"values": {"note": {"note": {"value": "nope"}}}}}});
        let (sc, body) =
            slack_post(&st, "/api/chat/slack/interact", format!("payload={}", enc(&sub.to_string())), true).await;
        assert_eq!(sc, StatusCode::OK);
        assert_eq!(body["response_action"], json!("errors"));
        assert!(body["errors"]["note"].as_str().unwrap().contains("not set up"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn outbox_fifo_ordering_429_backoff_dead_letter_and_dm_open() {
        crate::secrets::init_for_test();
        let calls: Calls = Arc::new(Mutex::new(Vec::new()));
        let attempt = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let c = calls.clone();
        let att = attempt.clone();
        let app = Router::new().route(
            "/api/:method",
            post(move |Path(m): Path<String>, body: Bytes| {
                let c = c.clone();
                let att = att.clone();
                async move {
                    use axum::response::IntoResponse;
                    let v: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                    c.lock().unwrap().push((m.clone(), v.clone()));
                    if m == "conversations.open" {
                        return (StatusCode::OK, Json(json!({"ok": true, "channel": {"id": "D999"}}))).into_response();
                    }
                    if m == "chat.postMessage" && v["text"].as_str() == Some("first-fail") {
                        let n = att.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        if n == 0 {
                            return (StatusCode::INTERNAL_SERVER_ERROR, "boom").into_response();
                        }
                    }
                    if m == "chat.postMessage" && v["text"].as_str() == Some("rate-limit-me") {
                        return (
                            StatusCode::TOO_MANY_REQUESTS,
                            [("retry-after", "2")],
                            Json(json!({"ok": false, "error": "ratelimited"})),
                        )
                            .into_response();
                    }
                    if m == "chat.postMessage" && v["channel"] == "CBAD" {
                        return (StatusCode::OK, Json(json!({"ok": false, "error": "not_in_channel"}))).into_response();
                    }
                    (StatusCode::OK, Json(json!({"ok": true, "ts": "999.001"}))).into_response()
                }
            }),
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        let base = format!("http://{addr}/api");

        let st = Arc::new(State::for_test());
        st.store.create_user("boss", "x", "admin", 0).unwrap();
        let boss = Principal::for_test(&st, "boss", "admin", false);
        update(
            &st,
            &boss,
            &SettingsBody {
                bot_token: Some("test-bot-token".into()),
                signing_secret: Some("test-signing-secret".into()),
                api_base: Some(base),
                ..Default::default()
            },
        )
        .unwrap();

        ask_post(&st, 7, "COPS", "first-fail");
        ask_thread(&st, 7, "COPS", "reply-under-7");
        drained(&st).await;
        {
            let c = calls.lock().unwrap();
            assert_eq!(c.len(), 1, "thread reply must wait behind failed upsert: {c:?}");
        }
        {
            let db = st.store.db.lock().unwrap();
            db.execute("UPDATE chat_outbox SET next_ms=0", []).unwrap();
        }
        drained(&st).await;
        {
            let c = calls.lock().unwrap();
            let reply = c.iter().find(|(m, b)| m == "chat.postMessage" && b["text"] == "reply-under-7").unwrap();
            assert_eq!(reply.1["thread_ts"], json!("999.001"), "thread reply must attach to upsert ts");
        }

        post_text(&st, "COPS", "rate-limit-me").unwrap();
        drained(&st).await;
        {
            let db = st.store.db.lock().unwrap();
            let (tries, next_ms): (i64, i64) = db
                .query_row("SELECT tries, next_ms FROM chat_outbox WHERE payload LIKE '%rate-limit-me%'", [], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })
                .unwrap();
            assert_eq!(tries, 1);
            assert!(next_ms >= now_ms() + 1_000, "429 must honor Retry-After");
            db.execute("DELETE FROM chat_outbox", []).unwrap();
        }

        post_text(&st, "CBAD", "hello").unwrap();
        drained(&st).await;
        {
            let db = st.store.db.lock().unwrap();
            let dead: i64 =
                db.query_row("SELECT COUNT(*) FROM chat_outbox_dead WHERE channel='CBAD'", [], |r| r.get(0)).unwrap();
            assert_eq!(dead, 1);
        }

        post_dm(&st, "UALICE", "dm1").unwrap();
        post_dm(&st, "UALICE", "dm2").unwrap();
        drained(&st).await;
        let c = calls.lock().unwrap();
        assert_eq!(c.iter().filter(|(m, _)| m == "conversations.open").count(), 1, "DM channel should be cached");
        assert_eq!(c.iter().filter(|(m, b)| m == "chat.postMessage" && b["channel"] == "D999").count(), 2);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn mode_off_and_socket_reject_http_webhooks() {
        crate::secrets::init_for_test();
        let st = Arc::new(State::for_test());
        st.store.create_user("boss", "x", "admin", 0).unwrap();
        let boss = Principal::for_test(&st, "boss", "admin", false);
        update(
            &st,
            &boss,
            &SettingsBody {
                mode: Some("http".into()),
                bot_token: Some("test-bot-token".into()),
                signing_secret: Some("test-signing-secret".into()),
                ..Default::default()
            },
        )
        .unwrap();
        let (sc, _) =
            slack_post(&st, "/api/chat/slack/command", "user_id=U1&channel_id=C1&text=help".into(), true).await;
        assert_eq!(sc, StatusCode::OK);

        update(&st, &boss, &SettingsBody { mode: Some("off".into()), ..Default::default() }).unwrap();
        let (sc_cmd, _) =
            slack_post(&st, "/api/chat/slack/command", "user_id=U1&channel_id=C1&text=help".into(), true).await;
        let (sc_ev, _) =
            slack_post(&st, "/api/chat/slack/events", r#"{"type":"url_verification","challenge":"x"}"#.into(), true)
                .await;
        let (sc_int, _) = slack_post(&st, "/api/chat/slack/interact", "payload={}".into(), true).await;
        assert_eq!(
            (sc_cmd, sc_ev, sc_int),
            (StatusCode::UNAUTHORIZED, StatusCode::UNAUTHORIZED, StatusCode::UNAUTHORIZED)
        );

        update(
            &st,
            &boss,
            &SettingsBody { mode: Some("socket".into()), app_token: Some("xapp-1".into()), ..Default::default() },
        )
        .unwrap();
        let (sc_cmd2, _) =
            slack_post(&st, "/api/chat/slack/command", "user_id=U1&channel_id=C1&text=help".into(), true).await;
        assert_eq!(sc_cmd2, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn deploy_bundle_enforces_channel_decide_max_and_reject_precheck_blocks_viewer() {
        crate::secrets::init_for_test();
        let (base, calls) = mock_slack().await;
        let st = Arc::new(State::for_test());
        st.store.create_user("boss", "x", "admin", 0).unwrap();
        st.store.create_user("kim", "x", "operator,supervisor", 0).unwrap();
        st.store.create_user("park", "x", "viewer", 0).unwrap();
        st.store.add_mcp_token("ai_op", "h", "operator", "boss", 0).unwrap();
        st.store.set_approvers("mcp:ai_op", &["kim".into()], "boss", 0).unwrap();
        st.store
            .put_group(
                &crate::groups::ActionGroup {
                    name: "linux-prod".into(),
                    os: "linux".into(),
                    description: String::new(),
                    tags: vec![],
                    created_by: "boss".into(),
                    created_ms: 0,
                    updated_ms: 0,
                },
                true,
            )
            .unwrap();
        let boss = Principal::for_test(&st, "boss", "admin", false);
        let op = Principal::for_test(&st, "ai_op", "operator", true);
        update(
            &st,
            &boss,
            &SettingsBody {
                bot_token: Some("test-bot-token".into()),
                signing_secret: Some("test-signing-secret".into()),
                api_base: Some(base),
                rules: Some(vec![Rule {
                    channel: "CMINOR".into(),
                    events: vec!["approvals".into(), "deploys".into()],
                    decide_max: Some("minor".into()),
                    ..Default::default()
                }]),
                ..Default::default()
            },
        )
        .unwrap();
        let c_boss = new_link_code(&st, "boss").unwrap()["code"].as_str().unwrap().to_string();
        redeem(&st, &c_boss, "UBOSS").unwrap();
        let c_park = new_link_code(&st, "park").unwrap()["code"].as_str().unwrap().to_string();
        redeem(&st, &c_park, "UPARK").unwrap();

        let yaml = "wipe:\n  description: \"wipe\"\n  type: shell\n  severity: critical\n  command: echo hi\n  parser: single_value\n";
        crate::api_ops::save_function(&st, &boss, "danger", "linux", yaml, "test").unwrap();
        let dr = crate::requests::request_deploy(
            &st,
            &boss,
            &crate::requests::NewDeployRequest {
                name: "danger".into(),
                os: "linux".into(),
                version: 1,
                base_version: 0,
                action_group: "linux-prod".into(),
                purpose: "bundle test".into(),
                bundle: "library:danger:linux-prod:1".into(),
                ..Default::default()
            },
        )
        .unwrap();
        let did = dr["id"].as_str().unwrap().to_string();
        assert_eq!(st.store.deploy_request(&did).unwrap().unwrap().severity, "critical");
        let res =
            act(&st, "UBOSS", "CMINOR", "approve", &bundle_value_now(&st, "library:danger:linux-prod:1"), "").await;
        assert!(
            res.as_ref().is_err_and(|e| e.contains("decides up to minor")),
            "deploy_bundle must respect decide_max=minor: {res:?}"
        );
        assert_eq!(st.store.deploy_request(&did).unwrap().unwrap().status, "pending");

        let f = add_flow(&st, "f_viewer_rej", "minor");
        let aid = crate::approval::request(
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
        drained(&st).await;
        let payload = json!({
            "type": "block_actions",
            "trigger_id": "T_VIEWER",
            "user": {"id": "UPARK"},
            "channel": {"id": "CMINOR"},
            "actions": [{"action_id": "reject", "value": format!("approval:{aid}:0"), "action_ts": "17000.99"}]
        });
        let (sc, _) =
            slack_post(&st, "/api/chat/slack/interact", format!("payload={}", enc(&payload.to_string())), true).await;
        assert_eq!(sc, StatusCode::OK);
        tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        assert_eq!(
            calls.lock().unwrap().iter().filter(|(m, _)| m == "views.open").count(),
            0,
            "views.open must not be called for unauthorized viewer"
        );
        // can_approve refuses a viewer on main's run.approve severity check before assignment is looked at.
        assert!(
            outbox(&st).iter().any(|x| x.0 == "ephemeral" && x.2.contains("permission run.approve required")),
            "{:?}",
            outbox(&st)
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn outbox_avoids_limit_50_starvation_cascades_permanent_upsert_and_honors_429_after_slow_item() {
        crate::secrets::init_for_test();
        let calls: Calls = Arc::new(Mutex::new(Vec::new()));
        let c = calls.clone();
        let app = Router::new().route(
            "/api/:method",
            post(move |Path(m): Path<String>, body: Bytes| {
                let c = c.clone();
                async move {
                    use axum::response::IntoResponse;
                    let v: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                    c.lock().unwrap().push((m.clone(), v.clone()));
                    if m == "chat.postMessage" && v["text"].as_str() == Some("bad-parent") {
                        return (StatusCode::OK, Json(json!({"ok": false, "error": "invalid_blocks"}))).into_response();
                    }
                    if m == "chat.postMessage" && v["text"].as_str() == Some("slow-first") {
                        tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
                        return (StatusCode::OK, Json(json!({"ok": true, "ts": "1.1"}))).into_response();
                    }
                    if m == "chat.postMessage" && v["text"].as_str() == Some("rl-second") {
                        return (
                            StatusCode::TOO_MANY_REQUESTS,
                            [("retry-after", "1")],
                            Json(json!({"ok": false, "error": "ratelimited"})),
                        )
                            .into_response();
                    }
                    (StatusCode::OK, Json(json!({"ok": true, "ts": "2.2"}))).into_response()
                }
            }),
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        let base = format!("http://{addr}/api");

        let st = Arc::new(State::for_test());
        st.store.create_user("boss", "x", "admin", 0).unwrap();
        let boss = Principal::for_test(&st, "boss", "admin", false);
        update(
            &st,
            &boss,
            &SettingsBody {
                bot_token: Some("test-bot-token".into()),
                signing_secret: Some("test-signing-secret".into()),
                api_base: Some(base),
                ..Default::default()
            },
        )
        .unwrap();

        ask_post(&st, 1, "C1", "blocked-head");
        {
            let db = st.store.db.lock().unwrap();
            db.execute("UPDATE chat_outbox SET next_ms=?1", [now_ms() + 60_000]).unwrap();
        }
        for i in 0..50 {
            ask_thread(&st, 1, "C1", &format!("blocked-reply-{i}"));
        }
        post_text(&st, "C2", "urgent-c2").unwrap();
        let sent = tokio::task::spawn_blocking({
            let st = st.clone();
            move || drain(&st)
        })
        .await
        .unwrap();
        assert_eq!(sent, 1, "unrelated C2 must be delivered despite 50 blocked rows for C1");
        assert!(calls.lock().unwrap().iter().any(|(m, b)| m == "chat.postMessage" && b["channel"] == "C2"));
        st.store.db.lock().unwrap().execute("DELETE FROM chat_outbox", []).unwrap();

        ask_post(&st, 2, "COPS", "bad-parent");
        ask_thread(&st, 2, "COPS", "orphan-reply");
        drained(&st).await;
        assert!(
            !calls.lock().unwrap().iter().any(|(_, b)| b["text"] == "orphan-reply"),
            "orphan thread must not leak as top-level post"
        );
        let dead_cnt: i64 = st
            .store
            .db
            .lock()
            .unwrap()
            .query_row("SELECT COUNT(*) FROM chat_outbox_dead WHERE kind='ask' AND ref='2'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(dead_cnt, 2, "both failed upsert and dependent thread recorded in chat_outbox_dead");

        post_text(&st, "COPS", "slow-first").unwrap();
        post_text(&st, "COPS", "rl-second").unwrap();
        drained(&st).await;
        let after = now_ms();
        let next_ms: i64 = st
            .store
            .db
            .lock()
            .unwrap()
            .query_row("SELECT next_ms FROM chat_outbox WHERE payload LIKE '%rl-second%'", [], |r| r.get(0))
            .unwrap();
        assert!(next_ms >= after + 800, "Retry-After: 1 must be scheduled after response, delta={}ms", next_ms - after);
        drained(&st).await;
        assert_eq!(
            calls.lock().unwrap().iter().filter(|(_, b)| b["text"] == "rl-second").count(),
            1,
            "immediate redrain must not retry before Retry-After"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn token_rotation_and_remove_secrets_clear_identity_and_dm_cache() {
        crate::secrets::init_for_test();
        let calls: Calls = Arc::new(Mutex::new(Vec::new()));
        let c = calls.clone();
        let app = Router::new().route(
            "/api/:method",
            post(move |Path(m): Path<String>, headers: HeaderMap, body: Bytes| {
                let c = c.clone();
                async move {
                    let v: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                    let auth = headers.get("authorization").and_then(|x| x.to_str().ok()).unwrap_or("").to_string();
                    c.lock().unwrap().push((m.clone(), v.clone()));
                    if m == "conversations.open" {
                        let dm = if auth.contains("ws2") { "D_WS2" } else { "D_WS1" };
                        return Json(json!({"ok": true, "channel": {"id": dm}}));
                    }
                    if m == "chat.postMessage" && auth.contains("ws2") && v["channel"] == "D_WS1" {
                        return Json(json!({"ok": false, "error": "channel_not_found"}));
                    }
                    Json(json!({"ok": true, "ts": "1.1"}))
                }
            }),
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        let base = format!("http://{addr}/api");

        let st = Arc::new(State::for_test());
        st.store.create_user("boss", "x", "admin", 0).unwrap();
        let boss = Principal::for_test(&st, "boss", "admin", false);
        update(
            &st,
            &boss,
            &SettingsBody {
                mode: Some("http".into()),
                bot_token: Some("xoxb-ws1".into()),
                signing_secret: Some("sec".into()),
                api_base: Some(base),
                ..Default::default()
            },
        )
        .unwrap();
        cache_identity(
            &st,
            &chat_client::AuthIdentity {
                team_id: "T_WS1".into(),
                team_name: "WS1".into(),
                bot_user_id: "UBOT1".into(),
                bot_id: "B1".into(),
                bot_name: "virca".into(),
            },
        );
        post_dm(&st, "UALICE", "hi ws1").unwrap();
        drained(&st).await;

        update(&st, &boss, &SettingsBody { remove_secrets: true, ..Default::default() }).unwrap();
        let sv = status_view(&st, &boss).unwrap();
        assert_eq!(sv["team_id"], json!(""));
        assert_eq!(sv["team_name"], json!(""));
        assert_eq!(sv["bot_user_id"], json!(""));

        update(
            &st,
            &boss,
            &SettingsBody {
                bot_token: Some("xoxb-ws2".into()),
                signing_secret: Some("sec2".into()),
                ..Default::default()
            },
        )
        .unwrap();
        post_dm(&st, "UALICE", "hi ws2").unwrap();
        drained(&st).await;
        assert!(calls.lock().unwrap().iter().any(|(m, b)| m == "chat.postMessage" && b["channel"] == "D_WS2"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn outbox_cascade_preserves_later_upsert_threads_and_blocks_late_orphan_threads() {
        crate::secrets::init_for_test();
        let calls: Calls = Arc::new(Mutex::new(Vec::new()));
        let c = calls.clone();
        let app = Router::new().route(
            "/api/:method",
            post(move |Path(m): Path<String>, body: Bytes| {
                let c = c.clone();
                async move {
                    let v: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                    c.lock().unwrap().push((m.clone(), v.clone()));
                    if m == "chat.postMessage" && v["text"].as_str() == Some("bad-parent") {
                        return Json(json!({"ok": false, "error": "invalid_blocks"}));
                    }
                    Json(json!({"ok": true, "ts": "777.001"}))
                }
            }),
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        let base = format!("http://{addr}/api");

        let st = Arc::new(State::for_test());
        st.store.create_user("boss", "x", "admin", 0).unwrap();
        let boss = Principal::for_test(&st, "boss", "admin", false);
        update(
            &st,
            &boss,
            &SettingsBody {
                mode: Some("http".into()),
                bot_token: Some("test-bot-token".into()),
                signing_secret: Some("test-signing-secret".into()),
                api_base: Some(base),
                ..Default::default()
            },
        )
        .unwrap();

        ask_post(&st, 10, "COPS", "bad-parent");
        ask_post(&st, 10, "COPS", "good-parent");
        ask_thread(&st, 10, "COPS", "reply-for-good-parent");
        drained(&st).await;
        drained(&st).await;
        {
            let c = calls.lock().unwrap();
            assert!(c.iter().any(|(m, b)| m == "chat.postMessage" && b["text"] == "good-parent"));
            assert!(c.iter().any(|(m, b)| {
                m == "chat.postMessage" && b["text"] == "reply-for-good-parent" && b["thread_ts"] == json!("777.001")
            }));
        }

        ask_post(&st, 11, "COPS", "bad-parent");
        drained(&st).await;
        ask_thread(&st, 11, "COPS", "late-orphan-reply");
        drained(&st).await;
        assert!(!calls
            .lock()
            .unwrap()
            .iter()
            .any(|(m, b)| m == "chat.postMessage" && b["text"] == "late-orphan-reply"));
        let dead: i64 = st
            .store
            .db
            .lock()
            .unwrap()
            .query_row("SELECT COUNT(*) FROM chat_outbox_dead WHERE kind='ask' AND ref='11'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(dead, 2);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn deploy_bundle_rejects_non_approver_and_schedule_refuses_reject() {
        crate::secrets::init_for_test();
        let (base, _calls) = mock_slack().await;
        let st = Arc::new(State::for_test());
        st.store.create_user("boss", "x", "admin", 0).unwrap();
        st.store.create_user("kim", "x", "operator,supervisor", 0).unwrap();
        st.store.add_mcp_token("ai_op", "h2", "operator", "boss", 0).unwrap();
        st.store.set_approvers("kim", &["boss".into()], "boss", 0).unwrap();
        st.store.set_approvers("mcp:ai_op", &["kim".into()], "boss", 0).unwrap();
        st.store
            .put_group(
                &crate::groups::ActionGroup {
                    name: "linux-prod".into(),
                    os: "linux".into(),
                    description: String::new(),
                    tags: vec![],
                    created_by: "boss".into(),
                    created_ms: 0,
                    updated_ms: 0,
                },
                true,
            )
            .unwrap();
        let boss = Principal::for_test(&st, "boss", "admin", false);
        let kim = Principal::for_test(&st, "kim", "operator,supervisor", false);
        let op = Principal::for_test(&st, "ai_op", "operator", true);
        update(
            &st,
            &boss,
            &SettingsBody {
                mode: Some("http".into()),
                bot_token: Some("test-bot-token".into()),
                signing_secret: Some("test-signing-secret".into()),
                api_base: Some(base),
                rules: Some(vec![Rule {
                    channel: "COPS".into(),
                    events: vec!["approvals".into(), "deploys".into()],
                    ..Default::default()
                }]),
                ..Default::default()
            },
        )
        .unwrap();
        let c_kim = new_link_code(&st, "kim").unwrap()["code"].as_str().unwrap().to_string();
        redeem(&st, &c_kim, "UKIM").unwrap();

        let yaml = "ping:\n  description: \"ping\"\n  type: shell\n  severity: minor\n  command: echo hi\n  parser: single_value\n";
        crate::api_ops::save_function(&st, &kim, "pingfn", "linux", yaml, "test").unwrap();
        let dr = crate::requests::request_deploy(
            &st,
            &kim,
            &crate::requests::NewDeployRequest {
                name: "pingfn".into(),
                os: "linux".into(),
                version: 1,
                base_version: 0,
                action_group: "linux-prod".into(),
                purpose: "self bundle".into(),
                bundle: "library:pingfn:linux-prod:1".into(),
                ..Default::default()
            },
        )
        .unwrap();
        let did = dr["id"].as_str().unwrap().to_string();
        let res = act(&st, "UKIM", "COPS", "approve", &bundle_value_now(&st, "library:pingfn:linux-prod:1"), "").await;
        assert!(res.as_ref().is_err_and(|e| e.contains("not an approver")), "{res:?}");
        assert_eq!(st.store.deploy_request(&did).unwrap().unwrap().status, "pending");

        let _f = add_flow(&st, "f_sch_rej", "major");
        let sb = crate::schedules::Body {
            name: "nightly_rej".into(),
            kind: "flow".into(),
            target: "f_sch_rej".into(),
            group: String::new(),
            targets: String::new(),
            params: BTreeMap::new(),
            cron: "0 3 * * *".into(),
            purpose: "nightly".into(),
            enabled: None,
            prompt: String::new(),
            run_as: String::new(),
            ai_max_severity: String::new(),
            ai_limits: Value::Null,
        };
        let v = crate::schedules::create(&st, &op, &sb).unwrap();
        let sid = v["schedule"]["id"].as_str().unwrap().to_string();
        let stage = st.store.schedule(&sid).unwrap().unwrap().stage;
        assert!(act(&st, "UKIM", "COPS", "reject", &format!("schedule:{sid}:{stage}"), "no").await.is_err());
        assert_eq!(st.store.schedule(&sid).unwrap().unwrap().approval_state, "pending");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn settings_test_endpoint_reports_mode_specific_errors() {
        crate::secrets::init_for_test();
        let st = Arc::new(State::for_test());
        st.store.create_user("boss", "x", "admin", 0).unwrap();
        let boss = Principal::for_test(&st, "boss", "admin", false);
        let tok = "test-session-tok";
        let csrf = "test-csrf-tok";
        st.store.create_session(&crate::auth::token_hash(tok), "boss", csrf, now_ms()).unwrap();

        let post_test = |state: &Arc<State>| {
            let state = state.clone();
            async move {
                let mut req = Request::builder()
                    .method("POST")
                    .uri("/api/settings/chat/test")
                    .header("content-type", "application/json")
                    .header("cookie", format!("vserv_session={tok}"))
                    .header("x-csrf-token", csrf)
                    .body(Body::from(r#"{"channel":"C123"}"#))
                    .unwrap();
                req.extensions_mut().insert(ConnectInfo("127.0.0.1:6000".parse::<SocketAddr>().unwrap()));
                let res = crate::api::router(state).oneshot(req).await.unwrap();
                let sc = res.status();
                let bytes = http_body_util::BodyExt::collect(res.into_body()).await.unwrap().to_bytes();
                (sc, serde_json::from_slice::<Value>(&bytes).unwrap())
            }
        };

        update(
            &st,
            &boss,
            &SettingsBody {
                mode: Some("socket".into()),
                bot_token: Some("xoxb-test".into()),
                signing_secret: Some("sec-test".into()),
                ..Default::default()
            },
        )
        .unwrap();
        let (sc, body) = post_test(&st).await;
        assert_eq!(sc, StatusCode::BAD_REQUEST);
        assert!(body["error"].as_str().unwrap().contains("app token"), "{body}");

        update(&st, &boss, &SettingsBody { mode: Some("off".into()), ..Default::default() }).unwrap();
        let (sc, body) = post_test(&st).await;
        assert_eq!(sc, StatusCode::BAD_REQUEST);
        assert!(body["error"].as_str().unwrap().contains("turned off"), "{body}");
    }

    async fn authed_req(state: &Arc<State>, method: &str, uri: &str, body: Option<String>) -> (StatusCode, Value) {
        let tok = "admin-session-tok";
        let csrf = "admin-csrf-tok";
        if state.store.user("boss").unwrap().is_none() {
            state.store.create_user("boss", "x", "admin", 0).unwrap();
        }
        let _ = state.store.create_session(&crate::auth::token_hash(tok), "boss", csrf, now_ms());
        let mut builder = Request::builder()
            .method(method)
            .uri(uri)
            .header("cookie", format!("vserv_session={tok}"))
            .header("x-csrf-token", csrf);
        let req_body = if let Some(b) = body {
            builder = builder.header("content-type", "application/json");
            Body::from(b)
        } else {
            Body::empty()
        };
        let mut req = builder.body(req_body).unwrap();
        req.extensions_mut().insert(ConnectInfo("127.0.0.1:6000".parse::<SocketAddr>().unwrap()));
        let res = crate::api::router(state.clone()).oneshot(req).await.unwrap();
        let sc = res.status();
        let bytes = http_body_util::BodyExt::collect(res.into_body()).await.unwrap().to_bytes();
        (sc, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn manifest_endpoint_covers_all_four_mode_and_agent_view_combinations() {
        crate::secrets::init_for_test();
        let st = Arc::new(State::for_test());
        st.store.create_user("boss", "x", "admin", 0).unwrap();
        let boss = Principal::for_test(&st, "boss", "admin", false);
        update(&st, &boss, &SettingsBody { web_url: Some("https://virca.example.com/".into()), ..Default::default() })
            .unwrap();

        let (sc_bad, _) = authed_req(&st, "GET", "/api/settings/chat/manifest?mode=off", None).await;
        assert_eq!(sc_bad, StatusCode::BAD_REQUEST);
        let (sc_bad2, _) = authed_req(&st, "GET", "/api/settings/chat/manifest?mode=invalid", None).await;
        assert_eq!(sc_bad2, StatusCode::BAD_REQUEST);

        for (mode_str, av_str, expect_http, expect_av) in [
            ("socket", "0", false, false),
            ("socket", "1", false, true),
            ("http", "0", true, false),
            ("http", "1", true, true),
        ] {
            let uri = format!("/api/settings/chat/manifest?mode={mode_str}&agent_view={av_str}");
            let (sc, body) = authed_req(&st, "GET", &uri, None).await;
            assert_eq!(sc, StatusCode::OK, "{uri} -> {body}");
            assert_eq!(body["mode"], json!(mode_str));
            assert_eq!(body["agent_view"], json!(expect_av));
            let deep_link = body["deep_link"].as_str().unwrap();
            assert!(
                deep_link.starts_with("https://api.slack.com/apps?new_app=1&manifest_yaml="),
                "bad deep_link: {deep_link}"
            );
            let yaml = body["yaml"].as_str().unwrap();
            assert!(!yaml.contains("assistant_view"), "must never emit assistant_view: {yaml}");
            let doc: serde_yaml::Value = serde_yaml::from_str(yaml).expect("valid YAML");
            assert_eq!(doc["settings"]["socket_mode_enabled"].as_bool(), Some(!expect_http));
            let cmd = &doc["features"]["slash_commands"][0];
            assert_eq!(cmd["command"].as_str(), Some("/virca"));
            let scopes: Vec<&str> =
                doc["oauth_config"]["scopes"]["bot"].as_sequence().unwrap().iter().filter_map(|v| v.as_str()).collect();
            let events: Vec<&str> = doc["settings"]["event_subscriptions"]["bot_events"]
                .as_sequence()
                .unwrap()
                .iter()
                .filter_map(|v| v.as_str())
                .collect();
            for req_ev in ["app_mention", "app_home_opened", "message.im"] {
                assert!(events.contains(&req_ev), "missing {req_ev} in {events:?}");
            }
            if expect_av {
                assert!(doc["features"]["agent_view"].is_mapping(), "expected features.agent_view");
                assert!(scopes.contains(&"assistant:write"));
                assert!(events.contains(&"agent_session_stopped"));
            } else {
                assert!(doc["features"].get("agent_view").is_none(), "unexpected features.agent_view");
                assert!(!scopes.contains(&"assistant:write"));
                assert!(!events.contains(&"agent_session_stopped"));
            }
            if expect_http {
                assert_eq!(cmd["url"].as_str(), Some("https://virca.example.com/api/chat/slack/command"));
                assert_eq!(
                    doc["settings"]["event_subscriptions"]["request_url"].as_str(),
                    Some("https://virca.example.com/api/chat/slack/events")
                );
                assert_eq!(
                    doc["settings"]["interactivity"]["request_url"].as_str(),
                    Some("https://virca.example.com/api/chat/slack/interact")
                );
            } else {
                assert!(cmd.get("url").is_none());
                assert!(doc["settings"]["event_subscriptions"].get("request_url").is_none());
                assert!(doc["settings"]["interactivity"].get("request_url").is_none());
            }
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn channels_endpoint_paginates_filters_sorts_and_caches() {
        crate::secrets::init_for_test();
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let h = hits.clone();
        let app = Router::new().route(
            "/api/conversations.list",
            get(move |Query(q): Query<std::collections::HashMap<String, String>>| {
                let h = h.clone();
                async move {
                    h.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    assert_eq!(q.get("types").map(String::as_str), Some("public_channel,private_channel"));
                    assert_eq!(q.get("exclude_archived").map(String::as_str), Some("true"));
                    assert_eq!(q.get("limit").map(String::as_str), Some("200"));
                    match q.get("cursor").map(String::as_str) {
                        None | Some("") => Json(json!({
                            "ok": true,
                            "channels": [
                                {"id": "C3", "name": "Zebra", "is_private": false, "is_member": true, "is_archived": false},
                                {"id": "CARCH", "name": "old", "is_private": false, "is_member": false, "is_archived": true}
                            ],
                            "response_metadata": {"next_cursor": "p2"}
                        })),
                        Some("p2") => Json(json!({
                            "ok": true,
                            "channels": [
                                {"id": "C1", "name": "alpha", "is_private": true, "is_member": true},
                                {"id": "C3", "name": "Zebra-dup", "is_private": true, "is_member": false}
                            ],
                            "response_metadata": {"next_cursor": "p3"}
                        })),
                        Some("p3") => Json(json!({
                            "ok": true,
                            "channels": [
                                {"id": "C2", "name": "Beta", "is_private": false, "is_member": false}
                            ],
                            "response_metadata": {"next_cursor": ""}
                        })),
                        _ => Json(json!({"ok": false, "error": "invalid_cursor"})),
                    }
                }
            }),
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        let base = format!("http://{addr}/api");

        let st = Arc::new(State::for_test());
        st.store.create_user("boss", "x", "admin", 0).unwrap();
        let boss = Principal::for_test(&st, "boss", "admin", false);

        let (sc0, _) = authed_req(&st, "GET", "/api/settings/chat/channels", None).await;
        assert_eq!(sc0, StatusCode::BAD_REQUEST);

        update(
            &st,
            &boss,
            &SettingsBody { bot_token: Some("xoxb-ch1".into()), api_base: Some(base.clone()), ..Default::default() },
        )
        .unwrap();

        let (sc1, b1) = authed_req(&st, "GET", "/api/settings/chat/channels", None).await;
        assert_eq!(sc1, StatusCode::OK, "{b1}");
        assert_eq!(b1["cached"], json!(false));
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 3);
        let list = b1["channels"].as_array().unwrap();
        assert_eq!(list.len(), 3, "{list:?}");
        assert_eq!(list[0], json!({"id": "C1", "name": "alpha", "is_private": true, "is_member": true}));
        assert_eq!(list[1], json!({"id": "C2", "name": "Beta", "is_private": false, "is_member": false}));
        assert_eq!(list[2], json!({"id": "C3", "name": "Zebra", "is_private": false, "is_member": true}));

        let (sc2, b2) = authed_req(&st, "GET", "/api/settings/chat/channels", None).await;
        assert_eq!(sc2, StatusCode::OK);
        assert_eq!(b2["cached"], json!(true));
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 3);

        let (sc3, b3) = authed_req(&st, "GET", "/api/settings/chat/channels?refresh=1", None).await;
        assert_eq!(sc3, StatusCode::OK);
        assert_eq!(b3["cached"], json!(false));
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 6);

        update(&st, &boss, &SettingsBody { bot_token: Some("xoxb-ch2".into()), ..Default::default() }).unwrap();
        let (sc4, b4) = authed_req(&st, "GET", "/api/settings/chat/channels", None).await;
        assert_eq!(sc4, StatusCode::OK);
        assert_eq!(b4["cached"], json!(false));
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 9);

        update(&st, &boss, &SettingsBody { api_base: Some(base), ..Default::default() }).unwrap();
        let (sc5, b5) = authed_req(&st, "GET", "/api/settings/chat/channels", None).await;
        assert_eq!(sc5, StatusCode::OK);
        assert_eq!(b5["cached"], json!(false));
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 12);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn put_settings_chat_verifies_auth_test_and_updates_status() {
        crate::secrets::init_for_test();
        let app = Router::new().route(
            "/api/auth.test",
            post(|headers: HeaderMap, _body: Bytes| async move {
                let auth = headers.get("authorization").and_then(|v| v.to_str().ok()).unwrap_or("");
                if auth.contains("good") {
                    Json(json!({
                        "ok": true,
                        "team_id": "T123",
                        "team": "Acme Ops",
                        "user_id": "UBOT99",
                        "bot_id": "B99",
                        "user": "virca"
                    }))
                } else {
                    Json(json!({"ok": false, "error": "invalid_auth"}))
                }
            }),
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        let base = format!("http://{addr}/api");

        let st = Arc::new(State::for_test());
        let payload = json!({
            "mode": "http",
            "bot_token": "xoxb-good",
            "signing_secret": "sec-1",
            "api_base": base,
            "agent_view": true
        });
        let (sc, body) = authed_req(&st, "PUT", "/api/settings/chat", Some(payload.to_string())).await;
        assert_eq!(sc, StatusCode::OK, "{body}");
        assert_eq!(body["agent_view"], json!(true));
        assert_eq!(
            body["auth"],
            json!({
                "ok": true,
                "team_id": "T123",
                "team_name": "Acme Ops",
                "bot_user_id": "UBOT99",
                "bot_name": "virca"
            })
        );

        let (sc_st, status) = authed_req(&st, "GET", "/api/settings/chat/status", None).await;
        assert_eq!(sc_st, StatusCode::OK, "{status}");
        assert_eq!(status["status"], json!("connected"));
        assert_eq!(status["team_id"], json!("T123"));
        assert_eq!(status["team_name"], json!("Acme Ops"));
        assert_eq!(status["bot_user_id"], json!("UBOT99"));
        assert_eq!(status["bot_name"], json!("virca"));
        assert_eq!(status["last_error"], json!(""));

        let bad_payload = json!({"bot_token": "xoxb-bad"});
        let (sc_bad, bad_body) = authed_req(&st, "PUT", "/api/settings/chat", Some(bad_payload.to_string())).await;
        assert_eq!(sc_bad, StatusCode::OK, "{bad_body}");
        assert_eq!(bad_body["auth"]["ok"], json!(false));
        assert!(bad_body["auth"]["error"].as_str().unwrap().contains("invalid_auth"));

        let (_, status_err) = authed_req(&st, "GET", "/api/settings/chat/status", None).await;
        assert_eq!(status_err["status"], json!("error"));
        assert!(status_err["last_error"].as_str().unwrap().contains("invalid_auth"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn delivery_errors_endpoint_lists_outbox_and_test_permanent_failures() {
        crate::secrets::init_for_test();
        let app = Router::new().route(
            "/api/chat.postMessage",
            post(|_body: Bytes| async { Json(json!({"ok": false, "error": "not_in_channel"})) }),
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        let base = format!("http://{addr}/api");

        let st = Arc::new(State::for_test());
        st.store.create_user("boss", "x", "admin", 0).unwrap();
        let boss = Principal::for_test(&st, "boss", "admin", false);
        update(
            &st,
            &boss,
            &SettingsBody {
                mode: Some("socket".into()),
                bot_token: Some("xoxb-err".into()),
                app_token: Some("xapp-err".into()),
                api_base: Some(base),
                ..Default::default()
            },
        )
        .unwrap();

        post_text(&st, "COUT", "hello").unwrap();
        drained(&st).await;

        let (sc_test, test_body) =
            authed_req(&st, "POST", "/api/settings/chat/test", Some(r#"{"channel":"CTEST"}"#.into())).await;
        assert_eq!(sc_test, StatusCode::BAD_GATEWAY, "{test_body}");
        assert!(test_body["error"].as_str().unwrap().contains("not_in_channel"), "{test_body}");

        let (sc_err, err_body) = authed_req(&st, "GET", "/api/settings/chat/errors", None).await;
        assert_eq!(sc_err, StatusCode::OK, "{err_body}");
        let errs = err_body["errors"].as_array().unwrap();
        assert_eq!(errs.len(), 2, "{errs:?}");
        assert_eq!(errs[0]["op"], json!("test"));
        assert_eq!(errs[0]["kind"], json!("test"));
        assert_eq!(errs[0]["channel"], json!("CTEST"));
        assert!(errs[0]["error"].as_str().unwrap().contains("not_in_channel"));
        assert_eq!(errs[1]["op"], json!("post"));
        assert_eq!(errs[1]["channel"], json!("COUT"));
        assert!(errs[1]["error"].as_str().unwrap().contains("not_in_channel"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn admin_link_existing_and_create_user_disabled_expiry_and_team_isolation() {
        crate::secrets::init_for_test();
        let (base, calls) = mock_slack().await;
        let st = Arc::new(State::for_test());
        st.store.create_user("boss", &st.keys.hash_password("boss-pass-123").unwrap(), "admin", 0).unwrap();
        st.store.create_user("bob", &st.keys.hash_password("bob-pass-123").unwrap(), "operator", 0).unwrap();
        let boss = Principal::for_test(&st, "boss", "admin", false);
        update(
            &st,
            &boss,
            &SettingsBody {
                mode: Some("socket".into()),
                bot_token: Some("xoxb-pr4".into()),
                app_token: Some("xapp-pr4".into()),
                api_base: Some(base),
                ..Default::default()
            },
        )
        .unwrap();
        cache_identity(
            &st,
            &chat_client::AuthIdentity {
                team_id: "T_MAIN".into(),
                team_name: "MainWS".into(),
                bot_user_id: "UBOT".into(),
                bot_id: "B1".into(),
                bot_name: "virca".into(),
            },
        );

        // Seed a pending link request for UALICE so create-and-link clears it.
        upsert_link_request(
            &st,
            &LinkRequest {
                slack_user: "UALICE".into(),
                team_id: "T_MAIN".into(),
                display_name: "Alice".into(),
                slack_email: "alice@example.com".into(),
                note: "ops team".into(),
                requested_ms: now_ms(),
            },
        )
        .unwrap();

        // 1. Create-and-link new user alice with random password.
        let (sc_create, body_create) = authed_req(
            &st,
            "POST",
            "/api/chat/links",
            Some(
                json!({
                    "slack_user": "UALICE",
                    "username": "alice",
                    "create_user": true,
                    "role": "operator",
                    "random_password": true
                })
                .to_string(),
            ),
        )
        .await;
        assert_eq!(sc_create, StatusCode::OK, "{body_create}");
        assert_eq!(body_create["username"], json!("alice"));
        assert_eq!(body_create["created"], json!(true));
        let gen_pw = body_create["generated_password"].as_str().unwrap();
        assert!(gen_pw.len() >= 24, "generated password too short");
        assert!(list_link_requests(&st).unwrap().is_empty(), "link request must be cleared after admin assign");
        let alice_user = st.store.user("alice").unwrap().expect("alice created");
        assert!(st.keys.verify_password(gen_pw, &alice_user.password_hash));

        // Welcome DM queued.
        drained(&st).await;
        assert!(calls.lock().unwrap().iter().any(|(m, _)| m == "conversations.open"));

        // 2. Principal resolves in T_MAIN and blocks mismatched team_id.
        let p_alice = principal_for_in_team(&st, "T_MAIN", "UALICE").expect("alice resolves in T_MAIN");
        assert_eq!(p_alice.who(), "alice");
        assert!(matches!(principal_for_in_team(&st, "T_OTHER", "UALICE"), Err(PrincipalError::TeamMismatch(_))));

        // 3. Disabling alice via change_user immediately blocks principal_for.
        crate::api::change_user(
            &st,
            &Principal::for_test(&st, "boss", "admin", false),
            "alice",
            None,
            None,
            Some(true),
            None,
        )
        .unwrap();
        assert!(matches!(principal_for_in_team(&st, "T_MAIN", "UALICE"), Err(PrincipalError::Inactive(_))));

        // 4. Existing user bob mapped directly, then expired -> immediately blocked.
        let (sc_map, body_map) = authed_req(
            &st,
            "POST",
            "/api/chat/links",
            Some(json!({"slack_user": "UBOB", "username": "bob", "create_user": false}).to_string()),
        )
        .await;
        assert_eq!(sc_map, StatusCode::OK, "{body_map}");
        assert_eq!(body_map["created"], json!(false));
        assert!(body_map.get("generated_password").is_none());
        assert_eq!(principal_for_in_team(&st, "T_MAIN", "UBOB").unwrap().who(), "bob");

        st.store.set_user_expiry("bob", now_ms() - 10_000).unwrap();
        assert!(matches!(principal_for_in_team(&st, "T_MAIN", "UBOB"), Err(PrincipalError::Inactive(_))));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn login_modal_plaintext_rejection_lockout_success_and_unlink() {
        crate::secrets::init_for_test();
        let st = Arc::new(State::for_test());
        st.store.create_user("bob", &st.keys.hash_password("bob-secret-99").unwrap(), "operator", 0).unwrap();

        // 1. Plaintext argument to `/virca login <arg>` is rejected.
        let resp = chat_ingest::dispatch(
            &st,
            SlackEnvelope::SlashCommand(SlashCommandData {
                user_id: "UBOB".into(),
                channel_id: "COPS".into(),
                text: "login bob bob-secret-99".into(),
                team_id: "T1".into(),
                trigger_id: "TRIG1".into(),
                ..Default::default()
            }),
        )
        .await
        .unwrap();
        assert!(resp["text"].as_str().unwrap().contains("blocked"), "{resp}");
        assert!(linked_user(&st, "UBOB").is_none());

        // 2. Wrong password in login modal returns response_action=errors and accumulates lockout.
        let make_login_submit = |pw: &str, hash: &str| SlackEnvelope::Interactive {
            payload: json!({
                "type": "view_submission",
                "team": {"id": "T1"},
                "user": {"id": "UBOB", "name": "bob"},
                "view": {
                    "id": "V_LOGIN",
                    "hash": hash,
                    "callback_id": "virca_login",
                    "private_metadata": json!({"channel": "COPS"}).to_string(),
                    "state": {
                        "values": {
                            "username": {"username": {"value": "bob"}},
                            "password": {"password": {"value": pw}}
                        }
                    }
                }
            }),
        };
        for i in 0..st.auth.lockout_attempts {
            let r = chat_ingest::dispatch(&st, make_login_submit("wrong-pass", &format!("h{i}")))
                .await
                .expect("wrong password must return modal errors");
            assert_eq!(r["response_action"], json!("errors"));
            assert!(r["errors"]["password"].as_str().is_some());
        }
        // Locked out now even with correct password.
        let locked_resp = chat_ingest::dispatch(&st, make_login_submit("bob-secret-99", "h_locked"))
            .await
            .expect("locked account must return modal errors");
        assert_eq!(locked_resp["response_action"], json!("errors"));
        assert!(locked_resp["errors"]["password"].as_str().unwrap().contains("locked"));

        // Reset lockout and submit correct credentials -> links UBOB -> bob.
        st.store.login_ok("bob").unwrap();
        let ok_resp = chat_ingest::dispatch(&st, make_login_submit("bob-secret-99", "h_ok")).await;
        assert!(ok_resp.is_none(), "valid login should close modal: {ok_resp:?}");
        assert_eq!(linked_user(&st, "UBOB").as_deref(), Some("bob"));

        // `/virca me` recognizes bob, `/virca unlink` disconnects.
        let me = chat_ingest::dispatch(
            &st,
            SlackEnvelope::SlashCommand(SlashCommandData {
                user_id: "UBOB".into(),
                channel_id: "COPS".into(),
                text: "me".into(),
                team_id: "T1".into(),
                ..Default::default()
            }),
        )
        .await
        .unwrap();
        assert!(me["text"].as_str().unwrap().contains("bob"), "{me}");

        let unlink_resp = chat_ingest::dispatch(
            &st,
            SlackEnvelope::SlashCommand(SlashCommandData {
                user_id: "UBOB".into(),
                channel_id: "COPS".into(),
                text: "unlink".into(),
                team_id: "T1".into(),
                ..Default::default()
            }),
        )
        .await
        .unwrap();
        assert!(unlink_resp["text"].as_str().unwrap().contains("Unlinked"), "{unlink_resp}");
        assert!(linked_user(&st, "UBOB").is_none());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn link_request_dedups_per_user_keeps_proposals_clean_and_falls_back_to_admin_dm() {
        crate::secrets::init_for_test();
        let (base, calls) = mock_slack().await;
        let st = Arc::new(State::for_test());
        st.store.create_user("boss", "x", "admin", 0).unwrap();
        let boss = Principal::for_test(&st, "boss", "admin", false);
        update(
            &st,
            &boss,
            &SettingsBody {
                mode: Some("socket".into()),
                bot_token: Some("xoxb-req".into()),
                app_token: Some("xapp-req".into()),
                api_base: Some(base),
                rules: Some(vec![]),
                ..Default::default()
            },
        )
        .unwrap();
        link_user_direct(&st, "UBOSS", "T1", "boss", "Boss", "", "boss").unwrap();

        // Unlinked app_mention sends ephemeral onboarding card (no public channel reply).
        chat_ingest::dispatch(
            &st,
            SlackEnvelope::Events {
                event_id: "EvDAVE1".into(),
                payload: json!({
                    "type": "event_callback",
                    "team_id": "T1",
                    "event_id": "EvDAVE1",
                    "event": {"type": "app_mention", "user": "UDAVE", "channel": "COPS", "text": "<@UBOT> hello"}
                }),
            },
        )
        .await;
        drained(&st).await;
        {
            let c = calls.lock().unwrap();
            assert!(c.iter().any(|(m, b)| m == "chat.postEphemeral" && b["user"] == "UDAVE"));
            assert!(!c.iter().any(|(m, b)| m == "chat.postMessage" && b["channel"] == "COPS"));
        }

        // Submit link request twice from same Slack user -> 1 row (overwritten), 0 proposals, admin DM sent.
        let submit = |note: &str, hash: &str| SlackEnvelope::Interactive {
            payload: json!({
                "type": "view_submission",
                "team": {"id": "T1"},
                "user": {"id": "UDAVE", "name": "dave"},
                "view": {
                    "id": "V_REQ",
                    "hash": hash,
                    "callback_id": "virca_link_request",
                    "private_metadata": json!({"channel": "COPS"}).to_string(),
                    "state": {"values": {"note": {"note": {"value": note}}}}
                }
            }),
        };
        assert!(chat_ingest::dispatch(&st, submit("first note", "h1")).await.is_none());
        assert!(chat_ingest::dispatch(&st, submit("updated note", "h2")).await.is_none());

        let reqs = list_link_requests(&st).unwrap();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].slack_user, "UDAVE");
        assert_eq!(reqs[0].note, "updated note");
        assert!(crate::proposals::list(&st, false).unwrap().is_empty(), "proposals table must not be polluted");

        // Admin DM fallback fired because no channel rules were configured.
        drained(&st).await;
        assert!(
            calls.lock().unwrap().iter().any(|(m, b)| m == "conversations.open" && b["users"] == "UBOSS"),
            "expected admin DM fallback"
        );

        // HTTP GET & DELETE /api/chat/link-requests
        let (sc_get, body_get) = authed_req(&st, "GET", "/api/chat/link-requests", None).await;
        assert_eq!(sc_get, StatusCode::OK, "{body_get}");
        assert_eq!(body_get["requests"].as_array().unwrap().len(), 1);

        let (sc_del, body_del) = authed_req(&st, "DELETE", "/api/chat/link-requests/UDAVE", None).await;
        assert_eq!(sc_del, StatusCode::OK, "{body_del}");
        assert_eq!(body_del["deleted"], json!(true));
        assert!(list_link_requests(&st).unwrap().is_empty());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn members_endpoint_paginates_filters_caches_and_email_match_safety() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        crate::secrets::init_for_test();
        let hits = Arc::new(AtomicUsize::new(0));
        let h = hits.clone();
        let app = Router::new()
            .route(
                "/api/users.list",
                get(move |Query(q): Query<BTreeMap<String, String>>| {
                    let h = h.clone();
                    async move {
                        h.fetch_add(1, Ordering::SeqCst);
                        let cursor = q.get("cursor").map(String::as_str).unwrap_or("");
                        if cursor.is_empty() {
                            Json(json!({
                                "ok": true,
                                "members": [
                                    {"id": "U2", "name": "zoe", "deleted": false, "is_bot": false, "profile": {"display_name": "Zoe", "email": "zoe@example.com"}},
                                    {"id": "UBOT1", "name": "bot", "deleted": false, "is_bot": true, "profile": {"display_name": "Bot"}},
                                    {"id": "USLACKBOT", "name": "slackbot", "deleted": false, "is_bot": false, "profile": {"display_name": "Slackbot"}}
                                ],
                                "response_metadata": {"next_cursor": "p2"}
                            }))
                        } else {
                            Json(json!({
                                "ok": true,
                                "members": [
                                    {"id": "U1", "name": "amy", "deleted": false, "is_bot": false, "profile": {"display_name": "Amy", "email": "dup@example.com"}},
                                    {"id": "UDEL", "name": "gone", "deleted": true, "is_bot": false, "profile": {"display_name": "Gone"}}
                                ],
                                "response_metadata": {"next_cursor": ""}
                            }))
                        }
                    }
                }),
            )
            .route(
                "/api/users.info",
                get(|Query(q): Query<BTreeMap<String, String>>| async move {
                    let id = q.get("user").cloned().unwrap_or_default();
                    Json(json!({
                        "ok": true,
                        "user": {"id": id, "name": "zoe", "deleted": false, "is_bot": false, "profile": {"display_name": "Zoe", "email": "zoe@example.com"}}
                    }))
                }),
            );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        let base = format!("http://{addr}/api");

        let st = Arc::new(State::for_test());
        st.store.create_user("boss", "x", "admin", 0).unwrap();
        st.store.create_user("zoe", "x", "operator", 0).unwrap();
        st.store.create_user("dup1", "x", "operator", 0).unwrap();
        st.store.create_user("dup2", "x", "operator", 0).unwrap();
        st.store.set_setting("notify.email.zoe", "zoe@example.com", "boss", 0).unwrap();
        st.store.set_setting("notify.email.dup1", "dup@example.com", "boss", 0).unwrap();
        st.store.set_setting("notify.email.dup2", "dup@example.com", "boss", 0).unwrap();
        let boss = Principal::for_test(&st, "boss", "admin", false);
        update(
            &st,
            &boss,
            &SettingsBody {
                mode: Some("socket".into()),
                bot_token: Some("xoxb-mem".into()),
                app_token: Some("xapp-mem".into()),
                api_base: Some(base),
                ..Default::default()
            },
        )
        .unwrap();

        let (sc1, b1) = authed_req(&st, "GET", "/api/settings/chat/members", None).await;
        assert_eq!(sc1, StatusCode::OK, "{b1}");
        assert_eq!(b1["cached"], json!(false));
        let mems = b1["members"].as_array().unwrap();
        assert_eq!(mems.len(), 2, "bots, slackbot, and deleted users must be filtered: {mems:?}");
        assert_eq!(mems[0]["id"], json!("U1"));
        assert_eq!(mems[1]["id"], json!("U2"));
        assert_eq!(hits.load(Ordering::SeqCst), 2);

        // Cached hit does not call Slack again.
        let (sc2, b2) = authed_req(&st, "GET", "/api/settings/chat/members", None).await;
        assert_eq!(sc2, StatusCode::OK);
        assert_eq!(b2["cached"], json!(true));
        assert_eq!(hits.load(Ordering::SeqCst), 2);

        // users.info works directly.
        let st_info = st.clone();
        let info = tokio::task::spawn_blocking(move || chat_client::user_info(&st_info, "U2")).await.unwrap().unwrap();
        assert_eq!(info.email, "zoe@example.com");

        // Email match disabled by default.
        assert!(!allow_email_match(&st));
        assert!(matches!(principal_for_in_team(&st, "", "U2"), Err(PrincipalError::Unlinked(_))));

        // Enable allow_email_match: unique unlinked zoe matches; duplicate email (dup1/dup2) blocked; already-linked zoe blocked for other Slack user.
        update(&st, &boss, &SettingsBody { allow_email_match: Some(true), ..Default::default() }).unwrap();
        assert_eq!(principal_for_in_team(&st, "", "U2").unwrap().who(), "zoe");
        assert!(matches!(principal_for_in_team(&st, "", "U1"), Err(PrincipalError::Unlinked(_))));
        link_user_direct(&st, "U_OTHER", "", "zoe", "", "", "boss").unwrap();
        assert!(matches!(principal_for_in_team(&st, "", "U2"), Err(PrincipalError::Unlinked(_))));
    }

    #[test]
    fn principal_for_perf_500_lookups_over_1000_links() {
        crate::secrets::init_for_test();
        let st = State::for_test();
        let now = now_ms();
        {
            let db = st.store.db.lock().unwrap();
            db.execute_batch("BEGIN").unwrap();
            for i in 0..1000 {
                let uname = format!("u{i:04}");
                let su = format!("U{i:06}");
                db.execute(
                    "INSERT INTO user (username, password_hash, role, disabled, created_ms) VALUES (?1,'h','operator',0,?2)",
                    rusqlite::params![uname, now],
                )
                .unwrap();
                db.execute(
                    "INSERT INTO chat_link (slack_user, username, linked_ms, team_id, display_name, slack_email, linked_by)
                     VALUES (?1,?2,?3,'T_PERF','','','boss')",
                    rusqlite::params![su, uname, now],
                )
                .unwrap();
            }
            db.execute_batch("COMMIT").unwrap();
        }
        // Warmup
        for i in 0..20 {
            let su = format!("U{:06}", (i * 37) % 1000);
            assert!(principal_for_in_team(&st, "T_PERF", &su).is_ok());
        }
        let mut samples_us = Vec::with_capacity(500);
        for i in 0..500 {
            let idx = (i * 19 + 7) % 1000;
            let su = format!("U{idx:06}");
            let t0 = std::time::Instant::now();
            let p = principal_for_in_team(&st, "T_PERF", &su).expect("principal lookup must succeed");
            samples_us.push(t0.elapsed().as_micros() as u64);
            assert_eq!(p.who(), format!("u{idx:04}"));
        }
        samples_us.sort_unstable();
        let p50 = samples_us[250] as f64 / 1000.0;
        let p95 = samples_us[474] as f64 / 1000.0;
        let max = samples_us[499] as f64 / 1000.0;
        eprintln!(
            "PR4_PERF principal_for_500_over_1000: runs=500 errors=0 p50_ms={p50:.3} p95_ms={p95:.3} max_ms={max:.3}"
        );
        assert!(p95 <= 2.0, "principal_for p95 exceeded 2ms: {p95:.3}ms");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn approval_card_mentions_risky_params_and_bundle_deploy_single_card_with_dm_dedup() {
        crate::secrets::init_for_test();
        let (base, calls) = mock_slack().await;
        let st = Arc::new(State::for_test());
        st.store.create_user("boss", "x", "admin", 0).unwrap();
        st.store.create_user("lead", "x", "operator,supervisor", 0).unwrap();
        st.store.add_mcp_token("ai_op", "h1", "operator", "boss", 0).unwrap();
        st.store.set_approvers("mcp:ai_op", &["lead".into()], "boss", 0).unwrap();
        st.store.set_approvers("lead", &["boss".into()], "boss", 0).unwrap();
        let boss = Principal::for_test(&st, "boss", "admin", false);
        let op = Principal::for_test(&st, "ai_op", "operator", true);
        update(
            &st,
            &boss,
            &SettingsBody {
                mode: Some("socket".into()),
                bot_token: Some("xoxb-pr6".into()),
                app_token: Some("xapp-pr6".into()),
                api_base: Some(base),
                rules: Some(vec![Rule {
                    channel: "COPS".into(),
                    events: vec!["approvals".into(), "deploys".into(), "results".into()],
                    ..Default::default()
                }]),
                ..Default::default()
            },
        )
        .unwrap();
        link_user_direct(&st, "ULEAD", "T1", "lead", "Lead", "", "boss").unwrap();
        link_user_direct(&st, "UBOSS", "T1", "boss", "Boss", "", "boss").unwrap();

        // Create group + 2 function files under one bundle -> must converge to ONE deploy_bundle card!
        st.store
            .put_group(
                &crate::groups::ActionGroup {
                    name: "linux-web".into(),
                    os: "linux".into(),
                    description: String::new(),
                    tags: vec![],
                    created_by: "boss".into(),
                    created_ms: 0,
                    updated_ms: 0,
                },
                true,
            )
            .unwrap();
        let bundle = "library:nginx:linux-web:1733000999";
        for fname in ["web_a", "web_b"] {
            let yaml = format!(
                "functions:\n  {fname}_reload:\n    description: reload\n    severity: warning\n    command: echo reload\n"
            );
            st.store
                .add_function_file(
                    &crate::repo::NewFunctionFile {
                        name: fname,
                        os: "linux",
                        content: &yaml,
                        sha256: &virca_proto::sign::sha256_hex(yaml.as_bytes()),
                        functions: &json!([format!("{fname}_reload")]),
                        severity: "warning",
                        note: "init",
                        by: "mcp:ai_op",
                    },
                    0,
                )
                .unwrap();
            crate::requests::request_deploy(
                &st,
                &op,
                &crate::requests::NewDeployRequest {
                    name: fname.into(),
                    os: "linux".into(),
                    version: 1,
                    base_version: 0,
                    action_group: "linux-web".into(),
                    function_request: String::new(),
                    purpose: "Install nginx bundle".into(),
                    bundle: bundle.into(),
                },
            )
            .unwrap();
        }
        drained(&st).await;
        {
            let c = calls.lock().unwrap();
            let posts: Vec<_> = c.iter().filter(|(m, _)| m == "chat.postMessage").collect();
            let updates: Vec<_> = c.iter().filter(|(m, _)| m == "chat.update").collect();
            assert_eq!(posts.len(), 1, "bundle must post exactly 1 channel card, got {posts:?}");
            assert_eq!(updates.len(), 1, "second file in bundle must update same card in-place");
            let card_str = updates[0].1.to_string();
            assert!(card_str.contains("<@ULEAD>"), "expected assignee Slack mention: {card_str}");
            assert!(card_str.contains(":library:nginx:linux-web:1733000999\""), "{card_str}");
        }
        // Because channel card was posted for deploy_bundle, default slack_dm in notify_delivery must be 0.
        let dm_cnt: i64 = st
            .store
            .db
            .lock()
            .unwrap()
            .query_row("SELECT COUNT(*) FROM notify_delivery WHERE kind='slack_dm'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(dm_cnt, 0, "redundant default slack_dm must be suppressed when bundle card posted");

        // Clicking [Deploy all] deploys both files and removes buttons in-place.
        let deploy_all = bundle_button(&calls).expect("a full bundle card has Deploy all");
        act(&st, "ULEAD", "COPS", "approve", &deploy_all, "").await.unwrap();
        drained(&st).await;
        assert!(st.store.deploy_requests().unwrap().iter().all(|d| d.status == "deployed"));
        {
            let c = calls.lock().unwrap();
            let last_upd = c.iter().rev().find(|(m, _)| m == "chat.update").unwrap();
            assert!(!last_upd.1["blocks"].to_string().contains("\"action_id\":\"approve\""), "{}", last_upd.1);
        }
    }

    /// The Deploy all value of a card showing `bundle` as it is now.
    fn bundle_value_now(st: &State, bundle: &str) -> String {
        let all = st.store.bundle_requests(bundle).unwrap();
        let scope = crate::requests::BundleScope {
            bundle_version: crate::requests::bundle_version(&all),
            expected_ids: all.iter().filter(|d| d.status == "pending").map(|d| d.id.clone()).collect(),
        };
        SlackAction::deploy_bundle_value(bundle, &scope).unwrap()
    }

    /// The Deploy all value of the bundle card Slack got last, if that card has the button.
    fn bundle_button(calls: &Calls) -> Option<String> {
        let c = calls.lock().unwrap();
        let (_, card) = c.iter().rev().find(|(m, b)| {
            matches!(m.as_str(), "chat.postMessage" | "chat.update")
                && b["text"].as_str().is_some_and(|t| t.starts_with("Deploy bundle"))
        })?;
        card["blocks"]
            .as_array()?
            .iter()
            .filter(|b| b["type"] == "actions")
            .flat_map(|b| b["elements"].as_array().into_iter().flatten())
            .find(|e| e["action_id"] == "approve")
            .and_then(|e| e["value"].as_str().map(String::from))
    }

    /// Slack posting deploys to COPS, where `lead` (ULEAD) is linked; token `ai_op` asks for deploys
    /// to `linux-web`, and `lead` approves them.
    async fn bundle_slack() -> (Arc<State>, Calls, Principal) {
        crate::secrets::init_for_test();
        let (base, calls) = mock_slack().await;
        let st = Arc::new(State::for_test());
        st.store.create_user("boss", "x", "admin", 0).unwrap();
        st.store.create_user("lead", "x", "operator,supervisor", 0).unwrap();
        st.store.add_mcp_token("ai_op", "h1", "operator", "boss", 0).unwrap();
        st.store.set_approvers("mcp:ai_op", &["lead".into()], "boss", 0).unwrap();
        let boss = Principal::for_test(&st, "boss", "admin", false);
        let op = Principal::for_test(&st, "ai_op", "operator", true);
        update(
            &st,
            &boss,
            &SettingsBody {
                mode: Some("socket".into()),
                bot_token: Some("xoxb-s8".into()),
                app_token: Some("xapp-s8".into()),
                api_base: Some(base),
                web_url: Some("https://virca.internal".into()),
                rules: Some(vec![Rule {
                    channel: "COPS".into(),
                    events: vec!["deploys".into()],
                    ..Default::default()
                }]),
                ..Default::default()
            },
        )
        .unwrap();
        link_user_direct(&st, "ULEAD", "T1", "lead", "Lead", "", "boss").unwrap();
        let group = crate::groups::ActionGroup {
            name: "linux-web".into(),
            os: "linux".into(),
            description: String::new(),
            tags: vec![],
            created_by: "boss".into(),
            created_ms: 0,
            updated_ms: 0,
        };
        st.store.put_group(&group, true).unwrap();
        (st, calls, op)
    }

    /// `op` asks for a new function file `name` to be deployed to `linux-web` as part of `bundle`.
    fn bundle_request(st: &State, op: &Principal, bundle: &str, name: &str) -> String {
        let yaml = format!("{name}_reload:\n  description: reload\n  severity: warning\n  command: echo reload\n");
        let f = crate::content::save_function_file(st, name, "linux", &yaml, "init", "mcp:ai_op").unwrap();
        let b = crate::requests::NewDeployRequest {
            name: name.into(),
            os: "linux".into(),
            version: f.version,
            action_group: "linux-web".into(),
            purpose: "Install nginx".into(),
            bundle: bundle.into(),
            ..Default::default()
        };
        crate::requests::request_deploy(st, op, &b).unwrap()["id"].as_str().unwrap().to_string()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn bundle_card_decides_only_the_bundle_it_shows_in_full() {
        let (st, calls, op) = bundle_slack().await;
        let request = |bundle: &str, name: String| {
            bundle_request(&st, &op, bundle, &name);
        };
        let statuses = |bundle: &str| -> Vec<String> {
            st.store.bundle_requests(bundle).unwrap().into_iter().map(|d| d.status).collect()
        };

        // The card shows two files; a third joins before anyone clicks.
        let bundle = "library:nginx:linux-web:1";
        request(bundle, "web_a".into());
        request(bundle, "web_b".into());
        drained(&st).await;
        let shown = bundle_button(&calls).expect("a full bundle card has Deploy all");
        request(bundle, "web_c".into());
        drained(&st).await;
        let current = bundle_button(&calls).expect("the refreshed card has Deploy all");
        assert_ne!(shown, current);

        // The card that showed two files decides none of the three.
        let why = act(&st, "ULEAD", "COPS", "approve", &shown, "").await.unwrap_err();
        assert!(why.starts_with("bundle_scope_mismatch:"), "{why}");
        assert_eq!(statuses(bundle), ["pending"; 3]);
        let why = act(&st, "ULEAD", "COPS", "reject", &shown, "no").await.unwrap_err();
        assert!(why.starts_with("bundle_scope_mismatch:"), "{why}");
        assert_eq!(statuses(bundle), ["pending"; 3]);
        // A card from before bundle scopes named only the bundle; it decides nothing either.
        let why = act(&st, "ULEAD", "COPS", "approve", &format!("deploy_bundle:{bundle}"), "").await.unwrap_err();
        assert!(why.contains("out of date"), "{why}");
        assert_eq!(statuses(bundle), ["pending"; 3]);

        // The card showing all three deploys all three.
        act(&st, "ULEAD", "COPS", "approve", &current, "").await.unwrap();
        assert_eq!(statuses(bundle), ["deployed"; 3]);

        // Thirteen files do not fit on a card: it has no bundle buttons, so only VIRCA decides them.
        let big = "library:nginx:linux-web:2";
        for i in 0..13 {
            request(big, format!("big_{i:02}"));
        }
        drained(&st).await;
        assert_eq!(bundle_button(&calls), None);
        {
            let c = calls.lock().unwrap();
            let card = c.iter().rev().find(|(m, _)| m == "chat.update").unwrap().1.to_string();
            assert!(
                card.contains("Review and decide it in VIRCA") && !card.contains("\"action_id\":\"reject\""),
                "{card}"
            );
        }
        assert!(statuses(big).iter().all(|s| s == "pending"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn bundle_card_sends_what_slack_cannot_decide_as_a_whole_to_virca() {
        let (st, calls, op) = bundle_slack().await;
        let statuses = |bundle: &str| -> Vec<String> {
            st.store.bundle_requests(bundle).unwrap().into_iter().map(|d| d.status).collect()
        };

        // `lead` approves one file of the bundle and `chief` the other: `lead` decides theirs in VIRCA.
        st.store.create_user("chief", "x", "operator,supervisor", 0).unwrap();
        let split = "library:nginx:linux-web:1";
        bundle_request(&st, &op, split, "split_a");
        st.store.set_approvers("mcp:ai_op", &["chief".into()], "boss", 0).unwrap();
        bundle_request(&st, &op, split, "split_b");
        st.store.set_approvers("mcp:ai_op", &["lead".into()], "boss", 0).unwrap();
        drained(&st).await;
        let value = bundle_button(&calls).expect("the card shows the whole bundle");
        let why = act(&st, "ULEAD", "COPS", "approve", &value, "").await.unwrap_err();
        assert!(
            why.starts_with("You may decide 1 of the 2 pending files")
                && why.contains("Decide yours in your VIRCA inbox (https://virca.internal/#requests)"),
            "{why}"
        );
        assert_eq!(statuses(split), ["pending"; 2]);

        // A bundle that mixes requesters from before is shown request by request: its card has no
        // bundle buttons and names none of its files, and each request gets a card of its own.
        let mixed = "library:nginx:linux-web:2";
        let first = bundle_request(&st, &op, mixed, "mixed_a");
        let second = bundle_request(&st, &op, mixed, "mixed_b");
        drained(&st).await;
        st.store
            .db
            .lock()
            .unwrap()
            .execute("UPDATE deploy_request SET requester='boss' WHERE id=?1", [&first])
            .unwrap();
        deploy_bundle_changed(&st, mixed);
        drained(&st).await;
        assert_eq!(bundle_button(&calls), None);
        {
            let c = calls.lock().unwrap();
            let card = c.iter().rev().find(|(m, _)| m == "chat.update").unwrap().1.to_string();
            assert!(card.contains("each request now has its own message") && !card.contains("mixed_"), "{card}");
            for id in [&first, &second] {
                let own = format!("\"deploy:{id}\"");
                assert!(c.iter().any(|(m, b)| m == "chat.postMessage" && b.to_string().contains(&own)), "{id}");
            }
        }

        // A file of the bundle is deployed on its own after the card was posted: the whole bundle
        // is refused, and Slack says so instead of reporting success.
        let stale = "library:nginx:linux-web:3";
        bundle_request(&st, &op, stale, "stale_a");
        bundle_request(&st, &op, stale, "stale_b");
        drained(&st).await;
        let value = bundle_button(&calls).expect("the card shows the whole bundle");
        let lead = Principal::for_test(&st, "lead", "operator,supervisor", false);
        let alone = crate::requests::NewDeployRequest {
            name: "stale_a".into(),
            os: "linux".into(),
            version: 1,
            action_group: "linux-web".into(),
            purpose: "hotfix".into(),
            ..Default::default()
        };
        let alone = crate::requests::request_deploy(&st, &op, &alone).unwrap()["id"].as_str().unwrap().to_string();
        crate::requests::decide(&st, &lead, &alone, true, "").await.unwrap();
        let why = act(&st, "ULEAD", "COPS", "approve", &value, "").await.unwrap_err();
        assert!(why.starts_with("bundle_not_decidable:") && why.contains("linux-web now runs v1"), "{why}");
        assert_eq!(statuses(stale), ["pending"; 2]);
    }

    // R2-S5: a bundle from before that holds another group's requests shows none of them in a
    // channel that takes only one group's deploys.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_bundle_from_before_keeps_each_groups_requests_to_that_groups_channel() {
        let (st, calls, op) = bundle_slack().await;
        let boss = Principal::for_test(&st, "boss", "admin", false);
        let db_group = crate::groups::ActionGroup {
            name: "db".into(),
            os: "linux".into(),
            description: String::new(),
            tags: vec![],
            created_by: "boss".into(),
            created_ms: 0,
            updated_ms: 0,
        };
        st.store.put_group(&db_group, true).unwrap();
        let rule = |channel: &str, group: &str| Rule {
            channel: channel.into(),
            events: vec!["deploys".into()],
            groups: vec![group.into()],
            ..Default::default()
        };
        let rules = vec![rule("CWEB", "linux-web"), rule("CDB", "db")];
        update(&st, &boss, &SettingsBody { rules: Some(rules), ..Default::default() }).unwrap();

        // `web_a` is asked for in a bundle (its card goes to CWEB), `other_b` for `db` on its own.
        let bundle = "library:nginx:linux-web:9";
        let web_a = bundle_request(&st, &op, bundle, "web_a");
        let yaml = "other_b_reload:\n  description: reload\n  severity: warning\n  command: echo reload\n";
        crate::content::save_function_file(&st, "other_b", "linux", yaml, "init", "mcp:ai_op").unwrap();
        let alone = crate::requests::NewDeployRequest {
            name: "other_b".into(),
            os: "linux".into(),
            version: 1,
            action_group: "db".into(),
            purpose: "Install nginx".into(),
            ..Default::default()
        };
        let other_b = crate::requests::request_deploy(&st, &op, &alone).unwrap()["id"].as_str().unwrap().to_string();
        drained(&st).await;
        // As in a database from before: `other_b` joined the bundle, and neither kept its file content.
        st.store
            .db
            .lock()
            .unwrap()
            .execute(
                "UPDATE deploy_request SET bundle=?1, file_sha256='' WHERE id IN (?2, ?3)",
                rusqlite::params![bundle, web_a, other_b],
            )
            .unwrap();
        calls.lock().unwrap().clear();

        deploy_bundle_changed(&st, bundle);
        let queued = outbox(&st);
        let to = |channel: &str| -> Vec<String> {
            queued.iter().filter(|(_, c, _)| c == channel).map(|(_, _, payload)| payload.clone()).collect()
        };
        let (web, db) = (to("CWEB"), to("CDB"));
        assert!(web.iter().all(|p| !p.contains("other_b") && !p.contains("*db*")), "{web:?}");
        assert!(db.iter().all(|p| !p.contains("web_a") && !p.contains("*linux-web*")), "{db:?}");
        // CWEB's bundle card keeps no detail; each request has its own card in its own group's channel.
        assert!(web.iter().any(|p| p.contains("each request now has its own message")), "{web:?}");
        assert!(web.iter().any(|p| p.contains(&format!("deploy:{web_a}"))), "{web:?}");
        assert!(db.iter().any(|p| p.contains(&format!("deploy:{other_b}"))), "{db:?}");
        drained(&st).await;
        let c = calls.lock().unwrap();
        let in_web: Vec<String> =
            c.iter().filter(|(_, b)| b["channel"] == "CWEB").map(|(_, b)| b.to_string()).collect();
        assert!(!in_web.is_empty() && in_web.iter().all(|b| !b.contains("other_b")), "{in_web:?}");
    }

    // R2-S5 (queued unsent card): an already-queued legacy mixed bundle card never delivers
    // cross-group details whether drain runs before or after deploy_bundle_changed.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_unsent_mixed_bundle_card_never_sends_other_group_details_before_or_after_refresh() {
        let (st, calls, op) = bundle_slack().await;
        let boss = Principal::for_test(&st, "boss", "admin", false);
        let db_group = crate::groups::ActionGroup {
            name: "db".into(),
            os: "linux".into(),
            description: String::new(),
            tags: vec![],
            created_by: "boss".into(),
            created_ms: 0,
            updated_ms: 0,
        };
        st.store.put_group(&db_group, true).unwrap();
        let rule = |channel: &str, group: &str| Rule {
            channel: channel.into(),
            events: vec!["deploys".into()],
            groups: vec![group.into()],
            ..Default::default()
        };
        let rules = vec![rule("CWEB", "linux-web"), rule("CDB", "db")];
        update(&st, &boss, &SettingsBody { rules: Some(rules), ..Default::default() }).unwrap();

        let make_unsent_mixed = |bundle: &str, web_name: &str, db_name: &str| {
            let web_id = bundle_request(&st, &op, bundle, web_name);
            let yaml =
                format!("{db_name}_reload:\n  description: reload\n  severity: warning\n  command: echo reload\n");
            crate::content::save_function_file(&st, db_name, "linux", &yaml, "init", "mcp:ai_op").unwrap();
            let alone = crate::requests::NewDeployRequest {
                name: db_name.into(),
                os: "linux".into(),
                version: 1,
                action_group: "db".into(),
                purpose: "Install".into(),
                ..Default::default()
            };
            let db_id = crate::requests::request_deploy(&st, &op, &alone).unwrap()["id"].as_str().unwrap().to_string();
            // Keep an unsent legacy mixed payload sitting in chat_outbox on CWEB, then make the
            // bundle mixed before anything is drained.
            let stale_mixed = json!({"text": format!("Deploy {web_name} and {db_name}"), "blocks": [{"type": "actions", "elements": [{"type": "button", "action_id": "virca:deploy_bundle:approve", "value": bundle}]}]});
            enqueue(&st, "upsert", "deploy_bundle", bundle, "CWEB", "", &stale_mixed);
            st.store
                .db
                .lock()
                .unwrap()
                .execute(
                    "UPDATE deploy_request SET bundle=?1, file_sha256='' WHERE id IN (?2, ?3)",
                    rusqlite::params![bundle, web_id, db_id],
                )
                .unwrap();
        };

        // Case 1: drain runs directly BEFORE deploy_bundle_changed — drain guard strips details & buttons.
        make_unsent_mixed("legacy:mixed:drain-first:1", "web_c1", "other_c1");
        calls.lock().unwrap().clear();
        drained(&st).await;
        {
            let c = calls.lock().unwrap();
            let in_web: Vec<String> =
                c.iter().filter(|(_, b)| b["channel"] == "CWEB").map(|(_, b)| b.to_string()).collect();
            assert!(!in_web.is_empty());
            assert!(
                in_web.iter().all(|b| !b.contains("other_c1") && !b.contains("deploy_bundle:approve")),
                "{in_web:?}"
            );
            assert!(in_web.iter().any(|b| b.contains("each request now has its own message")), "{in_web:?}");
        }

        // Case 2: deploy_bundle_changed runs BEFORE drain — stale outbox row is purged immediately.
        let b2 = "legacy:mixed:refresh-first:2";
        make_unsent_mixed(b2, "web_c2", "other_c2");
        calls.lock().unwrap().clear();
        deploy_bundle_changed(&st, b2);
        let queued = outbox(&st);
        let web_q: Vec<String> = queued.iter().filter(|(_, c, _)| c == "CWEB").map(|(_, _, p)| p.clone()).collect();
        assert!(!web_q.is_empty());
        assert!(web_q.iter().all(|p| !p.contains("other_c2") && !p.contains("deploy_bundle:approve")), "{web_q:?}");
        drained(&st).await;
        {
            let c = calls.lock().unwrap();
            let in_web: Vec<String> =
                c.iter().filter(|(_, b)| b["channel"] == "CWEB").map(|(_, b)| b.to_string()).collect();
            assert!(!in_web.is_empty());
            assert!(
                in_web.iter().all(|b| !b.contains("other_c2") && !b.contains("deploy_bundle:approve")),
                "{in_web:?}"
            );
        }
    }

    #[tokio::test]
    async fn password_invite_via_slack_dm_one_time_use_resend_and_disable_revocation() {
        crate::secrets::init_for_test();
        let (base, calls) = mock_slack().await;
        let st = Arc::new(State::for_test());
        st.store.create_user("boss", &st.keys.hash_password("boss-pass-123").unwrap(), "admin", 0).unwrap();
        let boss = Principal::for_test(&st, "boss", "admin", false);
        update(
            &st,
            &boss,
            &SettingsBody {
                mode: Some("socket".into()),
                bot_token: Some("xoxb-invite".into()),
                app_token: Some("xapp-invite".into()),
                api_base: Some(base),
                web_url: Some("https://virca.internal".into()),
                ..Default::default()
            },
        )
        .unwrap();
        cache_identity(
            &st,
            &chat_client::AuthIdentity {
                team_id: "T1".into(),
                team_name: "Ops".into(),
                bot_user_id: "UBOT".into(),
                bot_id: "B1".into(),
                bot_name: "virca".into(),
            },
        );

        // 1. Create-and-link with send_invite=true creates invited account & sends Slack DM with 1-time link.
        let (sc, created) = authed_req(
            &st,
            "POST",
            "/api/chat/links",
            Some(
                json!({
                    "slack_user": "UINV1",
                    "team_id": "T1",
                    "display_name": "Invited Alice",
                    "create_user": true,
                    "username": "alice_inv",
                    "role": "operator",
                    "send_invite": true
                })
                .to_string(),
            ),
        )
        .await;
        assert_eq!(sc, StatusCode::OK, "{created}");
        assert_eq!(created["invite_dm_sent"], json!(true));
        let invite_url = created["invite_url"].as_str().unwrap().to_string();
        assert!(invite_url.starts_with("https://virca.internal/#invite/"), "{invite_url}");
        let tok1 = invite_url.rsplit_once("/#invite/").unwrap().1.to_string();
        assert!(st.store.user("alice_inv").unwrap().unwrap().invited);

        // Drain outbox and verify Slack DM contained the invite URL.
        drained(&st).await;
        {
            let c = calls.lock().unwrap();
            assert!(
                c.iter()
                    .any(|(m, b)| m == "chat.postMessage" && b["text"].as_str().unwrap_or("").contains(&invite_url)),
                "expected Slack DM with invite_url, got: {c:?}"
            );
        }

        // Login before accepting invite must fail even with sentinel string.
        let peer: std::net::SocketAddr = "127.0.0.1:5000".parse().unwrap();
        let app = crate::api::router(st.clone());
        let pre_login = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/login")
                    .header("content-type", "application/json")
                    .extension(axum::extract::ConnectInfo(peer))
                    .body(Body::from(json!({"username": "alice_inv", "password": "!invited"}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(pre_login.status(), StatusCode::UNAUTHORIZED);

        // 2. Resending invite revokes tok1 and issues tok2.
        let (sc_re, resent) = authed_req(&st, "POST", "/api/users/alice_inv/invite", Some("{}".into())).await;
        assert_eq!(sc_re, StatusCode::OK, "{resent}");
        assert_eq!(resent["dm_sent"], json!(true));
        let tok2 = resent["invite_path"].as_str().unwrap().rsplit_once("/#invite/").unwrap().1.to_string();
        assert_ne!(tok1, tok2);

        let peek1 = app
            .clone()
            .oneshot(Request::builder().method("GET").uri(format!("/api/invite/{tok1}")).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(peek1.status(), StatusCode::NOT_FOUND, "revoked tok1 must return 404");

        let peek2 = app
            .clone()
            .oneshot(Request::builder().method("GET").uri(format!("/api/invite/{tok2}")).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(peek2.status(), StatusCode::OK);

        // 3. Accepting tok2 sets password, clears invited flag, invalidates tok2 for reuse, and allows login.
        let acc = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/invite/{tok2}"))
                    .header("content-type", "application/json")
                    .body(Body::from(json!({"password": "MyFreshPass123!"}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(acc.status(), StatusCode::OK);
        assert!(!st.store.user("alice_inv").unwrap().unwrap().invited);

        let reuse = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/invite/{tok2}"))
                    .header("content-type", "application/json")
                    .body(Body::from(json!({"password": "AnotherPass123!"}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(reuse.status(), StatusCode::NOT_FOUND, "consumed invite must not work twice");

        let ok_login = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/login")
                    .header("content-type", "application/json")
                    .extension(axum::extract::ConnectInfo(peer))
                    .body(Body::from(json!({"username": "alice_inv", "password": "MyFreshPass123!"}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_login.status(), StatusCode::OK);

        // 4. Disabling a user revokes any unused invite link.
        let (_, inv3) = authed_req(&st, "POST", "/api/users/alice_inv/invite", Some("{}".into())).await;
        let tok3 = inv3["invite_path"].as_str().unwrap().rsplit_once("/#invite/").unwrap().1.to_string();
        st.store.update_user("alice_inv", None, None, Some(true)).unwrap();
        let peek3 = app
            .oneshot(Request::builder().method("GET").uri(format!("/api/invite/{tok3}")).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(peek3.status(), StatusCode::NOT_FOUND, "disabled user's invite must be rejected");
    }

    fn connected_state() -> (State, Principal) {
        crate::secrets::init_for_test();
        let st = State::for_test();
        st.store.create_user("boss", "x", "admin", 0).unwrap();
        let boss = Principal::for_test(&st, "boss", "admin", false);
        update(
            &st,
            &boss,
            &SettingsBody {
                mode: Some("socket".into()),
                bot_token: Some("xoxb-t".into()),
                app_token: Some("xapp-t".into()),
                ..Default::default()
            },
        )
        .unwrap();
        (st, boss)
    }

    #[test]
    fn notify_only_channel_post_is_not_an_interactive_card() {
        let (st, boss) = connected_state();
        let rule = |ch: &str, notify_only| Rule {
            channel: ch.into(),
            events: vec!["approvals".into()],
            notify_only,
            ..Default::default()
        };
        update(&st, &boss, &SettingsBody { rules: Some(vec![rule("CNOTIFY", true)]), ..Default::default() }).unwrap();
        let card = json!({"text": "approve?", "blocks": [{"type": "actions", "elements": [
            {"type": "button", "action_id": "approve", "value": "approval:A1:0", "text": {"type": "plain_text", "text": "Approve"}}
        ]}]});
        publish(&st, "approval", "A1", "approvals", &Subject::default(), card.clone(), None);
        assert!(!posted_to_any_channel(&st, "approval", "A1"), "only a button-less notify-only post exists");

        update(
            &st,
            &boss,
            &SettingsBody { rules: Some(vec![rule("CNOTIFY", true), rule("CDECIDE", false)]), ..Default::default() },
        )
        .unwrap();
        publish(&st, "approval", "A2", "approvals", &Subject::default(), card, None);
        assert!(posted_to_any_channel(&st, "approval", "A2"), "the deciding channel got buttons");
    }

    #[test]
    fn rejected_settings_update_writes_nothing() {
        crate::secrets::init_for_test();
        let st = State::for_test();
        st.store.create_user("boss", "x", "admin", 0).unwrap();
        let boss = Principal::for_test(&st, "boss", "admin", false);
        let before = view(&st, &boss).unwrap();
        let r = update(
            &st,
            &boss,
            &SettingsBody {
                mode: Some("socket".into()),
                bot_token: Some("xoxb-partial".into()),
                app_token: Some("xapp-partial".into()),
                web_url: Some("https://virca.example".into()),
                agent_view: Some(true),
                app_home_decide_max: Some("bogus".into()),
                ..Default::default()
            },
        );
        assert_eq!(r.unwrap_err().0, StatusCode::BAD_REQUEST);
        assert!(bot_token(&st).is_none() && app_token(&st).is_none(), "a 400 must not store tokens");
        assert_eq!(view(&st, &boss).unwrap(), before, "a 400 must leave settings untouched");

        let bad_url = update(
            &st,
            &boss,
            &SettingsBody {
                mode: Some("socket".into()),
                bot_token: Some("xoxb-partial".into()),
                app_token: Some("xapp-partial".into()),
                agent_view: Some(true),
                web_url: Some("javascript:alert(1)".into()),
                ..Default::default()
            },
        );
        assert_eq!(bad_url.unwrap_err().0, StatusCode::BAD_REQUEST);
        assert!(bot_token(&st).is_none() && app_token(&st).is_none(), "a bad web URL must not store tokens");
        assert_eq!(view(&st, &boss).unwrap(), before, "a bad web URL must leave settings untouched");
    }

    #[tokio::test]
    async fn notify_only_strips_buttons_and_channel_policy_scopes_by_subject_and_trust_ceiling() {
        let st = Arc::new(State::for_test());
        st.store.create_user("boss", "h", "admin", 1).unwrap();
        st.store.create_user("op", "h", "operator", 1).unwrap();
        st.store.create_user("sup", "h", "supervisor", 1).unwrap();
        let boss = Principal::for_test(&st, "boss", "admin", false);
        let op = Principal::for_test(&st, "op", "operator", false);
        st.store.set_setting(BOT_TOKEN, "x", "boss", 1).unwrap();
        st.store.set_setting(SIGNING_SECRET, "y", "boss", 1).unwrap();
        st.store.set_setting(WEB_URL, "https://virca.example", "boss", 1).unwrap();

        // Reject invalid web_url scheme.
        let bad_url =
            update(&st, &boss, &SettingsBody { web_url: Some("javascript:alert(1)".into()), ..Default::default() })
                .unwrap_err();
        assert_eq!(bad_url.0, StatusCode::BAD_REQUEST);

        // Link sup to USUP.
        let code = new_link_code(&st, "sup").unwrap()["code"].as_str().unwrap().to_string();
        assert_eq!(redeem(&st, &code, "USUP").unwrap(), "sup");
        // Link code is single-use.
        assert!(redeem(&st, &code, "USUP").is_err());

        // Configure: CNOTIFY (notify_only), CMIX (dev rule warning + prod rule minor ceiling).
        let rs = vec![
            Rule {
                channel: "CNOTIFY".into(),
                events: vec!["approvals".into(), "proposals".into()],
                notify_only: true,
                ..Default::default()
            },
            Rule {
                channel: "CMIX".into(),
                groups: vec!["dev".into()],
                events: vec!["approvals".into()],
                decide_max: Some("major".into()),
                ..Default::default()
            },
            Rule {
                channel: "CMIX".into(),
                groups: vec!["prod".into()],
                events: vec!["approvals".into()],
                decide_max: Some("minor".into()),
                ..Default::default()
            },
        ];
        update(&st, &boss, &SettingsBody { rules: Some(rs), ..Default::default() }).unwrap();

        // Publish an approval in group `prod` (warning): CNOTIFY gets no decision buttons (only Open in VIRCA).
        crate::groups::create(
            &st,
            &boss,
            &crate::groups::GroupBody {
                name: "prod".into(),
                os: "linux".into(),
                description: "prod".into(),
                tags: vec![],
            },
        )
        .unwrap();
        let h = virca_proto::msg::Hello {
            virca_id: "h-prod".into(),
            version: "0.1".into(),
            hostname: "prod-1".into(),
            os_type: "linux".into(),
            os_name: "linux".into(),
            os_version: "1".into(),
            os_arch: "x86_64".into(),
            action_group: "prod".into(),
            tags: vec![],
            fingerprint: "fp1".into(),
            cores: 2,
            heartbeat_interval_sec: 5,
            started_ms: 0,
            run_user: String::new(),
        };
        st.store.upsert_hello(&h, "accepted", 1).unwrap();
        let yaml = "act_fn:\n  description: \"Act\"\n  type: shell\n  severity: warning\n  command: \"echo ok\"\n";
        let ff = crate::content::save_function_file(&st, "actf", "linux", yaml, "boss", "").unwrap();
        st.store.set_function_state("actf", "linux", ff.version, &["draft"], "approved", "boss", "", 1).unwrap();
        st.store.deploy("prod", "actf", "linux", ff.version, "boss", 1).unwrap();
        let bsrc = "/**\n * @name = act_book\n * @description = Act\n */\nimport actf;\nACTION \"Act\" { STEP \"s\" { act_fn(); ok(\"ok\"); } }\n";
        crate::content::save_script(&st, "book", "act_book", bsrc, "boss").unwrap();
        let book = st.store.book("book", "act_book", None).unwrap().unwrap();
        let sev = crate::content::live_book_severity(&st, &book, Some(("prod", "linux")));
        let aid = crate::approval::request(&st, &op, "book", &book, sev, "h-prod", &BTreeMap::new(), "go").unwrap()
            ["approval_id"]
            .as_str()
            .unwrap()
            .to_string();

        let rows = outbox(&st);
        let notify_msg = rows.iter().find(|r| r.0 == "upsert" && r.1 == "CNOTIFY").expect("CNOTIFY upsert");
        assert!(!notify_msg.2.contains("\"action_id\""), "notify_only must strip decision buttons: {}", notify_msg.2);
        assert!(notify_msg.2.contains("Open in VIRCA"));

        // CMIX has dev(major) and prod(minor); prod warning approval must be blocked by prod rule's minor ceiling
        // for BOTH approve and Mark familiar (trust).
        let err_app = act(&st, "USUP", "CMIX", "approve", &format!("approval:{aid}:0"), "").await.unwrap_err();
        assert!(err_app.contains("decides up to minor"), "{err_app}");
        let err_trust = act(&st, "USUP", "CMIX", "trust", &format!("trust:{aid}"), "").await.unwrap_err();
        assert!(err_trust.contains("decides up to minor"), "{err_trust}");
        let err_notify = act(&st, "USUP", "CNOTIFY", "approve", &format!("approval:{aid}:0"), "").await.unwrap_err();
        assert!(err_notify.contains("only notifies"), "{err_notify}");

        // invite_user proposal omits Apply button even on deciding channels.
        update(
            &st,
            &boss,
            &SettingsBody {
                rules: Some(vec![Rule {
                    channel: "CDEC".into(),
                    events: vec!["proposals".into()],
                    ..Default::default()
                }]),
                ..Default::default()
            },
        )
        .unwrap();
        let setup_p = Principal::for_test(&st, "mcp:ai_setup", "ai-setup", true);
        let pr = crate::proposals::propose(
            &st,
            &setup_p,
            &crate::proposals::ProposeBody {
                kind: "invite_user".into(),
                payload: json!({"username": "newop", "roles": "operator"}),
                reason: "onboarding".into(),
            },
        )
        .unwrap();
        assert!(pr["id"].as_i64().is_some() || pr["proposal_id"].as_i64().is_some());
        let prop_msg = outbox(&st).into_iter().rev().find(|r| r.0 == "upsert" && r.1 == "CDEC").expect("CDEC proposal");
        assert!(!prop_msg.2.contains("\"Apply\""), "invite_user must omit Apply button: {}", prop_msg.2);
    }
}
