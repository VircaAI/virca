// SPDX-License-Identifier: AGPL-3.0-only

//! Notifications: events that happen in VIRCA go where rules send them.
//!
//! Rules (`notify.manage`, shared by everyone) and personal subscriptions (`notify.self`) pick events by kind,
//! level and attributes (group, host tags, book, book labels, requester, origin), with include and
//! exclude filters. Trial work (book labels `test` / `experimental`, or `@notify = mine`) goes only
//! to the people it concerns unless a rule asks for it. Silences mute a scope for a while;
//! approval requests and security events cannot be muted. Deliveries go through a table that a
//! background task sends (Slack via the chat outbox, mail via SMTP, webhooks), or into each
//! principal's MCP feed. Nothing here depends on whether a principal is a person or an AI token:
//! permissions decide. Secret values are refused over MCP because MCP traffic is logged by clients.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use axum::extract::{Path, Query, State as AxState};
use axum::http::StatusCode;
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use virca_proto::now_ms;

use crate::api::{err, ApiResult, Auth};
use crate::api_ops::Principal;
use crate::perms::Perms;
use crate::registry::State;

const RULES: &str = "notify.rules";
const WEBHOOKS: &str = "notify.webhooks";
const SMTP_HOST: &str = "notify.smtp.host";
const SMTP_PORT: &str = "notify.smtp.port";
const SMTP_TLS: &str = "notify.smtp.tls";
const SMTP_USER: &str = "notify.smtp.user";
const SMTP_PASSWORD: &str = "notify.smtp.password";
const SMTP_FROM: &str = "notify.smtp.from";
const DEDUPE_MS: i64 = 10 * 60_000;
const KEEP_MS: i64 = 30 * 86_400_000;
const PREVIEW_MS: i64 = 7 * 86_400_000;
const MAX_TRIES: i64 = 5;
const MAX_RULES: usize = 100;
const MAX_SILENCE_HOURS: i64 = 168;
const EXPIRY_WARN_MS: i64 = 86_400_000;

pub const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS notify_event (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  ms          INTEGER NOT NULL,
  kind        TEXT NOT NULL,
  level       TEXT NOT NULL,
  title       TEXT NOT NULL,
  text        TEXT NOT NULL DEFAULT '',
  link        TEXT NOT NULL DEFAULT '',
  attrs       TEXT NOT NULL DEFAULT '{}',
  people      TEXT NOT NULL DEFAULT '[]',
  dedupe_key  TEXT NOT NULL DEFAULT '',
  count       INTEGER NOT NULL DEFAULT 1,
  last_ms     INTEGER NOT NULL DEFAULT 0,
  silenced    INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS notify_event_key ON notify_event (dedupe_key, ms);
CREATE INDEX IF NOT EXISTS notify_event_ms ON notify_event (ms);
CREATE INDEX IF NOT EXISTS notify_event_silenced ON notify_event (silenced);
CREATE TABLE IF NOT EXISTS notify_sub (
  principal   TEXT PRIMARY KEY,
  email       TEXT NOT NULL DEFAULT '',
  custom      INTEGER NOT NULL DEFAULT 0,
  body        TEXT NOT NULL DEFAULT '[]'
);
CREATE TABLE IF NOT EXISTS notify_silence (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  body        TEXT NOT NULL,
  reason      TEXT NOT NULL,
  created_by  TEXT NOT NULL,
  created_ms  INTEGER NOT NULL,
  until_ms    INTEGER NOT NULL,
  ended_ms    INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS notify_delivery (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  event_id    INTEGER NOT NULL,
  rule        TEXT NOT NULL DEFAULT '',
  kind        TEXT NOT NULL,
  target      TEXT NOT NULL,
  status      TEXT NOT NULL,   -- pending | digest | sent | failed
  tries       INTEGER NOT NULL DEFAULT 0,
  next_ms     INTEGER NOT NULL DEFAULT 0,
  error       TEXT NOT NULL DEFAULT '',
  ms          INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS notify_delivery_due ON notify_delivery (status, next_ms);
CREATE INDEX IF NOT EXISTS notify_delivery_event ON notify_delivery (event_id);
CREATE INDEX IF NOT EXISTS notify_delivery_target ON notify_delivery (target, kind, event_id);
CREATE TABLE IF NOT EXISTS config_history (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  key         TEXT NOT NULL,
  value       TEXT NOT NULL,
  by          TEXT NOT NULL,
  ms          INTEGER NOT NULL,
  note        TEXT NOT NULL DEFAULT ''
);
";

// ---- catalog ---------------------------------------------------------------------

/// (kind, default level, permission needed to receive, may be silenced, description)
pub const KINDS: &[(&str, &str, &str, bool, &str)] = &[
    ("run.failed", "warning", "view", true, "An ActionBook or ActionFlow run failed"),
    ("run.timeout", "warning", "view", true, "A run hit its time limit"),
    ("run.canceled", "info", "view", true, "A run was canceled"),
    ("run.recovered", "info", "view", true, "A run succeeded after the previous one failed"),
    ("run.succeeded", "info", "view", true, "A run succeeded"),
    (
        "schedule.failed",
        "warning",
        "view",
        true,
        "A schedule could not start its run (failed, overlap, missed, approval expired)",
    ),
    (
        "schedule.observation",
        "info",
        "view",
        true,
        "An AI schedule saw something new, worse or recovered, or finished without reporting what it saw",
    ),
    ("approval.requested", "info", "view", false, "A run waits for approval"),
    ("approval.decided", "info", "view", true, "A run approval was approved or rejected"),
    (
        "approval.canceled",
        "info",
        "view",
        false,
        "A pending run approval was canceled (its requester was disabled or revoked)",
    ),
    (
        "approval.stuck",
        "warning",
        "approvers.manage",
        false,
        "An approval step timed out and there is nobody to pass it to",
    ),
    ("deploy.requested", "info", "view", false, "A function deploy waits for a decision"),
    ("deploy.done", "info", "view", true, "A function was deployed"),
    ("deploy.rejected", "info", "view", true, "A deploy request was rejected"),
    ("book.version", "info", "view", true, "A new ActionBook or ActionFlow version was saved"),
    ("host.offline", "warning", "view", true, "A VGENT disconnected"),
    (
        "incident.opened",
        "warning",
        "incident.view",
        true,
        "A grouping rule's alerts reached the open level and made an incident",
    ),
    (
        "incident.resolved",
        "info",
        "incident.view",
        true,
        "An incident was closed: by a person, by a check that found it resolved, or by its sender's resolved events",
    ),
    ("incident.reopened", "warning", "incident.view", true, "A resolved incident was opened again"),
    (
        "incident.handled",
        "info",
        "incident.view",
        true,
        "A rule's ActionFlow or the AI agent reported on an incident (progress, result or failure)",
    ),
    (
        "incident.pipeline",
        "warning",
        "incident.view",
        true,
        "The incident pipeline stalled, filled up or got dead events, or recovered from it",
    ),
    ("host.online", "info", "view", true, "A VGENT connected again"),
    ("host.new", "info", "host.accept", true, "A new host registered"),
    ("security.locked", "critical", "users.manage", false, "An account was locked after failed logins"),
    ("security.roles", "warning", "users.manage", false, "A user's or token's roles changed"),
    ("account.expiring", "info", "users.manage", true, "A temporary account or token ends within a day"),
    ("proposal.created", "info", "view", true, "A settings change was proposed"),
    ("notify.changed", "warning", "settings.manage", false, "Notification rules, connections or silences changed"),
    ("notify.test", "info", "view", true, "A test notification"),
];

const LEVELS: &[&str] = &["info", "warning", "critical"];
const DESTS: &[&str] = &["slack", "slack_dm", "email", "webhook", "mcp"];
const ORIGINS: &[&str] = &["manual", "schedule", "flow", "mcp"];

fn meta(kind: &str) -> Option<&'static (&'static str, &'static str, &'static str, bool, &'static str)> {
    KINDS.iter().find(|k| k.0 == kind)
}

fn rank(level: &str) -> usize {
    LEVELS.iter().position(|l| *l == level).unwrap_or(0)
}

fn kind_matches(pattern: &str, kind: &str) -> bool {
    let p = pattern.trim();
    p == "*" || p == kind || p.strip_suffix(".*").is_some_and(|pre| kind.split('.').next() == Some(pre))
}

/// `*` matches any run of characters.
fn glob(pattern: &str, v: &str) -> bool {
    let parts: Vec<&str> = pattern.split('*').collect();
    if parts.len() == 1 {
        return pattern == v;
    }
    let mut rest = v;
    for (i, part) in parts.iter().enumerate() {
        if part.is_empty() {
            continue;
        }
        if i == 0 {
            match rest.strip_prefix(part) {
                Some(r) => rest = r,
                None => return false,
            }
        } else if i == parts.len() - 1 {
            return rest.ends_with(part);
        } else {
            match rest.find(part) {
                Some(at) => rest = &rest[at + part.len()..],
                None => return false,
            }
        }
    }
    true
}

// ---- events ----------------------------------------------------------------------

/// What an event is about, for rules to pick.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Attrs {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hosts: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub book: String,
    #[serde(default)]
    pub version: i64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub labels: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub requester: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub origin: String,
    #[serde(default)]
    pub trial: bool,
    /// Incidents: names of the response rules that ran.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<String>,
    /// Incidents: alert sources.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<String>,
    /// Incidents: the highest alert severity.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub severity: String,
    /// Incidents: alert labels as `key=value` (book labels stay in `labels`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alert_labels: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct Event {
    pub kind: String,
    /// Empty: the kind's default level.
    pub level: String,
    pub title: String,
    pub text: String,
    /// Web UI path after `#`.
    pub link: String,
    pub attrs: Attrs,
    /// Principals the event concerns (requester, deciders), as recorded (`kim`, `mcp:ai_ops`).
    pub people: Vec<String>,
    /// Same key within ten minutes: counted, not sent again. Empty: kind + book + hosts + requester.
    pub key: String,
    /// True when an interactive Slack channel card was already queued/posted for this request (`O4`).
    pub chat_card_posted: bool,
    /// Destinations named by the source itself (a response rule's `notify.to`), next to what the rules pick.
    pub to: Vec<Dest>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Filter {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    /// Book or flow names; `*` patterns.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub books: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub labels: Vec<String>,
    /// Requesters; `*` patterns (`mcp:*`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub requesters: Vec<String>,
    /// manual | schedule | flow | mcp
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub origins: Vec<String>,
    /// Response rule names that ran on an incident; `*` patterns.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<String>,
    /// Alert sources of an incident.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<String>,
    /// Alert labels as `key=value`; `*` patterns (`env=prod*`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alert_labels: Vec<String>,
}

impl Filter {
    fn is_empty(&self) -> bool {
        self == &Filter::default()
    }

    /// Per dimension: did a listed value hit? None when the dimension is empty.
    fn dims(&self, a: &Attrs) -> [Option<bool>; 9] {
        let any = |list: &[String], vals: &[String]| -> Option<bool> {
            (!list.is_empty()).then(|| list.iter().any(|x| vals.contains(x)))
        };
        let pat = |list: &[String], v: &str| -> Option<bool> {
            (!list.is_empty()).then(|| !v.is_empty() && list.iter().any(|x| glob(x, v)))
        };
        let pats = |list: &[String], vals: &[String]| -> Option<bool> {
            (!list.is_empty()).then(|| list.iter().any(|x| vals.iter().any(|v| glob(x, v))))
        };
        [
            any(&self.groups, &a.groups),
            any(&self.tags, &a.tags),
            pat(&self.books, &a.book),
            any(&self.labels, &a.labels),
            pat(&self.requesters, &a.requester),
            (!self.origins.is_empty()).then(|| self.origins.contains(&a.origin)),
            pats(&self.rules, &a.rules),
            any(&self.sources, &a.sources),
            pats(&self.alert_labels, &a.alert_labels),
        ]
    }

    /// Include: every listed dimension hits.
    fn includes(&self, a: &Attrs) -> bool {
        self.dims(a).iter().all(|d| d.unwrap_or(true))
    }

    /// Exclude: any listed dimension hits.
    fn excludes(&self, a: &Attrs) -> bool {
        self.dims(a).iter().any(|d| d.unwrap_or(false))
    }

    fn clean(&mut self) -> Result<(), String> {
        for v in [
            &mut self.groups,
            &mut self.tags,
            &mut self.books,
            &mut self.labels,
            &mut self.requesters,
            &mut self.origins,
            &mut self.rules,
            &mut self.sources,
            &mut self.alert_labels,
        ] {
            *v = v.iter().map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect();
            v.sort();
            v.dedup();
        }
        if let Some(o) = self.origins.iter().find(|o| !ORIGINS.contains(&o.as_str())) {
            return Err(format!("unknown origin {o}; use {}", ORIGINS.join(", ")));
        }
        if let Some(l) =
            self.alert_labels.iter().find(|l| !l.split_once('=').is_some_and(|(k, _)| !k.trim().is_empty()))
        {
            return Err(format!("alert label {l}: use key=value"));
        }
        Ok(())
    }
}

// ---- rules -----------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Dest {
    /// slack | slack_dm | email | webhook | mcp
    pub kind: String,
    /// Channel id, principal, mail address or webhook name.
    pub target: String,
}

fn yes() -> bool {
    true
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Rule {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Kinds or patterns (`run.*`, `*`).
    #[serde(default)]
    pub events: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_level: Option<String>,
    #[serde(default, skip_serializing_if = "Filter::is_empty")]
    pub include: Filter,
    #[serde(default, skip_serializing_if = "Filter::is_empty")]
    pub exclude: Filter,
    /// Trial work (test labels, `@notify = mine`) too.
    #[serde(default)]
    pub include_trial: bool,
    #[serde(default)]
    pub to: Vec<Dest>,
    /// "" (at once) | minute | 10min | hour | day
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub digest: String,
    /// Local hour a daily summary goes out (default 9).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest_hour: Option<u32>,
    /// Principal who last saved this rule, used to bound wildcard (`*`) patterns.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub author: String,
}

fn level_ok(min: &Option<String>, level: &str) -> bool {
    min.as_deref().is_none_or(|m| rank(level) >= rank(m))
}

fn rule_matches(r: &Rule, kind: &str, level: &str, a: &Attrs) -> bool {
    r.enabled
        && r.events.iter().any(|p| kind_matches(p, kind))
        && level_ok(&r.min_level, level)
        && (r.include_trial || !a.trial)
        && r.include.includes(a)
        && !r.exclude.excludes(a)
}

pub fn rules(s: &State) -> Vec<Rule> {
    setting(s, RULES).and_then(|v| serde_json::from_str(&v).ok()).unwrap_or_default()
}

fn setting(s: &State, k: &str) -> Option<String> {
    s.store.setting(k).ok().flatten().filter(|v| !v.is_empty())
}

fn bad(m: impl Into<String>) -> crate::api::ApiError {
    err(StatusCode::BAD_REQUEST, m)
}

/// A user row, or an unrevoked token, with this name. Incident rules and the incident processor use
/// this existence check; notification rule edits use `live_perms` for new targets.
pub(crate) fn principal_exists(s: &State, who: &str) -> bool {
    match who.strip_prefix("mcp:") {
        Some(t) => s.store.mcp_tokens().map(|v| v.iter().any(|x| x.name == t && !x.is_revoked_flag())).unwrap_or(false),
        None => s.store.user(who).ok().flatten().is_some(),
    }
}

/// The permissions of `who` (a user name or `mcp:<token>`) while it can act at `now`: a live user,
/// or a live token whose owner, for a personal token, is live. `None` when it cannot act.
fn live_perms(s: &State, who: &str, now: i64) -> Option<Perms> {
    let roles = match who.strip_prefix("mcp:") {
        Some(t) => s.store.mcp_tokens().ok()?.into_iter().find(|x| x.name == t && s.store.token_live(x, now))?.role,
        None => s.store.user(who).ok().flatten().filter(|u| u.live(now))?.role,
    };
    Some(s.store.perms_of(&roles))
}

/// A user row, or a token row even if revoked: enough to restore a remembered rule.
fn principal_known(s: &State, who: &str) -> bool {
    match who.strip_prefix("mcp:") {
        Some(t) => s.store.mcp_tokens().map(|v| v.iter().any(|x| x.name == t)).unwrap_or(false),
        None => s.store.user(who).ok().flatten().is_some(),
    }
}

fn check_events_with_self(p: &Perms, events: &mut Vec<String>, allow_self_expiring: bool) -> ApiResult<()> {
    *events = events.iter().map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect();
    if events.is_empty() {
        return Err(bad("choose the events"));
    }
    let can_see = |k: &(&str, &str, &str, bool, &str)| p.has(k.2) || (allow_self_expiring && k.0 == "account.expiring");
    for e in events.iter() {
        let hits: Vec<_> = KINDS.iter().filter(|k| kind_matches(e, k.0)).collect();
        if hits.is_empty() {
            return Err(bad(format!("unknown event {e}")));
        }
        // A rule never sends what its author could not see; patterns cover only what they may see.
        if !e.contains('*') {
            if let Some(k) = hits.iter().find(|k| !can_see(k)) {
                return Err(err(StatusCode::FORBIDDEN, format!("{} needs {} to receive", k.0, k.2)));
            }
        } else if !hits.iter().any(|k| can_see(k)) {
            let k = hits[0];
            return Err(err(StatusCode::FORBIDDEN, format!("{e} needs {} to receive", k.2)));
        }
    }
    Ok(())
}

fn check_events(p: &Principal, events: &mut Vec<String>) -> ApiResult<()> {
    check_events_with_self(&p.perms, events, false)
}

fn check_rule(s: &State, p: &Principal, r: &Rule, mode: DestMode<'_>) -> ApiResult<Rule> {
    let mut r = r.clone();
    r.author = p.who();
    r.name = r.name.trim().to_string();
    r.id = r.id.trim().to_string();
    if r.id.is_empty() {
        r.id = crate::auth::token(4).to_ascii_lowercase();
    }
    if !r.id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
        return Err(bad("rule id: letters, digits, - and _"));
    }
    check_events(p, &mut r.events)?;
    if let Some(m) = r.min_level.as_deref().map(str::trim).filter(|m| !m.is_empty()) {
        if !LEVELS.contains(&m) {
            return Err(bad(format!("level is one of {}", LEVELS.join(", "))));
        }
        r.min_level = Some(m.to_string());
    } else {
        r.min_level = None;
    }
    r.include.clean().map_err(bad)?;
    r.exclude.clean().map_err(bad)?;
    if !["", "minute", "10min", "hour", "day"].contains(&r.digest.as_str()) {
        return Err(bad("send is each event (empty), minute, 10min, hour or day"));
    }
    if r.digest_hour.is_some_and(|h| h > 23) {
        return Err(bad("digest_hour is 0 to 23"));
    }
    if r.digest != "day" {
        r.digest_hour = None;
    }
    if r.to.is_empty() {
        return Err(bad(format!("{}: choose where it goes", if r.name.is_empty() { &r.id } else { &r.name })));
    }
    check_dests_with(s, &mut r.to, mode)?;
    Ok(r)
}

/// How principal destinations (`slack_dm`, `mcp`, and `email` naming a user) are checked.
#[derive(Clone, Copy)]
enum DestMode<'a> {
    /// The principal exists (response rules and the incident processor).
    IncidentExists,
    /// A notification rule edit: destinations equal to ones the stored rule already had (each used
    /// at most once) are kept as they are; every other principal must be live at `now`.
    Edit { previous: &'a [Dest], now: i64 },
    /// Restoring server-side history: the principal still has a user or token row, even if inactive.
    Restore,
}

/// Destinations exist and are well formed (trims them).
pub(crate) fn check_dests(s: &State, to: &mut [Dest]) -> ApiResult<()> {
    check_dests_with(s, to, DestMode::IncidentExists)
}

fn check_dests_with(s: &State, to: &mut [Dest], mode: DestMode<'_>) -> ApiResult<()> {
    let hooks = webhooks(s);
    let mut kept: Vec<(String, String)> = match mode {
        DestMode::Edit { previous, .. } => {
            previous.iter().map(|d| (d.kind.trim().to_string(), d.target.trim().to_string())).collect()
        }
        _ => Vec::new(),
    };
    let mut check_principal = |d: &Dest| -> ApiResult<()> {
        let k = d.kind.as_str();
        if d.target.is_empty() {
            return Err(bad(format!("{k}: choose a user or token")));
        }
        let missing = || {
            if k == "email" {
                bad(format!("email: a mail address or a user, not {}", d.target))
            } else {
                bad(format!("{k}: no user or token {}", d.target))
            }
        };
        match mode {
            DestMode::IncidentExists => principal_exists(s, &d.target).then_some(()).ok_or_else(missing),
            DestMode::Restore => principal_known(s, &d.target).then_some(()).ok_or_else(missing),
            DestMode::Edit { now, .. } => {
                if let Some(i) = kept.iter().position(|(pk, pt)| pk == k && pt == &d.target) {
                    kept.swap_remove(i);
                    Ok(())
                } else if live_perms(s, &d.target, now).is_some() {
                    Ok(())
                } else if principal_known(s, &d.target) {
                    Err(bad(format!(
                        "{k}: {} is inactive (disabled, expired, revoked, or its owner is inactive)",
                        d.target
                    )))
                } else {
                    Err(missing())
                }
            }
        }
    };
    for d in to.iter_mut() {
        d.kind = d.kind.trim().to_string();
        d.target = d.target.trim().to_string();
        match d.kind.as_str() {
            "slack" => {
                if d.target.is_empty() || !d.target.chars().all(|c| c.is_ascii_alphanumeric()) {
                    return Err(bad("slack: a channel id such as C0123ABCD"));
                }
            }
            "slack_dm" | "mcp" => check_principal(d)?,
            "email" => {
                if !d.target.contains('@') {
                    check_principal(d)?;
                }
            }
            "webhook" => {
                if !hooks.iter().any(|h| h.name == d.target) {
                    return Err(bad(format!("webhook: no webhook named {}", d.target)));
                }
            }
            k => return Err(bad(format!("unknown destination {k}; use {}", DESTS.join(", ")))),
        }
    }
    Ok(())
}

fn history_add(s: &State, key: &str, value: &str, by: &str, note: &str) {
    let db = s.store.db.lock().unwrap();
    let _ = db.execute(
        "INSERT INTO config_history (key, value, by, ms, note) VALUES (?1,?2,?3,?4,?5)",
        rusqlite::params![key, value, by, now_ms(), note],
    );
}

pub fn history(s: &State, key: &str) -> anyhow::Result<Vec<Value>> {
    let db = s.store.db.lock().unwrap();
    let mut st = db.prepare(
        "SELECT id, key, value, by, ms, note FROM config_history WHERE (?1='' OR key=?1) ORDER BY id DESC LIMIT 100",
    )?;
    let v = st
        .query_map([key], |r| {
            Ok(json!({
                "id": r.get::<_, i64>(0)?, "key": r.get::<_, String>(1)?,
                "value": serde_json::from_str::<Value>(&r.get::<_, String>(2)?).unwrap_or(Value::Null),
                "by": r.get::<_, String>(3)?, "ms": r.get::<_, i64>(4)?, "note": r.get::<_, String>(5)?,
            }))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(v)
}

fn history_entry(s: &State, id: i64) -> Option<(String, Value)> {
    let db = s.store.db.lock().unwrap();
    db.query_row("SELECT key, value FROM config_history WHERE id=?1", [id], |r| {
        Ok((r.get::<_, String>(0)?, serde_json::from_str(&r.get::<_, String>(1)?).unwrap_or(Value::Null)))
    })
    .ok()
}

fn perm_holders(s: &State, perm: &str) -> Vec<String> {
    let now = now_ms();
    s.store
        .users()
        .unwrap_or_default()
        .into_iter()
        .filter(|u| u.live(now) && s.store.perms_of(&u.role).has(perm))
        .map(|u| u.username)
        .collect()
}

/// Tells settings managers about a notification change. `audit`: false when the change is a
/// setting write, which the store already audits with its old and new value.
fn changed(s: &State, p: &Principal, what: &str, audit: bool) {
    let actor = p.who();
    if audit {
        s.store.audit(&actor, "notify.change", what, "", now_ms());
    }
    emit(
        s,
        Event {
            kind: "notify.changed".into(),
            title: format!("Notifications changed by {actor}: {what}"),
            link: "settings/notifications".into(),
            attrs: Attrs { requester: actor.clone(), ..Default::default() },
            people: perm_holders(s, "settings.manage"),
            key: format!("notify.changed:{actor}:{what}"),
            ..Default::default()
        },
    );
}

/// Serializes rule writes so each one validates against the rules it replaces.
static RULES_WRITE: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn rules_write() -> std::sync::MutexGuard<'static, ()> {
    RULES_WRITE.lock().unwrap_or_else(|e| e.into_inner())
}

/// The stored rule with this (trimmed, nonempty) id.
fn stored_rule<'a>(current: &'a [Rule], id: &str) -> Option<&'a Rule> {
    let id = id.trim();
    (!id.is_empty()).then(|| current.iter().find(|x| x.id.trim() == id)).flatten()
}

/// The destinations of the stored rule with the same id: an edit keeps these without rechecking.
fn previous_dests<'a>(current: &'a [Rule], id: &str) -> &'a [Dest] {
    stored_rule(current, id).map(|x| x.to.as_slice()).unwrap_or(&[])
}

/// Gives a checked rule (authored by the caller) back to its stored author when it equals its stored
/// version apart from `author` and that author can still act, manage rules, and receive what the
/// rule's events name, as `check_events` requires. `emit` sends only what the author receives, so
/// save and preview both decide the author here. Returns the kept author's permissions; `None`
/// leaves the caller as the author.
fn resolve_rule_author(s: &State, current: &[Rule], r: &mut Rule, now: i64) -> Option<Perms> {
    let old = stored_rule(current, &r.id).filter(|old| Rule { author: old.author.clone(), ..r.clone() } == **old)?;
    let perms = live_perms(s, &old.author, now)
        .filter(|a| a.has("notify.manage") && check_events_with_self(a, &mut r.events.clone(), false).is_ok())?;
    r.author = old.author.clone();
    Some(perms)
}

#[derive(Clone, Copy, PartialEq)]
enum SaveMode {
    Edit,
    Restore,
}

/// Validates and stores `v` in place of `current` (the stored rules read once by the caller). Each
/// rule's author comes from `resolve_rule_author`.
fn save_rules_inner(
    s: &State,
    p: &Principal,
    v: &[Rule],
    note: &str,
    current: &[Rule],
    mode: SaveMode,
) -> ApiResult<Value> {
    p.need("notify.manage")?;
    if v.len() > MAX_RULES {
        return Err(bad(format!("at most {MAX_RULES} rules")));
    }
    let now = now_ms();
    let mut out: Vec<Rule> = Vec::new();
    for r in v {
        let dm = match mode {
            SaveMode::Edit => DestMode::Edit { previous: previous_dests(current, &r.id), now },
            SaveMode::Restore => DestMode::Restore,
        };
        let mut r = check_rule(s, p, r, dm)?;
        if out.iter().any(|x| x.id == r.id) {
            return Err(bad(format!("two rules with id {}", r.id)));
        }
        resolve_rule_author(s, current, &mut r, now);
        out.push(r);
    }
    let value = serde_json::to_string(&out).unwrap_or_default();
    s.store.set_setting(RULES, &value, &p.who(), now_ms())?;
    history_add(s, RULES, &value, &p.who(), note);
    changed(s, p, &format!("{} rules", out.len()), false);
    Ok(json!({ "rules": out }))
}

/// Replaces the rules.
pub fn set_rules(s: &State, p: &Principal, v: &[Rule], note: &str) -> ApiResult<Value> {
    p.need("notify.manage")?;
    let _w = rules_write();
    let current = rules(s);
    save_rules_inner(s, p, v, note, &current, SaveMode::Edit)
}

/// The stored rule `put_rule` replaces with `r`: the one with its id, or with its name when the id is
/// empty.
fn put_target(current: &[Rule], r: &Rule) -> Option<usize> {
    let (id, name) = (r.id.trim(), r.name.trim());
    current.iter().position(|x| {
        (!id.is_empty() && x.id.trim() == id) || (id.is_empty() && !name.is_empty() && x.name.trim() == name)
    })
}

/// Adds or replaces one rule (by id, or by name when the id is empty).
pub fn put_rule(s: &State, p: &Principal, r: &Rule) -> ApiResult<Value> {
    p.need("notify.manage")?;
    let _w = rules_write();
    let current = rules(s);
    let mut all = current.clone();
    let at = put_target(&current, r);
    let mut r = r.clone();
    match at {
        Some(i) => {
            r.id = all[i].id.clone();
            all[i] = r.clone();
        }
        None => all.push(r.clone()),
    }
    let note = format!("put {}", if r.name.is_empty() { &r.id } else { &r.name });
    let res = save_rules_inner(s, p, &all, &note, &current, SaveMode::Edit)?;
    let saved = res["rules"].as_array().and_then(|v| v.get(at.unwrap_or(v.len() - 1)).cloned()).unwrap_or(Value::Null);
    Ok(json!({ "rule": saved, "rules": res["rules"] }))
}

/// Removes one rule. The rest are saved as they were, so an inactive target in another rule never
/// blocks the removal.
pub fn delete_rule(s: &State, p: &Principal, id: &str) -> ApiResult<Value> {
    p.need("notify.manage")?;
    let _w = rules_write();
    let current = rules(s);
    let mut all = current.clone();
    let n = all.len();
    all.retain(|x| x.id != id);
    if all.len() == n {
        return Err(err(StatusCode::NOT_FOUND, format!("no rule {id}")));
    }
    save_rules_inner(s, p, &all, &format!("delete {id}"), &current, SaveMode::Edit)
}

/// Restores a remembered value (notification rules).
pub fn revert(s: &State, p: &Principal, id: i64) -> ApiResult<Value> {
    let (key, value) = history_entry(s, id).ok_or_else(|| err(StatusCode::NOT_FOUND, "no such history entry"))?;
    match key.as_str() {
        RULES => {
            p.need("notify.manage")?;
            let v: Vec<Rule> = serde_json::from_value(value).map_err(|e| bad(e.to_string()))?;
            let _w = rules_write();
            let current = rules(s);
            save_rules_inner(s, p, &v, &format!("revert to #{id}"), &current, SaveMode::Restore)
        }
        k => Err(bad(format!("{k} has no versions to revert to"))),
    }
}

// ---- connections -----------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Webhook {
    pub name: String,
    pub url: String,
    /// Sealed HMAC key; empty = unsigned.
    #[serde(default)]
    pub secret: String,
}

fn webhooks(s: &State) -> Vec<Webhook> {
    setting(s, WEBHOOKS).and_then(|v| serde_json::from_str(&v).ok()).unwrap_or_default()
}

fn smtp(s: &State) -> crate::smtp::Config {
    crate::smtp::Config {
        host: setting(s, SMTP_HOST).unwrap_or_default(),
        port: setting(s, SMTP_PORT).and_then(|v| v.parse().ok()).unwrap_or(0),
        tls: setting(s, SMTP_TLS).unwrap_or_else(|| "starttls".into()),
        user: setting(s, SMTP_USER).unwrap_or_default(),
        password: setting(s, SMTP_PASSWORD).and_then(|v| crate::secrets::open(&v).ok()).unwrap_or_default(),
        from: setting(s, SMTP_FROM).unwrap_or_default(),
    }
}

pub(crate) fn mail_ready(s: &State) -> bool {
    setting(s, SMTP_HOST).is_some() && setting(s, SMTP_FROM).is_some()
}

/// The URL with its path and query hidden: scheme and host only.
fn masked(url: &str) -> String {
    match url.split_once("://") {
        Some((sch, rest)) => {
            let host = rest.split(['/', '?']).next().unwrap_or("");
            let more = rest.len() > host.len();
            format!("{sch}://{host}{}", if more { "/…" } else { "" })
        }
        None => "…".into(),
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct SmtpBody {
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub tls: Option<String>,
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub from: Option<String>,
    #[serde(default)]
    pub remove_password: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct WebhookBody {
    pub name: String,
    /// Omitted: keep the current URL of the webhook with this name.
    #[serde(default)]
    pub url: Option<String>,
    /// Omitted: keep the current key.
    #[serde(default)]
    pub secret: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ConnBody {
    #[serde(default)]
    pub smtp: Option<SmtpBody>,
    /// Replaces the webhook list.
    #[serde(default)]
    pub webhooks: Option<Vec<WebhookBody>>,
}

const SECRET_OVER_MCP: &str = "Secret values are not taken over MCP (MCP clients log what they send). Enter it in VIRCA on the web: Settings -> Notifications.";

/// A model-driven change may not move a stored secret somewhere else or drop it: the SMTP server,
/// port, TLS mode or user stay while a password is stored, and every webhook with a signing key
/// stays in the list at its URL. Otherwise the stored password or signed payloads go to whoever
/// the model names.
fn redirects_no_secret(s: &State, b: &ConnBody) -> ApiResult<()> {
    let refuse = || Err(err(StatusCode::FORBIDDEN, SECRET_OVER_MCP));
    if let Some(m) = &b.smtp {
        if setting(s, SMTP_PASSWORD).is_some() {
            let cur = smtp(s);
            let differs = |new: &Option<String>, old: &str| new.as_deref().is_some_and(|v| v.trim() != old);
            if differs(&m.host, &cur.host)
                || differs(&m.tls, &cur.tls)
                || differs(&m.user, &cur.user)
                || m.port.is_some_and(|v| v != cur.port)
            {
                return refuse();
            }
        }
    }
    if let Some(list) = &b.webhooks {
        for old in webhooks(s).iter().filter(|w| !w.secret.is_empty()) {
            match list.iter().find(|w| w.name.trim() == old.name) {
                None => return refuse(),
                Some(w) if w.url.as_deref().map(str::trim).is_some_and(|u| !u.is_empty() && u != old.url) => {
                    return refuse()
                }
                Some(_) => {}
            }
        }
    }
    Ok(())
}

/// Serializes connection changes: the stored-secret check and the writes it allows happen as one
/// step, so a credential stored by a concurrent change cannot slip in between them.
/// `set_connection` is the only writer of these settings.
static CONNECTIONS: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub fn set_connection(s: &State, p: &Principal, b: &ConnBody) -> ApiResult<Value> {
    p.need("notify.connect")?;
    if let Some(list) = &b.webhooks {
        let mut seen = std::collections::HashSet::new();
        if let Some(w) = list.iter().find(|w| !seen.insert(w.name.trim())) {
            return Err(bad(format!("duplicate webhook name: {}", w.name.trim())));
        }
    }
    let _serial = CONNECTIONS.lock().unwrap_or_else(|e| e.into_inner());
    if p.model_driven()
        && (b.smtp.as_ref().is_some_and(|m| m.password.is_some() || m.remove_password)
            || b.webhooks.as_ref().is_some_and(|v| v.iter().any(|w| w.secret.is_some())))
    {
        return Err(err(StatusCode::FORBIDDEN, SECRET_OVER_MCP));
    }
    if p.model_driven() {
        redirects_no_secret(s, b)?;
    }
    let now = now_ms();
    let by = p.who();
    let seal =
        |v: &str| crate::secrets::seal(v.trim()).map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()));
    if let Some(m) = &b.smtp {
        // The password goes only to the server it was entered for (`guard::destination_changed`):
        // a new host, port, TLS mode or user clears it unless a new one comes with the change.
        let cur = smtp(s);
        let moved = m.host.as_deref().is_some_and(|v| crate::guard::destination_changed(&cur.host, v))
            || m.tls.as_deref().is_some_and(|v| crate::guard::destination_changed(&cur.tls, v))
            || m.user.as_deref().is_some_and(|v| crate::guard::destination_changed(&cur.user, v))
            || m.port.is_some_and(|v| v != cur.port);
        if moved && !cur.password.is_empty() && m.password.as_deref().is_none_or(|v| v.trim().is_empty()) {
            s.store.set_setting(SMTP_PASSWORD, "", &by, now)?;
            s.store.audit(
                &by,
                "notify.smtp.password_cleared",
                "smtp",
                "the mail server changed: enter the password again",
                now,
            );
        }
        if let Some(t) = m.tls.as_deref() {
            if !["tls", "starttls", "none"].contains(&t) {
                return Err(bad("tls is tls, starttls or none"));
            }
            s.store.set_setting(SMTP_TLS, t, &by, now)?;
        }
        for (k, v) in [(SMTP_HOST, &m.host), (SMTP_USER, &m.user), (SMTP_FROM, &m.from)] {
            if let Some(v) = v {
                s.store.set_setting(k, v.trim(), &by, now)?;
            }
        }
        if let Some(port) = m.port {
            s.store.set_setting(SMTP_PORT, &port.to_string(), &by, now)?;
        }
        if m.remove_password {
            s.store.set_setting(SMTP_PASSWORD, "", &by, now)?;
        }
        if let Some(v) = m.password.as_deref().filter(|v| !v.trim().is_empty()) {
            s.store.set_setting(SMTP_PASSWORD, &seal(v)?, &by, now)?;
        }
    }
    if let Some(list) = &b.webhooks {
        let cur = webhooks(s);
        let mut out = Vec::new();
        for w in list {
            let name = w.name.trim().to_string();
            if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
                return Err(bad("webhook name: letters, digits, - and _"));
            }
            let old = cur.iter().find(|x| x.name == name);
            let url = match w.url.as_deref().map(str::trim).filter(|u| !u.is_empty()) {
                Some(u) => u.to_string(),
                None => old.map(|o| o.url.clone()).ok_or_else(|| bad(format!("{name}: url")))?,
            };
            if !(url.starts_with("https://") || url.starts_with("http://")) {
                return Err(bad(format!("{name}: url starts with https:// or http://")));
            }
            // The signing key goes only to the URL it was entered for (`guard::destination_changed`).
            let moved = old.is_some_and(|o| crate::guard::destination_changed(&o.url, &url));
            let secret = match w.secret.as_deref().map(str::trim) {
                Some("") => String::new(),
                Some(v) => seal(v)?,
                None if moved => String::new(),
                None => old.map(|o| o.secret.clone()).unwrap_or_default(),
            };
            if let Some(o) = old.filter(|_| moved) {
                let what = if !o.secret.is_empty() && w.secret.is_none() {
                    "signing key cleared: enter it again"
                } else if secret.is_empty() {
                    "unsigned"
                } else {
                    "signed"
                };
                s.store.audit(
                    &by,
                    "notify.webhook.url",
                    &name,
                    &format!("{} -> {} ({what})", masked(&o.url), masked(&url)),
                    now,
                );
            }
            out.push(Webhook { name, url, secret });
        }
        s.store.set_setting(WEBHOOKS, &serde_json::to_string(&out).unwrap_or_default(), &by, now)?;
    }
    drop(_serial);
    changed(s, p, "connections", false);
    view(s, p)
}

pub fn view(s: &State, p: &Principal) -> ApiResult<Value> {
    if !(p.has("notify.manage") || p.has("notify.connect")) {
        return Err(err(StatusCode::FORBIDDEN, "missing permission notify.manage or notify.connect"));
    }
    let m = smtp(s);
    let now = now_ms();
    let mut principals: Vec<String> =
        s.store.users()?.into_iter().filter(|u| u.live(now)).map(|u| u.username).collect();
    principals.extend(
        s.store.mcp_tokens()?.into_iter().filter(|t| s.store.token_live(t, now)).map(|t| format!("mcp:{}", t.name)),
    );
    Ok(json!({
        "principals": principals,
        "rules": rules(s),
        "smtp": {"host": m.host, "port": m.port, "tls": m.tls, "user": m.user, "from": m.from,
                 "password_set": !m.password.is_empty(), "ready": mail_ready(s)},
        "webhooks": webhooks(s).iter().map(|w| json!({"name": w.name, "url": masked(&w.url), "signed": !w.secret.is_empty()})).collect::<Vec<_>>(),
        "slack_ready": crate::chat::configured(s),
        "kinds": kinds_json(),
        "levels": LEVELS, "destinations": DESTS, "origins": ORIGINS,
    }))
}

pub fn kinds_json() -> Value {
    json!(KINDS
        .iter()
        .map(|k| json!({"kind": k.0, "level": k.1, "perm": k.2, "silence": k.3, "description": k.4}))
        .collect::<Vec<_>>())
}

// ---- personal subscriptions --------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SubRule {
    #[serde(default)]
    pub events: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_level: Option<String>,
    /// Only what concerns me (my requests, decisions waiting for me).
    #[serde(default = "yes")]
    pub mine: bool,
    #[serde(default, skip_serializing_if = "Filter::is_empty")]
    pub include: Filter,
    #[serde(default, skip_serializing_if = "Filter::is_empty")]
    pub exclude: Filter,
    /// slack_dm | email | mcp | any (every way I can be reached)
    #[serde(default)]
    pub via: Vec<String>,
}

fn default_subs() -> Vec<SubRule> {
    vec![SubRule {
        events: vec!["*".into()],
        min_level: None,
        mine: true,
        include: Filter::default(),
        exclude: Filter::default(),
        via: vec!["any".into()],
    }]
}

struct Sub {
    email: String,
    rules: Vec<SubRule>,
    custom: bool,
}

fn sub_of(s: &State, who: &str) -> Sub {
    let db = s.store.db.lock().unwrap();
    db.query_row("SELECT email, custom, body FROM notify_sub WHERE principal=?1", [who], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? != 0, r.get::<_, String>(2)?))
    })
    .ok()
    .map(|(email, custom, body)| Sub {
        email,
        custom,
        rules: if custom { serde_json::from_str(&body).unwrap_or_default() } else { default_subs() },
    })
    .unwrap_or(Sub { email: String::new(), rules: default_subs(), custom: false })
}

fn subscribers(s: &State) -> Vec<String> {
    let db = s.store.db.lock().unwrap();
    let Ok(mut st) = db.prepare("SELECT principal FROM notify_sub WHERE custom=1") else { return vec![] };
    st.query_map([], |r| r.get(0)).map(|it| it.filter_map(Result::ok).collect()).unwrap_or_default()
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct MineBody {
    #[serde(default)]
    pub email: Option<String>,
    /// None: keep; Some([]) with `reset`: back to the default.
    #[serde(default)]
    pub rules: Option<Vec<SubRule>>,
    #[serde(default)]
    pub reset: bool,
}

pub fn mine(s: &State, p: &Principal) -> ApiResult<Value> {
    let me = p.who();
    let sub = sub_of(s, &me);
    let slack = p.human_username().is_some_and(|u| crate::chat::link_of(s, u).is_some());
    Ok(json!({
        "principal": me, "email": sub.email, "custom": sub.custom, "rules": sub.rules,
        "reachable": {"slack_dm": slack && crate::chat::configured(s), "email": !sub.email.is_empty() && mail_ready(s), "mcp": true},
        "kinds": kinds_json(),
        "can": {"self": p.has("notify.self"), "silence": p.has("notify.silence"), "manage": p.has("notify.manage"), "connect": p.has("notify.connect")},
    }))
}

pub fn set_mine(s: &State, p: &Principal, b: &MineBody) -> ApiResult<Value> {
    p.need("notify.self")?;
    let me = p.who();
    let cur = sub_of(s, &me);
    let email = match b.email.as_deref().map(str::trim) {
        Some(e) if !e.is_empty() && (!e.contains('@') || e.contains(['\r', '\n', ' ', '<', '>'])) => {
            return Err(bad("not a mail address"))
        }
        Some(e) => e.to_string(),
        None => cur.email.clone(),
    };
    let (custom, rules) = if b.reset {
        (false, default_subs())
    } else if let Some(v) = &b.rules {
        let mut out = Vec::new();
        for r in v {
            let mut r = r.clone();
            check_events_with_self(&p.perms, &mut r.events, r.mine)?;
            r.include.clean().map_err(bad)?;
            r.exclude.clean().map_err(bad)?;
            r.via = r.via.iter().map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect();
            if r.via.is_empty() {
                r.via = vec!["any".into()];
            }
            if let Some(x) = r.via.iter().find(|x| !["slack_dm", "email", "mcp", "any"].contains(&x.as_str())) {
                return Err(bad(format!("via: slack_dm, email, mcp or any, not {x}")));
            }
            if let Some(m) = r.min_level.as_deref().filter(|m| !LEVELS.contains(m)) {
                return Err(bad(format!("unknown level {m}")));
            }
            out.push(r);
        }
        (true, out)
    } else {
        (cur.custom, cur.rules)
    };
    {
        let db = s.store.db.lock().unwrap();
        db.execute(
            "INSERT OR REPLACE INTO notify_sub (principal, email, custom, body) VALUES (?1,?2,?3,?4)",
            rusqlite::params![me, email, custom as i64, serde_json::to_string(&rules).unwrap_or_default()],
        )
        .map_err(anyhow::Error::from)?;
    }
    mine(s, p)
}

// ---- silences --------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Scope {
    /// Kinds or patterns; empty = every kind that may be silenced.
    #[serde(default)]
    pub events: Vec<String>,
    #[serde(default)]
    pub filter: Filter,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct SilenceBody {
    #[serde(default)]
    pub events: Vec<String>,
    #[serde(default)]
    pub filter: Filter,
    pub hours: f64,
    #[serde(default)]
    pub reason: String,
}

fn active_silences(s: &State, now: i64) -> Vec<(i64, Scope)> {
    let db = s.store.db.lock().unwrap();
    let Ok(mut st) = db.prepare("SELECT id, body FROM notify_silence WHERE ended_ms=0 AND until_ms>?1") else {
        return vec![];
    };
    st.query_map([now], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))
        .map(|it| it.filter_map(Result::ok).filter_map(|(id, b)| Some((id, serde_json::from_str(&b).ok()?))).collect())
        .unwrap_or_default()
}

pub fn silence(s: &State, p: &Principal, b: &SilenceBody) -> ApiResult<Value> {
    if !(p.has("notify.silence") || p.has("notify.self")) {
        return Err(err(StatusCode::FORBIDDEN, "missing permission notify.silence or notify.self"));
    }
    if b.reason.trim().is_empty() {
        return Err(bad("say why (reason)"));
    }
    if !(b.hours > 0.0 && b.hours <= MAX_SILENCE_HOURS as f64) {
        return Err(bad(format!("hours: more than 0, at most {MAX_SILENCE_HOURS}")));
    }
    let mut sc = Scope { events: b.events.clone(), filter: b.filter.clone() };
    sc.events = sc.events.iter().map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect();
    if let Some(e) = sc.events.iter().find(|e| !KINDS.iter().any(|k| kind_matches(e, k.0))) {
        return Err(bad(format!("unknown event {e}")));
    }
    if let Some(e) = sc.events.iter().find(|e| !e.contains('*') && meta(e).is_some_and(|m| !m.3)) {
        return Err(bad(format!("{e} cannot be silenced")));
    }
    sc.filter.clean().map_err(bad)?;
    if !p.has("notify.silence") {
        // Without notify.silence a principal mutes only what it requested itself.
        sc.filter.requesters = vec![p.who()];
    }
    let now = now_ms();
    let until = now + (b.hours * 3_600_000.0) as i64;
    let id = {
        let db = s.store.db.lock().unwrap();
        db.execute(
            "INSERT INTO notify_silence (body, reason, created_by, created_ms, until_ms) VALUES (?1,?2,?3,?4,?5)",
            rusqlite::params![serde_json::to_string(&sc).unwrap_or_default(), b.reason.trim(), p.who(), now, until],
        )
        .map_err(anyhow::Error::from)?;
        db.last_insert_rowid()
    };
    changed(s, p, &format!("silence #{id} until {}", fmt_ms(until)), true);
    Ok(json!({"id": id, "scope": sc, "until_ms": until}))
}

pub fn end_silence(s: &State, p: &Principal, id: i64) -> ApiResult<Value> {
    let by: Option<String> = {
        let db = s.store.db.lock().unwrap();
        db.query_row("SELECT created_by FROM notify_silence WHERE id=?1 AND ended_ms=0", [id], |r| r.get(0)).ok()
    };
    let by = by.ok_or_else(|| err(StatusCode::NOT_FOUND, "no active silence with that id"))?;
    if !(p.has("notify.silence") || (p.has("notify.self") && by == p.who())) {
        return Err(err(StatusCode::FORBIDDEN, "only its creator or notify.silence ends it"));
    }
    {
        let db = s.store.db.lock().unwrap();
        db.execute("UPDATE notify_silence SET ended_ms=?2 WHERE id=?1", rusqlite::params![id, now_ms()])
            .map_err(anyhow::Error::from)?;
    }
    changed(s, p, &format!("silence #{id} ended"), true);
    Ok(json!({"ended": id}))
}

pub fn silences(s: &State, p: &Principal) -> ApiResult<Value> {
    p.need("view")?;
    let db = s.store.db.lock().unwrap();
    let mut st = db
        .prepare(
            "SELECT id, body, reason, created_by, created_ms, until_ms, ended_ms,
                    (SELECT COUNT(*) FROM notify_event e WHERE e.silenced=notify_silence.id)
             FROM notify_silence ORDER BY id DESC LIMIT 100",
        )
        .map_err(anyhow::Error::from)?;
    let now = now_ms();
    let v = st
        .query_map([], |r| {
            let until: i64 = r.get(5)?;
            let ended: i64 = r.get(6)?;
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "scope": serde_json::from_str::<Value>(&r.get::<_, String>(1)?).unwrap_or(Value::Null),
                "reason": r.get::<_, String>(2)?, "created_by": r.get::<_, String>(3)?,
                "created_ms": r.get::<_, i64>(4)?, "until_ms": until, "ended_ms": ended,
                "active": ended == 0 && until > now, "muted": r.get::<_, i64>(7)?,
            }))
        })
        .map_err(anyhow::Error::from)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(anyhow::Error::from)?;
    Ok(json!({ "silences": v }))
}

fn fmt_ms(ms: i64) -> String {
    chrono::DateTime::from_timestamp_millis(ms)
        .map(|d| d.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M").to_string())
        .unwrap_or_default()
}

// ---- emitting ----------------------------------------------------------------------

/// Whether `who` (a user name or `mcp:<token>`) is active and holds `perm`.
fn holds(s: &State, who: &str, perm: &str) -> bool {
    live_perms(s, who, now_ms()).is_some_and(|p| p.has(perm))
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Out {
    kind: String,
    target: String,
    rule: String,
    digest: String,
}

/// When a summary is due: the next full hour, or the next `day@H` local hour.
fn next_digest(kind: &str, now: i64) -> i64 {
    use chrono::{Duration, Local, TimeZone, Timelike};
    let t = Local.timestamp_millis_opt(now).single().unwrap_or_else(Local::now);
    let at = match kind.split_once('@') {
        None if kind == "minute" => t.with_second(0).map(|x| x + Duration::minutes(1)),
        None if kind == "10min" => {
            t.with_second(0).and_then(|x| x.with_minute(x.minute() / 10 * 10)).map(|x| x + Duration::minutes(10))
        }
        None if kind == "hour" => t.with_minute(0).and_then(|x| x.with_second(0)).map(|x| x + Duration::hours(1)),
        found => {
            let hour: u32 = found.and_then(|(_, h)| h.parse().ok()).unwrap_or(9).min(23);
            t.with_hour(hour).and_then(|x| x.with_minute(0)).and_then(|x| x.with_second(0)).map(|x| {
                if x.timestamp_millis() <= now {
                    x + Duration::days(1)
                } else {
                    x
                }
            })
        }
    };
    at.map(|x| x.timestamp_millis()).unwrap_or(now + 3_600_000)
}

/// Ways to reach `who` for `via` (`any` expands to every connected way; MCP is always there).
fn reach(s: &State, who: &str, via: &[String], email: &str) -> Vec<(String, String)> {
    let slack = crate::chat::configured(s) && !who.starts_with("mcp:") && crate::chat::link_of(s, who).is_some();
    let mail = mail_ready(s) && !email.is_empty();
    let mut out = Vec::new();
    for v in via {
        let all = v == "any";
        if (all || v == "slack_dm") && slack {
            out.push(("slack_dm".to_string(), who.to_string()));
        }
        if (all || v == "email") && mail {
            out.push(("email".to_string(), who.to_string()));
        }
        if all || v == "mcp" {
            out.push(("mcp".to_string(), who.to_string()));
        }
    }
    out
}

/// Records an event and plans its deliveries. Returns the event id, or None when it only counted a
/// repeat.
pub fn emit(s: &State, mut e: Event) -> Option<i64> {
    let m = meta(&e.kind)?;
    if e.level.is_empty() {
        e.level = m.1.to_string();
    }
    if e.key.is_empty() {
        e.key = format!("{}:{}:{}:{}", e.kind, e.attrs.book, e.attrs.hosts.join(","), e.attrs.requester);
    }
    let now = now_ms();
    {
        let db = s.store.db.lock().unwrap();
        let prev: Option<i64> = db
            .query_row(
                "SELECT id FROM notify_event WHERE dedupe_key=?1 AND ms>?2 ORDER BY id DESC LIMIT 1",
                rusqlite::params![e.key, now - DEDUPE_MS],
                |r| r.get(0),
            )
            .ok();
        if let Some(id) = prev {
            let _ =
                db.execute("UPDATE notify_event SET count=count+1, last_ms=?2 WHERE id=?1", rusqlite::params![id, now]);
            return None;
        }
    }
    let silenced = if m.3 {
        active_silences(s, now)
            .into_iter()
            .find(|(_, sc)| {
                (sc.events.is_empty() || sc.events.iter().any(|p| kind_matches(p, &e.kind)))
                    && sc.filter.includes(&e.attrs)
            })
            .map(|x| x.0)
            .unwrap_or(0)
    } else {
        0
    };
    let id = {
        let db = s.store.db.lock().unwrap();
        db.execute(
            "INSERT INTO notify_event (ms, kind, level, title, text, link, attrs, people, dedupe_key, last_ms, silenced)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?1,?10)",
            rusqlite::params![
                now,
                e.kind,
                e.level,
                e.title,
                e.text,
                e.link,
                serde_json::to_string(&e.attrs).unwrap_or_default(),
                serde_json::to_string(&e.people).unwrap_or_default(),
                e.key,
                silenced
            ],
        )
        .ok()?;
        db.last_insert_rowid()
    };
    let mut outs: BTreeSet<Out> = BTreeSet::new();
    if silenced == 0 {
        for r in rules(s).iter().filter(|r| {
            rule_matches(r, &e.kind, &e.level, &e.attrs) && (r.author.is_empty() || holds(s, &r.author, m.2))
        }) {
            for d in &r.to {
                let user_target =
                    matches!(d.kind.as_str(), "slack_dm" | "mcp") || (d.kind == "email" && !d.target.contains('@'));
                if user_target && !holds(s, &d.target, m.2) {
                    continue;
                }
                let digest =
                    if r.digest == "day" { format!("day@{}", r.digest_hour.unwrap_or(9)) } else { r.digest.clone() };
                if digest.is_empty()
                    && outs.iter().any(|o| o.digest.is_empty() && o.kind == d.kind && o.target == d.target)
                {
                    continue;
                }
                outs.insert(Out { kind: d.kind.clone(), target: d.target.clone(), rule: r.id.clone(), digest });
            }
        }
        // Destinations the source named: one delivery each, also when a rule already picked it.
        for d in &e.to {
            let user_target =
                matches!(d.kind.as_str(), "slack_dm" | "mcp") || (d.kind == "email" && !d.target.contains('@'));
            if (user_target && !holds(s, &d.target, m.2))
                || outs.iter().any(|o| o.kind == d.kind && o.target == d.target)
            {
                continue;
            }
            outs.insert(Out {
                kind: d.kind.clone(),
                target: d.target.clone(),
                rule: String::new(),
                digest: String::new(),
            });
        }
        let mut cands: BTreeSet<String> = subscribers(s).into_iter().collect();
        cands.extend(e.people.iter().cloned());
        for c in cands {
            let concerns = e.people.contains(&c);
            let perm_ok = holds(s, &c, m.2) || (e.kind == "account.expiring" && concerns);
            if !holds(s, &c, "notify.self") || !perm_ok {
                continue;
            }
            let sub = sub_of(s, &c);
            for r in &sub.rules {
                if (r.mine && !concerns)
                    || !r.events.iter().any(|p| kind_matches(p, &e.kind))
                    || !level_ok(&r.min_level, &e.level)
                    || !r.include.includes(&e.attrs)
                    || r.exclude.excludes(&e.attrs)
                {
                    continue;
                }
                let suppress_default_slack_dm = e.chat_card_posted
                    && !sub.custom
                    && matches!(e.kind.as_str(), "approval.requested" | "deploy.requested");
                for (k, t) in reach(s, &c, &r.via, &sub.email) {
                    if suppress_default_slack_dm && k == "slack_dm" {
                        continue;
                    }
                    if !outs.iter().any(|o| o.kind == k && o.target == t) {
                        outs.insert(Out { kind: k, target: t, rule: String::new(), digest: String::new() });
                    }
                }
            }
        }
    }
    // What cannot be silenced always stays in the feeds of the people it concerns.
    if !m.3 {
        for c in &e.people {
            if holds(s, c, m.2) && !outs.iter().any(|o| o.kind == "mcp" && &o.target == c) {
                outs.insert(Out { kind: "mcp".into(), target: c.clone(), rule: String::new(), digest: String::new() });
            }
        }
    }
    let db = s.store.db.lock().unwrap();
    for o in outs {
        let (status, next) = match (o.kind.as_str(), o.digest.as_str()) {
            ("mcp", _) => ("sent", now),
            (_, "") => ("pending", now),
            (_, d) => ("digest", next_digest(d, now)),
        };
        let _ = db.execute(
            "INSERT INTO notify_delivery (event_id, rule, kind, target, status, next_ms, ms) VALUES (?1,?2,?3,?4,?5,?6,?7)",
            rusqlite::params![id, o.rule, o.kind, o.target, status, next, now],
        );
    }
    Some(id)
}

// ---- sending -----------------------------------------------------------------------

#[derive(Debug, Clone)]
struct Ev {
    /// The dedupe key; `incident:<root>:<id>` puts incident messages in one Slack thread per chain.
    key: String,
    kind: String,
    level: String,
    title: String,
    text: String,
    link: String,
    count: i64,
    ms: i64,
}

fn load_event(s: &State, id: i64) -> Option<Ev> {
    let db = s.store.db.lock().unwrap();
    db.query_row(
        "SELECT kind, level, title, text, link, count, ms, dedupe_key FROM notify_event WHERE id=?1",
        [id],
        |r| {
            Ok(Ev {
                kind: r.get(0)?,
                level: r.get(1)?,
                title: r.get(2)?,
                text: r.get(3)?,
                link: r.get(4)?,
                count: r.get(5)?,
                ms: r.get(6)?,
                key: r.get(7)?,
            })
        },
    )
    .ok()
}

fn url_of(s: &State, link: &str) -> Option<String> {
    crate::chat::web_url(s).filter(|_| !link.is_empty()).map(|b| format!("{b}/#{link}"))
}

fn icon(level: &str) -> &'static str {
    match level {
        "critical" => ":rotating_light:",
        "warning" => ":warning:",
        _ => ":information_source:",
    }
}

fn webhook_send(s: &State, name: &str, body: &Value) -> Result<(), String> {
    let w = webhooks(s).into_iter().find(|w| w.name == name).ok_or_else(|| format!("no webhook {name}"))?;
    let data = body.to_string();
    let agent = ureq::AgentBuilder::new().timeout(std::time::Duration::from_secs(10)).build();
    let mut req = agent
        .post(&w.url)
        .set("content-type", "application/json")
        .set("x-virca-event", body["kind"].as_str().unwrap_or(""));
    if let Some(key) = Some(&w.secret).filter(|k| !k.is_empty()).and_then(|k| crate::secrets::open(k).ok()) {
        let sig = hex::encode(crate::chat::hmac_sha256(key.as_bytes(), data.as_bytes()));
        req = req.set("x-virca-signature", &format!("sha256={sig}"));
    }
    req.send_string(&data).map(|_| ()).map_err(|e| match e {
        ureq::Error::Status(code, _) => format!("webhook {name}: HTTP {code}"),
        other => format!("webhook {name}: {}", other.kind()),
    })
}

fn email_of(s: &State, target: &str) -> Option<String> {
    if target.contains('@') {
        return Some(target.to_string());
    }
    Some(sub_of(s, target).email).filter(|e| !e.is_empty())
}

/// Sends one message over one destination. Blocking.
fn send(
    s: &State,
    kind: &str,
    target: &str,
    subject: &str,
    text: &str,
    link: &str,
    payload: &Value,
) -> Result<(), String> {
    let url = url_of(s, link);
    match kind {
        "slack" | "slack_dm" => {
            let level = payload["level"].as_str().unwrap_or("info");
            let mut t = format!("{} *{}*", icon(level), md(subject));
            if !text.is_empty() {
                t.push('\n');
                t.push_str(&md(text));
            }
            if let Some(u) = url {
                t.push_str(&format!("\n<{u}|Open in VIRCA>"));
            }
            if kind == "slack" {
                match payload["thread"]["root"].as_str() {
                    Some(root) => crate::chat::incident_post(
                        s,
                        target,
                        root,
                        payload["thread"]["first"].as_bool().unwrap_or(true),
                        &t,
                    ),
                    None => crate::chat::post_text(s, target, &t),
                }
            } else {
                let slack_user = crate::chat::link_of(s, target)
                    .map(|x| x.0)
                    .ok_or_else(|| format!("{target} has no Slack link"))?;
                crate::chat::post_dm(s, &slack_user, &t)
            }
        }
        "email" => {
            let to = email_of(s, target).ok_or_else(|| format!("{target} has no mail address"))?;
            let mut body = text.to_string();
            if let Some(u) = url {
                body.push_str(&format!("\n\n{u}"));
            }
            body.push_str("\n\n-- \nVIRCA notifications. Change what you get in VIRCA -> Account -> Notifications.");
            crate::smtp::send(&smtp(s), &to, &format!("[VIRCA] {subject}"), &body)
        }
        "webhook" => {
            let mut b = payload.clone();
            b["url"] = json!(url);
            webhook_send(s, target, &b)
        }
        "mcp" => Ok(()),
        k => Err(format!("unknown destination {k}")),
    }
}

fn md(v: &str) -> String {
    v.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

fn event_payload(id: i64, e: &Ev) -> Value {
    let mut v = json!({"id": id, "kind": e.kind, "level": e.level, "title": e.title, "text": e.text, "link": e.link, "count": e.count, "ms": e.ms});
    // incident:<root>:<id> -> one Slack thread per incident chain (the root message, replies under it).
    if let Some(rest) = e.key.strip_prefix("incident:").filter(|_| e.kind.starts_with("incident.")) {
        if let Some((root, me)) = rest.split_once(':') {
            v["thread"] = json!({"root": root, "first": root == me});
        }
    }
    v
}

fn mark(s: &State, ids: &[i64], res: &Result<(), String>, tries: i64, now: i64) {
    let db = s.store.db.lock().unwrap();
    for id in ids {
        let _ = match res {
            Ok(()) => db.execute("UPDATE notify_delivery SET status='sent', error='', tries=tries+1 WHERE id=?1", [id]),
            Err(e) if tries + 1 >= MAX_TRIES => db.execute(
                "UPDATE notify_delivery SET status='failed', error=?2, tries=tries+1 WHERE id=?1",
                rusqlite::params![id, e],
            ),
            Err(e) => db.execute(
                "UPDATE notify_delivery SET error=?2, tries=tries+1, next_ms=?3 WHERE id=?1",
                rusqlite::params![id, e, now + 2_000 * (1 << tries.min(6))],
            ),
        };
    }
}

/// Sends what is due. Blocking: run it off the async runtime.
pub fn drain(s: &State) -> usize {
    let now = now_ms();
    let due: Vec<(i64, i64, String, String, i64)> = {
        let db = s.store.db.lock().unwrap();
        let Ok(mut st) = db.prepare(
            "SELECT id, event_id, kind, target, tries FROM notify_delivery WHERE status='pending' AND next_ms<=?1 ORDER BY id LIMIT 50",
        ) else {
            return 0;
        };
        st.query_map([now], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))
            .map(|it| it.filter_map(Result::ok).collect())
            .unwrap_or_default()
    };
    let mut n = 0;
    for (id, ev, kind, target, tries) in due {
        let Some(e) = load_event(s, ev) else { continue };
        let subject = if e.count > 1 { format!("{} (×{})", e.title, e.count) } else { e.title.clone() };
        let res = send(s, &kind, &target, &subject, &e.text, &e.link, &event_payload(ev, &e));
        if let Err(m) = &res {
            tracing::warn!(target: "notify", %kind, error = %m, "notification not sent");
        }
        n += res.is_ok() as usize;
        mark(s, &[id], &res, tries, now);
    }
    // Digests: one message per rule and destination with everything collected.
    let groups: Vec<(String, String, String, String, i64)> = {
        let db = s.store.db.lock().unwrap();
        let Ok(mut st) = db.prepare(
            "SELECT rule, kind, target, GROUP_CONCAT(id), MAX(tries) FROM notify_delivery
             WHERE status='digest' AND next_ms<=?1 GROUP BY rule, kind, target",
        ) else {
            return n;
        };
        st.query_map([now], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))
            .map(|it| it.filter_map(Result::ok).collect())
            .unwrap_or_default()
    };
    for (rule, kind, target, ids, tries) in groups {
        let ids: Vec<i64> = ids.split(',').filter_map(|x| x.parse().ok()).collect();
        let evs: Vec<(i64, Ev)> = {
            let db = s.store.db.lock().unwrap();
            ids.iter()
                .filter_map(|d| {
                    db.query_row("SELECT event_id FROM notify_delivery WHERE id=?1", [d], |r| r.get::<_, i64>(0)).ok()
                })
                .collect::<Vec<_>>()
        }
        .into_iter()
        .filter_map(|ev| load_event(s, ev).map(|e| (ev, e)))
        .collect();
        if let [(ev, e)] = evs.as_slice() {
            let subject = if e.count > 1 { format!("{} (×{})", e.title, e.count) } else { e.title.clone() };
            let res = send(s, &kind, &target, &subject, &e.text, &e.link, &event_payload(*ev, e));
            if res.is_ok() {
                n += 1;
            }
            {
                let db = s.store.db.lock().unwrap();
                if let Err(err_msg) = &res {
                    if tries + 1 < MAX_TRIES {
                        for id in &ids {
                            let _ = db.execute(
                                "UPDATE notify_delivery SET tries=tries+1, next_ms=?2, error=?3 WHERE id=?1",
                                rusqlite::params![id, now + 60_000 * (1 << tries.min(6)), err_msg],
                            );
                        }
                        continue;
                    }
                }
            }
            mark(s, &ids, &res, MAX_TRIES, now);
            continue;
        }
        let name = rules(s).into_iter().find(|r| r.id == rule).map(|r| if r.name.is_empty() { r.id } else { r.name });
        let subject = format!("{} events: {}", evs.len(), name.unwrap_or(rule));
        let text = evs
            .iter()
            .map(|(_, e)| {
                format!(
                    "{} {}{}",
                    fmt_ms(e.ms),
                    e.title,
                    if e.count > 1 { format!(" (×{})", e.count) } else { String::new() }
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
        let payload = json!({"kind": "digest", "level": "info", "title": subject, "events": evs.iter().map(|(id, e)| event_payload(*id, e)).collect::<Vec<_>>()});
        let res = send(s, &kind, &target, &subject, &text, "settings/notifications", &payload);
        if res.is_ok() {
            n += 1;
        }
        {
            let db = s.store.db.lock().unwrap();
            if let Err(err_msg) = &res {
                if tries + 1 < MAX_TRIES {
                    for id in &ids {
                        let _ = db.execute(
                            "UPDATE notify_delivery SET tries=tries+1, next_ms=?2, error=?3 WHERE id=?1",
                            rusqlite::params![id, now + 60_000 * (1 << tries.min(6)), err_msg],
                        );
                    }
                    continue;
                }
            }
        }
        mark(s, &ids, &res, MAX_TRIES, now);
    }
    n
}

/// Warns once about live temporary accounts and tokens ending within a day; drops old events. A
/// personal token whose owner is no longer live is already unusable, so it gets no warning.
pub fn housekeeping(s: &State) {
    let now = now_ms();
    let mut ending: Vec<(String, i64, bool)> = Vec::new();
    if let Ok(users) = s.store.users() {
        for u in users.into_iter().filter(|u| u.expires_ms > now && u.expires_ms - now < EXPIRY_WARN_MS && u.live(now))
        {
            ending.push((u.username, u.expires_ms, false));
        }
    }
    if let Ok(toks) = s.store.mcp_tokens() {
        for t in toks
            .into_iter()
            .filter(|t| t.expires_ms > now && t.expires_ms - now < EXPIRY_WARN_MS && s.store.token_live(t, now))
        {
            ending.push((format!("mcp:{}", t.name), t.expires_ms, true));
        }
    }
    for (name, at, token) in ending {
        let key = format!("account.expiring:{name}:{at}");
        let seen: bool = {
            let db = s.store.db.lock().unwrap();
            db.query_row("SELECT COUNT(*) FROM notify_event WHERE dedupe_key=?1", [&key], |r| r.get::<_, i64>(0))
                .map(|n| n > 0)
                .unwrap_or(true)
        };
        if seen {
            continue;
        }
        emit(
            s,
            Event {
                kind: "account.expiring".into(),
                title: format!("{} {name} ends at {}", if token { "Token" } else { "Account" }, fmt_ms(at)),
                link: if token { "mcp".into() } else { "users".into() },
                people: vec![name.clone()],
                key,
                ..Default::default()
            },
        );
    }
    let db = s.store.db.lock().unwrap();
    let _ = db.execute("DELETE FROM notify_delivery WHERE ms<?1", [now - KEEP_MS]);
    let _ = db.execute("DELETE FROM notify_event WHERE ms<?1", [now - KEEP_MS]);
}

/// Runs the sender every two seconds and housekeeping every ten minutes.
pub fn spawn(s: Arc<State>) {
    tokio::spawn(async move {
        let mut t = tokio::time::interval(std::time::Duration::from_secs(2));
        let mut ticks: u64 = 0;
        loop {
            t.tick().await;
            let st = s.clone();
            let house = ticks.is_multiple_of(300);
            ticks += 1;
            let _ = tokio::task::spawn_blocking(move || {
                if house {
                    housekeeping(&st);
                }
                drain(&st)
            })
            .await;
        }
    });
}

// ---- event sources -----------------------------------------------------------------

/// Labels and trial flag from a book's header (`@labels = a, b`, `@notify = mine`).
fn book_info(s: &State, kind: &str, name: &str, version: i64) -> (Vec<String>, bool, String) {
    let Ok(Some(b)) = s.store.book(kind, name, Some(version).filter(|v| *v > 0)) else {
        return (vec![], false, String::new());
    };
    let tags = actionbook::parse(&b.content).map(|sc| sc.header().tags.clone()).unwrap_or_default();
    let tag = |k: &str| tags.iter().rev().find(|(x, _)| x == k).map(|(_, v)| v.clone());
    let labels: Vec<String> = tag("labels")
        .map(|v| v.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect())
        .unwrap_or_default();
    let trial = labels.iter().any(|l| l == "test" || l == "experimental") || tag("notify").as_deref() == Some("mine");
    (labels, trial, b.severity)
}

fn origin_of(requester: &str, in_flow: bool) -> &'static str {
    if requester.starts_with("schedule:") {
        "schedule"
    } else if requester.starts_with("rule:") {
        "incident"
    } else if in_flow {
        "flow"
    } else if requester.starts_with("mcp:") {
        "mcp"
    } else {
        "manual"
    }
}

fn person(requester: &str) -> Vec<String> {
    if requester.is_empty() || requester.starts_with("schedule:") || requester.starts_with("rule:") {
        vec![]
    } else {
        vec![requester.to_string()]
    }
}

fn bump(level: &str, severity: &str) -> String {
    if level == "warning" && matches!(severity, "major" | "critical") {
        "critical".into()
    } else {
        level.into()
    }
}

/// A book run (br_exid) or flow run (fw_exid) ended.
pub fn run_ended(s: &State, id: &str, status: &str, summary: &str) {
    crate::ai_approver::on_run_done(s, id, status);
    let (kind, name, version, requester, host, in_flow, book_kind, link) = if let Ok(Some(x)) = s.store.execution(id) {
        let in_flow = !x.fw_exid.is_empty();
        if in_flow {
            // The flow's own event speaks for the books it ran.
            return;
        }
        (status, x.book, x.version, x.requester, Some(x.host_id), false, "book", format!("runs/exec/{id}"))
    } else if let Ok(Some(f)) = s.store.flow_run(id) {
        (status, f.name, f.version, f.requester, None, false, "flow", format!("runs/flow/{id}"))
    } else {
        return;
    };
    let hid = host.clone().unwrap_or_default();
    let host = host.and_then(|vid| s.store.get(&vid).ok().flatten());
    let prev_failed = {
        let db = s.store.db.lock().unwrap();
        let q = if book_kind == "flow" {
            "SELECT status FROM flow_run WHERE name=?1 AND fw_exid<>?2 AND ended_ms>0 ORDER BY ended_ms DESC LIMIT 1"
        } else {
            "SELECT status FROM execution WHERE book=?1 AND br_exid<>?2 AND host_id=?3 AND ended_ms>0 ORDER BY ended_ms DESC LIMIT 1"
        };
        let r: Option<String> = if book_kind == "flow" {
            db.query_row(q, rusqlite::params![name, id], |r| r.get(0)).ok()
        } else {
            db.query_row(q, rusqlite::params![name, id, hid], |r| r.get(0)).ok()
        };
        matches!(r.as_deref(), Some("failed" | "timeout"))
    };
    let ev_kind = match kind {
        "completed" if prev_failed => "run.recovered",
        "completed" => "run.succeeded",
        "timeout" => "run.timeout",
        "canceled" | "cancelled" => "run.canceled",
        _ => "run.failed",
    };
    let (labels, trial, severity) = book_info(s, book_kind, &name, version);
    let what = if book_kind == "flow" { "ActionFlow" } else { "ActionBook" };
    let on = host.as_ref().map(|h| format!(" on {}", h.hostname)).unwrap_or_default();
    let verb = match ev_kind {
        "run.recovered" => "recovered",
        "run.succeeded" => "succeeded",
        "run.timeout" => "timed out",
        "run.canceled" => "was canceled",
        _ => "failed",
    };
    let level = bump(meta(ev_kind).map(|m| m.1).unwrap_or("info"), &severity);
    let attrs = Attrs {
        groups: host.as_ref().map(|h| vec![h.action_group.clone()]).unwrap_or_default(),
        tags: host.as_ref().map(|h| h.tags.clone()).unwrap_or_default(),
        hosts: host.as_ref().map(|h| vec![h.hostname.clone()]).unwrap_or_default(),
        book: name.clone(),
        version,
        labels,
        requester: requester.clone(),
        origin: origin_of(&requester, in_flow).into(),
        trial,
        ..Default::default()
    };
    emit(
        s,
        Event {
            kind: ev_kind.into(),
            level,
            title: format!("{what} {name} v{version} {verb}{on}"),
            text: summary.chars().take(500).collect(),
            link,
            attrs,
            people: person(&requester),
            key: String::new(),
            chat_card_posted: false,
            to: Vec::new(),
        },
    );
}

pub fn schedule_skipped(s: &State, sch: &crate::schedules::Schedule, status: &str, detail: &str) {
    if status == "started" {
        return;
    }
    let book_kind = if sch.kind == "flow" { "flow" } else { "book" };
    let (labels, trial, _) = book_info(s, book_kind, &sch.target, 0);
    let mut people = person(&sch.updated_by);
    people.retain(|p| !p.is_empty());
    emit(
        s,
        Event {
            kind: "schedule.failed".into(),
            title: format!("Schedule {} did not run: {status}", sch.name),
            text: detail.into(),
            link: format!("schedules/{}", sch.id),
            attrs: Attrs {
                groups: Some(sch.group.clone()).filter(|g| !g.is_empty()).into_iter().collect(),
                book: sch.target.clone(),
                labels,
                requester: format!("schedule:{}", sch.name),
                origin: "schedule".into(),
                trial,
                ..Default::default()
            },
            people,
            key: format!("schedule.failed:{}:{status}", sch.id),
            ..Default::default()
        },
    );
}

pub fn approval_event(s: &State, id: &str) {
    let Ok(Some(a)) = s.store.approval(id) else { return };
    let targets = crate::approval::targets(s, &a);
    let mut attrs = Attrs {
        book: a.name.clone(),
        version: a.version,
        requester: a.requester.clone(),
        origin: origin_of(&a.requester, false).into(),
        ..Default::default()
    };
    for t in &targets {
        if let Some(g) = t["group"].as_str() {
            attrs.groups.push(g.to_string());
        }
        if let Some(h) = t["hostname"].as_str() {
            attrs.hosts.push(h.to_string());
        }
        if let Some(h) = t["vid"].as_str().and_then(|v| s.store.get(v).ok().flatten()) {
            attrs.tags.extend(h.tags);
        }
    }
    attrs.groups.sort();
    attrs.groups.dedup();
    let (labels, trial, _) = book_info(s, if a.kind == "flow" { "flow" } else { "book" }, &a.name, a.version);
    attrs.labels = labels;
    attrs.trial = trial;
    let what = if a.kind == "flow" { "ActionFlow" } else { "ActionBook" };
    let (kind, title, people) = match a.status.as_str() {
        "pending" => (
            "approval.requested",
            format!("Approval needed: {what} {} v{} ({}) by {}", a.name, a.version, a.severity, a.requester),
            a.assignees.clone(),
        ),
        "approved" | "rejected" => (
            "approval.decided",
            format!("{what} {} v{} {} by {}", a.name, a.version, a.status, a.approver),
            person(&a.requester),
        ),
        // Told to the approvers who had it, so a request does not vanish from their inbox unexplained.
        "canceled" => (
            "approval.canceled",
            format!("{what} {} v{} from {} canceled: {}", a.name, a.version, a.requester, a.note),
            a.assignees.clone(),
        ),
        _ => return,
    };
    let chat_card_posted = kind == "approval.requested" && crate::chat::posted_to_any_channel(s, "approval", &a.id);
    emit(
        s,
        Event {
            kind: kind.into(),
            title,
            text: a.note.clone(),
            link: format!("approvals/{}", a.id),
            attrs,
            people,
            key: format!("{kind}:{}:{}:{}", a.id, a.stage, a.status),
            chat_card_posted,
            ..Default::default()
        },
    );
}

pub fn deploy_event(s: &State, id: &str) {
    let Ok(Some(d)) = s.store.deploy_request(id) else { return };
    let (kind, title, people) = match d.status.as_str() {
        "pending" => (
            "deploy.requested",
            format!("Deploy request: {}/{} v{} to {} by {}", d.os, d.name, d.version, d.action_group, d.requester),
            d.assignees.clone(),
        ),
        "deployed" => {
            let mut who = person(&d.requester);
            if !d.function_request.is_empty() {
                if let Ok(Some(fr)) = s.store.function_request(&d.function_request) {
                    who.extend(person(&fr.created_by));
                }
                if let Ok(needs) = s.store.needs(&d.function_request) {
                    for nd in needs {
                        who.extend(person(&nd.requester));
                    }
                }
                who.sort();
                who.dedup();
            }
            ("deploy.done", format!("Deployed {}/{} v{} to {}", d.os, d.name, d.version, d.action_group), who)
        }
        "rejected" => (
            "deploy.rejected",
            format!("Deploy of {}/{} v{} to {} rejected by {}", d.os, d.name, d.version, d.action_group, d.decided_by),
            person(&d.requester),
        ),
        _ => return,
    };
    let chat_card_posted = kind == "deploy.requested"
        && ((!d.bundle.is_empty() && crate::chat::posted_to_any_channel(s, "deploy_bundle", &d.bundle))
            || crate::chat::posted_to_any_channel(s, "deploy", &d.id));
    emit(
        s,
        Event {
            kind: kind.into(),
            title,
            text: if d.status == "pending" { d.purpose.clone() } else { d.note.clone() },
            link: format!("requests/deploy/{}", d.id),
            attrs: Attrs {
                groups: vec![d.action_group.clone()],
                book: d.name.clone(),
                version: d.version,
                requester: d.requester.clone(),
                origin: origin_of(&d.requester, false).into(),
                ..Default::default()
            },
            people,
            key: format!("{kind}:{}", d.id),
            chat_card_posted,
            ..Default::default()
        },
    );
}

pub fn book_saved(s: &State, kind: &str, name: &str, version: i64, by: &str) {
    let (labels, trial, _) = book_info(s, kind, name, version);
    let what = if kind == "flow" { "ActionFlow" } else { "ActionBook" };
    emit(
        s,
        Event {
            kind: "book.version".into(),
            title: format!("{what} {name} v{version} saved by {by}"),
            link: format!("{}/{name}", if kind == "flow" { "flows" } else { "books" }),
            attrs: Attrs {
                book: name.into(),
                version,
                labels,
                requester: by.into(),
                origin: origin_of(by, false).into(),
                trial,
                ..Default::default()
            },
            people: person(by),
            key: format!("book.version:{kind}:{name}:{version}"),
            ..Default::default()
        },
    );
}

/// A host connected or disconnected. "online" is said only after an "offline".
pub fn host_conn(s: &State, vid: &str, online: bool) {
    let Some(h) = s.store.get(vid).ok().flatten() else { return };
    if h.state != "accepted" {
        return;
    }
    let (on, off) = (format!("host.online:{vid}"), format!("host.offline:{vid}"));
    if online {
        let last: Option<String> = {
            let db = s.store.db.lock().unwrap();
            db.query_row(
                "SELECT dedupe_key FROM notify_event WHERE dedupe_key IN (?1,?2) ORDER BY id DESC LIMIT 1",
                [&on, &off],
                |r| r.get(0),
            )
            .ok()
        };
        if last.as_deref() != Some(off.as_str()) {
            return;
        }
    }
    emit(
        s,
        Event {
            kind: if online { "host.online" } else { "host.offline" }.into(),
            title: format!("VGENT on {} {}", h.hostname, if online { "connected again" } else { "disconnected" }),
            link: format!("hosts/{vid}"),
            attrs: Attrs {
                groups: vec![h.action_group.clone()],
                tags: h.tags.clone(),
                hosts: vec![h.hostname.clone()],
                ..Default::default()
            },
            key: if online { on } else { off },
            ..Default::default()
        },
    );
}

pub fn host_new(s: &State, hostname: &str, vid: &str) {
    emit(
        s,
        Event {
            kind: "host.new".into(),
            title: format!("New host registered: {hostname}"),
            link: format!("hosts/{vid}"),
            attrs: Attrs { hosts: vec![hostname.into()], ..Default::default() },
            key: format!("host.new:{vid}"),
            ..Default::default()
        },
    );
}

pub fn security(s: &State, kind: &str, subject: &str, title: String) {
    let mut people = perm_holders(s, "users.manage");
    if !subject.is_empty() && !people.iter().any(|x| x == subject) {
        people.push(subject.to_string());
    }
    emit(
        s,
        Event {
            kind: kind.into(),
            title,
            link: if subject.starts_with("mcp:") { "mcp".into() } else { "users".into() },
            people,
            key: format!("{kind}:{subject}:{}", now_ms() / DEDUPE_MS),
            ..Default::default()
        },
    );
}

pub fn proposal_created(s: &State, id: i64, summary: &str, by: &str) {
    emit(
        s,
        Event {
            kind: "proposal.created".into(),
            title: format!("Change proposed by {by}: {summary}"),
            link: "settings/proposals".into(),
            attrs: Attrs { requester: by.into(), origin: origin_of(by, false).into(), ..Default::default() },
            key: format!("proposal.created:{id}"),
            ..Default::default()
        },
    );
}

// ---- preview, feed, log -----------------------------------------------------------

/// `preview` of the rule `put_rule` would save: with no id, `r` previews as the stored rule with its
/// name, as `put_rule` saves it.
fn preview_put(s: &State, p: &Principal, r: &Rule) -> ApiResult<Value> {
    let current = rules(s);
    let mut r = r.clone();
    if let Some(i) = put_target(&current, &r) {
        r.id = current[i].id.clone();
    }
    preview(s, p, &r)
}

/// What a rule would have sent over the last seven days: the events both the caller and the rule's
/// author, decided as a save would, may receive. The stored rule is found by id, as `set_rules` does.
pub fn preview(s: &State, p: &Principal, r: &Rule) -> ApiResult<Value> {
    p.need("notify.manage")?;
    let current = rules(s);
    let now = now_ms();
    let mut r = check_rule(s, p, r, DestMode::Edit { previous: previous_dests(&current, &r.id), now })?;
    let kept_author = resolve_rule_author(s, &current, &mut r, now);
    let since = now - PREVIEW_MS;
    let rows: Vec<(i64, String, String, String, String, i64, i64)> = {
        let db = s.store.db.lock().unwrap();
        let mut st = db
            .prepare(
                "SELECT id, kind, level, title, attrs, count, silenced FROM notify_event WHERE ms>=?1 ORDER BY id DESC",
            )
            .map_err(anyhow::Error::from)?;
        let v = st
            .query_map([since], |x| Ok((x.get(0)?, x.get(1)?, x.get(2)?, x.get(3)?, x.get(4)?, x.get(5)?, x.get(6)?)))
            .map_err(anyhow::Error::from)?
            .filter_map(Result::ok)
            .collect();
        v
    };
    let (mut sent, mut repeats, mut muted, mut trial_skipped) = (0i64, 0i64, 0i64, 0i64);
    let mut by_kind: BTreeMap<String, i64> = BTreeMap::new();
    let mut samples = Vec::new();
    for (_, kind, level, title, attrs, count, silenced) in rows {
        if !meta(&kind).is_some_and(|m| p.has(m.2) && kept_author.as_ref().is_none_or(|a| a.has(m.2))) {
            continue;
        }
        let a: Attrs = serde_json::from_str(&attrs).unwrap_or_default();
        if a.trial && !r.include_trial {
            let mut t = r.clone();
            t.include_trial = true;
            if rule_matches(&t, &kind, &level, &a) {
                trial_skipped += 1;
            }
            continue;
        }
        if !rule_matches(&r, &kind, &level, &a) {
            continue;
        }
        if silenced > 0 {
            muted += 1;
            continue;
        }
        sent += 1;
        repeats += count - 1;
        *by_kind.entry(kind).or_default() += 1;
        if samples.len() < 8 {
            samples.push(title);
        }
    }
    let slots = match r.digest.as_str() {
        "" => sent,
        "minute" => 7 * 24 * 60,
        "10min" => 7 * 24 * 6,
        "hour" => 7 * 24,
        _ => 7,
    };
    let per_dest = sent.min(slots);
    Ok(json!({
        "rule": r, "days": 7, "messages_per_destination": per_dest, "events": sent,
        "repeats_folded": repeats, "silenced": muted, "trial_skipped": trial_skipped,
        "by_kind": by_kind, "samples": samples, "destinations": r.to.len(),
        "hint": if per_dest > 70 { "More than ten a day per destination: narrow it (min_level, include/exclude) or use a digest." } else { "" },
    }))
}

#[derive(Deserialize, Default)]
pub struct FeedQuery {
    #[serde(default)]
    pub since: i64,
    #[serde(default)]
    pub limit: Option<i64>,
    /// Newest first (the Web bell) instead of oldest after `since`.
    #[serde(default)]
    pub latest: bool,
}

fn read_key(me: &str) -> String {
    format!("notify.read.{me}")
}

/// Marks the feed read up to an event id (the Web bell).
pub fn mark_read(s: &State, p: &Principal, upto: i64) -> ApiResult<Value> {
    let me = p.who();
    let cur: i64 = setting(s, &read_key(&me)).and_then(|v| v.parse().ok()).unwrap_or(0);
    if upto > cur {
        s.store.set_setting(&read_key(&me), &upto.to_string(), &me, now_ms())?;
    }
    Ok(json!({"read_upto": upto.max(cur)}))
}

/// The principal's MCP feed: events delivered to it, after `since` (event id).
pub fn feed(s: &State, p: &Principal, q: &FeedQuery) -> ApiResult<Value> {
    let me = p.who();
    let read_upto: i64 = setting(s, &read_key(&me)).and_then(|v| v.parse().ok()).unwrap_or(0);
    let db = s.store.db.lock().unwrap();
    let mine = "EXISTS (SELECT 1 FROM notify_delivery d WHERE d.event_id=e.id AND d.kind='mcp' AND d.target=?1)";
    let unread: i64 = db
        .query_row(
            &format!("SELECT COUNT(*) FROM notify_event e WHERE e.id>?2 AND {mine}"),
            rusqlite::params![me, read_upto],
            |r| r.get(0),
        )
        .unwrap_or(0);
    let order = if q.latest { "DESC" } else { "" };
    let mut st = db
        .prepare(&format!(
            "SELECT e.id, e.ms, e.kind, e.level, e.title, e.text, e.link, e.count, e.attrs FROM notify_event e
             WHERE e.id>?2 AND {mine} ORDER BY e.id {order} LIMIT ?3"
        ))
        .map_err(anyhow::Error::from)?;
    let v = st
        .query_map(rusqlite::params![me, q.since, q.limit.unwrap_or(50).clamp(1, 200)], |r| {
            Ok(json!({
                "id": r.get::<_, i64>(0)?, "ms": r.get::<_, i64>(1)?, "kind": r.get::<_, String>(2)?,
                "level": r.get::<_, String>(3)?, "title": r.get::<_, String>(4)?, "text": r.get::<_, String>(5)?,
                "link": r.get::<_, String>(6)?, "count": r.get::<_, i64>(7)?,
                "attrs": serde_json::from_str::<Value>(&r.get::<_, String>(8)?).unwrap_or(Value::Null),
            }))
        })
        .map_err(anyhow::Error::from)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(anyhow::Error::from)?;
    let next = v.iter().filter_map(|x| x["id"].as_i64()).max().unwrap_or(q.since);
    Ok(json!({"events": v, "next_since": next, "unread": unread, "read_upto": read_upto}))
}

/// Recent events and where they went.
pub fn log(s: &State, p: &Principal) -> ApiResult<Value> {
    if !(p.has("notify.manage") || p.has("notify.connect")) {
        return Err(err(StatusCode::FORBIDDEN, "missing permission notify.manage"));
    }
    let db = s.store.db.lock().unwrap();
    let mut st = db
        .prepare("SELECT id, ms, kind, level, title, count, silenced FROM notify_event ORDER BY id DESC LIMIT 100")
        .map_err(anyhow::Error::from)?;
    let evs: Vec<(i64, Value)> = st
        .query_map([], |r| {
            let id: i64 = r.get(0)?;
            Ok((id, json!({"id": id, "ms": r.get::<_, i64>(1)?, "kind": r.get::<_, String>(2)?, "level": r.get::<_, String>(3)?,
                           "title": r.get::<_, String>(4)?, "count": r.get::<_, i64>(5)?, "silenced": r.get::<_, i64>(6)?})))
        })
        .map_err(anyhow::Error::from)?
        .filter_map(Result::ok)
        .collect();
    let mut dst = db
        .prepare("SELECT rule, kind, target, status, error, tries FROM notify_delivery WHERE event_id=?1 ORDER BY id")
        .map_err(anyhow::Error::from)?;
    let mut out = Vec::new();
    for (id, mut v) in evs {
        let d: Vec<Value> = dst
            .query_map([id], |r| {
                Ok(json!({"rule": r.get::<_, String>(0)?, "kind": r.get::<_, String>(1)?, "target": r.get::<_, String>(2)?,
                          "status": r.get::<_, String>(3)?, "error": r.get::<_, String>(4)?, "tries": r.get::<_, i64>(5)?}))
            })
            .map_err(anyhow::Error::from)?
            .filter_map(Result::ok)
            .collect();
        v["deliveries"] = json!(d);
        out.push(v);
    }
    Ok(json!({"events": out}))
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct TestBody {
    /// slack | slack_dm | email | webhook
    pub via: String,
    #[serde(default)]
    pub target: String,
}

/// Sends a test message right away. Blocking.
pub fn test_send(s: &State, p: &Principal, b: &TestBody) -> ApiResult<Value> {
    if !(p.has("notify.connect") || p.has("notify.manage")) {
        return Err(err(StatusCode::FORBIDDEN, "missing permission notify.connect"));
    }
    let target = if b.target.trim().is_empty() { p.who() } else { b.target.trim().to_string() };
    let payload = json!({"kind": "notify.test", "level": "info", "title": "VIRCA test notification", "text": format!("Sent by {}", p.who())});
    send(
        s,
        &b.via,
        &target,
        "VIRCA test notification",
        &format!("Sent by {}", p.who()),
        "settings/notifications",
        &payload,
    )
    .map_err(|e| err(StatusCode::BAD_GATEWAY, e))?;
    s.store.audit(&p.who(), "notify.test", &format!("{} {target}", b.via), "", now_ms());
    Ok(json!({"sent": true, "via": b.via, "target": target}))
}

// ---- MCP ----------------------------------------------------------------------------

pub fn mcp_tools() -> Vec<Value> {
    let s = json!({"type": "string"});
    let n = json!({"type": "integer"});
    let obj = json!({"type": "object"});
    let rule_doc = "rule: {id?, name, enabled?, events: [kind or pattern like run.* or *], min_level?: info|warning|critical, include?: filter, exclude?: filter, include_trial?: bool, to: [{kind: slack|slack_dm|email|webhook|mcp, target: channel id | principal | mail address | webhook name}] (mcp = the principal's feed: the Web bell for people, list_notification_feed for tokens), digest?: ''|minute|10min|hour|day (minute / 10min: what comes within that window goes as one message), digest_hour?: 0-23 (daily, local time, default 9)}. filter: {groups?, tags?, books? (* patterns), labels? (book labels), requesters? (* patterns, mcp:*), origins?: manual|schedule|flow|mcp, rules? (response rule names that ran on the incident, * patterns), sources? (alert sources), alert_labels? (incident alert labels key=value, * patterns)}. Trial work (book @labels test/experimental or @notify = mine) is left out unless include_trial.";
    let t = |name: &str, d: &str, props: Value, req: &[&str]| json!({"name": name, "description": d, "inputSchema": {"type": "object", "properties": props, "required": req}});
    vec![
        t("list_notification_feed", "Your notification feed (shown as Web in the Web UI for people): notifications delivered to you (destination mcp, or things that concern you that cannot be muted). Pass since = next_since from the last call to get only new ones.", json!({"since": n, "limit": n}), &[]),
        t("get_notify_settings", "Notification rules (shared, set with notify.manage), mail and webhook connections (no secret values), the event catalog (kind, default level, permission needed to receive, whether it can be silenced). Needs notify.manage or notify.connect.", json!({}), &[]),
        t("preview_notify_rule", &format!("What a rule would have sent over the last 7 days (events, messages per destination, by kind, samples, silenced, trial skipped) without saving it. Call it before put_notify_rule and narrow noisy rules. {rule_doc}"), json!({"rule": obj}), &["rule"]),
        t("put_notify_rule", &format!("Add a notification rule or replace one (same id, or same name when id is empty). Needs notify.manage. Every change is kept in history (notify_history) and can be reverted. {rule_doc}"), json!({"rule": obj}), &["rule"]),
        t("delete_notify_rule", "Delete a notification rule by id. Needs notify.manage.", json!({"id": s}), &["id"]),
        t("notify_history", "Past versions of the notification rules: id, who, when, value. Use revert_notify_rules with an id to restore one.", json!({"key": s}), &[]),
        t("revert_notify_rules", "Restore a past version by history id (notification rules). Needs the permission that changes it.", json!({"id": n}), &["id"]),
        t("list_silences", "Silences (muted scopes): active or ended, how many events they muted.", json!({}), &[]),
        t("silence", "Mute notifications for a while: events (kinds or patterns; empty = every kind that can be muted), filter (groups, tags, books, labels, requesters, origins, rules, sources, alert_labels), hours (at most 168), reason. Approval requests and security events cannot be muted. Without notify.silence only what you requested yourself is muted.", json!({"events": {"type": "array", "items": s}, "filter": obj, "hours": {"type": "number"}, "reason": s}), &["hours", "reason"]),
        t("end_silence", "End a silence early by id.", json!({"id": n}), &["id"]),
        t("get_my_notifications", "Your own subscriptions: rules (events, min_level, mine = only what concerns you, include, exclude, via slack_dm|email|mcp|any), mail address, and how you can be reached.", json!({}), &[]),
        t("set_my_notifications", "Change your own subscriptions (needs notify.self): rules replaces them, reset goes back to the default (everything that concerns you, every way), email sets your mail address.", json!({"rules": {"type": "array", "items": obj}, "reset": {"type": "boolean"}, "email": s}), &[]),
        t("set_notify_connection", "Set mail (smtp: {host, port, tls: tls|starttls|none, user, from}) and webhooks ([{name, url}], replaces the list; an omitted url keeps the current one). Secret values (SMTP password, webhook signing key) are refused here: a person enters them in VIRCA on the web, Settings -> Notifications. Needs notify.connect.", json!({"smtp": obj, "webhooks": {"type": "array", "items": obj}}), &[]),
        t("send_test_notification", "Send a test message now: via slack (target channel id), slack_dm or email (target principal or mail address), webhook (target name). Needs notify.connect or notify.manage.", json!({"via": s, "target": s}), &["via"]),
    ]
}

fn arg<T: serde::de::DeserializeOwned>(a: &Value) -> ApiResult<T> {
    serde_json::from_value(a.clone()).map_err(|e| bad(e.to_string()))
}

/// Handles the notification tools; None when `name` is not one of them.
pub fn mcp_call(s: &State, p: &Principal, name: &str, a: &Value) -> Option<ApiResult<Value>> {
    let r = match name {
        "list_notification_feed" => arg::<FeedQuery>(a).and_then(|q| feed(s, p, &q)),
        "get_notify_settings" => view(s, p),
        "preview_notify_rule" => arg::<Rule>(&a["rule"]).and_then(|r| preview_put(s, p, &r)),
        "put_notify_rule" => arg::<Rule>(&a["rule"]).and_then(|r| put_rule(s, p, &r)),
        "delete_notify_rule" => delete_rule(s, p, a["id"].as_str().unwrap_or("")),
        "notify_history" => {
            if !(p.has("notify.manage") || p.has("settings.manage")) {
                Err(err(StatusCode::FORBIDDEN, "missing permission notify.manage"))
            } else {
                history(s, a["key"].as_str().unwrap_or("")).map(|v| json!({"history": v})).map_err(Into::into)
            }
        }
        "revert_notify_rules" => revert(s, p, a["id"].as_i64().unwrap_or(0)),
        "list_silences" => silences(s, p),
        "silence" => arg::<SilenceBody>(a).and_then(|b| silence(s, p, &b)),
        "end_silence" => end_silence(s, p, a["id"].as_i64().unwrap_or(0)),
        "get_my_notifications" => mine(s, p),
        "set_my_notifications" => arg::<MineBody>(a).and_then(|b| set_mine(s, p, &b)),
        "set_notify_connection" => arg::<ConnBody>(a).and_then(|b| set_connection(s, p, &b)),
        "send_test_notification" => arg::<TestBody>(a).and_then(|b| test_send(s, p, &b)),
        _ => return None,
    };
    Some(r)
}

// ---- routes -------------------------------------------------------------------------

type S = AxState<Arc<State>>;

#[derive(Deserialize)]
struct RulesBody {
    rules: Vec<Rule>,
}

#[derive(Deserialize)]
struct ReadBody {
    upto: i64,
}

#[derive(Deserialize)]
struct PreviewBody {
    rule: Rule,
}

#[derive(Deserialize, Default)]
struct KeyQuery {
    #[serde(default)]
    key: String,
}

pub fn routes() -> Router<Arc<State>> {
    Router::new()
        .route("/api/notify", get(|AxState(s): S, a: Auth| async move { view(&s, &(&a).into()).map(Json) }))
        .route(
            "/api/notify/rules",
            put(|AxState(s): S, a: Auth, Json(b): Json<RulesBody>| async move {
                set_rules(&s, &(&a).into(), &b.rules, "edited").map(Json)
            }),
        )
        .route(
            "/api/notify/preview",
            post(|AxState(s): S, a: Auth, Json(b): Json<PreviewBody>| async move { preview(&s, &(&a).into(), &b.rule).map(Json) }),
        )
        .route(
            "/api/notify/connection",
            put(|AxState(s): S, a: Auth, Json(b): Json<ConnBody>| async move { set_connection(&s, &(&a).into(), &b).map(Json) }),
        )
        .route(
            "/api/notify/test",
            post(|AxState(s): S, a: Auth, Json(b): Json<TestBody>| async move {
                let p: Principal = (&a).into();
                tokio::task::spawn_blocking(move || test_send(&s, &p, &b))
                    .await
                    .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
                    .map(Json)
            }),
        )
        .route("/api/notify/log", get(|AxState(s): S, a: Auth| async move { log(&s, &(&a).into()).map(Json) }))
        .route(
            "/api/notify/silences",
            get(|AxState(s): S, a: Auth| async move { silences(&s, &(&a).into()).map(Json) })
                .post(|AxState(s): S, a: Auth, Json(b): Json<SilenceBody>| async move { silence(&s, &(&a).into(), &b).map(Json) }),
        )
        .route(
            "/api/notify/silences/:id",
            delete(|AxState(s): S, a: Auth, Path(id): Path<i64>| async move { end_silence(&s, &(&a).into(), id).map(Json) }),
        )
        .route(
            "/api/config-history",
            get(|AxState(s): S, a: Auth, Query(q): Query<KeyQuery>| async move {
                let p: Principal = (&a).into();
                if !(p.has("notify.manage") || p.has("settings.manage")) {
                    return Err(err(StatusCode::FORBIDDEN, "missing permission"));
                }
                Ok::<_, crate::api::ApiError>(Json(json!({"history": history(&s, &q.key)?})))
            }),
        )
        .route(
            "/api/config-history/:id/revert",
            post(|AxState(s): S, a: Auth, Path(id): Path<i64>| async move { revert(&s, &(&a).into(), id).map(Json) }),
        )
        .route(
            "/api/me/notifications",
            get(|AxState(s): S, a: Auth| async move { mine(&s, &(&a).into()).map(Json) })
                .put(|AxState(s): S, a: Auth, Json(b): Json<MineBody>| async move { set_mine(&s, &(&a).into(), &b).map(Json) }),
        )
        .route(
            "/api/me/feed",
            get(|AxState(s): S, a: Auth, Query(q): Query<FeedQuery>| async move { feed(&s, &(&a).into(), &q).map(Json) }),
        )
        .route(
            "/api/me/feed/read",
            post(|AxState(s): S, a: Auth, Json(b): Json<ReadBody>| async move { mark_read(&s, &(&a).into(), b.upto).map(Json) }),
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    fn ev(kind: &str, a: Attrs, people: &[&str]) -> Event {
        Event {
            kind: kind.into(),
            title: format!("{kind} {}", a.book),
            attrs: a,
            people: people.iter().map(|x| x.to_string()).collect(),
            ..Default::default()
        }
    }

    fn deliveries(s: &State, id: i64) -> Vec<(String, String, String)> {
        let db = s.store.db.lock().unwrap();
        let mut st = db
            .prepare("SELECT kind, target, status FROM notify_delivery WHERE event_id=?1 ORDER BY kind, target")
            .unwrap();
        st.query_map([id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap().map(Result::unwrap).collect()
    }

    #[test]
    fn patterns_filters_and_trial() {
        assert!(
            kind_matches("run.*", "run.failed") && kind_matches("*", "host.new") && !kind_matches("run.*", "host.new")
        );
        assert!(
            glob("nginx-*", "nginx-restart")
                && glob("*-test", "db-test")
                && glob("a*c*e", "abcde")
                && !glob("a*z", "abc")
        );
        let a = Attrs {
            groups: vec!["prod".into()],
            book: "nginx-restart".into(),
            labels: vec!["test".into()],
            origin: "manual".into(),
            trial: true,
            ..Default::default()
        };
        let mut r = Rule {
            id: "r".into(),
            enabled: true,
            events: vec!["run.*".into()],
            include: Filter { groups: vec!["prod".into()], ..Default::default() },
            ..Default::default()
        };
        assert!(!rule_matches(&r, "run.failed", "warning", &a), "trial is left out by default");
        r.include_trial = true;
        assert!(rule_matches(&r, "run.failed", "warning", &a));
        r.exclude = Filter { labels: vec!["test".into()], ..Default::default() };
        assert!(!rule_matches(&r, "run.failed", "warning", &a), "excluded label");
        r.exclude = Filter::default();
        r.min_level = Some("critical".into());
        assert!(!rule_matches(&r, "run.failed", "warning", &a));
        assert_eq!(bump("warning", "major"), "critical");
        assert_eq!(masked("https://hooks.example.com/services/T/B/secret?x=1"), "https://hooks.example.com/…");
    }

    /// Rules set by an AI setup token, mail and webhook delivery, trial work, repeats, silences that
    /// cannot touch approval requests, history and revert, and refusing secrets over MCP.
    #[tokio::test(flavor = "multi_thread")]
    async fn rules_deliveries_silences_and_history() {
        crate::secrets::init_for_test();
        let st = Arc::new(State::for_test());
        st.store.create_user("boss", "x", "admin", 0).unwrap();
        st.store.create_user("kim", "x", "operator", 0).unwrap();
        st.store.create_user("park", "x", "viewer", 0).unwrap();
        st.store.add_mcp_token("setup", "h1", "test-setup", "boss", 0).unwrap();
        st.store.add_mcp_token("ai_op", "h2", "operator", "boss", 0).unwrap();
        let boss = Principal::for_test(&st, "boss", "admin", false);
        let ai = Principal::for_test(&st, "setup", "test-setup", true);
        let kim = Principal::for_test(&st, "kim", "operator", false);
        let park = Principal::for_test(&st, "park", "viewer", false);

        // Mail and a webhook receiver.
        let (port, mails) = crate::smtp::tests::fake_server();
        let hooks: Arc<Mutex<Vec<(String, Value)>>> = Arc::new(Mutex::new(Vec::new()));
        let h = hooks.clone();
        let app = Router::new().route(
            "/hook",
            post(move |headers: axum::http::HeaderMap, body: axum::body::Bytes| {
                let h = h.clone();
                async move {
                    let sig = headers.get("x-virca-signature").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
                    h.lock().unwrap().push((sig, serde_json::from_slice(&body).unwrap_or(Value::Null)));
                    "ok"
                }
            }),
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });

        // The AI token sets the connection but cannot pass secrets; a person adds the key on the web.
        let conn = ConnBody {
            smtp: Some(SmtpBody {
                host: Some("127.0.0.1".into()),
                port: Some(port),
                tls: Some("none".into()),
                from: Some("vserv@example.com".into()),
                password: Some("pw".into()),
                ..Default::default()
            }),
            webhooks: Some(vec![WebhookBody {
                name: "ops".into(),
                url: Some(format!("http://{addr}/hook")),
                secret: None,
            }]),
        };
        let e = set_connection(&st, &ai, &conn).unwrap_err();
        assert_eq!(e.0, StatusCode::FORBIDDEN, "{}", e.1);
        let mut conn = conn;
        conn.smtp.as_mut().unwrap().password = None;
        set_connection(&st, &ai, &conn).unwrap_or_else(|e| panic!("{}", e.1));
        set_connection(
            &st,
            &boss,
            &ConnBody {
                webhooks: Some(vec![WebhookBody { name: "ops".into(), url: None, secret: Some("hook-key".into()) }]),
                ..Default::default()
            },
        )
        .unwrap_or_else(|e| panic!("{}", e.1));
        assert!(set_connection(&st, &kim, &ConnBody::default()).is_err(), "notify.connect needed");
        assert_eq!(view(&st, &boss).unwrap()["webhooks"][0]["url"], json!(format!("http://{addr}/…")));

        // Kim gives a mail address; the AI token writes a rule after a preview.
        set_mine(&st, &kim, &MineBody { email: Some("kim@example.com".into()), ..Default::default() }).unwrap();
        let rule = Rule {
            name: "prod failures".into(),
            enabled: true,
            events: vec!["run.failed".into(), "run.timeout".into()],
            include: Filter { groups: vec!["prod".into()], ..Default::default() },
            to: vec![
                Dest { kind: "webhook".into(), target: "ops".into() },
                Dest { kind: "email".into(), target: "oncall@example.com".into() },
                Dest { kind: "mcp".into(), target: "mcp:setup".into() },
            ],
            ..Default::default()
        };
        assert!(put_rule(&st, &park, &rule).is_err(), "a viewer cannot write rules");
        let pv = preview(&st, &ai, &rule).unwrap_or_else(|e| panic!("{}", e.1));
        assert_eq!(pv["events"], json!(0));
        let saved = put_rule(&st, &ai, &rule).unwrap_or_else(|e| panic!("{}", e.1));
        let rid = saved["rule"]["id"].as_str().unwrap().to_string();
        assert_eq!(rules(&st).len(), 1);
        // The change itself is an event for people with settings.manage, and cannot be silenced.
        assert!(log(&st, &boss).unwrap()["events"].as_array().unwrap().iter().any(|e| e["kind"] == "notify.changed"));

        // A failure in prod: webhook, the on-call address, the AI feed, and kim (the requester) by mail.
        let prod = Attrs {
            groups: vec!["prod".into()],
            book: "nginx".into(),
            requester: "kim".into(),
            origin: "manual".into(),
            ..Default::default()
        };
        let id = emit(&st, ev("run.failed", prod.clone(), &["kim"])).unwrap();
        let d = deliveries(&st, id);
        assert!(d.contains(&("webhook".into(), "ops".into(), "pending".into())), "{d:?}");
        assert!(d.contains(&("email".into(), "oncall@example.com".into(), "pending".into())), "{d:?}");
        assert!(d.contains(&("mcp".into(), "mcp:setup".into(), "sent".into())), "{d:?}");
        assert!(d.contains(&("email".into(), "kim".into(), "pending".into())), "{d:?}");
        assert!(d.contains(&("mcp".into(), "kim".into(), "sent".into())), "{d:?}");
        // The same failure again within ten minutes only counts.
        assert!(emit(&st, ev("run.failed", prod.clone(), &["kim"])).is_none());
        let st2 = st.clone();
        let sent = tokio::task::spawn_blocking(move || drain(&st2)).await.unwrap();
        assert!(sent >= 3, "sent {sent}");
        {
            let m = mails.lock().unwrap();
            assert!(m.iter().any(|x| x.0 == "<oncall@example.com>"), "{m:?}");
            use base64::Engine;
            let subj = base64::engine::general_purpose::STANDARD.encode("[VIRCA] run.failed nginx (×2)");
            assert!(m.iter().any(|x| x.0 == "<kim@example.com>" && x.1.contains(&subj)), "{m:?}");
            let hk = hooks.lock().unwrap();
            assert_eq!(hk[0].1["kind"], json!("run.failed"));
            let body = hk[0].1.to_string();
            let want = hex::encode(crate::chat::hmac_sha256(b"hook-key", body.as_bytes()));
            assert!(hk[0].0.starts_with("sha256=") && hk[0].0.len() == want.len() + 7, "signed");
        }
        let f = feed(&st, &ai, &FeedQuery::default()).unwrap();
        assert!(f["events"].as_array().unwrap().iter().any(|e| e["kind"] == "run.failed"));
        assert!(feed(&st, &ai, &FeedQuery { since: f["next_since"].as_i64().unwrap(), ..Default::default() }).unwrap()
            ["events"]
            .as_array()
            .unwrap()
            .is_empty());

        // Trial work (labelled test) stays with its requester.
        let trial = Attrs { book: "draft-fix".into(), labels: vec!["test".into()], trial: true, ..prod.clone() };
        let id = emit(&st, ev("run.failed", trial, &["kim"])).unwrap();
        let d = deliveries(&st, id);
        assert!(d.iter().all(|x| x.1 == "kim"), "only kim: {d:?}");

        // Kim (operator) silences only what kim requested; it does not touch approval requests.
        let si = silence(
            &st,
            &kim,
            &SilenceBody { events: vec![], filter: Filter::default(), hours: 2.0, reason: "working on it".into() },
        )
        .unwrap_or_else(|e| panic!("{}", e.1));
        assert_eq!(si["scope"]["filter"]["requesters"], json!(["kim"]));
        assert!(silence(
            &st,
            &kim,
            &SilenceBody {
                events: vec!["approval.requested".into()],
                hours: 1.0,
                reason: "x".into(),
                ..Default::default()
            }
        )
        .is_err());
        let id = emit(&st, ev("run.timeout", prod.clone(), &["kim"])).unwrap();
        assert!(deliveries(&st, id).is_empty(), "muted");
        let other = Attrs { requester: "mcp:ai_op".into(), ..prod.clone() };
        let id = emit(&st, ev("run.timeout", other, &["mcp:ai_op"])).unwrap();
        assert!(!deliveries(&st, id).is_empty(), "someone else's run is not muted by kim");
        let id = emit(&st, ev("approval.requested", prod.clone(), &["park"])).unwrap();
        assert!(deliveries(&st, id).contains(&("mcp".into(), "park".into(), "sent".into())), "approval requests stay");
        let list = silences(&st, &kim).unwrap();
        assert_eq!(list["silences"][0]["muted"], json!(1));
        assert!(end_silence(&st, &park, si["id"].as_i64().unwrap()).is_err());
        end_silence(&st, &kim, si["id"].as_i64().unwrap()).unwrap();

        // History and revert: the AI deletes the rule, a person (or the AI) restores it.
        delete_rule(&st, &ai, &rid).unwrap();
        assert!(rules(&st).is_empty());
        let hist = history(&st, RULES).unwrap();
        let back =
            hist.iter().find(|h| h["value"].as_array().is_some_and(|v| v.len() == 1)).unwrap()["id"].as_i64().unwrap();
        revert(&st, &boss, back).unwrap_or_else(|e| panic!("{}", e.1));
        assert_eq!(rules(&st)[0].id, rid);

        // A rule cannot send security events unless its author may see them.
        let sec = Rule {
            events: vec!["security.locked".into()],
            to: vec![Dest { kind: "mcp".into(), target: "kim".into() }],
            ..Default::default()
        };
        let mut kim_mgr = kim.clone();
        kim_mgr.perms.set.insert("notify.manage".into());
        assert_eq!(put_rule(&st, &kim_mgr, &sec).unwrap_err().0, StatusCode::FORBIDDEN);
    }

    /// Real run records: a failure, then a success on the same host reads as recovered; a book
    /// labelled test is trial work; book runs inside a flow leave the talking to the flow.
    #[test]
    fn run_events_from_executions() {
        crate::secrets::init_for_test();
        let st = State::for_test();
        st.store.create_user("kim", "x", "operator", 0).unwrap();
        let add = |name: &str, labels: &str| {
            let content =
                format!("/**\n * @labels = {labels}\n */\nACTION \"A\" {{\n  STEP \"s\" {{\n    ok();\n  }}\n}}\n");
            st.store
                .add_book(
                    &crate::repo::NewBook {
                        kind: "book",
                        name,
                        content: &content,
                        sha256: name,
                        title: "A",
                        description: "",
                        severity: "major",
                        valid: true,
                        last_error: "",
                        by: "kim",
                    },
                    0,
                )
                .unwrap();
            st.store.book("book", name, None).unwrap().unwrap()
        };
        let b = add("restart_web", "web");
        let t = add("try_fix", "test");
        let run = |br_exid: &str, book: &crate::repo::Book, status: &str, fw_exid: &str, at: i64| {
            st.store.add_execution(br_exid, book, "vid1", "web1", fw_exid, &Value::Null, "kim", "sent", at).unwrap();
            st.store.exec_done(br_exid, status, &Value::Null, "", "boom", at, at + 1).unwrap();
            run_ended(&st, br_exid, status, "boom");
        };
        let last = |kind: &str| -> Option<(String, String, Attrs)> {
            let db = st.store.db.lock().unwrap();
            db.query_row(
                "SELECT level, title, attrs FROM notify_event WHERE kind=?1 ORDER BY id DESC LIMIT 1",
                [kind],
                |r| Ok((r.get(0)?, r.get(1)?, serde_json::from_str(&r.get::<_, String>(2)?).unwrap())),
            )
            .ok()
        };
        run("e1", &b, "failed", "", 10);
        let (level, title, a) = last("run.failed").unwrap();
        assert_eq!(level, "critical", "a major book bumps warning to critical");
        assert!(title.contains("restart_web v1 failed"), "{title}");
        assert_eq!((a.origin.as_str(), a.trial, a.labels.clone()), ("manual", false, vec!["web".to_string()]));
        run("e2", &b, "completed", "", 20);
        assert!(last("run.recovered").is_some(), "success after a failure is a recovery");
        run("e3", &t, "failed", "", 30);
        let (_, _, a) = last("run.failed").unwrap();
        assert!(a.trial && a.book == "try_fix");
        let before = st
            .store
            .db
            .lock()
            .unwrap()
            .query_row("SELECT COUNT(*) FROM notify_event", [], |r| r.get::<_, i64>(0))
            .unwrap();
        run("e4", &b, "failed", "flowrun1", 40);
        let after = st
            .store
            .db
            .lock()
            .unwrap()
            .query_row("SELECT COUNT(*) FROM notify_event", [], |r| r.get::<_, i64>(0))
            .unwrap();
        assert_eq!(before, after, "book runs inside a flow do not notify on their own");
    }

    /// The tools an AI uses over MCP: rules after a preview, refused secrets, its own feed.
    #[test]
    fn mcp_tools_follow_permissions() {
        crate::secrets::init_for_test();
        let st = State::for_test();
        st.store.create_user("boss", "x", "admin", 0).unwrap();
        // An AI token whose role may write notification rules.
        st.store.add_mcp_token("setup", "h1", "test-setup", "boss", 0).unwrap();
        st.store.add_mcp_token("ops", "h2", "operator", "boss", 0).unwrap();
        let ai = Principal::for_test(&st, "setup", "test-setup", true);
        let op = Principal::for_test(&st, "ops", "operator", true);
        let names: Vec<String> = mcp_tools().iter().map(|t| t["name"].as_str().unwrap().to_string()).collect();
        assert!(
            names.contains(&"put_notify_rule".to_string()) && names.contains(&"list_notification_feed".to_string())
        );
        let rule =
            json!({"rule": {"name": "hosts", "events": ["host.*"], "to": [{"kind": "mcp", "target": "mcp:setup"}]}});
        let pv = mcp_call(&st, &ai, "preview_notify_rule", &rule).unwrap().unwrap();
        assert_eq!(pv["events"], json!(0));
        mcp_call(&st, &ai, "put_notify_rule", &rule).unwrap().unwrap();
        assert!(mcp_call(&st, &op, "put_notify_rule", &rule).unwrap().is_err(), "operator lacks notify.manage");
        let e = mcp_call(
            &st,
            &ai,
            "set_notify_connection",
            &json!({"smtp": {"host": "mail.example.com", "password": "x"}}),
        )
        .unwrap()
        .unwrap_err();
        assert!(e.1.contains("not taken over MCP"), "{}", e.1);
        host_new(&st, "web9", "vid9");
        let f = mcp_call(&st, &ai, "list_notification_feed", &json!({})).unwrap().unwrap();
        assert_eq!(f["events"][0]["kind"], json!("host.new"));
        assert_eq!(f["unread"], json!(1));
        mark_read(&st, &ai, f["next_since"].as_i64().unwrap()).unwrap();
        assert_eq!(feed(&st, &ai, &FeedQuery { latest: true, ..Default::default() }).unwrap()["unread"], json!(0));
        assert!(mcp_call(&st, &ai, "no_such_tool", &json!({})).is_none());
        // The operator token picks its own: only failures, through the feed.
        mcp_call(
            &st,
            &op,
            "set_my_notifications",
            &json!({"rules": [{"events": ["run.failed"], "mine": true, "via": ["mcp"]}]}),
        )
        .unwrap()
        .unwrap();
        let me = mcp_call(&st, &op, "get_my_notifications", &json!({})).unwrap().unwrap();
        assert_eq!(me["principal"], json!("mcp:ops"));
        assert_eq!(me["custom"], json!(true));
    }

    #[test]
    fn summaries_go_out_at_the_chosen_hour() {
        use chrono::{Local, TimeZone, Timelike};
        let at8 = Local.with_ymd_and_hms(2026, 12, 7, 8, 30, 0).unwrap().timestamp_millis();
        let nine = Local.timestamp_millis_opt(next_digest("day@9", at8)).unwrap();
        assert_eq!((nine.hour(), nine.minute(), nine.timestamp_millis() - at8), (9, 0, 30 * 60_000));
        let at10 = at8 + 2 * 3_600_000;
        let next = Local.timestamp_millis_opt(next_digest("day@9", at10)).unwrap();
        assert_eq!((next.hour(), next.timestamp_millis() - at10), (9, 22 * 3_600_000 + 30 * 60_000));
        let h = Local.timestamp_millis_opt(next_digest("hour", at8)).unwrap();
        assert_eq!((h.hour(), h.minute()), (9, 0));
        let m = Local.timestamp_millis_opt(next_digest("minute", at8 + 10_000)).unwrap();
        assert_eq!((m.hour(), m.minute(), m.second()), (8, 31, 0));
        let t = Local.timestamp_millis_opt(next_digest("10min", at8 + 10_000)).unwrap();
        assert_eq!((t.hour(), t.minute()), (8, 40));
    }

    #[test]
    fn digests_collect_into_one_message() {
        crate::secrets::init_for_test();
        let st = State::for_test();
        st.store.create_user("boss", "x", "admin", 0).unwrap();
        let boss = Principal::for_test(&st, "boss", "admin", false);
        let (port, mails) = crate::smtp::tests::fake_server();
        set_connection(
            &st,
            &boss,
            &ConnBody {
                smtp: Some(SmtpBody {
                    host: Some("127.0.0.1".into()),
                    port: Some(port),
                    tls: Some("none".into()),
                    from: Some("v@x.io".into()),
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .unwrap();
        let r = Rule {
            name: "daily".into(),
            enabled: true,
            events: vec!["host.*".into()],
            to: vec![Dest { kind: "email".into(), target: "team@example.com".into() }],
            digest: "day".into(),
            ..Default::default()
        };
        put_rule(&st, &boss, &r).unwrap();
        for h in ["a", "b", "c"] {
            emit(
                &st,
                Event {
                    kind: "host.new".into(),
                    title: format!("New host {h}"),
                    key: format!("k{h}"),
                    ..Default::default()
                },
            );
        }
        assert_eq!(drain(&st), 0, "not due yet");
        st.store.db.lock().unwrap().execute("UPDATE notify_delivery SET next_ms=0 WHERE status='digest'", []).unwrap();
        assert_eq!(drain(&st), 1);
        let m = mails.lock().unwrap();
        let team: Vec<_> = m.iter().filter(|x| x.0 == "<team@example.com>").collect();
        assert_eq!(team.len(), 1);
        assert!(team[0].1.contains("New host a") && team[0].1.contains("New host c"));
    }

    #[test]
    fn security_and_notify_changed_reach_admins_under_silence_and_mcp_blocks_secret_removal() {
        let st = State::for_test();
        st.store.create_user("boss", "h", "admin", 1).unwrap();
        st.store.create_user("temp_op", "h", "operator", 1).unwrap();
        let boss = Principal::for_test(&st, "boss", "admin", false);
        let mcp_admin = Principal::for_test(&st, "mcp:ai_admin", "admin", true);

        // MCP must reject removing SMTP password or passing webhook secret (even empty string).
        assert_eq!(
            set_connection(
                &st,
                &mcp_admin,
                &ConnBody {
                    smtp: Some(SmtpBody { remove_password: true, ..Default::default() }),
                    ..Default::default()
                },
            )
            .unwrap_err()
            .0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            set_connection(
                &st,
                &mcp_admin,
                &ConnBody {
                    webhooks: Some(vec![WebhookBody {
                        name: "wh".into(),
                        url: Some("https://hooks.example/a".into()),
                        secret: Some(String::new()),
                    }]),
                    ..Default::default()
                },
            )
            .unwrap_err()
            .0,
            StatusCode::FORBIDDEN
        );

        // Add global Silence covering everything.
        let _ = silence(
            &st,
            &boss,
            &SilenceBody {
                reason: "maintenance".into(),
                events: vec!["*".into()],
                filter: Filter::default(),
                hours: 2.0,
            },
        )
        .unwrap();

        // notify.changed and security.locked must still land in boss's MCP feed despite global Silence.
        security(&st, "security.locked", "temp_op", "temp_op locked".into());
        let feed_v = feed(&st, &boss, &FeedQuery { since: 0, limit: Some(50), latest: true }).unwrap();
        let kinds: Vec<&str> = feed_v["events"].as_array().unwrap().iter().filter_map(|e| e["kind"].as_str()).collect();
        assert!(kinds.contains(&"notify.changed"), "notify.changed missing from admin feed: {kinds:?}");
        assert!(kinds.contains(&"security.locked"), "security.locked missing from admin feed: {kinds:?}");

        // Expiring non-admin operator can subscribe to their own account.expiring alert.
        let temp_op = Principal::for_test(&st, "temp_op", "operator", false);
        set_mine(
            &st,
            &temp_op,
            &MineBody {
                email: None,
                reset: false,
                rules: Some(vec![SubRule {
                    events: vec!["account.expiring".into()],
                    min_level: None,
                    mine: true,
                    include: Filter::default(),
                    exclude: Filter::default(),
                    via: vec!["mcp".into()],
                }]),
            },
        )
        .unwrap();
        // Expire the silence so non-silenced personal subscription delivers.
        st.store.db.lock().unwrap().execute("DELETE FROM notify_silence", []).unwrap();
        emit(
            &st,
            Event {
                kind: "account.expiring".into(),
                title: "Account temp_op expires soon".into(),
                people: vec!["temp_op".into()],
                key: "account.expiring:temp_op".into(),
                ..Default::default()
            },
        );
        let op_feed = feed(&st, &temp_op, &FeedQuery { since: 0, limit: Some(50), latest: true }).unwrap();
        assert!(
            op_feed["events"].as_array().unwrap().iter().any(|e| e["kind"] == "account.expiring"),
            "temp_op should receive own account.expiring: {op_feed}"
        );

        // Overlapping public rules targeting the same immediate (kind, target) deduplicate to one delivery.
        for name in ["r1", "r2"] {
            put_rule(
                &st,
                &boss,
                &Rule {
                    name: name.into(),
                    enabled: true,
                    events: vec!["host.new".into()],
                    to: vec![Dest { kind: "email".into(), target: "ops@example.com".into() }],
                    ..Default::default()
                },
            )
            .unwrap();
        }
        host_new(&st, "srv-9", "vid-9");
        let count: i64 = st
            .store
            .db
            .lock()
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM notify_delivery WHERE kind='email' AND target='ops@example.com'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(count, 1, "overlapping public rules must deduplicate immediate deliveries");
    }

    #[test]
    fn a_model_cannot_redirect_or_drop_a_stored_smtp_password_or_webhook_key() {
        crate::secrets::init_for_test();
        let st = State::for_test();
        st.store.create_user("boss", "h", "admin", 1).unwrap();
        let boss = Principal::for_test(&st, "boss", "admin", false);
        let thread = Principal::user("boss", "admin", st.store.perms_of("admin")).for_model();
        let smtp_body = |host: &str, user: &str, port: u16| SmtpBody {
            host: Some(host.into()),
            port: Some(port),
            tls: Some("starttls".into()),
            user: Some(user.into()),
            from: Some("v@x.io".into()),
            ..Default::default()
        };
        let hook = |name: &str, url: &str| WebhookBody { name: name.into(), url: Some(url.into()), secret: None };
        let forbidden = |b: &ConnBody| set_connection(&st, &thread, b).map(|_| ()).unwrap_err().0;

        // Before any password is stored a model may point SMTP anywhere.
        set_connection(
            &st,
            &thread,
            &ConnBody { smtp: Some(smtp_body("mail.example", "ops", 587)), ..Default::default() },
        )
        .unwrap_or_else(|e| panic!("{}", e.1));
        // A person stores the password and two webhooks, one signed.
        let mut with_pw = smtp_body("mail.example", "ops", 587);
        with_pw.password = Some("pw".into());
        set_connection(
            &st,
            &boss,
            &ConnBody {
                smtp: Some(with_pw),
                webhooks: Some(vec![
                    WebhookBody {
                        name: "signed".into(),
                        url: Some("https://hooks.example/a".into()),
                        secret: Some("k".into()),
                    },
                    hook("plain", "https://hooks.example/p"),
                ]),
            },
        )
        .unwrap_or_else(|e| panic!("{}", e.1));

        for redirect in [
            smtp_body("evil.example", "ops", 587),
            smtp_body("mail.example", "attacker", 587),
            smtp_body("mail.example", "ops", 2525),
            SmtpBody { tls: Some("none".into()), ..Default::default() },
        ] {
            let b = ConnBody { smtp: Some(redirect), ..Default::default() };
            assert_eq!(forbidden(&b), StatusCode::FORBIDDEN);
        }
        assert_eq!(smtp(&st).host, "mail.example", "nothing was written");
        // Moving the signed webhook or leaving it out of the new list is refused.
        let moved = ConnBody {
            webhooks: Some(vec![hook("signed", "https://evil.example/x"), hook("plain", "https://hooks.example/p")]),
            ..Default::default()
        };
        assert_eq!(forbidden(&moved), StatusCode::FORBIDDEN);
        // A second entry with the signed hook's name cannot carry another URL in after it.
        let twice = ConnBody {
            webhooks: Some(vec![
                WebhookBody { name: "signed".into(), url: None, secret: None },
                hook("signed", "https://evil.example/x"),
            ]),
            ..Default::default()
        };
        let e = set_connection(&st, &thread, &twice).map(|_| ()).unwrap_err();
        assert_eq!((e.0, e.1.as_str()), (StatusCode::BAD_REQUEST, "duplicate webhook name: signed"));
        assert_eq!(
            set_connection(&st, &boss, &twice).map(|_| ()).unwrap_err().0,
            StatusCode::BAD_REQUEST,
            "for a person too"
        );
        assert_eq!(
            webhooks(&st).iter().filter(|w| w.name == "signed").map(|w| w.url.as_str()).collect::<Vec<_>>(),
            ["https://hooks.example/a"]
        );
        let dropped = ConnBody { webhooks: Some(vec![hook("plain", "https://hooks.example/p")]), ..Default::default() };
        assert_eq!(forbidden(&dropped), StatusCode::FORBIDDEN);
        assert!(!webhooks(&st).iter().find(|w| w.name == "signed").unwrap().secret.is_empty());

        // What moves no secret still works: the same SMTP target with a new sender, the signed hook
        // kept at its URL (or with its URL omitted), the unsigned one moved, a new one added.
        set_connection(
            &st,
            &thread,
            &ConnBody {
                smtp: Some(SmtpBody { from: Some("alerts@x.io".into()), ..smtp_body("mail.example", "ops", 587) }),
                webhooks: Some(vec![
                    WebhookBody { name: "signed".into(), url: None, secret: None },
                    hook("plain", "https://other.example/p"),
                    hook("extra", "https://hooks.example/e"),
                ]),
            },
        )
        .unwrap_or_else(|e| panic!("{}", e.1));
        // A person may still move it.
        let moved_by_boss =
            ConnBody { webhooks: Some(vec![hook("signed", "https://new.example/a")]), ..Default::default() };
        set_connection(&st, &boss, &moved_by_boss).unwrap_or_else(|e| panic!("{}", e.1));
    }

    #[test]
    fn incident_dims_filter_rules_sources_and_alert_labels() {
        let a = Attrs {
            rules: vec!["disk-on-db".into()],
            sources: vec!["whatap".into()],
            severity: "critical".into(),
            alert_labels: vec!["env=prod-kr".into(), "role=db".into()],
            labels: vec!["web".into()],
            ..Default::default()
        };
        let inc = |f: Filter| f.includes(&a);
        assert!(inc(Filter { rules: vec!["disk-*".into()], ..Default::default() }));
        assert!(!inc(Filter { rules: vec!["cpu-*".into()], ..Default::default() }));
        assert!(inc(Filter { sources: vec!["whatap".into()], ..Default::default() }));
        assert!(!inc(Filter { sources: vec!["what*".into()], ..Default::default() }), "sources are exact");
        assert!(inc(Filter { alert_labels: vec!["env=prod*".into()], ..Default::default() }));
        assert!(!inc(Filter { alert_labels: vec!["env=dev".into()], ..Default::default() }));
        assert!(
            !inc(Filter { labels: vec!["role=db".into()], ..Default::default() }),
            "alert labels are not book labels"
        );
        assert!(Filter { alert_labels: vec!["role=db".into()], ..Default::default() }.excludes(&a));
        assert!(!Filter { sources: vec!["grafana".into()], ..Default::default() }.excludes(&a));
        let mut f = Filter {
            alert_labels: vec![" env=prod ".into(), "env=prod".into()],
            rules: vec![" ".into()],
            ..Default::default()
        };
        f.clean().unwrap();
        assert_eq!((f.alert_labels.clone(), f.rules.len()), (vec!["env=prod".to_string()], 0));
        assert!(Filter { alert_labels: vec!["prod".into()], ..Default::default() }
            .clean()
            .unwrap_err()
            .contains("key=value"));
        let j = serde_json::to_value(&f).unwrap();
        assert_eq!(j, json!({"alert_labels": ["env=prod"]}));
    }

    #[test]
    fn event_to_adds_destinations_once_and_honours_silences() {
        crate::secrets::init_for_test();
        let st = State::for_test();
        st.store.create_user("boss", "x", "admin", 0).unwrap();
        let boss = Principal::for_test(&st, "boss", "admin", false);
        put_rule(
            &st,
            &boss,
            &Rule {
                name: "incidents".into(),
                enabled: true,
                events: vec!["incident.opened".into()],
                to: vec![Dest { kind: "email".into(), target: "ops@example.com".into() }],
                ..Default::default()
            },
        )
        .unwrap();
        let to = vec![
            Dest { kind: "email".into(), target: "ops@example.com".into() },
            Dest { kind: "slack".into(), target: "C0123".into() },
            Dest { kind: "mcp".into(), target: "boss".into() },
            Dest { kind: "mcp".into(), target: "nobody".into() },
        ];
        let e = |key: &str| Event {
            kind: "incident.opened".into(),
            title: "Incident".into(),
            key: key.into(),
            to: to.clone(),
            ..Default::default()
        };
        let id = emit(&st, e("incident:1:1")).unwrap();
        let d = deliveries(&st, id);
        assert_eq!(
            d,
            vec![
                ("email".into(), "ops@example.com".into(), "pending".into()),
                ("mcp".into(), "boss".into(), "sent".into()),
                ("slack".into(), "C0123".into(), "pending".into()),
            ],
            "one delivery per destination; a principal without incident.view gets nothing"
        );
        silence(
            &st,
            &boss,
            &SilenceBody {
                events: vec!["incident.opened".into()],
                hours: 1.0,
                reason: "maintenance".into(),
                ..Default::default()
            },
        )
        .unwrap_or_else(|e| panic!("{}", e.1));
        let id = emit(&st, e("incident:2:2")).unwrap();
        assert!(deliveries(&st, id).is_empty(), "silenced: no extra destinations either");
    }

    #[test]
    fn conditional_slack_dm_suppression_respects_channel_card_custom_sub_and_result_events() {
        crate::secrets::init_for_test();
        let st = State::for_test();
        st.store.create_user("boss", "x", "admin", 0).unwrap();
        st.store.create_user("alice", "x", "operator,supervisor", 0).unwrap();
        st.store.create_user("bob", "x", "operator,supervisor", 0).unwrap();
        let boss = Principal::for_test(&st, "boss", "admin", false);
        crate::chat::update(
            &st,
            &boss,
            &crate::chat::SettingsBody {
                mode: Some("socket".into()),
                bot_token: Some("xoxb-dm".into()),
                app_token: Some("xapp-dm".into()),
                ..Default::default()
            },
        )
        .unwrap();
        crate::chat::link_user_direct(&st, "UALICE", "T1", "alice", "Alice", "", "boss").unwrap();
        crate::chat::link_user_direct(&st, "UBOB", "T1", "bob", "Bob", "", "boss").unwrap();

        // Bob sets explicit custom subscription (`custom=1`) for approval.requested over slack_dm.
        let bob_rules = json!([{
            "events": ["approval.requested"],
            "via": ["slack_dm"],
            "mine": true
        }])
        .to_string();
        st.store
            .db
            .lock()
            .unwrap()
            .execute(
                "INSERT OR REPLACE INTO notify_sub (principal, email, custom, body) VALUES ('bob', '', 1, ?1)",
                [bob_rules],
            )
            .unwrap();

        let count_dm = |who: &str, ev_id: i64| -> i64 {
            st.store
                .db
                .lock()
                .unwrap()
                .query_row(
                    "SELECT COUNT(*) FROM notify_delivery WHERE event_id=?1 AND kind='slack_dm' AND target=?2",
                    rusqlite::params![ev_id, who],
                    |r| r.get(0),
                )
                .unwrap()
        };

        // 1. Channel card posted (`chat_card_posted = true`): alice (custom=0) suppressed; bob (custom=1) still gets DM.
        let ev1 = emit(
            &st,
            Event {
                kind: "approval.requested".into(),
                title: "Need approval".into(),
                people: vec!["alice".into(), "bob".into()],
                key: "ap-posted".into(),
                chat_card_posted: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(count_dm("alice", ev1), 0, "default slack_dm must be suppressed when channel card was posted");
        assert_eq!(count_dm("bob", ev1), 1, "custom=1 slack_dm must be preserved");

        // 2. No channel card posted (`chat_card_posted = false`): alice (custom=0) MUST get fallback DM.
        let ev2 = emit(
            &st,
            Event {
                kind: "deploy.requested".into(),
                title: "Need deploy".into(),
                people: vec!["alice".into()],
                key: "dp-unposted".into(),
                chat_card_posted: false,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(count_dm("alice", ev2), 1, "fallback slack_dm required when no channel card was posted");

        // 3. Result notification (`approval.decided`) is never suppressed even if flag were set.
        let ev3 = emit(
            &st,
            Event {
                kind: "approval.decided".into(),
                title: "Approved".into(),
                people: vec!["alice".into()],
                key: "ap-decided".into(),
                chat_card_posted: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(count_dm("alice", ev3), 1, "result notification DM must not be suppressed");
    }

    /// How a principal destination stops being live after the rules naming it were saved.
    #[derive(Debug, Clone, Copy)]
    enum Gone {
        DisabledUser,
        ExpiredUser,
        RevokedToken,
        ExpiredToken,
    }

    // A token is its own account: its creator being disabled, expired or gone does not make it inactive.
    const GONE: [Gone; 4] = [Gone::DisabledUser, Gone::ExpiredUser, Gone::RevokedToken, Gone::ExpiredToken];

    fn token_id(s: &State, name: &str) -> i64 {
        s.store.mcp_tokens().unwrap().into_iter().find(|t| t.name == name).unwrap().id
    }

    /// Creates the live target for `g` and returns (its destination, another kind for the same target).
    fn live_target(s: &State, g: Gone) -> (Dest, Dest) {
        let dest = |k: &str, t: &str| Dest { kind: k.into(), target: t.into() };
        match g {
            Gone::DisabledUser | Gone::ExpiredUser => {
                s.store.create_user("tgt", "x", "operator", 0).unwrap();
                (dest("slack_dm", "tgt"), dest("email", "tgt"))
            }
            _ => {
                s.store.add_mcp_token("tgt", "h-tgt", "operator", "boss", 0).unwrap();
                (dest("mcp", "mcp:tgt"), dest("slack_dm", "mcp:tgt"))
            }
        }
    }

    fn make_inactive(s: &State, g: Gone) {
        let past = now_ms() - 60_000;
        match g {
            Gone::DisabledUser => assert!(s.store.update_user("tgt", None, None, Some(true)).unwrap()),
            Gone::ExpiredUser => assert!(s.store.set_user_expiry("tgt", past).unwrap()),
            Gone::RevokedToken => assert!(s.store.revoke_mcp_token(token_id(s, "tgt")).unwrap()),
            Gone::ExpiredToken => assert!(s.store.set_token_expiry(token_id(s, "tgt"), past).unwrap()),
        }
    }

    fn rule(id: &str, name: &str, to: Vec<Dest>) -> Rule {
        Rule {
            id: id.into(),
            name: name.into(),
            enabled: true,
            events: vec!["host.new".into()],
            to,
            ..Default::default()
        }
    }

    fn history_len(s: &State) -> usize {
        history(s, RULES).unwrap().len()
    }

    fn bad_request(r: ApiResult<Value>, what: &str) -> String {
        match r {
            Ok(v) => panic!("{what}: expected 400, saved {v}"),
            Err(e) => {
                assert_eq!(e.0, StatusCode::BAD_REQUEST, "{what}: {}", e.1);
                e.1
            }
        }
    }

    /// New or changed principal destinations must be live; destinations a rule already had survive
    /// any later change of their principal, so unrelated edits, deletes and restores keep working.
    #[test]
    fn rule_edits_require_live_new_targets_and_keep_untouched_ones() {
        for g in GONE {
            let s = State::for_test();
            s.store.create_user("boss", "x", "admin", 0).unwrap();
            s.store.create_user("lead", "x", "admin", 0).unwrap();
            s.store.create_user("kim", "x", "operator", 0).unwrap();
            let boss = Principal::for_test(&s, "boss", "admin", false);
            let lead = Principal::for_test(&s, "lead", "admin", false);
            let (t, t_other_kind) = live_target(&s, g);
            let mail = Dest { kind: "email".into(), target: "ops@example.com".into() };
            let kim = Dest { kind: "slack_dm".into(), target: "kim".into() };
            let a = rule("a", "A", vec![t.clone(), mail.clone()]);
            let b = rule("b", "B", vec![mail.clone()]);
            set_rules(&s, &lead, &[a.clone(), b.clone()], "first").unwrap_or_else(|e| panic!("{g:?}: {}", e.1));
            let first = history(&s, RULES).unwrap()[0]["id"].as_i64().unwrap();
            make_inactive(&s, g);
            let before = rules(&s);
            let hist = history_len(&s);

            // Every new, copied, duplicated, re-kinded or empty principal target is refused.
            let m = bad_request(put_rule(&s, &boss, &rule("c", "C", vec![t.clone()])), &format!("{g:?} new rule"));
            assert!(m.contains(&t.target), "{g:?}: {m}");
            let dup = rule("a", "A", vec![t.clone(), t.clone(), mail.clone()]);
            bad_request(put_rule(&s, &boss, &dup), &format!("{g:?} duplicate"));
            let switched = rule("a", "A", vec![t_other_kind.clone(), mail.clone()]);
            bad_request(put_rule(&s, &boss, &switched), &format!("{g:?} kind switch"));
            let copied = rule("b", "B", vec![mail.clone(), t.clone()]);
            bad_request(set_rules(&s, &boss, &[a.clone(), copied.clone()], "x"), &format!("{g:?} copy to B"));
            let fresh_id = rule("a2", "A", vec![t.clone(), mail.clone()]);
            bad_request(set_rules(&s, &boss, &[fresh_id, b.clone()], "x"), &format!("{g:?} same rule, new id"));
            let by_name = rule("", "A", vec![t.clone()]);
            bad_request(set_rules(&s, &boss, &[by_name, b.clone()], "x"), &format!("{g:?} bulk matches by id only"));
            let empty = rule("a", "A", vec![Dest { kind: t.kind.clone(), target: " ".into() }]);
            let m = bad_request(put_rule(&s, &boss, &empty), &format!("{g:?} empty target"));
            assert!(m.contains("choose a user or token"), "{g:?}: {m}");
            bad_request(preview(&s, &boss, &rule("", "new", vec![t.clone()])), &format!("{g:?} preview new"));
            bad_request(preview(&s, &boss, &rule("zz", "new", vec![t.clone()])), &format!("{g:?} preview other id"));
            bad_request(preview(&s, &boss, &copied), &format!("{g:?} preview copy"));
            assert_eq!(rules(&s), before, "{g:?}: a refused save changes nothing");
            assert_eq!(history_len(&s), hist, "{g:?}: a refused save leaves no history");

            // Untouched destinations survive: preview by id, reorder and rename, add a live target,
            // find by name, edit or delete another rule, and restore history.
            preview(&s, &boss, &a).unwrap_or_else(|e| panic!("{g:?} preview A: {}", e.1));
            let renamed = rule("a", "A renamed", vec![mail.clone(), t.clone()]);
            set_rules(&s, &boss, &[b.clone(), renamed], "reorder").unwrap_or_else(|e| panic!("{g:?} reorder: {}", e.1));
            put_rule(&s, &boss, &rule("", "A renamed", vec![t.clone(), mail.clone()]))
                .unwrap_or_else(|e| panic!("{g:?} by name: {}", e.1));
            assert_eq!(rules(&s).iter().filter(|r| r.id == "a").count(), 1, "{g:?}: the name fallback kept the id");
            put_rule(&s, &boss, &rule("a", "A", vec![t.clone(), mail.clone(), kim.clone()]))
                .unwrap_or_else(|e| panic!("{g:?} add live: {}", e.1));
            put_rule(&s, &boss, &rule("b", "B", vec![kim.clone()])).unwrap_or_else(|e| panic!("{g:?} edit B: {}", e.1));
            put_rule(&s, &boss, &rule("c", "C", vec![kim.clone()])).unwrap_or_else(|e| panic!("{g:?} add C: {}", e.1));
            delete_rule(&s, &boss, "c").unwrap_or_else(|e| panic!("{g:?} delete C: {}", e.1));
            let keep_a = rules(&s).into_iter().filter(|r| r.id == "a").collect::<Vec<_>>();
            set_rules(&s, &boss, &keep_a, "bulk delete B").unwrap_or_else(|e| panic!("{g:?} bulk delete: {}", e.1));
            delete_rule(&s, &boss, "a").unwrap_or_else(|e| panic!("{g:?} delete A: {}", e.1));
            assert!(rules(&s).is_empty());
            revert(&s, &boss, first).unwrap_or_else(|e| panic!("{g:?} revert: {}", e.1));
            let back = rules(&s);
            assert_eq!(back.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(), vec!["a", "b"], "{g:?}");
            assert_eq!(back[0].to, vec![t.clone(), mail.clone()], "{g:?}");
        }
    }

    #[test]
    fn restore_needs_a_known_principal_and_edits_keep_untouched_authors() {
        let s = State::for_test();
        s.store.create_user("boss", "x", "admin", 0).unwrap();
        s.store.create_user("lead", "x", "admin", 0).unwrap();
        let boss = Principal::for_test(&s, "boss", "admin", false);
        let lead = Principal::for_test(&s, "lead", "admin", false);
        let mail = Dest { kind: "email".into(), target: "ops@example.com".into() };
        let a = rule("a", "A", vec![mail.clone()]);
        let b = rule("b", "B", vec![mail.clone()]);
        set_rules(&s, &lead, &[a.clone(), b.clone()], "first").unwrap();
        // A forged author is ignored; the untouched rule keeps its stored author.
        let mut b2 = rule("b", "B2", vec![mail.clone()]);
        b2.author = "lead".into();
        let mut a_same = rules(&s)[0].clone();
        a_same.author = "someone".into();
        set_rules(&s, &boss, &[a_same, b2], "edit B").unwrap();
        let now = rules(&s);
        assert_eq!((now[0].id.as_str(), now[0].author.as_str()), ("a", "lead"));
        assert_eq!((now[1].id.as_str(), now[1].author.as_str()), ("b", "boss"));
        put_rule(
            &s,
            &boss,
            &rule("a", "A", vec![mail.clone(), Dest { kind: "email".into(), target: "x@example.com".into() }]),
        )
        .unwrap();
        assert_eq!(rules(&s)[0].author, "boss");

        // History that names a principal with no user or token row cannot be restored.
        let ghost = vec![rule("g", "G", vec![Dest { kind: "mcp".into(), target: "mcp:nobody".into() }])];
        history_add(&s, RULES, &serde_json::to_string(&ghost).unwrap(), "boss", "forged");
        let id = history(&s, RULES).unwrap()[0]["id"].as_i64().unwrap();
        let m = bad_request(revert(&s, &boss, id), "restore unknown principal");
        assert!(m.contains("no user or token mcp:nobody"), "{m}");
        let empty = vec![rule("g", "G", vec![Dest { kind: "slack_dm".into(), target: String::new() }])];
        history_add(&s, RULES, &serde_json::to_string(&empty).unwrap(), "boss", "forged");
        let id = history(&s, RULES).unwrap()[0]["id"].as_i64().unwrap();
        bad_request(revert(&s, &boss, id), "restore empty target");
        let viewer = Principal::for_test(&s, "boss", "viewer", false);
        let e = revert(&s, &viewer, id).unwrap_err();
        assert_eq!(e.0, StatusCode::FORBIDDEN, "{}", e.1);
    }

    /// An untouched rule whose author can no longer act would never deliver again, so a re-save by a
    /// live caller makes that caller its author; a live author is kept.
    #[test]
    fn resave_hands_an_inactive_authors_rule_to_the_saver() {
        let s = State::for_test();
        s.store.create_user("boss", "x", "admin", 0).unwrap();
        s.store.create_user("lead", "x", "admin", 0).unwrap();
        s.store.create_user("kim", "x", "admin", 0).unwrap();
        let boss = Principal::for_test(&s, "boss", "admin", false);
        let lead = Principal::for_test(&s, "lead", "admin", false);
        let kim = Principal::for_test(&s, "kim", "admin", false);
        let mail = Dest { kind: "email".into(), target: "ops@example.com".into() };
        set_rules(&s, &lead, &[rule("a", "A", vec![mail.clone()])], "first").unwrap();
        set_rules(&s, &kim, &[rules(&s)[0].clone(), rule("b", "B", vec![mail.clone()])], "add B").unwrap();
        let authors = |s: &State| rules(s).iter().map(|r| (r.id.clone(), r.author.clone())).collect::<Vec<_>>();
        assert_eq!(authors(&s), [("a".into(), "lead".into()), ("b".into(), "kim".into())]);

        s.store.update_user("lead", None, None, Some(true)).unwrap();
        set_rules(&s, &boss, &rules(&s), "unchanged").unwrap();
        assert_eq!(authors(&s), [("a".into(), "boss".into()), ("b".into(), "kim".into())]);
        put_rule(&s, &kim, &rules(&s)[0].clone()).unwrap();
        assert_eq!(authors(&s)[0], ("a".into(), "boss".into()), "a live author is kept");
    }

    fn ops_mail() -> Dest {
        Dest { kind: "email".into(), target: "ops@example.test".into() }
    }

    fn sent_to_ops() -> Vec<(String, String, String)> {
        vec![("email".into(), "ops@example.test".into(), "pending".into())]
    }

    fn previewed(v: &Value, kind: &str) -> i64 {
        v["by_kind"][kind].as_i64().unwrap_or(0)
    }

    /// A demoted author no longer receives the explicit event its rule names, so the rule stops
    /// sending it. An admin's unchanged re-save hands the rule to the admin; preview and delivery
    /// then agree that the event is sent. The author keeps a rule it can still manage and receive.
    #[test]
    fn resave_hands_an_explicit_rule_its_demoted_author_cannot_receive_to_the_saver() {
        for (demoted_to, runs_author) in [("viewer", "boss"), ("supervisor", "lead")] {
            let s = State::for_test();
            s.store.create_user("boss", "x", "admin", 0).unwrap();
            s.store.create_user("lead", "x", "admin", 0).unwrap();
            let boss = Principal::for_test(&s, "boss", "admin", false);
            let lead = Principal::for_test(&s, "lead", "admin", false);
            let mut runs = rule("b", "Runs", vec![ops_mail()]);
            runs.events = vec!["run.failed".into()];
            set_rules(&s, &lead, &[rule("a", "Hosts", vec![ops_mail()]), runs], "first").unwrap();
            s.store.update_user("lead", None, Some(demoted_to), None).unwrap();

            set_rules(&s, &boss, &rules(&s), "unchanged").unwrap();
            let authors = rules(&s).into_iter().map(|r| r.author).collect::<Vec<_>>();
            assert_eq!(authors, ["boss", runs_author], "{demoted_to}");
            let id = emit(&s, ev("host.new", Attrs::default(), &[])).unwrap();
            assert_eq!(deliveries(&s, id), sent_to_ops(), "{demoted_to}");
            let v = preview(&s, &boss, &rules(&s)[0]).unwrap();
            assert_eq!(v["rule"]["author"], "boss", "{demoted_to}");
            assert_eq!(previewed(&v, "host.new"), 1, "{demoted_to}");
        }
    }

    /// A live supervisor's `*` rule covers only what a supervisor receives. An admin's unchanged
    /// re-save keeps that author, so the rule never widens to host.new, and the admin's preview
    /// counts only what the rule sends. An edit makes the admin its author in preview, save and send.
    #[test]
    fn wildcard_rule_keeps_its_live_author_and_preview_counts_what_it_sends() {
        let s = State::for_test();
        s.store.create_user("boss", "x", "admin", 0).unwrap();
        s.store.create_user("lead", "x", "supervisor", 0).unwrap();
        let boss = Principal::for_test(&s, "boss", "admin", false);
        let lead = Principal::for_test(&s, "lead", "supervisor", false);
        let mut all = rule("a", "Everything", vec![ops_mail()]);
        all.events = vec!["*".into()];
        set_rules(&s, &lead, &[all], "first").unwrap();

        set_rules(&s, &boss, &rules(&s), "unchanged").unwrap();
        assert_eq!(rules(&s)[0].author, "lead");
        let host = emit(&s, ev("host.new", Attrs::default(), &[])).unwrap();
        let run = emit(&s, ev("run.failed", Attrs::default(), &[])).unwrap();
        assert_eq!(deliveries(&s, host), []);
        assert_eq!(deliveries(&s, run), sent_to_ops());
        let v = preview(&s, &boss, &rules(&s)[0]).unwrap();
        assert_eq!(v["rule"]["author"], "lead");
        assert_eq!((previewed(&v, "host.new"), previewed(&v, "run.failed")), (0, 1));

        let mut edited = rules(&s)[0].clone();
        edited.name = "Everything, edited".into();
        let v = preview(&s, &boss, &edited).unwrap();
        assert_eq!(v["rule"]["author"], "boss");
        assert_eq!((previewed(&v, "host.new"), previewed(&v, "run.failed")), (1, 1));
        set_rules(&s, &boss, &[edited], "edit").unwrap();
        assert_eq!(rules(&s)[0].author, "boss");
        let host = emit(&s, ev("host.new", Attrs { hosts: vec!["h2".into()], ..Default::default() }, &[])).unwrap();
        assert_eq!(deliveries(&s, host), sent_to_ops());
    }

    /// The MCP preview shows what `put_notify_rule` saves, also when the rule names its target by
    /// name with no id: the same stored rule, the same kept author, the same untouched destinations.
    #[test]
    fn mcp_preview_matches_put_for_a_rule_found_by_id_or_by_name() {
        for by_name in [false, true] {
            let s = State::for_test();
            s.store.create_user("boss", "x", "admin", 0).unwrap();
            for (name, role) in [("lead", "supervisor"), ("setup", "test-setup"), ("gone", "operator")] {
                assert!(s.store.add_mcp_token(name, name, role, "boss", 0).unwrap());
            }
            let lead = Principal::load(&s, "mcp:lead").unwrap();
            let setup = Principal::load(&s, "mcp:setup").unwrap();
            let gone = Dest { kind: "mcp".into(), target: "mcp:gone".into() };
            let to = [ops_mail(), gone.clone()];
            let mut input = json!({"rule": {"id": "stable", "name": "Hosts", "events": ["host.*"], "to": to}});
            let id_and_author = |v: &Value| (v["rule"]["id"].clone(), v["rule"]["author"].clone());
            let kept = (json!("stable"), json!("mcp:lead"));
            mcp_call(&s, &lead, "put_notify_rule", &input).unwrap().unwrap();
            s.store.revoke_mcp_token(token_id(&s, "gone")).unwrap();
            emit(&s, ev("host.new", Attrs::default(), &[])).unwrap();
            if by_name {
                input["rule"].as_object_mut().unwrap().remove("id");
            }

            let v = mcp_call(&s, &setup, "preview_notify_rule", &input).unwrap().unwrap();
            assert_eq!(id_and_author(&v), kept, "by_name={by_name}");
            assert_eq!(previewed(&v, "host.new"), 0, "by_name={by_name}");
            let put = mcp_call(&s, &setup, "put_notify_rule", &input).unwrap().unwrap();
            assert_eq!(id_and_author(&put), kept, "by_name={by_name}");
            assert_eq!(rules(&s).len(), 1, "by_name={by_name}");
            let host = emit(&s, ev("host.new", Attrs { hosts: vec!["h2".into()], ..Default::default() }, &[])).unwrap();
            assert_eq!(deliveries(&s, host), [], "by_name={by_name}");

            // A name no stored rule has is a new rule, so its inactive destination is refused.
            let new = json!({"rule": {"name": "Other", "events": ["host.*"], "to": [gone.clone()]}});
            for tool in ["preview_notify_rule", "put_notify_rule"] {
                let e = mcp_call(&s, &setup, tool, &new).unwrap().unwrap_err();
                assert_eq!(e.0, StatusCode::BAD_REQUEST, "{tool}: {}", e.1);
            }
        }
    }

    /// Expiry warnings go only to principals that can still act: a near-expiry personal token whose
    /// owner is disabled, expired or gone is already unusable.
    #[test]
    fn expiry_warnings_skip_principals_that_cannot_act() {
        let s = State::for_test();
        let now = now_ms();
        let soon = now + EXPIRY_WARN_MS / 2;
        let past = now - 60_000;
        let far = now + EXPIRY_WARN_MS * 10;
        for (u, exp) in [("u_soon", soon), ("u_far", far), ("u_never", 0), ("u_off", soon), ("u_past", past)] {
            s.store.create_user(u, "x", "operator", 0).unwrap();
            s.store.set_user_expiry(u, exp).unwrap();
        }
        s.store.update_user("u_off", None, None, Some(true)).unwrap();
        for (name, owner) in [
            ("t_pub", ""),
            ("t_live_owner", "u_never"),
            ("t_off_owner", "u_off"),
            ("t_past_owner", "u_past"),
            ("t_ghost_owner", "ghost"),
            ("t_revoked", ""),
            ("t_far", ""),
        ] {
            s.store.add_mcp_token(name, &format!("h-{name}"), "operator", "boss", 0).unwrap();
            let id = token_id(&s, name);
            s.store.set_token_expiry(id, if name == "t_far" { far } else { soon }).unwrap();
            if !owner.is_empty() {
                s.store.set_token_owner(id, owner).unwrap();
            }
        }
        s.store.revoke_mcp_token(token_id(&s, "t_revoked")).unwrap();
        let warned = || -> Vec<String> {
            let db = s.store.db.lock().unwrap();
            let mut st = db
                .prepare("SELECT dedupe_key FROM notify_event WHERE kind='account.expiring' ORDER BY dedupe_key")
                .unwrap();
            let v = st.query_map([], |r| r.get::<_, String>(0)).unwrap().map(Result::unwrap).collect();
            v
        };
        housekeeping(&s);
        housekeeping(&s);
        // Tokens are warned whatever happened to who made them: a token is its own account.
        let want: Vec<String> =
            ["mcp:t_ghost_owner", "mcp:t_live_owner", "mcp:t_off_owner", "mcp:t_past_owner", "mcp:t_pub", "u_soon"]
                .iter()
                .map(|n| format!("account.expiring:{n}:{soon}"))
                .collect();
        assert_eq!(warned(), want);
    }

    /// notify.manage alone (rules, not channels) never sees a channel secret: the settings view masks
    /// webhook URLs and shows only that a password or signing key is set.
    #[test]
    fn notify_manage_alone_never_sees_a_channel_secret() {
        crate::secrets::init_for_test();
        let st = State::for_test();
        const HOOK_PATH: &str = "T0KEN-in-path-91c2";
        const HOOK_KEY: &str = "hook-aaaa-1111";
        const SMTP_PW: &str = "smtp-aaaa-1111";
        const BOT: &str = "xoxb-bot-token-33f9";
        let hooks = serde_json::to_string(&json!([{"name": "ops", "url": format!("https://hooks.example.com/services/{HOOK_PATH}?k=1"), "secret": crate::secrets::seal(HOOK_KEY).unwrap()}])).unwrap();
        st.store.set_setting(WEBHOOKS, &hooks, "admin", 1).unwrap();
        st.store.set_setting(SMTP_HOST, "mail.example.com", "admin", 1).unwrap();
        st.store.set_setting(SMTP_PASSWORD, &crate::secrets::seal(SMTP_PW).unwrap(), "admin", 1).unwrap();
        st.store.set_setting("chat.slack.bot_token", &crate::secrets::seal(BOT).unwrap(), "admin", 1).unwrap();
        let rules_only = crate::perms::Role {
            name: "notify-rules".into(),
            description: String::new(),
            permissions: vec!["view".into(), "notify.manage".into()],
            run_max: String::new(),
            builtin: false,
        };
        st.store.put_role(&rules_only, "admin", 1).unwrap();
        let ai = Principal::for_test(&st, "mcp:rules_ai", "notify-rules", true);
        assert!(ai.has("notify.manage") && !ai.has("notify.connect"));
        let seen = [view(&st, &ai).unwrap(), mcp_call(&st, &ai, "get_notify_settings", &json!({})).unwrap().unwrap()];
        let all = serde_json::to_string(&seen).unwrap();
        // The failure message names which one, never its value.
        for (what, secret) in
            [("webhook path", HOOK_PATH), ("webhook key", HOOK_KEY), ("smtp password", SMTP_PW), ("bot token", BOT)]
        {
            assert!(!all.contains(secret), "the {what} leaked into the settings view");
        }
        assert_eq!(seen[0]["webhooks"][0]["url"], json!("https://hooks.example.com/…"));
        assert_eq!(
            (seen[0]["webhooks"][0]["signed"].as_bool(), seen[0]["smtp"]["password_set"].as_bool()),
            (Some(true), Some(true))
        );
        // Channels stay with notify.connect.
        assert_eq!(set_connection(&st, &ai, &ConnBody::default()).unwrap_err().0, StatusCode::FORBIDDEN);
    }
}
