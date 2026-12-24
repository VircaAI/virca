// SPDX-License-Identifier: AGPL-3.0-only
//! The pilot API (VSERV -> VPILOT): method names and the JSON body of each method's request and
//! answer. Transport: `pilot.proto` (`Call`, `Stream`), the shared secret in [`SECRET_HEADER`], TLS
//! with VPILOT's own certificate pinned by VSERV.

use serde::{Deserialize, Serialize};

#[allow(clippy::result_large_err)]
pub mod pb {
    tonic::include_proto!("virca.pilot.v1");
}

/// Bumped when a method changes incompatibly; VSERV refuses a VPILOT with another major.
pub const API_VERSION: u32 = 1;
/// gRPC metadata key carrying `pilot.secret`.
pub const SECRET_HEADER: &str = "x-pilot-secret";

pub mod method {
    pub const HEALTH: &str = "health";
    /// AI settings summary VSERV caches (limits, routes, provider and model).
    pub const AI_INFO: &str = "ai.info";
    /// One model call; `chat_stream` is the streaming form (Stream).
    pub const CHAT: &str = "chat";
    pub const CHAT_STREAM: &str = "chat_stream";
    /// book / flow ai_ask and ai_struct.
    pub const COMPLETE: &str = "complete";
    /// Settings screens (forwarded with the person and their permissions).
    pub const SETTINGS_VIEW: &str = "settings.view";
    pub const SETTINGS_UPDATE: &str = "settings.update";
    pub const SETTINGS_TEST: &str = "settings.test";
    pub const SETTINGS_MODELS: &str = "settings.models";
    pub const PROFILES_LIST: &str = "profiles.list";
    pub const PROFILES_UPSERT: &str = "profiles.upsert";
    pub const PROFILES_DELETE: &str = "profiles.delete";
    pub const ROUTES_UPDATE: &str = "routes.update";
    /// Usage of one request (Ask details) and today's budget.
    pub const USAGE_REF: &str = "usage.ref";
    pub const BUDGET_DAILY: &str = "budget.daily";
    /// One run of an ask request or AI schedule, driven by VPILOT (answers when it stops).
    pub const RUN_ASK: &str = "run.ask";
    /// One AI handling of an incident, driven by VPILOT.
    pub const RUN_INCIDENT: &str = "run.incident";
    /// A run's trace and its anonymized eval export (forwarded with the person).
    pub const TRACE_GET: &str = "trace.get";
    pub const TRACE_EXPORT: &str = "trace.export";
    /// Web AI chat (forwarded with the person; runs carry the run id and token VSERV issued).
    pub const THREAD_LIST: &str = "thread.list";
    pub const THREAD_CREATE: &str = "thread.create";
    pub const THREAD_GET: &str = "thread.get";
    pub const THREAD_POST: &str = "thread.post";
    pub const THREAD_REPLY: &str = "thread.reply";
    pub const THREAD_CANCEL: &str = "thread.cancel";
    /// Runs waiting on an approval or deploy request (VSERV decides when they resume).
    pub const THREAD_WAITING: &str = "thread.waiting";
    pub const THREAD_FAIL_WAITING: &str = "thread.fail_waiting";
    pub const THREAD_RESUME: &str = "thread.resume";
    /// A run's events (Stream), replayed after `last_id`.
    pub const THREAD_EVENTS: &str = "thread.events";
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct HealthReq {}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct HealthResp {
    pub api_version: u32,
    pub version: String,
    /// AI runs being handled now.
    pub running: u32,
    /// Most runs handled at once (`run.max.concurrent`).
    pub max_running: u32,
    /// Whether a usable AI profile is set.
    pub ai_configured: bool,
}

/// Wraps a request body for `Call`/`Stream`.
pub fn msg<T: Serialize>(method: &str, body: &T) -> pb::PilotMsg {
    pb::PilotMsg { method: method.to_string(), body: serde_json::to_string(body).unwrap_or_else(|_| "{}".into()) }
}

/// Reads a JSON body.
pub fn body<T: serde::de::DeserializeOwned>(m: &pb::PilotMsg) -> Result<T, serde_json::Error> {
    serde_json::from_str(if m.body.is_empty() { "{}" } else { &m.body })
}
