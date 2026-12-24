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
