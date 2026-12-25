// SPDX-License-Identifier: AGPL-3.0-only

//! Wire protocol between vgent and vserv: a single bidirectional gRPC stream of
//! [`pb::Envelope`] messages with JSON bodies.

pub mod change;

#[allow(clippy::result_large_err)]
pub mod pb {
    tonic::include_proto!("virca.v1");
}

pub mod kind {
    pub const HELLO: &str = "hello";
    pub const HELLO_ACK: &str = "hello.ack";
    pub const HEARTBEAT: &str = "heartbeat";
    pub const CONFIG_SET: &str = "config.set";
    pub const CONFIG_APPLIED: &str = "config.applied";
    /// vserv -> vgent: signed list of files that must be in `lib/`.
    pub const LIB_SYNC: &str = "lib.sync";
    /// vgent -> vserv: files that are missing or differ.
    pub const LIB_NEED: &str = "lib.need";
    /// vserv -> vgent: contents of the requested files.
    pub const LIB_FILES: &str = "lib.files";
    /// vgent -> vserv: result of applying a manifest.
    pub const LIB_SYNCED: &str = "lib.synced";
    /// vserv -> vgent: run an ActionBook.
    pub const EXEC_START: &str = "exec.start";
    /// vgent -> vserv: progress of a run (step, report, print, log).
    pub const EXEC_EVENT: &str = "exec.event";
    /// vgent -> vserv: final outcome of a run (also used to refuse a run).
    pub const EXEC_DONE: &str = "exec.done";
    /// vserv -> vgent: stop a run.
    pub const EXEC_CANCEL: &str = "exec.cancel";
    /// vserv -> vgent: this virca.id belongs to another host (clone); make a new one and reconnect.
    pub const ID_RESET: &str = "id.reset";
    /// vserv -> vgent: run one read-only inspection (process.list, usage, filesystem, nic, package.list).
    pub const INSPECT_REQUEST: &str = "inspect.request";
    /// vgent -> vserv: the inspection result (correlation_id = the request id).
    pub const INSPECT_RESPONSE: &str = "inspect.response";
    /// vgent -> vserv: ai_ask / ai_struct from a running ActionBook (vserv holds the LLM key).
    pub const AI_REQUEST: &str = "ai.request";
    /// vserv -> vgent: the answer (correlation_id = the request id).
    pub const AI_RESPONSE: &str = "ai.response";
    /// vgent -> vserv: the runs vgent still has, sent once per accepted session before anything
    /// queued while disconnected.
    pub const EXEC_LIST: &str = "exec.list";
    /// vserv -> vgent: answer to `exec.list`: where each run resumes, and runs vserv has closed.
    pub const EXEC_RESUME: &str = "exec.resume";
    /// vserv -> vgent: an `exec.done` was stored; vgent forgets the run.
    pub const EXEC_DONE_ACK: &str = "exec.done.ack";
    /// vserv -> vgent: read a page of VGENT's own log (vgent.log.<date>) for an admin. Kept apart
    /// from `inspect.request`, which ActionBooks and AI can use.
    pub const LOG_REQUEST: &str = "log.request";
    /// vgent -> vserv: that page (correlation_id = the request id).
    pub const LOG_RESPONSE: &str = "log.response";
}

pub mod about;
pub mod limits;
pub mod msg;
pub mod pilot;
pub mod sign;
mod source;

use std::time::{SystemTime, UNIX_EPOCH};

pub fn now_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

pub fn envelope<T: serde::Serialize>(
    kind: &str,
    id: String,
    correlation_id: String,
    body: &T,
) -> Result<pb::Envelope, serde_json::Error> {
    Ok(pb::Envelope { kind: kind.to_string(), id, correlation_id, time_ms: now_ms(), body: serde_json::to_vec(body)? })
}

pub fn decode<T: serde::de::DeserializeOwned>(env: &pb::Envelope) -> Result<T, serde_json::Error> {
    serde_json::from_slice(&env.body)
}
