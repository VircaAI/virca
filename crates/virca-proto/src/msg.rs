// SPDX-License-Identifier: AGPL-3.0-only

//! JSON bodies carried in [`crate::pb::Envelope`].

use serde::{Deserialize, Serialize};

/// First message on a new stream.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Hello {
    pub virca_id: String,
    pub version: String,
    pub hostname: String,
    pub os_type: String,
    pub os_name: String,
    pub os_version: String,
    pub os_arch: String,
    pub action_group: String,
    pub tags: Vec<String>,
    /// Hash of the machine id and the vgent home directory. Two vgent with the same virca.id but a
    /// different fingerprint are a copy (cloned VM image, copied directory).
    #[serde(default)]
    pub fingerprint: String,
    pub cores: u32,
    pub heartbeat_interval_sec: u64,
    pub started_ms: i64,
    /// The OS user vgent runs as.
    #[serde(default)]
    pub run_user: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HelloAck {
    pub accepted: bool,
    /// "accepted" | "pending" (waiting for an admin to accept the host) | "rejected"
    pub state: String,
    pub message: String,
    /// Hex ed25519 public key of this server; vgent pins it on first contact.
    #[serde(default)]
    pub sign_key: String,
}

/// Sent every `heartbeat.interval` seconds.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Heartbeat {
    pub virca_id: String,
    pub started_ms: i64,
    /// Whole-system CPU seconds used per wall second since the previous heartbeat (idle excluded, up to `cores`).
    pub system_cpu_per_sec: f64,
    /// vgent process CPU seconds used per wall second over the same window.
    pub self_cpu_per_sec: f64,
    /// Present on change only.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub cores: Option<u32>,
}

/// Server pushes managed values (tags, action group, heartbeat interval) to vgent.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ConfigSet {
    pub version: i64,
    pub action_group: String,
    pub tags: Vec<String>,
    /// Seconds between heartbeats; 0 leaves vgent's own `heartbeat.interval`.
    #[serde(default)]
    pub heartbeat_interval_sec: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ConfigApplied {
    pub version: i64,
}

/// One file under vgent `lib/`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct LibFile {
    /// Relative path, `/`-separated, e.g. `os/disk.yaml`.
    pub path: String,
    pub sha256: String,
}

/// The complete set of files vgent must have. Anything else under `lib/` is removed.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LibSync {
    pub files: Vec<LibFile>,
    /// [`crate::sign::manifest_digest`] of `files`.
    pub digest: String,
    /// Hex ed25519 signature of `digest`.
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LibNeed {
    pub digest: String,
    pub paths: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LibContent {
    pub path: String,
    pub content: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LibFiles {
    pub digest: String,
    pub files: Vec<LibContent>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LibSynced {
    /// Digest of what is now on disk.
    pub digest: String,
    pub ok: bool,
    #[serde(default)]
    pub error: String,
}

/// Run one ActionBook. vgent refuses it unless the signature verifies and every `expect` file matches.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ExecStart {
    pub br_exid: String,
    pub book: String,
    /// `.book` source.
    pub source: String,
    pub params: std::collections::BTreeMap<String, String>,
    /// Function files the book imports, with the hashes the server deployed.
    pub expect: Vec<LibFile>,
    pub timeout_sec: u64,
    /// Caps on log() / report() for this run (vserv re-applies them on what it stores).
    #[serde(default)]
    pub limits: crate::limits::LogLimits,
    /// Hex ed25519 signature of [`crate::sign::exec_digest`].
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ExecEvent {
    pub br_exid: String,
    pub seq: u64,
    /// step_start | step_end | rollback_start | rollback_end | report | log | event
    /// (`event`: first info/warn/fatal of each level in the run, for vserv incidents)
    pub kind: String,
    #[serde(default)]
    pub step: String,
    #[serde(default)]
    pub level: String,
    #[serde(default)]
    pub text: String,
    #[serde(default)]
    pub data: serde_json::Value,
    pub time_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ExecDone {
    pub br_exid: String,
    /// completed | failed | canceled | timeout | rejected
    pub status: String,
    #[serde(default)]
    pub result: serde_json::Value,
    /// Stable reason for failed/rejected, e.g. `lib_mismatch`, `bad_signature`.
    #[serde(default)]
    pub err_code: String,
    #[serde(default)]
    pub err_msg: String,
    pub started_ms: i64,
    pub ended_ms: i64,
}

/// One run vgent still holds (running, or finished with an `exec.done` not yet acknowledged).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RunState {
    pub br_exid: String,
    /// Highest event seq handed to a session so far; None when nothing was sent yet.
    #[serde(default)]
    pub last_seq: Option<u64>,
    pub started_ms: i64,
    /// True when the run has ended and its `exec.done` waits for an ack.
    #[serde(default)]
    pub finished: bool,
}

/// `exec.list`: every run vgent still has. vserv fails its open runs of this host that are missing.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct ExecList {
    pub runs: Vec<RunState>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RunResume {
    pub br_exid: String,
    /// The first seq vserv has not stored yet; vgent resends from here.
    pub next_seq: u64,
}

/// `exec.resume`: answer to `exec.list`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct ExecResume {
    /// Runs vserv still follows.
    pub runs: Vec<RunResume>,
    /// Runs vserv has already closed (or never knew): vgent cancels them and drops their events.
    pub closed: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ExecDoneAck {
    pub br_exid: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ExecCancel {
    pub br_exid: String,
}

/// vserv tells a copied vgent to stop using `old_id`. Signed by the server key vgent pinned.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct IdReset {
    pub old_id: String,
    pub reason: String,
    pub nonce: String,
    pub signature: String,
}

/// A read-only inspection vserv asks vgent to run. `args` depend on the kind.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct InspectRequest {
    pub kind: String,
    #[serde(default)]
    pub args: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct InspectResponse {
    pub kind: String,
    pub ok: bool,
    #[serde(default)]
    pub error: String,
    #[serde(default)]
    pub data: serde_json::Value,
    /// True when the list was cut at the item limit.
    #[serde(default)]
    pub truncated: bool,
    pub took_ms: i64,
}

/// vserv asks vgent for a page of its own log, newest lines first.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(default)]
pub struct LogRequest {
    /// Text the line contains (any case).
    pub q: String,
    /// Lowest level: error | warn | info | debug | trace ("" = every line).
    pub level: String,
    pub limit: usize,
    /// `next_cursor` of the previous page.
    pub cursor: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LogResponse {
    pub ok: bool,
    #[serde(default)]
    pub error: String,
    /// The page: `{lines, has_more, next_cursor, partial, files}` (virca-log's `LogPage`).
    #[serde(default)]
    pub page: serde_json::Value,
}

/// ai_ask (kind "ask") or ai_struct (kind "struct") from run `br_exid`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AiRequest {
    pub br_exid: String,
    pub kind: String,
    pub prompt: String,
    #[serde(default)]
    pub opts: serde_json::Value,
    /// When the sender stops waiting (epoch ms on its clock).
    #[serde(default)]
    pub deadline_ms: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AiResponse {
    pub ok: bool,
    #[serde(default)]
    pub error: String,
    #[serde(default)]
    pub value: serde_json::Value,
}
