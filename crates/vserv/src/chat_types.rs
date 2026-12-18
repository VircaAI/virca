// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::{watch, Notify};

use crate::requests::BundleScope;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SlackMode {
    Socket,
    Http,
    Off,
}

impl SlackMode {
    pub fn parse(v: &str) -> Option<Self> {
        match v.trim().to_ascii_lowercase().as_str() {
            "socket" => Some(Self::Socket),
            "http" => Some(Self::Http),
            "off" => Some(Self::Off),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Socket => "socket",
            Self::Http => "http",
            Self::Off => "off",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConnectionState {
    Disconnected,
    Connected,
    Reconnecting,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionStatus {
    pub state: ConnectionState,
    pub team_id: String,
    pub team_name: String,
    pub bot_user_id: String,
    pub bot_name: String,
    pub last_ping_ms: i64,
    pub last_error: String,
}

impl Default for ConnectionStatus {
    fn default() -> Self {
        Self {
            state: ConnectionState::Disconnected,
            team_id: String::new(),
            team_name: String::new(),
            bot_user_id: String::new(),
            bot_name: String::new(),
            last_ping_ms: 0,
            last_error: String::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlackChannel {
    pub id: String,
    pub name: String,
    pub is_private: bool,
    pub is_member: bool,
}

#[derive(Debug, Clone)]
pub struct ChannelCache {
    pub fetched_ms: i64,
    pub channels: Vec<SlackChannel>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlackMember {
    pub id: String,
    pub name: String,
    pub display_name: String,
    pub real_name: String,
    pub email: String,
    pub is_bot: bool,
}

#[derive(Debug, Clone)]
pub struct MemberCache {
    pub fetched_ms: i64,
    pub members: Vec<SlackMember>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkRequest {
    pub slack_user: String,
    pub team_id: String,
    pub display_name: String,
    pub slack_email: String,
    pub note: String,
    pub requested_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SlashCommandData {
    pub user_id: String,
    pub channel_id: String,
    pub text: String,
    pub response_url: String,
    pub team_id: String,
    pub trigger_id: String,
}

#[derive(Debug, Clone)]
pub enum SlackEnvelope {
    Events { event_id: String, payload: Value },
    Interactive { payload: Value },
    SlashCommand(SlashCommandData),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecisionSurface {
    Channel(String),
    AppHome,
}

impl DecisionSurface {
    pub fn channel_id(&self) -> Option<&str> {
        match self {
            Self::Channel(c) if !c.is_empty() => Some(c.as_str()),
            _ => None,
        }
    }

    pub fn label(&self) -> &str {
        match self {
            Self::Channel(c) => c.as_str(),
            Self::AppHome => "app_home",
        }
    }
}

/// Slack's limit on the length of a button `value`.
pub const MAX_ACTION_VALUE: usize = 2000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SlackAction {
    Approval { id: String, stage: usize },
    Deploy { id: String },
    DeployBundle { bundle: String, scope: BundleScope },
    Proposal { id: i64 },
    Schedule { id: String, stage: usize },
    Trust { id: String },
}

impl SlackAction {
    pub fn parse(value: &str) -> Result<Self, String> {
        let Some((kind, rest)) = value.split_once(':') else {
            return Err("Unknown action.".into());
        };
        if rest.is_empty() {
            return Err("Unknown action.".into());
        }
        match kind {
            "approval" => {
                let (id, stage_str) = rest.rsplit_once(':').ok_or("Unknown action.")?;
                if id.is_empty() {
                    return Err("Unknown action.".into());
                }
                let stage = stage_str.parse::<usize>().map_err(|_| "Unknown action.".to_string())?;
                Ok(Self::Approval { id: id.to_string(), stage })
            }
            "deploy" => Ok(Self::Deploy { id: rest.to_string() }),
            // A whole bundle, decided only within the scope (version and pending requests) its card showed.
            "deploy_bundle" => {
                let out_of_date =
                    || "This bundle card is out of date; open the bundle in VIRCA to decide it.".to_string();
                let mut parts = rest.splitn(3, ':');
                let (Some(version), Some(ids), Some(bundle)) = (parts.next(), parts.next(), parts.next()) else {
                    return Err(out_of_date());
                };
                if version.len() != 64
                    || !version.bytes().all(|b| b.is_ascii_hexdigit())
                    || ids.is_empty()
                    || bundle.is_empty()
                {
                    return Err(out_of_date());
                }
                let scope = BundleScope {
                    bundle_version: version.to_string(),
                    expected_ids: ids.split(',').map(String::from).collect(),
                };
                Ok(Self::DeployBundle { bundle: bundle.to_string(), scope })
            }
            "proposal" => {
                let id = rest.parse::<i64>().map_err(|_| "bad proposal id".to_string())?;
                Ok(Self::Proposal { id })
            }
            "schedule" => {
                let (id, stage_str) = rest.rsplit_once(':').ok_or("Unknown action.")?;
                if id.is_empty() {
                    return Err("Unknown action.".into());
                }
                let stage = stage_str.parse::<usize>().map_err(|_| "Unknown action.".to_string())?;
                Ok(Self::Schedule { id: id.to_string(), stage })
            }
            "trust" => Ok(Self::Trust { id: rest.to_string() }),
            _ => Err("Unknown action.".into()),
        }
    }

    /// The button value of a bundle decision within `scope`, which [`SlackAction::parse`] reads back.
    /// None when the scope does not fit in one button.
    pub fn deploy_bundle_value(bundle: &str, scope: &BundleScope) -> Option<String> {
        let ids: Vec<&str> = scope.expected_ids.iter().map(String::as_str).collect();
        if ids.is_empty() || ids.iter().any(|id| id.is_empty() || id.contains([',', ':'])) {
            return None;
        }
        let v = format!("deploy_bundle:{}:{}:{bundle}", scope.bundle_version, ids.join(","));
        (v.len() <= MAX_ACTION_VALUE).then_some(v)
    }
}

pub struct ChatRuntime {
    pub http: ureq::Agent,
    pub wake_outbox: Arc<Notify>,
    pub dm_channels: Mutex<HashMap<String, String>>,
    pub channels: Mutex<Option<ChannelCache>>,
    pub members: Mutex<Option<MemberCache>>,
    pub status: Mutex<ConnectionStatus>,
    pub reload_tx: watch::Sender<u64>,
}

impl ChatRuntime {
    pub fn trigger_reload(&self) {
        let next = self.reload_tx.borrow().wrapping_add(1);
        let _ = self.reload_tx.send(next);
    }

    pub fn subscribe_reload(&self) -> watch::Receiver<u64> {
        self.reload_tx.subscribe()
    }
}

impl Default for ChatRuntime {
    fn default() -> Self {
        let (reload_tx, _reload_rx) = watch::channel(0u64);
        Self {
            http: ureq::AgentBuilder::new().timeout(Duration::from_secs(10)).build(),
            wake_outbox: Arc::new(Notify::new()),
            dm_channels: Mutex::new(HashMap::new()),
            channels: Mutex::new(None),
            members: Mutex::new(None),
            status: Mutex::new(ConnectionStatus::default()),
            reload_tx,
        }
    }
}
