// SPDX-License-Identifier: AGPL-3.0-only

//! Live connections and host state shared by the gRPC service and the REST API.

use std::collections::HashMap;
use std::sync::Mutex;

use tokio::sync::{mpsc, watch};
use virca_proto::pb::Envelope;

use crate::auth::{Keys, PasswordPolicy};
use crate::store::{Host, Store};
use crate::Settings;

pub struct AuthSettings {
    pub session_idle_ms: i64,
    pub session_max_ms: i64,
    pub lockout_attempts: i64,
    pub lockout_ms: i64,
    pub policy: PasswordPolicy,
    pub secure_cookie: bool,
    /// Where the Web UI goes after sign-out; None = its own sign-in form.
    pub signed_out_path: Option<String>,
}

pub type Outbound = mpsc::Sender<Result<Envelope, tonic::Status>>;

/// A request sent to one host's vgent, waiting for its answer: (virca_id it was sent to, reply slot).
pub type Pending<T> = (String, tokio::sync::oneshot::Sender<T>);

/// Takes the waiting request `id` when the answer comes from the host it was sent to (`vid` of the
/// session the answer arrived on). An answer from any other host leaves the request waiting.
pub fn take_pending<T>(
    map: &Mutex<HashMap<String, Pending<T>>>,
    id: &str,
    vid: &str,
) -> Option<tokio::sync::oneshot::Sender<T>> {
    let mut m = map.lock().unwrap();
    if m.get(id).is_some_and(|(to, _)| to == vid) {
        m.remove(id).map(|(_, tx)| tx)
    } else {
        None
    }
}

pub struct State {
    pub store: Store,
    pub settings: Settings,
    pub keys: Keys,
    pub auth: AuthSettings,
    /// One-time code required to create the first admin in the Web UI.
    pub setup_code: Mutex<Option<String>>,
    conns: Mutex<HashMap<String, Outbound>>,
    /// Open runs: br_exid -> latest status, so waiters wake when vgent reports the outcome.
    pub execs: Mutex<HashMap<String, watch::Sender<String>>>,
    /// Run cancel flags for flows: fw_exid -> cancelled.
    pub flow_cancel: Mutex<HashMap<String, std::sync::Arc<std::sync::atomic::AtomicBool>>>,
    /// Data directory: run logs (`runlog.db`, `actions/archive/`), flow journals, page documents.
    pub data_dir: std::path::PathBuf,
    /// Consecutive failed lib syncs per host; resync stops after a few so a broken host does not loop.
    pub lib_retries: Mutex<HashMap<String, u32>>,
    /// Inspections waiting for vgent: request envelope id -> where to deliver the response.
    /// Server-side log()/report() caps for running ActionBooks.
    pub log_meters: crate::action_logs::Meters,
    /// Run logs: live rows in `<data>/runlog.db`, older lines in Parquet files.
    pub runlog: crate::runlog::RunLog,
    /// The VPILOTs this server sends AI work to (empty until main configures them).
    pub pilot: std::sync::OnceLock<std::sync::Arc<crate::pilot_host::Pool>>,
    /// What VPILOT last said about AI (`ai.info`), refreshed in the background.
    pub ai_info: Mutex<crate::ai::profiles::AiInfoState>,
    /// Inspections waiting for vgent: request envelope id -> the host it was sent to and where to deliver
    /// the answer. Only that host's session may answer it.
    pub inspects: Mutex<HashMap<String, Pending<virca_proto::msg::InspectResponse>>>,
    /// VGENT log reads waiting for `log.response`: request envelope id -> where to deliver it.
    pub log_reads: Mutex<HashMap<String, Pending<virca_proto::msg::LogResponse>>>,
    /// LLM calls made so far per run (br_exid), for llm.max_calls_per_run.
    pub ai_calls: Mutex<HashMap<String, i64>>,
    pub chat: crate::chat_types::ChatRuntime,
    /// Open book runs: br_exid -> first event seq not stored yet (duplicates below it are dropped).
    /// Rebuilt from the run's log after a restart (see `exec::next_seq`).
    pub run_seq: Mutex<HashMap<String, u64>>,
    /// Hosts whose stream is down: virca_id -> since (epoch ms). Their open runs wait for them.
    pub offline_since: Mutex<HashMap<String, i64>>,
    /// Cancels asked while the host was offline; sent again when it lists the run.
    pub cancel_wanted: Mutex<std::collections::HashSet<String>>,
    /// Chat runs whose events this process follows to end their run token (`ai::threads`).
    pub tended_runs: Mutex<std::collections::HashSet<String>>,
}

/// Lower bound for the inactive window so a 1-second heartbeat does not flap on small delays.
const MIN_INACTIVE_SEC: u64 = 3;
/// Setting: hours of silence after which a host leaves the list automatically (0 = never).
pub const AUTO_REMOVE_KEY: &str = "host.auto_remove.hours";

impl State {
    #[cfg(test)]
    pub fn new(store: Store, settings: Settings, keys: Keys, auth: AuthSettings) -> Self {
        Self::with_data_dir(store, settings, keys, auth, std::env::temp_dir().join("vserv-data"))
    }

    pub fn with_data_dir(
        store: Store,
        settings: Settings,
        keys: Keys,
        auth: AuthSettings,
        data_dir: std::path::PathBuf,
    ) -> Self {
        let s = Self {
            store,
            settings,
            keys,
            auth,
            setup_code: Mutex::new(None),
            conns: Mutex::new(HashMap::new()),
            execs: Mutex::new(HashMap::new()),
            flow_cancel: Mutex::new(HashMap::new()),
            lib_retries: Mutex::new(HashMap::new()),
            log_meters: Default::default(),
            runlog: Default::default(),
            pilot: Default::default(),
            ai_info: Default::default(),
            inspects: Mutex::new(HashMap::new()),
            log_reads: Mutex::new(HashMap::new()),
            ai_calls: Mutex::new(HashMap::new()),
            chat: crate::chat_types::ChatRuntime::default(),
            run_seq: Mutex::new(HashMap::new()),
            offline_since: Mutex::new(HashMap::new()),
            cancel_wanted: Mutex::new(Default::default()),
            tended_runs: Mutex::new(Default::default()),
            data_dir,
        };
        // Tests: AI work goes to the VPILOT in this process (see `Store::test_pilot`).
        #[cfg(test)]
        {
            let app = std::sync::Arc::new(vpilot::app::App::new(s.store.test_pilot.clone(), 64));
            let _ = s.pilot.set(std::sync::Arc::new(crate::pilot_host::Pool::local(app)));
            // A test that takes the pool away sees an unreachable VPILOT, not one still awaited.
            *s.ai_info.lock().unwrap() = crate::ai::profiles::AiInfoState::Unavailable;
        }
        s
    }

    #[cfg(test)]
    pub fn for_test() -> Self {
        Self::new(
            Store::memory(),
            Settings {
                auto_register: false,
                heartbeat_timeout_sec: 90,
                max_connections: 10,
                conf_path: Default::default(),
                run_offline_grace_ms: 24 * 3_600_000,
                vgent_port: 7800,
                log_dir: Default::default(),
            },
            Keys::for_test(),
            AuthSettings {
                session_idle_ms: 30 * 60_000,
                session_max_ms: 12 * 3_600_000,
                lockout_attempts: 5,
                lockout_ms: 15 * 60_000,
                policy: PasswordPolicy { min_length: 8, reject_common: false },
                secure_cookie: false,
                signed_out_path: None,
            },
        )
    }

    pub fn attach(&self, id: &str, tx: Outbound) -> bool {
        let mut c = self.conns.lock().unwrap();
        if c.len() >= self.settings.max_connections && !c.contains_key(id) {
            return false;
        }
        c.insert(id.to_string(), tx);
        true
    }

    /// Forgets this stream of a host. False when a newer stream of the host already replaced it.
    pub fn detach(&self, id: &str, tx: &Outbound) -> bool {
        let mut c = self.conns.lock().unwrap();
        if c.get(id).is_some_and(|cur| cur.same_channel(tx)) {
            c.remove(id);
            return true;
        }
        false
    }

    /// When the host's stream went down (None while connected or never seen offline).
    pub fn offline_since(&self, id: &str) -> Option<i64> {
        self.offline_since.lock().unwrap().get(id).copied()
    }

    pub fn sender(&self, id: &str) -> Option<Outbound> {
        self.conns.lock().unwrap().get(id).cloned()
    }

    pub fn connected_ids(&self) -> Vec<String> {
        self.conns.lock().unwrap().keys().cloned().collect()
    }

    pub fn connected(&self, id: &str) -> bool {
        self.conns.lock().unwrap().contains_key(id)
    }

    /// Inactive window: the host's own heartbeat interval x 3, clamped to [3s, vgent.heartbeat.timeout].
    pub fn inactive_after_ms(&self, h: &Host) -> i64 {
        let upper = self.settings.heartbeat_timeout_sec.max(MIN_INACTIVE_SEC);
        ((h.hb_interval_sec * 3).clamp(MIN_INACTIVE_SEC, upper) * 1000) as i64
    }

    pub fn is_active(&self, h: &Host, now_ms: i64) -> bool {
        now_ms - h.last_seen_ms <= self.inactive_after_ms(h)
    }

    /// A host may leave the list only when it is neither connected nor heartbeating.
    pub fn removable(&self, h: &Host, now_ms: i64) -> bool {
        !self.connected(&h.virca_id) && !self.is_active(h, now_ms)
    }

    /// Removes an inactive host from the list (its run history stays). Returns false when it is
    /// still connected or active, or unknown.
    pub fn remove_host(&self, id: &str, by: &str, why: &str) -> anyhow::Result<bool> {
        let now = virca_proto::now_ms();
        let Some(h) = self.store.get(id)? else { return Ok(false) };
        if !self.removable(&h, now) || !self.store.delete_host(id)? {
            return Ok(false);
        }
        self.store.audit(
            by,
            why,
            id,
            &format!("{} ({}, last seen {})", h.hostname, h.action_group, h.last_seen_ms),
            now,
        );
        Ok(true)
    }

    /// Hosts silent for longer than `host.auto_remove.hours` (0 = never) leave the list.
    pub fn auto_remove(&self) -> anyhow::Result<usize> {
        let hours: i64 = self.store.setting(AUTO_REMOVE_KEY)?.and_then(|v| v.parse().ok()).unwrap_or(0);
        if hours <= 0 {
            return Ok(0);
        }
        let cutoff = virca_proto::now_ms() - hours * 3_600_000;
        let mut n = 0;
        for h in self.store.list()? {
            if h.last_seen_ms < cutoff && self.remove_host(&h.virca_id, "system", "host.auto_remove")? {
                n += 1;
            }
        }
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host(interval: u64, last_seen: i64) -> Host {
        Host {
            virca_id: "x".into(),
            hostname: "h".into(),
            os_type: "linux".into(),
            os_name: "".into(),
            os_version: "".into(),
            os_arch: "".into(),
            version: "".into(),
            action_group: "".into(),
            tags: vec![],
            cores: 1,
            state: "accepted".into(),
            hb_interval_sec: interval,
            hb_target_sec: 0,
            started_ms: 0,
            last_seen_ms: last_seen,
            system_cpu: 0.0,
            self_cpu: 0.0,
            config_version: 0,
            applied_version: 0,
            lib_digest: String::new(),
            lib_state: String::new(),
            run_user: String::new(),
        }
    }

    #[test]
    fn inactive_window_follows_host_interval() {
        let s = State::for_test();
        assert_eq!(s.inactive_after_ms(&host(5, 0)), 15_000);
        assert_eq!(s.inactive_after_ms(&host(1, 0)), 3_000);
        assert_eq!(s.inactive_after_ms(&host(60, 0)), 90_000);
        assert!(s.is_active(&host(5, 0), 15_000));
        assert!(!s.is_active(&host(5, 0), 15_001));
    }
}

#[cfg(test)]
mod pending_tests {
    use super::*;

    #[test]
    fn only_the_asked_host_takes_the_answer() {
        let map: Mutex<HashMap<String, Pending<u8>>> = Mutex::new(HashMap::new());
        let (tx, mut rx) = tokio::sync::oneshot::channel();
        map.lock().unwrap().insert("req-1".into(), ("host-a".into(), tx));
        assert!(take_pending(&map, "req-1", "host-b").is_none(), "another host cannot answer");
        assert!(take_pending(&map, "req-9", "host-a").is_none(), "unknown request");
        take_pending(&map, "req-1", "host-a").unwrap().send(7).unwrap();
        assert_eq!(rx.try_recv().unwrap(), 7);
        assert!(map.lock().unwrap().is_empty());
    }
}
