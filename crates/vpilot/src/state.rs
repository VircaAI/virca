// SPDX-License-Identifier: AGPL-3.0-only
//! VPILOT's shared state: its database and its data folder (`pilot-data/`: pilot.db, trace bodies).
//! (The ported AI code takes `&State` as it did in vserv.)

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};

use crate::ai::budget::BudgetLedger;
use crate::slots::Slots;
use crate::store::Store;

/// `run.max.concurrent` when the config does not set it.
pub const DEFAULT_MAX_RUNNING: u32 = 8;

pub struct State {
    pub store: Store,
    pub data_dir: PathBuf,
    /// Runs in progress, for the console's Runs screen.
    pub live: crate::live::Live,
    /// AI sessions at work (Ask, incident, Web AI chat runs and calls), at most `run.max.concurrent`.
    pub run_slots: Arc<Slots>,
    /// Requests on the wire to a model provider, at most `llm.max.concurrent`.
    pub llm_slots: Arc<Slots>,
    /// The budget ledger in VSERV; None: this VPILOT's own pilot.db.
    ledger: RwLock<Option<Arc<dyn BudgetLedger>>>,
    /// Set once this VPILOT has joined the shared ledger ([`crate::ai::budget::attach`]); until
    /// then it makes no paid call.
    attached: AtomicBool,
    pub(crate) attaching: tokio::sync::Mutex<()>,
    /// Wakes [`crate::ai::budget::keep_ledger`] when the ledger asks this VPILOT to attach again.
    pub(crate) detached: tokio::sync::Notify,
    /// Call outcomes pilot.db could not take, by reservation key: delivered to the shared ledger
    /// like the ones it did.
    pub(crate) unwritten: std::sync::Mutex<std::collections::BTreeMap<String, String>>,
    /// Tells this process's budget reservations from an earlier run's.
    pub boot_id: String,
    /// How long a chat run waits for a run slot ([`crate::threads::MAX_QUEUE_WAIT`]).
    pub queue_wait: std::time::Duration,
}

impl State {
    pub fn new(store: Store, data_dir: PathBuf) -> Self {
        State {
            store,
            data_dir,
            live: Default::default(),
            run_slots: Slots::new(DEFAULT_MAX_RUNNING),
            llm_slots: Slots::new(DEFAULT_MAX_RUNNING),
            ledger: Default::default(),
            attached: Default::default(),
            attaching: Default::default(),
            detached: Default::default(),
            unwritten: Default::default(),
            boot_id: uuid::Uuid::new_v4().simple().to_string(),
            queue_wait: crate::threads::MAX_QUEUE_WAIT,
        }
    }

    pub fn for_test() -> Self {
        let data_dir = std::env::temp_dir().join(format!("vpilot-test-{}", uuid::Uuid::new_v4()));
        State::new(Store::memory(), data_dir)
    }

    pub fn set_ledger(&self, ledger: Arc<dyn BudgetLedger>) {
        *self.ledger.write().unwrap() = Some(ledger);
        self.attached.store(false, Ordering::SeqCst);
    }

    /// Whether paid calls are counted where they should be: always without a shared ledger.
    pub fn is_attached(&self) -> bool {
        self.attached.load(Ordering::SeqCst) || self.ledger().is_none()
    }

    pub fn mark_attached(&self) {
        self.attached.store(true, Ordering::SeqCst);
    }

    /// The shared ledger asks this VPILOT to attach again.
    pub fn unmark_attached(&self) {
        self.attached.store(false, Ordering::SeqCst);
        // Kept until the ledger task waits again, if it is at work now.
        self.detached.notify_one();
    }

    pub fn ledger(&self) -> Option<Arc<dyn BudgetLedger>> {
        self.ledger.read().unwrap().clone()
    }
}
