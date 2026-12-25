// SPDX-License-Identifier: AGPL-3.0-only
//! VPILOT's shared state: its database and its data folder (`pilot-data/`: pilot.db, trace bodies).
//! (The ported AI code takes `&State` as it did in vserv.)

use std::path::PathBuf;

use crate::store::Store;

pub struct State {
    pub store: Store,
    pub data_dir: PathBuf,
    /// Runs in progress, for the console's Runs screen.
    pub live: crate::live::Live,
}

impl State {
    pub fn new(store: Store, data_dir: PathBuf) -> Self {
        State { store, data_dir, live: Default::default() }
    }

    pub fn for_test() -> Self {
        let data_dir = std::env::temp_dir().join(format!("vpilot-test-{}", uuid::Uuid::new_v4()));
        State { store: Store::memory(), data_dir, live: Default::default() }
    }
}
