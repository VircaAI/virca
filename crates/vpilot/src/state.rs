// SPDX-License-Identifier: AGPL-3.0-only
//! VPILOT's shared state: its database. (The ported AI code takes `&State` as it did in vserv.)

use crate::store::Store;

pub struct State {
    pub store: Store,
}

impl State {
    pub fn new(store: Store) -> Self {
        State { store }
    }

    pub fn for_test() -> Self {
        State { store: Store::memory() }
    }
}
