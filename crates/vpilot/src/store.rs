// SPDX-License-Identifier: AGPL-3.0-only
//! `pilot.db`: VPILOT's own SQLite database (keys and AI settings, usage, traces, conversations,
//! checkpoints). Tables are added by the parts that own them.

use std::path::Path;
use std::sync::Mutex;

use rusqlite::Connection;

pub struct Store {
    pub db: Mutex<Connection>,
}

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS pilot_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
";

impl Store {
    pub fn open(data_dir: &Path) -> anyhow::Result<Self> {
        std::fs::create_dir_all(data_dir)?;
        let c = Connection::open(data_dir.join("pilot.db"))?;
        c.execute_batch("PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000; PRAGMA foreign_keys=ON;")?;
        c.execute_batch(SCHEMA)?;
        Ok(Store { db: Mutex::new(c) })
    }

    pub fn in_memory() -> anyhow::Result<Self> {
        let c = Connection::open_in_memory()?;
        c.execute_batch(SCHEMA)?;
        Ok(Store { db: Mutex::new(c) })
    }
}
