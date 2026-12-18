// SPDX-License-Identifier: AGPL-3.0-only

//! STEP options: `STEP "name" (lock = "key", wait = 60, timeout = 120) { ... }`.
//!
//! `timeout = N` bounds the STEP body (not its lock wait, not its rollback); see `Interp::visit_step`.
//!
//! A lock is a name shared by every run in this process (one host for VGENT, the server for
//! VSERV). A STEP with a lock runs only while it holds that name: `wait = N` waits up to N seconds
//! for it (first come, first served), `nowait = true` fails the STEP at once if another run holds
//! it. The lock is held through the STEP body and its own rollback block, and released when the
//! STEP ends, however it ends (the guard is dropped on errors and panics too).

use std::collections::{HashMap, VecDeque};
use std::sync::{Condvar, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

/// How long a STEP with a lock waits when it sets neither wait nor nowait.
pub const DEFAULT_LOCK_WAIT_SEC: u64 = 300;
/// A STEP never waits longer than a day for a lock.
pub const MAX_LOCK_WAIT_SEC: u64 = 86400;
/// The option names STEP accepts.
pub const STEP_OPTION_NAMES: &[&str] = &["lock", "wait", "nowait", "timeout"];
/// A STEP `timeout` is capped at a day.
pub const MAX_STEP_TIMEOUT_SEC: u64 = 86400;

/// Why a lock was not taken; each carries the holder's run id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LockError {
    Busy(String),
    Timeout(String),
    Cancelled,
}

#[derive(Default)]
struct Entry {
    holder: Option<String>,
    /// Waiting tickets, in arrival order.
    queue: VecDeque<u64>,
}

#[derive(Default)]
struct Table {
    entries: HashMap<String, Entry>,
    next_ticket: u64,
}

struct Locks {
    table: Mutex<Table>,
    changed: Condvar,
}

fn locks() -> &'static Locks {
    static L: OnceLock<Locks> = OnceLock::new();
    L.get_or_init(|| Locks { table: Mutex::new(Table::default()), changed: Condvar::new() })
}

fn table() -> MutexGuard<'static, Table> {
    locks().table.lock().unwrap_or_else(|e| e.into_inner())
}

/// Holding a STEP lock; dropping it releases the lock.
pub struct LockGuard {
    key: String,
}

impl Drop for LockGuard {
    fn drop(&mut self) {
        let mut t = table();
        if let Some(e) = t.entries.get_mut(&self.key) {
            e.holder = None;
            if e.queue.is_empty() {
                t.entries.remove(&self.key);
            }
        }
        drop(t);
        locks().changed.notify_all();
    }
}

/// Takes `key` for run `owner`. A zero `wait` does not wait. While waiting, `stop` is asked about
/// every 200 ms; when it says true, waiting ends with [`LockError::Cancelled`].
pub fn acquire(key: &str, owner: &str, wait: Duration, stop: &dyn Fn() -> bool) -> Result<LockGuard, LockError> {
    let l = locks();
    let mut t = table();
    let e = t.entries.entry(key.to_string()).or_default();
    if e.holder.is_none() && e.queue.is_empty() {
        e.holder = Some(owner.to_string());
        return Ok(LockGuard { key: key.to_string() });
    }
    if wait.is_zero() {
        return Err(LockError::Busy(e.holder.clone().unwrap_or_default()));
    }
    let ticket = t.next_ticket;
    t.next_ticket += 1;
    t.entries.get_mut(key).unwrap().queue.push_back(ticket);
    let deadline = Instant::now() + wait;
    loop {
        let e = t.entries.get_mut(key).unwrap();
        if e.holder.is_none() && e.queue.front() == Some(&ticket) {
            e.queue.pop_front();
            e.holder = Some(owner.to_string());
            return Ok(LockGuard { key: key.to_string() });
        }
        let now = Instant::now();
        let fail = if now >= deadline {
            Some(LockError::Timeout(e.holder.clone().unwrap_or_default()))
        } else if stop() {
            Some(LockError::Cancelled)
        } else {
            None
        };
        if let Some(err) = fail {
            e.queue.retain(|x| *x != ticket);
            if e.holder.is_none() && e.queue.is_empty() {
                t.entries.remove(key);
            }
            drop(t);
            // The next waiter may be first in line now.
            l.changed.notify_all();
            return Err(err);
        }
        let step = (deadline - now).min(Duration::from_millis(200));
        t = l.changed.wait_timeout(t, step).unwrap_or_else(|e| e.into_inner()).0;
    }
}

/// Whether `key` is in the table. For tests.
pub fn is_known(key: &str) -> bool {
    table().entries.contains_key(key)
}
