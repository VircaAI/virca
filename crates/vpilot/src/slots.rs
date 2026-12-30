// SPDX-License-Identifier: AGPL-3.0-only
//! Counted slots with a waiting line: the run slots (`run.max.concurrent`, one per AI session) and
//! the model-call slots (`llm.max.concurrent`, one per request on the wire to a provider).
//!
//! A waiter's place is fixed when it arrives: its arrival time, moved earlier by its head start.
//! So a waiter with a head start passes only those that arrived less than that much before it, and
//! nobody who keeps waiting is passed forever.

use std::collections::BTreeSet;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use tokio::sync::Notify;

pub struct Slots {
    inner: Mutex<Inner>,
    /// Wakes blocked threads.
    freed: Condvar,
    /// Wakes waiting tasks.
    notify: Notify,
    since: Instant,
}

struct Inner {
    capacity: u32,
    used: u32,
    arrivals: u64,
    waiting: BTreeSet<Place>,
}

/// (arrival in ms less the head start, arrival number)
type Place = (i64, u64);

/// A taken slot; dropping it frees it.
pub struct Slot(Arc<Slots>);

impl Drop for Slot {
    fn drop(&mut self) {
        let mut inner = self.0.lock();
        inner.used = inner.used.saturating_sub(1);
        drop(inner);
        self.0.wake();
    }
}

/// A place in line, given up when its owner stops waiting.
struct Waiter<'a> {
    slots: &'a Arc<Slots>,
    place: Place,
    served: bool,
}

impl Drop for Waiter<'_> {
    fn drop(&mut self) {
        if !self.served {
            self.slots.lock().waiting.remove(&self.place);
            self.slots.wake();
        }
    }
}

impl Waiter<'_> {
    /// Takes a slot when one is free and this waiter is next.
    fn take(&mut self, inner: &mut Inner) -> Option<Slot> {
        if inner.used >= inner.capacity || inner.waiting.first() != Some(&self.place) {
            return None;
        }
        inner.waiting.remove(&self.place);
        inner.used += 1;
        self.served = true;
        // More than one slot may be free, and the next in line may have looked before this one left.
        if inner.used < inner.capacity && !inner.waiting.is_empty() {
            self.slots.wake();
        }
        Some(Slot(self.slots.clone()))
    }
}

impl Slots {
    pub fn new(capacity: u32) -> Arc<Slots> {
        Arc::new(Slots {
            inner: Mutex::new(Inner { capacity: capacity.max(1), used: 0, arrivals: 0, waiting: BTreeSet::new() }),
            freed: Condvar::new(),
            notify: Notify::new(),
            since: Instant::now(),
        })
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap()
    }

    fn wake(&self) {
        self.freed.notify_all();
        self.notify.notify_waiters();
    }

    pub fn set_capacity(&self, capacity: u32) {
        self.lock().capacity = capacity.max(1);
        self.wake();
    }

    pub fn capacity(&self) -> u32 {
        self.lock().capacity
    }

    pub fn used(&self) -> u32 {
        self.lock().used
    }

    /// A slot only when one is free and nobody is waiting for it.
    pub fn try_acquire(self: &Arc<Self>) -> Option<Slot> {
        let mut inner = self.lock();
        if inner.used >= inner.capacity || !inner.waiting.is_empty() {
            return None;
        }
        inner.used += 1;
        Some(Slot(self.clone()))
    }

    fn line_up(self: &Arc<Self>, head_start: Duration) -> Waiter<'_> {
        let mut inner = self.lock();
        inner.arrivals += 1;
        let place = (self.since.elapsed().as_millis() as i64 - head_start.as_millis() as i64, inner.arrivals);
        inner.waiting.insert(place);
        Waiter { slots: self, place, served: false }
    }

    /// Waits in line for a slot. Dropping the future gives the place up.
    pub async fn acquire(self: &Arc<Self>, head_start: Duration) -> Slot {
        let mut waiter = self.line_up(head_start);
        loop {
            let woken = self.notify.notified();
            tokio::pin!(woken);
            // Registered before looking, so a slot freed in between is not missed.
            woken.as_mut().enable();
            if let Some(slot) = waiter.take(&mut self.lock()) {
                return slot;
            }
            woken.await;
        }
    }

    /// [`Slots::acquire`] for a blocking thread; None when none came within `wait`.
    pub fn acquire_blocking(self: &Arc<Self>, head_start: Duration, wait: Duration) -> Option<Slot> {
        let until = Instant::now() + wait;
        let mut waiter = self.line_up(head_start);
        let mut inner = self.lock();
        loop {
            if let Some(slot) = waiter.take(&mut inner) {
                return Some(slot);
            }
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                // The waiter's drop takes the lock itself.
                drop(inner);
                return None;
            }
            inner = self.freed.wait_timeout(inner, left).unwrap().0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_full_set_refuses_and_frees_on_drop() {
        let slots = Slots::new(1);
        let held = slots.try_acquire().unwrap();
        assert!(slots.try_acquire().is_none());
        assert!(slots.acquire_blocking(Duration::ZERO, Duration::from_millis(20)).is_none());
        assert_eq!(slots.used(), 1);
        drop(held);
        assert!(slots.try_acquire().is_some(), "a timed-out waiter left no place behind");
    }

    #[tokio::test]
    async fn a_head_start_passes_only_recent_arrivals() {
        let slots = Slots::new(1);
        let held = slots.try_acquire().unwrap();
        let order = Arc::new(Mutex::new(Vec::new()));
        let spawn = |name: &'static str, head_start: Duration| {
            let (slots, order) = (slots.clone(), order.clone());
            tokio::spawn(async move {
                let _slot = slots.acquire(head_start).await;
                order.lock().unwrap().push(name);
            })
        };
        let old = spawn("old", Duration::ZERO);
        tokio::time::sleep(Duration::from_millis(150)).await;
        let normal = spawn("normal", Duration::ZERO);
        tokio::time::sleep(Duration::from_millis(10)).await;
        // Passes `normal` (10 ms ahead of it) but not `old` (160 ms ahead).
        let nested = spawn("nested", Duration::from_millis(80));
        tokio::time::sleep(Duration::from_millis(10)).await;
        drop(held);
        for task in [old, normal, nested] {
            task.await.unwrap();
        }
        assert_eq!(*order.lock().unwrap(), ["old", "nested", "normal"]);
    }

    #[tokio::test]
    async fn a_waiter_that_gives_up_does_not_block_the_line() {
        let slots = Slots::new(1);
        let held = slots.try_acquire().unwrap();
        let gone = tokio::time::timeout(Duration::from_millis(20), slots.acquire(Duration::ZERO)).await;
        assert!(gone.is_err());
        let next = {
            let slots = slots.clone();
            tokio::spawn(async move { slots.acquire(Duration::ZERO).await })
        };
        tokio::time::sleep(Duration::from_millis(10)).await;
        drop(held);
        tokio::time::timeout(Duration::from_secs(2), next).await.expect("the line moved").unwrap();
    }
}
