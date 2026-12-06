//! Calls out of the core into code it doesn't control: the client's four
//! traits and the attached engine.
//!
//! Each runs on the blocking pool, never on the actor or a runtime worker,
//! with a timeout, and with at most one call outstanding per vault per
//! trait. A call that times out keeps its slot until its thread actually
//! returns, so a client method that never returns costs its vault that one
//! thread and nothing more: the vault's next call of that kind finds the
//! slot taken and reports it, rather than piling up threads. A call whose
//! answer goes to the client ([`Gate::call_when_free`]) waits instead while
//! the slot's call is still within its own time (a round's ask, say), and
//! is told at once only once that call has timed out.

use std::collections::HashMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::sync::Notify;
use tokio::time::Instant;

use crate::ids::VaultId;

/// Which trait a call goes to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Trait {
    Files,
    Keys,
    Identity,
    Engine,
    /// Subscribing to an attached engine's persistence tap.
    Tap,
}

/// What a guarded call came to.
#[derive(Debug)]
pub(crate) enum Called<R> {
    Done(R),
    /// It didn't return in time; its thread is left to finish.
    TimedOut,
    /// A call of this kind for this vault is still outstanding.
    Busy,
    /// It panicked.
    Panicked,
}

type Key = (Option<VaultId>, Trait);

/// A call outstanding in a slot.
#[derive(Debug, Clone, Copy)]
struct Holder {
    /// Which claim this is, so a call that timed out marks only its own.
    claim: u64,
    /// It timed out and its thread hasn't returned: it may never.
    overdue: bool,
}

/// What trying a slot found.
enum Claim {
    /// Taken by this call, as this claim.
    Taken(u64),
    /// Held by a call still within its time.
    Held,
    /// Held by a call that timed out.
    Overdue,
}

#[derive(Debug, Default)]
struct Slots {
    next_claim: u64,
    held: HashMap<Key, Holder>,
}

/// Which calls are outstanding.
#[derive(Debug, Clone, Default)]
pub(crate) struct Gate {
    slots: Arc<Mutex<Slots>>,
    /// Told each time a slot is released, or its call times out.
    changed: Arc<Notify>,
}

impl Gate {
    fn slots(&self) -> std::sync::MutexGuard<'_, Slots> {
        self.slots.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn claim(&self, key: &Key) -> Claim {
        let mut slots = self.slots();
        if let Some(holder) = slots.held.get(key) {
            return if holder.overdue {
                Claim::Overdue
            } else {
                Claim::Held
            };
        }
        slots.next_claim += 1;
        let claim = slots.next_claim;
        slots.held.insert(
            key.clone(),
            Holder {
                claim,
                overdue: false,
            },
        );
        Claim::Taken(claim)
    }

    fn release(&self, key: &Key, claim: u64) {
        let mut slots = self.slots();
        if slots.held.get(key).is_some_and(|h| h.claim == claim) {
            slots.held.remove(key);
        }
        drop(slots);
        self.changed.notify_waiters();
    }

    fn mark_overdue(&self, key: &Key, claim: u64) {
        let mut slots = self.slots();
        if let Some(holder) = slots.held.get_mut(key).filter(|h| h.claim == claim) {
            holder.overdue = true;
        }
        drop(slots);
        self.changed.notify_waiters();
    }

    /// Runs `f` on the blocking pool for `vault` (or the node, for `None`),
    /// waiting at most `timeout`.
    pub(crate) async fn call<R, F>(
        &self,
        vault: Option<&VaultId>,
        which: Trait,
        timeout: Duration,
        f: F,
    ) -> Called<R>
    where
        R: Send + 'static,
        F: FnOnce() -> R + Send + 'static,
    {
        let key = (vault.cloned(), which);
        match self.claim(&key) {
            Claim::Taken(claim) => self.run_claimed(key, claim, timeout, f).await,
            Claim::Held | Claim::Overdue => Called::Busy,
        }
    }

    /// As [`Self::call`], but a slot held by a call still within its time
    /// is waited for, at most `timeout`, rather than reported at once: for a
    /// call whose answer goes to the client, which would otherwise be told
    /// to ask again only because a round was asking the same trait for the
    /// vault at that moment. Once claimed, `f` has the whole of `timeout`.
    /// [`Called::Busy`] if the slot's call has timed out (it may never
    /// return), or the slot isn't released in time.
    pub(crate) async fn call_when_free<R, F>(
        &self,
        vault: Option<&VaultId>,
        which: Trait,
        timeout: Duration,
        f: F,
    ) -> Called<R>
    where
        R: Send + 'static,
        F: FnOnce() -> R + Send + 'static,
    {
        let key = (vault.cloned(), which);
        let deadline = Instant::now() + timeout;
        let claim = loop {
            // Listening before trying, so a change between the two isn't
            // missed.
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            match self.claim(&key) {
                Claim::Taken(claim) => break claim,
                Claim::Overdue => return Called::Busy,
                Claim::Held => {
                    if tokio::time::timeout_at(deadline, changed).await.is_err() {
                        return Called::Busy;
                    }
                }
            }
        };
        self.run_claimed(key, claim, timeout, f).await
    }

    /// Runs `f` in the slot `key`, already claimed as `claim`, releasing it
    /// once `f` returns.
    async fn run_claimed<R, F>(&self, key: Key, claim: u64, timeout: Duration, f: F) -> Called<R>
    where
        R: Send + 'static,
        F: FnOnce() -> R + Send + 'static,
    {
        let gate = self.clone();
        let release = key.clone();
        let task = tokio::task::spawn_blocking(move || {
            let result = catch_unwind(AssertUnwindSafe(f));
            gate.release(&release, claim);
            result
        });
        match tokio::time::timeout(timeout, task).await {
            Ok(Ok(Ok(value))) => Called::Done(value),
            Ok(Ok(Err(_)) | Err(_)) => Called::Panicked,
            Err(_) => {
                self.mark_overdue(&key, claim);
                Called::TimedOut
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    #[tokio::test]
    async fn a_stuck_call_holds_only_its_own_slot() {
        let gate = Gate::default();
        let a = VaultId::new("a").unwrap();
        let b = VaultId::new("b").unwrap();
        let (release, wait) = mpsc::channel::<()>();
        let stuck = gate
            .call(
                Some(&a),
                Trait::Files,
                Duration::from_millis(20),
                move || {
                    let _ = wait.recv();
                },
            )
            .await;
        assert!(matches!(stuck, Called::TimedOut));
        // Vault a's next read is refused while the first is outstanding.
        assert!(matches!(
            gate.call(Some(&a), Trait::Files, Duration::from_secs(1), || ())
                .await,
            Called::Busy
        ));
        // Vault b, and a's other traits, are untouched.
        assert!(matches!(
            gate.call(Some(&b), Trait::Files, Duration::from_secs(1), || 7)
                .await,
            Called::Done(7)
        ));
        assert!(matches!(
            gate.call(Some(&a), Trait::Keys, Duration::from_secs(1), || 8)
                .await,
            Called::Done(8)
        ));
        // Once it returns, a reads again.
        release.send(()).unwrap();
        for _ in 0..100 {
            if let Called::Done(9) = gate
                .call(Some(&a), Trait::Files, Duration::from_secs(1), || 9)
                .await
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("the slot was never released");
    }

    #[tokio::test]
    async fn a_call_for_the_client_waits_for_a_taken_slot_within_its_timeout() {
        let gate = Gate::default();
        let a = VaultId::new("a").unwrap();
        let (release, wait) = mpsc::channel::<()>();
        let held = gate.call(
            Some(&a),
            Trait::Keys,
            Duration::from_millis(20),
            move || {
                let _ = wait.recv();
            },
        );
        assert!(matches!(held.await, Called::TimedOut));
        // Held by a call that timed out, which may never return: told at
        // once, not after waiting out its own time.
        let started = Instant::now();
        assert!(matches!(
            gate.call_when_free(Some(&a), Trait::Keys, Duration::from_secs(5), || 1)
                .await,
            Called::Busy
        ));
        assert!(started.elapsed() < Duration::from_secs(1));
        release.send(()).unwrap();

        // Held by a call still within its time: waited for, and run once
        // it is released.
        let a = VaultId::new("another").unwrap();
        let (release, wait) = mpsc::channel::<()>();
        let (waited, held) = tokio::join!(
            async {
                tokio::time::sleep(Duration::from_millis(20)).await;
                gate.call_when_free(Some(&a), Trait::Keys, Duration::from_secs(5), || 2)
                    .await
            },
            async {
                let held = gate.call(Some(&a), Trait::Keys, Duration::from_secs(5), move || {
                    let _ = wait.recv();
                });
                let release = async {
                    tokio::time::sleep(Duration::from_millis(60)).await;
                    release.send(()).unwrap();
                };
                tokio::join!(held, release).0
            }
        );
        assert!(matches!(held, Called::Done(())));
        assert!(matches!(waited, Called::Done(2)));
    }

    #[tokio::test]
    async fn a_panic_is_contained_and_releases_its_slot() {
        let gate = Gate::default();
        let called = gate
            .call(None, Trait::Identity, Duration::from_secs(1), || {
                panic!("boom")
            })
            .await;
        assert!(matches!(called, Called::<()>::Panicked));
        assert!(matches!(
            gate.call(None, Trait::Identity, Duration::from_secs(1), || 1)
                .await,
            Called::Done(1)
        ));
    }
}
