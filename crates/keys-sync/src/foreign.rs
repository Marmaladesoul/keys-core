//! Calls out of the core into code it doesn't control: the client's four
//! traits and the attached engine.
//!
//! Each runs on the blocking pool, never on the actor or a runtime worker,
//! with a timeout, and with at most one call outstanding per vault per
//! trait. A call that times out keeps its slot until its thread actually
//! returns, so a client method that never returns costs its vault that one
//! thread and nothing more: the vault's next call of that kind finds the
//! slot taken and reports it, rather than piling up threads. A call that
//! answers the client ([`Gate::call_when_free`]) waits for the slot instead,
//! within its own timeout: the slot may be taken only by the core's own
//! call of that kind (a round's), which returns.

use std::collections::HashSet;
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

/// Which calls are outstanding.
#[derive(Debug, Clone, Default)]
pub(crate) struct Gate {
    outstanding: Arc<Mutex<HashSet<Key>>>,
    /// Told each time a slot is released.
    released: Arc<Notify>,
}

impl Gate {
    fn claim(&self, key: &Key) -> bool {
        self.outstanding
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key.clone())
    }

    fn release(&self, key: &Key) {
        self.outstanding
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(key);
        self.released.notify_waiters();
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
        if !self.claim(&key) {
            return Called::Busy;
        }
        self.run_claimed(key, timeout, f).await
    }

    /// As [`Self::call`], but a slot taken waits to be released, within
    /// `timeout` all told, rather than being reported at once: for a call
    /// whose answer goes to the client, which would otherwise be told to
    /// ask again only because a round was asking the same trait for the
    /// vault at that moment. It is [`Called::Busy`] if the slot isn't
    /// released in time.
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
        loop {
            // Listening before trying, so a release between the two isn't
            // missed.
            let released = self.released.notified();
            tokio::pin!(released);
            released.as_mut().enable();
            if self.claim(&key) {
                break;
            }
            if tokio::time::timeout_at(deadline, released).await.is_err() {
                return Called::Busy;
            }
        }
        let left = deadline.saturating_duration_since(Instant::now());
        self.run_claimed(key, left, f).await
    }

    /// Runs `f` in the slot `key`, already claimed, releasing it once `f`
    /// returns.
    async fn run_claimed<R, F>(&self, key: Key, timeout: Duration, f: F) -> Called<R>
    where
        R: Send + 'static,
        F: FnOnce() -> R + Send + 'static,
    {
        let gate = self.clone();
        let release = key;
        let task = tokio::task::spawn_blocking(move || {
            let result = catch_unwind(AssertUnwindSafe(f));
            gate.release(&release);
            result
        });
        match tokio::time::timeout(timeout, task).await {
            Ok(Ok(Ok(value))) => Called::Done(value),
            Ok(Ok(Err(_)) | Err(_)) => Called::Panicked,
            Err(_) => Called::TimedOut,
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
        // Still held: one that waits gives up once its time is spent.
        assert!(matches!(
            gate.call_when_free(Some(&a), Trait::Keys, Duration::from_millis(50), || 1)
                .await,
            Called::Busy
        ));
        // Released while it waits: it runs.
        let (waited, ()) = tokio::join!(
            gate.call_when_free(Some(&a), Trait::Keys, Duration::from_secs(5), || 2),
            async {
                tokio::time::sleep(Duration::from_millis(20)).await;
                release.send(()).unwrap();
            }
        );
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
