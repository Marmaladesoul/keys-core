//! Retry back-off, and the merge budget each device's copies draw on.

use std::time::Duration;

use tokio::time::Instant;

use crate::config::Tunables;

/// The delay before retry number `attempt` (from 0): doubling from the
/// initial delay up to the cap, plus up to a quarter more, picked from
/// `salt` and the attempt so different vaults and devices don't retry in
/// step. No randomness, so a test sees the same delays every run.
pub(crate) fn backoff(tunables: &Tunables, attempt: u32, salt: &[u8]) -> Duration {
    let base = tunables
        .backoff_initial
        .saturating_mul(1u32.checked_shl(attempt.min(31)).unwrap_or(u32::MAX))
        .min(tunables.backoff_max);
    let mut hasher = blake3::Hasher::new();
    hasher.update(salt);
    hasher.update(&attempt.to_be_bytes());
    let spread = u32::from_be_bytes(
        hasher.finalize().as_bytes()[..4]
            .try_into()
            .unwrap_or([0; 4]),
    );
    // A quarter of the base at most, in steps of 1/2^32.
    let jitter = base / 4;
    let jitter = jitter.mul_f64(f64::from(spread) / f64::from(u32::MAX));
    base + jitter
}

/// How many merges a device's copies may cost: a burst, refilled one at a
/// time. A device whose copies keep failing runs dry and waits, rather than
/// making this device derive a key for every copy it writes.
#[derive(Debug, Clone)]
pub(crate) struct DeriveBudget {
    tokens: u32,
    refilled_at: Instant,
}

impl DeriveBudget {
    pub(crate) fn new(tunables: &Tunables, now: Instant) -> Self {
        Self {
            tokens: tunables.derive_burst,
            refilled_at: now,
        }
    }

    /// Whether there is a merge left to take.
    pub(crate) fn available(&mut self, tunables: &Tunables, now: Instant) -> bool {
        self.refill(tunables, now);
        self.tokens > 0
    }

    /// Takes one merge from the budget, if there is one.
    pub(crate) fn take(&mut self, tunables: &Tunables, now: Instant) -> bool {
        self.refill(tunables, now);
        if self.tokens == 0 {
            return false;
        }
        self.tokens -= 1;
        true
    }

    /// When it holds all it can: from then on it is what a new one is.
    pub(crate) fn full_at(&self, tunables: &Tunables) -> Instant {
        let missing = tunables.derive_burst.saturating_sub(self.tokens);
        self.refilled_at + tunables.derive_refill.saturating_mul(missing)
    }

    /// When the next merge comes back, if the budget is dry.
    pub(crate) fn next_refill(&self, tunables: &Tunables) -> Option<Instant> {
        (self.tokens == 0).then(|| self.refilled_at + tunables.derive_refill)
    }

    /// Adds the merges earned since the last refill.
    pub(crate) fn refill(&mut self, tunables: &Tunables, now: Instant) {
        if tunables.derive_refill.is_zero() {
            self.tokens = tunables.derive_burst;
            return;
        }
        let elapsed = now.saturating_duration_since(self.refilled_at);
        let earned = elapsed.as_nanos() / tunables.derive_refill.as_nanos();
        if earned == 0 {
            return;
        }
        let earned = u32::try_from(earned).unwrap_or(u32::MAX);
        self.tokens = self
            .tokens
            .saturating_add(earned)
            .min(tunables.derive_burst);
        self.refilled_at += tunables.derive_refill.saturating_mul(earned);
        if self.tokens == tunables.derive_burst {
            self.refilled_at = now;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn back_off_doubles_to_its_cap_and_spreads() {
        let t = Tunables::default();
        let first = backoff(&t, 0, b"a");
        assert!(first >= t.backoff_initial && first <= t.backoff_initial * 5 / 4);
        let late = backoff(&t, 40, b"a");
        assert!(late >= t.backoff_max && late <= t.backoff_max * 5 / 4);
        assert_eq!(backoff(&t, 3, b"a"), backoff(&t, 3, b"a"));
        assert_ne!(backoff(&t, 3, b"a"), backoff(&t, 3, b"b"));
    }

    #[test]
    fn a_budget_runs_dry_and_refills() {
        let t = Tunables::default();
        let start = Instant::now();
        let mut budget = DeriveBudget::new(&t, start);
        for _ in 0..t.derive_burst {
            assert!(budget.take(&t, start));
        }
        assert!(!budget.take(&t, start));
        assert_eq!(budget.next_refill(&t), Some(start + t.derive_refill));
        assert_eq!(budget.full_at(&t), start + t.derive_refill * t.derive_burst);
        assert!(budget.take(&t, start + t.derive_refill));
        assert!(!budget.take(&t, start + t.derive_refill));
        let much_later = start + t.derive_refill * 100;
        for _ in 0..t.derive_burst {
            assert!(budget.take(&t, much_later));
        }
        assert!(!budget.take(&t, much_later));
    }
}
