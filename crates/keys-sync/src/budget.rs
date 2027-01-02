//! Retry back-off, and the budgets that merges and fetches draw on.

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

/// An allowance: at most `burst` at once, one more back each `refill`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rate {
    pub burst: u64,
    pub refill: Duration,
}

/// What is left of a [`Rate`]: a burst, refilled one at a time. Merges a
/// device's copies may cost (a device whose copies keep failing runs dry
/// and waits, rather than making this device derive a key for every copy
/// it writes), the KiB a writer's fetched values may (one that writes
/// without end runs dry, and its entries wait), or the reads of the
/// account's document. In memory only.
#[derive(Debug, Clone)]
pub(crate) struct Budget {
    tokens: u64,
    refilled_at: Instant,
}

impl Budget {
    pub(crate) fn new(rate: Rate, now: Instant) -> Self {
        Self {
            tokens: rate.burst,
            refilled_at: now,
        }
    }

    /// Whether there is one left to take.
    pub(crate) fn available(&mut self, rate: Rate, now: Instant) -> bool {
        self.affords(rate, now, 1)
    }

    /// Whether `cost` can be taken now.
    pub(crate) fn affords(&mut self, rate: Rate, now: Instant, cost: u64) -> bool {
        self.refill(rate, now);
        self.tokens >= cost
    }

    /// Takes one, if there is one.
    pub(crate) fn take(&mut self, rate: Rate, now: Instant) -> bool {
        self.take_some(rate, now, 1)
    }

    /// Takes `cost`, if there is that much; otherwise takes nothing.
    pub(crate) fn take_some(&mut self, rate: Rate, now: Instant, cost: u64) -> bool {
        if !self.affords(rate, now, cost) {
            return false;
        }
        self.tokens -= cost;
        true
    }

    /// Gives back `cost` taken for something that came to nothing.
    pub(crate) fn give_back(&mut self, rate: Rate, cost: u64) {
        self.tokens = self.tokens.saturating_add(cost).min(rate.burst);
    }

    /// When it holds all it can: from then on it is what a new one is.
    pub(crate) fn full_at(&self, rate: Rate) -> Instant {
        self.covers_at(rate, rate.burst)
    }

    /// When it will hold `cost`, should nothing more be taken.
    pub(crate) fn covers_at(&self, rate: Rate, cost: u64) -> Instant {
        let missing = cost.saturating_sub(self.tokens);
        self.refilled_at + times(rate.refill, missing)
    }

    /// When the next one comes back, if it is dry.
    pub(crate) fn next_refill(&self, rate: Rate) -> Option<Instant> {
        (self.tokens == 0).then(|| self.refilled_at + rate.refill)
    }

    /// Adds what was earned since the last refill.
    pub(crate) fn refill(&mut self, rate: Rate, now: Instant) {
        if rate.refill.is_zero() {
            self.tokens = rate.burst;
            return;
        }
        let elapsed = now.saturating_duration_since(self.refilled_at);
        let earned = elapsed.as_nanos() / rate.refill.as_nanos();
        if earned == 0 {
            return;
        }
        let earned = u64::try_from(earned).unwrap_or(u64::MAX);
        self.tokens = self.tokens.saturating_add(earned).min(rate.burst);
        self.refilled_at += times(rate.refill, earned);
        if self.tokens == rate.burst {
            self.refilled_at = now;
        }
    }
}

/// `period` taken `count` times, at most as long as a `Duration` holds.
fn times(period: Duration, count: u64) -> Duration {
    period.saturating_mul(u32::try_from(count).unwrap_or(u32::MAX))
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
        let rate = t.derive_rate();
        let start = Instant::now();
        let mut budget = Budget::new(rate, start);
        for _ in 0..t.derive_burst {
            assert!(budget.take(rate, start));
        }
        assert!(!budget.take(rate, start));
        assert_eq!(budget.next_refill(rate), Some(start + t.derive_refill));
        assert_eq!(
            budget.full_at(rate),
            start + t.derive_refill * t.derive_burst
        );
        assert!(budget.take(rate, start + t.derive_refill));
        assert!(!budget.take(rate, start + t.derive_refill));
        let much_later = start + t.derive_refill * 100;
        for _ in 0..t.derive_burst {
            assert!(budget.take(rate, much_later));
        }
        assert!(!budget.take(rate, much_later));
    }

    #[test]
    fn a_budget_takes_all_of_a_cost_or_none_and_takes_back_what_came_to_nothing() {
        let rate = Rate {
            burst: 10,
            refill: Duration::from_secs(1),
        };
        let start = Instant::now();
        let mut budget = Budget::new(rate, start);
        assert!(budget.take_some(rate, start, 7));
        assert!(!budget.take_some(rate, start, 4), "only 3 left");
        assert!(budget.affords(rate, start, 3));
        budget.give_back(rate, 7);
        assert!(budget.take_some(rate, start, 10));
        budget.give_back(rate, 20);
        assert!(!budget.take_some(rate, start, 11), "never past the burst");
        assert!(budget.affords(rate, start + Duration::from_secs(1), 10));
    }
}
