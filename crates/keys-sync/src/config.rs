//! How the core is set up: its directories, its clock and its tunables.
//!
//! Every interval, bound and budget the core uses is a named default here,
//! and a test can shrink any of them; nothing in the core is a bare number.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub use crate::budget::Rate;

/// The most a peer's copy of a vault may be, in bytes: a head naming a
/// larger copy is refused before anything is fetched.
pub const MAX_COPY_BYTES: u64 = 50 * 1024 * 1024;

/// How long a call into the client may take before the core stops waiting
/// on it (the call's thread is left to finish; its vault makes no further
/// call of that kind until it does).
pub const FOREIGN_CALL_TIMEOUT: Duration = Duration::from_secs(30);
/// How long one merge may take, key derivation included.
pub const INGEST_TIMEOUT: Duration = Duration::from_secs(300);
/// How long one transport call may take before the core treats it as
/// failed.
pub const TRANSPORT_CALL_TIMEOUT: Duration = Duration::from_secs(90);
/// How often every running vault is re-checked with no other reason, so a
/// missed event costs at most this long.
pub const SAFETY_TICK: Duration = Duration::from_mins(5);
/// The first retry delay after a failure; it doubles per failure.
pub const BACKOFF_INITIAL: Duration = Duration::from_secs(2);
/// The longest retry delay.
pub const BACKOFF_MAX: Duration = Duration::from_mins(5);
/// How long a node has to last for its loss to be taken as a first one, and
/// another bound at once. Longer than [`BACKOFF_MAX`], so that one that
/// keeps being lost goes on being spaced out.
pub const NODE_STEADY_AFTER: Duration = Duration::from_mins(10);
/// How long network changes are gathered before the core acts on them.
pub const NETWORK_DEBOUNCE: Duration = Duration::from_secs(3);
/// How many merges one device's copies may cost in a burst.
pub const DERIVE_BURST: u32 = 6;
/// How often one more merge comes back into a device's budget.
pub const DERIVE_REFILL: Duration = Duration::from_secs(30);
/// The most peers' copies one round fetches and merges; the rest wait for
/// the next round, which follows at once.
pub const MAX_COPIES_PER_ROUND: usize = 16;
/// How long another account's turn in a round may take before that account
/// rests. A transfer and a merge of an ordinary vault fit.
pub const OTHERS_TURN_FREE: Duration = Duration::from_secs(10);
/// How many times as long as its turn took an account then rests. A lone
/// account that stalls every turn holds a vault's rounds up a fifth of the
/// time at most; several can take turns at it, and a stall shorter than
/// [`OTHERS_TURN_FREE`] earns no rest.
pub const OTHERS_REST_FACTOR: u32 = 4;
/// How long a device must keep answering that it isn't syncing the account's
/// document before that is taken as its word: one that has just started
/// answers so until it has opened its documents. Short enough for the
/// transport's quick re-dials to span: past them it asks only every few
/// minutes, and soon stops asking such a peer.
pub const NOT_SERVED_AFTER: Duration = Duration::from_mins(1);
/// The longest another account's device that keeps a fetch waiting goes
/// without being asked again for what it didn't serve. Its account rests
/// after each such wait, so this is what keeps one device that never answers
/// from costing its account's others most of their turns.
pub const OTHERS_UNSERVED_WAIT_MAX: Duration = Duration::from_hours(1);
/// How long rounds with a neighbour must keep failing before it's a
/// problem.
pub const ROUNDS_FAILING_AFTER: Duration = Duration::from_mins(10);
/// How many failed rounds that takes, at least.
pub const ROUNDS_FAILING_MIN_FAILURES: u32 = 2;
/// How long shutdown waits for the state file, and then for the transport.
pub const SHUTDOWN_DEADLINE: Duration = Duration::from_secs(5);
/// How long a new node waits for the one before it to finish shutting down,
/// so that the two never hold the transport's stores at once. Past it the new
/// one binds all the same: an old node that never finishes can delay sync,
/// not stop it. Longer than a bind waits for a relay, since a bind no longer
/// wanted is waited for too.
pub const NODE_HANDOVER_DEADLINE: Duration = Duration::from_secs(45);
/// How many activity lines wait for the client before the oldest go.
pub const ACTIVITY_RING_CAPACITY: usize = 256;
/// How long one read of the account's fleet document goes on getting values,
/// once what was kept is checked and the document listed: what isn't
/// fetched by then waits for the next read, so a writer whose entries only
/// trickle in can't hold back what the read has.
pub const FLEET_READ_DEADLINE: Duration = Duration::from_secs(30);
/// How long fetching an entry of the account's documents runs before it
/// makes room for another, still going on, and how long a read of the fleet
/// document goes on with nothing arriving.
pub const FLEET_FETCH_PATIENCE: Duration = Duration::from_secs(5);
/// How long one read of a friendship's document runs once its known writers'
/// entries are listed: long enough to ask for every entry it looks at, though
/// nobody serves any of them, so that a writer whose turn it is isn't passed
/// over.
pub const FRIENDSHIP_READ_DEADLINE: Duration = Duration::from_secs(300);
/// How many times as long as listing the entries of writers it doesn't know
/// took, the next read of a friendship's document waits. So however many
/// entries there are, going through them takes at most a quarter of the time.
pub const LISTING_REST_FACTOR: u32 = 3;
/// The least time from the start of one read of the fleet document to the
/// next in the long run, however often it changes. Also the least from one
/// read of a friendship's document to the next.
pub const FLEET_READ_INTERVAL: Duration = Duration::from_secs(5);
/// How many reads of the fleet document may follow one another without
/// waiting for [`FLEET_READ_INTERVAL`]: only a read fetches what an entry
/// holds, and the device that wrote it may go off a moment later. Enough for
/// two devices that write together in an account of five: each write is read
/// as it lands, and again as a round with each of the four others ends.
pub const FLEET_READ_BURST: u32 = 2 * (1 + 4);
/// How long following the account to a new fleet document reads it for
/// the removal's records (and a removal reads back what it wrote there)
/// before giving up until the old document's next read. The device that
/// made the move writes the new document before the old one's records that
/// lead here, so a device online with it finds them within a few reads.
pub const FLEET_FOLLOW_DEADLINE: Duration = Duration::from_secs(120);
/// How long a device that took up a move serves the fleet document the
/// move left, from the moment it took it up, even once every remaining
/// device has followed: a removed device reads its removal (its tombstone
/// and the successor) only from that document, and in an account of two
/// the device that removed it is the only one left to serve it. A removed
/// device first seen again after this learns nothing from it.
pub const PREVIOUS_DOC_SERVE_WINDOW: Duration = Duration::from_hours(14 * 24);
/// How long a device serves an ended friendship's document, from when it
/// learned of the end: the other account reads the end only there. One
/// first seen again after this never hears it from this device.
pub const ENDED_FRIENDSHIP_SERVE_WINDOW: Duration = Duration::from_hours(30 * 24);
/// How long a release waits, once written, for another device to say it
/// holds it before the core gives up and removes nothing. A device online
/// with this one fetches it within a fleet read, a few seconds.
pub const RELEASE_SEEN_DEADLINE: Duration = Duration::from_secs(60);
/// How long after this device's vault file comes to hold another device's
/// copy the core says so in the account, so that one write covers several
/// quick saves.
pub const CLAIM_AFTER: Duration = Duration::from_secs(30);
/// The least time between two such writes for one vault: each goes to every
/// device of the account, however long someone keeps editing.
pub const CLAIM_INTERVAL: Duration = Duration::from_mins(10);
/// How long the core waits before asking a device again whether it holds a
/// release, after the device couldn't be reached or stopped answering.
pub const RELEASE_ASK_RETRY: Duration = Duration::from_secs(2);
/// The bytes one token of a fetch allowance stands for.
pub const ALLOWANCE_UNIT_BYTES: u64 = 1024;
/// What a known fleet writer's newly fetched values may cost: at once, as
/// much as a read takes from it, so a new device's first read of a writer
/// within the limits never waits on the allowance; then 4 MiB an hour,
/// about 800 saves of a holding.
pub const FLEET_WRITER_ALLOWANCE: Rate = Rate {
    burst: crate::fleet::MAX_BYTES_PER_KNOWN_WRITER / ALLOWANCE_UNIT_BYTES,
    refill: per_hour(4 * 1024),
};
/// What the fleet's unknown writers, together, may cost: as one known
/// writer.
pub const FLEET_OTHERS_ALLOWANCE: Rate = FLEET_WRITER_ALLOWANCE;

/// What a friendship's reads may take at once from the friend's devices:
/// more than a whole read of the friendship takes by its entry caps, about
/// 10.3 MB.
const FRIENDSHIP_BURST_BYTES: u64 = 12 * 1024 * 1024;
/// What a friend's known devices, together, may cost a friendship's reads:
/// 12 MiB at once, then 1 MiB an hour. This account's
/// own writers there are never charged.
pub const FRIENDSHIP_FRIEND_ALLOWANCE: Rate = Rate {
    burst: FRIENDSHIP_BURST_BYTES / ALLOWANCE_UNIT_BYTES,
    refill: per_hour(1024),
};
/// What a friendship's unknown writers, together, may cost: as the
/// friend's devices, from an allowance of their own, so none of them can
/// spend the friend's.
pub const FRIENDSHIP_OTHERS_ALLOWANCE: Rate = FRIENDSHIP_FRIEND_ALLOWANCE;

/// One unit back every so often, `units` an hour.
const fn per_hour(units: u64) -> Duration {
    const NANOS_AN_HOUR: u64 = 3_600_000_000_000;
    Duration::from_nanos(NANOS_AN_HOUR / units)
}

/// Wall-clock time, injected so tests control it.
pub trait Clock: Send + Sync {
    /// Microseconds since the Unix epoch.
    fn now_micros(&self) -> u64;

    /// Milliseconds since the Unix epoch.
    fn now_ms(&self) -> u64 {
        self.now_micros() / 1000
    }
}

/// The system clock.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_micros(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_micros()).unwrap_or(u64::MAX))
    }
}

/// The intervals, bounds and budgets the core runs with.
#[derive(Debug, Clone)]
pub struct Tunables {
    pub max_copy_bytes: u64,
    pub foreign_call_timeout: Duration,
    pub ingest_timeout: Duration,
    pub transport_call_timeout: Duration,
    pub safety_tick: Duration,
    pub backoff_initial: Duration,
    pub backoff_max: Duration,
    pub node_steady_after: Duration,
    pub network_debounce: Duration,
    pub derive_burst: u32,
    pub derive_refill: Duration,
    pub max_copies_per_round: usize,
    pub others_turn_free: Duration,
    pub not_served_after: Duration,
    pub rounds_failing_after: Duration,
    pub rounds_failing_min_failures: u32,
    pub shutdown_deadline: Duration,
    pub node_handover_deadline: Duration,
    pub activity_ring_capacity: usize,
    pub fleet_read_deadline: Duration,
    pub fleet_fetch_patience: Duration,
    pub friendship_read_deadline: Duration,
    pub fleet_read_burst: u32,
    pub fleet_read_interval: Duration,
    pub fleet_follow_deadline: Duration,
    pub previous_doc_serve_window: Duration,
    pub ended_friendship_serve_window: Duration,
    pub release_seen_deadline: Duration,
    pub release_ask_retry: Duration,
    pub claim_after: Duration,
    pub claim_interval: Duration,
    /// Each known fleet writer's, in [`ALLOWANCE_UNIT_BYTES`].
    pub fleet_writer_allowance: Rate,
    /// The fleet's unknown writers', together.
    pub fleet_others_allowance: Rate,
    /// A friend's known devices', together, in each friendship.
    pub friendship_friend_allowance: Rate,
    /// A friendship's unknown writers', together. Its burst must cover a
    /// whole turn of theirs, or their turns are never fetched: the default
    /// does, by a wide margin.
    pub friendship_others_allowance: Rate,
}

impl Tunables {
    /// The merges a device's copies may cost.
    #[must_use]
    pub fn derive_rate(&self) -> Rate {
        Rate {
            burst: u64::from(self.derive_burst),
            refill: self.derive_refill,
        }
    }

    /// How often the fleet document may be read.
    #[must_use]
    pub fn fleet_read_rate(&self) -> Rate {
        Rate {
            burst: u64::from(self.fleet_read_burst),
            refill: self.fleet_read_interval,
        }
    }
}

impl Default for Tunables {
    fn default() -> Self {
        Self {
            max_copy_bytes: MAX_COPY_BYTES,
            foreign_call_timeout: FOREIGN_CALL_TIMEOUT,
            ingest_timeout: INGEST_TIMEOUT,
            transport_call_timeout: TRANSPORT_CALL_TIMEOUT,
            safety_tick: SAFETY_TICK,
            backoff_initial: BACKOFF_INITIAL,
            backoff_max: BACKOFF_MAX,
            node_steady_after: NODE_STEADY_AFTER,
            network_debounce: NETWORK_DEBOUNCE,
            derive_burst: DERIVE_BURST,
            derive_refill: DERIVE_REFILL,
            max_copies_per_round: MAX_COPIES_PER_ROUND,
            others_turn_free: OTHERS_TURN_FREE,
            not_served_after: NOT_SERVED_AFTER,
            rounds_failing_after: ROUNDS_FAILING_AFTER,
            rounds_failing_min_failures: ROUNDS_FAILING_MIN_FAILURES,
            shutdown_deadline: SHUTDOWN_DEADLINE,
            node_handover_deadline: NODE_HANDOVER_DEADLINE,
            activity_ring_capacity: ACTIVITY_RING_CAPACITY,
            fleet_read_deadline: FLEET_READ_DEADLINE,
            fleet_fetch_patience: FLEET_FETCH_PATIENCE,
            friendship_read_deadline: FRIENDSHIP_READ_DEADLINE,
            fleet_read_burst: FLEET_READ_BURST,
            fleet_read_interval: FLEET_READ_INTERVAL,
            fleet_follow_deadline: FLEET_FOLLOW_DEADLINE,
            previous_doc_serve_window: PREVIOUS_DOC_SERVE_WINDOW,
            ended_friendship_serve_window: ENDED_FRIENDSHIP_SERVE_WINDOW,
            release_seen_deadline: RELEASE_SEEN_DEADLINE,
            release_ask_retry: RELEASE_ASK_RETRY,
            claim_after: CLAIM_AFTER,
            claim_interval: CLAIM_INTERVAL,
            fleet_writer_allowance: FLEET_WRITER_ALLOWANCE,
            fleet_others_allowance: FLEET_OTHERS_ALLOWANCE,
            friendship_friend_allowance: FRIENDSHIP_FRIEND_ALLOWANCE,
            friendship_others_allowance: FRIENDSHIP_OTHERS_ALLOWANCE,
        }
    }
}

/// The core's setup. The transport's own directories and relays are the
/// transport's to hold, not the core's.
#[derive(Clone)]
pub struct SyncConfig {
    /// Where the core keeps its state file. Private to the app.
    pub state_dir: PathBuf,
    /// Where peers' copies wait while they merge; swept at start. Private
    /// to the app: created owner-only if missing.
    pub temp_dir: PathBuf,
    pub clock: Arc<dyn Clock>,
    pub tunables: Tunables,
}

impl SyncConfig {
    /// A setup with the system clock and the default tunables.
    #[must_use]
    pub fn new(state_dir: PathBuf, temp_dir: PathBuf) -> Self {
        Self {
            state_dir,
            temp_dir,
            clock: Arc::new(SystemClock),
            tunables: Tunables::default(),
        }
    }
}

impl std::fmt::Debug for SyncConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SyncConfig")
            .field("tunables", &self.tunables)
            .finish_non_exhaustive()
    }
}
