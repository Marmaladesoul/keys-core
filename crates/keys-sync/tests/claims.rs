//! A device says in the account which copies its vault file holds as that
//! changes, without being asked to take part again: late, never early, and
//! no more often than it need.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::index::{indexed, indexed_on_both, naming, unlock_agreeing};
use common::{FakeEngine, FakeNet, Pair, SETTLE, config, lock, pair, tunables, until, vault};
use keys_account::fleet::{Holding, VaultId as FleetVaultId};
use keys_sync::{ContentHash, DocId, FailureCode, IngestError, IngestOutcome, Tunables, VaultId};

/// How long after a merge is saved the devices here say so.
const AFTER: Duration = Duration::from_millis(50);
/// Longer than it takes to say anything that is due.
const QUIET: Duration = Duration::from_secs(1);

/// Devices `a` and `b`, both unlocked on a vault both have taken part in.
/// Neither is asked to take part again.
struct Rig {
    net: FakeNet,
    p: Pair,
    v: VaultId,
    doc: DocId,
    fleet_vault: FleetVaultId,
    engine_a: Arc<FakeEngine>,
    engine_b: Arc<FakeEngine>,
}

impl Rig {
    async fn new(claim_interval: Duration) -> Self {
        let net = FakeNet::default();
        let tuned = Tunables {
            claim_after: AFTER,
            claim_interval,
            // Enough merges for every copy here.
            derive_burst: 20,
            // Nothing here may come about only because of it.
            safety_tick: Duration::from_secs(600),
            ..tunables()
        };
        let p = pair(&net, tuned).await;
        let v = vault("v");
        let (doc, fleet_vault) = indexed_on_both(&p, &v).await;
        let engine_a = unlock_agreeing(&p.a, &v).await;
        let engine_b = unlock_agreeing(&p.b, &v).await;
        let rig = Self {
            net,
            p,
            v,
            doc,
            fleet_vault,
            engine_a,
            engine_b,
        };
        rig.says_it_has(b"one").await;
        rig
    }

    /// b's holding, as a reads it.
    fn holding_of_b(&self) -> Option<Holding> {
        let b = self.p.db.fleet_id();
        let vault = indexed(&self.p.a, self.fleet_vault)?;
        let mut holdings = vault.holdings.into_iter();
        Some(holdings.find(|(device, _)| *device == b)?.1)
    }

    /// The copy of a's that b says it has, as a reads it.
    fn said_of_a(&self) -> Option<ContentHash> {
        let a = self.p.da.fleet_id();
        let heads = self.holding_of_b()?.peer_heads;
        let (_, copy) = heads.into_iter().find(|(device, _)| *device == a)?;
        Some(ContentHash(copy))
    }

    async fn says_it_has(&self, copy: &[u8]) {
        let copy = ContentHash::of(copy);
        until("a to read that b has its copy", || {
            self.said_of_a() == Some(copy)
        })
        .await;
    }

    /// Waits for b's vault file to hold a's `copy`.
    async fn b_saves(&self, copy: &[u8]) {
        let merged = (self.p.da.id(), ContentHash::of(copy));
        until("b to hold a's copy", || {
            self.p.b.status(&self.v).merged_copies == Some(vec![merged])
        })
        .await;
    }

    fn b_cant_write_to_the_account(&self, failing: bool) {
        let faults = self.p.b.faults();
        let mut docs = lock(&faults.fail_set_entry_in);
        docs.clear();
        docs.extend(failing.then_some(self.p.fleet));
    }

    /// Kills b and starts it again, still locked.
    async fn restart_b(&mut self) {
        self.p.b.service.shutdown().await;
        self.p.b = self.p.b.relaunch();
        (self.p.b.service)
            .set_account(Some(config(&self.p.account, &self.p.key, self.p.fleet)))
            .await
            .expect("account");
        naming(&self.p.b, &self.v, self.doc, self.fleet_vault).await;
    }

    /// Unlocks b with an engine no copy merges into.
    async fn unlock_b_refusing(&self) {
        let engine = FakeEngine::new(&self.v, &self.p.b.files);
        engine.script(|_| Err(IngestError::Failed(FailureCode(1))));
        self.p.b.attach(&self.v, &engine).await;
    }

    /// What each device has written in the account.
    fn written(&self) -> [Vec<ContentHash>; 2] {
        [&self.p.da, &self.p.db].map(|d| self.net.hashes_by(self.p.fleet, d.author))
    }
}

/// b says it has a's new copy though nobody asks it to, and then both fall
/// silent: neither's word sets the other off, and nothing is written while
/// what it would say is unchanged.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_copy_merged_and_saved_is_said_unasked_and_once() {
    // So short an interval that only having nothing new to say keeps either
    // device from writing.
    let rig = Rig::new(AFTER).await;
    rig.engine_a.save(b"two");
    rig.says_it_has(b"two").await;

    let deadline = tokio::time::Instant::now() + common::WAIT_LIMIT;
    loop {
        let before = rig.written();
        tokio::time::sleep(QUIET).await;
        if rig.written() == before {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the two devices keep writing"
        );
    }
    assert_eq!(rig.said_of_a(), Some(ContentHash::of(b"two")));
}

/// However soon another copy follows, the next word waits for the interval.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn copies_that_follow_soon_are_said_together_later() {
    let interval = Duration::from_secs(4);
    let rig = Rig::new(interval).await;
    rig.engine_a.save(b"two");
    rig.says_it_has(b"two").await;
    for copy in [b"three", b"fours"] {
        rig.engine_a.save(copy);
        rig.b_saves(copy).await;
    }
    tokio::time::sleep(QUIET).await;
    assert_eq!(rig.said_of_a(), Some(ContentHash::of(b"two")));
    rig.says_it_has(b"fours").await;
}

/// A merge whose save hasn't come is never said, however long it takes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_merge_not_saved_is_not_said() {
    let rig = Rig::new(AFTER).await;
    rig.engine_b.script(|_| Ok(IngestOutcome::Merged));
    rig.engine_a.save(b"two");
    until("b's merge to wait for its save", || {
        rig.p.b.status(&rig.v).merged_copies.is_none()
    })
    .await;
    tokio::time::sleep(QUIET).await;
    assert_eq!(rig.said_of_a(), Some(ContentHash::of(b"one")));

    rig.engine_b.save(b"one and two");
    rig.says_it_has(b"two").await;
}

/// A file put in the vault's place takes b's word back at once, though it
/// said something new a moment before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_replaced_file_takes_the_claim_back_at_once() {
    let rig = Rig::new(Duration::from_secs(600)).await;
    rig.engine_a.save(b"two");
    rig.says_it_has(b"two").await;
    rig.engine_b
        .script(|_| Err(IngestError::Failed(FailureCode(1))));
    rig.engine_b.replace(b"an old backup");
    until("a to read that b claims nothing", || {
        let gone = [b"one", b"two"].map(|copy| Some(ContentHash::of(copy).0));
        let holding = rig.holding_of_b();
        holding.is_some_and(|said| said.peer_heads.is_empty() && !gone.contains(&said.own_head))
    })
    .await;
}

/// A take-back whose write fails is written again, not forgotten.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_take_back_that_fails_is_tried_again() {
    let rig = Rig::new(Duration::from_secs(600)).await;
    rig.b_cant_write_to_the_account(true);
    rig.engine_b
        .script(|_| Err(IngestError::Failed(FailureCode(1))));
    rig.engine_b.replace(b"an old backup");
    tokio::time::sleep(SETTLE).await;
    assert_eq!(rig.said_of_a(), Some(ContentHash::of(b"one")));
    rig.b_cant_write_to_the_account(false);
    until("a to read that b claims nothing of its", || {
        rig.said_of_a().is_none()
    })
    .await;
}

/// A copy that changes nothing in b's file is one it has, and is said too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_copy_that_changes_nothing_is_said() {
    let rig = Rig::new(AFTER).await;
    rig.engine_b.script(|_| Ok(IngestOutcome::NoChange));
    rig.engine_a.save(b"two");
    rig.says_it_has(b"two").await;
}

/// b quits with a copy saved and not yet said: unlocked again, it says so,
/// though a publishes nothing more.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_copy_saved_and_not_said_is_said_after_a_restart() {
    let mut rig = Rig::new(AFTER).await;
    rig.b_cant_write_to_the_account(true);
    rig.engine_a.save(b"two");
    rig.b_saves(b"two").await;
    tokio::time::sleep(SETTLE).await;
    assert_eq!(rig.said_of_a(), Some(ContentHash::of(b"one")));
    rig.restart_b().await;
    rig.b_cant_write_to_the_account(false);

    let engine = rig.p.b.unlock(&rig.v).await;
    rig.says_it_has(b"two").await;
    assert_eq!(engine.ingest_count(), 0, "merged again");
}

/// A file put in the vault's place while b was closed is claimed to hold
/// nothing, though b recorded merging a's copy into the one before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_file_replaced_while_closed_takes_the_claim_back() {
    let mut rig = Rig::new(AFTER).await;
    rig.restart_b().await;
    rig.p.b.files.set(&rig.v, b"an old backup");
    rig.unlock_b_refusing().await;
    until("a to read that b claims nothing of its", || {
        rig.said_of_a().is_none()
    })
    .await;
    tokio::time::sleep(QUIET).await;
    assert_eq!(rig.said_of_a(), None, "claimed again");
}

/// A merge lost with b before its save isn't said after a restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_merge_lost_before_its_save_is_not_said_after_a_restart() {
    let mut rig = Rig::new(AFTER).await;
    rig.engine_b.script(|_| Ok(IngestOutcome::Merged));
    rig.engine_a.save(b"two");
    until("b's merge to wait for its save", || {
        rig.p.b.status(&rig.v).merged_copies.is_none()
    })
    .await;
    rig.restart_b().await;
    rig.unlock_b_refusing().await;
    tokio::time::sleep(QUIET).await;
    assert_eq!(rig.said_of_a(), Some(ContentHash::of(b"one")));
}
