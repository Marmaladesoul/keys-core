//! The lifecycle matrix: launch (L), wake (W) and network change (N), each
//! against a locked or unlocked vault, a present or absent session and a
//! locked or unlocked identity store, plus the transitions between them.
//! Every reachable row must end with a wanted vault running, and with what
//! it owes published and what it's owed merged, with no unlock needed
//! except for the merge itself.

mod common;

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use common::{
    Account, Device, FakeIdentity, FakeNet, Peer, SETTLE, tunables, until, vault, wanted,
};
use keys_sync::{
    DocId, IngestError, IngestOutcome, MergeStatus, NodePhase, Phase, PublishStatus, SyncHint,
    Tunables, VaultId, VaultSyncWanted, WaitReason,
};

/// A device running one synced vault, and a second device of the account
/// that tests publish as.
struct Rig {
    net: FakeNet,
    account: Account,
    other: Arc<Device>,
    me: Peer,
    v: VaultId,
    doc: DocId,
}

impl Rig {
    async fn new() -> Self {
        Self::tuned(tunables()).await
    }

    async fn tuned(tuned: Tunables) -> Self {
        let net = FakeNet::default();
        let account = Account::new();
        let (mine, other) = (account.device(), account.device());
        let me = Peer::start_tuned(&net, &mine, tuned);
        let v = vault("v");
        let rig_doc = {
            me.service.set_roster(account.roster(&[&mine, &other]));
            me.service.set_desired(Vec::new()).await.expect("desired");
            me.service.create_doc(v.clone()).await.expect("create")
        };
        let rig = Self {
            net,
            account,
            other,
            me,
            v,
            doc: rig_doc,
        };
        rig.want(&rig.me).await;
        rig.me.running(&rig.v).await;
        rig
    }

    async fn want(&self, peer: &Peer) {
        peer.service
            .set_roster(self.account.roster(&[&peer.device, &self.other]));
        peer.service
            .set_desired(vec![wanted(&self.v, Some(self.doc))])
            .await
            .expect("desired");
    }

    /// Shuts the core down and starts it again as the same device.
    async fn relaunch(&mut self) {
        self.me.service.shutdown().await;
        self.me = self.me.relaunch();
    }

    /// The other device publishes `copy`.
    fn peer_publishes(&self, sequence: u64, copy: &[u8]) {
        self.net.publish_as(&self.other, self.doc, sequence, copy);
    }

    async fn pending(&self, heads: u32) {
        until("a pending merge", || {
            self.me.status(&self.v).merge == MergeStatus::PendingUnlock { heads }
        })
        .await;
    }

    async fn merged(&self) {
        until("the merge to finish", || {
            self.me.status(&self.v).merge == MergeStatus::UpToDate
        })
        .await;
    }

    async fn waiting(&self, reason: WaitReason) {
        until("the vault to wait", || {
            matches!(self.me.status(&self.v).phase, Phase::Waiting { reason: r, .. } if r == reason)
        })
        .await;
    }

    fn binds(&self) -> usize {
        self.me.binds.load(Ordering::SeqCst)
    }

    fn lock_identity(&self, locked: bool) {
        self.me.identity.locked.store(locked, Ordering::SeqCst);
    }
}

// ---- launch ----------------------------------------------------------------

/// L1: launched with the vault locked, a save the last run couldn't send
/// is sent, with no unlock.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn l1_launch_locked_publishes_what_the_last_run_owed() {
    let mut rig = Rig::new().await;
    rig.me.files.set(&rig.v, b"one");
    let engine = rig.me.unlock(&rig.v).await;
    rig.me.offers(rig.doc, b"one").await;
    rig.me.faults().fail_set_entry.store(true, Ordering::SeqCst);
    engine.save(b"two");
    until("the publish to be owed", || {
        rig.me.status(&rig.v).publish == PublishStatus::Owed
    })
    .await;
    rig.relaunch().await;
    rig.me
        .faults()
        .fail_set_entry
        .store(false, Ordering::SeqCst);
    rig.want(&rig.me).await;
    rig.me.offers(rig.doc, b"two").await;
}

/// L2: launched with the identity store locked, the core waits and retries
/// by itself; an unattended device needs no hint.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn l2_launch_identity_locked_waits_then_runs_without_a_hint() {
    let mut rig = Rig::new().await;
    rig.lock_identity(true);
    rig.relaunch().await;
    rig.want(&rig.me).await;
    rig.waiting(WaitReason::IdentityLocked).await;
    // The node reads as binding for the moment each retry takes.
    until("the node to wait", || {
        matches!(
            rig.me.service.node_status().phase,
            NodePhase::Waiting {
                reason: WaitReason::IdentityLocked,
                ..
            }
        )
    })
    .await;
    rig.lock_identity(false);
    rig.me.running(&rig.v).await;
}

/// L3: an unlock that overtakes the bind merges what's waiting, once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn l3_unlock_before_bind_merges_once() {
    let mut rig = Rig::new().await;
    rig.me.service.shutdown().await;
    rig.peer_publishes(1, b"theirs");
    rig.me = rig.me.relaunch();
    let engine = common::FakeEngine::new(&rig.v, &rig.me.files);
    rig.me
        .service
        .attach_engine(rig.v.clone(), Arc::clone(&engine) as _);
    rig.want(&rig.me).await;
    until("the merge", || engine.ingest_count() == 1).await;
    tokio::time::sleep(SETTLE).await;
    assert_eq!(engine.ingest_count(), 1);
}

// ---- wake ------------------------------------------------------------------

/// W1, W2: a wake with the session up changes nothing, locked or not; a
/// copy arriving while the vault is locked waits for its unlock.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn w1_w2_wake_with_a_session_keeps_it() {
    for identity_locked in [false, true] {
        let rig = Rig::new().await;
        rig.lock_identity(identity_locked);
        rig.me.service.hint(SyncHint::AppForeground);
        rig.me.service.hint(SyncHint::ScreenUnlocked);
        rig.peer_publishes(1, b"theirs");
        rig.pending(1).await;
        assert_eq!(rig.binds(), 1);
        rig.lock_identity(false);
        let engine = rig.me.unlock(&rig.v).await;
        until("the merge", || engine.ingest_count() == 1).await;
        rig.merged().await;
    }
}

/// W3: the session is gone (the node died while asleep); it comes back by
/// itself with the vault locked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn w3_wake_without_a_session_rebinds_while_locked() {
    let rig = Rig::new().await;
    let node = rig.me.node().expect("bound");
    rig.net.lose(node);
    until("a rebind", || rig.binds() == 2).await;
    rig.me.running(&rig.v).await;
    rig.peer_publishes(1, b"theirs");
    rig.pending(1).await;
}

/// A node lost again and again, each soon after it was bound, is bound again
/// at once only the first time; one that had lasted is bound again at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nodes_lost_soon_after_they_are_bound_are_spaced_out() {
    const PAUSE: Duration = Duration::from_secs(2);
    const STEADY: Duration = Duration::from_secs(6);
    let rig = Rig::tuned(Tunables {
        backoff_initial: PAUSE,
        backoff_max: PAUSE * 8,
        node_steady_after: STEADY,
        ..tunables()
    })
    .await;
    let lost_for = async |binds: usize| {
        let lost = tokio::time::Instant::now();
        rig.net.lose(rig.me.node().expect("bound"));
        until("a rebind", || rig.binds() == binds).await;
        rig.me.running(&rig.v).await;
        lost.elapsed()
    };
    assert!(lost_for(2).await < PAUSE, "the first at once");
    assert!(lost_for(3).await >= PAUSE);
    assert!(lost_for(4).await >= PAUSE * 2);
    tokio::time::sleep(STEADY).await;
    assert!(lost_for(5).await < PAUSE, "it had lasted");
}

/// A node lost while one vault is being removed: the removal is answered
/// and finishes, and the others sync again by themselves, with a save made
/// meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_lost_as_a_vault_is_removed_costs_the_others_nothing() {
    let rig = Rig::new().await;
    rig.me.files.set(&rig.v, b"one");
    let engine = rig.me.unlock(&rig.v).await;
    rig.me.offers(rig.doc, b"one").await;
    let gone = vault("gone");
    let gone_doc = rig
        .me
        .service
        .create_doc(gone.clone())
        .await
        .expect("create");
    let both = vec![wanted(&rig.v, Some(rig.doc)), wanted(&gone, Some(gone_doc))];
    rig.me.service.set_desired(both).await.expect("desired");
    rig.me.running(&gone).await;

    let node = rig.me.node().expect("bound");
    rig.me.faults().hang_drop.store(true, Ordering::SeqCst);
    let removal = {
        let (service, gone) = (Arc::clone(&rig.me.service), gone.clone());
        tokio::spawn(async move { service.remove(gone).await })
    };
    until("the drop to start", || rig.net.drops_started().len() == 1).await;
    rig.net.lose(node);
    rig.me.faults().hang_drop.store(false, Ordering::SeqCst);
    engine.save(b"two");
    rig.want(&rig.me).await;
    until("a rebind", || rig.binds() == 2).await;
    removal.await.expect("joined").expect("answered");
    rig.me.offers(rig.doc, b"two").await;
    rig.peer_publishes(1, b"theirs");
    until("the merge", || engine.ingest_count() == 1).await;
    until("the removed vault's document to go", || {
        !rig.net.in_store(node, gone_doc)
    })
    .await;
    tokio::time::sleep(SETTLE).await;
    assert!(!rig.net.is_open(rig.me.node().expect("bound"), gone_doc));
}

/// W4: as W3 with the identity store locked: it waits for the store, not
/// for the vault, and needs no hint.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn w4_wake_without_a_session_identity_locked_waits_for_the_store() {
    let rig = Rig::new().await;
    rig.lock_identity(true);
    rig.net.lose(rig.me.node().expect("bound"));
    rig.waiting(WaitReason::IdentityLocked).await;
    rig.lock_identity(false);
    rig.me.running(&rig.v).await;
}

// ---- network ---------------------------------------------------------------

/// N1: a network change re-dials without tearing down, and re-merges
/// nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn n1_network_change_redials_without_teardown() {
    let rig = Rig::new().await;
    let engine = rig.me.unlock(&rig.v).await;
    rig.peer_publishes(1, b"theirs");
    until("the merge", || engine.ingest_count() == 1).await;
    rig.me.service.hint(SyncHint::NetworkChanged);
    until("a re-dial", || rig.net.network_changes() == 1).await;
    tokio::time::sleep(SETTLE).await;
    assert_eq!(rig.binds(), 1);
    assert_eq!(engine.ingest_count(), 1);
    assert!(matches!(rig.me.status(&rig.v).phase, Phase::Running { .. }));
}

/// N1, offline past every bind attempt: the vault comes back when the
/// network does, because what's wanted comes from the client's list, not
/// from what survived.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn n1_offline_for_long_resumes_when_the_network_returns() {
    let rig = Rig::new().await;
    rig.me.faults().offline.store(true, Ordering::SeqCst);
    rig.net.lose(rig.me.node().expect("bound"));
    rig.waiting(WaitReason::Offline).await;
    // Several failed binds later.
    tokio::time::sleep(SETTLE).await;
    rig.me.faults().offline.store(false, Ordering::SeqCst);
    rig.me.service.hint(SyncHint::NetworkChanged);
    rig.me.running(&rig.v).await;
}

/// N2, N3, N4: a network change with a session present keeps it, whatever
/// is locked; copies wait for the vault's unlock.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn n2_n3_n4_network_change_with_a_session_keeps_it() {
    for (identity_locked, vault_unlocked) in [(true, true), (false, false), (true, false)] {
        let rig = Rig::new().await;
        let engine = if vault_unlocked {
            Some(rig.me.unlock(&rig.v).await)
        } else {
            None
        };
        rig.lock_identity(identity_locked);
        rig.me.service.hint(SyncHint::NetworkChanged);
        until("a re-dial", || rig.net.network_changes() == 1).await;
        rig.peer_publishes(1, b"theirs");
        match &engine {
            Some(engine) => until("the merge", || engine.ingest_count() == 1).await,
            None => rig.pending(1).await,
        }
        assert_eq!(rig.binds(), 1);
        assert!(matches!(rig.me.status(&rig.v).phase, Phase::Running { .. }));
    }
}

/// N5 to N8: a wanted vault whose session failed to start is retried, and
/// a network change retries it at once; a vault switched off stays off.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn n5_to_n8_a_wanted_vault_without_a_session_is_retried() {
    for (identity_locked, vault_unlocked) in
        [(false, true), (true, true), (false, false), (true, false)]
    {
        let net = FakeNet::default();
        let account = Account::new();
        let mine = account.device();
        let identity = Arc::new(FakeIdentity::new(&mine));
        let me = Peer::start_with(&net, &mine, Arc::clone(&identity));
        let (v, off) = (vault("v"), vault("off"));
        me.service.set_desired(Vec::new()).await.expect("desired");
        let doc = me.service.create_doc(v.clone()).await.expect("create");
        let off_doc = me.service.create_doc(off.clone()).await.expect("create");
        if vault_unlocked {
            me.unlock(&v).await;
        }
        let node = me.node().expect("bound");
        me.faults().fail_open.store(true, Ordering::SeqCst);
        net.lose(node);
        let list = vec![
            wanted(&v, Some(doc)),
            VaultSyncWanted {
                enabled: false,
                fleet_vault: None,
                ..wanted(&off, Some(off_doc))
            },
        ];
        me.service.set_desired(list).await.expect("desired");
        until("the open to fail", || {
            matches!(
                me.status(&v).phase,
                Phase::Waiting {
                    reason: WaitReason::OpenFailed,
                    ..
                }
            )
        })
        .await;
        identity.locked.store(identity_locked, Ordering::SeqCst);
        me.faults().fail_open.store(false, Ordering::SeqCst);
        me.service.hint(SyncHint::NetworkChanged);
        me.running(&v).await;
        assert_eq!(me.status(&off).phase, Phase::Off);
        assert!(!net.is_open(node, off_doc));
    }
}

// ---- transitions -----------------------------------------------------------

/// A node lost while a session was starting: the stale start is discarded
/// and the vault ends with one session on the new node.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cycle_during_a_resume() {
    let mut rig = Rig::new().await;
    rig.relaunch().await;
    rig.me.faults().hang_open.store(true, Ordering::SeqCst);
    rig.want(&rig.me).await;
    until("the open to start", || {
        rig.me
            .node()
            .is_some_and(|n| rig.net.opens(n, rig.doc) == 1)
    })
    .await;
    let node = rig.me.node().expect("bound");
    rig.net.lose(node);
    until("the open to restart", || rig.net.opens(node, rig.doc) == 2).await;
    rig.me.faults().hang_open.store(false, Ordering::SeqCst);
    rig.me.running(&rig.v).await;
    assert!(rig.net.is_open(node, rig.doc));
    tokio::time::sleep(SETTLE).await;
    assert_eq!(rig.net.opens(node, rig.doc), 2);
}

/// Sync switched off while its session was starting: it ends off.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn off_during_a_resume() {
    let mut rig = Rig::new().await;
    rig.relaunch().await;
    rig.me.faults().hang_open.store(true, Ordering::SeqCst);
    rig.want(&rig.me).await;
    until("the open to start", || {
        rig.me
            .node()
            .is_some_and(|n| rig.net.opens(n, rig.doc) == 1)
    })
    .await;
    let node = rig.me.node().expect("bound");
    rig.me
        .service
        .set_desired(vec![VaultSyncWanted {
            enabled: false,
            fleet_vault: None,
            ..wanted(&rig.v, Some(rig.doc))
        }])
        .await
        .expect("desired");
    rig.me.faults().hang_open.store(false, Ordering::SeqCst);
    until("the vault to stop", || {
        rig.me.status(&rig.v).phase == Phase::Off
    })
    .await;
    until("the doc to close", || !rig.net.is_open(node, rig.doc)).await;
    tokio::time::sleep(SETTLE).await;
    assert_eq!(rig.me.status(&rig.v).phase, Phase::Off);
    assert!(!rig.net.is_open(node, rig.doc));
}

/// The vault locked during a merge: the copy waits for the next unlock,
/// and merges then.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lock_during_a_merge() {
    let rig = Rig::new().await;
    rig.peer_publishes(1, b"theirs");
    rig.pending(1).await;
    // Hung before it is attached: the round the attach starts merges at once.
    let engine = common::FakeEngine::new(&rig.v, &rig.me.files);
    engine.hang_ingest.store(true, Ordering::SeqCst);
    rig.me.attach(&rig.v, &engine).await;
    until("the merge to start", || {
        rig.me.status(&rig.v).merge == MergeStatus::Merging
    })
    .await;
    rig.me.service.detach_engine(rig.v.clone());
    engine.closed.store(true, Ordering::SeqCst);
    engine.hang_ingest.store(false, Ordering::SeqCst);
    rig.pending(1).await;
    assert_eq!(engine.ingest_count(), 0);
    let again = rig.me.unlock(&rig.v).await;
    until("the merge", || again.ingest_count() == 1).await;
    rig.merged().await;
}

/// A merge that gave up because the vault's own mirror kept changing under it
/// (another connection committing between the projection and the write lock,
/// repeatedly) is transient, not a failure: the head is left pending, to be
/// retaken whenever a round next runs — the periodic safety tick picks it up
/// unaided in production, with no unlock needed. Route it to `report.fail`
/// instead and this test hangs waiting on `pending`/`merged`. The test drives
/// that next round with a hint rather than waiting out the safety tick; what it
/// proves is that the head is left pending (not set aside) and merges on a later
/// round without an unlock, not the unaided-tick timing itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_merge_that_gave_up_under_a_moving_mirror_is_retried() {
    let rig = Rig::new().await;
    let engine = rig.me.unlock(&rig.v).await;
    // The mirror keeps moving under the merge, so it gives up without writing.
    engine.script(|_| Err(IngestError::MirrorMoved));
    rig.peer_publishes(1, b"theirs");
    // Left pending for a later round, exactly like a busy or locked engine.
    rig.pending(1).await;
    assert!(engine.ingest_count() >= 1, "the merge was attempted");
    // The mirror settles; a later round (nudged here by a hint, so the test
    // needn't wait out the safety tick) takes the copy with no unlock.
    engine.script(|_| Ok(IngestOutcome::Merged));
    rig.me.service.hint(SyncHint::NetworkChanged);
    rig.merged().await;
}

/// A save while the node is down is published when it's back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn save_during_a_cycle() {
    let rig = Rig::new().await;
    rig.me.files.set(&rig.v, b"one");
    let engine = rig.me.unlock(&rig.v).await;
    rig.me.offers(rig.doc, b"one").await;
    rig.me.faults().offline.store(true, Ordering::SeqCst);
    rig.net.lose(rig.me.node().expect("bound"));
    rig.waiting(WaitReason::Offline).await;
    engine.save(b"two");
    rig.me.faults().offline.store(false, Ordering::SeqCst);
    rig.me.service.hint(SyncHint::NetworkChanged);
    rig.me.offers(rig.doc, b"two").await;
}
