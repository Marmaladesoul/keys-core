//! The core's security properties, against hostile entries in the
//! document, hostile hosts and crashes.

mod common;

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use common::{Account, Device, FakeEngine, FakeNet, Peer, SETTLE, until, vault, wanted};
use keys_account::vault_head::{VAULT_COPY_KEY, VAULT_HEAD_BYTES, VAULT_HEAD_KEY};
use keys_account::{VaultHead, sign_vault_head};
use keys_sync::state_file::{Loaded, MAX_VAULTS, load};
use keys_sync::{
    ActivityKind, AuthorId, ContentHash, DocId, FileProblem, IngestError, IngestOutcome, KdfBounds,
    KdfCostId, KeyError, MergeFailure, PeerKdf, Phase, PublishStatus, RefusalKind, Removal,
    SyncHint, SyncProblem, Tunables, VaultEngine, VaultId, VerbError,
};
// Only tests behind `testing` name these.
#[cfg(feature = "testing")]
use keys_sync::{NodeId, NodeProblem};

/// How many times the reentrant observer calls verbs.
const REENTRANT_VERBS: usize = 8;
/// More garbage heads than any run needs to drain the budget.
const GARBAGE_HEADS_AT_MOST: u64 = 200;

fn has(problems: &[SyncProblem], want: &SyncProblem) -> bool {
    problems.contains(want)
}

/// S1: an entry another author wrote, naming this device's copy or
/// carrying this device's signed head, is never taken for this device's:
/// the publish decision ignores it and no problem is pinned on this device.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s1_a_foreign_author_cannot_speak_for_this_device() {
    let net = FakeNet::default();
    let account = Account::new();
    let (mine, other) = (account.device(), account.device());
    let me = Peer::start(&net, &mine);
    me.service.set_roster(account.roster(&[&mine, &other]));
    let v = vault("v");
    me.files.set(&v, b"one");
    let engine = me.unlock(&v).await;
    me.service.set_desired(Vec::new()).await.expect("desired");
    let doc = me.service.create_doc(v.clone()).await.expect("create");
    me.offers(doc, b"one").await;
    let my_head = net.head_of(doc, mine.author).expect("head");

    // The other device replays this device's signed head as its own, and
    // a stranger writes one too.
    {
        let head_bytes = sign_vault_head(
            mine.keys.sync_keys(),
            &doc.0,
            u64::MAX - 1,
            VaultHead {
                content_hash: ContentHash::of(b"two").0,
                size: 3,
            },
        );
        net.write(doc, other.author, VAULT_COPY_KEY, b"two".to_vec());
        net.write(doc, other.author, VAULT_HEAD_KEY, head_bytes);
    }
    let stranger = account.device();
    net.publish_as(&stranger, doc, 1, b"three");

    // This device saves "two": the other device's entry naming "two" must
    // not count as this device's copy, so it publishes.
    engine.save(b"two");
    me.offers(doc, b"two").await;
    assert_ne!(net.head_of(doc, mine.author), Some(my_head));
    until("the replay to be refused", || {
        has(
            &me.status(&v).problems,
            &SyncProblem::PeerCopyRefused {
                owner: other.id(),
                kind: RefusalKind::AuthorMismatch,
            },
        )
    })
    .await;
    tokio::time::sleep(SETTLE).await;
    let problems = me.status(&v).problems;
    // The refusal is the other device's; nothing names this one, and the
    // stranger isn't anyone's problem.
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert_eq!(engine.ingest_count(), 0);
}

/// S1, under this device's own author: an entry it didn't write is not its
/// head, so it re-asserts its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s1_an_entry_under_this_author_it_did_not_write_is_not_its_head() {
    let net = FakeNet::default();
    let account = Account::new();
    let mine = account.device();
    let me = Peer::start(&net, &mine);
    me.service.set_roster(account.roster(&[&mine]));
    let v = vault("v");
    me.files.set(&v, b"one");
    let _engine = me.unlock(&v).await;
    me.service.set_desired(Vec::new()).await.expect("desired");
    let doc = me.service.create_doc(v.clone()).await.expect("create");
    me.offers(doc, b"one").await;
    until("the head", || net.head_of(doc, mine.author).is_some()).await;
    let mine_head = net.head_of(doc, mine.author).expect("head");
    // Someone holding this author writes a head naming the same copy.
    net.write(doc, mine.author, VAULT_HEAD_KEY, b"not a head".to_vec());
    me.service.hint(SyncHint::FileMayHaveChanged(v.clone()));
    until("the head to be re-asserted", || {
        net.head_of(doc, mine.author)
            .is_some_and(|h| h != mine_head && h != ContentHash::of(b"not a head"))
    })
    .await;
}

/// S2: a joined document publishes nothing until a copy from another
/// device has merged, and remembers that it has across a relaunch.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s2_a_joined_doc_publishes_nothing_until_it_has_merged() {
    let net = FakeNet::default();
    let account = Account::new();
    let (mine, other) = (account.device(), account.device());
    let me = Peer::start(&net, &mine);
    me.service.set_roster(account.roster(&[&mine, &other]));
    let v = vault("v");
    me.files.set(&v, b"mine");
    let engine = me.unlock(&v).await;
    me.service.set_desired(Vec::new()).await.expect("desired");
    let doc = net.new_doc();
    let joined = me
        .service
        .join(v.clone(), common::ticket_for(doc))
        .await
        .expect("join");
    assert_eq!(joined, doc);
    until("the publish to wait", || {
        me.status(&v).publish == PublishStatus::AwaitingFirstMerge
    })
    .await;
    engine.save(b"mine, edited");
    tokio::time::sleep(SETTLE).await;
    assert_eq!(net.entries_by(doc, mine.author), 0);

    // A copy that fails to merge proves nothing.
    engine.script(|_| Err(IngestError::VaultKeyRefused));
    net.publish_as(&other, doc, 1, b"not openable");
    until("the failure", || engine.ingest_count() == 1).await;
    tokio::time::sleep(SETTLE).await;
    assert_eq!(net.entries_by(doc, mine.author), 0);

    // One that merges does. The engine saves the merge later, so the file
    // vouched before it is not what goes out: the save is.
    engine.script(|_| Ok(keys_sync::IngestOutcome::Merged));
    net.publish_as(&other, doc, 2, b"theirs");
    until("the merge", || engine.ingest_count() == 2).await;
    tokio::time::sleep(SETTLE).await;
    assert_eq!(net.entries_by(doc, mine.author), 0);
    engine.save(b"mine and theirs");
    me.offers(doc, b"mine and theirs").await;
    // The round's report has landed, not just its writes.
    until("the round to land", || {
        let status = me.status(&v);
        status.publish == PublishStatus::Current && status.last_merged_at_ms.is_some()
    })
    .await;

    me.service.shutdown().await;
    let again = me.relaunch();
    again.service.set_roster(account.roster(&[&mine, &other]));
    again
        .service
        .set_desired(vec![wanted(&v, Some(doc))])
        .await
        .expect("desired");
    let engine = again.unlock(&v).await;
    engine.save(b"after the relaunch");
    again.offers(doc, b"after the relaunch").await;
}

/// S2, on the client's word: a document handed in that no device has
/// proved publishes nothing until the client establishes it, then
/// publishes, and stays established across a relaunch. A vault with no
/// document can't be established.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s2_a_handed_in_doc_publishes_once_established() {
    let net = FakeNet::default();
    let account = Account::new();
    let (mine, other) = (account.device(), account.device());
    let me = Peer::start(&net, &mine);
    me.service.set_roster(account.roster(&[&mine, &other]));
    let node = me.service.node().await.expect("node");
    let doc = net.new_doc();
    net.store(keys_sync::Transport::node_id(&*node), doc);
    let v = vault("v");
    me.files.set(&v, b"mine");
    let _engine = me.unlock(&v).await;
    assert_eq!(
        me.service.establish(v.clone(), doc).await,
        Err(VerbError::NoDoc)
    );
    // The word names the document the user was shown: one the vault has
    // since moved from is refused, and the one it moved to stays unproved.
    let earlier = net.new_doc();
    for d in [earlier, doc] {
        me.service
            .set_desired(vec![wanted(&v, Some(d))])
            .await
            .expect("desired");
    }
    assert_eq!(
        me.service.establish(v.clone(), earlier).await,
        Err(VerbError::NoDoc)
    );
    until("the publish to wait", || {
        me.status(&v).publish == PublishStatus::AwaitingFirstMerge
    })
    .await;
    tokio::time::sleep(SETTLE).await;
    assert_eq!(net.entries_by(doc, mine.author), 0);
    // Nor while the client's list doesn't sync the vault.
    me.service
        .set_desired(vec![keys_sync::VaultSyncWanted {
            enabled: false,
            fleet_vault: None,
            ..wanted(&v, Some(doc))
        }])
        .await
        .expect("desired");
    assert_eq!(
        me.service.establish(v.clone(), doc).await,
        Err(VerbError::NoDoc)
    );
    me.service
        .set_desired(vec![wanted(&v, Some(doc))])
        .await
        .expect("desired");

    me.service
        .establish(v.clone(), doc)
        .await
        .expect("establish");
    me.offers(doc, b"mine").await;
    until("the copy to be current", || {
        me.status(&v).publish == PublishStatus::Current
    })
    .await;

    me.service.shutdown().await;
    let again = me.relaunch();
    again.service.set_roster(account.roster(&[&mine, &other]));
    again
        .service
        .set_desired(vec![wanted(&v, Some(doc))])
        .await
        .expect("desired");
    let engine = again.unlock(&v).await;
    engine.save(b"after the relaunch");
    again.offers(doc, b"after the relaunch").await;
}

/// S3: a copy whose KDF settings are outside the bounds is refused with no
/// question for the user; one within them asks.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s3_an_out_of_bounds_kdf_is_refused_without_a_prompt() {
    let net = FakeNet::default();
    let account = Account::new();
    let (mine, other, third) = (account.device(), account.device(), account.device());
    let me = Peer::start(&net, &mine);
    me.service
        .set_roster(account.roster(&[&mine, &other, &third]));
    let v = vault("v");
    let engine = me.unlock(&v).await;
    engine.script(|copy| {
        let bounds = if copy == b"over" {
            KdfBounds::AboveCeiling
        } else if copy == b"under" {
            KdfBounds::BelowFloor
        } else {
            KdfBounds::Within {
                weakens: true,
                strengthens: false,
                exceeds_constrained: false,
            }
        };
        Err(IngestError::KdfChange(PeerKdf {
            proposed: "argon2id m=64MiB t=3 p=4".to_owned(),
            bounds,
            cost: KdfCostId([1; 32]),
        }))
    });
    me.service.set_desired(Vec::new()).await.expect("desired");
    let doc = me.service.create_doc(v.clone()).await.expect("create");
    for copy in [&b"over"[..], b"under"] {
        net.publish_as(&other, doc, 1 + u64::from(copy == b"under"), copy);
        until("the refusal", || {
            has(
                &me.status(&v).problems,
                &SyncProblem::PeerCopyRefused {
                    owner: other.id(),
                    kind: RefusalKind::KdfOutOfBounds,
                },
            ) && engine.ingest_count() == 1 + usize::from(copy == b"under")
        })
        .await;
        assert_eq!(me.status(&v).kdf_changes, Vec::new());
    }
    net.publish_as(&third, doc, 1, b"within");
    until("the question", || me.status(&v).kdf_changes.len() == 1).await;
    let change = &me.status(&v).kdf_changes[0];
    assert_eq!(change.owner, third.id());
    assert!(change.weakens);
}

/// S4: a device streaming copies that never open costs at most the derive
/// budget, and its failures are about its copies, never this vault's key.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s4_garbage_copies_stay_within_the_derive_budget() {
    let net = FakeNet::default();
    let account = Account::new();
    let (mine, other) = (account.device(), account.device());
    let me = Peer::start(&net, &mine);
    me.service.set_roster(account.roster(&[&mine, &other]));
    let v = vault("v");
    let engine = me.unlock(&v).await;
    engine.script(|_| Err(IngestError::VaultKeyRefused));
    me.service.set_desired(Vec::new()).await.expect("desired");
    let doc = me.service.create_doc(v.clone()).await.expect("create");
    let burst = common::tunables().derive_burst as usize;
    for sequence in 1..=20u64 {
        net.publish_as(
            &other,
            doc,
            sequence,
            format!("garbage {sequence}").as_bytes(),
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        assert!(!has(
            &me.status(&v).problems,
            &SyncProblem::VaultKeyUnavailable
        ));
    }
    // Each failure was the copy's, as the log shows.
    assert!(
        me.observer
            .saw(ActivityKind::MergeFailed(MergeFailure::WrongKeyForCopy))
    );
    assert!(
        !me.observer
            .saw(ActivityKind::MergeFailed(MergeFailure::TimedOut))
    );
    // Rounds may have taken several heads at once: more until it is dry.
    let dry = SyncProblem::PeerCopyRefused {
        owner: other.id(),
        kind: RefusalKind::Repeated,
    };
    let mut last = 20u64;
    while !has(&me.status(&v).problems, &dry) {
        last += 1;
        assert!(last < GARBAGE_HEADS_AT_MOST, "the budget never ran dry");
        net.publish_as(&other, doc, last, format!("garbage {last}").as_bytes());
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    tokio::time::sleep(SETTLE).await;
    assert_eq!(engine.ingest_count(), burst);
    // A device out of merges isn't fetched from either.
    let fetched: usize = (1..=last)
        .map(|s| {
            net.fetches_of(ContentHash::of(format!("garbage {s}").as_bytes()))
                .len()
        })
        .sum();
    assert_eq!(fetched, burst);
    assert!(me.keys.asked.load(Ordering::SeqCst) <= burst);
}

/// S5: a file with the vouched size and age but other bytes is never
/// published, with the vault locked or unlocked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s5_only_the_vouched_bytes_are_ever_published() {
    for unlocked in [true, false] {
        let net = FakeNet::default();
        let account = Account::new();
        let mine = account.device();
        let me = Peer::start(&net, &mine);
        me.service.set_roster(account.roster(&[&mine]));
        let v = vault("v");
        me.files.set(&v, b"one");
        let engine = me.unlock(&v).await;
        me.service.set_desired(Vec::new()).await.expect("desired");
        let doc = me.service.create_doc(v.clone()).await.expect("create");
        me.offers(doc, b"one").await;
        // The engine saves "two"; the network fails, so it is owed.
        me.faults().fail_set_entry.store(true, Ordering::SeqCst);
        engine.save(b"two");
        until("the publish to be owed", || {
            me.status(&v).publish == PublishStatus::Owed
        })
        .await;
        if !unlocked {
            me.service.detach_engine(v.clone());
        }
        // Something else swaps the file for one of the same size and age.
        me.files.set(&v, b"Two");
        me.faults().fail_set_entry.store(false, Ordering::SeqCst);
        me.service.hint(SyncHint::FileMayHaveChanged(v.clone()));
        until("the mismatch to be seen", || {
            me.status(&v).publish == PublishStatus::WaitingForUnlock
        })
        .await;
        tokio::time::sleep(SETTLE).await;
        assert_eq!(net.copy_of(doc, mine.author).as_deref(), Some(&b"one"[..]));
        // Vouching for the file now on disk is what lets it go.
        let engine = if unlocked {
            engine
        } else {
            me.unlock(&v).await
        };
        engine.save(b"Two");
        me.offers(doc, b"Two").await;
    }
}

/// S6: an observer that reads status and calls verbs from inside its
/// callback doesn't deadlock the core.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s6_a_reentrant_observer_does_not_deadlock() {
    let net = FakeNet::default();
    let account = Account::new();
    let mine = account.device();
    let me = Peer::start(&net, &mine);
    let v = vault("v");
    let service = Arc::clone(&me.service);
    let watched = v.clone();
    let roster = Arc::new(account.roster(&[&mine]));
    // Verbs a few times only: each starts a round, whose status change
    // calls back here.
    let verbs_left = std::sync::Mutex::new(REENTRANT_VERBS);
    me.observer.on_change(move || {
        let _ = service.status(&watched);
        let _ = service.node_status();
        let mut left = verbs_left.lock().expect("lock");
        if *left > 0 {
            *left -= 1;
            service.hint(SyncHint::FileMayHaveChanged(watched.clone()));
            service.set_roster((*roster).clone());
        }
    });
    me.files.set(&v, b"one");
    let _engine = me.unlock(&v).await;
    me.service.set_desired(Vec::new()).await.expect("desired");
    let doc = me.service.create_doc(v.clone()).await.expect("create");
    me.offers(doc, b"one").await;
    assert!(me.observer.changes.load(Ordering::SeqCst) > 0);
}

/// S6: a vault file read that never returns stalls only its own vault.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s6_a_stuck_file_read_stalls_only_its_vault() {
    let net = FakeNet::default();
    let account = Account::new();
    let mine = account.device();
    let me = Peer::start(&net, &mine);
    me.service.set_roster(account.roster(&[&mine]));
    let (stuck, fine) = (vault("stuck"), vault("fine"));
    me.files.set(&stuck, b"stuck");
    me.files.set(&fine, b"fine");
    me.files.hang(&stuck, true);
    let _a = me.unlock(&stuck).await;
    let b = me.unlock(&fine).await;
    me.service.set_desired(Vec::new()).await.expect("desired");
    let stuck_doc = me.service.create_doc(stuck.clone()).await.expect("create");
    let fine_doc = me.service.create_doc(fine.clone()).await.expect("create");
    me.offers(fine_doc, b"fine").await;
    until("the stuck read to time out", || {
        has(
            &me.status(&stuck).problems,
            &SyncProblem::VaultFileUnavailable {
                reason: FileProblem::TimedOut,
            },
        )
    })
    .await;
    b.save(b"fine, edited");
    me.offers(fine_doc, b"fine, edited").await;
    assert_eq!(net.entries_by(stuck_doc, mine.author), 0);
    me.files.hang(&stuck, false);
    me.service.hint(SyncHint::FileMayHaveChanged(stuck.clone()));
    me.offers(stuck_doc, b"stuck").await;
}

/// S10: a removal cut short between writing its tombstone and dropping
/// the doc finishes at the next start.
#[test]
fn s10_a_removal_cut_short_finishes_at_the_next_start() {
    let net = FakeNet::default();
    let account = Account::new();
    let mine = account.device();
    let v = vault("v");
    let runtime = || {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("runtime")
    };

    let first = runtime();
    let (me, doc, node) = first.block_on(async {
        let me = Peer::start(&net, &mine);
        me.service.set_desired(Vec::new()).await.expect("desired");
        let doc = me.service.create_doc(v.clone()).await.expect("create");
        let node = me.node().expect("bound");
        me.faults().hang_drop.store(true, Ordering::SeqCst);
        let service = Arc::clone(&me.service);
        let removing = v.clone();
        tokio::spawn(async move { service.remove(removing).await });
        until("the drop to start", || net.drops_started().len() == 1).await;
        (me, doc, node)
    });
    // The process dies mid-drop.
    first.shutdown_background();
    let Loaded::Read(state) = load(&me.state_dir()) else {
        panic!("no state file");
    };
    assert_eq!(state.tombstones.len(), 1);
    assert!(net.in_store(node, doc));

    let second = runtime();
    second.block_on(async {
        me.faults().hang_drop.store(false, Ordering::SeqCst);
        let again = me.relaunch();
        // Even a registry still listing the vault doesn't revive it.
        again.service.set_desired(vec![wanted(&v, Some(doc))]).await.expect("desired");
        until("the drop to finish", || !net.in_store(node, doc)).await;
        until("the tombstone to go", || {
            matches!(load(&again.state_dir()), Loaded::Read(s) if s.tombstones.is_empty() && s.vaults.is_empty())
        })
        .await;
        assert_eq!(again.status(&v).phase, Phase::Off);
        assert_eq!(again.service.remove(v.clone()).await, Ok(Removal::Done));
    });
}

/// S10: a removal that can't be written down first isn't started; it
/// starts once it can be.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s10_a_removal_is_durable_before_it_starts() {
    use std::os::unix::fs::PermissionsExt;
    let net = FakeNet::default();
    let account = Account::new();
    let mine = account.device();
    let me = Peer::start(&net, &mine);
    let v = vault("v");
    me.service.set_desired(Vec::new()).await.expect("desired");
    let doc = me.service.create_doc(v.clone()).await.expect("create");
    let node = me.node().expect("bound");
    until(
        "the state file",
        || matches!(load(&me.state_dir()), Loaded::Read(s) if !s.vaults.is_empty()),
    )
    .await;
    let read_only = std::fs::Permissions::from_mode(0o500);
    std::fs::set_permissions(me.state_dir(), read_only).expect("chmod");
    let removal = me.service.remove(v.clone()).await;
    assert_eq!(removal, Err(keys_sync::VerbError::StateUnwritable));
    tokio::time::sleep(SETTLE).await;
    assert_eq!(net.drops_started(), Vec::new());
    assert!(net.in_store(node, doc));
    let writable = std::fs::Permissions::from_mode(0o700);
    std::fs::set_permissions(me.state_dir(), writable).expect("chmod");
    until("the drop to finish", || !net.in_store(node, doc)).await;
}

/// The core's loop recovers from a panic, keeping what the client said.
#[cfg(feature = "testing")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_panic_in_the_loop_restarts_it() {
    let net = FakeNet::default();
    let account = Account::new();
    let mine = account.device();
    let me = Peer::start(&net, &mine);
    me.service.set_roster(account.roster(&[&mine]));
    let v = vault("v");
    me.files.set(&v, b"one");
    let engine = me.unlock(&v).await;
    me.service.set_desired(Vec::new()).await.expect("desired");
    let doc = me.service.create_doc(v.clone()).await.expect("create");
    me.offers(doc, b"one").await;
    me.service.inject_panic_for_testing();
    until("the restart to show", || {
        me.service
            .node_status()
            .problems
            .contains(&NodeProblem::Restarted)
    })
    .await;
    me.running(&v).await;
    engine.save(b"two");
    me.offers(doc, b"two").await;
}

// ---- the pull's checks, one at a time -------------------------------------

/// This device running a document it created and has published to, its
/// vault unlocked, with one other device in the account.
struct Two {
    net: FakeNet,
    #[cfg(feature = "testing")]
    account: Account,
    other: Arc<Device>,
    me: Peer,
    v: VaultId,
    doc: DocId,
    engine: Arc<FakeEngine>,
}

async fn two_tuned(tunables: Tunables) -> Two {
    let net = FakeNet::default();
    let account = Account::new();
    let (mine, other) = (account.device(), account.device());
    let me = Peer::start_tuned(&net, &mine, tunables);
    me.service.set_roster(account.roster(&[&mine, &other]));
    let v = vault("v");
    me.files.set(&v, b"one");
    let engine = me.unlock(&v).await;
    me.service.set_desired(Vec::new()).await.expect("desired");
    let doc = me.service.create_doc(v.clone()).await.expect("create");
    me.offers(doc, b"one").await;
    Two {
        net,
        #[cfg(feature = "testing")]
        account,
        other,
        me,
        v,
        doc,
        engine,
    }
}

async fn two() -> Two {
    two_tuned(common::tunables()).await
}

impl Two {
    fn refused(&self, kind: RefusalKind) -> bool {
        has(
            &self.me.status(&self.v).problems,
            &SyncProblem::PeerCopyRefused {
                owner: self.other.id(),
                kind,
            },
        )
    }

    /// Asks for a round, `n` times over.
    async fn rounds(&self, n: usize) {
        for _ in 0..n {
            self.me
                .service
                .hint(SyncHint::FileMayHaveChanged(self.v.clone()));
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
    }

    /// The other device's head for `copy`, as it signs it but naming
    /// `size` and `doc`.
    fn head(&self, doc: DocId, sequence: u64, copy: &[u8], size: u64) -> Vec<u8> {
        sign_vault_head(
            self.other.keys.sync_keys(),
            &doc.0,
            sequence,
            VaultHead {
                content_hash: ContentHash::of(copy).0,
                size,
            },
        )
    }
}

/// S4: what fails on this device (its key store locked, here) costs the
/// peer none of its merges, and no honest device is named for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s4_a_failure_of_this_devices_own_costs_the_peer_nothing() {
    let t = two().await;
    *common::lock(&t.me.keys.answer) = Err(KeyError::Locked);
    t.net.publish_as(&t.other, t.doc, 1, b"honest copy");
    let burst = common::tunables().derive_burst as usize;
    t.rounds(burst * 3).await;
    until("the key to be asked for again and again", || {
        t.me.keys.asked.load(Ordering::SeqCst) > burst
    })
    .await;
    assert!(!t.refused(RefusalKind::Repeated), "{:?}", t.me.status(&t.v));
    *common::lock(&t.me.keys.answer) = Ok(());
    t.me.service.hint(SyncHint::ScreenUnlocked);
    until("the merge", || t.engine.ingest_count() == 1).await;
}

/// A copy whose bytes aren't the ones its head names is never merged.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_copy_other_than_its_head_names_is_not_merged() {
    let t = two().await;
    let copy = b"theirs";
    common::lock(&t.me.faults().corrupt).insert(ContentHash::of(copy));
    t.net.publish_as(&t.other, t.doc, 1, copy);
    until("the copy to fail", || {
        has(
            &t.me.status(&t.v).problems,
            &SyncProblem::MergeFailed {
                owner: t.other.id(),
                reason: MergeFailure::CopyMismatch,
            },
        )
    })
    .await;
    assert_eq!(t.engine.ingest_count(), 0);
}

/// A copy is fetched within the size its head names, so a head that
/// understates it is refused rather than its copy read in full.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_head_that_understates_its_copy_is_fetched_within_what_it_names() {
    let t = two().await;
    let copy = b"theirs, longer than its head says".to_vec();
    let said = copy.len() as u64 - 1;
    t.net
        .write(t.doc, t.other.author, VAULT_COPY_KEY, copy.clone());
    let head = t.head(t.doc, 1, &copy, said);
    t.net.write(t.doc, t.other.author, VAULT_HEAD_KEY, head);
    until("the head to be refused", || {
        t.refused(RefusalKind::TooLarge)
    })
    .await;
    let fetches = t.net.fetches_of(ContentHash::of(&copy));
    assert!(!fetches.is_empty() && fetches.iter().all(|max| *max == said));
    assert_eq!(t.engine.ingest_count(), 0);
}

/// A head naming a copy past the cap is refused, and the copy never
/// fetched.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_head_naming_an_oversize_copy_is_refused_unfetched() {
    let t = two().await;
    let copy = b"small, but said to be huge".to_vec();
    t.net
        .write(t.doc, t.other.author, VAULT_COPY_KEY, copy.clone());
    let head = t.head(t.doc, 1, &copy, common::tunables().max_copy_bytes + 1);
    t.net.write(t.doc, t.other.author, VAULT_HEAD_KEY, head);
    until("the head to be refused", || {
        t.refused(RefusalKind::TooLarge)
    })
    .await;
    assert_eq!(t.net.fetches_of(ContentHash::of(&copy)), Vec::<u64>::new());
}

/// A head entry too large to be a head is refused unread.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_oversize_head_entry_is_refused_unfetched() {
    let t = two().await;
    let big = vec![0; VAULT_HEAD_BYTES + 1];
    let hash = t.net.write(t.doc, t.other.author, VAULT_HEAD_KEY, big);
    until("the head to be refused", || {
        t.refused(RefusalKind::TooLarge)
    })
    .await;
    assert_eq!(t.net.fetches_of(hash), Vec::<u64>::new());
}

/// An older head put back after a newer one merged isn't merged again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_replayed_older_head_is_not_merged() {
    let t = two().await;
    t.net.publish_as(&t.other, t.doc, 2, b"second");
    until("the merge", || t.engine.ingest_count() == 1).await;
    t.net.publish_as(&t.other, t.doc, 1, b"first");
    t.rounds(3).await;
    tokio::time::sleep(SETTLE).await;
    assert_eq!(t.engine.ingest_count(), 1);
}

/// A head signed for another document is refused, its copy unmerged.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_head_signed_for_another_doc_is_refused() {
    let t = two().await;
    let copy = b"from elsewhere".to_vec();
    t.net
        .write(t.doc, t.other.author, VAULT_COPY_KEY, copy.clone());
    let elsewhere = t.net.new_doc();
    let head = t.head(elsewhere, 1, &copy, copy.len() as u64);
    t.net.write(t.doc, t.other.author, VAULT_HEAD_KEY, head);
    until("the head to be refused", || {
        t.me.status(&t.v).problems.iter().any(
            |p| matches!(p, SyncProblem::PeerCopyRefused { owner, .. } if *owner == t.other.id()),
        )
    })
    .await;
    assert_eq!(t.net.fetches_of(ContentHash::of(&copy)), Vec::<u64>::new());
    assert_eq!(t.engine.ingest_count(), 0);
}

/// A head that merged with parked conflicts isn't merged again until an
/// unlock.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_parked_head_waits_for_an_unlock() {
    let t = two().await;
    t.engine.script(|_| Ok(IngestOutcome::ParkedConflicts));
    t.net.publish_as(&t.other, t.doc, 1, b"theirs");
    until("the merge", || t.engine.ingest_count() == 1).await;
    t.rounds(5).await;
    tokio::time::sleep(SETTLE).await;
    assert_eq!(t.engine.ingest_count(), 1);
    let again = t.me.unlock(&t.v).await;
    until("the merge after the unlock", || again.ingest_count() == 1).await;
}

/// A head whose merge only held conflicts changed nothing: nothing waits
/// for a save, and it isn't merged again until an unlock.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_held_head_holds_nothing_and_waits_for_an_unlock() {
    let t = two().await;
    t.engine.script(|_| Ok(IngestOutcome::ConflictsHeld));
    t.net.publish_as(&t.other, t.doc, 1, b"theirs");
    until("the merge", || t.engine.ingest_count() == 1).await;
    t.rounds(5).await;
    tokio::time::sleep(SETTLE).await;
    assert_eq!(t.engine.ingest_count(), 1);
    assert_eq!(t.me.status(&t.v).publish, PublishStatus::Current);
    let again = t.me.unlock(&t.v).await;
    until("the merge after the unlock", || again.ingest_count() == 1).await;
}

/// A copy waiting for the user to approve its KDF settings isn't merged
/// again meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pending_kdf_change_is_not_asked_again() {
    let t = two().await;
    t.engine.script(|_| {
        Err(IngestError::KdfChange(PeerKdf {
            proposed: "Argon2id".into(),
            bounds: KdfBounds::Within {
                weakens: false,
                strengthens: false,
                exceeds_constrained: false,
            },
            cost: KdfCostId([1; 32]),
        }))
    });
    t.net.publish_as(&t.other, t.doc, 1, b"theirs");
    until("the change to wait", || {
        t.me.status(&t.v).kdf_changes.len() == 1
    })
    .await;
    t.rounds(5).await;
    tokio::time::sleep(SETTLE).await;
    assert_eq!(t.engine.ingest_count(), 1);
}

/// A vouched file that isn't what's on disk is read once, not every round.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_vouched_file_that_differs_on_disk_is_read_once() {
    let t = two().await;
    t.me.files.hang(&t.v, true);
    t.engine.save(b"two");
    t.me.files.set(&t.v, b"not what was vouched");
    t.me.files.hang(&t.v, false);
    until("the mismatch", || {
        t.me.status(&t.v).publish == PublishStatus::WaitingForUnlock
    })
    .await;
    let reads = t.me.files.reads.load(Ordering::SeqCst);
    let stranger = AuthorId([0x99; 32]);
    for i in 0..5u8 {
        t.net.write(t.doc, stranger, b"noise", vec![i]);
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    tokio::time::sleep(SETTLE).await;
    assert_eq!(t.me.files.reads.load(Ordering::SeqCst), reads);
    assert_eq!(
        t.net.copy_of(t.doc, t.me.device.author).as_deref(),
        Some(&b"one"[..])
    );
}

/// A round lists only the roster's authors and this node's, under the head
/// and copy keys: what a document's writers add anywhere else costs nothing
/// to list, so a listing is bounded by the roster.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_listing_is_bounded_by_the_roster() {
    let t = two().await;
    let stranger = AuthorId([0x99; 32]);
    for i in 0..50u8 {
        t.net.write(t.doc, stranger, &[b'k', i], vec![i]);
        t.net.write(t.doc, t.other.author, &[b'n', i], vec![i]);
    }
    t.net
        .write(t.doc, stranger, VAULT_HEAD_KEY, b"not a head".to_vec());
    let before = t.net.lists();
    t.net.publish_as(&t.other, t.doc, 1, b"theirs");
    until("the merge", || t.engine.ingest_count() == 1).await;
    let listed = t.net.listed();
    assert!(listed.len() > before);
    let mut authors = vec![t.me.device.author, t.other.author];
    authors.sort_unstable();
    for (query, returned) in &listed {
        assert_eq!(query.authors, authors);
        assert_eq!(query.keys, [VAULT_HEAD_KEY, VAULT_COPY_KEY]);
        assert!(*returned <= authors.len() * query.keys.len());
    }
}

/// A head or copy that isn't served is asked for again each round, and the
/// status says why nothing merged until it arrives.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn content_not_served_says_so_until_it_arrives() {
    let t = two().await;
    let not_served = SyncProblem::MergeFailed {
        owner: t.other.id(),
        reason: MergeFailure::NotServed,
    };
    t.net.withhold(b"theirs", true);
    t.net.publish_as(&t.other, t.doc, 1, b"theirs");
    until("the copy to be missed", || {
        t.me.status(&t.v).problems.contains(&not_served)
    })
    .await;
    let asked = t.net.fetches_of(ContentHash::of(b"theirs")).len();
    t.me.service.hint(SyncHint::FileMayHaveChanged(t.v.clone()));
    until("the copy to be asked for again", || {
        t.net.fetches_of(ContentHash::of(b"theirs")).len() > asked
    })
    .await;
    assert_eq!(t.engine.ingest_count(), 0);

    t.net.withhold(b"theirs", false);
    t.me.service.hint(SyncHint::FileMayHaveChanged(t.v.clone()));
    until("the merge", || t.engine.ingest_count() == 1).await;
    until("the problem to clear", || {
        !t.me.status(&t.v).problems.contains(&not_served)
    })
    .await;
}

// ---- no publish of a file that predates a merge -------------------------

impl Two {
    /// The other device publishes a copy, and this device saves an edit
    /// while the round is on its way to merging it (the key is asked for
    /// just before the merge).
    async fn edit_before_the_merge(&self) {
        self.me.keys.hang.store(true, Ordering::SeqCst);
        self.net.publish_as(&self.other, self.doc, 1, b"theirs");
        until("the merge to be on its way", || {
            self.me.keys.asked.load(Ordering::SeqCst) == 1
        })
        .await;
        self.engine.save(b"an edit before the merge");
        self.me.keys.hang.store(false, Ordering::SeqCst);
    }

    fn published(&self) -> Option<Vec<u8>> {
        self.net.copy_of(self.doc, self.me.device.author)
    }
}

/// A save that lands before a merge isn't taken for the merge's save, and
/// nor is the same file reported again at the next unlock: nothing is
/// published until the engine saves the merge.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_save_before_a_merge_is_not_its_save() {
    let t = two().await;
    // Merges in memory; the engine saves only when told.
    t.engine.script(|_| Ok(IngestOutcome::Merged));
    t.edit_before_the_merge().await;
    until("the merge", || t.engine.ingest_count() == 1).await;
    tokio::time::sleep(SETTLE).await;
    assert_eq!(t.published().as_deref(), Some(&b"one"[..]));
    assert_eq!(t.me.status(&t.v).publish, PublishStatus::Owed);
    // Locked and unlocked: the engine reports the same file again.
    let engine = t.me.unlock(&t.v).await;
    tokio::time::sleep(SETTLE).await;
    assert_eq!(t.published().as_deref(), Some(&b"one"[..]));
    engine.save(b"merged");
    t.me.offers(t.doc, b"merged").await;
}

/// A merge that timed out may yet finish, so it holds publishing as one
/// that merged does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_timed_out_merge_holds_publishing() {
    let t = two_tuned(Tunables {
        ingest_timeout: Duration::from_millis(200),
        ..common::tunables()
    })
    .await;
    // The merge that timed out does finish; merging the copy again then
    // changes nothing, as the engine's record of applied copies sees to.
    let merged = std::sync::atomic::AtomicBool::new(false);
    t.engine.script(move |_| {
        Ok(if merged.swap(true, Ordering::SeqCst) {
            IngestOutcome::NoChange
        } else {
            IngestOutcome::Merged
        })
    });
    t.engine.hang_ingest.store(true, Ordering::SeqCst);
    t.edit_before_the_merge().await;
    until("the merge to time out", || {
        has(
            &t.me.status(&t.v).problems,
            &SyncProblem::MergeFailed {
                owner: t.other.id(),
                reason: MergeFailure::TimedOut,
            },
        )
    })
    .await;
    t.engine.hang_ingest.store(false, Ordering::SeqCst);
    tokio::time::sleep(SETTLE).await;
    assert_eq!(t.published().as_deref(), Some(&b"one"[..]));
    t.engine.save(b"merged");
    t.me.offers(t.doc, b"merged").await;
}

// ---- one document, one vault (S12) --------------------------------------

/// S12: a list can't give a document to a second vault, while the first's
/// record holds it or its removal is unfinished; nor can it name more vaults
/// than the core keeps records for.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s12_a_list_cannot_give_a_held_doc_to_another_vault() {
    let net = FakeNet::default();
    let account = Account::new();
    let mine = account.device();
    let me = Peer::start(&net, &mine);
    let (a, b) = (vault("a"), vault("b"));
    me.service.set_desired(Vec::new()).await.expect("desired");
    let doc = me.service.create_doc(a.clone()).await.expect("create");
    let node = me.node().expect("bound");
    assert_eq!(
        me.service
            .set_desired(vec![wanted(&a, Some(doc)), wanted(&b, Some(doc))])
            .await,
        Err(VerbError::DocInUse)
    );
    assert_eq!(
        me.service.set_desired(vec![wanted(&b, Some(doc))]).await,
        Err(VerbError::DocInUse)
    );
    // A removal cut short still holds it.
    me.faults().hang_drop.store(true, Ordering::SeqCst);
    let service = Arc::clone(&me.service);
    let removing = a.clone();
    let removal = tokio::spawn(async move { service.remove(removing).await });
    until("the drop to start", || net.drops_started().len() == 1).await;
    assert_eq!(
        me.service.set_desired(vec![wanted(&b, Some(doc))]).await,
        Err(VerbError::DocInUse)
    );
    me.faults().hang_drop.store(false, Ordering::SeqCst);
    assert_eq!(removal.await.expect("removal"), Ok(Removal::Done));
    assert!(!net.in_store(node, doc));
    let many: Vec<_> = (0..=MAX_VAULTS)
        .map(|i| wanted(&vault(&format!("v{i}")), None))
        .collect();
    assert_eq!(
        me.service.set_desired(many).await,
        Err(VerbError::TooManyVaults)
    );
}

// ---- what holds publishing, and what releases it ------------------------

/// S4: an engine still busy with an earlier merge that timed out costs the
/// peer none of its merges, and no honest device is named for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s4_an_engine_still_busy_costs_the_peer_nothing() {
    let t = two_tuned(Tunables {
        ingest_timeout: Duration::from_millis(200),
        ..common::tunables()
    })
    .await;
    t.engine.script(|_| Ok(IngestOutcome::NoChange));
    t.engine.hang_ingest.store(true, Ordering::SeqCst);
    t.net.publish_as(&t.other, t.doc, 1, b"honest copy");
    let timed_out = SyncProblem::MergeFailed {
        owner: t.other.id(),
        reason: MergeFailure::TimedOut,
    };
    until("the merge to time out", || {
        has(&t.me.status(&t.v).problems, &timed_out)
    })
    .await;
    let burst = common::tunables().derive_burst as usize;
    t.rounds(burst * 4).await;
    let (refused, status) = (t.refused(RefusalKind::Repeated), t.me.status(&t.v));
    t.engine.hang_ingest.store(false, Ordering::SeqCst);
    assert!(!refused, "{status:?}");
}

/// S4: a device whose copies never match the heads it signs runs out its
/// budget like any other, rather than being fetched from without end.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s4_copies_that_never_match_their_heads_run_the_budget_dry() {
    let t = two().await;
    let mut last = 0u64;
    while !t.refused(RefusalKind::Repeated) {
        last += 1;
        assert!(last < GARBAGE_HEADS_AT_MOST, "the budget never ran dry");
        let copy = format!("mismatched {last}");
        common::lock(&t.me.faults().corrupt).insert(ContentHash::of(copy.as_bytes()));
        t.net.publish_as(&t.other, t.doc, last, copy.as_bytes());
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(t.engine.ingest_count(), 0);
}

/// A merge that timed out and in the end changed nothing doesn't hold
/// publishing for good: once a merge settles without a change, the local
/// edit it held back goes out.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_timed_out_merge_that_changed_nothing_lets_publishing_go() {
    let t = two_tuned(Tunables {
        ingest_timeout: Duration::from_millis(200),
        ..common::tunables()
    })
    .await;
    t.engine.script(|_| Ok(IngestOutcome::NoChange));
    t.engine.hang_ingest.store(true, Ordering::SeqCst);
    t.edit_before_the_merge().await;
    until("the merge to time out", || {
        has(
            &t.me.status(&t.v).problems,
            &SyncProblem::MergeFailed {
                owner: t.other.id(),
                reason: MergeFailure::TimedOut,
            },
        )
    })
    .await;
    assert_eq!(t.published().as_deref(), Some(&b"one"[..]));
    t.engine.hang_ingest.store(false, Ordering::SeqCst);
    t.rounds(3).await;
    t.me.offers(t.doc, b"an edit before the merge").await;
}

/// A vault removed and paired again while its engine stays attached still
/// knows the file the engine last saved, so a save just before a merge
/// isn't taken for the merge's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_vault_paired_again_still_knows_its_latest_save() {
    let first = two().await;
    assert_eq!(
        first.me.service.remove(first.v.clone()).await,
        Ok(Removal::Done)
    );
    let doc = first
        .me
        .service
        .create_doc(first.v.clone())
        .await
        .expect("create");
    let t = Two { doc, ..first };
    t.engine.script(|_| Ok(IngestOutcome::Merged));
    t.edit_before_the_merge().await;
    until("the merge", || t.engine.ingest_count() == 1).await;
    tokio::time::sleep(SETTLE).await;
    assert_eq!(t.published(), None);
    assert_eq!(t.me.status(&t.v).publish, PublishStatus::Owed);
    t.engine.save(b"merged");
    t.me.offers(t.doc, b"merged").await;
}

/// An engine attached while an earlier one's subscription is still running
/// gets its tap once that one returns, rather than never.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_replacement_engine_gets_its_tap() {
    let t = two().await;
    let stuck = FakeEngine::new(&t.v, &t.me.files);
    stuck.hang_subscribe.store(true, Ordering::SeqCst);
    t.me.service
        .attach_engine(t.v.clone(), Arc::clone(&stuck) as Arc<dyn VaultEngine>);
    until("the first to be subscribing", || {
        stuck.subscribe_calls.load(Ordering::SeqCst) == 1
    })
    .await;
    let replacement = FakeEngine::new(&t.v, &t.me.files);
    t.me.service.attach_engine(
        t.v.clone(),
        Arc::clone(&replacement) as Arc<dyn VaultEngine>,
    );
    // Past the call timeout, so the first ask has found the slot taken.
    tokio::time::sleep(common::tunables().foreign_call_timeout * 2).await;
    assert!(!replacement.subscribed());
    stuck.hang_subscribe.store(false, Ordering::SeqCst);
    until("the replacement to subscribe", || replacement.subscribed()).await;
    replacement.save(b"after the swap");
    t.me.offers(t.doc, b"after the swap").await;
}

/// A merge that timed out and did change the vault keeps publishing held
/// for its save, even when the retry of the same copy times out too and
/// finds nothing new.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_timeouts_in_a_row_keep_the_hold_for_a_merge_that_changed_the_vault() {
    let t = two_tuned(Tunables {
        ingest_timeout: Duration::from_millis(200),
        ..common::tunables()
    })
    .await;
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = Arc::clone(&calls);
    // Merges in memory and saves only when told. The first two merges
    // outlast the timeout: the first changes the vault, later ones don't.
    t.engine.script(move |_| {
        let n = counter.fetch_add(1, Ordering::SeqCst);
        if n < 2 {
            std::thread::sleep(Duration::from_millis(450));
        }
        Ok(if n == 0 {
            IngestOutcome::Merged
        } else {
            IngestOutcome::NoChange
        })
    });
    t.edit_before_the_merge().await;
    until("three merges", || t.engine.ingest_count() >= 3).await;
    tokio::time::sleep(SETTLE * 2).await;
    assert_eq!(t.published().as_deref(), Some(&b"one"[..]));
    t.engine.save(b"merged");
    t.me.offers(t.doc, b"merged").await;
}

/// S4: a vault locked as a merge ran is this device's failure: it costs
/// the peer none of its merges, and no honest device is named for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s4_a_vault_locked_mid_merge_costs_the_peer_nothing() {
    let t = two().await;
    t.engine.closed.store(true, Ordering::SeqCst);
    t.net.publish_as(&t.other, t.doc, 1, b"honest copy");
    let burst = common::tunables().derive_burst as usize;
    for _ in 0..burst * 4 {
        t.me.service.hint(SyncHint::ScreenUnlocked);
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    until("the merge to be tried again and again", || {
        t.me.keys.asked.load(Ordering::SeqCst) > burst + 1
    })
    .await;
    assert!(!t.refused(RefusalKind::Repeated), "{:?}", t.me.status(&t.v));
    assert_eq!(t.engine.ingest_count(), 0);
}

// ---- a vault two accounts write -----------------------------------------

/// A vault another account writes too is merged from that account's devices
/// as from this one's; a third account's entries aren't even listed. What
/// the status says this device has merged stays the account's own devices'.
#[cfg(feature = "testing")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_vault_two_accounts_write_is_merged_from_both() {
    let t = two().await;
    t.engine.script(|_| Ok(IngestOutcome::NoChange));
    let (them, stranger) = (Account::new(), Account::new().device());
    let theirs = them.device();
    t.net.publish_as(&stranger, t.doc, 1, b"a stranger's");
    t.net.publish_as(&theirs, t.doc, 1, b"theirs");
    t.rounds(3).await;
    assert_eq!(t.engine.ingest_count(), 0, "nobody else is read yet");

    t.me.service
        .set_other_accounts_for_testing(t.v.clone(), common::others([them.listing(&[&theirs])]));
    until("theirs to merge", || t.engine.ingest_count() == 1).await;
    t.net.publish_as(&t.other, t.doc, 1, b"an own device's");
    until("the own device's to merge", || t.engine.ingest_count() == 2).await;
    until("the status to say so", || {
        t.me.status(&t.v).merged_copies
            == Some([(t.other.id(), ContentHash::of(b"an own device's"))].into())
    })
    .await;
    let mut authors = vec![t.me.device.author, t.other.author, theirs.author];
    authors.sort_unstable();
    let listed = t.net.listed();
    assert_eq!(listed.last().expect("listed").0.authors, authors);
    assert!(
        listed
            .iter()
            .all(|(query, _)| !query.authors.contains(&stranger.author))
    );

    // No longer one of the vault's accounts: its next copy isn't read.
    t.me.service
        .set_other_accounts_for_testing(t.v.clone(), common::others([]));
    until("their entries not to be listed", || {
        let listed = t.net.listed();
        listed
            .last()
            .is_some_and(|(query, _)| !query.authors.contains(&theirs.author))
    })
    .await;
    t.net.publish_as(&theirs, t.doc, 2, b"theirs again");
    t.rounds(3).await;
    tokio::time::sleep(SETTLE).await;
    assert_eq!(t.engine.ingest_count(), 2);
}

/// S4: however many devices another account lists, their copies cost one
/// device's budget in all, and don't keep an own device's from being read.
#[cfg(feature = "testing")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s4_another_accounts_devices_share_one_budget() {
    let t = two().await;
    let own_copy = b"an own device's";
    t.engine.script(move |copy| {
        if copy == own_copy {
            Ok(IngestOutcome::NoChange)
        } else {
            Err(IngestError::VaultKeyRefused)
        }
    });
    let them = Account::new();
    // As many as an account may list.
    let theirs: Vec<_> = (0..keys_account::MAX_DEVICES_PER_OTHER_ACCOUNT)
        .map(|_| them.device())
        .collect();
    t.me.service.set_other_accounts_for_testing(
        t.v.clone(),
        common::others([them.listing(&theirs.iter().collect::<Vec<_>>())]),
    );
    for device in &theirs {
        t.net.publish_as(device, t.doc, 1, b"garbage");
    }
    let burst = common::tunables().derive_burst as usize;
    until("their budget to run dry", || {
        t.engine.ingest_count() == burst
    })
    .await;
    // New devices bring no new budget.
    let more = them.device();
    t.me.service
        .set_other_accounts_for_testing(t.v.clone(), common::others([them.listing(&[&more])]));
    t.net.publish_as(&more, t.doc, 1, b"more garbage");
    t.rounds(3).await;
    tokio::time::sleep(SETTLE).await;
    assert_eq!(t.engine.ingest_count(), burst);

    t.net.publish_as(&t.other, t.doc, 1, own_copy);
    until("the own device's to merge", || {
        t.engine.ingest_count() == burst + 1
    })
    .await;
}

/// S4: an account taken off the vault's list and put back is still out of the
/// merges it had used up.
#[cfg(feature = "testing")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s4_an_account_off_the_list_for_a_while_comes_back_with_no_new_budget() {
    let t = two().await;
    t.engine.script(|_| Err(IngestError::VaultKeyRefused));
    let them = Account::new();
    let burst = common::tunables().derive_burst as usize;
    let theirs: Vec<_> = (0..burst).map(|_| them.device()).collect();
    let list = |accounts| {
        t.me.service
            .set_other_accounts_for_testing(t.v.clone(), accounts);
    };
    list(common::others([
        them.listing(&theirs.iter().collect::<Vec<_>>())
    ]));
    for device in &theirs {
        t.net.publish_as(device, t.doc, 1, b"garbage");
    }
    until("their budget to run dry", || {
        t.engine.ingest_count() == burst
    })
    .await;
    list(common::others([]));
    until("a round without them", || {
        let listed = t.net.listed();
        listed
            .last()
            .is_some_and(|(query, _)| !query.authors.contains(&theirs[0].author))
    })
    .await;
    let more = them.device();
    list(common::others([them.listing(&[&more])]));
    t.net.publish_as(&more, t.doc, 1, b"more garbage");
    let refused = SyncProblem::PeerCopyRefused {
        owner: more.id(),
        kind: RefusalKind::Repeated,
    };
    until("the new device's to be left unread", || {
        has(&t.me.status(&t.v).problems, &refused)
    })
    .await;
    assert_eq!(t.engine.ingest_count(), burst);
}

/// S4: an account that lists another account's device, and has used up its
/// own budget, doesn't keep that device's copies from being read.
#[cfg(feature = "testing")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s4_listing_anothers_device_does_not_use_up_its_budget() {
    let t = two().await;
    t.engine.script(|copy| {
        if copy == b"honest" {
            Ok(IngestOutcome::NoChange)
        } else {
            Err(IngestError::VaultKeyRefused)
        }
    });
    let burst = common::tunables().derive_burst as usize;
    let (hostile, them) = common::hostile_then_honest();
    let honest = them.device();
    let garbage: Vec<_> = (0..burst).map(|_| hostile.device()).collect();
    let mut listed: Vec<_> = garbage.iter().collect();
    listed.push(&honest);
    t.me.service.set_other_accounts_for_testing(
        t.v.clone(),
        common::others([them.listing(&[&honest]), hostile.listing(&listed)]),
    );
    for device in &garbage {
        t.net.publish_as(device, t.doc, 1, b"garbage");
    }
    until("the hostile account's budget to run dry", || {
        t.engine.ingest_count() == burst
    })
    .await;
    t.net.publish_as(&honest, t.doc, 1, b"honest");
    until("the honest device's to merge", || {
        t.engine.ingest_count() == burst + 1
    })
    .await;
}

/// Another account's copy of the very file this device holds doesn't stand
/// in for this device's: a third account may read only this one's.
#[cfg(feature = "testing")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn another_accounts_copy_does_not_stand_in_for_this_devices() {
    let t = two().await;
    t.engine.script(|_| Ok(IngestOutcome::NoChange));
    let them = Account::new();
    let theirs = them.device();
    t.me.service
        .set_other_accounts_for_testing(t.v.clone(), common::others([them.listing(&[&theirs])]));
    t.net.publish_as(&theirs, t.doc, 1, b"the same file");
    until("theirs to merge", || t.engine.ingest_count() == 1).await;
    t.engine.save(b"the same file");
    t.me.offers(t.doc, b"the same file").await;
}

/// S4: another account listing devices whose heads nobody serves holds up
/// neither this device's own copies nor a third account's.
#[cfg(feature = "testing")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn s4_another_accounts_unserved_heads_hold_up_nobody_else() {
    let t = two().await;
    t.engine.script(|_| Ok(IngestOutcome::NoChange));
    let (hostile, them) = common::hostile_then_honest();
    // Waiting out a fetch of each in turn would outlast the test.
    let unserved: Vec<_> = (0..keys_account::MAX_DEVICES_PER_OTHER_ACCOUNT)
        .map(|_| hostile.device())
        .collect();
    let honest = them.device();
    t.me.service.set_other_accounts_for_testing(
        t.v.clone(),
        common::others([
            hostile.listing(&unserved.iter().collect::<Vec<_>>()),
            them.listing(&[&honest]),
        ]),
    );
    for device in &unserved {
        t.net.stall_fetches_by(device.author);
        t.net.publish_as(device, t.doc, 1, b"never served");
    }
    t.net.publish_as(&honest, t.doc, 1, b"honest");
    until("the third account's to merge", || {
        t.engine.ingest_count() == 1
    })
    .await;
    t.engine.save(b"mine");
    t.me.offers(t.doc, b"mine").await;
    t.net.publish_as(&t.other, t.doc, 1, b"an own device's");
    until("the own device's to merge", || t.engine.ingest_count() == 2).await;
}

/// A device of another account's that claims the author id a third account's
/// device writes under is the one refused, and the problem isn't pinned on
/// the device that does write there.
#[cfg(feature = "testing")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_claim_to_another_accounts_author_is_that_devices_problem_alone() {
    let t = two().await;
    t.engine.script(|_| Ok(IngestOutcome::NoChange));
    let (hostile, them) = common::hostile_then_honest();
    let honest = them.device();
    let squatter = hostile.device_writing_under(honest.author);
    t.me.service.set_other_accounts_for_testing(
        t.v.clone(),
        common::others([hostile.listing(&[&squatter]), them.listing(&[&honest])]),
    );
    t.net.publish_as(&honest, t.doc, 1, b"honest");
    until("the honest device's to merge", || {
        t.engine.ingest_count() == 1
    })
    .await;
    until("the squatter alone to be named", || {
        t.me.status(&t.v).problems
            == [SyncProblem::PeerCopyRefused {
                owner: squatter.id(),
                kind: RefusalKind::AuthorMismatch,
            }]
    })
    .await;
}

/// Two of an account's devices found unserved are asked for in turn: one
/// that is never served doesn't keep the other from being read once it is.
#[cfg(feature = "testing")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unserved_device_does_not_hold_up_its_accounts_others_for_good() {
    let t = two().await;
    t.engine.script(|_| Ok(IngestOutcome::NoChange));
    let them = Account::new();
    // Read by author where neither has waited longer: the gone one first.
    let mut devices = [them.device(), them.device()];
    devices.sort_by_key(|device| device.author);
    let [gone, back] = devices;
    t.net.withhold(b"gone's", true);
    t.net.withhold(b"back's", true);
    t.net.publish_as(&gone, t.doc, 1, b"gone's");
    t.net.publish_as(&back, t.doc, 1, b"back's");
    t.me.service.set_other_accounts_for_testing(
        t.v.clone(),
        common::others([them.listing(&[&gone, &back])]),
    );
    until("both to be found unserved", || {
        [&gone, &back].into_iter().all(|device| {
            has(
                &t.me.status(&t.v).problems,
                &SyncProblem::MergeFailed {
                    owner: device.id(),
                    reason: MergeFailure::NotServed,
                },
            )
        })
    })
    .await;
    t.net.withhold(b"back's", false);
    until("the one that is back to merge", || {
        t.engine.ingest_count() == 1
    })
    .await;
}

/// Tunables under which another account's turn that waits out a fetch earns a
/// rest of a second or so, and nothing is read again on the clock alone.
#[cfg(feature = "testing")]
fn short_rests() -> Tunables {
    Tunables {
        transport_call_timeout: Duration::from_millis(300),
        others_turn_free: Duration::from_millis(200),
        safety_tick: common::WAIT_LIMIT * 2,
        ..common::tunables()
    }
}

/// An account whose device kept a fetch waiting rests, and is read again when
/// the rest ends with nothing else to prompt it. The device isn't asked again
/// for longer, so the account's others are read meanwhile, and it is asked
/// again in the end.
#[cfg(feature = "testing")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_accounts_rest_ends_by_itself_and_its_hanging_device_waits_longer() {
    let t = two_tuned(short_rests()).await;
    t.engine.script(|_| Ok(IngestOutcome::NoChange));
    let them = Account::new();
    let (hanging, sound) = (them.device(), them.device());
    t.net.stall_fetches_by(hanging.author);
    t.net.publish_as(&hanging, t.doc, 1, b"never served");
    t.me.service.set_other_accounts_for_testing(
        t.v.clone(),
        common::others([them.listing(&[&hanging, &sound])]),
    );
    let unserved = SyncProblem::MergeFailed {
        owner: hanging.id(),
        reason: MergeFailure::NotServed,
    };
    until("the hanging device to be given up on", || {
        has(&t.me.status(&t.v).problems, &unserved)
    })
    .await;

    t.net
        .publish_as(&sound, t.doc, 1, b"while its account rests");
    t.rounds(3).await;
    assert_eq!(t.engine.ingest_count(), 0, "its account is resting");
    until("the rest to end and the copy to merge", || {
        t.engine.ingest_count() == 1
    })
    .await;

    t.net.publish_as(&sound, t.doc, 2, b"after the rest");
    until("the next to merge", || t.engine.ingest_count() == 2).await;
    assert_eq!(t.net.stalls_by(hanging.author), 1, "not asked again yet");
    until("the hanging device to be asked again", || {
        t.net.stalls_by(hanging.author) == 2
    })
    .await;
}

/// A device that was out of reach each time it was asked is asked again when
/// it connects, though that is while it is being asked, and not only once the
/// wait it had earned is over.
#[cfg(feature = "testing")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_device_that_comes_back_is_asked_again_before_its_wait_ends() {
    let tuned = short_rests();
    let asking = tuned.transport_call_timeout;
    let t = two_tuned(tuned).await;
    t.engine.script(|_| Ok(IngestOutcome::NoChange));
    let them = Account::new();
    let away = them.device();
    t.net.stall_fetches_by(away.author);
    t.net.publish_as(&away, t.doc, 1, b"written before it went");
    t.me.service
        .set_other_accounts_for_testing(t.v.clone(), common::others([them.listing(&[&away])]));
    until("it to be asked twice", || t.net.stalls_by(away.author) == 2).await;
    let asked_again = std::time::Instant::now();
    t.net.unstall_fetches_by(away.author);
    t.net.connects(NodeId(away.enrolment.endpoint_id()), t.doc);
    until("its copy to merge", || t.engine.ingest_count() == 1).await;
    // Four times its account's rest, after two in a row.
    let wait = asking * keys_sync::config::OTHERS_REST_FACTOR * 4;
    assert!(asked_again.elapsed() < wait, "it waited all the same");
}

/// An account whose copies are all served, but slowly, gets a turn of one
/// fetch's time and the rest of its copies in later rounds, so an own
/// device's copy is read in between.
#[cfg(feature = "testing")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_slow_accounts_turn_ends_and_goes_on_in_the_next_round() {
    const THEIR_DEVICES: usize = 6;
    let t = two_tuned(Tunables {
        derive_burst: 10,
        others_turn_free: common::WAIT_LIMIT,
        ..short_rests()
    })
    .await;
    let own_place = Arc::new(std::sync::OnceLock::new());
    let read = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let (place, count) = (Arc::clone(&own_place), Arc::clone(&read));
    t.engine.script(move |copy| {
        let before = count.fetch_add(1, Ordering::SeqCst);
        if copy == b"an own device's" {
            place.set(before).expect("read once");
        }
        Ok(IngestOutcome::NoChange)
    });
    let them = Account::new();
    let theirs: Vec<_> = (0..THEIR_DEVICES).map(|_| them.device()).collect();
    for (n, device) in theirs.iter().enumerate() {
        // Its head and its copy: two of them fill a turn.
        t.net
            .slow_fetches_by(device.author, Duration::from_millis(100));
        let copy = format!("theirs, device {n}");
        t.net.publish_as(device, t.doc, 1, copy.as_bytes());
    }
    t.me.service.set_other_accounts_for_testing(
        t.v.clone(),
        common::others([them.listing(&theirs.iter().collect::<Vec<_>>())]),
    );
    until("the first of theirs to merge", || {
        t.engine.ingest_count() >= 1
    })
    .await;
    t.net.publish_as(&t.other, t.doc, 1, b"an own device's");
    until("all to merge", || {
        t.engine.ingest_count() == THEIR_DEVICES + 1
    })
    .await;
    let own = *own_place.get().expect("read");
    assert!(own < THEIR_DEVICES, "read after all of theirs");
}

/// A device that moves from another account to this one is read as this
/// account's from then on: what the other account had used up isn't its.
#[cfg(feature = "testing")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_device_that_becomes_the_accounts_own_leaves_the_others_budget_behind() {
    let t = two().await;
    t.engine.script(|copy| {
        if copy == b"honest" {
            Ok(IngestOutcome::NoChange)
        } else {
            Err(IngestError::VaultKeyRefused)
        }
    });
    let them = Account::new();
    let burst = common::tunables().derive_burst as usize;
    let theirs: Vec<_> = (0..burst).map(|_| them.device()).collect();
    let moving = &theirs[0];
    t.me.service.set_other_accounts_for_testing(
        t.v.clone(),
        common::others([them.listing(&theirs.iter().collect::<Vec<_>>())]),
    );
    for device in &theirs {
        t.net.publish_as(device, t.doc, 1, b"garbage");
    }
    until("their budget to run dry", || {
        t.engine.ingest_count() == burst
    })
    .await;
    t.net.publish_as(moving, t.doc, 2, b"honest");
    let refused = SyncProblem::PeerCopyRefused {
        owner: moving.id(),
        kind: RefusalKind::Repeated,
    };
    until("its copy to be left unread", || {
        has(&t.me.status(&t.v).problems, &refused)
    })
    .await;

    // The other account lists it still: that is nothing now.
    let (_, own_devices) = t.account.listing(&[&t.me.device, &t.other, moving]);
    t.me.service.set_roster(own_devices);
    until("its copy to merge as an own device's", || {
        t.me.status(&t.v)
            .merged_copies
            .is_some_and(|merged| merged.contains(&(moving.id(), ContentHash::of(b"honest"))))
    })
    .await;
}
