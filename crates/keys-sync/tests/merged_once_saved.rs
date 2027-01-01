//! A peer's copy counts as merged only once the vault file holds the merge:
//! one lost before its save, with the engine's mirror, is made again, and
//! nothing was said on the strength of it meanwhile.

mod common;

use std::sync::Arc;
use std::sync::atomic::Ordering;

use common::{Account, Device, FakeEngine, FakeNet, Peer, SETTLE, until, vault, wanted};
use keys_sync::{
    ContentHash, DocId, FailureCode, IngestError, IngestOutcome, KdfBounds, KdfCostId, MergeStatus,
    PeerKdf, PeerKdfChange, RefusalKind, SyncHint, SyncProblem, VaultId,
};

/// The device under test, `b`, running a vault whose document three other
/// devices write to. None of those runs: what they published is all there is
/// of them, as with devices gone for good.
struct Rig {
    net: FakeNet,
    account: Account,
    b: Peer,
    others: Vec<Arc<Device>>,
    v: VaultId,
    doc: DocId,
}

/// Names `b` and `others` as the account's devices.
fn list(account: &Account, b: &Peer, others: &[Arc<Device>]) {
    let mut members: Vec<_> = others.iter().collect();
    members.push(&b.device);
    b.service.set_roster(account.roster(&members));
}

const OWN: &[u8] = b"b's own";

impl Rig {
    /// `b` made the document, so it may publish there from the start.
    async fn new() -> Self {
        let net = FakeNet::default();
        let account = Account::new();
        let db = account.device();
        let others: Vec<_> = (0..3).map(|_| account.device()).collect();
        let b = Peer::start(&net, &db);
        list(&account, &b, &others);
        b.service.set_desired(Vec::new()).await.expect("desired");
        let v = vault("v");
        b.files.set(&v, OWN);
        let first = b.unlock(&v).await;
        let doc = b.service.create_doc(v.clone()).await.expect("create");
        b.offers(doc, OWN).await;
        b.service.detach_engine(v.clone());
        // A round still running with it merges nothing the test publishes.
        first.closed.store(true, Ordering::SeqCst);
        Self {
            net,
            account,
            b,
            others,
            v,
            doc,
        }
    }

    /// Unlocks with an engine whose merges change its mirror and nothing
    /// else, until the test saves.
    async fn unlock_unsaved(&self) -> Arc<FakeEngine> {
        let engine = FakeEngine::new(&self.v, &self.b.files);
        engine.script(|_| Ok(IngestOutcome::Merged));
        self.b.attach(&self.v, &engine).await;
        engine
    }

    /// Waits for the core to record a merge nothing has saved yet: one whose
    /// round hasn't ended by the next unlock is dropped, and made again.
    async fn merge_awaits_its_save(&self) {
        until("the merge to wait for its save", || {
            self.b.status(&self.v).merged_copies.is_none()
        })
        .await;
    }

    /// Kills the app and starts it again: all that is left is what the core
    /// had written down.
    async fn kill(&mut self) {
        self.b.service.shutdown().await;
        self.b = self.b.relaunch();
        list(&self.account, &self.b, &self.others);
        self.b
            .service
            .set_desired(vec![wanted(&self.v, Some(self.doc))])
            .await
            .expect("desired");
        self.b.running(&self.v).await;
    }

    /// Runs a round that would read anything due.
    async fn another_round(&self) {
        let before = self.net.lists();
        self.b
            .service
            .hint(SyncHint::FileMayHaveChanged(self.v.clone()));
        until("another round", || self.net.lists() > before).await;
        tokio::time::sleep(SETTLE).await;
    }

    /// The copies `engine` was asked to merge.
    fn copies(engine: &FakeEngine) -> Vec<Vec<u8>> {
        common::lock(&engine.ingested)
            .iter()
            .map(|(_, copy)| copy.clone())
            .collect()
    }
}

/// The copy is merged again at the next unlock, though the device that wrote
/// it is gone: locked with the merge unsaved, and killed likewise.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_merge_never_saved_is_made_again() {
    let mut rig = Rig::new().await;
    rig.net.publish_as(&rig.others[0], rig.doc, 1, b"one");
    let unsaved = rig.unlock_unsaved().await;
    until("the merge", || unsaved.ingest_count() == 1).await;
    rig.merge_awaits_its_save().await;
    rig.b.service.detach_engine(rig.v.clone());

    let locked = rig.unlock_unsaved().await;
    until("the merge after a lock", || locked.ingest_count() == 1).await;
    tokio::time::sleep(SETTLE).await;

    rig.kill().await;
    let next = rig.b.unlock(&rig.v).await;
    until("the merge after a kill", || next.ingest_count() == 1).await;
    assert_eq!(rig.b.files.get(&rig.v).as_deref(), Some(&b"one"[..]));
}

/// A save as the vault locks, reported once the engine is detached, still
/// counts.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_save_after_the_detach_counts() {
    let rig = Rig::new().await;
    rig.net.publish_as(&rig.others[0], rig.doc, 1, b"one");
    let engine = rig.unlock_unsaved().await;
    until("the merge", || engine.ingest_count() == 1).await;
    rig.merge_awaits_its_save().await;
    rig.b.service.detach_engine(rig.v.clone());
    engine.save(b"b's own and one");
    tokio::time::sleep(SETTLE).await;

    let next = rig.unlock_unsaved().await;
    rig.another_round().await;
    assert_eq!(next.ingest_count(), 0);
}

/// After a clean save nothing is merged again at a launch, or at the ones
/// after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nothing_is_merged_again_at_a_launch_after_a_save() {
    let mut rig = Rig::new().await;
    for (i, other) in rig.others.iter().enumerate() {
        rig.net
            .publish_as(other, rig.doc, 1, format!("copy {i}").as_bytes());
    }
    let engine = rig.unlock_unsaved().await;
    until("every merge", || engine.ingest_count() == rig.others.len()).await;
    engine.save(b"all of them");
    // A kill before the round that merged them ends would have them made again.
    until("every copy to be held", || {
        let named = rig.b.status(&rig.v).merged_copies;
        named.is_some_and(|held| held.len() == rig.others.len())
    })
    .await;
    for _ in 0..2 {
        rig.kill().await;
        let next = rig.unlock_unsaved().await;
        rig.another_round().await;
        assert_eq!(next.ingest_count(), 0);
    }
}

/// While the save is slow to come, rounds go on without reading the copy
/// again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_copy_waiting_for_its_save_is_not_read_again() {
    let rig = Rig::new().await;
    rig.net.publish_as(&rig.others[0], rig.doc, 1, b"one");
    let engine = rig.unlock_unsaved().await;
    until("the merge", || engine.ingest_count() == 1).await;
    // Counted from the merge: a round still running with the engine
    // `Rig::new` detached may have fetched the copy for that one, and this
    // engine's merge then fetches it again.
    let fetched = rig.net.fetches_of(ContentHash::of(b"one")).len();
    for _ in 0..3 {
        rig.another_round().await;
    }
    assert_eq!(engine.ingest_count(), 1);
    assert_eq!(rig.net.fetches_of(ContentHash::of(b"one")).len(), fetched);
}

/// A copy an engine merged but never saved is merged again into the next
/// one attached, though the earlier engine's round fetched it as the vault
/// was locked: then it is read once more, for the merge, and no more.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_copy_merged_as_the_vault_locks_is_read_once_more_for_the_next_engine() {
    let rig = Rig::new().await;
    let first = rig.unlock_unsaved().await;
    first.hang_ingest.store(true, Ordering::SeqCst);
    rig.net.publish_as(&rig.others[0], rig.doc, 1, b"one");
    let one = ContentHash::of(b"one");
    until("its round to fetch the copy", || {
        rig.net.fetches_of(one).len() == 1
    })
    .await;
    rig.b.service.detach_engine(rig.v.clone());
    let next = rig.unlock_unsaved().await;
    first.hang_ingest.store(false, Ordering::SeqCst);
    until("the merge into the next", || next.ingest_count() == 1).await;
    for _ in 0..3 {
        rig.another_round().await;
    }
    assert_eq!((first.ingest_count(), next.ingest_count()), (1, 1));
    assert_eq!(rig.net.fetches_of(one).len(), 2);
}

/// While every save fails, another account's merged copy is neither fetched
/// nor opened again, and takes no more of that account's allowance: the rest
/// of it still buys that account's other merges, and this account's own
/// devices are read as ever.
#[cfg(feature = "testing")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_save_that_keeps_failing_costs_another_account_nothing_more() {
    let rig = Rig::new().await;
    let them = Account::new();
    let theirs = them.device();
    rig.b
        .service
        .set_other_accounts_for_testing(rig.v.clone(), common::others([them.listing(&[&theirs])]));
    let engine = rig.unlock_unsaved().await;
    rig.net.publish_as(&theirs, rig.doc, 1, b"theirs");
    until("theirs to merge", || engine.ingest_count() == 1).await;
    let burst = common::tunables().derive_burst as usize;
    let nothing_saved = keys_sync::MirrorPoint(0);
    for _ in 0..=burst {
        // The file the failed save left in place, vouched for again.
        engine.save_as_of(OWN, nothing_saved);
        rig.another_round().await;
    }
    assert_eq!(engine.ingest_count(), 1);
    assert_eq!(rig.net.fetches_of(ContentHash::of(b"theirs")).len(), 1);

    for sequence in 2..=burst {
        let copy = format!("theirs {sequence}");
        rig.net
            .publish_as(&theirs, rig.doc, sequence as u64, copy.as_bytes());
        until("their next to merge", || engine.ingest_count() == sequence).await;
    }
    rig.net.publish_as(&rig.others[0], rig.doc, 1, b"our own");
    until("our own to merge", || engine.ingest_count() == burst + 1).await;
}

/// A save holds the merges made before it began, and not one that landed
/// while it ran: only that one is made again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_merge_that_lands_during_a_save_waits_for_the_next() {
    let mut rig = Rig::new().await;
    rig.net.publish_as(&rig.others[0], rig.doc, 1, b"before");
    let engine = rig.unlock_unsaved().await;
    until("the first merge", || engine.ingest_count() == 1).await;
    let save_began = engine.changes();
    rig.net.publish_as(&rig.others[1], rig.doc, 1, b"during");
    until("the second merge", || engine.ingest_count() == 2).await;
    engine.save_as_of(b"b's own and before", save_began);
    // A kill before the round that merged it ends would have it made again.
    let before = ContentHash::of(b"before");
    until("the first copy to be held", || {
        let named = rig.b.status(&rig.v).merged_copies;
        named.is_some_and(|held| held.iter().any(|(_, copy)| *copy == before))
    })
    .await;
    let named = rig.b.status(&rig.v).merged_copies.unwrap_or_default();
    assert!(
        named
            .iter()
            .all(|(_, copy)| *copy != ContentHash::of(b"during")),
        "{named:?}"
    );

    rig.kill().await;
    let next = rig.unlock_unsaved().await;
    until("the lost merge", || next.ingest_count() == 1).await;
    rig.another_round().await;
    assert_eq!(Rig::copies(&next), [b"during".to_vec()]);
}

/// A merge that changes nothing over an unsaved one, from another device,
/// waits for the same save: the earlier merge is why.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_merge_that_changes_nothing_waits_for_the_change_before_it() {
    let mut rig = Rig::new().await;
    rig.net.publish_as(&rig.others[0], rig.doc, 1, b"one");
    let engine = rig.unlock_unsaved().await;
    until("the merge", || engine.ingest_count() == 1).await;
    engine.script(|_| Ok(IngestOutcome::NoChange));
    rig.net
        .publish_as(&rig.others[1], rig.doc, 1, b"one, passed on");
    until("the second", || engine.ingest_count() == 2).await;
    tokio::time::sleep(SETTLE).await;

    rig.kill().await;
    let next = rig.unlock_unsaved().await;
    until("both again", || next.ingest_count() == 2).await;
}

/// An older copy put back is refused after a kill as before it, down to the
/// last one saved; the lost one is taken.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_older_copy_put_back_is_refused_across_a_kill() {
    let mut rig = Rig::new().await;
    rig.net.publish_as(&rig.others[0], rig.doc, 2, b"saved");
    let engine = rig.unlock_unsaved().await;
    until("the merge", || engine.ingest_count() == 1).await;
    engine.save(b"b's own and saved");
    rig.net.publish_as(&rig.others[0], rig.doc, 3, b"lost");
    until("the second merge", || engine.ingest_count() == 2).await;
    tokio::time::sleep(SETTLE).await;
    rig.net.publish_as(&rig.others[0], rig.doc, 1, b"older");
    rig.another_round().await;
    assert_eq!(engine.ingest_count(), 2, "refused before the kill");

    rig.kill().await;
    let next = rig.unlock_unsaved().await;
    rig.another_round().await;
    assert_eq!(next.ingest_count(), 0, "refused after it");
    rig.net.publish_as(&rig.others[0], rig.doc, 3, b"lost");
    until("the lost copy", || next.ingest_count() == 1).await;
    assert_eq!(Rig::copies(&next), [b"lost".to_vec()]);
}

/// A copy whose merge was lost isn't named as one this device holds, however
/// much else it saves since: another device may drop its own on that word.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_copy_whose_merge_was_lost_is_not_named_as_held() {
    let rig = Rig::new().await;
    rig.net.publish_as(&rig.others[0], rig.doc, 1, b"one");
    let unsaved = rig.unlock_unsaved().await;
    until("the merge", || unsaved.ingest_count() == 1).await;
    rig.merge_awaits_its_save().await;
    rig.b.service.detach_engine(rig.v.clone());

    let next = FakeEngine::new(&rig.v, &rig.b.files);
    next.script(|_| Err(IngestError::Failed(FailureCode(1))));
    rig.b.attach(&rig.v, &next).await;
    next.edit();
    next.save(b"b's own, edited");
    rig.b.offers(rig.doc, b"b's own, edited").await;
    let named = rig.b.status(&rig.v).merged_copies.unwrap_or_default();
    assert!(named.is_empty(), "{named:?}");
}

/// A merge recorded late, once a save is reported, doesn't take the place of
/// a later one already recorded: what this device holds is the later copy.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_report_puts_no_older_copy_back() {
    let rig = Rig::new().await;
    rig.net.publish_as(&rig.others[0], rig.doc, 1, b"first");
    let engine = rig.unlock_unsaved().await;
    until("the first merge", || engine.ingest_count() == 1).await;
    tokio::time::sleep(SETTLE).await;
    engine.saved_unreported();
    engine.script(|_| Ok(IngestOutcome::NoChange));
    rig.net.publish_as(&rig.others[0], rig.doc, 2, b"second");
    until("the second merge", || engine.ingest_count() == 2).await;
    tokio::time::sleep(SETTLE).await;
    engine.edit();
    engine.save(b"all of it");
    until("the later copy to be held", || {
        rig.b.status(&rig.v).merged_copies
            == Some(vec![(rig.others[0].id(), ContentHash::of(b"second"))])
    })
    .await;
    tokio::time::sleep(SETTLE).await;
    assert_eq!(
        rig.b.status(&rig.v).merged_copies,
        Some(vec![(rig.others[0].id(), ContentHash::of(b"second"))])
    );
}

/// On another document, nothing merged from the one before is claimed, and a
/// merge still waiting there keeps no copy here from being read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn another_document_starts_with_nothing_merged() {
    let rig = Rig::new().await;
    let other = &rig.others[0];
    rig.net.publish_as(other, rig.doc, 5, b"saved");
    let engine = rig.unlock_unsaved().await;
    until("the merge", || engine.ingest_count() == 1).await;
    engine.save(b"b's own and saved");
    until("the copy to be held", || {
        rig.b
            .status(&rig.v)
            .merged_copies
            .is_some_and(|held| held.len() == 1)
    })
    .await;
    rig.net.publish_as(other, rig.doc, 6, b"waiting");
    until("the second merge", || engine.ingest_count() == 2).await;

    let doc = (rig.b.service.create_doc(rig.v.clone()).await).expect("another");
    assert_ne!(doc, rig.doc);
    rig.net.publish_as(other, doc, 1, b"on another");
    until("the copy there", || engine.ingest_count() == 3).await;
    let named = rig.b.status(&rig.v).merged_copies.unwrap_or_default();
    assert!(named.is_empty(), "{named:?}");
}

/// A vault file whose contents another app replaced may lack every copy
/// merged into the one before, so none is claimed, and each device's present
/// copy is merged again. An older one put back is still refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_replaced_file_is_claimed_to_hold_nothing() {
    let rig = Rig::new().await;
    rig.net.publish_as(&rig.others[0], rig.doc, 2, b"one");
    let engine = rig.unlock_unsaved().await;
    until("the merge", || engine.ingest_count() == 1).await;
    engine.save(b"b's own and one");
    until("the copy to be held", || {
        rig.b
            .status(&rig.v)
            .merged_copies
            .is_some_and(|held| held.len() == 1)
    })
    .await;

    // Twice over: how old a copy may be put back doesn't slip each time.
    engine.replace(b"an older backup");
    until("the merge again", || engine.ingest_count() == 2).await;
    tokio::time::sleep(SETTLE).await;
    engine.replace(b"an old backup");
    until("the merge once more", || engine.ingest_count() == 3).await;
    let named = rig.b.status(&rig.v).merged_copies.unwrap_or_default();
    assert!(named.is_empty(), "unsaved: {named:?}");
    rig.net.publish_as(&rig.others[0], rig.doc, 1, b"older");
    rig.another_round().await;
    assert_eq!(Rig::copies(&engine), [b"one"; 3]);
    engine.save(b"an old backup and one");
    until("the copy to be held again", || {
        rig.b
            .status(&rig.v)
            .merged_copies
            .is_some_and(|held| held.len() == 1)
    })
    .await;
}

/// A file met short of the mirror takes back what was claimed of the one
/// before, though the mirror still has it all and owes no save. A merge that
/// then changes nothing doesn't put the claim back: the next save does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_file_short_of_the_mirror_is_claimed_to_hold_nothing() {
    let rig = Rig::new().await;
    rig.net.publish_as(&rig.others[0], rig.doc, 1, b"one");
    let engine = rig.unlock_unsaved().await;
    until("the merge", || engine.ingest_count() == 1).await;
    engine.save(b"b's own and one");
    let held = || {
        let named = rig.b.status(&rig.v).merged_copies;
        named.map_or(0, |held| held.len())
    };
    until("the copy to be held", || held() == 1).await;

    engine.script(|_| Ok(IngestOutcome::NoChange));
    engine.meet_short(b"another app's");
    until("the merge again", || engine.ingest_count() == 2).await;
    rig.another_round().await;
    assert_eq!(held(), 0, "claimed of a file that may lack it");

    engine.save(b"b's own, one and another app's");
    until("the copy to be held again", || held() == 1).await;
}

/// The same where the file was replaced with no engine attached, as while
/// the vault was locked, even if the app was killed since.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_file_replaced_while_locked_is_claimed_to_hold_nothing() {
    let mut rig = Rig::new().await;
    rig.net.publish_as(&rig.others[0], rig.doc, 1, b"one");
    let engine = rig.unlock_unsaved().await;
    until("the merge", || engine.ingest_count() == 1).await;
    engine.save(b"b's own and one");
    until("the copy to be held", || rig.held() == 1).await;
    rig.b.service.detach_engine(rig.v.clone());
    rig.b.files.set(&rig.v, b"an old backup");

    let next = rig.unlock_unsaved().await;
    until("the merge again", || next.ingest_count() == 1).await;
    tokio::time::sleep(SETTLE).await;
    rig.kill().await;
    let after = rig.unlock_unsaved().await;
    until("the merge after a kill", || after.ingest_count() == 1).await;
}

/// A merge an earlier engine is still at when another is attached, on
/// another file, is made again: that file doesn't hold it, though the
/// earlier engine had nothing to save.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_merge_an_earlier_engine_ends_late_is_made_again() {
    let rig = Rig::new().await;
    let engine = rig.unlock_unsaved().await;
    engine.script(|_| Ok(IngestOutcome::NoChange));
    engine.hang_ingest.store(true, Ordering::SeqCst);
    rig.net.publish_as(&rig.others[0], rig.doc, 1, b"one");
    until("the merge to begin", || {
        rig.b.status(&rig.v).merge == MergeStatus::Merging
    })
    .await;
    rig.b.service.detach_engine(rig.v.clone());
    rig.b.files.set(&rig.v, b"an old backup");
    let next = FakeEngine::new(&rig.v, &rig.b.files);
    next.script(|_| Ok(IngestOutcome::NoChange));
    rig.b.attach(&rig.v, &next).await;
    engine.hang_ingest.store(false, Ordering::SeqCst);
    until("the earlier one to end", || engine.ingest_count() == 1).await;
    until("the merge again", || next.ingest_count() == 1).await;
}

/// A joined document is proved by a merge the vault file holds. One lost
/// before its save proves nothing, so the file that lacks it isn't
/// published.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_merge_never_saved_does_not_prove_a_joined_document() {
    let net = FakeNet::default();
    let account = Account::new();
    let (da, db) = (account.device(), account.device());
    let (a, b) = (Peer::start(&net, &da), Peer::start(&net, &db));
    let v = vault("v");
    a.files.set(&v, b"one");
    b.files.set(&v, OWN);
    for p in [&a, &b] {
        p.service.set_roster(account.roster(&[&da, &db]));
        p.service.set_desired(Vec::new()).await.expect("desired");
    }
    let _engine_a = a.unlock(&v).await;
    let doc = a.service.create_doc(v.clone()).await.expect("create");
    a.offers(doc, b"one").await;
    let ticket = a.service.share_ticket(v.clone()).await.expect("ticket");
    let unsaved = FakeEngine::new(&v, &b.files);
    unsaved.script(|_| Ok(IngestOutcome::Merged));
    b.attach(&v, &unsaved).await;
    b.service.join(v.clone(), ticket).await.expect("join");
    until("the merge", || unsaved.ingest_count() == 1).await;
    tokio::time::sleep(SETTLE).await;

    b.service.shutdown().await;
    let b = b.relaunch();
    b.service.set_roster(account.roster(&[&da, &db]));
    b.service
        .set_desired(vec![wanted(&v, Some(doc))])
        .await
        .expect("desired");
    b.running(&v).await;
    let relaunched = FakeEngine::new(&v, &b.files);
    relaunched.script(|_| Err(IngestError::Failed(FailureCode(1))));
    b.attach(&v, &relaunched).await;
    until("the merge to be tried", || relaunched.ingest_count() == 1).await;
    tokio::time::sleep(SETTLE).await;
    assert_eq!(net.entries_by(doc, db.author), 0);
}

// ---- a file replaced by one with weaker KDF settings ---------------------

/// Every copy demands stronger settings than the vault's file has.
fn stronger(_: &[u8]) -> Result<IngestOutcome, IngestError> {
    Err(IngestError::KdfChange(PeerKdf {
        proposed: "Argon2id".to_owned(),
        bounds: KdfBounds::Within {
            weakens: false,
            strengthens: true,
            exceeds_constrained: false,
        },
        cost: KdfCostId([0x5e; 32]),
    }))
}

impl Rig {
    /// A vault whose file held another device's copy, then was replaced
    /// while locked by one with weaker settings than that copy has.
    async fn weakened_while_locked() -> (Self, Arc<FakeEngine>) {
        let rig = Self::new().await;
        rig.net.publish_as(&rig.others[0], rig.doc, 1, b"one");
        let engine = rig.unlock_unsaved().await;
        until("the merge", || engine.ingest_count() == 1).await;
        engine.save(b"b's own and one");
        // Unlocked again before the round that merged it ends, it would be new
        // to the next engine, not read again.
        until("the copy to be held", || rig.held() == 1).await;
        rig.b.service.detach_engine(rig.v.clone());
        rig.b.files.set(&rig.v, b"the user's weaker settings");
        let engine = rig.unlock_stronger().await;
        (rig, engine)
    }

    async fn unlock_stronger(&self) -> Arc<FakeEngine> {
        let engine = FakeEngine::new(&self.v, &self.b.files);
        engine.script(stronger);
        self.b.attach(&self.v, &engine).await;
        engine
    }

    /// The question about the copy's settings, which waits for the user.
    async fn asked(&self) -> PeerKdfChange {
        until("the question", || {
            self.b.status(&self.v).kdf_changes.len() == 1
        })
        .await;
        let change = self.b.status(&self.v).kdf_changes[0].clone();
        assert!(!change.adopt_without_asking, "the user is asked");
        change
    }

    fn held(&self) -> usize {
        let held = self.b.status(&self.v).merged_copies;
        held.map_or(0, |held| held.len())
    }

    fn says_declined(&self) -> bool {
        let refused = SyncProblem::PeerCopyRefused {
            owner: self.others[0].id(),
            kind: RefusalKind::KdfDeclined,
        };
        self.b.status(&self.v).problems.contains(&refused)
    }
}

/// Answered yes: the copy merges, and counts once saved.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn settings_of_a_copy_read_again_are_taken_when_the_user_says_so() {
    let (rig, engine) = Rig::weakened_while_locked().await;
    let change = rig.asked().await;
    let adopted = (rig.b.service)
        .adopt_peer_kdf(
            rig.v.clone(),
            change.owner,
            change.hash,
            "/vaults/v.kdbx".into(),
            Some("/save-temp".into()),
        )
        .await;
    assert_eq!(adopted, Ok(IngestOutcome::Merged));
    engine.save(b"the stronger settings and one");
    until("the copy to be held", || rig.held() == 1).await;
    assert_eq!(rig.b.status(&rig.v).kdf_changes, []);
}

/// Answered no: the copy stays out, and the status says so for as long as it
/// does, across a restart, until a copy with settings that fit merges.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_copy_read_again_whose_settings_are_declined_is_named_as_left_out() {
    let (mut rig, engine) = Rig::weakened_while_locked().await;
    let change = rig.asked().await;
    let declined = (rig.b.service)
        .decline_peer_kdf(rig.v.clone(), change.owner, change.hash)
        .await;
    assert_eq!(declined, Ok(()));
    engine.save(b"an edit under the weaker settings");
    rig.another_round().await;
    assert!(rig.says_declined());
    assert_eq!(rig.held(), 0, "its copy isn't claimed");

    rig.kill().await;
    let engine = rig.unlock_stronger().await;
    until("the refusal after a restart", || rig.says_declined()).await;
    assert_eq!(rig.b.status(&rig.v).kdf_changes, [], "not asked again");
    assert_eq!(engine.adopt_calls.load(Ordering::SeqCst), 0);

    engine.script(|_| Ok(IngestOutcome::Merged));
    rig.net
        .publish_as(&rig.others[0], rig.doc, 2, b"one, weaker");
    until("the refusal to go", || !rig.says_declined()).await;
}

/// Never answered: nothing is adopted or claimed, whatever is saved
/// meanwhile, and a restart asks again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn settings_of_a_copy_read_again_wait_for_an_answer_across_a_restart() {
    let (mut rig, engine) = Rig::weakened_while_locked().await;
    let first = rig.asked().await;
    engine.save(b"an edit under the weaker settings");
    rig.another_round().await;
    assert_eq!(rig.asked().await.hash, first.hash);
    assert_eq!(rig.held(), 0, "its copy isn't claimed");
    assert_eq!(engine.adopt_calls.load(Ordering::SeqCst), 0);

    rig.kill().await;
    let engine = rig.unlock_stronger().await;
    assert_eq!(rig.asked().await.hash, first.hash);
    assert_eq!(rig.held(), 0);
    assert_eq!(engine.adopt_calls.load(Ordering::SeqCst), 0);
}

/// A new copy from the device is a change of its own: judged as ever.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_copy_after_the_file_was_replaced_is_judged_as_ever() {
    let (rig, _engine) = Rig::weakened_while_locked().await;
    let first = rig.asked().await;
    rig.net.publish_as(&rig.others[0], rig.doc, 2, b"two");
    until("the new copy's change", || {
        (rig.b.status(&rig.v).kdf_changes.iter())
            .any(|change| change.hash != first.hash && change.adopt_without_asking)
    })
    .await;
}
