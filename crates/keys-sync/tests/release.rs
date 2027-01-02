//! Letting a vault go, and the vault's standing, over the fake network:
//! a device tells the account it holds no copy before the vault is
//! removed, and a document the account signs at a vault's epoch may be
//! published to without a merge.

mod common;

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use common::index::{index_alone, once_read, password_agrees};
use common::{
    Account, Device, FakeNet, Pair, Peer, SETTLE, WAIT_LIMIT, config, devices_seen, enrol,
    fleet_key, pair, syncing, tunables, until, vault, wanted,
};
use keys_account::fleet::{FleetRecord, Holding, MemberState, Tombstone};
use keys_sync::{
    AccountPhase, AccountProblem, ContentHash, DocId, MergeStatus, NodeId, Phase, PublishStatus,
    Removal, VaultId, VerbError,
};

/// The account's id for the test vault.
const FLEET_VAULT: [u8; 16] = [7; 16];
/// Another vault's id in the account.
const OTHER_FLEET_VAULT: [u8; 16] = [8; 16];

/// What the client wants for `v`: synced on `doc`, named as the test
/// vault in the account.
fn named(v: &VaultId, doc: Option<DocId>) -> keys_sync::VaultSyncWanted {
    keys_sync::VaultSyncWanted {
        fleet_vault: Some(FLEET_VAULT),
        ..wanted(v, doc)
    }
}

/// The account signs `doc` as the test vault's at `epoch`, and both
/// devices read it.
async fn indexed(p: &Pair, doc: DocId, epoch: u64) {
    p.a.service
        .write_fleet(FleetRecord::VaultEpoch(p.account.vault_epoch(
            FLEET_VAULT,
            doc,
            epoch,
        )))
        .await
        .expect("epoch written");
    for peer in [&p.a, &p.b] {
        until("the fleet to index the vault", || {
            peer.service.account_status().read.is_some_and(|r| {
                r.view
                    .vaults
                    .iter()
                    .any(|v| v.vault_id == FLEET_VAULT && v.doc_id == doc.0 && v.epoch == epoch)
            })
        })
        .await;
    }
}

/// What `peer`'s fleet read says `device` holds of the test vault.
fn state_of(peer: &Peer, device: &Device) -> Option<MemberState> {
    let read = peer.service.account_status().read?;
    let vault = read
        .view
        .vaults
        .iter()
        .find(|v| v.vault_id == FLEET_VAULT)?;
    vault
        .holdings
        .iter()
        .find(|(holder, _)| *holder == device.fleet_id())
        .map(|(_, holding)| {
            if holding.released {
                MemberState::Released
            } else if holding.has_secrets {
                MemberState::Ready
            } else {
                MemberState::NeedsUnlock
            }
        })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_release_is_heard_before_the_vault_goes() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let doc = syncing(&p, &v, Some(FLEET_VAULT)).await;
    indexed(&p, doc, 1).await;

    assert_eq!(
        once_read(|| p.a.service.release_and_remove(v.clone())).await,
        Ok(Removal::Done)
    );
    // b holds the release: it said so when asked, which is what let a go on.
    until("b to read a's release", || {
        state_of(&p.b, &p.da) == Some(MemberState::Released)
    })
    .await;
    // And a removed the vault: no status, its document gone from its node.
    assert_eq!(p.a.status(&v).phase, Phase::Off);
    let node = p.a.node().expect("node");
    assert!(!net.in_store(node, doc));
    // b syncs on, and the release names the vault's epoch and document.
    let read = p.b.service.account_status().read.expect("read");
    let vault = read
        .view
        .vaults
        .iter()
        .find(|v| v.vault_id == FLEET_VAULT)
        .expect("vault");
    let (_, release) = vault
        .holdings
        .iter()
        .find(|(holder, _)| *holder == p.da.fleet_id())
        .expect("a's holding");
    assert_eq!((release.epoch, release.doc_id), (1, doc.0));
    assert!(!release.has_secrets && release.own_head.is_none() && release.peer_heads.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_vault_just_indexed_here_can_be_let_go() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let doc = syncing(&p, &v, None).await;
    assert_eq!(
        once_read(|| p.a.service.release_and_remove(v.clone())).await,
        Err(VerbError::NotInFleet),
        "before it is indexed"
    );
    // No read finishes from here on, so the latest one stays from before
    // the vault was indexed.
    p.a.faults().hang_list_all.store(true, Ordering::SeqCst);
    index_alone(&p, &v, doc).await;
    // That is a read to wait for, not a vault the account doesn't index,
    // which would tell the client to remove it without a word to the others.
    assert_eq!(
        p.a.service.release_and_remove(v.clone()).await,
        Err(VerbError::FleetUnread)
    );
    p.a.faults().hang_list_all.store(false, Ordering::SeqCst);
    assert_eq!(
        once_read(|| p.a.service.release_and_remove(v.clone())).await,
        Ok(Removal::Done)
    );
}

/// A node lost once a vault is let go: the vault stays gone and its
/// release stands, and the account syncs on over the node bound next.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_lost_as_a_vault_is_let_go_leaves_it_let_go() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let doc = syncing(&p, &v, Some(FLEET_VAULT)).await;
    indexed(&p, doc, 1).await;
    assert_eq!(
        once_read(|| p.a.service.release_and_remove(v.clone())).await,
        Ok(Removal::Done)
    );
    net.lose(p.a.node().expect("node"));
    until("a rebind", || p.a.binds.load(Ordering::SeqCst) == 2).await;
    until("the account to open again", || {
        p.a.service.account_status().phase == AccountPhase::Open
    })
    .await;
    assert_eq!(p.a.status(&v).phase, Phase::Off);
    assert!(!net.in_store(p.a.node().expect("node"), doc));
    until("b to read a's release", || {
        state_of(&p.b, &p.da) == Some(MemberState::Released)
    })
    .await;
    // What a writes to the account now reaches b.
    indexed(&p, net.new_doc(), 2).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_vault_whose_sync_is_switched_off_can_still_be_let_go() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let doc = syncing(&p, &v, Some(FLEET_VAULT)).await;
    indexed(&p, doc, 1).await;
    let switched_off = keys_sync::VaultSyncWanted {
        enabled: false,
        ..named(&v, Some(doc))
    };
    p.a.service
        .set_desired(vec![switched_off])
        .await
        .expect("desired");
    assert_eq!(
        once_read(|| p.a.service.release_and_remove(v.clone())).await,
        Ok(Removal::Done)
    );
    until("b to read a's release", || {
        state_of(&p.b, &p.da) == Some(MemberState::Released)
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nothing_is_removed_until_another_device_holds_the_release() {
    let net = FakeNet::default();
    let mut tuned = tunables();
    tuned.release_seen_deadline = Duration::from_millis(400);
    let p = pair(&net, tuned).await;
    let v = vault("v");
    let doc = syncing(&p, &v, Some(FLEET_VAULT)).await;
    indexed(&p, doc, 1).await;

    // b is gone: nobody can say it holds the release.
    p.b.service.shutdown().await;
    assert_eq!(
        once_read(|| p.a.service.release_and_remove(v.clone())).await,
        Err(VerbError::ReleaseUnseen)
    );
    // The vault syncs on.
    let node = p.a.node().expect("node");
    assert!(net.is_open(node, doc));
    assert!(matches!(p.a.status(&v).phase, Phase::Running { .. }));
}

/// The only two holders let the vault go at once: one that was answered
/// waits for a whole read begun after that, which shows the other let go
/// too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_release_finishes_only_on_a_read_begun_after_it_was_heard() {
    let net = FakeNet::default();
    let mut tuned = tunables();
    tuned.release_seen_deadline = WAIT_LIMIT;
    let p = pair(&net, tuned).await;
    let v = vault("v");
    let doc = syncing(&p, &v, Some(FLEET_VAULT)).await;
    indexed(&p, doc, 1).await;
    // b hears of a's release only once told below that it holds it.
    net.stall_fetches_by(p.da.author);

    let before = net.hashes_by(p.fleet, p.da.author);
    let a = Arc::new(p.a);
    let asking = {
        let a = Arc::clone(&a);
        let v = v.clone();
        tokio::spawn(async move { once_read(|| a.service.release_and_remove(v.clone())).await })
    };
    until("a's switch-off and release to be written", || {
        let written = net.hashes_by(p.fleet, p.da.author);
        written.iter().filter(|h| !before.contains(h)).count() >= 2
    })
    .await;
    // No read of a's finishes from here on, and then b answers it.
    a.faults().hang_list_all.store(true, Ordering::SeqCst);
    let b_endpoint = NodeId(p.db.enrolment.endpoint_id());
    for hash in net.hashes_by(p.fleet, p.da.author) {
        net.mark_held(b_endpoint, hash);
    }
    // b lets it go too, and a's next reads list that without its content.
    net.stall_fetches_by(p.db.author);
    let before = net.hashes_by(p.fleet, p.db.author);
    let b = Arc::new(p.b);
    let letting_go = {
        let b = Arc::clone(&b);
        tokio::spawn(async move { once_read(|| b.service.release_and_remove(v.clone())).await })
    };
    until("b's switch-off and release to be written", || {
        let written = net.hashes_by(p.fleet, p.db.author);
        written.iter().filter(|h| !before.contains(h)).count() >= 2
    })
    .await;
    tokio::time::sleep(SETTLE).await;
    assert!(!asking.is_finished(), "a has read nothing since b answered");

    a.faults().hang_list_all.store(false, Ordering::SeqCst);
    until("a to read, but not all", || {
        let status = a.service.account_status();
        status.problems.contains(&AccountProblem::Incomplete)
    })
    .await;
    tokio::time::sleep(SETTLE).await;
    assert!(!asking.is_finished(), "a's read missed b's release");
    assert!(net.is_open(a.node().expect("node"), doc));

    net.unstall_fetches_by(p.db.author);
    assert_eq!(asking.await.expect("joined"), Ok(Removal::Done));
    assert_eq!(state_of(&a, &p.db), Some(MemberState::Released));
    // b holds a's release, so it knows too by the time it finishes.
    assert_eq!(letting_go.await.expect("joined"), Ok(Removal::Done));
    assert_eq!(state_of(&b, &p.da), Some(MemberState::Released));
}

/// A device that answered, and turns out by the next read to have been
/// removed, doesn't count.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removed_devices_answer_lets_nothing_go() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let doc = syncing(&p, &v, Some(FLEET_VAULT)).await;
    indexed(&p, doc, 1).await;
    net.stall_fetches_by(p.da.author);

    let before = net.hashes_by(p.fleet, p.da.author);
    let asking = once_read(|| p.a.service.release_and_remove(v.clone()));
    let removed_meanwhile = async {
        until("a's switch-off and release to be written", || {
            let written = net.hashes_by(p.fleet, p.da.author);
            written.iter().filter(|h| !before.contains(h)).count() >= 2
        })
        .await;
        p.a.faults().hang_list_all.store(true, Ordering::SeqCst);
        let b_endpoint = NodeId(p.db.enrolment.endpoint_id());
        for hash in net.hashes_by(p.fleet, p.da.author) {
            net.mark_held(b_endpoint, hash);
        }
        tokio::time::sleep(SETTLE).await;
        p.a.service
            .write_fleet(FleetRecord::Tombstone(Tombstone::sign(
                &p.account.keys(),
                &p.db.fleet_id(),
            )))
            .await
            .expect("b removed");
        p.a.faults().hang_list_all.store(false, Ordering::SeqCst);
    };
    // Well before the release's own deadline, so it is that read's doing.
    let (let_go, ()) = tokio::time::timeout(WAIT_LIMIT, async {
        tokio::join!(asking, removed_meanwhile)
    })
    .await
    .expect("refused by the read that shows b removed");
    assert_eq!(let_go, Err(VerbError::ReleaseUnseen));
    assert!(net.is_open(p.a.node().expect("node"), doc));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_another_current_device_holding_the_release_counts() {
    let net = FakeNet::default();
    let mut tuned = tunables();
    tuned.release_seen_deadline = Duration::from_millis(600);
    let p = pair(&net, tuned).await;
    let v = vault("v");
    let doc = syncing(&p, &v, Some(FLEET_VAULT)).await;
    indexed(&p, doc, 1).await;
    // b is up, so a can ask it, but fetches nothing a writes from now on.
    net.stall_fetches_by(p.da.author);

    let before = net.hashes_by(p.fleet, p.da.author);
    let a = Arc::new(p.a);
    let asking = {
        let a = Arc::clone(&a);
        let v = v.clone();
        tokio::spawn(async move { once_read(|| a.service.release_and_remove(v.clone())).await })
    };
    // A stranger and a itself holding it, and b holding other content: none
    // of them is another current device holding the release. Marked for as
    // long as a waits, whenever the release lands.
    let stranger = NodeId([9; 32]);
    let own = NodeId(p.da.enrolment.endpoint_id());
    let b_endpoint = NodeId(p.db.enrolment.endpoint_id());
    net.mark_held(b_endpoint, ContentHash::of(b"something else"));
    // Each of a's writes waits for its state to reach the disk first, so
    // the wait runs from the latest one.
    let mut marked = Vec::new();
    let mut deadline = tokio::time::Instant::now() + WAIT_LIMIT;
    while !asking.is_finished() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for the release to give up"
        );
        for author_hash in net.hashes_by(p.fleet, p.da.author) {
            if !marked.contains(&author_hash) {
                net.mark_held(stranger, author_hash);
                net.mark_held(own, author_hash);
                marked.push(author_hash);
                deadline = tokio::time::Instant::now() + WAIT_LIMIT;
            }
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(asking.await.expect("joined"), Err(VerbError::ReleaseUnseen));
    // a writes the switch-off and then the release before it asks anyone
    // to hold it, and gave up only after asking for the whole deadline, so
    // both were marked held while it waited.
    let held_while_waiting = net
        .hashes_by(p.fleet, p.da.author)
        .into_iter()
        .filter(|hash| !before.contains(hash) && marked.contains(hash))
        .count();
    assert!(
        held_while_waiting >= 2,
        "others held the switch-off and the release while it waited"
    );
    let node = a.node().expect("node");
    assert!(net.is_open(node, doc));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn holding_an_earlier_release_doesnt_count() {
    let net = FakeNet::default();
    let mut tuned = tunables();
    tuned.release_seen_deadline = Duration::from_millis(400);
    let p = pair(&net, tuned).await;
    let v = vault("v");
    let doc = syncing(&p, &v, Some(FLEET_VAULT)).await;
    indexed(&p, doc, 1).await;
    net.stall_fetches_by(p.da.author);
    assert_eq!(
        once_read(|| p.a.service.release_and_remove(v.clone())).await,
        Err(VerbError::ReleaseUnseen)
    );

    // b holding what a wrote up to the first release, the release among
    // it, says nothing about the second.
    let b_endpoint = NodeId(p.db.enrolment.endpoint_id());
    for hash in net.hashes_by(p.fleet, p.da.author) {
        net.mark_held(b_endpoint, hash);
    }
    assert_eq!(
        once_read(|| p.a.service.release_and_remove(v.clone())).await,
        Err(VerbError::ReleaseUnseen)
    );
    assert!(net.is_open(p.a.node().expect("node"), doc));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_waiting_release_keeps_its_place_until_its_account_goes() {
    let net = FakeNet::default();
    let mut tuned = tunables();
    tuned.release_seen_deadline = Duration::from_secs(5);
    let p = pair(&net, tuned).await;
    let v = vault("v");
    let doc = syncing(&p, &v, Some(FLEET_VAULT)).await;
    indexed(&p, doc, 1).await;
    p.b.service.shutdown().await;

    let before = net.entries_by(p.fleet, p.da.author);
    let a = Arc::new(p.a);
    let asking = {
        let a = Arc::clone(&a);
        let v = v.clone();
        tokio::spawn(async move { once_read(|| a.service.release_and_remove(v.clone())).await })
    };
    until("the release to be written", || {
        net.entries_by(p.fleet, p.da.author) > before
    })
    .await;
    // A holding of the vault would take the release's place in the fleet.
    let holding = FleetRecord::Holding(Holding {
        vault_id: FLEET_VAULT,
        epoch: 1,
        doc_id: doc.0,
        has_secrets: false,
        own_head: None,
        peer_heads: Vec::new(),
        released: false,
    });
    assert_eq!(
        a.service.write_fleet(holding).await,
        Err(VerbError::ReleaseInFlight)
    );
    // Naming no account leaves the account the release was written to.
    a.service.set_account(None).await.expect("no account");
    assert_eq!(asking.await.expect("joined"), Err(VerbError::Superseded));
    assert!(net.is_open(a.node().expect("node"), doc));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_caller_that_stops_waiting_keeps_the_vault() {
    let net = FakeNet::default();
    let mut tuned = tunables();
    tuned.release_seen_deadline = Duration::from_secs(5);
    let p = pair(&net, tuned).await;
    let v = vault("v");
    let doc = syncing(&p, &v, Some(FLEET_VAULT)).await;
    indexed(&p, doc, 1).await;
    net.stall_fetches_by(p.da.author);

    let before = net.hashes_by(p.fleet, p.da.author);
    let a = Arc::new(p.a);
    let asking = {
        let a = Arc::clone(&a);
        let v = v.clone();
        tokio::spawn(async move { once_read(|| a.service.release_and_remove(v.clone())).await })
    };
    until("the release to be written", || {
        net.hashes_by(p.fleet, p.da.author)
            .iter()
            .any(|h| !before.contains(h))
    })
    .await;
    asking.abort();
    let _ = asking.await;
    // The release no longer holds its place: the fresh holding the client
    // writes to say it still has the vault is taken at once.
    let holding = FleetRecord::Holding(Holding {
        vault_id: FLEET_VAULT,
        epoch: 1,
        doc_id: doc.0,
        has_secrets: false,
        own_head: None,
        peer_heads: Vec::new(),
        released: false,
    });
    assert_eq!(a.service.write_fleet(holding).await, Ok(()));
    // b holds the release only once nobody is waiting on it.
    let b_endpoint = NodeId(p.db.enrolment.endpoint_id());
    for hash in net.hashes_by(p.fleet, p.da.author) {
        net.mark_held(b_endpoint, hash);
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(net.is_open(a.node().expect("node"), doc));
    assert!(matches!(a.status(&v).phase, Phase::Running { .. }));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_vault_the_fleet_doesnt_index_or_a_lone_device_is_refused() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let doc = syncing(&p, &v, Some(FLEET_VAULT)).await;
    // No epoch names its document: remove is the verb.
    assert_eq!(
        once_read(|| p.a.service.release_and_remove(v.clone())).await,
        Err(VerbError::NotInFleet)
    );
    // Nor does one on this document when the client names the vault by
    // another id in the account.
    p.a.service
        .write_fleet(FleetRecord::VaultEpoch(p.account.vault_epoch(
            OTHER_FLEET_VAULT,
            doc,
            1,
        )))
        .await
        .expect("epoch written");
    until("a to read the other vault's epoch", || {
        p.a.service.account_status().read.is_some_and(|r| {
            r.view
                .vaults
                .iter()
                .any(|v| v.vault_id == OTHER_FLEET_VAULT)
        })
    })
    .await;
    assert_eq!(
        once_read(|| p.a.service.release_and_remove(v.clone())).await,
        Err(VerbError::NotInFleet)
    );
    // The account indexing the vault on another document hasn't dropped it,
    // even where nothing says it moved from this one.
    indexed(&p, net.new_doc(), 1).await;
    assert_eq!(
        once_read(|| p.a.service.release_and_remove(v.clone())).await,
        Err(VerbError::MovedOn)
    );
    // Not in the client's list: no document to release.
    assert_eq!(
        once_read(|| p.a.service.release_and_remove(vault("w"))).await,
        Err(VerbError::NoDoc)
    );
    assert!(net.is_open(p.a.node().expect("node"), doc));

    // A device alone in its account has no one to tell.
    let lone = Account::new();
    let dl = lone.device();
    let l = Peer::start(&net, &dl);
    l.service.set_desired(Vec::new()).await.expect("desired");
    let key = fleet_key();
    let fleet = l.service.create_fleet().await.expect("fleet");
    l.service
        .set_account(Some(config(&lone, &key, fleet)))
        .await
        .expect("account");
    enrol(&l, &dl).await;
    devices_seen(&l, 1).await;
    let lv = vault("lv");
    l.files.set(&lv, b"lone");
    let _engine = l.unlock(&lv).await;
    let ldoc = l.service.create_doc(lv.clone()).await.expect("create");
    l.service
        .set_desired(vec![named(&lv, Some(ldoc))])
        .await
        .expect("desired");
    l.service
        .write_fleet(FleetRecord::VaultEpoch(lone.vault_epoch(
            FLEET_VAULT,
            ldoc,
            1,
        )))
        .await
        .expect("epoch");
    until("the fleet to index the vault", || {
        l.service
            .account_status()
            .read
            .is_some_and(|r| !r.view.vaults.is_empty())
    })
    .await;
    assert_eq!(
        once_read(|| l.service.release_and_remove(lv.clone())).await,
        Err(VerbError::NoOtherDevice)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removal_meanwhile_supersedes_a_release() {
    let net = FakeNet::default();
    let mut tuned = tunables();
    tuned.release_seen_deadline = Duration::from_secs(5);
    let p = pair(&net, tuned).await;
    let v = vault("v");
    let doc = syncing(&p, &v, Some(FLEET_VAULT)).await;
    indexed(&p, doc, 1).await;
    p.b.service.shutdown().await;

    let before = net.entries_by(p.fleet, p.da.author);
    let a = Arc::new(p.a);
    let asking = {
        let a = Arc::clone(&a);
        let v = v.clone();
        tokio::spawn(async move { once_read(|| a.service.release_and_remove(v.clone())).await })
    };
    until("the release to be written", || {
        net.entries_by(p.fleet, p.da.author) > before
    })
    .await;
    assert_eq!(
        once_read(|| a.service.release_and_remove(v.clone())).await,
        Err(VerbError::ReleaseInFlight)
    );
    assert_eq!(a.service.remove(v.clone()).await, Ok(Removal::Done));
    assert_eq!(asking.await.expect("joined"), Err(VerbError::Superseded));
}

/// A document this device joined publishes nothing before a merge (S2),
/// unless the account signs it as a vault's at its current epoch; once the
/// epoch moves to another document, it waits again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_document_the_account_signs_may_be_published_to() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    // A document a holds that it hasn't proved, as at a switch with the
    // document learned from elsewhere; b, locked, never publishes to it.
    let doc = net.new_doc();
    let node = p.a.service.node().await.expect("node");
    net.store(keys_sync::Transport::node_id(&*node), doc);
    p.a.files.set(&v, b"a's");
    let _engine = p.a.unlock(&v).await;
    let unnamed = keys_sync::VaultSyncWanted {
        fleet_vault: None,
        ..named(&v, Some(doc))
    };
    p.a.service
        .set_desired(vec![unnamed])
        .await
        .expect("desired");
    until("the vault to wait for a merge", || {
        p.a.status(&v).publish == PublishStatus::AwaitingFirstMerge
    })
    .await;

    // The account's word counts only for the vault the client names by
    // its id in the account: not for a vault it names by none, nor by
    // another vault's, which the account doesn't index.
    indexed(&p, doc, 1).await;
    for (misnamed, publish) in [
        (None, PublishStatus::AwaitingFirstMerge),
        (Some(OTHER_FLEET_VAULT), PublishStatus::NotIndexed),
    ] {
        p.a.service
            .set_desired(vec![keys_sync::VaultSyncWanted {
                fleet_vault: misnamed,
                ..named(&v, Some(doc))
            }])
            .await
            .expect("desired");
        tokio::time::sleep(SETTLE).await;
        assert_eq!(p.a.status(&v).publish, publish);
    }

    // Named as the account's vault, a publishes on the account's word.
    p.a.service
        .set_desired(vec![named(&v, Some(doc))])
        .await
        .expect("desired");
    password_agrees(&p.a, &v).await;
    p.a.offers(doc, b"a's").await;
    until("a to be current", || {
        p.a.status(&v).publish == PublishStatus::Current
    })
    .await;

    // The epoch moves on to another document: a publishes here no more.
    indexed(&p, net.new_doc(), 2).await;
    until("a to see the vault moved on", || {
        p.a.status(&v).publish == PublishStatus::MovedOn
    })
    .await;
}

/// Once the account indexes a vault on another document, as a re-key that
/// leaves a removed device out does, a device publishes nothing more to the
/// old one, though it merged there: the removed device may still read it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_vault_indexed_on_another_document_publishes_no_more_to_the_old_one() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let doc = syncing(&p, &v, Some(FLEET_VAULT)).await;
    indexed(&p, doc, 1).await;
    let (engine_a, _engine_b) = (p.a.unlock(&v).await, p.b.unlock(&v).await);
    password_agrees(&p.a, &v).await;
    engine_a.save(b"before");
    p.a.offers(doc, b"before").await;

    indexed(&p, net.new_doc(), 2).await;
    for peer in [&p.a, &p.b] {
        until("each to see the vault moved on", || {
            peer.status(&v).publish == PublishStatus::MovedOn
        })
        .await;
    }
    engine_a.save(b"after");
    tokio::time::sleep(SETTLE).await;
    assert!(!net.offers(doc, p.da.author, b"after"));
    assert_eq!(p.a.status(&v).publish, PublishStatus::MovedOn);
}

/// A vault the client names by an id the account's complete read doesn't
/// index publishes nothing and shares no ticket; once the account indexes
/// the id, it publishes again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_vault_named_by_an_id_the_account_doesnt_index_publishes_nothing() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let doc = syncing(&p, &v, Some(FLEET_VAULT)).await;
    for peer in [&p.a, &p.b] {
        until("the vault not indexed", || {
            peer.status(&v).publish == PublishStatus::NotIndexed
        })
        .await;
        assert_eq!(
            peer.service.share_ticket(v.clone()).await.map(|_| ()),
            Err(VerbError::NotInFleet)
        );
    }
    let engine_a = p.a.unlock(&v).await;
    engine_a.save(b"before it was indexed");
    tokio::time::sleep(SETTLE).await;
    assert!(!net.offers(doc, p.da.author, b"before it was indexed"));

    indexed(&p, doc, 1).await;
    password_agrees(&p.a, &v).await;
    p.a.offers(doc, b"before it was indexed").await;
    assert!(p.a.service.share_ticket(v.clone()).await.is_ok());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn status_says_what_this_device_has_merged_from_each_device() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let doc = syncing(&p, &v, Some(FLEET_VAULT)).await;
    indexed(&p, doc, 1).await;
    let copy = ContentHash::of(b"one");
    until("a to report its own copy", || {
        p.a.status(&v).own_copy == Some(copy)
    })
    .await;
    until("b to report a's copy", || {
        p.b.status(&v).merged_copies == Some(vec![(p.da.id(), copy)])
    })
    .await;

    // After a relaunch b claims what it merged before once it is unlocked:
    // the merge counted only because its file held it, and the file is the
    // same. Then a's next copy, once merged.
    p.b.service.shutdown().await;
    let b = p.b.relaunch();
    b.service
        .set_account(Some(config(&p.account, &p.key, p.fleet)))
        .await
        .expect("account");
    b.service
        .set_desired(vec![named(&v, Some(doc))])
        .await
        .expect("desired");
    let engine_b = b.unlock(&v).await;
    until("b to run again", || {
        matches!(b.status(&v).phase, Phase::Running { .. })
    })
    .await;
    until("b to report a's copy again", || {
        b.status(&v).merged_copies == Some(vec![(p.da.id(), copy)])
    })
    .await;
    assert_eq!(engine_b.ingest_count(), 0, "without merging it again");
    // a's next copy is saved once a has merged what b's relaunch offered.
    until("a to settle", || {
        let a = p.a.status(&v);
        a.merge == MergeStatus::UpToDate && a.merged_copies.is_some()
    })
    .await;
    let engine_a = p.a.unlock(&v).await;
    password_agrees(&p.a, &v).await;
    engine_a.save(b"two");
    p.a.offers(doc, b"two").await;
    until("b to merge a's next copy", || engine_b.ingest_count() == 1).await;
    until("b to report a's next copy", || {
        b.status(&v).merged_copies == Some(vec![(p.da.id(), ContentHash::of(b"two"))])
    })
    .await;
}
