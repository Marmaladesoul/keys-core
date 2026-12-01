//! Letting a vault go, and the vault's standing, over the fake network:
//! a device tells the account it holds no copy before the vault is
//! removed, and a document the account signs at a vault's epoch may be
//! published to without a merge.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{
    Account, Device, FakeNet, Peer, config, devices_seen, enrol, fleet_key, tunables, until, vault,
    wanted,
};
use keys_account::fleet::{FleetRecord, Holding, MemberState};
use keys_sync::{ContentHash, DocId, NodeId, Phase, PublishStatus, Removal, VaultId, VerbError};

/// The account's id for the test vault.
const FLEET_VAULT: [u8; 16] = [7; 16];

/// Two devices of one account, both reading its fleet document.
struct Pair {
    account: Account,
    key: Arc<keys_pairing::FleetKey>,
    fleet: DocId,
    da: Arc<Device>,
    db: Arc<Device>,
    a: Peer,
    b: Peer,
}

async fn pair(net: &FakeNet, tuned: keys_sync::Tunables) -> Pair {
    let account = Account::new();
    let (da, db) = (account.device(), account.device());
    let a = Peer::start_tuned(net, &da, tuned.clone());
    let b = Peer::start_tuned(net, &db, tuned);
    for p in [&a, &b] {
        p.service.set_desired(Vec::new()).await.expect("desired");
    }
    let key = fleet_key();
    let fleet = a.service.create_fleet().await.expect("fleet");
    a.service
        .set_account(Some(config(&account, &key, fleet)))
        .await
        .expect("account");
    enrol(&a, &da).await;
    let ticket = a.service.share_fleet().await.expect("ticket");
    assert_eq!(b.service.join_fleet(ticket).await, Ok(fleet));
    b.service
        .set_account(Some(config(&account, &key, fleet)))
        .await
        .expect("account");
    enrol(&b, &db).await;
    devices_seen(&a, 2).await;
    devices_seen(&b, 2).await;
    Pair {
        account,
        key,
        fleet,
        da,
        db,
        a,
        b,
    }
}

/// `v` syncing between both devices on a document a created, each told so
/// by its client.
async fn syncing(p: &Pair, v: &VaultId) -> DocId {
    p.a.files.set(v, b"one");
    let _engine = p.a.unlock(v).await;
    let doc = p.a.service.create_doc(v.clone()).await.expect("create");
    p.a.service
        .set_desired(vec![wanted(v, Some(doc))])
        .await
        .expect("desired");
    p.a.offers(doc, b"one").await;
    let ticket = p.a.service.share_ticket(v.clone()).await.expect("ticket");
    p.b.files.set(v, b"one");
    let engine_b = p.b.unlock(v).await;
    p.b.service.join(v.clone(), ticket).await.expect("join");
    p.b.service
        .set_desired(vec![wanted(v, Some(doc))])
        .await
        .expect("desired");
    until("b to merge a's copy", || engine_b.ingest_count() == 1).await;
    doc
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
        .find(|(holder, _)| *holder == device.id().0)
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
    let doc = syncing(&p, &v).await;
    indexed(&p, doc, 1).await;

    assert_eq!(
        p.a.service.release_and_remove(v.clone()).await,
        Ok(Removal::Done)
    );
    // b holds the release: it fetched it, which is what let a go on.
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
        .find(|(holder, _)| *holder == p.da.id().0)
        .expect("a's holding");
    assert_eq!((release.epoch, release.doc_id), (1, doc.0));
    assert!(!release.has_secrets && release.own_head.is_none() && release.peer_heads.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nothing_is_removed_until_another_device_fetches_the_release() {
    let net = FakeNet::default();
    let mut tuned = tunables();
    tuned.release_seen_deadline = Duration::from_millis(400);
    let p = pair(&net, tuned).await;
    let v = vault("v");
    let doc = syncing(&p, &v).await;
    indexed(&p, doc, 1).await;

    // b is gone: nobody fetches the release.
    p.b.service.shutdown().await;
    assert_eq!(
        p.a.service.release_and_remove(v.clone()).await,
        Err(VerbError::ReleaseUnseen)
    );
    // The vault syncs on.
    let node = p.a.node().expect("node");
    assert!(net.is_open(node, doc));
    assert!(matches!(p.a.status(&v).phase, Phase::Running { .. }));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_a_fetch_of_the_release_by_another_current_device_counts() {
    let net = FakeNet::default();
    let mut tuned = tunables();
    tuned.release_seen_deadline = Duration::from_millis(600);
    let p = pair(&net, tuned).await;
    let v = vault("v");
    let doc = syncing(&p, &v).await;
    indexed(&p, doc, 1).await;
    p.b.service.shutdown().await;

    let before = net.hashes_by(p.fleet, p.da.author);
    let a = Arc::new(p.a);
    let asking = {
        let a = Arc::clone(&a);
        let v = v.clone();
        tokio::spawn(async move { a.service.release_and_remove(v).await })
    };
    let mut saw_release = false;
    // Its own endpoint, a stranger's, and another device's fetch of other
    // content: none of them is a current device hearing the release.
    let stranger = NodeId([9; 32]);
    let own = NodeId(p.da.enrolment.endpoint_id());
    let b_endpoint = NodeId(p.db.enrolment.endpoint_id());
    let other = ContentHash::of(b"something else");
    let deadline = tokio::time::Instant::now() + Duration::from_millis(400);
    while tokio::time::Instant::now() < deadline {
        for author_hash in net.hashes_by(p.fleet, p.da.author) {
            saw_release |= !before.contains(&author_hash);
            net.report_served(p.da.author, author_hash, stranger);
            net.report_served(p.da.author, author_hash, own);
        }
        net.report_served(p.da.author, other, b_endpoint);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(asking.await.expect("joined"), Err(VerbError::ReleaseUnseen));
    assert!(
        saw_release,
        "the release was fetched by others while it waited"
    );
    let node = a.node().expect("node");
    assert!(net.is_open(node, doc));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fetch_of_an_earlier_release_doesnt_count() {
    let net = FakeNet::default();
    let mut tuned = tunables();
    tuned.release_seen_deadline = Duration::from_millis(400);
    let p = pair(&net, tuned).await;
    let v = vault("v");
    let doc = syncing(&p, &v).await;
    indexed(&p, doc, 1).await;
    p.b.service.shutdown().await;
    assert_eq!(
        p.a.service.release_and_remove(v.clone()).await,
        Err(VerbError::ReleaseUnseen)
    );

    // b fetching what a wrote up to the first release, the release among
    // it, says nothing about the second.
    let earlier = net.hashes_by(p.fleet, p.da.author);
    let b_endpoint = NodeId(p.db.enrolment.endpoint_id());
    let a = Arc::new(p.a);
    let asking = {
        let a = Arc::clone(&a);
        let v = v.clone();
        tokio::spawn(async move { a.service.release_and_remove(v).await })
    };
    let deadline = tokio::time::Instant::now() + Duration::from_millis(300);
    while tokio::time::Instant::now() < deadline {
        for hash in &earlier {
            net.report_served(p.da.author, *hash, b_endpoint);
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(asking.await.expect("joined"), Err(VerbError::ReleaseUnseen));
    assert!(net.is_open(a.node().expect("node"), doc));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_waiting_release_keeps_its_place_until_its_account_goes() {
    let net = FakeNet::default();
    let mut tuned = tunables();
    tuned.release_seen_deadline = Duration::from_secs(5);
    let p = pair(&net, tuned).await;
    let v = vault("v");
    let doc = syncing(&p, &v).await;
    indexed(&p, doc, 1).await;
    p.b.service.shutdown().await;

    let before = net.entries_by(p.fleet, p.da.author);
    let a = Arc::new(p.a);
    let asking = {
        let a = Arc::clone(&a);
        let v = v.clone();
        tokio::spawn(async move { a.service.release_and_remove(v).await })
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
    let doc = syncing(&p, &v).await;
    indexed(&p, doc, 1).await;
    p.b.service.shutdown().await;

    let before = net.hashes_by(p.fleet, p.da.author);
    let a = Arc::new(p.a);
    let asking = {
        let a = Arc::clone(&a);
        let v = v.clone();
        tokio::spawn(async move { a.service.release_and_remove(v).await })
    };
    until("the release to be written", || {
        net.hashes_by(p.fleet, p.da.author)
            .iter()
            .any(|h| !before.contains(h))
    })
    .await;
    asking.abort();
    let _ = asking.await;
    // b fetches the release only once nobody is waiting on it.
    let b_endpoint = NodeId(p.db.enrolment.endpoint_id());
    for hash in net.hashes_by(p.fleet, p.da.author) {
        net.report_served(p.da.author, hash, b_endpoint);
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
    let doc = syncing(&p, &v).await;
    // No epoch names its document: remove is the verb.
    assert_eq!(
        p.a.service.release_and_remove(v.clone()).await,
        Err(VerbError::NotInFleet)
    );
    // An epoch for another document doesn't name this one either.
    indexed(&p, net.new_doc(), 1).await;
    assert_eq!(
        p.a.service.release_and_remove(v.clone()).await,
        Err(VerbError::NotInFleet)
    );
    // Not in the client's list: no document to release.
    assert_eq!(
        p.a.service.release_and_remove(vault("w")).await,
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
        .set_desired(vec![wanted(&lv, Some(ldoc))])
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
        l.service.release_and_remove(lv).await,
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
    let doc = syncing(&p, &v).await;
    indexed(&p, doc, 1).await;
    p.b.service.shutdown().await;

    let before = net.entries_by(p.fleet, p.da.author);
    let a = Arc::new(p.a);
    let asking = {
        let a = Arc::clone(&a);
        let v = v.clone();
        tokio::spawn(async move { a.service.release_and_remove(v).await })
    };
    until("the release to be written", || {
        net.entries_by(p.fleet, p.da.author) > before
    })
    .await;
    assert_eq!(
        a.service.release_and_remove(v.clone()).await,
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
    p.a.service
        .set_desired(vec![wanted(&v, Some(doc))])
        .await
        .expect("desired");
    until("the vault to wait for a merge", || {
        p.a.status(&v).publish == PublishStatus::AwaitingFirstMerge
    })
    .await;

    // On the account's word, a publishes.
    indexed(&p, doc, 1).await;
    p.a.offers(doc, b"a's").await;
    until("a to be current", || {
        p.a.status(&v).publish == PublishStatus::Current
    })
    .await;

    // The epoch moves on to another document: this one loses its standing,
    // and a, with no merge to prove it, waits again.
    indexed(&p, net.new_doc(), 2).await;
    until("the vault to wait for a merge again", || {
        p.a.status(&v).publish == PublishStatus::AwaitingFirstMerge
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn status_says_what_this_device_has_merged_from_each_device() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let doc = syncing(&p, &v).await;
    let copy = ContentHash::of(b"one");
    until("a to report its own copy", || {
        p.a.status(&v).own_copy == Some(copy)
    })
    .await;
    until("b to report a's copy", || {
        p.b.status(&v).merged_copies == vec![(p.da.id(), copy)]
    })
    .await;

    // Learned again from a's head after a relaunch.
    p.b.service.shutdown().await;
    let b = p.b.relaunch();
    b.service
        .set_account(Some(config(&p.account, &p.key, p.fleet)))
        .await
        .expect("account");
    b.service
        .set_desired(vec![wanted(&v, Some(doc))])
        .await
        .expect("desired");
    let _engine = b.unlock(&v).await;
    until("b to report a's copy again", || {
        b.status(&v).merged_copies == vec![(p.da.id(), copy)]
    })
    .await;
}
