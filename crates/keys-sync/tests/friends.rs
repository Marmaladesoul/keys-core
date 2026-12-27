//! The account's friendships over the fake network: each account's devices
//! open, read, serve and end the document it shares with a Person.

mod common;

use std::cell::Cell;
use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use common::{
    Account, Device, FakeNet, Pair, Peer, SETTLE, config, devices_seen, enrol, fleet_key, lock,
    pair, ticket_for, tunables, until,
};
use keys_account::fleet::{FleetRecord, FriendshipLink, PersonId, PersonPin};
use keys_account::friendship::{FriendRecord, Friendship, FriendshipPlace, seal_friend_record};
use keys_pairing::{FleetKey, FriendshipKey};
use keys_sync::friends::UNKNOWN_WRITERS_PER_READ;
use keys_sync::state_file::{
    self, FriendshipRecord, FriendshipState, Loaded, PersistedState, load, store,
};
use keys_sync::{
    AuthorId, DocId, FriendshipPhase, FriendshipProblem, FriendshipRefused, FriendshipStatus,
    NodeId, Tended, Tunables, VerbError,
};
use tokio::sync::Notify;
use zeroize::Zeroizing;

/// The other account in the pair's account, and the pair's in the other's.
const BOB: PersonId = [0xb0; 16];
const ALICE: PersonId = [0xa1; 16];
/// Bob, verified anew after he was removed.
const BOB_AGAIN: PersonId = [0xb1; 16];
const ALICE_AGAIN: PersonId = [0xa2; 16];

/// Far more entries than a friendship has.
const FLOOD: usize = 2000;

/// How long a friend's records get to arrive.
const READ_LIMIT: Duration = Duration::from_secs(8);

/// An account of one device.
struct Solo {
    account: Account,
    key: Arc<FleetKey>,
    fleet: DocId,
    device: Arc<Device>,
    peer: Peer,
}

async fn solo(net: &FakeNet, tuned: Tunables) -> Solo {
    let account = Account::new();
    let device = account.device();
    let peer = Peer::start_tuned(net, &device, tuned);
    peer.service.set_desired(Vec::new()).await.expect("desired");
    let key = fleet_key();
    let fleet = peer.service.create_fleet().await.expect("fleet");
    peer.service
        .set_account(Some(config(&account, &key, fleet)))
        .await
        .expect("account");
    enrol(&peer, &device).await;
    devices_seen(&peer, 1).await;
    Solo {
        account,
        key,
        fleet,
        device,
        peer,
    }
}

/// `peer`, a device of `account`, pins `other` as `person`.
async fn pin(peer: &Peer, account: &Account, device: &Device, person: PersonId, other: &Account) {
    pin_dated(peer, account, device, person, other, 1).await;
}

async fn pin_dated(
    peer: &Peer,
    account: &Account,
    device: &Device,
    person: PersonId,
    other: &Account,
    verified_at: u64,
) {
    let pin = PersonPin::sign(
        &account.keys(),
        &person,
        &other.keys().public_keys(),
        &device.fleet_id(),
        verified_at,
    )
    .expect("pin");
    asked(|| {
        peer.service
            .write_fleet(FleetRecord::PersonPin(pin.clone()))
    })
    .await
    .expect("pinned");
}

/// `peer`, a device of `account`, links `person` to a document made
/// elsewhere, which it gives.
async fn link_elsewhere(net: &FakeNet, peer: &Peer, account: &Account, person: PersonId) -> DocId {
    let doc = net.new_doc();
    let place =
        FriendshipPlace::first(doc.0, Zeroizing::new(ticket_for(doc).into_bytes())).expect("rng");
    let link = FriendshipLink::sign(&account.keys(), &person, place).expect("link");
    peer.service
        .write_fleet(FleetRecord::FriendshipLink(link))
        .await
        .expect("linked");
    doc
}

/// Alice's device links `BOB`, whom it verified, to `doc` with `ticket`: her
/// other doesn't take that up, nor remember it.
async fn is_never_taken_up(alice: &Pair, doc: DocId, ticket: String) {
    let place = FriendshipPlace::first(doc.0, Zeroizing::new(ticket.into_bytes())).expect("rng");
    let link = FriendshipLink::sign(&alice.account.keys(), &BOB, place).expect("link");
    alice
        .b
        .service
        .write_fleet(FleetRecord::FriendshipLink(link))
        .await
        .expect("linked");
    until("the link not to be followed", || {
        friendship(&alice.a, BOB).is_some_and(|f| f.phase == FriendshipPhase::Elsewhere)
    })
    .await;
    tokio::time::sleep(SETTLE).await;
    assert!(
        state_of(&alice.a)
            .fleet
            .expect("fleet")
            .friendships
            .is_empty()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_link_with_another_documents_ticket_is_not_taken_up() {
    let net = FakeNet::default();
    let alice = pair(&net, tunables()).await;
    pin(&alice.b, &alice.account, &alice.db, BOB, &Account::new()).await;
    let (doc, another) = (net.new_doc(), net.new_doc());
    is_never_taken_up(&alice, doc, ticket_for(another)).await;
}

/// A vault this device doesn't sync may be switched on later, on its own
/// document.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_link_to_a_vaults_document_is_not_taken_up_where_the_vault_is_off() {
    let net = FakeNet::default();
    let alice = pair(&net, tunables()).await;
    let doc = net.new_doc();
    let epoch = alice.account.vault_epoch([0x51; 16], doc, 1);
    alice
        .b
        .service
        .write_fleet(FleetRecord::VaultEpoch(epoch))
        .await
        .expect("indexed");
    until("the vault to be indexed", || {
        let read = alice.a.service.account_status().read;
        read.is_some_and(|read| read.view.vaults.iter().any(|v| v.doc_id == doc.0))
    })
    .await;
    pin(&alice.b, &alice.account, &alice.db, BOB, &Account::new()).await;
    is_never_taken_up(&alice, doc, ticket_for(doc)).await;
}

/// Waits until each of `peers` has read the fleet document with everything
/// written so far, which `marker`, a Person pinned by the first, follows.
async fn all_read_on(peers: &[&Peer], account: &Account, device: &Device, marker: PersonId) {
    pin(peers[0], account, device, marker, &Account::new()).await;
    for peer in peers {
        until("the marker to be read", || {
            peer.service.account_status().read.is_some_and(|read| {
                let mut people = read.view.people.people.iter();
                people.any(|p| p.person_id == marker)
            })
        })
        .await;
    }
}

fn friendship(peer: &Peer, person: PersonId) -> Option<FriendshipStatus> {
    peer.service
        .account_status()
        .friendships
        .into_iter()
        .find(|f| f.person == person)
}

/// Asks until every friendship has been tended and nothing more is owed.
async fn tend(peer: &Peer, account: &Account, name: &str) {
    for _ in 0..200 {
        let tended = peer
            .service
            .tend_friendships(account.keys(), Some(name.to_owned()))
            .await;
        if tended == Ok(Tended::default()) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("never tended: {}", peer.diagnosis());
}

async fn asked<T, F>(mut ask: impl FnMut() -> F) -> Result<T, VerbError>
where
    F: Future<Output = Result<T, VerbError>>,
{
    for _ in 0..200 {
        match ask().await {
            Err(VerbError::FleetUnread) => tokio::time::sleep(Duration::from_millis(25)).await,
            answer => return answer,
        }
    }
    panic!("the fleet was never read");
}

/// `bob` joins Alice's friendship at `place`.
async fn joins(bob: &Solo, place: FriendshipPlace) -> Result<(), VerbError> {
    let service = &bob.peer.service;
    asked(|| service.join_friendship(ALICE, bob.account.keys(), place.clone())).await
}

/// Waits until `peer` has read `devices` devices and `name` of `person`.
async fn reads(peer: &Peer, person: PersonId, devices: usize, name: &str) {
    let read = || {
        friendship(peer, person)
            .and_then(|f| f.read)
            .is_some_and(|read| {
                read.theirs.devices.len() == devices
                    && read.theirs.awaited.is_empty()
                    && read.theirs.name.as_deref() == Some(name)
            })
    };
    let reading = until("the friend's devices and name", read);
    let done = tokio::time::timeout(READ_LIMIT, reading).await;
    assert!(
        done.is_ok(),
        "never read {devices} devices and {name}: {:?}",
        friendship(peer, person)
    );
}

struct Friends {
    alice: Pair,
    bob: Solo,
    place: FriendshipPlace,
}

/// Alice's first device and Bob's have verified each other: she made the
/// friendship, he joined it, and both have said who they are.
async fn befriended(net: &FakeNet, tuned: Tunables) -> Friends {
    let alice = pair(net, tuned.clone()).await;
    let bob = solo(net, tuned).await;
    pin(&alice.a, &alice.account, &alice.da, BOB, &bob.account).await;
    pin(&bob.peer, &bob.account, &bob.device, ALICE, &alice.account).await;
    let place = asked(|| alice.a.service.start_friendship(BOB, alice.account.keys()))
        .await
        .expect("made");
    // One the fleet document hasn't given back yet still waits to be told
    // who she is.
    assert_ne!(
        alice
            .a
            .service
            .tend_friendships(alice.account.keys(), Some("Alice".to_owned()))
            .await,
        Ok(Tended::default())
    );
    asked(|| {
        bob.peer
            .service
            .join_friendship(ALICE, bob.account.keys(), place.clone())
    })
    .await
    .expect("joined");
    tend(&alice.a, &alice.account, "Alice").await;
    tend(&bob.peer, &bob.account, "Bob").await;
    reads(&alice.a, BOB, 1, "Bob").await;
    reads(&bob.peer, ALICE, 2, "Alice").await;
    Friends { alice, bob, place }
}

fn state_of(peer: &Peer) -> PersistedState {
    match load(&peer.state_dir()) {
        Loaded::Read(state) => state,
        other => panic!("no state read: {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_device_of_both_accounts_reads_the_friendship() {
    let net = FakeNet::default();
    let f = befriended(&net, tunables()).await;
    // Alice's other device was told nothing: the fleet's link is enough.
    reads(&f.alice.b, BOB, 1, "Bob").await;
    let status = friendship(&f.alice.b, BOB).expect("status");
    assert_eq!(status.phase, FriendshipPhase::Open);
    assert!(!status.owed);
    assert_eq!(status.problems, Vec::new());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn asked_again_it_gives_the_same_place_and_joins_no_other() {
    let net = FakeNet::default();
    let f = befriended(&net, tunables()).await;
    let alice = &f.alice;
    reads(&alice.a, BOB, 1, "Bob").await;
    assert_eq!(
        alice
            .a
            .service
            .start_friendship(BOB, alice.account.keys())
            .await
            .expect("the place"),
        f.place
    );
    // Only the device that made it, while it runs on: to any other, the
    // fleet's link could be anyone's who has the account's keys.
    reads(&alice.b, BOB, 1, "Bob").await;
    alice.a.service.shutdown().await;
    let relaunched = alice.a.relaunch();
    let service = &relaunched.service;
    service.set_desired(Vec::new()).await.expect("desired");
    service
        .set_account(Some(config(&alice.account, &alice.key, alice.fleet)))
        .await
        .expect("account");
    reads(&relaunched, BOB, 1, "Bob").await;
    for (peer, device) in [(&alice.b, &alice.db), (&relaunched, &alice.da)] {
        let start = || asked(|| peer.service.start_friendship(BOB, alice.account.keys()));
        assert_eq!(start().await, Err(FriendshipRefused::VerifyAgain.into()));
        // Verified there too, Bob is known to be who it hears from.
        pin(peer, &alice.account, device, BOB, &f.bob.account).await;
        assert_eq!(start().await, Err(FriendshipRefused::AlreadyFriends.into()));
    }
    let bob = &f.bob;
    bob.peer
        .service
        .join_friendship(ALICE, bob.account.keys(), f.place.clone())
        .await
        .expect("joined already");
    let other = net.new_doc();
    let place = FriendshipPlace::first(other.0, Zeroizing::new(ticket_for(other).into_bytes()))
        .expect("rng");
    assert_eq!(
        bob.peer
            .service
            .join_friendship(ALICE, bob.account.keys(), place)
            .await,
        Err(FriendshipRefused::VerifyAgain.into())
    );
}

/// Alice's `peer` verifies Bob as a new Person, and they become friends at a
/// place she makes, which it gives.
async fn befriended_anew(
    alice: &Pair,
    peer: &Peer,
    device: &Device,
    bob: &Solo,
    alice_as: PersonId,
) -> DocId {
    pin(peer, &alice.account, device, BOB_AGAIN, &bob.account).await;
    pin(
        &bob.peer,
        &bob.account,
        &bob.device,
        alice_as,
        &alice.account,
    )
    .await;
    let place = asked(|| {
        peer.service
            .start_friendship(BOB_AGAIN, alice.account.keys())
    })
    .await
    .expect("made");
    asked(|| {
        bob.peer
            .service
            .join_friendship(alice_as, bob.account.keys(), place.clone())
    })
    .await
    .expect("joined");
    tend(peer, &alice.account, "Alice").await;
    tend(&bob.peer, &bob.account, "Bob").await;
    for peer in [&alice.a, &alice.b] {
        reads(peer, BOB_AGAIN, 1, "Bob").await;
    }
    reads(&bob.peer, alice_as, 2, "Alice").await;
    DocId(place.doc_id)
}

/// Only a place this device made itself is given to a Person as the
/// friendship. Removing them is rid of any other for good, though links go on
/// turning up.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_link_this_device_did_not_make_befriends_nobody() {
    let net = FakeNet::default();
    let tuned = Tunables {
        ended_friendship_serve_window: Duration::from_secs(1),
        ..tunables()
    };
    let alice = pair(&net, tuned.clone()).await;
    let bob = solo(&net, tuned).await;
    let both = [&alice.a, &alice.b];
    let mut elsewhere = vec![link_elsewhere(&net, &alice.b, &alice.account, BOB).await];
    pin(&alice.a, &alice.account, &alice.da, BOB, &bob.account).await;
    for peer in both {
        until("the link to be read", || friendship(peer, BOB).is_some()).await;
    }
    let start = |peer: &Peer| {
        let (service, keys) = (peer.service.clone(), alice.account.keys());
        async move { asked(|| service.start_friendship(BOB, Arc::clone(&keys))).await }
    };
    assert_eq!(
        start(&alice.a).await,
        Err(FriendshipRefused::VerifyAgain.into())
    );

    // One more while she removes him, one after, and one once the first is
    // forgotten.
    let (removed, during) = tokio::join!(
        asked(|| alice.a.service.end_friendship(BOB, alice.account.keys())),
        link_elsewhere(&net, &alice.b, &alice.account, BOB),
    );
    removed.expect("removed");
    elsewhere.push(during);
    for (marker, forgotten) in [([0xc1; 16], false), ([0xc2; 16], true)] {
        if forgotten {
            for peer in both {
                until("the ended friendship to be forgotten", || {
                    state_of(peer)
                        .fleet
                        .is_some_and(|fleet| fleet.friendships.is_empty())
                })
                .await;
            }
        }
        elsewhere.push(link_elsewhere(&net, &alice.b, &alice.account, BOB).await);
        all_read_on(&[&alice.b, &alice.a], &alice.account, &alice.db, marker).await;
        for peer in both {
            until("him to be gone", || friendship(peer, BOB).is_none()).await;
            assert_eq!(
                start(peer).await,
                Err(FriendshipRefused::NoSuchPerson.into())
            );
        }
    }
    let made = befriended_anew(&alice, &alice.a, &alice.da, &bob, ALICE).await;
    assert!(!elsewhere.contains(&made));
    for peer in both {
        let node = peer.node().expect("node");
        for doc in &elsewhere {
            assert!(!net.in_store(node, *doc));
        }
    }
}

/// While another device's pin counts, this one befriends nobody.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pin_this_device_did_not_make_befriends_nobody() {
    let net = FakeNet::default();
    let alice = pair(&net, tunables()).await;
    let bob = solo(&net, tunables()).await;
    let someone = Account::new();
    pin_dated(&alice.b, &alice.account, &alice.db, BOB, &someone, 2).await;
    let made = net.docs_made();
    pin(&alice.a, &alice.account, &alice.da, BOB, &bob.account).await;
    assert_eq!(
        asked(|| alice.a.service.start_friendship(BOB, alice.account.keys())).await,
        Err(FriendshipRefused::VerifyAgain.into())
    );
    assert_eq!(net.docs_made(), made);
    asked(|| alice.a.service.end_friendship(BOB, alice.account.keys()))
        .await
        .expect("removed");
    befriended_anew(&alice, &alice.a, &alice.da, &bob, ALICE).await;
}

/// The session is cut before Bob hears where the friendship is, and run
/// again on Alice's other device: that one makes nothing, and says so.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_cut_on_one_device_is_not_finished_on_another() {
    let net = FakeNet::default();
    let alice = pair(&net, tunables()).await;
    let bob = solo(&net, tunables()).await;
    pin(&alice.a, &alice.account, &alice.da, BOB, &bob.account).await;
    let place = asked(|| alice.a.service.start_friendship(BOB, alice.account.keys()))
        .await
        .expect("made");
    until("the other device to read the link", || {
        friendship(&alice.b, BOB).is_some()
    })
    .await;
    let made = net.docs_made();
    pin_dated(&alice.b, &alice.account, &alice.db, BOB, &bob.account, 2).await;
    assert_eq!(
        asked(|| alice.b.service.start_friendship(BOB, alice.account.keys())).await,
        Err(FriendshipRefused::VerifyAgain.into())
    );
    assert_eq!(net.docs_made(), made);
    for peer in [&alice.a, &alice.b] {
        let kept = &state_of(peer).fleet.expect("fleet").friendships[&BOB];
        assert_eq!(kept.doc, DocId(place.doc_id));
    }
    asked(|| alice.b.service.end_friendship(BOB, alice.account.keys()))
        .await
        .expect("removed");
    befriended_anew(&alice, &alice.b, &alice.db, &bob, ALICE).await;
    for peer in [&alice.a, &alice.b] {
        assert!(friendship(peer, BOB).is_none());
    }
}

/// A device removed from the account can sign a device list no later one
/// outranks. What it leaves out can't be put right, so isn't owed for ever.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_list_nothing_outranks_leaves_nothing_owed() {
    let net = FakeNet::default();
    let f = befriended(&net, tunables()).await;
    let alice = &f.alice;
    let friendship_of = Friendship::new(&alice.account.identity(), &f.bob.account.identity());
    let last = FriendRecord::Devices {
        counter: u64::MAX,
        devices: vec![alice.da.fleet_id()],
    };
    let sealed =
        seal_friend_record(&friendship_of, &f.place, &alice.account.keys(), &last).expect("sealed");
    net.write(
        DocId(f.place.doc_id),
        alice.db.author,
        &sealed.key,
        sealed.value,
    );
    reads(&f.bob.peer, ALICE, 1, "Alice").await;
    until("alice's device to read it too", || {
        friendship(&alice.a, BOB)
            .and_then(|f| f.read)
            .is_some_and(|read| read.ours.next_devices_counter().is_none())
    })
    .await;
    assert!(!friendship(&alice.a, BOB).expect("status").owed);
    tend(&alice.a, &alice.account, "Alice").await;
}

/// How long a document that is only served is watched for being opened over
/// and over.
const SERVING_WATCHED: Duration = Duration::from_millis(500);

/// A fleet document read without the removal still links the Person. A
/// device that knows the friendship ended goes on serving it, and no more.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ended_friendship_the_fleet_still_links_is_only_served() {
    let net = FakeNet::default();
    let f = befriended(&net, tunables()).await;
    let alice = &f.alice;
    let doc = DocId(f.place.doc_id);
    let node = alice.a.node().expect("node");
    alice.a.service.shutdown().await;
    let mut state = state_of(&alice.a);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("after the epoch");
    state
        .fleet
        .as_mut()
        .and_then(|fleet| fleet.friendships.get_mut(&BOB))
        .expect("recorded")
        .state = FriendshipState::Ended {
        at_ms: u64::try_from(now.as_millis()).expect("in range"),
    };
    store(&alice.a.state_dir(), &state.encode()).expect("stored");
    let before = net.opens(node, doc);
    let relaunched = alice.a.relaunch();
    let service = &relaunched.service;
    service.set_desired(Vec::new()).await.expect("desired");
    service
        .set_account(Some(config(&alice.account, &alice.key, alice.fleet)))
        .await
        .expect("account");
    until("the fleet's link to be read", || {
        service.account_status().read.is_some_and(|read| {
            let mut people = read.view.people.people.iter();
            people.any(|p| p.person_id == BOB && p.friendship.is_some())
        })
    })
    .await;
    until("it to be served", || net.opens(node, doc) > before).await;
    tokio::time::sleep(SERVING_WATCHED).await;
    assert_eq!(net.opens(node, doc), before + 1);
    assert!(friendship(&relaunched, BOB).is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_place_whose_ticket_or_document_is_wrong_is_refused() {
    let net = FakeNet::default();
    let bob = solo(&net, tunables()).await;
    pin(&bob.peer, &bob.account, &bob.device, ALICE, &Account::new()).await;
    let (one, two) = (net.new_doc(), net.new_doc());
    let anothers =
        FriendshipPlace::first(one.0, Zeroizing::new(ticket_for(two).into_bytes())).expect("rng");
    assert_eq!(
        joins(&bob, anothers).await,
        Err(FriendshipRefused::BadPlace.into())
    );
    let the_fleets = FriendshipPlace::first(
        bob.fleet.0,
        Zeroizing::new(ticket_for(bob.fleet).into_bytes()),
    )
    .expect("rng");
    assert_eq!(
        joins(&bob, the_fleets).await,
        Err(FriendshipRefused::BadPlace.into())
    );
    let mut later =
        FriendshipPlace::first(one.0, Zeroizing::new(ticket_for(one).into_bytes())).expect("rng");
    later.epoch = 1;
    assert_eq!(
        joins(&bob, later).await,
        Err(FriendshipRefused::BadPlace.into())
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_relaunch_reads_on_from_what_it_kept() {
    let net = FakeNet::default();
    let f = befriended(&net, tunables()).await;
    until("what was read to be kept", || {
        state_of(&f.bob.peer).fleet.is_some_and(|fleet| {
            fleet.friendships.get(&ALICE).is_some_and(|r| {
                // Each side's list and name, and three enrolments.
                r.doc == DocId(f.place.doc_id)
                    && matches!(&r.state, FriendshipState::Kept(kept) if kept.len() == 7)
            })
        })
    })
    .await;
    f.bob.peer.service.shutdown().await;
    let bob = f.bob.peer.relaunch();
    bob.service.set_desired(Vec::new()).await.expect("desired");
    bob.service
        .set_account(Some(config(&f.bob.account, &f.bob.key, f.bob.fleet)))
        .await
        .expect("account");
    reads(&bob, ALICE, 2, "Alice").await;
    assert!(!friendship(&bob, ALICE).expect("status").owed);
}

/// A read takes nothing over from the one before: what Bob read of Alice
/// once, his store can't give back now and nobody serves, so his next read
/// misses it rather than taking it as no entry, and keeps what it kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_value_gone_from_the_store_is_missed_not_taken_as_none() {
    let net = FakeNet::default();
    let f = befriended(&net, tunables()).await;
    let doc = DocId(f.place.doc_id);
    let faults = f.bob.peer.faults();
    for device in [&f.alice.da, &f.alice.db] {
        net.stall_fetches_by(device.author);
        lock(&faults.gone_from_store).extend(net.hashes_by(doc, device.author));
    }
    assert!(!lock(&faults.gone_from_store).is_empty());
    // Bob's own write, which his store has, makes for another read.
    tend(&f.bob.peer, &f.bob.account, "Robert").await;
    until("a read that missed Alice's entries", || {
        friendship(&f.bob.peer, ALICE)
            .is_some_and(|status| status.problems.contains(&FriendshipProblem::Incomplete))
    })
    .await;
    reads(&f.bob.peer, ALICE, 2, "Alice").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_device_is_owed_to_the_friend_until_an_unlock_says_so() {
    let net = FakeNet::default();
    let f = befriended(&net, tunables()).await;
    let third = f.alice.account.device();
    // Its enrolment, as a third device of hers would have written it.
    f.alice
        .a
        .service
        .write_fleet(FleetRecord::Enrolment(third.enrolment.clone()))
        .await
        .expect("enrolled");
    until("the friendship to be owed", || {
        friendship(&f.alice.a, BOB).is_some_and(|f| f.owed)
    })
    .await;
    // Nothing is written without the account's keys.
    assert_eq!(
        friendship(&f.bob.peer, ALICE)
            .and_then(|f| f.read)
            .expect("read")
            .theirs
            .devices
            .len(),
        2
    );
    tend(&f.alice.a, &f.alice.account, "Alice").await;
    reads(&f.bob.peer, ALICE, 3, "Alice").await;
    assert!(!friendship(&f.alice.a, BOB).expect("status").owed);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_the_account_named_tends_or_ends() {
    let net = FakeNet::default();
    let f = befriended(&net, tunables()).await;
    let a = &f.alice.a.service;
    let bobs = f.bob.account.keys();
    assert_eq!(
        a.tend_friendships(Arc::clone(&bobs), None).await,
        Err(VerbError::Unsealable)
    );
    assert_eq!(
        a.end_friendship(BOB, bobs).await,
        Err(VerbError::Unsealable)
    );
    assert_eq!(
        a.end_friendship(ALICE, f.alice.account.keys()).await,
        Err(FriendshipRefused::NoSuchPerson.into())
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_end_is_told_then_served_then_forgotten() {
    let net = FakeNet::default();
    let window = Duration::from_secs(3);
    let f = befriended(
        &net,
        Tunables {
            ended_friendship_serve_window: window,
            ..tunables()
        },
    )
    .await;
    let (alice, bob) = (&f.alice, &f.bob);
    reads(&alice.b, BOB, 1, "Bob").await;
    let doc = DocId(f.place.doc_id);
    let ended = asked(|| alice.a.service.end_friendship(BOB, alice.account.keys()))
        .await
        .expect("ended");
    assert!(ended.told);
    until("bob to hear of the end", || {
        friendship(&bob.peer, ALICE)
            .and_then(|f| f.read)
            .is_some_and(|read| read.theirs.ended)
    })
    .await;
    for peer in [&alice.a, &alice.b] {
        until("alice's devices to stop reading it", || {
            friendship(peer, BOB).is_none()
        })
        .await;
        // It is still there for a device of Bob's that hasn't heard.
        assert!(net.in_store(peer.node().expect("node"), doc));
    }
    for peer in [&alice.a, &alice.b] {
        until("the document to be deleted", || {
            !net.in_store(peer.node().expect("node"), doc)
        })
        .await;
        until("and forgotten", || {
            state_of(peer)
                .fleet
                .is_some_and(|fleet| fleet.friendships.is_empty())
        })
        .await;
        assert_eq!(
            asked(|| peer.service.start_friendship(BOB, alice.account.keys())).await,
            Err(FriendshipRefused::NoSuchPerson.into())
        );
    }
    // Bob's is his to end, and he tells them nothing more meanwhile.
    assert_eq!(
        bob.peer
            .service
            .tend_friendships(bob.account.keys(), Some("Robert".to_owned()))
            .await,
        Ok(Tended::default())
    );
    assert!(friendship(&bob.peer, ALICE).is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_device_writes_a_removal_again() {
    let net = FakeNet::default();
    let f = befriended(&net, tunables()).await;
    let alice = &f.alice;
    asked(|| alice.a.service.end_friendship(BOB, alice.account.keys()))
        .await
        .expect("ended");
    until("both devices to have written it", || {
        [&alice.a, &alice.b].iter().all(|peer| {
            peer.service.account_status().read.is_some_and(|read| {
                read.view.people.removed.iter().any(|r| {
                    r.written_by.contains(&alice.da.fleet_id())
                        && r.written_by.contains(&alice.db.fleet_id())
                })
            })
        })
    })
    .await;
}

/// Signs `forged` as Alice's account, as a device removed from it still can,
/// until it is the link the fleet document gives; then checks that neither
/// device follows it, and both read Bob on.
async fn is_not_followed(net: &FakeNet, f: &Friends, forged: FriendshipPlace) {
    let alice = &f.alice;
    reads(&alice.a, BOB, 1, "Bob").await;
    reads(&alice.b, BOB, 1, "Bob").await;
    let link = FriendshipLink::sign(&alice.account.keys(), &BOB, forged.clone()).expect("link");
    alice
        .b
        .service
        .write_fleet(FleetRecord::FriendshipLink(link))
        .await
        .expect("written");
    for peer in [&alice.a, &alice.b] {
        until("the link not to be followed", || {
            friendship(peer, BOB).is_some_and(|f| f.phase == FriendshipPhase::Elsewhere)
        })
        .await;
        let kept = &state_of(peer).fleet.expect("fleet").friendships[&BOB];
        assert_eq!(kept.doc, DocId(f.place.doc_id));
        assert_eq!(kept.place, f.place.fingerprint());
        if forged.doc_id != f.place.doc_id {
            assert!(!net.in_store(peer.node().expect("node"), DocId(forged.doc_id)));
        }
    }
    // What he writes from now on still arrives.
    tend(&f.bob.peer, &f.bob.account, "Robert").await;
    for peer in [&alice.a, &alice.b] {
        reads(peer, BOB, 1, "Robert").await;
        let status = friendship(peer, BOB).expect("status");
        assert_eq!(status.phase, FriendshipPhase::Elsewhere);
        assert_eq!(status.problems, Vec::new());
    }
}

/// Alice's friendship with Bob, and a forged link to the same document that
/// the fleet document gives instead: of two at one epoch, the one whose
/// bytes come last.
async fn the_same_document_forged(forge: impl Fn(&mut FriendshipPlace)) {
    let net = FakeNet::default();
    let f = befriended(&net, tunables()).await;
    let mut forged = f.place.clone();
    forge(&mut forged);
    is_not_followed(&net, &f, forged).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_link_to_the_same_document_with_another_key_is_not_followed() {
    the_same_document_forged(|place| place.key = FriendshipKey::copy_of(&[0xff; 32])).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_link_to_the_same_document_with_another_id_is_not_followed() {
    the_same_document_forged(|place| place.friendship_id = [0xff; 16]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_later_link_to_the_same_document_is_not_followed() {
    the_same_document_forged(|place| place.epoch = 1).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_later_link_leads_no_device_to_another_document() {
    let net = FakeNet::default();
    let f = befriended(&net, tunables()).await;
    let elsewhere = net.new_doc();
    let mut place = FriendshipPlace::first(
        elsewhere.0,
        Zeroizing::new(ticket_for(elsewhere).into_bytes()),
    )
    .expect("rng");
    place.epoch = u64::MAX;
    is_not_followed(&net, &f, place).await;
    // Removing the Person is the way out.
    let alice = &f.alice;
    asked(|| alice.a.service.end_friendship(BOB, alice.account.keys()))
        .await
        .expect("ended");
    until("it to be gone", || friendship(&alice.a, BOB).is_none()).await;
}

/// A device with nothing but a forged link to go by opens the place it gives
/// and reads nothing of Bob's there, which looks as it would had he not
/// written yet.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_device_led_astray_reads_nothing_of_theirs() {
    let net = FakeNet::default();
    let f = befriended(&net, tunables()).await;
    let mut forged = f.place.clone();
    forged.key = FriendshipKey::copy_of(&[0xff; 32]);
    is_not_followed(&net, &f, forged).await;
    let third = a_third_device(&net, &f.alice, tunables()).await;
    until("the new device to read there", || {
        friendship(&third, BOB).is_some_and(|f| f.last_read_ms.is_some())
    })
    .await;
    // Bob writes again, and it reads what is there once more.
    tend(&f.bob.peer, &f.bob.account, "Bobby").await;
    reads(&f.alice.a, BOB, 1, "Bobby").await;
    let status = friendship(&third, BOB).expect("status");
    assert_eq!(status.phase, FriendshipPhase::Open);
    assert_eq!(status.problems, Vec::new());
    let read = status.read.expect("read");
    assert_eq!(read.theirs, keys_account::friendship::FriendSide::default());
}

/// A device of `alice`'s that joins the account now, told nothing of Bob.
async fn a_third_device(net: &FakeNet, alice: &Pair, tuned: Tunables) -> Peer {
    let device = alice.account.device();
    let peer = a_device_not_enrolled(net, alice, &device, tuned).await;
    enrol(&peer, &device).await;
    devices_seen(&peer, 3).await;
    peer
}

/// A device that asks before it has read its own enrolment back isn't told
/// that nothing is owed: its friends have yet to hear of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_device_is_not_told_nothing_is_owed_before_it_reads_itself() {
    let net = FakeNet::default();
    let f = befriended(&net, tunables()).await;
    let tuned = Tunables {
        fleet_read_interval: Duration::from_millis(500),
        ..tunables()
    };
    let device = f.alice.account.device();
    let third = a_device_not_enrolled(&net, &f.alice, &device, tuned).await;
    reads(&third, BOB, 1, "Bob").await;
    enrol(&third, &device).await;
    let service = &third.service;
    let account = &f.alice.account;
    let tended = asked(|| service.tend_friendships(account.keys(), Some("Alice".to_owned()))).await;
    assert_ne!(tended, Ok(Tended::default()));
    reads(&f.bob.peer, ALICE, 3, "Alice").await;
}

/// `device`, given the account's fleet document and key.
async fn a_device_not_enrolled(
    net: &FakeNet,
    alice: &Pair,
    device: &Arc<Device>,
    tuned: Tunables,
) -> Peer {
    let peer = Peer::start_tuned(net, device, tuned);
    peer.service.set_desired(Vec::new()).await.expect("desired");
    let ticket = alice.a.service.share_fleet().await.expect("ticket");
    peer.service.join_fleet(ticket).await.expect("fleet");
    peer.service
        .set_account(Some(config(&alice.account, &alice.key, alice.fleet)))
        .await
        .expect("account");
    peer
}

/// An unlocked client of `peer` that does what
/// [`keys_sync::SyncService::tend_friendships`] tells it to and no more: it
/// asks when a friendship becomes owed, or a status changes after it was
/// told to wait. It looks only when the service says something changed.
fn client(peer: &Peer, account: &Account, name: &'static str) -> tokio::task::JoinHandle<()> {
    let changed = Arc::new(Notify::new());
    peer.observer.on_change({
        let changed = Arc::clone(&changed);
        move || changed.notify_one()
    });
    let (service, keys) = (peer.service.clone(), account.keys());
    tokio::spawn(async move {
        let mut waiting = false;
        loop {
            changed.notified().await;
            let owed = service.account_status().friendships.iter().any(|f| f.owed);
            if owed || waiting {
                let tended = service
                    .tend_friendships(Arc::clone(&keys), Some(name.to_owned()))
                    .await;
                waiting = !tended.is_ok_and(|t| t.waiting == 0);
            }
        }
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_device_that_tended_before_it_read_its_own_enrolment_is_told_to_tend_again() {
    let net = FakeNet::default();
    let f = befriended(&net, tunables()).await;
    let device = f.alice.account.device();
    let third = a_device_not_enrolled(&net, &f.alice, &device, tunables()).await;
    reads(&third, BOB, 1, "Bob").await;
    // As far as it has read, the account has two devices, as Bob knows.
    tend(&third, &f.alice.account, "Alice").await;
    assert!(!friendship(&third, BOB).expect("status").owed);
    let client = client(&third, &f.alice.account, "Alice");
    enrol(&third, &device).await;
    reads(&f.bob.peer, ALICE, 3, "Alice").await;
    client.abort();
}

/// Many more strangers than one read looks at.
const CROWD: u32 = 100;
const STRANGERS_TURN_UP_EVERY: Duration = Duration::from_millis(25);

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_crowd_of_strangers_hides_no_record_by_a_writer_not_yet_known() {
    let net = FakeNet::default();
    let f = befriended(&net, tunables()).await;
    let doc = DocId(f.place.doc_id);
    net.crowd(doc, 0, CROWD);
    // More go on turning up all the while.
    let more = tokio::spawn({
        let net = net.clone();
        async move {
            let mut stranger = CROWD;
            loop {
                net.crowd(doc, stranger, 1);
                stranger += 1;
                tokio::time::sleep(STRANGERS_TURN_UP_EVERY).await;
            }
        }
    });
    // A new device knows none of Bob's writers.
    let third = a_third_device(&net, &f.alice, tunables()).await;
    reads(&third, BOB, 1, "Bob").await;
    // Nor does Bob's know the new device, which is the one that says so.
    tend(&third, &f.alice.account, "Alice").await;
    reads(&f.bob.peer, ALICE, 3, "Alice").await;
    more.abort();
    // Once each stranger has been looked at, that is said to be over.
    for (peer, person) in [(&third, BOB), (&f.bob.peer, ALICE)] {
        until("the strangers to have been gone through", || {
            friendship(peer, person).is_some_and(|f| f.problems.is_empty())
        })
        .await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_join_cut_short_before_its_link_is_taken_up_after_a_relaunch() {
    let net = FakeNet::default();
    let alice = pair(&net, tunables()).await;
    let bob = solo(&net, tunables()).await;
    pin(&alice.a, &alice.account, &alice.da, BOB, &bob.account).await;
    pin(&bob.peer, &bob.account, &bob.device, ALICE, &alice.account).await;
    let place = asked(|| alice.a.service.start_friendship(BOB, alice.account.keys()))
        .await
        .expect("made");
    let failing = bob.peer.faults();
    failing.fail_set_entry.store(true, Ordering::SeqCst);
    assert!(matches!(
        joins(&bob, place.clone()).await,
        Err(VerbError::Transport(_))
    ));
    failing.fail_set_entry.store(false, Ordering::SeqCst);
    bob.peer.service.shutdown().await;
    let relaunched = bob.peer.relaunch();
    let service = &relaunched.service;
    service.set_desired(Vec::new()).await.expect("desired");
    service
        .set_account(Some(config(&bob.account, &bob.key, bob.fleet)))
        .await
        .expect("account");
    // Until the node is up, any verb answers `NotEnrolled`.
    until("the node to bind", || relaunched.node().is_some()).await;
    // The session is run again, so she is verified again too.
    let join = || asked(|| service.join_friendship(ALICE, bob.account.keys(), place.clone()));
    assert_eq!(join().await, Err(FriendshipRefused::VerifyAgain.into()));
    pin(
        &relaunched,
        &bob.account,
        &bob.device,
        ALICE,
        &alice.account,
    )
    .await;
    join().await.expect("joined");
    tend(&alice.a, &alice.account, "Alice").await;
    reads(&relaunched, ALICE, 2, "Alice").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nobody_unverified_is_befriended() {
    let net = FakeNet::default();
    let alice = pair(&net, tunables()).await;
    assert_eq!(
        asked(|| alice.a.service.start_friendship(BOB, alice.account.keys())).await,
        Err(FriendshipRefused::NoSuchPerson.into())
    );
    assert!(
        state_of(&alice.a)
            .fleet
            .is_some_and(|f| f.friendships.is_empty())
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_flood_by_strangers_hides_nothing_a_known_writer_says() {
    let net = FakeNet::default();
    let f = befriended(&net, tunables()).await;
    let doc = DocId(f.place.doc_id);
    // Under keys nobody reads, and under every one they do.
    net.flood(doc, AuthorId([9; 32]), FLOOD);
    net.crowd(doc, 0, CROWD);
    until("the strangers to be noticed", || {
        friendship(&f.alice.a, BOB)
            .is_some_and(|f| f.problems.contains(&FriendshipProblem::TooManyEntries))
    })
    .await;
    tend(&f.bob.peer, &f.bob.account, "Robert").await;
    reads(&f.alice.a, BOB, 1, "Robert").await;
}

/// A fetch begun on a node that is lost ends with it, and takes no later
/// node down: the friendship is read on the next one, which stays. What it
/// ended with waits for that read, as no read is under way at the loss.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fetch_begun_on_a_lost_node_takes_down_no_other() {
    let net = FakeNet::default();
    // A read that misses waits, so none is under way when the node is lost.
    let tuned = Tunables {
        backoff_initial: Duration::from_secs(60),
        backoff_max: Duration::from_secs(60),
        safety_tick: Duration::from_secs(60),
        ..tunables()
    };
    let f = befriended(&net, tunables()).await;
    let bob = &retuned(&f.bob.peer, &f.bob.account, &f.bob.key, f.bob.fleet, tuned).await;
    until("Bob to read Alice", || {
        friendship(bob, ALICE).is_some_and(|f| f.read.is_some())
    })
    .await;
    let bound = bob.binds.load(Ordering::SeqCst);
    let alice = [f.alice.da.author, f.alice.db.author];
    for author in alice {
        net.stall_fetches_by(author);
    }
    tend(&f.alice.a, &f.alice.account, "Alicia").await;
    // His read gives up before his fetch does, which so goes on.
    until("Bob's read to miss Alice's entry", || {
        friendship(bob, ALICE).is_some_and(|f| f.problems.contains(&FriendshipProblem::Incomplete))
    })
    .await;
    net.lose(bob.node().expect("bound"));
    until("a rebind", || bob.binds.load(Ordering::SeqCst) == bound + 1).await;
    for author in alice {
        net.unstall_fetches_by(author);
    }
    // What she writes next is read on the next node.
    tend(&f.alice.a, &f.alice.account, "Alice").await;
    reads(bob, ALICE, 2, "Alice").await;
    assert_eq!(
        bob.binds.load(Ordering::SeqCst),
        bound + 1,
        "the next node was lost too"
    );
}

/// `peer` relaunched with `tuned`, once befriending is done: tunables that
/// leave a miss to wait make a slow befriending wait too.
async fn retuned(
    peer: &Peer,
    account: &Account,
    key: &Arc<FleetKey>,
    fleet: DocId,
    tuned: Tunables,
) -> Peer {
    peer.service.shutdown().await;
    let again = peer.relaunch_tuned(tuned);
    again
        .service
        .set_desired(Vec::new())
        .await
        .expect("desired");
    again
        .service
        .set_account(Some(config(account, key, fleet)))
        .await
        .expect("account");
    again
}

/// Strangers who leave part of every fetch behind, so it costs in full, and
/// who are there before a new device of the friend's writes, delay its first
/// records only while the reads go through them: their writes take nothing
/// the new device's turn needs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn strangers_who_spend_the_allowance_only_delay_a_new_device() {
    let net = FakeNet::default();
    let tuned = Tunables {
        friendship_others_allowance: keys_sync::Rate {
            burst: STRANGERS_ALLOWANCE_UNITS,
            refill: STRANGERS_REFILL,
        },
        transport_call_timeout: Duration::from_millis(300),
        ..tunables()
    };
    let f = befriended(&net, tuned.clone()).await;
    let doc = DocId(f.place.doc_id);
    let bobs = f.bob.peer.faults();
    for stranger in net.crowd(doc, 0, STRANGERS_PAST_ALLOWANCE) {
        net.stall_fetches_by(stranger);
        lock(&bobs.landed_in_part).extend(net.hashes_by(doc, stranger));
    }
    let third = a_third_device(&net, &f.alice, tuned).await;
    tend(&third, &f.alice.account, "Alice").await;
    let read = || {
        friendship(&f.bob.peer, ALICE)
            .and_then(|f| f.read)
            .is_some_and(|read| read.theirs.devices.len() == 3)
    };
    let reading = until("the new device", read);
    let done = tokio::time::timeout(THROUGH_THE_STRANGERS, reading).await;
    assert!(
        done.is_ok(),
        "never read: {:?}",
        friendship(&f.bob.peer, ALICE)
    );
}

/// How fast the strangers' allowance comes back in the test above: a turn's
/// worth well within a read's limit.
const STRANGERS_REFILL: Duration = Duration::from_millis(20);
/// How long the reads in the test above may take to go through the
/// strangers there before the new device: a turn of theirs at a time.
const THROUGH_THE_STRANGERS: Duration = Duration::from_secs(30);

/// The unknown writers' allowance in the test below, in units.
const STRANGERS_ALLOWANCE_UNITS: u64 = 64;
/// More strangers than that allowance covers, each entry costing a unit.
const STRANGERS_PAST_ALLOWANCE: u32 = 40;

/// Strangers past their allowance wait, read after read, and can't spend
/// the friend's: what the friend's known device says next is still read at
/// once, while their turn waits.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn strangers_past_their_allowance_wait_and_spend_none_of_the_friends() {
    let net = FakeNet::default();
    // Enough for the friend's first records, which come from writers not
    // yet known, and refilled far slower than the test.
    let few = keys_sync::Rate {
        burst: STRANGERS_ALLOWANCE_UNITS,
        refill: Duration::from_secs(3600),
    };
    let tuned = Tunables {
        friendship_others_allowance: few,
        ..tunables()
    };
    let f = befriended(&net, tuned).await;
    // Each writes a small entry, one unit, under every key read.
    net.crowd(DocId(f.place.doc_id), 0, STRANGERS_PAST_ALLOWANCE);
    // Waiting on strangers shows as too many entries, not as broken.
    let waiting = || {
        friendship(&f.alice.a, BOB)
            .is_some_and(|f| f.problems.contains(&FriendshipProblem::TooManyEntries))
    };
    until("the strangers to wait", waiting).await;
    tend(&f.bob.peer, &f.bob.account, "Robert").await;
    reads(&f.alice.a, BOB, 1, "Robert").await;
    assert!(waiting(), "the strangers still wait");
}

/// Tunables where strangers past their allowance wait for hours, and
/// nothing but a change or a retry reads again for a minute.
fn strangers_wait_long() -> Tunables {
    Tunables {
        friendship_others_allowance: keys_sync::Rate {
            burst: STRANGERS_ALLOWANCE_UNITS,
            refill: Duration::from_secs(3600),
        },
        safety_tick: Duration::from_secs(60),
        ..tunables()
    }
}

/// What the friend's known device wrote and couldn't be fetched, while the
/// strangers' turn waits, is tried again as anything missed is, not when
/// their allowance comes back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_entry_missed_while_strangers_wait_is_tried_again_soon() {
    let net = FakeNet::default();
    let f = befriended(&net, tunables()).await;
    let alice = &retuned(
        &f.alice.a,
        &f.alice.account,
        &f.alice.key,
        f.alice.fleet,
        strangers_wait_long(),
    )
    .await;
    until("Alice to read Bob", || {
        friendship(alice, BOB).is_some_and(|f| f.read.is_some())
    })
    .await;
    net.crowd(DocId(f.place.doc_id), 0, STRANGERS_PAST_ALLOWANCE);
    until("the strangers to wait", || {
        friendship(alice, BOB)
            .is_some_and(|f| f.problems.contains(&FriendshipProblem::TooManyEntries))
    })
    .await;
    let bobs = f.bob.device.author;
    net.stall_fetches_by(bobs);
    tend(&f.bob.peer, &f.bob.account, "Robert").await;
    until("Alice's read to miss Bob's entry", || {
        friendship(alice, BOB).is_some_and(|f| f.problems.contains(&FriendshipProblem::Incomplete))
    })
    .await;
    net.unstall_fetches_by(bobs);
    reads(alice, BOB, 1, "Robert").await;
}

/// An ended friendship's document isn't taken for held while strangers'
/// entries in it wait for their allowance: it is tried again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ended_friendship_with_strangers_waiting_is_tried_again() {
    let net = FakeNet::default();
    let f = befriended(&net, tunables()).await;
    let alice = &retuned(
        &f.alice.a,
        &f.alice.account,
        &f.alice.key,
        f.alice.fleet,
        strangers_wait_long(),
    )
    .await;
    until("Alice to read Bob", || {
        friendship(alice, BOB).is_some_and(|f| f.read.is_some())
    })
    .await;
    net.crowd(DocId(f.place.doc_id), 0, STRANGERS_PAST_ALLOWANCE);
    until("the strangers to wait", || {
        friendship(alice, BOB)
            .is_some_and(|f| f.problems.contains(&FriendshipProblem::TooManyEntries))
    })
    .await;
    asked(|| alice.service.end_friendship(BOB, f.alice.account.keys()))
        .await
        .expect("ended");
    let node = NodeId(f.alice.da.enrolment.endpoint_id());
    let doc = DocId(f.place.doc_id);
    tokio::time::sleep(AFTER_THE_END).await;
    let before = net.key_lists(node, doc);
    tokio::time::sleep(SERVING_WATCHED).await;
    assert!(net.key_lists(node, doc) > before, "never tried again");
}

/// Long enough after a friendship ends for its first serving pass.
const AFTER_THE_END: Duration = Duration::from_secs(1);

/// Strangers whose entries are already held cost nothing to look at
/// again: read after read, at the shipped refill, none waits for the
/// allowance, which their first fetches left most of.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn strangers_already_held_cost_nothing_read_after_read() {
    let net = FakeNet::default();
    let tuned = Tunables {
        friendship_others_allowance: keys_sync::Rate {
            burst: STRANGERS_ALLOWANCE_UNITS,
            ..Tunables::default().friendship_others_allowance
        },
        ..tunables()
    };
    let f = befriended(&net, tuned).await;
    net.crowd(DocId(f.place.doc_id), 0, STRANGERS_HELD);
    let waiting = || friendship(&f.alice.a, BOB).is_some_and(|f| !f.problems.is_empty());
    for read in 0..READS_OVER_HELD_STRANGERS {
        let name = format!("Robert {read}");
        tend(&f.bob.peer, &f.bob.account, &name).await;
        reads(&f.alice.a, BOB, 1, &name).await;
        assert!(!waiting(), "read {read}: {:?}", friendship(&f.alice.a, BOB));
    }
}

/// Strangers in the test above: their entries take far less than the
/// allowance once, and more than it if charged again on every read.
const STRANGERS_HELD: u32 = 4;
/// Reads over them in the test above.
const READS_OVER_HELD_STRANGERS: u32 = 6;

/// Strangers whose entries nobody serves don't keep a new device from what
/// the friend said for longer than going through them once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_flood_nobody_serves_hides_nothing_from_a_new_device() {
    let net = FakeNet::default();
    let f = befriended(&net, tunables()).await;
    // Two reads' worth.
    let strangers = 2 * u32::try_from(UNKNOWN_WRITERS_PER_READ).expect("fits") - 1;
    for stranger in net.crowd(DocId(f.place.doc_id), 0, strangers) {
        net.stall_fetches_by(stranger);
    }
    // As by default, a fetch nobody answers ends well within a read, which so
    // has time to look under the keys it turns up.
    let tuned = Tunables {
        transport_call_timeout: Duration::from_millis(500),
        friendship_read_deadline: Duration::from_secs(2),
        ..tunables()
    };
    let third = a_third_device(&net, &f.alice, tuned).await;
    reads(&third, BOB, 1, "Bob").await;
}

/// `peer`, started again after `change` was made to what it remembers of the
/// fleet document.
async fn relaunched_having(
    alice: &Pair,
    peer: &Peer,
    change: impl FnOnce(&mut state_file::FleetRecord),
) -> Peer {
    peer.service.shutdown().await;
    let mut state = state_of(peer);
    change(state.fleet.as_mut().expect("fleet"));
    store(&peer.state_dir(), &state.encode()).expect("stored");
    let relaunched = peer.relaunch();
    let service = &relaunched.service;
    service.set_desired(Vec::new()).await.expect("desired");
    service
        .set_account(Some(config(&alice.account, &alice.key, alice.fleet)))
        .await
        .expect("account");
    relaunched
}

/// A device that stopped after recording the place it made, before linking
/// it, says so once another device has made the friendship. The way out is for
/// each to remove the other and verify them again as someone new.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_place_never_linked_shows_where_it_strands_a_device() {
    let net = FakeNet::default();
    let alice = pair(&net, tunables()).await;
    let bob = solo(&net, tunables()).await;
    pin(&alice.a, &alice.account, &alice.da, BOB, &bob.account).await;
    let unlinked = net.new_doc();
    let place = FriendshipPlace::first(
        unlinked.0,
        Zeroizing::new(ticket_for(unlinked).into_bytes()),
    )
    .expect("rng");
    let stranded = relaunched_having(&alice, &alice.a, |fleet| {
        fleet.friendships.insert(
            BOB,
            FriendshipRecord {
                place: place.fingerprint(),
                doc: unlinked,
                state: FriendshipState::Kept(BTreeSet::new()),
            },
        );
    })
    .await;
    pin_dated(&alice.b, &alice.account, &alice.db, BOB, &bob.account, 2).await;
    pin(&bob.peer, &bob.account, &bob.device, ALICE, &alice.account).await;
    let made = asked(|| alice.b.service.start_friendship(BOB, alice.account.keys()))
        .await
        .expect("made");
    joins(&bob, made).await.expect("joined");
    tend(&bob.peer, &bob.account, "Bob").await;
    reads(&alice.b, BOB, 1, "Bob").await;
    until("the stranded device to say so", || {
        friendship(&stranded, BOB).is_some_and(|f| f.phase == FriendshipPhase::Elsewhere)
    })
    .await;
    assert!(friendship(&stranded, BOB).expect("status").read.is_none());
    // The way out, taken on the stranded device itself.
    asked(|| stranded.service.end_friendship(BOB, alice.account.keys()))
        .await
        .expect("removed");
    let alice = Pair {
        a: stranded,
        ..alice
    };
    befriended_anew(&alice, &alice.a, &alice.da, &bob, ALICE_AGAIN).await;
}

/// What is remembered of the fleet document after a move to `moved` was taken
/// up, which the client stopped before storing: it names the old one again.
fn as_after_a_move(moved: DocId) -> impl FnOnce(&mut state_file::FleetRecord) {
    move |fleet| {
        *fleet = state_file::FleetRecord {
            friendships: std::mem::take(&mut fleet.friendships),
            ..state_file::FleetRecord::new(moved)
        };
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_move_the_client_never_stored_leaves_the_friendships_known() {
    let net = FakeNet::default();
    let f = befriended(&net, tunables()).await;
    let moved = net.new_doc();
    let again = relaunched_having(&f.alice, &f.alice.a, as_after_a_move(moved)).await;
    reads(&again, BOB, 1, "Bob").await;
    let alice = Pair {
        a: again,
        ..f.alice
    };
    let f = Friends { alice, ..f };
    let mut forged = f.place.clone();
    forged.key = FriendshipKey::copy_of(&[0xff; 32]);
    is_not_followed(&net, &f, forged).await;
    // Nor is the forged link followed by a device that starts with it there.
    let again = relaunched_having(&f.alice, &f.alice.a, as_after_a_move(moved)).await;
    until("the link to be read", || friendship(&again, BOB).is_some()).await;
    tokio::time::sleep(SETTLE).await;
    let status = friendship(&again, BOB).expect("status");
    assert_eq!(status.phase, FriendshipPhase::Elsewhere);
    let kept = &state_of(&again).fleet.expect("fleet").friendships[&BOB];
    assert_eq!(kept.place, f.place.fingerprint());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_move_the_client_never_stored_leaves_an_ended_friendship_ended() {
    let net = FakeNet::default();
    let f = befriended(&net, tunables()).await;
    let (moved, doc) = (net.new_doc(), DocId(f.place.doc_id));
    let node = f.alice.a.node().expect("node");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("after the epoch");
    let ended = FriendshipState::Ended {
        at_ms: u64::try_from(now.as_millis()).expect("in range"),
    };
    let opened = Cell::new(0);
    // The fleet document still links it.
    let again = relaunched_having(&f.alice, &f.alice.a, |fleet| {
        fleet.friendships.get_mut(&BOB).expect("recorded").state = ended.clone();
        as_after_a_move(moved)(fleet);
        opened.set(net.opens(node, doc));
    })
    .await;
    until("it to be served", || net.opens(node, doc) > opened.get()).await;
    tokio::time::sleep(SERVING_WATCHED).await;
    assert!(friendship(&again, BOB).is_none());
    let kept = &state_of(&again).fleet.expect("fleet").friendships[&BOB];
    assert_eq!(kept.state, ended);
}

/// Neither an account forgotten nor one another is named in place of leaves
/// its friendships to the next, whose own unstored move brings none back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn another_account_is_given_none_of_the_friendships() {
    for forgets in [true, false] {
        let net = FakeNet::default();
        let f = befriended(&net, tunables()).await;
        let peer = &f.alice.a;
        if forgets {
            peer.service.forget_account().await.expect("forgotten");
        }
        let (another, key) = (Account::new(), fleet_key());
        let named = config(&another, &key, net.new_doc());
        peer.service
            .set_account(Some(named.clone()))
            .await
            .expect("account");
        let known = |peer: &Peer| state_of(peer).fleet.expect("fleet").friendships;
        assert!(known(peer).is_empty(), "forgets: {forgets}");
        peer.service.shutdown().await;
        let mut state = state_of(peer);
        as_after_a_move(net.new_doc())(state.fleet.as_mut().expect("fleet"));
        store(&peer.state_dir(), &state.encode()).expect("stored");
        let again = peer.relaunch();
        again
            .service
            .set_desired(Vec::new())
            .await
            .expect("desired");
        again
            .service
            .set_account(Some(named))
            .await
            .expect("account");
        assert!(known(&again).is_empty(), "forgets: {forgets}");
        assert!(friendship(&again, BOB).is_none());
    }
}
